// Package vault reads subscription setup-tokens and database credentials from
// Vault (or OpenBao) with Kubernetes auth. Subscription names may be email
// addresses, so they never appear in errors or logs.
package vault

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"golang.org/x/sync/singleflight"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/store"
)

var (
	// ErrNotFound reports a secret that does not exist or whose latest version is deleted.
	ErrNotFound = errors.New("vault: secret not found")
	// ErrMissingField reports a secret without the expected non-empty string field.
	ErrMissingField = errors.New("vault: secret field missing or empty")
	// ErrDenied reports a 403 that a fresh login did not fix, or a login refused with 400, 401 or 403.
	ErrDenied = errors.New("vault: permission denied")
	// ErrLoginRejected reports a login refused with another 4xx, such as a wrong auth mount.
	ErrLoginRejected = errors.New("vault: login rejected")
	// ErrUnavailable reports a transport error, a timeout, 429 or 5xx.
	ErrUnavailable = errors.New("vault: unavailable")
	// ErrNotConfigured reports a read of an optional secret whose path is not set.
	ErrNotConfigured = errors.New("vault: secret path not configured")

	errNotReady = errors.New("vault: not logged in yet")
)

const (
	oauthTokenField = "oauth_token"
	usernameField   = "username"
	passwordField   = "password"
	// staleGrace is how long past its TTL a cached secret is served while Vault is unavailable.
	staleGrace = time.Hour
	// staleWait is how long a caller holding a stale copy waits for its refresh before serving the copy.
	staleWait = time.Second
	// unavailableBackoff is how long after a failed refresh the stale copy is served without asking Vault again.
	unavailableBackoff = 30 * time.Second
	// deniedTTL is how long a denied read or a rejected login is remembered.
	deniedTTL = 30 * time.Second
	// minReloginAge is the least time between two re-logins triggered by a 403.
	minReloginAge = 30 * time.Second
	maxBackoff    = 30 * time.Second
	// reinvalidateAfter is how long a rejected setup-token, read again from Vault unchanged, is kept before another rejection evicts it.
	reinvalidateAfter = 5 * time.Second
	// idleRefresh is the re-login interval for a token without a lease.
	idleRefresh = time.Hour
)

// Client logs in with the pod's service-account JWT and caches the secrets it
// reads. It is safe for concurrent use; Run keeps the login fresh.
type Client struct {
	cfg   config.Vault
	api   *vaultapi.Client
	login *vaultapi.Client
	log   *slog.Logger
	now   func() time.Time
	m     *metrics.Metrics

	logins singleflight.Group

	mu        sync.Mutex
	token     string
	refreshAt time.Time
	expiresAt time.Time
	ready     bool
	cache     map[string]entry
	reads     map[string]*readFlight
	// gens counts Invalidate calls per path, so a read begun before one does not repopulate the cache.
	gens map[string]uint64
	// evicted is the hash of the setup-token Invalidate last evicted per path, and when.
	evicted map[string]eviction
	// loginErr is the last denied or rejected login, remembered until loginErrAt+deniedTTL.
	loginErr   error
	loginErrAt time.Time
	// deniedReloginAt is when a 403 last triggered a re-login.
	deniedReloginAt time.Time
	// deniedReloginErr is the unavailable error that re-login ended with, else nil.
	deniedReloginErr error
}

type eviction struct {
	sum [sha256.Size]byte
	at  time.Time
}

// entry is a cached secret, or a denial when err is set.
type entry struct {
	values  []string
	fetched time.Time
	// failedAt is when the last refresh failed as unavailable, or when the denial was recorded.
	failedAt time.Time
	err      error
}

// readFlight is the one refresh of a path in progress. done closes when it
// ends; staleOK closes staleWait after it starts, unless it ended first.
type readFlight struct {
	gen     uint64
	done    chan struct{}
	staleOK chan struct{}
	values  []string
	err     error
}

// New builds a client from cfg and the standard VAULT_* client environment
// (VAULT_CACERT, VAULT_NAMESPACE, ...); it does not contact Vault. VAULT_TOKEN
// and VAULT_WRAP_TTL are ignored, VAULT_AGENT_ADDR is rejected, and
// VAULT_SKIP_VERIFY needs VAULT_ALLOW_INSECURE_HTTP=true.
func New(cfg config.Vault, log *slog.Logger) (*Client, error) {
	u, err := url.Parse(cfg.Addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("VAULT_ADDR: want http(s)://host[:port]")
	}
	if u.Scheme == "http" && !cfg.AllowInsecureHTTP {
		return nil, fmt.Errorf("VAULT_ADDR %s uses http: use https or set VAULT_ALLOW_INSECURE_HTTP=true", u.Scheme+"://"+u.Host)
	}
	if cfg.K8sRole == "" || cfg.TokenPath == "" {
		return nil, errors.New("vault: VAULT_K8S_ROLE and VAULT_K8S_TOKEN_PATH are required")
	}
	if cfg.CacheTTL <= 0 {
		return nil, errors.New("vault: cache TTL must be positive")
	}
	if cfg.RequestTimeout <= 0 {
		return nil, errors.New("vault: request timeout must be positive")
	}
	for _, f := range []struct {
		name string
		p    *string
	}{
		{"VAULT_K8S_MOUNT", &cfg.K8sMount},
		{"VAULT_KV_MOUNT", &cfg.KVMount},
		{"VAULT_SUBSCRIPTIONS_PATH", &cfg.SubscriptionsPath},
	} {
		*f.p = strings.Trim(*f.p, "/")
		if !validPath(*f.p) {
			return nil, fmt.Errorf("vault: invalid %s %q", f.name, *f.p)
		}
	}
	if cfg.DBCredentialsPath != "" {
		cfg.DBCredentialsPath = strings.Trim(cfg.DBCredentialsPath, "/")
		if !validPath(cfg.DBCredentialsPath) {
			return nil, fmt.Errorf("vault: invalid VAULT_DB_CREDENTIALS_PATH %q", cfg.DBCredentialsPath)
		}
		// a path under the subscriptions path would share a cache entry with a subscription
		if strings.HasPrefix(cfg.DBCredentialsPath+"/", cfg.SubscriptionsPath+"/") {
			return nil, errors.New("vault: VAULT_DB_CREDENTIALS_PATH must not be under VAULT_SUBSCRIPTIONS_PATH")
		}
	}
	// the client would dial VAULT_AGENT_ADDR instead of VAULT_ADDR, skipping the scheme check
	if os.Getenv(vaultapi.EnvVaultAgentAddr) != "" {
		return nil, errors.New("VAULT_AGENT_ADDR is not supported: unset it and use VAULT_ADDR")
	}

	vc, err := envConfig(cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	vc.Address = cfg.Addr
	api, err := vaultapi.NewClient(vc)
	if err != nil {
		return nil, fmt.Errorf("vault client: %w", err)
	}
	api.ClearToken()
	login, err := api.Clone()
	if err != nil {
		return nil, fmt.Errorf("vault client: %w", err)
	}
	login.ClearToken()
	noWrap := func(string, string) string { return "" }
	api.SetWrappingLookupFunc(noWrap)
	login.SetWrappingLookupFunc(noWrap)
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{cfg: cfg, api: api, login: login, log: log, now: time.Now, cache: map[string]entry{}, reads: map[string]*readFlight{}, gens: map[string]uint64{}, evicted: map[string]eviction{}}, nil
}

// envConfig reads the standard VAULT_* client environment, refusing
// VAULT_SKIP_VERIFY unless allowInsecure.
func envConfig(allowInsecure bool) (*vaultapi.Config, error) {
	vc := vaultapi.DefaultConfig()
	if vc.Error != nil {
		return nil, fmt.Errorf("vault client environment: %w", vc.Error)
	}
	if tc := vc.TLSConfig(); !allowInsecure && (tc == nil || tc.InsecureSkipVerify) {
		return nil, errors.New("VAULT_SKIP_VERIFY turns off certificate checks: unset it or set VAULT_ALLOW_INSECURE_HTTP=true")
	}
	return vc, nil
}

// HTTPClient returns a client with the TLS settings the standard VAULT_*
// variables give, such as VAULT_CACERT, for other requests to Vault such as
// identity token discovery. It sets no timeout and follows no redirects.
func HTTPClient(allowInsecure bool) (*http.Client, error) {
	vc, err := envConfig(allowInsecure)
	if err != nil {
		return nil, err
	}
	c := *vc.HttpClient
	c.Timeout = 0
	return &c, nil
}

func validPath(p string) bool {
	if p == "" || strings.ContainsAny(p, "?#%\\") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// SetMetrics has failed logins and refreshes counted in m. Call it before Run.
func (c *Client) SetMetrics(m *metrics.Metrics) { c.m = m }

// ErrorReason classifies err by the package's errors, for metrics.
func ErrorReason(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrMissingField):
		return "missing_field"
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.Is(err, ErrLoginRejected):
		return "login_rejected"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	}
	return "other"
}

// Ready reports an error until the first login succeeds.
func (c *Client) Ready() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ready {
		return errNotReady
	}
	return nil
}

// Run logs in now and again before each token expires, retrying with backoff,
// until ctx is done.
func (c *Client) Run(ctx context.Context) {
	backoff := time.Second
	for {
		wait := backoff
		if _, err := c.relogin(ctx, "", loginForced); err != nil {
			if ctx.Err() != nil {
				return
			}
			c.m.VaultRefreshError(ErrorReason(err))
			c.log.Warn("vault login failed", "err", err, "retry_in", backoff)
			backoff = min(backoff*2, maxBackoff)
		} else {
			backoff = time.Second
			c.mu.Lock()
			wait = c.refreshAt.Sub(c.now())
			c.mu.Unlock()
		}
		t := time.NewTimer(max(wait, time.Second))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Token implements proxy.TokenSource: the subscription's setup-token, read
// from <kv mount>/data/<subscriptions path>/<escaped name> field oauth_token.
func (c *Client) Token(ctx context.Context, subscription string) (string, error) {
	if store.ValidateSubscriptionName(subscription) != nil {
		return "", errors.New("vault: invalid subscription name")
	}
	v, err := c.cached(ctx, c.subscriptionPath(subscription), false, oauthTokenField)
	if err != nil {
		return "", fmt.Errorf("setup-token: %w", err)
	}
	return v[0], nil
}

// Invalidate drops the subscription's cached setup-token when it is rejected,
// so the next Token call reads Vault and a read already in flight does not
// refill the cache. A cache holding another token, or only a read in flight,
// is left alone, so a burst of rejections causes one read and a late one
// cannot evict a newer token. A token evicted and read back unchanged is kept
// for reinvalidateAfter, so a dead token Vault still holds costs at most one
// read per window.
func (c *Client) Invalidate(subscription, rejected string) {
	if store.ValidateSubscriptionName(subscription) != nil {
		return
	}
	path := c.subscriptionPath(subscription)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[path]
	if !ok || e.err != nil || len(e.values) == 0 || e.values[0] != rejected {
		return
	}
	sum, now := sha256.Sum256([]byte(rejected)), c.now()
	if ev, ok := c.evicted[path]; ok && ev.sum == sum && now.Sub(ev.at) < reinvalidateAfter {
		return
	}
	c.evicted[path] = eviction{sum: sum, at: now}
	c.gens[path]++
	delete(c.cache, path)
	delete(c.reads, path)
}

// Credentials are a database username and password. The password sits behind
// an unexported pointer, so reflection (fmt, encoding/json, slog) never prints it.
type Credentials struct {
	Username string
	password *string
}

// NewCredentials returns Credentials holding username and password.
func NewCredentials(username, password string) Credentials {
	return Credentials{Username: username, password: &password}
}

// Password returns the password.
func (c Credentials) Password() string {
	if c.password == nil {
		return ""
	}
	return *c.password
}

// LogValue logs the username and whether a password is set, never the password.
func (c Credentials) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", c.Username), slog.Bool("password_set", c.Password() != ""))
}

// String keeps the password out of fmt output.
func (c Credentials) String() string {
	return fmt.Sprintf("{username:%s password:[redacted]}", c.Username)
}

// GoString keeps the password out of %#v output.
func (c Credentials) GoString() string {
	return c.String()
}

// DBCredentials reads fields username and password from
// <kv mount>/data/<db credentials path>, cached like setup-tokens, so a
// rotated password is served until the cache TTL expires. It returns
// ErrNotConfigured when VAULT_DB_CREDENTIALS_PATH is unset.
func (c *Client) DBCredentials(ctx context.Context) (Credentials, error) {
	return c.dbCredentials(ctx, false)
}

// RefreshDBCredentials is DBCredentials, but reads Vault even when the cached
// copy is within its TTL, for when the database rejected the cached password.
// A denial or a refresh that failed within the back-off is still served from
// the cache, so repeated calls do not hammer Vault.
func (c *Client) RefreshDBCredentials(ctx context.Context) (Credentials, error) {
	return c.dbCredentials(ctx, true)
}

func (c *Client) dbCredentials(ctx context.Context, force bool) (Credentials, error) {
	if c.cfg.DBCredentialsPath == "" {
		return Credentials{}, fmt.Errorf("db credentials: %w", ErrNotConfigured)
	}
	v, err := c.cached(ctx, c.cfg.KVMount+"/data/"+c.cfg.DBCredentialsPath, force, usernameField, passwordField)
	if err != nil {
		return Credentials{}, fmt.Errorf("db credentials: %w", err)
	}
	return NewCredentials(v[0], v[1]), nil
}

// subscriptionPath is unescaped: the client escapes the URL path, and the
// name is already validated to have no '/' or dot segment.
func (c *Client) subscriptionPath(name string) string {
	return c.cfg.KVMount + "/data/" + c.cfg.SubscriptionsPath + "/" + name
}

// cached serves a fresh copy, else waits for the path's single refresh. A
// caller holding a servable stale copy waits at most until staleWait after the
// refresh started; within unavailableBackoff of a failed refresh it does not
// start one. force skips serving a copy within its TTL and waits for the
// refresh rather than serving that copy stale.
func (c *Client) cached(ctx context.Context, path string, force bool, fields ...string) ([]string, error) {
	now := c.now()
	c.mu.Lock()
	e, ok := c.cache[path]
	var stale []string
	if ok {
		switch {
		case e.err != nil:
			if now.Sub(e.failedAt) < deniedTTL {
				c.mu.Unlock()
				return nil, e.err
			}
		case !force && now.Sub(e.fetched) < c.cfg.CacheTTL,
			c.servable(e, now) && !e.failedAt.IsZero() && now.Sub(e.failedAt) < unavailableBackoff:
			c.mu.Unlock()
			return e.values, nil
		case c.servable(e, now) && !force:
			stale = e.values
		}
	}
	fl := c.reads[path]
	if fl == nil {
		fl = &readFlight{gen: c.gens[path], done: make(chan struct{}), staleOK: make(chan struct{})}
		c.reads[path] = fl
		go c.refresh(context.WithoutCancel(ctx), path, fields, fl)
	}
	c.mu.Unlock()

	var staleOK <-chan struct{}
	if stale != nil {
		staleOK = fl.staleOK
	}
	select {
	case <-fl.done:
		return fl.values, fl.err
	case <-staleOK:
		select {
		case <-fl.done:
			return fl.values, fl.err
		default:
			return stale, nil
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) servable(e entry, now time.Time) bool {
	return e.err == nil && now.Sub(e.fetched) < c.cfg.CacheTTL+staleGrace
}

// refresh reads path, updates its cache entry and ends fl, bounded by
// RequestTimeout. It runs once per flight, so the stale warning is logged at
// most once per back-off window.
func (c *Client) refresh(ctx context.Context, path string, fields []string, fl *readFlight) {
	t := time.AfterFunc(staleWait, func() { close(fl.staleOK) })
	ctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	values, err := c.readFields(ctx, path, fields)
	cancel()
	now := c.now()
	c.mu.Lock()
	e, ok := c.cache[path]
	stale := false
	switch {
	case c.gens[path] != fl.gen:
		// invalidated meanwhile: answer this flight's callers but leave the cache alone
	case err == nil:
		c.cache[path] = entry{values: values, fetched: now}
	case errors.Is(err, ErrUnavailable) && ok && c.servable(e, now):
		e.failedAt = now
		c.cache[path] = e
		values, stale = e.values, true
	case errors.Is(err, ErrDenied):
		c.cache[path] = entry{err: err, failedAt: now}
	default:
		delete(c.cache, path)
	}
	fl.values, fl.err = values, err
	if stale {
		fl.err = nil
	}
	if c.reads[path] == fl {
		delete(c.reads, path)
	}
	c.mu.Unlock()
	t.Stop()
	if err != nil {
		c.m.VaultRefreshError(ErrorReason(err))
	}
	if stale {
		c.log.Warn("serving cached vault secret after a failed refresh", "err", err, "retry_in", unavailableBackoff)
	}
	close(fl.done)
}

func (c *Client) readFields(ctx context.Context, path string, fields []string) ([]string, error) {
	secret, err := c.read(ctx, path)
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, ErrNotFound
	}
	data, _ := secret.Data["data"].(map[string]any)
	if data == nil {
		return nil, ErrNotFound
	}
	out := make([]string, len(fields))
	for i, f := range fields {
		s, _ := data[f].(string)
		if s == "" {
			return nil, fmt.Errorf("%w: %s", ErrMissingField, f)
		}
		out[i] = s
	}
	return out, nil
}

type loginKind int

const (
	loginNeeded loginKind = iota
	// loginForced ignores a remembered rejected login; Run paces its own retries.
	loginForced
	// loginDenied follows a 403 and is rate-limited by minReloginAge.
	loginDenied
)

// read retries once when Vault answers 403, with a newer token if another
// caller replaced it, else with a fresh login.
func (c *Client) read(ctx context.Context, path string) (*vaultapi.Secret, error) {
	for attempt := 0; ; attempt++ {
		used, err := c.ensureToken(ctx)
		if err != nil {
			return nil, err
		}
		secret, err := c.api.Logical().ReadWithContext(ctx, path)
		if err == nil {
			return secret, nil
		}
		err = classify(err)
		if !errors.Is(err, ErrDenied) || attempt > 0 {
			return nil, err
		}
		if _, err := c.relogin(ctx, used, loginDenied); err != nil {
			return nil, err
		}
	}
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	tok, valid := c.token, c.tokenValid()
	c.mu.Unlock()
	if valid {
		return tok, nil
	}
	return c.relogin(ctx, tok, loginNeeded)
}

// tokenValid needs c.mu.
func (c *Client) tokenValid() bool {
	return c.token != "" && (c.expiresAt.IsZero() || c.now().Before(c.expiresAt))
}

// relogin logs in once for all concurrent callers, unless another caller
// already replaced the token stale; an empty stale always logs in. A login
// rejected within deniedTTL is not retried unless forced. A 403 on a still
// valid stale token logs in at most once per minReloginAge; within that window
// it fails as the last such login did if Vault was unavailable, else ErrDenied.
func (c *Client) relogin(ctx context.Context, stale string, kind loginKind) (string, error) {
	if kind != loginForced {
		c.mu.Lock()
		lerr, at := c.loginErr, c.loginErrAt
		c.mu.Unlock()
		if lerr != nil && c.now().Sub(at) < deniedTTL {
			return "", lerr
		}
	}
	// a rate-limited 403 flight must not answer a needed or forced login that joins it
	key := "\x00login"
	if kind == loginDenied {
		key = "\x00login-denied"
	}
	ch := c.logins.DoChan(key, func() (any, error) {
		c.mu.Lock()
		tok := c.token
		if stale != "" && tok != "" && tok != stale {
			c.mu.Unlock()
			return tok, nil
		}
		limited := kind == loginDenied && c.tokenValid()
		if limited {
			now := c.now()
			if !c.deniedReloginAt.IsZero() && now.Sub(c.deniedReloginAt) < minReloginAge {
				err := c.deniedReloginErr
				c.mu.Unlock()
				if err != nil {
					return "", err
				}
				return "", ErrDenied
			}
			c.deniedReloginAt = now
		}
		c.mu.Unlock()
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.RequestTimeout)
		defer cancel()
		fresh, err := c.doLogin(lctx)
		if limited && err != nil {
			c.mu.Lock()
			// a login that replaced tok meanwhile already reset deniedReloginErr
			if c.token == tok {
				c.deniedReloginErr = nil
				if errors.Is(err, ErrUnavailable) {
					c.deniedReloginErr = err
				}
			}
			c.mu.Unlock()
		}
		return fresh, err
	})
	select {
	case <-ctx.Done():
		return "", classify(ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		return res.Val.(string), nil
	}
}

func (c *Client) doLogin(ctx context.Context) (string, error) {
	jwt, err := os.ReadFile(c.cfg.TokenPath)
	if err != nil {
		return "", fmt.Errorf("vault login: read service-account token: %w", err)
	}
	j := strings.TrimSpace(string(jwt))
	if j == "" {
		return "", fmt.Errorf("vault login: service-account token at %s is empty", c.cfg.TokenPath)
	}
	issued := c.now()
	secret, err := c.login.Logical().WriteWithContext(ctx, "auth/"+c.cfg.K8sMount+"/login", map[string]any{
		"role": c.cfg.K8sRole,
		"jwt":  j,
	})
	if err != nil {
		err = fmt.Errorf("vault login: %w", loginError(err))
		if errors.Is(err, ErrDenied) || errors.Is(err, ErrLoginRejected) {
			c.mu.Lock()
			c.loginErr, c.loginErrAt = err, c.now()
			c.mu.Unlock()
		}
		return "", err
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", errors.New("vault login: response has no client token")
	}
	lease := time.Duration(secret.Auth.LeaseDuration) * time.Second

	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = secret.Auth.ClientToken
	c.loginErr = nil
	c.deniedReloginErr = nil
	c.api.SetToken(c.token)
	c.ready = true
	if lease <= 0 {
		c.expiresAt = time.Time{}
		c.refreshAt = issued.Add(idleRefresh)
	} else {
		// refresh at two thirds of the lease; treat the token as expired a tenth early
		c.refreshAt = issued.Add(lease * 2 / 3)
		c.expiresAt = issued.Add(lease - lease/10)
	}
	return c.token, nil
}

// classify maps a client error to a package error. The client's own messages
// quote the request URL, which holds the subscription name, so they are dropped.
func classify(err error) error {
	for _, ce := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, ce) {
			return fmt.Errorf("%w: %w", ErrUnavailable, ce)
		}
	}
	var re *vaultapi.ResponseError
	if errors.As(err, &re) {
		switch {
		case re.StatusCode == 403:
			return ErrDenied
		case re.StatusCode == 404:
			return ErrNotFound
		case re.StatusCode == 429 || re.StatusCode >= 500:
			return fmt.Errorf("%w: HTTP %d", ErrUnavailable, re.StatusCode)
		default:
			return fmt.Errorf("vault: HTTP %d", re.StatusCode)
		}
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%w: %v", ErrUnavailable, ue.Err)
	}
	return errors.New("vault: malformed response")
}

// loginError keeps Vault's error messages, which name the failed check (role,
// audience, service account) but never echo the JWT.
func loginError(err error) error {
	var re *vaultapi.ResponseError
	if !errors.As(err, &re) {
		return classify(err)
	}
	msg := fmt.Sprintf("HTTP %d: %s", re.StatusCode, strings.Join(re.Errors, "; "))
	switch {
	case re.StatusCode == http.StatusTooManyRequests || re.StatusCode >= 500:
		return fmt.Errorf("%w: %s", ErrUnavailable, msg)
	case re.StatusCode == http.StatusBadRequest || re.StatusCode == http.StatusUnauthorized || re.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrDenied, msg)
	default:
		return fmt.Errorf("%w: %s", ErrLoginRejected, msg)
	}
}
