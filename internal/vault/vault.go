// Package vault reads subscription setup-tokens from Vault (or OpenBao) with
// Kubernetes auth. Subscription names may be email addresses, so they never appear in errors or
// logs.
package vault

import (
	"context"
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
	"github.com/IUCLabs/ccproxy/internal/store"
)

var (
	// ErrNotFound reports a secret that does not exist or whose latest version is deleted.
	ErrNotFound = errors.New("vault: secret not found")
	// ErrMissingField reports a secret without the expected non-empty string field.
	ErrMissingField = errors.New("vault: secret field missing or empty")
	// ErrDenied reports a 403 that a fresh login did not fix, or a rejected login.
	ErrDenied = errors.New("vault: permission denied")
	// ErrUnavailable reports a transport error, a timeout, 429 or 5xx.
	ErrUnavailable = errors.New("vault: unavailable")

	errNotReady = errors.New("vault: not logged in yet")
)

const (
	oauthTokenField = "oauth_token"
	// staleGrace is how long past its TTL a cached secret is served while Vault is unavailable.
	staleGrace = time.Hour
	// unavailableBackoff is how long after a failed refresh the stale copy is served without asking Vault again.
	unavailableBackoff = 30 * time.Second
	// deniedTTL is how long a denied read or a rejected login is remembered.
	deniedTTL = 30 * time.Second
	// minReloginAge is the least time between two re-logins triggered by a 403.
	minReloginAge = 30 * time.Second
	maxBackoff    = 30 * time.Second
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

	flight singleflight.Group
	bg     sync.WaitGroup

	mu        sync.Mutex
	token     string
	refreshAt time.Time
	expiresAt time.Time
	ready     bool
	cache     map[string]entry
	// loginErr is the last rejected login, remembered until loginErrAt+deniedTTL.
	loginErr   error
	loginErrAt time.Time
	// deniedReloginAt is when a 403 last triggered a re-login.
	deniedReloginAt time.Time
}

// entry is a cached secret, or a denial when err is set.
type entry struct {
	values  []string
	fetched time.Time
	// failedAt is when the last refresh failed as unavailable, or when the denial was recorded.
	failedAt time.Time
	err      error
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
	// the client would dial VAULT_AGENT_ADDR instead of VAULT_ADDR, skipping the scheme check
	if os.Getenv(vaultapi.EnvVaultAgentAddr) != "" {
		return nil, errors.New("VAULT_AGENT_ADDR is not supported: unset it and use VAULT_ADDR")
	}

	vc := vaultapi.DefaultConfig()
	if vc.Error != nil {
		return nil, fmt.Errorf("vault client environment: %w", vc.Error)
	}
	if tc := vc.TLSConfig(); !cfg.AllowInsecureHTTP && (tc == nil || tc.InsecureSkipVerify) {
		return nil, errors.New("VAULT_SKIP_VERIFY turns off certificate checks: unset it or set VAULT_ALLOW_INSECURE_HTTP=true")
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
	return &Client{cfg: cfg, api: api, login: login, log: log, now: time.Now, cache: map[string]entry{}}, nil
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
		if _, err := c.relogin(ctx, "", true); err != nil {
			if ctx.Err() != nil {
				return
			}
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
	v, err := c.cached(ctx, c.subscriptionPath(subscription), oauthTokenField)
	if err != nil {
		return "", fmt.Errorf("setup-token: %w", err)
	}
	return v[0], nil
}

// subscriptionPath is unescaped: the client escapes the URL path, and the
// name is already validated to have no '/' or dot segment.
func (c *Client) subscriptionPath(name string) string {
	return c.cfg.KVMount + "/data/" + c.cfg.SubscriptionsPath + "/" + name
}

func (c *Client) cached(ctx context.Context, path string, fields ...string) ([]string, error) {
	now := c.now()
	c.mu.Lock()
	e, ok := c.cache[path]
	c.mu.Unlock()
	if ok {
		switch {
		case e.err != nil:
			if now.Sub(e.failedAt) < deniedTTL {
				return nil, e.err
			}
		case now.Sub(e.fetched) < c.cfg.CacheTTL:
			return e.values, nil
		case !e.failedAt.IsZero() && c.servable(e, now):
			if now.Sub(e.failedAt) >= unavailableBackoff {
				c.bg.Add(1)
				ch := c.refreshFlight(ctx, path, fields)
				go func() { <-ch; c.bg.Done() }()
			}
			return e.values, nil
		}
	}

	ch := c.refreshFlight(ctx, path, fields)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]string), nil
	}
}

// refreshFlight runs at most one refresh per path, bounded by RequestTimeout
// and not by the caller's ctx.
func (c *Client) refreshFlight(ctx context.Context, path string, fields []string) <-chan singleflight.Result {
	return c.flight.DoChan(path, func() (any, error) {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.RequestTimeout)
		defer cancel()
		return c.refresh(rctx, path, fields)
	})
}

func (c *Client) servable(e entry, now time.Time) bool {
	return e.err == nil && now.Sub(e.fetched) < c.cfg.CacheTTL+staleGrace
}

// refresh reads path and updates its cache entry. It runs once per flight, so
// the stale warning is logged at most once per back-off window.
func (c *Client) refresh(ctx context.Context, path string, fields []string) ([]string, error) {
	values, err := c.readFields(ctx, path, fields)
	now := c.now()
	c.mu.Lock()
	e, ok := c.cache[path]
	stale := false
	switch {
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
	c.mu.Unlock()
	if stale {
		c.log.Warn("serving cached vault secret after a failed refresh", "err", err, "retry_in", unavailableBackoff)
		return values, nil
	}
	return values, err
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

// read retries once when Vault answers 403: with a newer token if another
// caller replaced it, else with a fresh login, at most one per minReloginAge.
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
		if !errors.Is(err, ErrDenied) || attempt > 0 || !c.allowDeniedRelogin(used) {
			return nil, err
		}
		if _, err := c.relogin(ctx, used, false); err != nil {
			return nil, err
		}
	}
}

// allowDeniedRelogin reports whether a 403 on token used may be retried.
func (c *Client) allowDeniedRelogin(used string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != used {
		return true
	}
	now := c.now()
	if !c.deniedReloginAt.IsZero() && now.Sub(c.deniedReloginAt) < minReloginAge {
		return false
	}
	c.deniedReloginAt = now
	return true
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	tok, exp := c.token, c.expiresAt
	c.mu.Unlock()
	if tok != "" && (exp.IsZero() || c.now().Before(exp)) {
		return tok, nil
	}
	return c.relogin(ctx, tok, false)
}

// relogin logs in unless another caller already replaced the token stale.
// An empty stale always logs in. Unless force is set, a login rejected within
// deniedTTL is not retried; Run forces its logins and so paces the retries.
func (c *Client) relogin(ctx context.Context, stale string, force bool) (string, error) {
	if !force {
		c.mu.Lock()
		lerr, at := c.loginErr, c.loginErrAt
		c.mu.Unlock()
		if lerr != nil && c.now().Sub(at) < deniedTTL {
			return "", lerr
		}
	}
	ch := c.flight.DoChan("\x00login", func() (any, error) {
		c.mu.Lock()
		tok := c.token
		c.mu.Unlock()
		if stale != "" && tok != "" && tok != stale {
			return tok, nil
		}
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.RequestTimeout)
		defer cancel()
		return c.doLogin(lctx)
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
		if errors.Is(err, ErrDenied) {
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
// audience, service account) but never echo the JWT. Any other answer is a
// rejected login.
func loginError(err error) error {
	var re *vaultapi.ResponseError
	if !errors.As(err, &re) {
		return classify(err)
	}
	msg := fmt.Sprintf("HTTP %d: %s", re.StatusCode, strings.Join(re.Errors, "; "))
	if re.StatusCode == http.StatusTooManyRequests || re.StatusCode >= 500 {
		return fmt.Errorf("%w: %s", ErrUnavailable, msg)
	}
	return fmt.Errorf("%w: %s", ErrDenied, msg)
}
