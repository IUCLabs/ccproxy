// Package identity verifies callers' Vault identity tokens (OIDC JWTs) and
// matches the identity they carry against a role's bindings.
package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"

	"github.com/IUCLabs/ccproxy/internal/store"
)

// Defaults for Options.
const (
	DefaultTimeout = 10 * time.Second
	DefaultBackoff = 15 * time.Second
)

var (
	// ErrIssuerUnavailable reports that the issuer's discovery document or
	// keys could not be fetched, so the token could not be checked.
	ErrIssuerUnavailable = errors.New("oidc issuer unavailable")
	// ErrInvalidToken reports a token that failed verification.
	ErrInvalidToken = errors.New("invalid identity token")
)

// Identity is the caller a verified token names.
type Identity struct {
	// Subject is the Vault entity ID.
	Subject        string
	Namespace      string
	ServiceAccount string
	Groups         []string
}

// ServiceAccountName returns "<namespace>/<serviceaccount>", or "" unless
// the token carries both.
func (i Identity) ServiceAccountName() string {
	if i.Namespace == "" || i.ServiceAccount == "" {
		return ""
	}
	return i.Namespace + "/" + i.ServiceAccount
}

// LogValue logs the group count, not the names.
func (i Identity) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("sub", i.Subject),
		slog.String("service_account", i.ServiceAccountName()),
		slog.Int("groups", len(i.Groups)),
	)
}

// claims is the token body; Vault claim templates render nested JSON, so
// k8s.ns arrives as {"k8s":{"ns":...}}.
type claims struct {
	K8s struct {
		NS string `json:"ns"`
		SA string `json:"sa"`
	} `json:"k8s"`
	Groups []string `json:"groups"`
}

// Options tune a Verifier. Zero fields take the defaults.
type Options struct {
	// HTTPClient fetches discovery and JWKS; its Timeout is set to Timeout
	// when zero.
	HTTPClient *http.Client
	// Timeout bounds one discovery or JWKS request.
	Timeout time.Duration
	// Backoff is how long after a failed discovery callers fail fast, and the
	// minimum spacing between JWKS fetches.
	Backoff time.Duration
}

// Verifier checks identity tokens against an issuer's JWKS. Discovery is
// lazy so startup never depends on the issuer being reachable.
type Verifier struct {
	issuer   string
	audience string
	client   *http.Client
	backoff  time.Duration
	now      func() time.Time

	discovery singleflight.Group
	mu        sync.Mutex
	verifier  atomic.Pointer[oidc.IDTokenVerifier]
	failedAt  time.Time
}

// New returns a Verifier for tokens from issuer whose aud includes audience.
func New(issuer, audience string, opts Options) (*Verifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("identity: issuer and audience are required")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.Backoff <= 0 {
		opts.Backoff = DefaultBackoff
	}
	client := &http.Client{Timeout: opts.Timeout}
	if opts.HTTPClient != nil {
		c := *opts.HTTPClient
		if c.Timeout == 0 {
			c.Timeout = opts.Timeout
		}
		client = &c
	}
	return &Verifier{issuer: issuer, audience: audience, client: client, backoff: opts.Backoff, now: time.Now}, nil
}

// get shares one discovery between concurrent callers; each waits only as
// long as its own ctx allows.
func (v *Verifier) get(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	if iv := v.verifier.Load(); iv != nil {
		return iv, nil
	}
	ch := v.discovery.DoChan("", func() (any, error) { return v.discover() })
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrIssuerUnavailable, ctx.Err())
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*oidc.IDTokenVerifier), nil
	}
}

func (v *Verifier) discover() (*oidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if iv := v.verifier.Load(); iv != nil {
		return iv, nil
	}
	if !v.failedAt.IsZero() && v.now().Sub(v.failedAt) < v.backoff {
		return nil, ErrIssuerUnavailable
	}
	// Detached from callers so one cancelled request cannot fail discovery for all.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), v.client), v.issuer)
	var meta struct {
		JWKSURL string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
	}
	if err == nil {
		err = p.Claims(&meta)
	}
	if err == nil && meta.JWKSURL == "" {
		err = errors.New("discovery has no jwks_uri")
	}
	if err != nil {
		v.failedAt = v.now()
		slog.Error("oidc discovery failed", "issuer", v.issuer, "error", err)
		return nil, fmt.Errorf("%w: %v", ErrIssuerUnavailable, err)
	}
	jwksClient := *v.client
	transport := &jwksTransport{base: v.client.Transport, interval: v.backoff, now: v.now}
	jwksClient.Transport = transport
	keys := keySet{oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), &jwksClient), meta.JWKSURL), transport}
	algs := slices.DeleteFunc(meta.Algs, func(a string) bool { return !signingAlgs[a] })
	iv := oidc.NewVerifier(v.issuer, keys, &oidc.Config{ClientID: v.audience, Now: v.now, SupportedSigningAlgs: algs})
	v.verifier.Store(iv)
	return iv, nil
}

// signingAlgs mirrors go-oidc's asymmetric set, which NewVerifier does not apply.
var signingAlgs = map[string]bool{
	oidc.RS256: true, oidc.RS384: true, oidc.RS512: true,
	oidc.ES256: true, oidc.ES384: true, oidc.ES512: true,
	oidc.PS256: true, oidc.PS384: true, oidc.PS512: true,
	oidc.EdDSA: true,
}

var errJWKSThrottled = errors.New("jwks refreshed too recently")

// maxJWKSBytes bounds a JWKS response body.
const maxJWKSBytes = 1 << 20

// jwksTransport spaces JWKS fetches: go-oidc refetches on every unknown or
// bad signature, which unauthenticated callers could otherwise drive.
type jwksTransport struct {
	base     http.RoundTripper
	interval time.Duration
	now      func() time.Time

	mu      sync.Mutex
	last    time.Time
	fetches uint64
	lastErr error
	kids    map[string]bool
}

func (t *jwksTransport) generation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fetches
}

// stale reports whether go-oidc's key cache may have changed since generation
// since: a fetch completed, or the last good set has kid and so the fetch that
// brought it may have finished before the cache was read.
func (t *jwksTransport) stale(since uint64, kid string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fetches != since || (t.kids != nil && (kid == "" || t.kids[kid]))
}

// unavailable reports whether a verify failure that began at generation since
// was the issuer's fault: the last fetch failed, or no fetch has completed
// since and the last good set lacks kid, which may have rotated in.
func (t *jwksTransport) unavailable(since uint64, kid string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lastErr != nil {
		return true
	}
	known := t.kids != nil && (kid == "" || t.kids[kid])
	return t.fetches == since && !known
}

func (t *jwksTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	if !t.last.IsZero() && t.now().Sub(t.last) < t.interval {
		err := t.lastErr
		t.mu.Unlock()
		if err == nil {
			err = errJWKSThrottled
		}
		return nil, err
	}
	// Unlocked while fetching so callers never wait on a hung issuer.
	t.last = t.now()
	t.mu.Unlock()

	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	var kids map[string]bool
	if err == nil {
		resp, kids, err = readJWKS(resp)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.last, t.lastErr = t.now(), nil
	t.fetches++
	if err != nil {
		t.lastErr = fmt.Errorf("jwks fetch failed: %w", err)
		return nil, t.lastErr
	}
	t.kids = kids
	return resp, nil
}

// readJWKS decodes the body as go-oidc does so a bad response counts as an
// outage rather than surfacing later as a signature failure.
func readJWKS(resp *http.Response) (*http.Response, map[string]bool, error) {
	body := resp.Body
	defer func() { _ = body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(body, maxJWKSBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read body: %w", err)
	}
	if len(data) > maxJWKSBytes {
		return nil, nil, errors.New("body too large")
	}
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, nil, fmt.Errorf("decode body: %w", err)
	}
	if set.Keys == nil {
		return nil, nil, errors.New("body has no keys")
	}
	kids := make(map[string]bool, len(*set.Keys))
	for _, raw := range *set.Keys {
		var meta struct {
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, nil, fmt.Errorf("decode key: %w", err)
		}
		if meta.Alg != "" && !signingAlgs[meta.Alg] {
			continue
		}
		var k jose.JSONWebKey
		if err := json.Unmarshal(raw, &k); err != nil {
			if errors.Is(err, jose.ErrUnsupportedKeyType) {
				continue
			}
			return nil, nil, fmt.Errorf("decode key: %w", err)
		}
		kids[k.KeyID] = true
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	return resp, kids, nil
}

type keysUnavailableKey struct{}

// keySet reports fetch failures through the context because go-oidc
// flattens the KeySet error with %v.
type keySet struct {
	oidc.KeySet
	transport *jwksTransport
}

func (k keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	since := k.transport.generation()
	payload, err := k.KeySet.VerifySignature(ctx, jwt)
	if err != nil && ctx.Err() == nil && k.transport.stale(since, jwtKid(jwt)) {
		// Another caller's fetch may have landed between our cache read and our throttled fetch.
		payload, err = k.KeySet.VerifySignature(ctx, jwt)
	}
	if err == nil {
		return payload, nil
	}
	if ctx.Err() != nil || k.transport.unavailable(since, jwtKid(jwt)) {
		if flag, ok := ctx.Value(keysUnavailableKey{}).(*bool); ok {
			*flag = true
		}
	}
	return payload, err
}

func jwtKid(jwt string) string {
	hdr, _, _ := strings.Cut(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(hdr)
	if err != nil {
		return ""
	}
	var h struct {
		Kid string `json:"kid"`
	}
	_ = json.Unmarshal(raw, &h)
	return h.Kid
}

// Verify checks raw's signature, issuer, audience, expiry and not-before, and
// returns the identity it carries.
func (v *Verifier) Verify(ctx context.Context, raw string) (Identity, error) {
	iv, err := v.get(ctx)
	if err != nil {
		return Identity{}, err
	}
	var keysUnavailable bool
	tok, err := iv.Verify(context.WithValue(ctx, keysUnavailableKey{}, &keysUnavailable), raw)
	if err != nil {
		if keysUnavailable || ctx.Err() != nil {
			return Identity{}, fmt.Errorf("%w: %v", ErrIssuerUnavailable, err)
		}
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if tok.Subject == "" {
		return Identity{}, fmt.Errorf("%w: no sub claim", ErrInvalidToken)
	}
	var c claims
	if err := tok.Claims(&c); err != nil {
		return Identity{}, fmt.Errorf("%w: claims: %v", ErrInvalidToken, err)
	}
	return Identity{Subject: tok.Subject, Namespace: c.K8s.NS, ServiceAccount: c.K8s.SA, Groups: c.Groups}, nil
}

// Bearer returns the token of an "Authorization: Bearer <token>" header value.
func Bearer(header string) (string, bool) {
	scheme, tok, ok := strings.Cut(header, " ")
	tok = strings.TrimSpace(tok)
	return tok, ok && strings.EqualFold(scheme, "Bearer") && tok != ""
}

// Allowed reports whether id may use role: its "<ns>/<sa>" is in
// BoundServiceAccounts, one of its groups is in BoundGroups, or its subject
// is in BoundEntities. A role with no bindings admits nobody.
func Allowed(id Identity, role store.Role) bool {
	if sa := id.ServiceAccountName(); sa != "" && slices.Contains(role.BoundServiceAccounts, sa) {
		return true
	}
	if id.Subject != "" && slices.Contains(role.BoundEntities, id.Subject) {
		return true
	}
	return slices.ContainsFunc(id.Groups, func(g string) bool { return g != "" && slices.Contains(role.BoundGroups, g) })
}
