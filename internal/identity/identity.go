// Package identity verifies callers' Vault identity tokens (OIDC JWTs) and
// matches the identity they carry against a role's bindings.
package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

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

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	failedAt time.Time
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

// get holds the lock across discovery: exchanges are rare, and waiters would
// otherwise only queue behind the same request.
func (v *Verifier) get() (*oidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	if !v.failedAt.IsZero() && v.now().Sub(v.failedAt) < v.backoff {
		return nil, ErrIssuerUnavailable
	}
	// The provider keeps this context for JWKS refreshes, so it must not expire.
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
	jwksClient.Transport = &jwksTransport{base: v.client.Transport, interval: v.backoff, now: v.now}
	keys := keySet{oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), &jwksClient), meta.JWKSURL)}
	algs := slices.DeleteFunc(meta.Algs, func(a string) bool { return !signingAlgs[a] })
	v.verifier = oidc.NewVerifier(v.issuer, keys, &oidc.Config{ClientID: v.audience, Now: v.now, SupportedSigningAlgs: algs})
	return v.verifier, nil
}

// signingAlgs mirrors go-oidc's asymmetric set, which NewVerifier does not apply.
var signingAlgs = map[string]bool{
	oidc.RS256: true, oidc.RS384: true, oidc.RS512: true,
	oidc.ES256: true, oidc.ES384: true, oidc.ES512: true,
	oidc.PS256: true, oidc.PS384: true, oidc.PS512: true,
	oidc.EdDSA: true,
}

var (
	errJWKSUnavailable = errors.New("jwks fetch failed")
	errJWKSThrottled   = errors.New("jwks refreshed too recently")
)

// jwksTransport spaces JWKS fetches: go-oidc refetches on every unknown or
// bad signature, which unauthenticated callers could otherwise drive.
type jwksTransport struct {
	base     http.RoundTripper
	interval time.Duration
	now      func() time.Time

	mu      sync.Mutex
	last    time.Time
	lastErr error
}

func (t *jwksTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.last.IsZero() && t.now().Sub(t.last) < t.interval {
		if t.lastErr != nil {
			return nil, t.lastErr
		}
		return nil, errJWKSThrottled
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err == nil && resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		resp, err = nil, fmt.Errorf("status %s", resp.Status)
	}
	t.last, t.lastErr = t.now(), nil
	if err != nil {
		t.lastErr = fmt.Errorf("%w: %w", errJWKSUnavailable, err)
		return nil, t.lastErr
	}
	return resp, nil
}

type keysUnavailableKey struct{}

// keySet reports fetch failures through the context because go-oidc
// flattens the KeySet error with %v.
type keySet struct{ oidc.KeySet }

func (k keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.KeySet.VerifySignature(ctx, jwt)
	if err != nil && (errors.Is(err, errJWKSUnavailable) || ctx.Err() != nil) {
		if flag, ok := ctx.Value(keysUnavailableKey{}).(*bool); ok {
			*flag = true
		}
	}
	return payload, err
}

// Verify checks raw's signature, issuer, audience, expiry and not-before, and
// returns the identity it carries.
func (v *Verifier) Verify(ctx context.Context, raw string) (Identity, error) {
	iv, err := v.get()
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
