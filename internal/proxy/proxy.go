// Package proxy forwards authenticated Anthropic API requests upstream,
// replacing the caller's virtual key with a subscription's OAuth token.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// ResponseHeaderTimeout matches Claude Code's default API_TIMEOUT_MS (10 minutes), its per-attempt wait for response headers.
const ResponseHeaderTimeout = 10 * time.Minute

// OAuthBeta is the anthropic-beta flag that lets the upstream accept an OAuth
// token as a bearer credential.
const OAuthBeta = "oauth-2025-04-20"

// ErrInvalidKey reports that a virtual key is unknown, expired or revoked.
var ErrInvalidKey = errors.New("invalid key")

// Defaults for Options.
const (
	DefaultCooldown      = time.Minute
	DefaultMaxCooldown   = time.Hour
	DefaultMaxReplayBody = 16 << 20
)

// errRetry tells the error handler that the attempt is to be repeated on
// another subscription, so it writes nothing.
var errRetry = errors.New("retry on another subscription")

// Subscription is one subscription a key may use. Name may be an email and
// keys its Vault secret; only Alias is logged.
type Subscription struct {
	Alias string
	Name  string
}

// LogValue logs the alias only.
func (s Subscription) LogValue() slog.Value { return slog.StringValue(s.Alias) }

// Principal is what an accepted virtual key grants. Callers must not modify
// Subscriptions, which may be shared.
type Principal struct {
	// Subscriptions are the role's enabled subscriptions, in role order.
	Subscriptions []Subscription
	// Client identifies the key's holder; requests without a session id stick
	// to a subscription by it.
	Client string
}

// Authenticator resolves a virtual key to a Principal, returning ErrInvalidKey
// when the key must be rejected.
type Authenticator interface {
	Authenticate(ctx context.Context, key string) (Principal, error)
}

// TokenSource returns the upstream OAuth token of a subscription.
type TokenSource interface {
	Token(ctx context.Context, subscription string) (string, error)
}

// TokenInvalidator is implemented by a TokenSource that caches tokens; the
// proxy drops a subscription's token when the upstream rejects it, so a
// rotated one is read at once.
type TokenInvalidator interface {
	Invalidate(subscription string)
}

// Options tune failover. Zero fields take the defaults.
type Options struct {
	// Cooldown is how long a subscription is skipped after a 401, or a 429
	// without a usable reset time.
	Cooldown time.Duration
	// MaxCooldown caps any cooldown.
	MaxCooldown time.Duration
	// MaxReplayBody is the largest request body buffered so the request can
	// be retried on another subscription; larger ones are never retried, and
	// a negative value retries only requests without a body.
	MaxReplayBody int64
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Proxy is an http.Handler that authenticates a request and forwards it
// upstream. Routing is left to the caller.
type Proxy struct {
	auth   Authenticator
	tokens TokenSource
	log    *slog.Logger
	rp     *httputil.ReverseProxy
	opts   Options
	cool   *cooldowns
}

type attemptCtxKey struct{}

// attempt is one forwarding of a request to one subscription.
type attempt struct {
	sub       Subscription
	token     string
	order     []Subscription
	retryable bool
	w         *trackingWriter
	// next is set when the request is to be repeated on that subscription.
	next *Subscription
}

// New returns a Proxy that forwards to upstream, an http or https base URL.
func New(upstream string, auth Authenticator, tokens TokenSource, log *slog.Logger, opts Options) (*Proxy, error) {
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream url: %w", err)
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, fmt.Errorf("upstream url %q: want http(s)://host", upstream)
	}
	if opts.Cooldown <= 0 {
		opts.Cooldown = DefaultCooldown
	}
	if opts.MaxCooldown <= 0 {
		opts.MaxCooldown = DefaultMaxCooldown
	}
	if opts.MaxReplayBody == 0 {
		opts.MaxReplayBody = DefaultMaxReplayBody
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	p := &Proxy{auth: auth, tokens: tokens, log: log, opts: opts, cool: newCooldowns(opts.Now)}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			rewriteHeaders(pr.Out.Header, pr.In.Context().Value(attemptCtxKey{}).(*attempt).token)
		},
		ModifyResponse: p.inspect,
		Transport:      newTransport(ResponseHeaderTimeout),
		FlushInterval:  -1,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ErrorHandler:   p.upstreamError,
	}
	return p, nil
}

// newTransport bounds connection setup and the wait for response headers but
// never the body, so long streams are not cut.
func newTransport(headerTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := clientKey(r.Header)
	if key == "" {
		p.reject(w, r, "missing")
		return
	}
	principal, err := p.auth.Authenticate(r.Context(), key)
	if errors.Is(err, ErrInvalidKey) {
		p.reject(w, r, "invalid")
		return
	}
	if err != nil {
		p.log.Error("key check failed", "path", r.URL.Path, "err", err)
		WriteError(w, http.StatusServiceUnavailable, "api_error", "key check unavailable")
		return
	}
	if len(principal.Subscriptions) == 0 {
		WriteError(w, http.StatusServiceUnavailable, "api_error", "subscription unavailable")
		return
	}
	body, rest, err := readBody(r, p.opts.MaxReplayBody)
	if err != nil {
		if r.Context().Err() == nil {
			p.log.Info("reading request body failed", "path", r.URL.Path, "err", err)
			WriteError(w, http.StatusBadRequest, "invalid_request_error", "could not read request body")
		}
		return
	}
	order := rendezvous(principal.Subscriptions, selectionKey(r.Header, principal))
	tw := &trackingWriter{ResponseWriter: w}
	sub := p.cool.pick(order)
	for first := true; ; first = false {
		token, err := p.tokens.Token(r.Context(), sub.Name)
		if err != nil {
			p.log.Error("subscription token unavailable", "path", r.URL.Path, "subscription", sub, "err", err)
			WriteError(w, http.StatusServiceUnavailable, "api_error", "subscription unavailable")
			return
		}
		a := &attempt{sub: sub, token: token, order: order, retryable: first && rest == nil, w: tw}
		req := r.WithContext(context.WithValue(r.Context(), attemptCtxKey{}, a))
		switch {
		case rest != nil:
			req.Body = rest
		case len(body) == 0:
			req.Body, req.ContentLength = http.NoBody, 0
		default:
			req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		p.rp.ServeHTTP(tw, req)
		if a.next == nil {
			return
		}
		p.log.Info("retrying on another subscription", "path", r.URL.Path, "from", sub, "to", *a.next)
		sub = *a.next
	}
}

// inspect cools the attempt's subscription on a 401 or a unified-limit 429
// and, while nothing has reached the client, has the request retried once on
// the next subscription that is not cooling down.
func (p *Proxy) inspect(resp *http.Response) error {
	a := resp.Request.Context().Value(attemptCtxKey{}).(*attempt)
	d, ok := p.cooldownFor(resp)
	if !ok {
		return nil
	}
	p.cool.set(a.sub.Alias, d)
	if resp.StatusCode == http.StatusUnauthorized {
		if inv, ok := p.tokens.(TokenInvalidator); ok {
			inv.Invalidate(a.sub.Name)
		}
	}
	p.log.Warn("subscription cooling down", "subscription", a.sub, "status", resp.StatusCode, "cooldown", d)
	if !a.retryable || a.w.wrote {
		return nil
	}
	if next, ok := p.cool.next(a.order, a.sub.Alias); ok {
		a.next = &next
		return errRetry
	}
	return nil
}

func (p *Proxy) reject(w http.ResponseWriter, r *http.Request, reason string) {
	p.log.Info("request rejected", "path", r.URL.Path, "reason", reason)
	WriteError(w, http.StatusUnauthorized, "authentication_error", "invalid API key")
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errRetry) {
		return
	}
	if r.Context().Err() != nil {
		p.log.Info("client cancelled", "path", r.URL.Path)
		return
	}
	p.log.Warn("upstream request failed", "path", r.URL.Path, "err", err)
	WriteError(w, http.StatusBadGateway, "api_error", "upstream unavailable")
}

// clientKey returns the virtual key from x-api-key or a Bearer Authorization.
func clientKey(h http.Header) string {
	if k := strings.TrimSpace(h.Get("X-Api-Key")); k != "" {
		return k
	}
	scheme, cred, ok := strings.Cut(h.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(cred)
}

func rewriteHeaders(h http.Header, token string) {
	h.Del("X-Api-Key")
	h.Set("Authorization", "Bearer "+token)
	h.Set("Anthropic-Beta", mergeBeta(h.Values("Anthropic-Beta")))
}

// mergeBeta keeps the client's beta flags in order, deduplicated, and appends
// OAuthBeta when missing.
func mergeBeta(values []string) string {
	seen := map[string]bool{}
	var flags []string
	for _, v := range values {
		for f := range strings.SplitSeq(v, ",") {
			if f = strings.TrimSpace(f); f != "" && !seen[f] {
				seen[f] = true
				flags = append(flags, f)
			}
		}
	}
	if !seen[OAuthBeta] {
		flags = append(flags, OAuthBeta)
	}
	return strings.Join(flags, ",")
}

// WriteError writes an error body in the Anthropic API's shape.
func WriteError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}
