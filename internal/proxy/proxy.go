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

	"github.com/IUCLabs/ccproxy/internal/metrics"
)

// ResponseHeaderTimeout matches Claude Code's default API_TIMEOUT_MS (10 minutes), its per-attempt wait for response headers.
const ResponseHeaderTimeout = 10 * time.Minute

// OAuthBeta is the anthropic-beta flag that lets the upstream accept an OAuth
// token as a bearer credential.
const OAuthBeta = "oauth-2025-04-20"

// ErrInvalidKey reports that a virtual key is unknown, expired or revoked.
var ErrInvalidKey = errors.New("invalid key")

// ErrNoSubscription reports a valid key whose role names no enabled
// subscription.
var ErrNoSubscription = errors.New("key's role has no enabled subscription")

// Defaults for Options.
const (
	DefaultCooldown      = time.Minute
	DefaultMaxCooldown   = time.Hour
	DefaultMaxReplayBody = 16 << 20
	DefaultReplayBudget  = 64 << 20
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
	// Role is the key's role and ClientName its holder's service account or
	// entity, for metrics.
	Role       string
	ClientName string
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
// rotated one is read at once. rejected is the token the upstream refused.
type TokenInvalidator interface {
	Invalidate(subscription, rejected string)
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
	// ReplayBudget caps the bytes buffered for retries across all requests; a
	// request that cannot reserve its body's bytes is streamed and never retried.
	ReplayBudget int64
	// Now replaces time.Now in tests.
	Now func() time.Time
	// Metrics, if set, records requests, usage and rate limits.
	Metrics *metrics.Metrics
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
	budget *budget
}

type attemptCtxKey struct{}

// attempt is one forwarding of a request to one subscription.
type attempt struct {
	sub       Subscription
	token     string
	order     []Subscription
	retryable bool
	w         *trackingWriter
	replay    *replay
	obs       *observation
	// next and nextToken are set when the request is to be repeated on that subscription.
	next      *Subscription
	nextToken string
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
	if opts.ReplayBudget <= 0 {
		opts.ReplayBudget = DefaultReplayBudget
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	p := &Proxy{auth: auth, tokens: tokens, log: log, opts: opts, cool: newCooldowns(opts.Now), budget: &budget{max: opts.ReplayBudget}}
	opts.Metrics.SetCooldownSource(p.cool.remaining)
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			a := pr.In.Context().Value(attemptCtxKey{}).(*attempt)
			rewriteHeaders(pr.Out.Header, a.token)
			if a.replay != nil {
				pr.Out.Header.Del("Expect")
			}
			if a.obs.metered {
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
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
	start := time.Now()
	key := clientKey(r.Header)
	if key == "" {
		p.reject(w, r, "missing", metrics.RejectMissing)
		return
	}
	principal, err := p.auth.Authenticate(r.Context(), key)
	if errors.Is(err, ErrInvalidKey) {
		p.reject(w, r, "invalid", metrics.RejectInvalid)
		return
	}
	if err != nil && r.Context().Err() != nil {
		p.log.Info("client cancelled", "path", r.URL.Path)
		return
	}
	if err != nil || len(principal.Subscriptions) == 0 {
		reason := metrics.RejectUnavailable
		if err == nil || errors.Is(err, ErrNoSubscription) {
			reason = metrics.RejectNoSubscription
		}
		p.opts.Metrics.AuthRejected(reason)
		if err != nil {
			p.log.Error("key check failed", "path", r.URL.Path, "err", err)
			WriteError(w, http.StatusServiceUnavailable, "api_error", "key check unavailable")
			return
		}
		WriteError(w, http.StatusServiceUnavailable, "api_error", "subscription unavailable")
		return
	}
	tw := &trackingWriter{ResponseWriter: w}
	o := &observation{principal: principal, metered: p.opts.Metrics != nil && r.URL.Path == meteredPath}
	defer p.observe(r, tw, o, start)
	order := rendezvous(principal.Subscriptions, selectionKey(r.Header, principal))
	var rb *replay
	var rest io.ReadCloser
	if len(order) > 1 {
		rb, rest, err = readBody(r, p.opts.MaxReplayBody, p.budget)
		if err != nil {
			if r.Context().Err() == nil {
				p.log.Info("reading request body failed", "path", r.URL.Path, "err", err)
				WriteError(tw, http.StatusBadRequest, "invalid_request_error", "could not read request body")
			}
			return
		}
		defer rb.release()
		if rest != nil {
			defer func() { _ = rest.Close() }()
		}
	}
	if p.opts.Metrics != nil {
		switch {
		case rb != nil:
			o.requestModel = requestModel(rb.buf[:min(len(rb.buf), modelPrefix)])
		case rest != nil:
			o.capture = &prefixCapture{ReadCloser: rest}
			rest = o.capture
		case r.Body != nil && r.Body != http.NoBody:
			o.capture = &prefixCapture{ReadCloser: r.Body}
			r.Body = o.capture
		}
	}
	sub, token, ok := p.token(r.Context(), order, p.cool.pick(order), true, true)
	if !ok {
		if r.Context().Err() != nil {
			p.log.Info("client cancelled", "path", r.URL.Path)
			return
		}
		p.log.Error("no subscription token available", "path", r.URL.Path)
		o.class = metrics.ClassUnavailable
		WriteError(tw, http.StatusServiceUnavailable, "api_error", "subscription unavailable")
		return
	}
	// Otherwise writing the response headers closes the request body under the
	// transport still forwarding it, which then drops the upstream connection.
	_ = http.NewResponseController(w).EnableFullDuplex()
	for first := true; ; first = false {
		a := &attempt{sub: sub, token: token, order: order, retryable: first && rb != nil, w: tw, replay: rb, obs: o}
		req := r.WithContext(context.WithValue(r.Context(), attemptCtxKey{}, a))
		switch {
		case rest != nil:
			req.Body = rest
		case rb == nil:
		case len(rb.buf) == 0:
			req.Body, req.ContentLength = http.NoBody, 0
		default:
			req.Body, req.ContentLength = &replayBody{r: bytes.NewReader(rb.buf)}, int64(len(rb.buf))
		}
		o.subscription = sub.Alias
		// ReverseProxy panics with http.ErrAbortHandler when a stream is cut, so
		// what the request's metrics need is kept in o for the deferred observe.
		p.rp.ServeHTTP(tw, req)
		if a.next == nil {
			return
		}
		p.log.Info("retrying on another subscription", "path", r.URL.Path, "from", sub, "to", *a.next)
		sub, token = *a.next, a.nextToken
	}
}

// observation is what a request's metrics need beyond the response writer.
type observation struct {
	principal    Principal
	subscription string
	requestModel string
	capture      *prefixCapture
	meter        *meter
	// metered is set when the response's usage is to be read.
	metered bool
	// class, if set, overrides the class derived from the status.
	class string
}

func (p *Proxy) observe(r *http.Request, tw *trackingWriter, o *observation, start time.Time) {
	m := p.opts.Metrics
	if m == nil {
		return
	}
	var u usage
	if o.meter != nil {
		u = o.meter.sink.result()
		if o.meter.sse {
			m.StreamEnded()
		}
	}
	model := u.model
	if model == "" {
		if o.capture != nil {
			model = requestModel(o.capture.prefix())
		}
		if model == "" {
			model = o.requestModel
		}
		model = m.KnownModel(model)
	}
	class := o.class
	switch {
	case class != "":
	case u.errored:
		class = metrics.ClassUpstreamError
	case tw.status != 0 && o.meter != nil && !o.meter.eof:
		// A stream that stopped without an upstream read error ended on a
		// failed write to the client.
		class = metrics.ClassCancelled
		if o.meter.err != nil && !errors.Is(o.meter.err, context.Canceled) && r.Context().Err() == nil {
			class = metrics.ClassUpstreamError
		}
	default:
		class = metrics.Class(tw.status)
	}
	var ttfb time.Duration
	if !tw.first.IsZero() {
		ttfb = tw.first.Sub(start)
	}
	role := o.principal.Role
	if u.seen {
		m.AddTokens(role, o.subscription, model, o.principal.ClientName, u.u)
	}
	m.ObserveRequest(metrics.Request{
		Role: role, Subscription: o.subscription, Model: model,
		Status: tw.status, Class: class, Duration: time.Since(start), TTFB: ttfb,
	})
}

// token returns the token of sub or, when that read fails, of the next
// subscription in order not cooling down, cooling each one that fails. With
// fallback, when none is left it tries the untried one whose cooldown ends
// first.
func (p *Proxy) token(ctx context.Context, order []Subscription, sub Subscription, ok, fallback bool) (Subscription, string, bool) {
	tried := map[string]bool{}
	for range order {
		if !ok {
			break
		}
		tok, err := p.tokens.Token(ctx, sub.Name)
		if err == nil {
			return sub, tok, true
		}
		if ctx.Err() != nil {
			break
		}
		p.log.Warn("subscription token unavailable", "subscription", sub, "cooldown", p.opts.Cooldown, "err", err)
		p.cool.set(sub.Alias, p.opts.Cooldown)
		tried[sub.Alias] = true
		sub, ok = p.cool.next(order, sub.Alias)
		if !ok && fallback {
			sub, ok = p.cool.soonest(order, tried)
		}
	}
	return Subscription{}, "", false
}

// inspect cools the attempt's subscription on a 401 or a unified-limit 429
// and, while nothing has reached the client, has the request retried once on
// the next subscription that is not cooling down and can supply a token.
func (p *Proxy) inspect(resp *http.Response) error {
	a := resp.Request.Context().Value(attemptCtxKey{}).(*attempt)
	p.opts.Metrics.RateLimit(a.sub.Alias, resp.Header)
	if p.retry(resp, a) {
		return errRetry
	}
	a.replay.release()
	if p.opts.Metrics != nil {
		if a.obs.meter = newMeter(resp, a.obs.metered); a.obs.meter != nil && a.obs.meter.sse {
			p.opts.Metrics.StreamStarted()
		}
	}
	return nil
}

func (p *Proxy) retry(resp *http.Response, a *attempt) bool {
	d, ok := p.cooldownFor(resp)
	if !ok {
		return false
	}
	p.cool.set(a.sub.Alias, d)
	if resp.StatusCode == http.StatusUnauthorized {
		if inv, ok := p.tokens.(TokenInvalidator); ok {
			inv.Invalidate(a.sub.Name, a.token)
		}
	}
	p.log.Warn("subscription cooling down", "subscription", a.sub, "status", resp.StatusCode, "cooldown", d)
	if !a.retryable || a.w.wrote {
		return false
	}
	next, ok := p.cool.next(a.order, a.sub.Alias)
	next, tok, ok := p.token(resp.Request.Context(), a.order, next, ok, false)
	if !ok {
		return false
	}
	a.next, a.nextToken = &next, tok
	return true
}

func (p *Proxy) reject(w http.ResponseWriter, r *http.Request, reason, metric string) {
	p.opts.Metrics.AuthRejected(metric)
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
