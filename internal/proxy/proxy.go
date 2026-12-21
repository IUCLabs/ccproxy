// Package proxy forwards authenticated Anthropic API requests upstream,
// replacing the caller's virtual key with a subscription's OAuth token.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// ResponseHeaderTimeout is how long the upstream has to send response headers.
// It matches the 10-minute header wait of Claude Code (API_TIMEOUT_MS) and the
// Anthropic SDKs, since a non-streaming reply only sends headers once generated.
const ResponseHeaderTimeout = 10 * time.Minute

// OAuthBeta is the anthropic-beta flag that lets the upstream accept an OAuth
// token as a bearer credential.
const OAuthBeta = "oauth-2025-04-20"

// ErrInvalidKey reports that a virtual key is unknown, expired or revoked.
var ErrInvalidKey = errors.New("invalid key")

// Principal is what an accepted virtual key grants.
type Principal struct {
	Subscription string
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

// Proxy is an http.Handler that authenticates a request and forwards it
// upstream. Routing is left to the caller.
type Proxy struct {
	auth   Authenticator
	tokens TokenSource
	log    *slog.Logger
	rp     *httputil.ReverseProxy
}

type tokenCtxKey struct{}

// New returns a Proxy that forwards to upstream, an http or https base URL.
func New(upstream string, auth Authenticator, tokens TokenSource, log *slog.Logger) (*Proxy, error) {
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream url: %w", err)
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, fmt.Errorf("upstream url %q: want http(s)://host", upstream)
	}
	p := &Proxy{auth: auth, tokens: tokens, log: log}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			rewriteHeaders(pr.Out.Header, pr.In.Context().Value(tokenCtxKey{}).(string))
		},
		Transport:     newTransport(ResponseHeaderTimeout),
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ErrorHandler:  p.upstreamError,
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
		writeError(w, http.StatusServiceUnavailable, "api_error", "key check unavailable")
		return
	}
	token, err := p.tokens.Token(r.Context(), principal.Subscription)
	if err != nil {
		p.log.Error("subscription token unavailable", "path", r.URL.Path, "err", err)
		writeError(w, http.StatusServiceUnavailable, "api_error", "subscription unavailable")
		return
	}
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenCtxKey{}, token)))
}

func (p *Proxy) reject(w http.ResponseWriter, r *http.Request, reason string) {
	p.log.Info("request rejected", "path", r.URL.Path, "reason", reason)
	writeError(w, http.StatusUnauthorized, "authentication_error", "invalid API key")
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		p.log.Info("client cancelled", "path", r.URL.Path)
		return
	}
	p.log.Warn("upstream request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusBadGateway, "api_error", "upstream unavailable")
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

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}
