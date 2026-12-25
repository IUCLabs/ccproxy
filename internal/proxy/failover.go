package proxy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SessionHeader carries Claude Code's session id; requests of one session
// stick to one subscription.
const SessionHeader = "X-Claude-Code-Session-Id"

// unifiedPrefix starts the rate-limit headers the upstream sends for
// subscription (OAuth) traffic; a 429 without one is not a subscription limit.
const unifiedPrefix = "anthropic-ratelimit-unified-"

// unifiedReset is the Unix time in seconds at which the unified limit resets.
const unifiedReset = "Anthropic-Ratelimit-Unified-Reset"

// rendezvous orders subs by highest-random-weight hash of key, so every
// replica picks the same subscription for a key and removing one only moves
// the keys that were on it.
func rendezvous(subs []Subscription, key string) []Subscription {
	type scored struct {
		sub Subscription
		w   uint64
	}
	s := make([]scored, len(subs))
	for i, sub := range subs {
		h := sha256.Sum256([]byte(key + "\x00" + sub.Alias))
		s[i] = scored{sub, binary.BigEndian.Uint64(h[:8])}
	}
	slices.SortFunc(s, func(a, b scored) int {
		if c := cmp.Compare(b.w, a.w); c != 0 {
			return c
		}
		return strings.Compare(a.sub.Alias, b.sub.Alias)
	})
	out := make([]Subscription, len(s))
	for i, v := range s {
		out[i] = v.sub
	}
	return out
}

// selectionKey is the request's session id, else the key's client identity.
func selectionKey(h http.Header, p Principal) string {
	if sid := h.Get(SessionHeader); sid != "" {
		return "session\x00" + sid
	}
	return "client\x00" + p.Client
}

// cooldowns tracks, per replica, subscription aliases to skip until a time.
type cooldowns struct {
	now   func() time.Time
	mu    sync.Mutex
	until map[string]time.Time
}

func newCooldowns(now func() time.Time) *cooldowns {
	return &cooldowns{now: now, until: map[string]time.Time{}}
}

// set cools alias for d, keeping a longer cooldown already running.
func (c *cooldowns) set(alias string, d time.Duration) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for a, t := range c.until {
		if !now.Before(t) {
			delete(c.until, a)
		}
	}
	if t := now.Add(d); t.After(c.until[alias]) {
		c.until[alias] = t
	}
}

// pick returns the first of order not cooling down, or when all are, the one
// whose cooldown ends first: the upstream answers better than a guess.
func (c *cooldowns) pick(order []Subscription) Subscription {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	best := 0
	for i, s := range order {
		t := c.until[s.Alias]
		if !now.Before(t) {
			return s
		}
		if t.Before(c.until[order[best].Alias]) {
			best = i
		}
	}
	return order[best]
}

// next returns the first of order after tried that is not cooling down.
func (c *cooldowns) next(order []Subscription, tried string) (Subscription, bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range order {
		if s.Alias != tried && !now.Before(c.until[s.Alias]) {
			return s, true
		}
	}
	return Subscription{}, false
}

// cooldownFor reports whether resp should cool its subscription, and for how
// long. Only a 401 or a 429 carrying unified rate-limit headers counts, so a
// client cannot cool the pool by provoking plain 429s.
func (p *Proxy) cooldownFor(resp *http.Response) (time.Duration, bool) {
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return p.opts.Cooldown, true
	case resp.StatusCode == http.StatusTooManyRequests && hasUnified(resp.Header):
		return p.resetIn(resp.Header), true
	}
	return 0, false
}

func hasUnified(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), unifiedPrefix) {
			return true
		}
	}
	return false
}

// resetIn is the wait until the unified reset, else Retry-After, else the
// default cooldown, capped at MaxCooldown.
func (p *Proxy) resetIn(h http.Header) time.Duration {
	d := time.Duration(0)
	if n, err := strconv.ParseInt(strings.TrimSpace(h.Get(unifiedReset)), 10, 64); err == nil {
		d = time.Unix(n, 0).Sub(p.opts.Now())
	}
	if d <= 0 {
		if n, err := strconv.ParseInt(strings.TrimSpace(h.Get("Retry-After")), 10, 64); err == nil && n > 0 {
			d = time.Duration(min(n, int64(p.opts.MaxCooldown/time.Second)+1)) * time.Second
		}
	}
	if d <= 0 {
		d = p.opts.Cooldown
	}
	return min(d, p.opts.MaxCooldown)
}

// readBody buffers a request body of at most limit bytes so it can be sent
// again. A longer body comes back as rest, which can be sent only once.
func readBody(r *http.Request, limit int64) (buf []byte, rest io.ReadCloser, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return []byte{}, nil, nil
	}
	if r.ContentLength > limit {
		return nil, r.Body, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		return nil, struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}, nil
	}
	return b, nil, nil
}

// trackingWriter records whether anything reached the client, after which a
// request must not be retried.
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackingWriter) WriteHeader(code int) {
	t.wrote = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}

func (t *trackingWriter) Flush() {
	t.wrote = true
	_ = http.NewResponseController(t.ResponseWriter).Flush()
}

func (t *trackingWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }
