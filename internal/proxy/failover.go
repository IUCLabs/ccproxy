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

// unifiedStatus is allowed, allowed_warning or rejected; only rejected means
// the subscription's limit refused the request.
const unifiedStatus = "Anthropic-Ratelimit-Unified-Status"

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
	// cooled holds every alias ever cooled, so its gauge reads 0 once over.
	cooled map[string]bool
}

func newCooldowns(now func() time.Time) *cooldowns {
	return &cooldowns{now: now, until: map[string]time.Time{}, cooled: map[string]bool{}}
}

// remaining returns the cooldown left of every alias ever cooled.
func (c *cooldowns) remaining() map[string]time.Duration {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]time.Duration, len(c.cooled))
	for a := range c.cooled {
		out[a] = max(c.until[a].Sub(now), 0)
	}
	return out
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
	c.cooled[alias] = true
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

// soonest returns the subscription of order not in skip whose cooldown ends
// first.
func (c *cooldowns) soonest(order []Subscription, skip map[string]bool) (Subscription, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var best Subscription
	found := false
	for _, s := range order {
		if !skip[s.Alias] && (!found || c.until[s.Alias].Before(c.until[best.Alias])) {
			best, found = s, true
		}
	}
	return best, found
}

// cooldownFor reports whether resp should cool its subscription, and for how
// long. Only a 401 or a 429 the unified limiter rejected counts, so a client
// cannot cool the pool by provoking plain 429s.
func (p *Proxy) cooldownFor(resp *http.Response) (time.Duration, bool) {
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return p.opts.Cooldown, true
	case resp.StatusCode == http.StatusTooManyRequests && unifiedRejected(resp.Header):
		return p.resetIn(resp.Header), true
	}
	return 0, false
}

// unifiedRejected treats unified headers without a status as a limit, as
// before the status was read, rather than pass a real limit through.
func unifiedRejected(h http.Header) bool {
	if st := h.Get(unifiedStatus); st != "" {
		return strings.EqualFold(strings.TrimSpace(st), "rejected")
	}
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

// budget is the process-wide allowance of bytes buffered for retries.
type budget struct {
	mu   sync.Mutex
	max  int64
	used int64
}

func (b *budget) reserve(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.max-b.used {
		return false
	}
	b.used += n
	return true
}

func (b *budget) release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
}

func (b *budget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// replay is a request body kept so the request can be sent again, holding
// its reservation of the budget until released.
type replay struct {
	buf      []byte
	reserved int64
	budget   *budget
}

// release drops the body and returns its bytes to the budget; it is safe to
// call more than once and on nil.
func (r *replay) release() {
	if r == nil {
		return
	}
	r.buf = nil
	if r.reserved > 0 {
		r.budget.release(r.reserved)
		r.reserved = 0
	}
}

// replayBody sends a buffered body and drops it once the transport closes it.
type replayBody struct {
	mu sync.Mutex
	r  *bytes.Reader
}

func (b *replayBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.r == nil {
		return 0, io.EOF
	}
	return b.r.Read(p)
}

func (b *replayBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.r = nil
	return nil
}

// readChunk bounds each read while buffering, so the budget grows with the
// bytes actually received.
const readChunk = 32 << 10

// readBody buffers a request body of at most limit bytes, reserving from b
// only the bytes received, so it can be sent again. A body over limit, or one
// whose bytes b cannot spare, comes back as rest, which can be sent only once
// and holds the reservation of its buffered prefix until that is consumed or
// closed. A negative limit buffers only empty bodies.
func readBody(r *http.Request, limit int64, b *budget) (rb *replay, rest io.ReadCloser, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return &replay{buf: []byte{}}, nil, nil
	}
	if limit < 0 || r.ContentLength > limit {
		return nil, r.Body, nil
	}
	var buf []byte
	for {
		k := int64(readChunk)
		if left := limit - int64(len(buf)); left < k {
			k = left + 1
		}
		buf = slices.Grow(buf, int(k))
		n, rerr := r.Body.Read(buf[len(buf) : len(buf)+int(k)])
		if rerr != nil && rerr != io.EOF {
			b.release(int64(len(buf)))
			return nil, nil, rerr
		}
		if !b.reserve(int64(n)) {
			return nil, newPrefixBody(buf[:len(buf)+n], int64(len(buf)), b, r.Body), nil
		}
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > limit {
			return nil, newPrefixBody(buf, int64(len(buf)), b, r.Body), nil
		}
		if rerr == io.EOF {
			return &replay{buf: buf, reserved: int64(len(buf)), budget: b}, nil, nil
		}
	}
}

// prefixBody sends a buffered prefix and then the rest of a body that could
// not be buffered whole, holding the prefix's reservation until it is sent.
type prefixBody struct {
	mu     sync.Mutex
	prefix []byte
	res    replay
	body   io.ReadCloser
}

func newPrefixBody(prefix []byte, reserved int64, b *budget, body io.ReadCloser) *prefixBody {
	return &prefixBody{prefix: prefix, res: replay{reserved: reserved, budget: b}, body: body}
}

func (p *prefixBody) Read(buf []byte) (int, error) {
	p.mu.Lock()
	if len(p.prefix) > 0 {
		n := copy(buf, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
			p.res.release()
		}
		p.mu.Unlock()
		return n, nil
	}
	p.mu.Unlock()
	return p.body.Read(buf)
}

func (p *prefixBody) Close() error {
	p.mu.Lock()
	p.prefix = nil
	p.res.release()
	p.mu.Unlock()
	return p.body.Close()
}

// trackingWriter records whether anything reached the client, after which a
// request must not be retried.
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
	// status is the final status sent, 0 until one is.
	status int
	// first is when the first body byte was written.
	first time.Time
}

func (t *trackingWriter) WriteHeader(code int) {
	t.wrote = true
	if t.status == 0 && code >= 200 {
		t.status = code
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.wrote = true
	if t.status == 0 {
		t.status = http.StatusOK
	}
	if t.first.IsZero() && len(b) > 0 {
		t.first = time.Now()
	}
	return t.ResponseWriter.Write(b)
}

func (t *trackingWriter) Flush() {
	t.wrote = true
	_ = http.NewResponseController(t.ResponseWriter).Flush()
}

func (t *trackingWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }
