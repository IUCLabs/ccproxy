package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

const (
	otherName = "other@example.com"
	otherTok  = "sk-ant-oat01-other-token"
	thirdName = "third@example.com"
	thirdTok  = "sk-ant-oat01-third-token"
)

var (
	subA = Subscription{Alias: "sub-a", Name: subName}
	subB = Subscription{Alias: "sub-b", Name: otherName}
	subC = Subscription{Alias: "sub-c", Name: thirdName}
)

type poolAuth struct{ subs []Subscription }

func (a poolAuth) Authenticate(_ context.Context, key string) (Principal, error) {
	if key != goodKey {
		return Principal{}, ErrInvalidKey
	}
	return Principal{Subscriptions: a.subs, Client: "ent-1\x00laptop"}, nil
}

// poolTokens serves one token per subscription, failing for those in fail,
// and records invalidations.
type poolTokens struct {
	mu          sync.Mutex
	invalidated []string
	rejected    []string
	fail        map[string]bool
	reads       []string
}

func (p *poolTokens) Token(_ context.Context, sub string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads = append(p.reads, sub)
	if p.fail[sub] {
		return "", fmt.Errorf("vault unavailable")
	}
	switch sub {
	case subName:
		return upstreamTok, nil
	case otherName:
		return otherTok, nil
	case thirdName:
		return thirdTok, nil
	}
	return "", fmt.Errorf("unknown subscription")
}

func (p *poolTokens) Invalidate(sub, rejected string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.invalidated = append(p.invalidated, sub)
	p.rejected = append(p.rejected, rejected)
}

func (p *poolTokens) failing(subs ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = map[string]bool{}
	for _, s := range subs {
		p.fail[s] = true
	}
}

func (p *poolTokens) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.invalidated)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type upstreamHit struct {
	token, body string
}

type pool struct {
	p      *Proxy
	url    string
	tokens *poolTokens
	clock  *fakeClock
	logs   *syncBuffer
	mu     sync.Mutex
	hits   []upstreamHit
}

func (pl *pool) seen() []upstreamHit {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	return slices.Clone(pl.hits)
}

// tokenOf maps a subscription to the bearer token upstream sees for it.
func tokenOf(s Subscription) string {
	switch s {
	case subA:
		return upstreamTok
	case subC:
		return thirdTok
	}
	return otherTok
}

// newPool proxies to an upstream that answers with respond, given the
// subscription's bearer token.
func newPool(t *testing.T, opts Options, respond func(w http.ResponseWriter, token string)) *pool {
	t.Helper()
	return newPoolOf(t, []Subscription{subA, subB}, opts, respond)
}

func newPoolOf(t *testing.T, subs []Subscription, opts Options, respond func(w http.ResponseWriter, token string)) *pool {
	t.Helper()
	pl := &pool{tokens: &poolTokens{}, clock: &fakeClock{now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}, logs: &syncBuffer{}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		pl.mu.Lock()
		pl.hits = append(pl.hits, upstreamHit{tok, string(b)})
		pl.mu.Unlock()
		respond(w, tok)
	}))
	t.Cleanup(up.Close)
	opts.Now = pl.clock.Now
	p, err := New(up.URL, poolAuth{subs: subs}, pl.tokens, slog.New(slog.NewJSONHandler(pl.logs, &slog.HandlerOptions{Level: slog.LevelDebug})), opts)
	if err != nil {
		t.Fatal(err)
	}
	pl.p = p
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	pl.url = srv.URL
	return pl
}

const session = "session-1"

// order is the rendezvous order the pool's requests use.
func order() []Subscription {
	return rendezvous([]Subscription{subA, subB}, selectionKey(http.Header{SessionHeader: {session}}, Principal{}))
}

func (pl *pool) post(t *testing.T, body string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, pl.url+"/v1/messages", strings.NewReader(body))
	req.Header.Set("X-Api-Key", goodKey)
	req.Header.Set(SessionHeader, session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func (pl *pool) cooling(alias string) time.Duration {
	pl.p.cool.mu.Lock()
	defer pl.p.cool.mu.Unlock()
	return pl.p.cool.until[alias].Sub(pl.clock.Now())
}

func unifiedLimit(w http.ResponseWriter, reset time.Time) {
	w.Header().Set("Anthropic-Ratelimit-Unified-Status", "rejected")
	w.Header().Set("Anthropic-Ratelimit-Unified-Reset", strconv.FormatInt(reset.Unix(), 10))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"limited"}}`)
}

func TestRendezvousStable(t *testing.T) {
	subs := []Subscription{{Alias: "a"}, {Alias: "b"}, {Alias: "c"}, {Alias: "d"}}
	for i := range 200 {
		key := fmt.Sprintf("session\x00%d", i)
		got := rendezvous(subs, key)
		if !slices.Equal(got, rendezvous(subs, key)) {
			t.Fatalf("key %d: order changed between calls", i)
		}
		reversed := slices.Clone(subs)
		slices.Reverse(reversed)
		if !slices.Equal(got, rendezvous(reversed, key)) {
			t.Fatalf("key %d: order depends on the role's order", i)
		}
		// dropping any subscription but the top one keeps the top one, so
		// disabling one moves only the sessions that were on it
		for _, drop := range got[1:] {
			rest := slices.DeleteFunc(slices.Clone(subs), func(s Subscription) bool { return s == drop })
			if top := rendezvous(rest, key)[0]; top != got[0] {
				t.Fatalf("key %d: dropping %s moved top from %s to %s", i, drop.Alias, got[0].Alias, top.Alias)
			}
		}
	}
}

func TestRendezvousDistribution(t *testing.T) {
	subs := []Subscription{{Alias: "a"}, {Alias: "b"}, {Alias: "c"}}
	const n = 3000
	count := map[string]int{}
	for i := range n {
		count[rendezvous(subs, fmt.Sprintf("session\x00%d", i))[0].Alias]++
	}
	for _, s := range subs {
		if c := count[s.Alias]; c < n/3*8/10 || c > n/3*12/10 {
			t.Errorf("%s got %d of %d keys, want about a third: %v", s.Alias, c, n, count)
		}
	}
}

func TestSelectionKey(t *testing.T) {
	p := Principal{Client: "ent-1\x00laptop"}
	if a, b := selectionKey(http.Header{SessionHeader: {"s1"}}, p), selectionKey(http.Header{SessionHeader: {"s1"}}, Principal{Client: "other"}); a != b {
		t.Error("a session id must pick the same subscription whichever key sends it")
	}
	if selectionKey(http.Header{}, p) == selectionKey(http.Header{}, Principal{Client: "ent-2\x00laptop"}) {
		t.Error("without a session id, different clients must get different selection keys")
	}
	if selectionKey(http.Header{SessionHeader: {"ent-1\x00laptop"}}, Principal{}) == selectionKey(http.Header{}, p) {
		t.Error("a session id must not collide with a client identity")
	}
}

func TestStickyToRendezvousFirst(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "{}") })
	for range 3 {
		if code, _, _ := pl.post(t, "{}"); code != http.StatusOK {
			t.Fatalf("status = %d", code)
		}
	}
	for _, h := range pl.seen() {
		if h.token != tokenOf(order()[0]) {
			t.Errorf("request went to %q, want the rendezvous first every time", h.token)
		}
	}
}

func TestSkipsCooledDownSubscription(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "{}") })
	first, second := order()[0], order()[1]
	pl.p.cool.set(first.Alias, time.Minute)
	pl.post(t, "{}")
	pl.clock.advance(time.Minute)
	pl.post(t, "{}")
	got := pl.seen()
	if len(got) != 2 || got[0].token != tokenOf(second) || got[1].token != tokenOf(first) {
		t.Errorf("hits = %+v; want the second subscription while the first cools, then the first again", got)
	}
}

func TestAllCooledUsesSoonestEnding(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "{}") })
	first, second := order()[0], order()[1]
	pl.p.cool.set(first.Alias, time.Hour)
	pl.p.cool.set(second.Alias, time.Minute)
	pl.post(t, "{}")
	if got := pl.seen(); len(got) != 1 || got[0].token != tokenOf(second) {
		t.Errorf("hits = %+v; want the subscription whose cooldown ends first", got)
	}
}

func TestAllCooledTokenFailureFallsBackToCooling(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, `{"ok":true}`) })
	first, second := order()[0], order()[1]
	pl.p.cool.set(first.Alias, time.Hour)
	pl.p.cool.set(second.Alias, time.Minute)
	pl.tokens.failing(second.Name)
	code, _, body := pl.post(t, "{}")
	if code != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("client got %d %q, want the other cooling subscription's answer", code, body)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].token != tokenOf(first) {
		t.Errorf("hits = %+v, want one on the subscription whose token could be read", hits)
	}
}

func TestTokenFailureFallsBackToNextSoonestEnding(t *testing.T) {
	subs := []Subscription{subA, subB, subC}
	o := rendezvous(subs, selectionKey(http.Header{SessionHeader: {session}}, Principal{}))
	pl := newPoolOf(t, subs, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, `{"ok":true}`) })
	pl.p.cool.set(o[0].Alias, time.Hour)
	pl.p.cool.set(o[1].Alias, time.Minute)
	pl.p.cool.set(o[2].Alias, 10*time.Minute)
	pl.tokens.failing(o[1].Name)
	if code, _, body := pl.post(t, "{}"); code != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("client got %d %q, want a cooling subscription's answer", code, body)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].token != tokenOf(o[2]) {
		t.Errorf("hits = %+v, want one on the untried subscription whose cooldown ends next, not the first untried in order", hits)
	}
}

func TestUnauthorizedCoolsInvalidatesAndRetries(t *testing.T) {
	first := order()[0]
	pl := newPool(t, Options{Cooldown: 2 * time.Minute}, func(w http.ResponseWriter, tok string) {
		if tok == tokenOf(first) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"bad token"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	const body = `{"model":"m","messages":[]}`
	code, _, got := pl.post(t, body)
	if code != http.StatusOK || got != `{"ok":true}` {
		t.Fatalf("client got %d %q; want the retry's 200 and nothing of the 401", code, got)
	}
	hits := pl.seen()
	if len(hits) != 2 || hits[0].token != tokenOf(first) || hits[1].token != tokenOf(order()[1]) {
		t.Fatalf("hits = %+v; want the first subscription, then the next", hits)
	}
	if hits[1].body != body {
		t.Errorf("retried body = %q, want %q", hits[1].body, body)
	}
	if d := pl.cooling(first.Alias); d != 2*time.Minute {
		t.Errorf("cooldown = %v, want the configured 2m", d)
	}
	if inv := pl.tokens.calls(); !slices.Equal(inv, []string{first.Name}) {
		t.Errorf("invalidated = %q, want the rejected subscription's token only", inv)
	}
	if rej := pl.tokens.rejected; len(rej) != 1 || rej[0] != tokenOf(first) {
		t.Error("Invalidate was not given the token the upstream rejected")
	}
	pl.logs.assertNoSecrets(t)
	if !strings.Contains(pl.logs.String(), first.Alias) {
		t.Errorf("logs do not name the cooled subscription by alias: %s", pl.logs.String())
	}
}

func TestUnifiedRateLimitCoolsAndRetries(t *testing.T) {
	first := order()[0]
	var pl *pool
	pl = newPool(t, Options{}, func(w http.ResponseWriter, tok string) {
		if tok == tokenOf(first) {
			unifiedLimit(w, pl.clock.Now().Add(17*time.Minute))
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	code, _, _ := pl.post(t, "{}")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want the retry's 200", code)
	}
	if n := len(pl.seen()); n != 2 {
		t.Errorf("upstream hits = %d, want 2", n)
	}
	if d := pl.cooling(first.Alias); d != 17*time.Minute {
		t.Errorf("cooldown = %v, want 17m from the reset header", d)
	}
	if inv := pl.tokens.calls(); len(inv) != 0 {
		t.Errorf("a rate limit invalidated tokens %q", inv)
	}
	pl.logs.assertNoSecrets(t)
}

func TestPlainRateLimitPassesThrough(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Anthropic-Ratelimit-Requests-Remaining", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)
	})
	code, h, body := pl.post(t, "{}")
	if code != http.StatusTooManyRequests || h.Get("Retry-After") != "30" || !strings.Contains(body, "slow down") {
		t.Errorf("client got %d %v %q; want the upstream 429 unchanged", code, h, body)
	}
	if n := len(pl.seen()); n != 1 {
		t.Errorf("upstream hits = %d, want 1: no retry", n)
	}
	for _, s := range []Subscription{subA, subB} {
		if d := pl.cooling(s.Alias); d > 0 {
			t.Errorf("%s cooling for %v; a 429 without unified headers must not cool", s.Alias, d)
		}
	}
}

func TestRetriesOnlyOnce(t *testing.T) {
	pl := newPoolOf(t, []Subscription{subA, subB, subC}, Options{}, func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"bad"}}`)
	})
	code, _, body := pl.post(t, "{}")
	if code != http.StatusUnauthorized || !strings.Contains(body, "authentication_error") {
		t.Errorf("client got %d %q, want the second 401 passed through", code, body)
	}
	if n := len(pl.seen()); n != 2 {
		t.Errorf("upstream hits = %d, want 2", n)
	}
	if inv := pl.tokens.calls(); len(inv) != 2 {
		t.Errorf("invalidated %d tokens, want the two tried", len(inv))
	}
}

func TestNoRetryForBodyOverBound(t *testing.T) {
	pl := newPool(t, Options{MaxReplayBody: 8}, func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	body := strings.Repeat("x", 100)
	code, _, _ := pl.post(t, body)
	if code != http.StatusUnauthorized {
		t.Errorf("status = %d, want the 401 passed through", code)
	}
	hits := pl.seen()
	if len(hits) != 1 || hits[0].body != body {
		t.Errorf("hits = %d; want 1 carrying the whole body", len(hits))
	}
	if d := pl.cooling(order()[0].Alias); d <= 0 {
		t.Error("subscription not cooled although the request was not retried")
	}
}

func TestNoRetryWithoutReplayBuffer(t *testing.T) {
	pl := newPool(t, Options{MaxReplayBody: -1}, func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	if code, _, _ := pl.post(t, "{}"); code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", code)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].body != "{}" {
		t.Errorf("hits = %+v; want one carrying the body", hits)
	}
}

func TestNoRetryAfterBytesReachClient(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		final  func(w http.ResponseWriter, pl *pool)
	}{
		{"401", http.StatusUnauthorized, func(w http.ResponseWriter, _ *pool) { w.WriteHeader(http.StatusUnauthorized) }},
		{"unified 429", http.StatusTooManyRequests, func(w http.ResponseWriter, pl *pool) { unifiedLimit(w, pl.clock.Now().Add(time.Minute)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pl *pool
			pl = newPool(t, Options{}, func(w http.ResponseWriter, _ string) {
				w.Header().Set("Link", "</x>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
				tc.final(w, pl)
			})
			if code, _, _ := pl.post(t, "{}"); code != tc.status {
				t.Errorf("status = %d, want %d", code, tc.status)
			}
			if n := len(pl.seen()); n != 1 {
				t.Errorf("upstream hits = %d, want 1: an informational response already reached the client", n)
			}
			if d := pl.cooling(order()[0].Alias); d <= 0 {
				t.Error("subscription not cooled")
			}
		})
	}
}

func TestInStreamErrorNeitherCoolsNorRetries(t *testing.T) {
	first := order()[0]
	var calls atomic.Int32
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {}\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n")
	})
	code, _, body := pl.post(t, "{}")
	if code != http.StatusOK || !strings.Contains(body, "message_start") || !strings.Contains(body, "overloaded_error") {
		t.Errorf("client got %d %q, want the stream as sent", code, body)
	}
	if calls.Load() != 1 || pl.cooling(first.Alias) > 0 {
		t.Error("an error inside a stream must neither retry nor cool")
	}
}

func TestResetIn(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := &Proxy{opts: Options{Cooldown: time.Minute, MaxCooldown: time.Hour, Now: func() time.Time { return now }}}
	for _, tc := range []struct {
		name  string
		reset string
		retry string
		want  time.Duration
	}{
		{"reset ahead", strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10), "", 10 * time.Minute},
		{"reset capped", strconv.FormatInt(now.Add(5*time.Hour).Unix(), 10), "", time.Hour},
		{"reset in milliseconds capped", strconv.FormatInt(now.UnixMilli(), 10), "", time.Hour},
		{"reset passed, retry-after", strconv.FormatInt(now.Add(-time.Minute).Unix(), 10), "90", 90 * time.Second},
		{"garbage reset, no retry-after", "soon", "", time.Minute},
		{"retry-after huge", "", "99999999999999", time.Hour},
		{"nothing", "", "", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.reset != "" {
				h.Set(unifiedReset, tc.reset)
			}
			if tc.retry != "" {
				h.Set("Retry-After", tc.retry)
			}
			if got := p.resetIn(h); got != tc.want {
				t.Errorf("resetIn = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCooldownKeepsLonger(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}
	c := newCooldowns(clock.Now)
	c.set("a", time.Hour)
	c.set("a", time.Minute)
	clock.advance(2 * time.Minute)
	if _, ok := c.next([]Subscription{{Alias: "a"}}, ""); ok {
		t.Error("a shorter cooldown cut a longer one short")
	}
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUnifiedAllowedRateLimitPassesThrough(t *testing.T) {
	for _, status := range []string{"allowed", "allowed_warning"} {
		t.Run(status, func(t *testing.T) {
			var pl *pool
			pl = newPool(t, Options{}, func(w http.ResponseWriter, _ string) {
				w.Header().Set("Anthropic-Ratelimit-Unified-Status", status)
				w.Header().Set("Anthropic-Ratelimit-Unified-Reset", strconv.FormatInt(pl.clock.Now().Add(3*time.Hour).Unix(), 10))
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)
			})
			if code, _, body := pl.post(t, "{}"); code != http.StatusTooManyRequests || !strings.Contains(body, "slow down") {
				t.Errorf("client got %d %q; want the upstream 429 unchanged", code, body)
			}
			if n := len(pl.seen()); n != 1 {
				t.Errorf("upstream hits = %d, want 1: no retry", n)
			}
			for _, s := range []Subscription{subA, subB} {
				if d := pl.cooling(s.Alias); d > 0 {
					t.Errorf("%s cooling for %v; a 429 the unified limiter allowed must not cool", s.Alias, d)
				}
			}
		})
	}
}

func TestUnifiedRejectedStatusIsNormalised(t *testing.T) {
	first := order()[0]
	var pl *pool
	pl = newPool(t, Options{}, func(w http.ResponseWriter, tok string) {
		if tok == tokenOf(first) {
			w.Header().Set("Anthropic-Ratelimit-Unified-Status", " Rejected ")
			w.Header().Set("Anthropic-Ratelimit-Unified-Reset", strconv.FormatInt(pl.clock.Now().Add(7*time.Minute).Unix(), 10))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	if code, _, _ := pl.post(t, "{}"); code != http.StatusOK {
		t.Fatalf("status = %d, want the retry's 200", code)
	}
	if hits := pl.seen(); len(hits) != 2 || hits[1].token != tokenOf(order()[1]) {
		t.Errorf("hits = %+v; want the first subscription, then the next", hits)
	}
	if d := pl.cooling(first.Alias); d != 7*time.Minute {
		t.Errorf("cooldown = %v, want 7m from the reset header", d)
	}
}

func TestUnifiedHeadersWithoutStatusCool(t *testing.T) {
	first := order()[0]
	var pl *pool
	pl = newPool(t, Options{}, func(w http.ResponseWriter, tok string) {
		if tok == tokenOf(first) {
			w.Header().Set("Anthropic-Ratelimit-Unified-Reset", strconv.FormatInt(pl.clock.Now().Add(5*time.Minute).Unix(), 10))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	if code, _, _ := pl.post(t, "{}"); code != http.StatusOK {
		t.Fatalf("status = %d, want the retry's 200", code)
	}
	if d := pl.cooling(first.Alias); d != 5*time.Minute {
		t.Errorf("cooldown = %v, want 5m from the reset header", d)
	}
}

func TestTokenFailureMovesToNextSubscription(t *testing.T) {
	first, second := order()[0], order()[1]
	pl := newPool(t, Options{Cooldown: 2 * time.Minute}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, `{"ok":true}`) })
	pl.tokens.failing(first.Name)
	code, _, body := pl.post(t, "{}")
	if code != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("client got %d %q, want the other subscription's answer", code, body)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].token != tokenOf(second) {
		t.Errorf("hits = %+v, want one on the subscription whose token could be read", hits)
	}
	if d := pl.cooling(first.Alias); d != 2*time.Minute {
		t.Errorf("cooldown = %v, want the configured 2m", d)
	}
	pl.logs.assertNoSecrets(t)
}

func TestTokenFailureEverywhereIsUnavailable(t *testing.T) {
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "{}") })
	pl.tokens.failing(subA.Name, subB.Name)
	if code, _, body := pl.post(t, "{}"); code != http.StatusServiceUnavailable || !strings.Contains(body, "subscription unavailable") {
		t.Errorf("client got %d %q, want 503", code, body)
	}
	if n := len(pl.seen()); n != 0 {
		t.Errorf("upstream hits = %d, want 0", n)
	}
}

func TestRetryTargetTokenFailurePassesOriginalThrough(t *testing.T) {
	first, second := order()[0], order()[1]
	for _, tc := range []struct {
		name   string
		status int
		want   string
		answer func(w http.ResponseWriter, pl *pool)
	}{
		{"401", http.StatusUnauthorized, "bad token", func(w http.ResponseWriter, _ *pool) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"bad token"}}`)
		}},
		{"unified 429", http.StatusTooManyRequests, "limited", func(w http.ResponseWriter, pl *pool) {
			unifiedLimit(w, pl.clock.Now().Add(time.Minute))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pl *pool
			pl = newPool(t, Options{}, func(w http.ResponseWriter, _ string) { tc.answer(w, pl) })
			pl.tokens.failing(second.Name)
			code, _, body := pl.post(t, "{}")
			if code != tc.status || !strings.Contains(body, tc.want) {
				t.Errorf("client got %d %q, want the original %d", code, body, tc.status)
			}
			if hits := pl.seen(); len(hits) != 1 || hits[0].token != tokenOf(first) {
				t.Errorf("hits = %+v, want only the first attempt", hits)
			}
			if pl.cooling(second.Alias) <= 0 {
				t.Error("the subscription whose token failed was not cooled")
			}
		})
	}
}

func TestClientGoneWhileReadingTokenIsNotAnError(t *testing.T) {
	block := make(chan struct{})
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "{}") })
	src := &blockingTokens{entered: block}
	pl.p.tokens = src
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, pl.url+"/v1/messages", strings.NewReader("{}"))
	req.Header.Set("X-Api-Key", goodKey)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-block
	cancel()
	<-done
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(pl.logs.String(), "client cancelled") {
		if time.Now().After(deadline) {
			t.Fatalf("no cancellation logged: %s", pl.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if logs := pl.logs.String(); strings.Contains(logs, `"level":"ERROR"`) || strings.Contains(logs, "token unavailable") {
		t.Errorf("a client leaving was logged as a failure: %s", logs)
	}
	if pl.cooling(subA.Alias) > 0 || pl.cooling(subB.Alias) > 0 {
		t.Error("a client leaving cooled a subscription")
	}
}

type blockingTokens struct {
	once    sync.Once
	entered chan struct{}
}

func (b *blockingTokens) Token(ctx context.Context, _ string) (string, error) {
	b.once.Do(func() { close(b.entered) })
	<-ctx.Done()
	return "", ctx.Err()
}

// inFlightBudget posts body and reports the budget in use while the upstream
// holds the request.
func inFlightBudget(t *testing.T, subs []Subscription, opts Options, body string) (during int64, pl *pool) {
	t.Helper()
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	pl = newPoolOf(t, subs, opts, func(w http.ResponseWriter, _ string) {
		arrived <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "{}")
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		pl.post(t, body)
	}()
	<-arrived
	during = pl.p.budget.inUse()
	close(release)
	<-done
	if n := pl.p.budget.inUse(); n != 0 {
		t.Errorf("budget in use after the request = %d, want 0", n)
	}
	return during, pl
}

func TestSingleSubscriptionIsNotBuffered(t *testing.T) {
	body := strings.Repeat("x", 100)
	if during, _ := inFlightBudget(t, []Subscription{subA}, Options{}, body); during != 0 {
		t.Errorf("budget in use = %d with one subscription, want 0: nothing to retry on", during)
	}
	if during, _ := inFlightBudget(t, []Subscription{subA, subB}, Options{}, body); during != int64(len(body)) {
		t.Errorf("budget in use = %d with two subscriptions, want %d", during, len(body))
	}
}

func TestBudgetExhaustedStreamsWithoutRetry(t *testing.T) {
	pl := newPool(t, Options{MaxReplayBody: 1 << 10, ReplayBudget: 64}, func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	if !pl.p.budget.reserve(60) {
		t.Fatal("reserve failed")
	}
	body := strings.Repeat("x", 10)
	if code, _, _ := pl.post(t, body); code != http.StatusUnauthorized {
		t.Errorf("status = %d, want the 401 passed through", code)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].body != body {
		t.Errorf("hits = %+v; want one carrying the whole body", hits)
	}
	pl.p.budget.release(60)
	pl.clock.advance(time.Hour)
	if code, _, _ := pl.post(t, body); code != http.StatusUnauthorized {
		t.Errorf("status = %d", code)
	}
	if n := len(pl.seen()); n != 3 {
		t.Errorf("upstream hits = %d, want 3: once budget is free the request is retried", n)
	}
	if n := pl.p.budget.inUse(); n != 0 {
		t.Errorf("budget in use = %d, want 0", n)
	}
}

func TestReplayReleasedWhileResponseStreams(t *testing.T) {
	release := make(chan struct{})
	pl := newPool(t, Options{}, func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {}\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "event: message_stop\ndata: {}\n\n")
	})
	defer close(release)
	req, _ := http.NewRequest(http.MethodPost, pl.url+"/v1/messages", strings.NewReader(strings.Repeat("x", 100)))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := resp.Body.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if n := pl.p.budget.inUse(); n != 0 {
		t.Errorf("budget in use while the response streams = %d, want 0: the request can no longer be retried", n)
	}
}

func TestReadBodyLimitDoesNotOverflow(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("hello"))
	r.ContentLength = -1
	rb, rest, err := readBody(r, math.MaxInt64, &budget{max: math.MaxInt64})
	if err != nil || rest != nil || rb == nil || string(rb.buf) != "hello" {
		t.Fatalf("readBody = %v, %v, %v; want the whole body buffered", rb, rest, err)
	}
	rb.release()
}

// failFirst answers 401 to the first subscription of order() and 200 to the other.
func failFirst(w http.ResponseWriter, tok string) {
	if tok == tokenOf(order()[0]) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, _ = io.WriteString(w, "{}")
}

func TestExpectContinueStillRetries(t *testing.T) {
	pl := newPool(t, Options{}, failFirst)
	body := strings.Repeat("x", 2<<10)
	req, _ := http.NewRequest(http.MethodPost, pl.url+"/v1/messages", strings.NewReader(body))
	req.Header.Set("X-Api-Key", goodKey)
	req.Header.Set(SessionHeader, session)
	req.Header.Set("Expect", "100-continue")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 from the second subscription", resp.StatusCode)
	}
	if hits := pl.seen(); len(hits) != 2 || hits[1].body != body {
		t.Errorf("upstream hits = %d, want 2, the retry carrying the body", len(hits))
	}
}

func TestStalledBodyHoldsOnlyReceivedBytes(t *testing.T) {
	const limit = 2 << 20
	pl := newPool(t, Options{MaxReplayBody: limit, ReplayBudget: limit}, failFirst)
	conn, err := net.Dial("tcp", strings.TrimPrefix(pl.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprintf(conn, "POST /v1/messages HTTP/1.1\r\nHost: x\r\nX-Api-Key: %s\r\nContent-Length: %d\r\n\r\n0123456789", goodKey, limit)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for pl.p.budget.inUse() != 10 {
		if time.Now().After(deadline) {
			t.Fatalf("budget in use = %d, want the 10 bytes received", pl.p.budget.inUse())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if code, _, _ := pl.post(t, "{}"); code != http.StatusOK {
		t.Errorf("status = %d, want 200: a stalled body must not stop other requests being retried", code)
	}
	if n := len(pl.seen()); n != 2 {
		t.Errorf("upstream hits = %d, want 2", n)
	}
}

func TestChunkedOverLimitStreamsAndReleases(t *testing.T) {
	pl := newPool(t, Options{MaxReplayBody: 8}, failFirst)
	body := strings.Repeat("x", 100)
	req, _ := http.NewRequest(http.MethodPost, pl.url+"/v1/messages", io.MultiReader(strings.NewReader(body)))
	req.Header.Set("X-Api-Key", goodKey)
	req.Header.Set(SessionHeader, session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want the 401 passed through", resp.StatusCode)
	}
	if hits := pl.seen(); len(hits) != 1 || hits[0].body != body {
		t.Errorf("hits = %+v; want one carrying the whole body", hits)
	}
	if n := pl.p.budget.inUse(); n != 0 {
		t.Errorf("budget in use after the request = %d, want 0", n)
	}
}

func chunked(body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", body)
	r.ContentLength = -1
	return r
}

func TestReadBodyOverLimitHoldsPrefixUntilSent(t *testing.T) {
	b := &budget{max: 1 << 20}
	_, rest, err := readBody(chunked(strings.NewReader(strings.Repeat("x", 20))), 8, b)
	if err != nil || rest == nil {
		t.Fatalf("readBody = %v, %v; want the body streamed", rest, err)
	}
	if n := b.inUse(); n != 9 {
		t.Errorf("budget in use while the prefix is held = %d, want 9", n)
	}
	if _, err := rest.Read(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if n := b.inUse(); n != 9 {
		t.Errorf("budget in use with part of the prefix sent = %d, want 9", n)
	}
	got, err := io.ReadAll(rest)
	if err != nil || len(got) != 16 {
		t.Fatalf("rest of body = %d bytes, %v; want 16", len(got), err)
	}
	if n := b.inUse(); n != 0 {
		t.Errorf("budget in use once the prefix is sent = %d, want 0", n)
	}

	_, rest, _ = readBody(chunked(strings.NewReader(strings.Repeat("x", 20))), 8, b)
	_ = rest.Close()
	_ = rest.Close()
	if n := b.inUse(); n != 0 {
		t.Errorf("budget in use after closing an unsent body = %d, want 0", n)
	}
}

func TestReadBodyBudgetRunsOutMidBody(t *testing.T) {
	b := &budget{max: 4}
	rb, rest, err := readBody(chunked(iotest.OneByteReader(strings.NewReader("abcdef"))), 100, b)
	if err != nil || rb != nil || rest == nil {
		t.Fatalf("readBody = %v, %v, %v; want the body streamed", rb, rest, err)
	}
	if n := b.inUse(); n != 4 {
		t.Errorf("budget in use = %d, want the 4 bytes reserved before it ran out", n)
	}
	got, err := io.ReadAll(rest)
	if err != nil || string(got) != "abcdef" {
		t.Errorf("body = %q, %v; want it whole", got, err)
	}
	if n := b.inUse(); n != 0 {
		t.Errorf("budget in use after the body was sent = %d, want 0", n)
	}
}

func TestReadBodyErrorReleases(t *testing.T) {
	b := &budget{max: 1 << 20}
	boom := errors.New("boom")
	_, _, err := readBody(chunked(io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(boom))), 100, b)
	if !errors.Is(err, boom) {
		t.Fatalf("readBody err = %v, want boom", err)
	}
	if n := b.inUse(); n != 0 {
		t.Errorf("budget in use after a read error = %d, want 0", n)
	}
}

func TestReadBodyReservesWhatWasRead(t *testing.T) {
	b := &budget{max: 1 << 20}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 100)))
	rb, rest, err := readBody(r, 1<<10, b)
	if err != nil || rest != nil || rb == nil || len(rb.buf) != 100 {
		t.Fatalf("readBody = %v, %v, %v; want the body buffered", rb, rest, err)
	}
	if n := b.inUse(); n != 100 {
		t.Errorf("budget in use = %d, want 100", n)
	}
	rb.release()
	if n := b.inUse(); n != 0 {
		t.Errorf("budget in use after release = %d, want 0", n)
	}
}
