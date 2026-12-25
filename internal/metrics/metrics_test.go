package metrics

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestModel(t *testing.T) {
	for in, want := range map[string]string{
		"claude-sonnet-4-5-20250929": "claude-sonnet-4-5",
		"claude-opus-4-20250514":     "claude-opus-4",
		"claude-opus-4-1":            "claude-opus-4-1",
		"claude-haiku-4-5":           "claude-haiku-4-5",
		"claude-opus-5-5":            "claude-opus-5-5",
		"claude-fable-5-2":           "claude-fable-5-2",
		"Claude-Sonnet-4-5[1m]":      "claude-sonnet-4-5",
		"claude-3-5-sonnet-20241022": "claude-3-5-sonnet",
		"claude-3-5-haiku-latest":    "claude-3-5-haiku",
		"claude-3-7-sonnet-20250219": "claude-3-7-sonnet",
		"claude-3-opus-20240229":     "claude-3-opus",
		"":                           None,
		"gpt-4o":                     Other,
		"claude-sonnet":              Other,
		"claude-sonnet-x":            Other,
		"claude-sonnet-20250929":     Other,
		"claude-mystery-4-5":         Other,
		"claude-3-5-mystery":         Other,
		"claude-0-sonnet":            Other,
		"claude-opus-0":              Other,
		"user@example.com":           Other,
		"claude-instant-1.2":         Other,
	} {
		if got := Model(in); got != want {
			t.Errorf("Model(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIdentifier(t *testing.T) {
	for in, want := range map[string]string{
		"team-a":           "team-a",
		"":                 None,
		"user@example.com": Other,
		"Team-A":           Other,
		"a b":              Other,
	} {
		if got := Identifier(in); got != want {
			t.Errorf("Identifier(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientCap(t *testing.T) {
	m := New()
	for i := range MaxClients {
		c := fmt.Sprintf("ns/sa-%d", i)
		if got := m.Client(c); got != c {
			t.Fatalf("client %d = %q, want %q", i, got, c)
		}
	}
	if got := m.Client("ns/sa-overflow"); got != Other {
		t.Errorf("client %d = %q, want %q", MaxClients+1, got, Other)
	}
	if got := m.Client("ns/sa-0"); got != "ns/sa-0" {
		t.Errorf("seen client after cap = %q, want it kept", got)
	}
	if got := m.Client(""); got != None {
		t.Errorf("empty client = %q, want %q", got, None)
	}

	m = New()
	for _, c := range []string{"bad client\n", "user@example.com", "ns/sa@x", strings.Repeat("a", 129)} {
		if got := m.Client(c); got != Other {
			t.Errorf("malformed client %q = %q, want %q", c, got, Other)
		}
	}
	if got := m.Client("ns/sa"); got != "ns/sa" {
		t.Errorf("well-formed client = %q, want it kept", got)
	}

	m = New()
	for i := range MaxClients + 5 {
		m.AddTokens("r", "s", "claude-opus-4", fmt.Sprintf("ns/x-%d", i), Usage{Input: 1})
	}
	if n := testutil.CollectAndCount(m.tokens); n != MaxClients+1 {
		t.Errorf("tokens series = %d, want %d", n, MaxClients+1)
	}
	if got := testutil.ToFloat64(m.tokens.WithLabelValues("r", "s", "claude-opus-4", Other, "input")); got != 5 {
		t.Errorf("tokens{client=other} = %v, want 5", got)
	}
}

func TestModelCap(t *testing.T) {
	m := New()
	var models []string
	for a := 1; a <= 9 && len(models) < MaxModels; a++ {
		for b := 0; b <= 9 && len(models) < MaxModels; b++ {
			models = append(models, fmt.Sprintf("claude-opus-%d-%d", a, b))
		}
	}
	for _, id := range models {
		if got := m.Model(id + "-20250101"); got != id {
			t.Fatalf("model %q = %q, want %q", id, got, id)
		}
	}
	if got := m.Model("claude-haiku-9-9"); got != Other {
		t.Errorf("model past the cap = %q, want %q", got, Other)
	}
	if got := m.Model(models[0]); got != models[0] {
		t.Errorf("seen model after cap = %q, want it kept", got)
	}
	if got := m.Model(""); got != None {
		t.Errorf("empty model = %q, want %q", got, None)
	}

	m = New()
	for a := 1; a <= 9; a++ {
		for b := 0; b <= 9; b++ {
			m.ObserveRequest(Request{Role: "r", Subscription: "s", Model: fmt.Sprintf("claude-sonnet-%d-%d", a, b), Status: 200, Class: ClassOK})
			m.AddTokens("r", "s", fmt.Sprintf("claude-sonnet-%d-%d", a, b), "ns/sa", Usage{Input: 1})
		}
	}
	if n := testutil.CollectAndCount(m.requests); n != MaxModels+1 {
		t.Errorf("requests series = %d, want %d", n, MaxModels+1)
	}
	if n := testutil.CollectAndCount(m.tokens); n != MaxModels+1 {
		t.Errorf("tokens series = %d, want %d", n, MaxModels+1)
	}
}

func TestKnownModelNeverAdmits(t *testing.T) {
	m := New()
	for a := 1; a <= 9; a++ {
		for b := 0; b <= 9; b++ {
			if got := m.KnownModel(fmt.Sprintf("claude-opus-%d-%d", a, b)); got != Other {
				t.Fatalf("unadmitted model = %q, want %q", got, Other)
			}
		}
	}
	if got := m.Model("claude-sonnet-4-5-20250929"); got != "claude-sonnet-4-5" {
		t.Fatalf("model after unconfirmed ones = %q, want it admitted", got)
	}
	if got := m.KnownModel("claude-sonnet-4-5"); got != "claude-sonnet-4-5" {
		t.Errorf("known model = %q, want claude-sonnet-4-5", got)
	}
	if got := m.KnownModel(""); got != None {
		t.Errorf("empty model = %q, want %q", got, None)
	}
}

func TestClass(t *testing.T) {
	for code, want := range map[int]string{
		0: ClassCancelled, 200: ClassOK, 304: ClassOK, 400: ClassClientError, 401: ClassAuth, 403: ClassAuth,
		404: ClassClientError, 413: ClassClientError, 429: ClassRateLimited, 500: ClassUpstreamError, 502: ClassUpstreamError, 529: ClassUpstreamError,
	} {
		if got := Class(code); got != want {
			t.Errorf("Class(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestRateLimitHeaders(t *testing.T) {
	m := New()
	h := http.Header{}
	h.Set("Anthropic-Ratelimit-Unified-Status", "allowed")
	h.Set("Anthropic-Ratelimit-Unified-Reset", "1767225600")
	h.Set("Anthropic-Ratelimit-Unified-5h-Utilization", "0.42")
	h.Set("Anthropic-Ratelimit-Unified-5h-Reset", "1767200000")
	h.Set("Anthropic-Ratelimit-Unified-7d-Utilization", "0.9")
	h.Set("Anthropic-Ratelimit-Unified-7d-Remaining", "12")
	h.Set("Anthropic-Ratelimit-Unified-7d-Status", "allowed_warning")
	h.Set("Anthropic-Ratelimit-Unified-Fallback-Percentage", "0.5")
	h.Set("Anthropic-Ratelimit-Unified-Bad Window-Utilization", "1")
	h.Set("Anthropic-Ratelimit-Unified-1d-Utilization", "not-a-number")
	h.Set("Anthropic-Ratelimit-Requests-Remaining", "5")
	m.RateLimit("team-a", h)

	for _, c := range []struct {
		name, window string
		want         float64
	}{
		{"utilization", "5h", 0.42},
		{"utilization", "7d", 0.9},
		{"remaining", "7d", 12},
		{"reset", "5h", 1767200000},
		{"reset", "overall", 1767225600},
	} {
		var got float64
		switch c.name {
		case "utilization":
			got = testutil.ToFloat64(m.rlUtil.WithLabelValues("team-a", c.window))
		case "remaining":
			got = testutil.ToFloat64(m.rlRemaining.WithLabelValues("team-a", c.window))
		case "reset":
			got = testutil.ToFloat64(m.rlReset.WithLabelValues("team-a", c.window))
		}
		if got != c.want {
			t.Errorf("%s{window=%q} = %v, want %v", c.name, c.window, got, c.want)
		}
	}
	if n := testutil.CollectAndCount(m.rlUtil); n != 2 {
		t.Errorf("utilization series = %d, want 2 (5h, 7d)", n)
	}
	if n := testutil.CollectAndCount(m.rlRemaining); n != 1 {
		t.Errorf("remaining series = %d, want 1", n)
	}
	if n := testutil.CollectAndCount(m.rlReset); n != 2 {
		t.Errorf("reset series = %d, want 2", n)
	}

	m.RateLimit("user@example.com", h)
	if got := testutil.ToFloat64(m.rlUtil.WithLabelValues(Other, "5h")); got != 0.42 {
		t.Errorf("non-alias subscription not mapped to %q", Other)
	}
}

func TestRateLimitWindowCap(t *testing.T) {
	m := New()
	h := http.Header{}
	for i := range maxWindows + 4 {
		h.Set(fmt.Sprintf("Anthropic-Ratelimit-Unified-w%d-Utilization", i), "0.1")
	}
	m.RateLimit("team-a", h)
	if n := testutil.CollectAndCount(m.rlUtil); n != maxWindows {
		t.Errorf("utilization series = %d, want %d", n, maxWindows)
	}
}

func TestSetKeysActiveDropsMissingRoles(t *testing.T) {
	m := New()
	m.SetKeysActive(map[string]int64{"a": 3, "b": 1})
	m.SetKeysActive(map[string]int64{"a": 2})
	if n := testutil.CollectAndCount(m.keysActive); n != 1 {
		t.Errorf("series = %d, want 1", n)
	}
	if got := testutil.ToFloat64(m.keysActive.WithLabelValues("a")); got != 2 {
		t.Errorf("a = %v, want 2", got)
	}
}

func TestSetTokenExpiry(t *testing.T) {
	m := New()
	at := time.Unix(1767225600, 0)
	m.SetTokenExpiry(map[string]time.Time{"team-a": at, "team-b": at})
	m.SetTokenExpiry(map[string]time.Time{"team-a": at})
	if n := testutil.CollectAndCount(m.tokenExpiry); n != 1 {
		t.Errorf("series = %d, want 1", n)
	}
	if got := testutil.ToFloat64(m.tokenExpiry.WithLabelValues("team-a")); got != 1767225600 {
		t.Errorf("team-a = %v", got)
	}
}

func TestCooldownGauge(t *testing.T) {
	m := New()
	m.SetCooldownSource(func() map[string]time.Duration {
		return map[string]time.Duration{"team-a": 90 * time.Second, "team-b": 0, "user@example.com": time.Second}
	})
	want := `
# HELP ccproxy_subscription_cooldown_seconds Seconds left of this replica's cooldown of each subscription alias it has cooled; 0 once over.
# TYPE ccproxy_subscription_cooldown_seconds gauge
ccproxy_subscription_cooldown_seconds{subscription="team-a"} 90
ccproxy_subscription_cooldown_seconds{subscription="team-b"} 0
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_subscription_cooldown_seconds"); err != nil {
		t.Error(err)
	}
}

func TestNilMetricsIsNoop(t *testing.T) {
	var m *Metrics
	m.ObserveRequest(Request{Role: "r"})
	m.AddTokens("r", "s", "m", "c", Usage{Input: 1})
	m.StreamStarted()
	m.StreamEnded()
	m.KeyIssued("r")
	m.SetKeysActive(nil)
	m.KeyCache(CacheHit)
	m.AuthRejected(RejectMissing)
	m.DBError()
	m.VaultRefreshError("denied")
	m.SetTokenExpiry(nil)
	m.SetCooldownSource(nil)
	m.RateLimit("s", http.Header{})
}

func TestObserveRequestLabels(t *testing.T) {
	m := New()
	m.ObserveRequest(Request{Role: "agents", Subscription: "team-a", Model: "claude-opus-4-5-20251101", Status: 200, Class: ClassOK, Duration: time.Second, TTFB: 100 * time.Millisecond})
	m.ObserveRequest(Request{Role: "agents", Subscription: "user@example.com", Model: "x", Status: 999, Class: "weird"})
	want := `
# HELP ccproxy_requests_total Authenticated API requests by role, subscription alias, model family, status code and class.
# TYPE ccproxy_requests_total counter
ccproxy_requests_total{class="ok",model="claude-opus-4-5",role="agents",status="200",subscription="team-a"} 1
ccproxy_requests_total{class="other",model="other",role="agents",status="0",subscription="other"} 1
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_requests_total"); err != nil {
		t.Error(err)
	}
	if n := testutil.CollectAndCount(m.ttfb); n != 1 {
		t.Errorf("ttfb series = %d, want 1 (zero TTFB not observed)", n)
	}
}

func TestServe(t *testing.T) {
	m := New()
	m.KeyIssued("agents")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, m) }()
	resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
	if !strings.Contains(string(body), `ccproxy_keys_issued_total{role="agents"} 1`) {
		t.Errorf("metrics body lacks keys_issued_total:\n%s", body)
	}
	if !strings.Contains(string(body), "go_goroutines") {
		t.Error("metrics body lacks Go runtime metrics")
	}
}
