package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/store"
)

func TestDBErrorsCounted(t *testing.T) {
	s := &fakeStore{}
	o := newDBOpener(func(context.Context, bool) (dbStore, error) { return s, nil }, discardLog())
	m := metrics.New()
	o.m = m
	runToOpen(t, o)
	defer o.Close()

	s.lookupErr = store.ErrNotFound
	_, _ = o.LookupKey(t.Context(), nil)
	if _, err := o.CountActiveKeys(t.Context()); !errors.Is(err, errNoCount) {
		t.Fatalf("CountActiveKeys on a store without it = %v, want errNoCount", err)
	}
	s.lookupErr = errors.New("connection reset")
	_, _ = o.LookupKey(t.Context(), nil)
	_, _ = o.GetRole(t.Context(), "agents")

	want := `
# HELP ccproxy_db_errors_total Failed database calls and opens.
# TYPE ccproxy_db_errors_total counter
ccproxy_db_errors_total 2
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_db_errors_total"); err != nil {
		t.Error(err)
	}
}

func TestDBErrorsSkipRedactedCancellation(t *testing.T) {
	s := &fakeStore{lookupErr: fmt.Errorf("query: %w", context.Canceled)}
	o := newDBOpener(func(context.Context, bool) (dbStore, error) {
		return &redactingStore{dbStore: s}, nil
	}, discardLog())
	m := metrics.New()
	o.m = m
	runToOpen(t, o)
	defer o.Close()

	if _, err := o.LookupKey(t.Context(), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("LookupKey err = %v, want context.Canceled", err)
	}
	want := `
# HELP ccproxy_db_errors_total Failed database calls and opens.
# TYPE ccproxy_db_errors_total counter
ccproxy_db_errors_total 0
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_db_errors_total"); err != nil {
		t.Error(err)
	}
}

type fakeGaugeSource struct {
	counts   map[string]int64
	countErr error
	subs     []store.Subscription
	calls    int
}

func (f *fakeGaugeSource) CountActiveKeys(context.Context) (map[string]int64, error) {
	f.calls++
	return f.counts, f.countErr
}

func (f *fakeGaugeSource) ListSubscriptions(context.Context) ([]store.Subscription, error) {
	return f.subs, nil
}

func TestDBGaugesSetFromStore(t *testing.T) {
	exp := time.Unix(1767225600, 0)
	src := &fakeGaugeSource{
		counts: map[string]int64{"agents": 4, "ci": 1},
		subs: []store.Subscription{
			{Name: "user@example.com", Alias: "team-a", TokenExpiresAt: &exp},
			{Name: "other@example.com", Alias: "team-b"},
		},
	}
	m := metrics.New()
	g := &dbGauges{src: src, ready: func() error { return nil }, m: m, log: discardLog(), timeout: time.Second}
	g.runOnce(t.Context())
	src.countErr = errors.New("db down")
	g.runOnce(t.Context())

	want := `
# HELP ccproxy_keys_active Unrevoked, unexpired keys in the store by role; every replica reports the same count.
# TYPE ccproxy_keys_active gauge
ccproxy_keys_active{role="agents"} 4
ccproxy_keys_active{role="ci"} 1
# HELP ccproxy_subscription_token_expiry_timestamp_seconds Setup-token expiry recorded for each subscription alias, as Unix seconds.
# TYPE ccproxy_subscription_token_expiry_timestamp_seconds gauge
ccproxy_subscription_token_expiry_timestamp_seconds{subscription="team-a"} 1.7672256e+09
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_keys_active", "ccproxy_subscription_token_expiry_timestamp_seconds"); err != nil {
		t.Error(err)
	}
}

func TestDBGaugesWaitForStore(t *testing.T) {
	src := &fakeGaugeSource{counts: map[string]int64{"agents": 1}}
	m := metrics.New()
	ready := errDBNotOpen
	var delays []time.Duration
	g := &dbGauges{src: src, ready: func() error { return ready }, m: m, log: discardLog(), interval: time.Hour, timeout: time.Second,
		sleep: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			switch len(delays) {
			case 2:
				ready = nil
			case 4:
				return context.Canceled
			}
			return nil
		}}
	g.Run(t.Context())
	if src.calls != 2 {
		t.Errorf("refreshes = %d, want 2 (none before the store opened)", src.calls)
	}
	want := []time.Duration{time.Second, time.Second, time.Hour, time.Hour}
	if len(delays) != len(want) {
		t.Fatalf("delays = %v, want %v", delays, want)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Errorf("delays = %v, want %v", delays, want)
			break
		}
	}
}

func TestServeExposesMetrics(t *testing.T) {
	pricing := filepath.Join(t.TempDir(), "pricing.json")
	if err := os.WriteFile(pricing, []byte(`{"claude-opus-4-5": {"input": 1, "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1, "output": 2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, pricingFile, cost string
	}{{"default pricing", "", "0.00055"}, {"pricing file", pricing, "5e-05"}} {
		t.Run(tc.name, func(t *testing.T) { testServeExposesMetrics(t, tc.pricingFile, tc.cost) })
	}
}

func testServeExposesMetrics(t *testing.T, pricingFile, cost string) {
	const key = "sk-ccp-example"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Anthropic-Ratelimit-Unified-7d-Utilization", "0.5")
		_, _ = io.WriteString(w, `{"model":"claude-opus-4-5-20251101","usage":{"input_tokens":10,"output_tokens":20}}`)
	}))
	defer upstream.Close()

	sum := sha256.Sum256([]byte(key))
	dev := filepath.Join(t.TempDir(), "dev.json")
	if err := os.WriteFile(dev, []byte(`{"subscription":{"name":"user@example.com","oauth_token":"sk-ant-oat01-example"},"key_sha256":["`+hex.EncodeToString(sum[:])+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"LISTEN_ADDR": "127.0.0.1:0", "METRICS_ADDR": "127.0.0.1:0", "UPSTREAM_URL": upstream.URL, "DEV_CONFIG_FILE": dev,
		"VAULT_ADDR": "", "DB_HOST": "", "OIDC_ISSUER_URL": "",
		"PRICING_FILE": pricingFile,
	} {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	var out syncBuffer
	go func() { done <- runTo(ctx, &out, "serve") }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	addr, metricsAddr := listeningAddrs(t, &out)

	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/messages", strings.NewReader(`{"model":"claude-opus-4-5"}`))
	req.Header.Set("X-Api-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	wants := []string{
		`ccproxy_requests_total{class="ok",model="claude-opus-4-5",role="dev",status="200",subscription="dev"} 1`,
		`ccproxy_tokens_total{client="dev",model="claude-opus-4-5",role="dev",subscription="dev",type="output"} 20`,
		`ccproxy_cost_usd_total{client="dev",model="claude-opus-4-5",role="dev",subscription="dev"} ` + cost,
		`ccproxy_subscription_ratelimit_utilization{subscription="dev",window="7d"} 0.5`,
	}
	var body string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if r, err := http.Get("http://" + metricsAddr + "/metrics"); err == nil {
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			body = string(b)
			if containsAll(body, wants) {
				break
			}
		}
		if time.Now().After(deadline) {
			break
		}
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	for _, secret := range []string{"user@example.com", "sk-ant-oat01-example", key} {
		if strings.Contains(body, secret) {
			t.Errorf("/metrics exposes %q", secret)
		}
	}
	if r, err := http.Get("http://" + addr + "/metrics"); err == nil {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Errorf("API listener /metrics = %d, want 404", r.StatusCode)
		}
	}
}

func containsAll(s string, subs []string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// listeningAddrs waits for serve's startup log line and returns the API and
// metrics addresses it bound.
func listeningAddrs(t *testing.T, out *syncBuffer) (addr, metricsAddr string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		for line := range strings.SplitSeq(out.String(), "\n") {
			var l struct {
				Msg         string `json:"msg"`
				Addr        string `json:"addr"`
				MetricsAddr string `json:"metrics_addr"`
			}
			if json.Unmarshal([]byte(line), &l) == nil && l.Msg == "ccproxy listening" {
				return l.Addr, l.MetricsAddr
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no startup log within 10s:\n%s", out.String())
		}
	}
}

func TestServeMetricsOffForwardsAcceptEncoding(t *testing.T) {
	for _, tc := range []struct {
		metricsAddr string
		want        string
	}{{"", "gzip"}, {"127.0.0.1:0", "identity"}} {
		t.Run("METRICS_ADDR="+tc.metricsAddr, func(t *testing.T) {
			const key = "sk-ccp-example"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, r.Header.Get("Accept-Encoding"))
			}))
			defer upstream.Close()
			sum := sha256.Sum256([]byte(key))
			dev := filepath.Join(t.TempDir(), "dev.json")
			if err := os.WriteFile(dev, []byte(`{"subscription":{"name":"user@example.com","oauth_token":"sk-ant-oat01-example"},"key_sha256":["`+hex.EncodeToString(sum[:])+`"]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]string{
				"LISTEN_ADDR": "127.0.0.1:0", "METRICS_ADDR": tc.metricsAddr, "UPSTREAM_URL": upstream.URL,
				"DEV_CONFIG_FILE": dev, "VAULT_ADDR": "", "DB_HOST": "", "OIDC_ISSUER_URL": "",
			} {
				t.Setenv(k, v)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			var out syncBuffer
			go func() { done <- runTo(ctx, &out, "serve") }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("serve: %v", err)
				}
			}()
			addr, _ := listeningAddrs(t, &out)

			req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-5"}`))
			req.Header.Set("X-Api-Key", key)
			req.Header.Set("Accept-Encoding", "gzip")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != tc.want {
				t.Errorf("upstream saw Accept-Encoding %q, want %q", body, tc.want)
			}
		})
	}
}
