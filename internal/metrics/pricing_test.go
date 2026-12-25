package metrics

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-12 }

func TestCostSplitsCacheWrites(t *testing.T) {
	opus := DefaultPricing()["claude-opus-4-8"]
	for _, tc := range []struct {
		name string
		u    Usage
		want float64
	}{
		{"breakdown", Usage{Input: 1000, CacheCreation: 3000, CacheWrite5m: 1000, CacheWrite1h: 2000, CacheRead: 10000, Output: 500}, 0.04875},
		{"no breakdown prices total at 5m", Usage{Input: 1000, CacheCreation: 3000, CacheRead: 10000, Output: 500}, 0.04125},
		{"partial breakdown remainder at 5m", Usage{CacheCreation: 3000, CacheWrite1h: 2000}, 0.02625},
		{"breakdown without total", Usage{CacheWrite5m: 1000, CacheWrite1h: 2000}, 0.02625},
		{"nothing", Usage{}, 0},
	} {
		if got := opus.Cost(tc.u); !near(got, tc.want) {
			t.Errorf("%s: cost = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHaiku55TierBoundary(t *testing.T) {
	haiku := DefaultPricing()["claude-haiku-5-5"]
	low := Usage{Input: 90000, CacheRead: 5000, CacheCreation: 5000, Output: 1000}
	if got := haiku.Cost(low); !near(got, 0.010175) {
		t.Errorf("100,000-token prompt: cost = %v, want 0.010175 (base tier)", got)
	}
	high := low
	high.CacheCreation = 5001
	if got := haiku.Cost(high); !near(got, 0.050875625) {
		t.Errorf("100,001-token prompt: cost = %v, want 0.050875625 (higher tier)", got)
	}
	high = low
	high.Output = 200000
	if got := haiku.Cost(high); !near(got, 0.109675) {
		t.Errorf("output tokens moved the tier: cost = %v, want 0.109675", got)
	}
}

func TestDefaultPricingKeysAreModelLabels(t *testing.T) {
	for k, p := range DefaultPricing() {
		if Model(k) != k {
			t.Errorf("price key %q is not a normalised model label", k)
		}
		if p.Output <= 0 || p.Input <= 0 {
			t.Errorf("%s: missing rates %+v", k, p.Rates)
		}
	}
}

func TestCostRecordedWithTokenLabels(t *testing.T) {
	m := New()
	m.AddTokens("agents", "user@example.com", "claude-opus-4-8-20261201", "ns/sa",
		Usage{Input: 1000, CacheCreation: 3000, CacheWrite5m: 1000, CacheWrite1h: 2000, CacheRead: 10000, Output: 500})
	m.AddTokens("agents", "user@example.com", "claude-opus-4-8", "ns/sa", Usage{Output: 1000})
	if got := testutil.ToFloat64(m.cost.WithLabelValues("agents", "other", "claude-opus-4-8", "ns/sa")); !near(got, 0.07375) {
		t.Errorf("cost = %v, want 0.07375", got)
	}
	if got := seriesLabels(t, m, "ccproxy_cost_usd_total"); strings.Join(got, ";") != strings.Join(seriesLabels(t, m, "ccproxy_tokens_total"), ";") {
		t.Errorf("cost labels %v differ from tokens labels %v", got, seriesLabels(t, m, "ccproxy_tokens_total"))
	}
	if got := testutil.CollectAndCount(m.unpriced); got != 0 {
		t.Errorf("unpriced series = %d, want 0", got)
	}
}

func TestCapsApplyToCost(t *testing.T) {
	m := New()
	for i := range MaxClients + 5 {
		m.AddTokens("r", "s", "claude-opus-4-8", fmt.Sprintf("ns/sa-%d", i), Usage{Input: 1})
	}
	if got := strings.Join(seriesLabels(t, m, "ccproxy_cost_usd_total"), ";"); got != strings.Join(seriesLabels(t, m, "ccproxy_tokens_total"), ";") {
		t.Error("cost series differ from token series under the client cap")
	}
	if n := testutil.CollectAndCount(m.cost); n > MaxClients+1 {
		t.Errorf("cost series = %d, want at most %d", n, MaxClients+1)
	}
}

// seriesLabels lists each series of name as its sorted labels, type excluded.
func seriesLabels(t *testing.T, m *Metrics, name string) []string {
	t.Helper()
	mfs, err := m.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, s := range mf.GetMetric() {
			var ls []string
			for _, l := range s.GetLabel() {
				if l.GetName() != "type" {
					ls = append(ls, l.GetName()+"="+l.GetValue())
				}
			}
			sort.Strings(ls)
			seen[strings.Join(ls, ",")] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestUnpricedModel(t *testing.T) {
	m := New()
	m.AddTokens("r", "s", "claude-3-5-sonnet-20241022", "c", Usage{Input: 10, Output: 20, CacheCreation: 30, CacheRead: 40})
	m.AddTokens("r", "s", "gpt-4o", "c", Usage{Input: 5})
	want := `
# HELP ccproxy_cost_unpriced_tokens_total Tokens of responses whose model has no price, so are missing from cost_usd_total, by model family.
# TYPE ccproxy_cost_unpriced_tokens_total counter
ccproxy_cost_unpriced_tokens_total{model="claude-3-5-sonnet"} 100
ccproxy_cost_unpriced_tokens_total{model="other"} 5
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_cost_unpriced_tokens_total"); err != nil {
		t.Error(err)
	}
	if got := testutil.CollectAndCount(m.cost); got != 0 {
		t.Errorf("cost series = %d, want 0", got)
	}
}

func TestPricingFileOverridesAndAdds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pricing.json")
	if err := os.WriteFile(path, []byte(`{
		"claude-opus-4-8": {"input": 1, "cache_write_5m": 2, "cache_write_1h": 3, "cache_read": 0.5, "output": 4},
		"claude-3-5-sonnet": {"input": 3, "cache_write_5m": 3.75, "cache_write_1h": 6, "cache_read": 0.3, "output": 15,
			"tier": {"above_prompt_tokens": 10, "input": 6, "cache_write_5m": 7.5, "cache_write_1h": 12, "cache_read": 0.6, "output": 30}}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPricing(path)
	if err != nil {
		t.Fatal(err)
	}
	m := New()
	m.SetPricing(p)
	m.AddTokens("r", "s", "claude-opus-4-8", "c", Usage{Input: 1e6, Output: 1e6})
	m.AddTokens("r", "s", "claude-3-5-sonnet-20241022", "c", Usage{Input: 11})
	m.AddTokens("r", "s", "claude-sonnet-4-5", "c", Usage{Input: 1e6})
	want := `
# HELP ccproxy_cost_usd_total Estimated USD cost of upstream usage at API list prices, by role, subscription alias, model family and client. An API-equivalent estimate: subscriptions are not billed per token.
# TYPE ccproxy_cost_usd_total counter
ccproxy_cost_usd_total{client="c",model="claude-3-5-sonnet",role="r",subscription="s"} 6.6e-05
ccproxy_cost_usd_total{client="c",model="claude-opus-4-8",role="r",subscription="s"} 5
ccproxy_cost_usd_total{client="c",model="claude-sonnet-4-5",role="r",subscription="s"} 3
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_cost_usd_total"); err != nil {
		t.Error(err)
	}
}

func TestPricingFileRejected(t *testing.T) {
	rates := `"input": 1, "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1, "output": 1`
	for name, body := range map[string]string{
		"not json":         `{`,
		"array":            `[]`,
		"null":             `null`,
		"trailing":         `{} {}`,
		"unknown key":      `{"claude-opus-4-8": {` + rates + `, "batch": 1}}`,
		"missing rate":     `{"claude-opus-4-8": {"input": 1, "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1}}`,
		"negative":         `{"claude-opus-4-8": {"input": -1, "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1, "output": 1}}`,
		"string rate":      `{"claude-opus-4-8": {"input": "1", "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1, "output": 1}}`,
		"raw model id":     `{"claude-opus-4-8-20261201": {` + rates + `}}`,
		"other model":      `{"other": {` + rates + `}}`,
		"not a model":      `{"gpt-4o": {` + rates + `}}`,
		"tier no boundary": `{"claude-opus-4-8": {` + rates + `, "tier": {` + rates + `}}}`,
		"tier bad rate":    `{"claude-opus-4-8": {` + rates + `, "tier": {"above_prompt_tokens": 5, "input": -2, "cache_write_5m": 1, "cache_write_1h": 1, "cache_read": 1, "output": 1}}}`,
		"tier unknown key": `{"claude-opus-4-8": {` + rates + `, "tier": {"above_prompt_tokens": 5, "x": 1, ` + rates + `}}}`,
	} {
		if _, err := ParsePricing([]byte(body)); err == nil {
			t.Errorf("%s: accepted %s", name, body)
		}
	}
	if _, err := LoadPricing(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := ParsePricing([]byte(`{}`)); err != nil {
		t.Errorf("empty object rejected: %v", err)
	}
}
