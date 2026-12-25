package keyauth

import (
	"log/slog"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

func cacheResults(m *metrics.Metrics) map[string]float64 {
	out := map[string]float64{}
	mfs, _ := m.Gatherer().Gather()
	for _, mf := range mfs {
		if mf.GetName() == "ccproxy_key_cache_total" {
			for _, s := range mf.GetMetric() {
				out[s.GetLabel()[0].GetValue()] = s.GetCounter().GetValue()
			}
		}
	}
	return out
}

func TestCacheResultsCounted(t *testing.T) {
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	m := metrics.New()
	a := New(s, slog.New(slog.DiscardHandler), Options{Now: c.Now, Metrics: m})

	wantPrincipal(t, a, goodKey)
	wantPrincipal(t, a, goodKey)
	wantErr(t, a, Prefix+"unknown", proxy.ErrInvalidKey)
	wantErr(t, a, Prefix+"unknown", proxy.ErrInvalidKey)
	c.advance(DefaultPositiveTTL)
	s.set(func(f *fakeStore) { f.err = errDown })
	wantPrincipal(t, a, goodKey)
	wantPrincipal(t, a, goodKey)

	want := map[string]float64{metrics.CacheMiss: 2, metrics.CacheHit: 1, metrics.CacheNegative: 1, metrics.CacheStale: 2}
	got := cacheResults(m)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("key_cache_total{result=%q} = %v, want %v (all %v)", k, got[k], v, got)
		}
	}
}

func TestPrincipalCarriesRoleAndClientName(t *testing.T) {
	a, s, c, _ := setup(t)
	s.set(func(f *fakeStore) {
		f.keys[string(hashOf(goodKey))] = store.Key{ID: "k1", Role: "agents", Subject: "ent-1", ClientName: "ns/sa", ExpiresAt: c.now.Add(time.Hour)}
		f.keys[string(hashOf(Prefix+"human"))] = store.Key{ID: "k2", Role: "agents", Subject: "ent-2", ExpiresAt: c.now.Add(time.Hour)}
	})
	for key, want := range map[string]string{goodKey: "ns/sa", Prefix + "human": "ent-2"} {
		p, err := a.Authenticate(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if p.Role != "agents" || p.ClientName != want {
			t.Errorf("Role, ClientName = %q, %q; want agents, %q", p.Role, p.ClientName, want)
		}
	}
}
