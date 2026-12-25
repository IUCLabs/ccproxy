package exchange

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/ccproxy/internal/metrics"
)

func TestCountsIssuedKeysOnly(t *testing.T) {
	m := metrics.New()
	f := newFixture(agents)
	f.h = New(f.v, f.store, slog.New(slog.DiscardHandler), Options{Now: func() time.Time { return now }, Metrics: m})
	decode(t, f.do("Bearer "+goodToken, `{"role":"agents"}`))
	decode(t, f.do("Bearer "+goodToken, `{"role":"agents"}`))
	f.do("Bearer "+goodToken, `{"role":"missing"}`)
	f.do("Bearer bad", `{"role":"agents"}`)

	want := `
# HELP ccproxy_keys_issued_total Virtual keys issued by key exchange, by role.
# TYPE ccproxy_keys_issued_total counter
ccproxy_keys_issued_total{role="agents"} 2
`
	if err := testutil.GatherAndCompare(m.Gatherer(), strings.NewReader(want), "ccproxy_keys_issued_total"); err != nil {
		t.Error(err)
	}
}
