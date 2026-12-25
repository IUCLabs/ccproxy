package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/metrics"
)

func TestErrorReason(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ErrNotFound, "not_found"},
		{fmt.Errorf("setup-token: %w", ErrNotFound), "not_found"},
		{fmt.Errorf("%w: oauth_token", ErrMissingField), "missing_field"},
		{ErrDenied, "denied"},
		{fmt.Errorf("vault login: %w", fmt.Errorf("%w: HTTP 403: denied", ErrDenied)), "denied"},
		{fmt.Errorf("%w: HTTP 404", ErrLoginRejected), "login_rejected"},
		{fmt.Errorf("%w: HTTP 503", ErrUnavailable), "unavailable"},
		{classify(context.DeadlineExceeded), "unavailable"},
		{errors.New("vault login: read service-account token: no such file"), "other"},
	} {
		if got := ErrorReason(tc.err); got != tc.want {
			t.Errorf("ErrorReason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func vaultErrors(m *metrics.Metrics) map[string]float64 {
	out := map[string]float64{}
	mfs, _ := m.Gatherer().Gather()
	for _, mf := range mfs {
		if mf.GetName() != "ccproxy_vault_refresh_errors_total" {
			continue
		}
		for _, s := range mf.GetMetric() {
			out[s.GetLabel()[0].GetValue()] = s.GetCounter().GetValue()
		}
	}
	return out
}

func TestRefreshErrorsCounted(t *testing.T) {
	f, c, clk := setup(t)
	m := metrics.New()
	c.SetMetrics(m)

	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	f.put(testName, map[string]any{"other": "x"})
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrMissingField) {
		t.Fatalf("err = %v, want ErrMissingField", err)
	}
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	clk.advance(6 * time.Minute)
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("stale Token() = %q, %v; want the cached token", got, err)
	}
	f.set(func(f *fakeVault) { f.kvStatus, f.denyAll = 0, true })
	clk.advance(2 * time.Hour)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}

	got := vaultErrors(m)
	for reason, want := range map[string]float64{"not_found": 1, "missing_field": 1, "unavailable": 1, "denied": 1} {
		if got[reason] != want {
			t.Errorf("vault_refresh_errors_total{reason=%q} = %v, want %v (all: %v)", reason, got[reason], want, got)
		}
	}
	assertNoLeakInLabels(t, m)
}

func TestRunLoginFailureCounted(t *testing.T) {
	isolateEnv(t)
	f, srv := newFakeVault(t)
	f.set(func(f *fakeVault) { f.loginFail, f.loginStatus = 1, http.StatusForbidden })
	c, err := New(testConfig(t, srv.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	c.SetMetrics(m)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	for deadline := time.Now().Add(10 * time.Second); c.Ready() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Run did not log in within 10s")
		}
	}
	if got := vaultErrors(m)["denied"]; got != 1 {
		t.Errorf("denied login failures = %v, want 1", got)
	}
}

func assertNoLeakInLabels(t *testing.T, m *metrics.Metrics) {
	t.Helper()
	mfs, _ := m.Gatherer().Gather()
	for _, mf := range mfs {
		for _, s := range mf.GetMetric() {
			for _, l := range s.GetLabel() {
				if strings.Contains(l.GetValue(), "@") {
					t.Errorf("%s label %q", mf.GetName(), l.GetValue())
				}
			}
		}
	}
}
