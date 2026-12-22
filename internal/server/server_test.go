package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHandlerRoutes(t *testing.T) {
	const proxied = http.StatusTeapot
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(proxied) })
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodPost, "/v1/messages", proxied},
		{http.MethodPost, "/v1/messages?beta=true", proxied},
		{http.MethodPost, "/v1/messages/count_tokens", proxied},
		{http.MethodGet, "/v1/models", proxied},
		{http.MethodGet, "/v1/messages", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/messages/", http.StatusNotFound},
		{http.MethodPost, "/v1/messages/batches", http.StatusNotFound},
		{http.MethodPost, "/v1/complete", http.StatusNotFound},
		{http.MethodGet, "/v1/models/some-model", http.StatusNotFound},
		{http.MethodPost, "/ccproxy/v1/keys", http.StatusNotFound},
		{http.MethodGet, "/ccproxy/v1/keys", http.StatusNotFound},
		{http.MethodGet, "/ccproxy/v1/roles", http.StatusNotFound},
		{http.MethodDelete, "/ccproxy/v1/keys/key-1", http.StatusNotFound},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Handler(api, nil, nil, nil).ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestHandlerMountsKeys(t *testing.T) {
	keys := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	h := Handler(http.NotFoundHandler(), nil, keys, nil)
	for _, tc := range []struct {
		method string
		want   int
	}{
		{http.MethodPost, http.StatusCreated},
		{http.MethodGet, http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, "/ccproxy/v1/keys", nil))
		if rec.Code != tc.want {
			t.Errorf("%s /ccproxy/v1/keys = %d, want %d", tc.method, rec.Code, tc.want)
		}
	}
}

func TestHandlerMountsAdmin(t *testing.T) {
	const exchanged, administered = http.StatusCreated, http.StatusAccepted
	keys := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(exchanged) })
	admin := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(administered) })
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for _, tc := range []struct {
		keys         http.Handler
		method, path string
		want         int
	}{
		{keys, http.MethodPost, "/ccproxy/v1/keys", exchanged},
		{keys, http.MethodGet, "/ccproxy/v1/keys", administered},
		{keys, http.MethodGet, "/ccproxy/v1/keys?role=agents", administered},
		{keys, http.MethodDelete, "/ccproxy/v1/keys/key-1", administered},
		{keys, http.MethodPost, "/ccproxy/v1/keys/revoke", administered},
		{keys, http.MethodGet, "/ccproxy/v1/roles", administered},
		{keys, http.MethodPut, "/ccproxy/v1/roles/agents", administered},
		{keys, http.MethodGet, "/ccproxy/v1/subscriptions/sub-1", administered},
		{keys, http.MethodGet, "/ccproxy/v1/unknown", administered},
		{keys, http.MethodPost, "/v1/messages", http.StatusTeapot},
		{keys, http.MethodGet, "/ccproxy/v2/keys", http.StatusNotFound},
		{nil, http.MethodPost, "/ccproxy/v1/keys", administered},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Handler(api, nil, tc.keys, admin).ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestReadyz(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ready func() error
		want  int
		body  string
	}{
		{"no check", nil, http.StatusOK, "ok"},
		{"ready", func() error { return nil }, http.StatusOK, "ok"},
		{"not ready", func() error { return errors.New("no key source configured") }, http.StatusServiceUnavailable, "no key source configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Handler(http.NotFoundHandler(), tc.ready, nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.body) {
				t.Errorf("readyz = %d %q, want %d containing %q", rec.Code, rec.Body.String(), tc.want, tc.body)
			}
			rec = httptest.NewRecorder()
			Handler(http.NotFoundHandler(), tc.ready, nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if rec.Code != http.StatusOK {
				t.Errorf("healthz = %d, want 200 whatever readiness says", rec.Code)
			}
		})
	}
}

func TestServeGivesUpAfterDrainTimeout(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	})

	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, ln, h, 50*time.Millisecond) }()
	go func() {
		if resp, err := http.Get("http://" + ln.Addr().String()); err == nil {
			_ = resp.Body.Close()
		}
	}()

	<-started
	cancel()
	select {
	case err := <-served:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("serve = %v, want DeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve still draining long after the drain timeout")
	}
}

func TestServeFinishesInFlightRequestOnShutdown(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})

	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, ln, h, time.Minute) }()

	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			got <- result{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		got <- result{string(b), err}
	}()

	<-started
	cancel()
	// the listener closing proves shutdown began while the request was held open
	for {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			break
		}
		_ = c.Close()
	}
	select {
	case err := <-served:
		t.Fatalf("serve returned with a request in flight: %v", err)
	default:
	}
	close(release)

	if r := <-got; r.err != nil || r.body != "done" {
		t.Errorf("in-flight response = %q, %v; want \"done\"", r.body, r.err)
	}
	if err := <-served; err != nil {
		t.Errorf("serve = %v, want nil", err)
	}
}

func TestServeReturnsListenerError(t *testing.T) {
	ln := listen(t)
	_ = ln.Close()
	if err := Serve(t.Context(), ln, http.NotFoundHandler(), Options{DrainTimeout: time.Second}); err == nil {
		t.Fatal("Serve succeeded on a closed listener")
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func TestServeZeroDrainTimeoutUsesDefault(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})

	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, ln, h, Options{}) }()

	got := make(chan string, 1)
	go func() {
		resp, err := http.Post("http://"+ln.Addr().String()+"/v1/messages", "application/json", nil)
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		got <- string(b)
	}()

	<-started
	cancel()
	for {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			break
		}
		_ = c.Close()
	}
	select {
	case err := <-served:
		t.Fatalf("Serve with zero DrainTimeout returned with a request in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	if body := <-got; body != "done" {
		t.Errorf("in-flight response = %q, want \"done\"", body)
	}
	if err := <-served; err != nil {
		t.Errorf("Serve = %v, want nil", err)
	}
}
