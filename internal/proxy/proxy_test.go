package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	goodKey     = "sk-ccp-test-key"
	upstreamTok = "sk-ant-oat01-upstream-token"
	subName     = "user@example.com"
)

type stubAuth struct{ err error }

func (s stubAuth) Authenticate(_ context.Context, key string) (Principal, error) {
	if s.err != nil {
		return Principal{}, s.err
	}
	if key != goodKey {
		return Principal{}, ErrInvalidKey
	}
	return Principal{Subscriptions: []Subscription{{Alias: "sub-a", Name: subName}}, Client: "ent-1"}, nil
}

type stubTokens struct{ err error }

func (s stubTokens) Token(_ context.Context, sub string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	if sub != subName {
		return "", errors.New("unknown subscription")
	}
	return upstreamTok, nil
}

type fixture struct {
	proxyURL string
	hits     *atomic.Int32
	logs     *syncBuffer
}

func newFixture(t *testing.T, upstream http.HandlerFunc, auth Authenticator, tokens TokenSource) fixture {
	t.Helper()
	hits := &atomic.Int32{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		upstream(w, r)
	}))
	t.Cleanup(up.Close)
	logs := &syncBuffer{}
	p, err := New(up.URL, auth, tokens, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return fixture{proxyURL: srv.URL, hits: hits, logs: logs}
}

func TestForwardsWithUpstreamCredentials(t *testing.T) {
	const clientBeta = "claude-code-20250219,interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14,"
	for _, tc := range []struct {
		name     string
		header   map[string]string
		wantBeta string
	}{
		{"x-api-key", map[string]string{"X-Api-Key": goodKey}, clientBeta + OAuthBeta},
		{"bearer", map[string]string{"Authorization": "Bearer " + goodKey}, clientBeta + OAuthBeta},
		{"lowercase bearer", map[string]string{"Authorization": "bearer " + goodKey}, clientBeta + OAuthBeta},
		{"x-api-key with another bearer", map[string]string{"X-Api-Key": goodKey, "Authorization": "Bearer sk-ant-client-other"}, clientBeta + OAuthBeta},
		// hop-by-hop headers are stripped before the rewrite, which then sets its own
		{"connection lists credentials", map[string]string{"X-Api-Key": goodKey, "Connection": "Authorization, X-Api-Key, Anthropic-Beta"}, OAuthBeta},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type seen struct {
				method, uri, body string
				header            http.Header
			}
			got := make(chan seen, 1)
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				got <- seen{r.Method, r.URL.RequestURI(), string(b), r.Header.Clone()}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Anthropic-Ratelimit-Unified-Status", "allowed")
				w.Header().Set("Request-Id", "req_123")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"Error"}}`)
			}, stubAuth{}, stubTokens{})

			req, _ := http.NewRequest(http.MethodPost, f.proxyURL+"/v1/messages?beta=true", strings.NewReader(`{"model":"m"}`))
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			req.Header.Add("Anthropic-Beta", "claude-code-20250219,interleaved-thinking-2025-05-14")
			req.Header.Add("Anthropic-Beta", "fine-grained-tool-streaming-2025-05-14")
			req.Header.Set("Anthropic-Version", "2023-06-01")
			req.Header.Set("User-Agent", "client/1.0")
			req.Header.Set("X-Claude-Code-Session-Id", "session-1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			up := <-got
			if up.method != http.MethodPost || up.uri != "/v1/messages?beta=true" || up.body != `{"model":"m"}` {
				t.Errorf("upstream got %s %s %q", up.method, up.uri, up.body)
			}
			want := map[string]string{
				"Authorization":            "Bearer " + upstreamTok,
				"X-Api-Key":                "",
				"Anthropic-Beta":           tc.wantBeta,
				"Anthropic-Version":        "2023-06-01",
				"User-Agent":               "client/1.0",
				"X-Claude-Code-Session-Id": "session-1",
				"X-Forwarded-For":          "",
			}
			for k, v := range want {
				if g := up.header.Get(k); g != v {
					t.Errorf("upstream %s = %q, want %q", k, g, v)
				}
			}
			for _, k := range []string{"Authorization", "Anthropic-Beta"} {
				if n := len(up.header.Values(k)); n != 1 {
					t.Errorf("upstream has %d %s headers", n, k)
				}
			}
			for k, vs := range up.header {
				for _, v := range vs {
					if strings.Contains(v, goodKey) || strings.Contains(v, "sk-ant-client-other") {
						t.Errorf("upstream %s carries a client credential: %q", k, v)
					}
				}
			}

			if resp.StatusCode != http.StatusTooManyRequests {
				t.Errorf("status = %d, want 429", resp.StatusCode)
			}
			if !strings.Contains(string(body), "rate_limit_error") {
				t.Errorf("error body not passed through: %q", body)
			}
			if resp.Header.Get("Anthropic-Ratelimit-Unified-Status") != "allowed" || resp.Header.Get("Request-Id") != "req_123" {
				t.Errorf("upstream response headers not passed through: %v", resp.Header)
			}
			f.logs.assertNoSecrets(t)
		})
	}
}

func TestMergeBeta(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want string
	}{
		{"none", nil, OAuthBeta},
		{"empty", []string{""}, OAuthBeta},
		{"keeps client flags", []string{"a, b"}, "a,b," + OAuthBeta},
		{"multiple headers", []string{"a", "b"}, "a,b," + OAuthBeta},
		{"already present", []string{OAuthBeta + ",a"}, OAuthBeta + ",a"},
		{"dedupes", []string{"a,a", " a ,,b"}, "a,b," + OAuthBeta},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mergeBeta(tc.in); got != tc.want {
				t.Errorf("mergeBeta(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRejectsWithoutForwarding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header map[string]string
		auth   Authenticator
		tokens TokenSource
		want   int
		errTyp string
	}{
		{"no key", nil, stubAuth{}, stubTokens{}, http.StatusUnauthorized, "authentication_error"},
		{"bad x-api-key", map[string]string{"X-Api-Key": "sk-ccp-wrong"}, stubAuth{}, stubTokens{}, http.StatusUnauthorized, "authentication_error"},
		{"bad bearer", map[string]string{"Authorization": "Bearer sk-ccp-wrong"}, stubAuth{}, stubTokens{}, http.StatusUnauthorized, "authentication_error"},
		{"non-bearer scheme", map[string]string{"Authorization": "Basic " + goodKey}, stubAuth{}, stubTokens{}, http.StatusUnauthorized, "authentication_error"},
		{"bad x-api-key wins over good bearer", map[string]string{"X-Api-Key": "sk-ccp-wrong", "Authorization": "Bearer " + goodKey}, stubAuth{}, stubTokens{}, http.StatusUnauthorized, "authentication_error"},
		{"key check error", map[string]string{"X-Api-Key": goodKey}, stubAuth{err: errors.New("db down")}, stubTokens{}, http.StatusServiceUnavailable, "api_error"},
		{"token error", map[string]string{"X-Api-Key": goodKey}, stubAuth{}, stubTokens{err: errors.New("vault down")}, http.StatusServiceUnavailable, "api_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(http.ResponseWriter, *http.Request) {}, tc.auth, tc.tokens)
			req, _ := http.NewRequest(http.MethodPost, f.proxyURL+"/v1/messages", strings.NewReader("{}"))
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.want)
			}
			var body struct {
				Type  string
				Error struct{ Type string }
			}
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Type != "error" || body.Error.Type != tc.errTyp {
				t.Errorf("body = %+v, %v; want error type %q", body, err, tc.errTyp)
			}
			if n := f.hits.Load(); n != 0 {
				t.Errorf("upstream called %d times", n)
			}
			f.logs.assertNoSecrets(t)
		})
	}
}

func TestStreamsEventsWithoutBuffering(t *testing.T) {
	next := make(chan struct{})
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {}\n\n")
		w.(http.Flusher).Flush()
		<-next
		_, _ = io.WriteString(w, "event: message_stop\ndata: {}\n\n")
	}, stubAuth{}, stubTokens{})

	resp := post(t, t.Context(), f.proxyURL)
	defer func() { _ = resp.Body.Close() }()
	lines := readLines(resp.Body)

	// the second event is only written after the first reaches the client
	expectLine(t, lines, "event: message_start")
	close(next)
	expectLine(t, lines, "data: {}")
	expectLine(t, lines, "")
	expectLine(t, lines, "event: message_stop")
}

func TestRequestBodyRelayedAfterResponseHeaders(t *testing.T) {
	const first, rest = "event: message_start\ndata: {}\n\n", "event: message_stop\ndata: {}\n\n"
	const reqBody = `{"model":"claude-sonnet-4-5","stream":true}`
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, first)
		w.(http.Flusher).Flush()
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != reqBody {
			t.Errorf("upstream read body %q, %v", b, err)
			return
		}
		_, _ = io.WriteString(w, rest)
	}, stubAuth{}, stubTokens{})
	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.proxyURL+"/v1/messages", pr)
	req.Header.Set("X-Api-Key", goodKey)
	gotFirst := make(chan struct{})
	go func() {
		_, _ = io.WriteString(pw, reqBody[:10])
		select {
		case <-gotFirst:
		case <-ctx.Done():
			_ = pw.CloseWithError(ctx.Err())
			return
		}
		_, _ = io.WriteString(pw, reqBody[10:])
		_ = pw.Close()
	}()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got := make([]byte, len(first))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	close(gotFirst)
	tail, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+string(tail) != first+rest {
		t.Fatalf("client got %q, want the whole stream", string(got)+string(tail))
	}
}

func TestClientCancelReachesUpstream(t *testing.T) {
	cancelled := make(chan struct{})
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: ping\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-time.After(10 * time.Second):
		}
	}, stubAuth{}, stubTokens{})

	ctx, cancel := context.WithCancel(t.Context())
	resp := post(t, ctx, f.proxyURL)
	defer func() { _ = resp.Body.Close() }()
	expectLine(t, readLines(resp.Body), "event: ping")
	cancel()

	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream request was not cancelled")
	}
}

func TestUpstreamUnreachable(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	up.Close()
	logs := &syncBuffer{}
	p, err := New(up.URL, stubAuth{}, stubTokens{}, slog.New(slog.NewJSONHandler(logs, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("{}"))
	req.Header.Set("X-Api-Key", goodKey)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	logs.assertNoSecrets(t)
}

func TestUpstreamHeaderTimeout(t *testing.T) {
	stall := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stall }))
	defer up.Close()
	defer close(stall)
	logs := &syncBuffer{}
	p, err := New(up.URL, stubAuth{}, stubTokens{}, slog.New(slog.NewJSONHandler(logs, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	p.rp.Transport = newTransport(50 * time.Millisecond)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("{}"))
	req.Header.Set("X-Api-Key", goodKey)
	done := make(chan struct{})
	go func() {
		p.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("request still waiting on an upstream that never answers")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	logs.assertNoSecrets(t)
}

func TestTransportDefaults(t *testing.T) {
	p, err := New("https://api.anthropic.com", stubAuth{}, stubTokens{}, slog.Default(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := p.rp.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", p.rp.Transport)
	}
	if tr.ResponseHeaderTimeout != ResponseHeaderTimeout || tr.TLSHandshakeTimeout == 0 || tr.Proxy == nil || tr.DialContext == nil {
		t.Errorf("transport = %+v, want header, TLS and dial bounds plus proxy from environment", tr)
	}
}

func TestNewRejectsBadUpstream(t *testing.T) {
	for _, u := range []string{"", "api.anthropic.com", "ftp://host", "https://", "://x"} {
		if _, err := New(u, stubAuth{}, stubTokens{}, slog.Default(), Options{}); err == nil {
			t.Errorf("New(%q) succeeded", u)
		}
	}
}

func post(t *testing.T, ctx context.Context, base string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", strings.NewReader(`{"stream":true}`))
	req.Header.Set("X-Api-Key", goodKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readLines(r io.Reader) <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	return lines
}

func expectLine(t *testing.T, lines <-chan string, want string) {
	t.Helper()
	select {
	case got, ok := <-lines:
		if !ok || got != want {
			t.Fatalf("line = %q (open %v), want %q", got, ok, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %q", want)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) assertNoSecrets(t *testing.T) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range []string{goodKey, "sk-ccp-wrong", upstreamTok, subName, otherName, otherTok} {
		if strings.Contains(b.buf.String(), s) {
			t.Errorf("log contains %q: %s", s, b.buf.String())
		}
	}
}
