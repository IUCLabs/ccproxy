package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
)

const (
	testJWT  = "eyJhbGciOiJSUzI1NiJ9.test-jwt"
	testName = "user@example.com"
	setupTok = "sk-ant-oat01-example"
	kvPrefix = "/v1/kv/data/service/ccproxy/subscriptions/"
)

type fakeVault struct {
	t *testing.T

	mu         sync.Mutex
	lease      int
	logins     int
	loginFail  int
	tokens     map[string]bool
	secrets    map[string]map[string]any
	deleted    map[string]bool
	kvStatus   int
	denyAll    bool
	reads      int
	requestURI []string
	// loginStatus is the status of a failed login; 0 means 500
	loginStatus int
	badRoutes   int
	// wantBadRoutes is set by tests that log in on a wrong mount on purpose
	wantBadRoutes bool
}

func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server) {
	f := &fakeVault{t: t, lease: 600, tokens: map[string]bool{}, secrets: map[string]map[string]any{}, deleted: map[string]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.badRoutes > 0 && !f.wantBadRoutes {
			t.Errorf("%d logins reached an unknown route", f.badRoutes)
		}
	})
	return f, srv
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h := r.Header.Get("X-Vault-Wrap-TTL"); h != "" {
		f.t.Errorf("request asked for a wrapped response (TTL %q)", h)
	}
	switch {
	case r.Method == http.MethodPut || r.Method == http.MethodPost:
		f.serveLogin(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
		f.reads++
		f.requestURI = append(f.requestURI, r.RequestURI)
		if f.kvStatus != 0 {
			writeJSON(w, f.kvStatus, map[string]any{"errors": []string{"boom"}})
			return
		}
		if f.denyAll || !f.tokens[r.Header.Get("X-Vault-Token")] {
			writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
			return
		}
		if f.deleted[r.URL.Path] {
			writeJSON(w, http.StatusNotFound, map[string]any{"data": map[string]any{"data": nil, "metadata": map[string]any{"version": 2}}})
			return
		}
		data, ok := f.secrets[r.URL.Path]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"data": data, "metadata": map[string]any{"version": 1}}})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVault) serveLogin(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/auth/kubernetes/example/login" {
		f.badRoutes++
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"no handler for route"}})
		return
	}
	if h := r.Header.Get("X-Vault-Token"); h != "" {
		f.t.Errorf("login sent a token %q", h)
	}
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.t.Errorf("login body: %v", err)
	}
	if body["role"] != "ccproxy" || body["jwt"] != testJWT {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid role or jwt"}})
		return
	}
	f.logins++
	if f.loginFail > 0 {
		f.loginFail--
		status := f.loginStatus
		if status == 0 {
			status = http.StatusInternalServerError
		}
		msg := "unavailable"
		if status < 500 && status != http.StatusTooManyRequests {
			msg = "permission denied"
		}
		writeJSON(w, status, map[string]any{"errors": []string{msg}})
		return
	}
	tok := fmt.Sprintf("hvs.token-%d", f.logins)
	f.tokens[tok] = true
	writeJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": f.lease, "renewable": true}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeVault) put(name string, data map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[kvPrefix+name] = data
}

func (f *fakeVault) set(fn func(f *fakeVault)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeVault) counts() (logins, reads int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, f.reads
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func isolateEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"VAULT_NAMESPACE", "VAULT_CACERT", "VAULT_CAPATH", "VAULT_AGENT_ADDR", "VAULT_SKIP_VERIFY", "VAULT_CLIENT_TIMEOUT", "VAULT_RATE_LIMIT", "VAULT_SRV_LOOKUP", "VAULT_HTTP_PROXY", "VAULT_PROXY_ADDR", "VAULT_WRAP_TTL", "VAULT_TLS_SERVER_NAME", "VAULT_HEADERS", "VAULT_DISABLE_REDIRECTS", "VAULT_CACERT_BYTES", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY"} {
		t.Setenv(k, "")
	}
	t.Setenv("VAULT_MAX_RETRIES", "0")
	t.Setenv("VAULT_TOKEN", "hvs.ambient-token-must-be-ignored")
}

func testConfig(t *testing.T, addr string) config.Vault {
	t.Helper()
	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte(testJWT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Vault{
		Addr:              addr,
		K8sRole:           config.DefaultVaultK8sRole,
		K8sMount:          "kubernetes/example",
		TokenPath:         jwt,
		KVMount:           config.DefaultVaultKVMount,
		SubscriptionsPath: config.DefaultVaultSubscriptionsPath,
		CacheTTL:          5 * time.Minute,
		RequestTimeout:    5 * time.Second,
		AllowInsecureHTTP: true,
	}
}

func newClient(t *testing.T, cfg config.Vault, log *slog.Logger) (*Client, *clock) {
	t.Helper()
	c, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	c.now = clk.now
	return c, clk
}

func setup(t *testing.T) (*fakeVault, *Client, *clock) {
	t.Helper()
	isolateEnv(t)
	f, srv := newFakeVault(t)
	c, clk := newClient(t, testConfig(t, srv.URL), nil)
	return f, c, clk
}

func TestTokenLogsInAndReadsSetupToken(t *testing.T) {
	f, c, _ := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if err := c.Ready(); err == nil {
		t.Fatal("Ready() = nil before any login")
	}

	got, err := c.Token(t.Context(), testName)
	if err != nil {
		t.Fatal(err)
	}
	if got != setupTok {
		t.Errorf("Token() = %q, want %q", got, setupTok)
	}
	if err := c.Ready(); err != nil {
		t.Errorf("Ready() after login = %v", err)
	}
	if logins, reads := f.counts(); logins != 1 || reads != 1 {
		t.Errorf("logins, reads = %d, %d, want 1, 1", logins, reads)
	}
}

func TestTokenEscapesNameInPath(t *testing.T) {
	for _, tc := range []struct{ name, wantURI string }{
		{testName, kvPrefix + "user@example.com"},
		{"a b?c#d%e", kvPrefix + "a%20b%3Fc%23d%25e"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, _ := setup(t)
			f.put(tc.name, map[string]any{"oauth_token": setupTok})
			if _, err := c.Token(t.Context(), tc.name); err != nil {
				t.Fatal(err)
			}
			if f.requestURI[0] != tc.wantURI {
				t.Errorf("request URI = %q, want %q", f.requestURI[0], tc.wantURI)
			}
		})
	}
}

func TestTokenRejectsInvalidNamesWithoutCallingVault(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", "../kv", " padded "} {
		f, c, _ := setup(t)
		_, err := c.Token(t.Context(), name)
		if err == nil {
			t.Errorf("Token(%q) succeeded", name)
			continue
		}
		if name != "" && strings.Contains(err.Error(), name) {
			t.Errorf("error %q echoes the name", err)
		}
		if logins, reads := f.counts(); logins+reads != 0 {
			t.Errorf("Token(%q) called Vault", name)
		}
	}
}

func TestTokenSecretErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(f *fakeVault)
		want error
	}{
		{"missing secret", func(*fakeVault) {}, ErrNotFound},
		{"deleted version", func(f *fakeVault) { f.deleted[kvPrefix+testName] = true }, ErrNotFound},
		{"missing field", func(f *fakeVault) { f.secrets[kvPrefix+testName] = map[string]any{"other": "x"} }, ErrMissingField},
		{"empty field", func(f *fakeVault) { f.secrets[kvPrefix+testName] = map[string]any{"oauth_token": ""} }, ErrMissingField},
		{"non-string field", func(f *fakeVault) { f.secrets[kvPrefix+testName] = map[string]any{"oauth_token": 42} }, ErrMissingField},
		{"server error", func(f *fakeVault) { f.kvStatus = http.StatusBadGateway }, ErrUnavailable},
		{"rate limited", func(f *fakeVault) { f.kvStatus = http.StatusTooManyRequests }, ErrUnavailable},
		{"always denied", func(f *fakeVault) { f.denyAll = true }, ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, _ := setup(t)
			f.set(tc.prep)
			_, err := c.Token(t.Context(), testName)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			assertNoLeak(t, err.Error())
		})
	}
}

func assertNoLeak(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{testName, "user", "example.com", setupTok, testJWT, "hvs."} {
		if strings.Contains(s, secret) {
			t.Errorf("%q contains %q", s, secret)
		}
	}
}

func TestTransportErrorNeverLeaksNameOrToken(t *testing.T) {
	isolateEnv(t)
	f, srv := newFakeVault(t)
	var logs bytes.Buffer
	c, clk := newClient(t, testConfig(t, srv.URL), slog.New(slog.NewTextHandler(&logs, nil)))
	// a day-long lease keeps the failures on the KV read, whose URL holds the name
	f.set(func(f *fakeVault) { f.lease = 86400 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	clk.advance(10 * time.Minute)

	got, err := c.Token(t.Context(), testName)
	if err != nil || got != setupTok {
		t.Fatalf("stale Token() = %q, %v; want the cached token", got, err)
	}
	clk.advance(2 * time.Hour)
	_, err = c.Token(t.Context(), testName)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	assertNoLeak(t, err.Error())
	if !strings.Contains(logs.String(), "serving cached vault secret") {
		t.Errorf("no stale warning in logs %q", logs.String())
	}
	assertNoLeak(t, logs.String())
}

func TestCacheServesWithinTTLAndRefreshesAfter(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	for range 3 {
		if _, err := c.Token(t.Context(), testName); err != nil {
			t.Fatal(err)
		}
	}
	if _, reads := f.counts(); reads != 1 {
		t.Fatalf("reads within TTL = %d, want 1", reads)
	}

	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	clk.advance(5*time.Minute + time.Second)
	got, err := c.Token(t.Context(), testName)
	if err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() after TTL = %q, %v", got, err)
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads after TTL = %d, want 2", reads)
	}
}

func TestDeletedSecretIsNotServedStale(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { delete(f.secrets, kvPrefix+testName) })
	clk.advance(6 * time.Minute)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable with no stale entry left", err)
	}
}

func TestConcurrentTokenCallsShareOneRead(t *testing.T) {
	f, c, _ := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
				t.Errorf("Token() = %q, %v", got, err)
			}
		})
	}
	wg.Wait()
	if logins, reads := f.counts(); logins != 1 || reads != 1 {
		t.Errorf("logins, reads = %d, %d, want 1, 1", logins, reads)
	}
}

func TestReloginWhenTokenRevoked(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { f.tokens = map[string]bool{} })
	clk.advance(5*time.Minute + time.Second)

	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatalf("Token() after revocation = %v", err)
	}
	if logins, reads := f.counts(); logins != 2 || reads != 3 {
		t.Errorf("logins, reads = %d, %d, want 2, 3", logins, reads)
	}
}

func TestReloginWhenTokenExpires(t *testing.T) {
	f, c, clk := setup(t)
	c.cfg.CacheTTL = 10 * time.Second
	f.set(func(f *fakeVault) { f.lease = 60 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	// the token is treated as expired at 54s, a tenth before its lease ends
	clk.advance(50 * time.Second)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	if logins, _ := f.counts(); logins != 1 {
		t.Fatalf("logins before expiry = %d, want 1", logins)
	}

	clk.advance(11 * time.Second)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	if logins, reads := f.counts(); logins != 2 || reads != 3 {
		t.Errorf("logins, reads = %d, %d, want 2, 3", logins, reads)
	}
}

func TestLoginErrors(t *testing.T) {
	t.Run("bad jwt names the check, not the jwt", func(t *testing.T) {
		isolateEnv(t)
		_, srv := newFakeVault(t)
		cfg := testConfig(t, srv.URL)
		if err := os.WriteFile(cfg.TokenPath, []byte("wrong-"+testJWT), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := newClient(t, cfg, nil)
		_, err := c.Token(t.Context(), testName)
		if err == nil || !strings.Contains(err.Error(), "HTTP 400: invalid role or jwt") {
			t.Fatalf("err = %v", err)
		}
		assertNoLeak(t, err.Error())
		if c.Ready() == nil {
			t.Error("Ready() = nil after a failed login")
		}
	})
	t.Run("empty jwt file", func(t *testing.T) {
		isolateEnv(t)
		cfg := testConfig(t, "http://127.0.0.1:1")
		if err := os.WriteFile(cfg.TokenPath, []byte("\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := newClient(t, cfg, nil)
		if _, err := c.Token(t.Context(), testName); err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing jwt file", func(t *testing.T) {
		isolateEnv(t)
		cfg := testConfig(t, "http://127.0.0.1:1")
		cfg.TokenPath = filepath.Join(t.TempDir(), "absent")
		c, _ := newClient(t, cfg, nil)
		if _, err := c.Token(t.Context(), testName); err == nil || !strings.Contains(err.Error(), "read service-account token") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestRunLogsInAndRefreshesBeforeExpiry(t *testing.T) {
	isolateEnv(t)
	f, srv := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 1; f.loginFail = 1 })
	c, err := New(testConfig(t, srv.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		logins, _ := f.counts()
		if logins >= 3 && c.Ready() == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 10s: logins = %d, ready = %v; want a failed, a successful and a refresh login", logins, c.Ready())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	isolateEnv(t)
	c, err := New(testConfig(t, "http://127.0.0.1:1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	isolateEnv(t)
	for _, tc := range []struct {
		name string
		mut  func(*config.Vault)
		want string
	}{
		{"no scheme", func(c *config.Vault) { c.Addr = "vault.example.com:8200" }, "VAULT_ADDR"},
		{"ftp", func(c *config.Vault) { c.Addr = "ftp://vault.example.com" }, "VAULT_ADDR"},
		{"http without opt-in", func(c *config.Vault) {
			c.Addr, c.AllowInsecureHTTP = "http://vault.example.com:8200", false
		}, "use https or set VAULT_ALLOW_INSECURE_HTTP=true"},
		{"no role", func(c *config.Vault) { c.K8sRole = "" }, "VAULT_K8S_ROLE"},
		{"no jwt path", func(c *config.Vault) { c.TokenPath = "" }, "VAULT_K8S_TOKEN_PATH"},
		{"zero ttl", func(c *config.Vault) { c.CacheTTL = 0 }, "cache TTL"},
		{"dot mount", func(c *config.Vault) { c.K8sMount = "kubernetes/../token" }, "VAULT_K8S_MOUNT"},
		{"empty kv", func(c *config.Vault) { c.KVMount = "" }, "VAULT_KV_MOUNT"},
		{"query in path", func(c *config.Vault) { c.SubscriptionsPath = "a?b" }, "VAULT_SUBSCRIPTIONS_PATH"},
		{"double slash", func(c *config.Vault) { c.SubscriptionsPath = "a//b" }, "VAULT_SUBSCRIPTIONS_PATH"},
		{"zero request timeout", func(c *config.Vault) { c.RequestTimeout = 0 }, "request timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, "https://vault.example.com:8200")
			tc.mut(&cfg)
			if _, err := New(cfg, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New() err = %v, want one mentioning %s", err, tc.want)
			}
		})
	}
	cfg := testConfig(t, "https://vault.example.com:8200")
	cfg.AllowInsecureHTTP = false
	if _, err := New(cfg, nil); err != nil {
		t.Errorf("https without opt-in: New() = %v", err)
	}
	cfg.Addr, cfg.AllowInsecureHTTP = "http://vault.example.com:8200", true
	if _, err := New(cfg, nil); err != nil {
		t.Errorf("http with opt-in: New() = %v", err)
	}
	cfg.KVMount = "/kv/"
	c, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New() = %v", err)
	}
	if c.cfg.KVMount != "kv" {
		t.Errorf("KVMount = %q, want slashes trimmed", c.cfg.KVMount)
	}
}

func TestNewRejectsAgentAddr(t *testing.T) {
	isolateEnv(t)
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer plain.Close()
	t.Setenv("VAULT_AGENT_ADDR", plain.URL)
	cfg := testConfig(t, "https://vault.invalid:8200")
	cfg.AllowInsecureHTTP = false
	c, err := New(cfg, nil)
	if err == nil {
		_, _ = c.Token(t.Context(), testName)
		t.Errorf("New() accepted VAULT_AGENT_ADDR; requests sent to it over http: %d", hits.Load())
	} else if !strings.Contains(err.Error(), "VAULT_AGENT_ADDR") {
		t.Errorf("err = %v, want one naming VAULT_AGENT_ADDR", err)
	}
}

func TestNewRejectsSkipVerifyWithoutOptIn(t *testing.T) {
	isolateEnv(t)
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	cfg := testConfig(t, "https://vault.example.com:8200")
	cfg.AllowInsecureHTTP = false
	if _, err := New(cfg, nil); err == nil || !strings.Contains(err.Error(), "VAULT_SKIP_VERIFY") {
		t.Errorf("New() err = %v, want one naming VAULT_SKIP_VERIFY", err)
	}
	cfg.AllowInsecureHTTP = true
	if _, err := New(cfg, nil); err != nil {
		t.Errorf("with VAULT_ALLOW_INSECURE_HTTP: New() = %v", err)
	}
}

func TestUntrustedCertificateIsRejected(t *testing.T) {
	isolateEnv(t)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	cfg.AllowInsecureHTTP = false
	c, _ := newClient(t, cfg, nil)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached a server with an untrusted certificate", hits.Load())
	}
}

func TestWrapTTLEnvironmentIsIgnored(t *testing.T) {
	f, c, _ := setup(t)
	t.Setenv("VAULT_WRAP_TTL", "5m")
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() = %q, %v", got, err)
	}
}

func TestLoginOutageIsUnavailable(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			f, c, _ := setup(t)
			f.set(func(f *fakeVault) { f.loginFail, f.loginStatus = 1, status })
			_, err := c.Token(t.Context(), testName)
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("err = %v, want ErrUnavailable keeping Vault's message", err)
			}
			assertNoLeak(t, err.Error())
		})
	}
}

func TestStaleServedWhenLoginFailsDuringOutage(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	// past the cache TTL and the token's expiry
	clk.advance(10 * time.Minute)
	f.set(func(f *fakeVault) { f.loginFail = 100 })
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() = %q, %v; want the cached token", got, err)
	}
}

func TestStaleServedWithoutRereadDuringBackoff(t *testing.T) {
	f, c, clk := setup(t)
	var logs bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&logs, nil))
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	for range 5 {
		if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
			t.Fatalf("Token() = %q, %v", got, err)
		}
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: one refresh, then the stale copy until the back-off ends", reads)
	}
	if n := strings.Count(logs.String(), "serving cached vault secret"); n != 1 {
		t.Errorf("stale warnings = %d, want 1", n)
	}
	assertNoLeak(t, logs.String())

	clk.advance(unavailableBackoff)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, c)
	if _, reads := f.counts(); reads != 3 {
		t.Errorf("reads after the back-off = %d, want 3", reads)
	}
	f.set(func(f *fakeVault) { f.kvStatus = 0 })
	clk.advance(unavailableBackoff)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, c)
	if _, reads := f.counts(); reads != 4 {
		t.Errorf("reads after recovery = %d, want 4", reads)
	}
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	if _, reads := f.counts(); reads != 4 {
		t.Errorf("reads within the new TTL = %d, want 4", reads)
	}
}

func hungVault(t *testing.T) string {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv.URL
}

func TestHungVaultIsBounded(t *testing.T) {
	isolateEnv(t)
	cfg := testConfig(t, hungVault(t))
	cfg.RequestTimeout = 200 * time.Millisecond
	c, _ := newClient(t, cfg, nil)
	done := make(chan error, 1)
	start := time.Now()
	go func() { _, err := c.Token(t.Context(), testName); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("err = %v, want ErrUnavailable", err)
		}
		assertNoLeak(t, err.Error())
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("Token() took %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Token() still waiting on a hung Vault after 5s")
	}
}

func TestDeniedReadIsCachedWithoutLoginStorm(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	f.set(func(f *fakeVault) { f.denyAll = true })
	for range 5 {
		if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrDenied) {
			t.Fatalf("err = %v, want ErrDenied", err)
		}
	}
	if logins, reads := f.counts(); logins != 2 || reads != 2 {
		t.Errorf("logins, reads = %d, %d, want 2, 2: one re-login for the first 403", logins, reads)
	}

	clk.advance(deniedTTL)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if logins, reads := f.counts(); logins != 3 || reads != 4 {
		t.Errorf("after the denial expires: logins, reads = %d, %d, want 3, 4", logins, reads)
	}

	f.set(func(f *fakeVault) { f.denyAll = false })
	clk.advance(deniedTTL)
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() after the policy is fixed = %q, %v", got, err)
	}
}

func TestDeniedLoginIsRememberedClientWide(t *testing.T) {
	f, c, clk := setup(t)
	names := []string{testName, "other@example.com", "third@example.com"}
	for _, n := range names {
		f.put(n, map[string]any{"oauth_token": setupTok})
	}
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	// past the token's expiry, so the next read needs a login
	clk.advance(10 * time.Minute)
	f.set(func(f *fakeVault) { f.loginFail, f.loginStatus = 100, http.StatusForbidden })
	for i := range 6 {
		_, err := c.Token(t.Context(), names[i%len(names)])
		if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "HTTP 403: permission denied") {
			t.Fatalf("err = %v, want ErrDenied keeping Vault's message", err)
		}
		assertNoLeak(t, err.Error())
	}
	if logins, _ := f.counts(); logins != 2 {
		t.Errorf("logins = %d, want 2: the first, then one denied", logins)
	}

	clk.advance(deniedTTL)
	if _, err := c.Token(t.Context(), "fourth@example.com"); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if logins, _ := f.counts(); logins != 3 {
		t.Errorf("logins after deniedTTL = %d, want 3", logins)
	}

	f.set(func(f *fakeVault) { f.loginFail = 0 })
	clk.advance(deniedTTL)
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() after the role is fixed = %q, %v", got, err)
	}
}

func TestRunRetriesDeniedLogin(t *testing.T) {
	isolateEnv(t)
	f, srv := newFakeVault(t)
	f.set(func(f *fakeVault) { f.loginFail, f.loginStatus = 1, http.StatusForbidden })
	c, err := New(testConfig(t, srv.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(10 * time.Second)
	for c.Ready() != nil {
		if time.Now().After(deadline) {
			t.Fatal("Run did not retry a denied login within 10s")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestReloginWhenYoungTokenRevoked(t *testing.T) {
	f, c, clk := setup(t)
	c.cfg.CacheTTL = 10 * time.Second
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { f.tokens = map[string]bool{} })
	clk.advance(11 * time.Second)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatalf("Token() after a revocation 11s into the token's life = %v", err)
	}
	if logins, reads := f.counts(); logins != 2 || reads != 3 {
		t.Errorf("logins, reads = %d, %d, want 2, 3", logins, reads)
	}
}

func TestPolicyDenialCannotStormLogins(t *testing.T) {
	f, c, clk := setup(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	if _, err := c.Token(t.Context(), "seed@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	clk.advance(time.Hour)
	f.set(func(f *fakeVault) { f.denyAll = true })
	for i := range 10 {
		if _, err := c.Token(t.Context(), fmt.Sprintf("n%d@example.com", i)); !errors.Is(err, ErrDenied) {
			t.Fatalf("err = %v, want ErrDenied", err)
		}
		clk.advance(time.Second)
	}
	if logins, _ := f.counts(); logins != 2 {
		t.Errorf("logins = %d, want 2: the first, then one re-login for the first 403", logins)
	}
	clk.advance(minReloginAge)
	if _, err := c.Token(t.Context(), "late@example.com"); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if logins, _ := f.counts(); logins != 3 {
		t.Errorf("logins after the rate limit = %d, want 3", logins)
	}
}

func TestStaleServedAtOnceWhileRefreshHangs(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	var hang atomic.Bool
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() && r.Method == http.MethodGet {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	cfg := testConfig(t, srv.URL)
	cfg.RequestTimeout = time.Minute
	c, clk := newClient(t, cfg, nil)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() = %q, %v; want the cached token", got, err)
	}

	hang.Store(true)
	clk.advance(unavailableBackoff)
	done := make(chan error, 1)
	go func() {
		got, err := c.Token(t.Context(), testName)
		if err == nil && got != setupTok {
			err = fmt.Errorf("got %q", got)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Token() = %v, want the cached token", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatalf("Token() waited on a hung refresh despite a servable cached copy (then %v)", <-done)
	}
	close(release)
	waitIdle(t, c)
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2 reaching the fake", reads)
	}
}

// gatedVault fronts f; while hang is set, KV reads wait for release and then reach f.
func gatedVault(t *testing.T, f *fakeVault) (url string, hang *atomic.Bool, release func()) {
	t.Helper()
	hang = new(atomic.Bool)
	ch := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() && r.Method == http.MethodGet {
			select {
			case <-ch:
			case <-r.Context().Done():
				return
			}
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(release)
	return srv.URL, hang, release
}

func TestConcurrentRevocationOnTwoPathsSharesOneLogin(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	var armed atomic.Bool
	var both sync.WaitGroup
	both.Add(2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if armed.Load() && r.Method == http.MethodGet && r.Header.Get("X-Vault-Token") == "hvs.token-1" {
			// both 403s are answered together, then the second lands while the first re-login runs
			both.Done()
			waited := make(chan struct{})
			go func() { both.Wait(); close(waited) }()
			select {
			case <-waited:
			case <-time.After(5 * time.Second):
				t.Errorf("only one 403 arrived within 5s")
			}
			if strings.HasSuffix(r.URL.Path, "/b@example.com") {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if armed.Load() && r.Method != http.MethodGet {
			time.Sleep(300 * time.Millisecond)
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c, clk := newClient(t, testConfig(t, srv.URL), nil)
	names := []string{"a@example.com", "b@example.com"}
	for _, n := range names {
		f.put(n, map[string]any{"oauth_token": setupTok})
	}
	if _, err := c.Token(t.Context(), names[0]); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Hour)
	f.set(func(f *fakeVault) { f.tokens = map[string]bool{} })
	armed.Store(true)
	errs := make(chan error, len(names))
	for _, n := range names {
		go func() { _, err := c.Token(t.Context(), n); errs <- err }()
	}
	for range names {
		if err := <-errs; err != nil {
			t.Errorf("Token() = %v, want both readers served after one re-login", err)
		}
	}
	if logins, _ := f.counts(); logins != 2 {
		t.Errorf("logins = %d, want 2: the first, then one shared re-login", logins)
	}
}

func TestHungRefreshParksNoGoroutinePerRequest(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	url, hang, release := gatedVault(t, f)
	cfg := testConfig(t, url)
	cfg.RequestTimeout = time.Minute
	c, clk := newClient(t, cfg, nil)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
		t.Fatalf("Token() = %q, %v; want the cached token", got, err)
	}

	hang.Store(true)
	clk.advance(unavailableBackoff)
	before := runtime.NumGoroutine()
	for range 50 {
		if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
			t.Fatalf("Token() = %q, %v; want the cached token", got, err)
		}
	}
	if n := runtime.NumGoroutine() - before; n > 10 {
		t.Errorf("%d goroutines left behind by 50 requests during one hung refresh", n)
	}
	release()
	waitFor(t, func() bool { _, reads := f.counts(); return reads >= 3 })
	time.Sleep(50 * time.Millisecond)
	if _, reads := f.counts(); reads != 3 {
		t.Errorf("reads = %d, want 3: one refresh for the hung window", reads)
	}
}

func TestFirstHangServesStaleWithinBound(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	url, hang, release := gatedVault(t, f)
	cfg := testConfig(t, url)
	cfg.RequestTimeout = time.Minute
	c, clk := newClient(t, cfg, nil)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	// past the TTL after a healthy period: no refresh has failed yet
	clk.advance(6 * time.Minute)
	hang.Store(true)
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		got, err := c.Token(t.Context(), testName)
		if err == nil && got != setupTok {
			err = fmt.Errorf("got %q", got)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Token() = %v, want the cached token", err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("Token() took %v", d)
		}
	case <-time.After(5 * time.Second):
		release()
		err := <-done
		t.Fatalf("Token() waited on a hung refresh despite a servable cached copy (then %v)", err)
	}

	f.set(func(f *fakeVault) { delete(f.secrets, kvPrefix+testName) })
	release()
	waitIdle(t, c)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound once the refresh found the secret deleted", err)
	}
}

func TestLoginRejectedIsNotDenied(t *testing.T) {
	f, c, clk := setup(t)
	c.cfg.K8sMount = "kubernetes/wrong"
	f.set(func(f *fakeVault) { f.wantBadRoutes = true })
	badRoutes := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.badRoutes }
	for _, name := range []string{testName, "other@example.com", "third@example.com"} {
		_, err := c.Token(t.Context(), name)
		if !errors.Is(err, ErrLoginRejected) || errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("err = %v, want ErrLoginRejected keeping the status", err)
		}
		assertNoLeak(t, err.Error())
	}
	if n := badRoutes(); n != 1 {
		t.Errorf("login attempts = %d, want 1 within deniedTTL", n)
	}
	clk.advance(deniedTTL)
	if _, err := c.Token(t.Context(), testName); !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("err = %v, want ErrLoginRejected", err)
	}
	if n := badRoutes(); n != 2 {
		t.Errorf("login attempts after deniedTTL = %d, want 2", n)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 10s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitIdle waits until no refresh is in flight.
func waitIdle(t *testing.T, c *Client) {
	t.Helper()
	waitFor(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return len(c.reads) == 0 })
}

func TestFailedReloginKeepsSecondPathStale(t *testing.T) {
	f, c, clk := setup(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	names := []string{"a@example.com", "b@example.com"}
	for _, n := range names {
		f.put(n, map[string]any{"oauth_token": setupTok})
		if _, err := c.Token(t.Context(), n); err != nil {
			t.Fatal(err)
		}
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) {
		f.tokens = map[string]bool{}
		f.loginFail, f.loginStatus = 1, http.StatusServiceUnavailable
	})
	for _, n := range names {
		if got, err := c.Token(t.Context(), n); err != nil || got != setupTok {
			t.Fatalf("Token(%s) = %q, %v; want the cached token while re-login is unavailable", n, got, err)
		}
		clk.advance(time.Second)
	}
	if logins, _ := f.counts(); logins != 2 {
		t.Errorf("logins = %d, want 2: the first, then one failed re-login", logins)
	}
	c.mu.Lock()
	e := c.cache[c.subscriptionPath(names[1])]
	c.mu.Unlock()
	if e.err != nil {
		t.Fatalf("second path cached %v, want its stale copy kept", e.err)
	}

	f.put(names[1], map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	clk.advance(unavailableBackoff)
	if _, err := c.Token(t.Context(), names[1]); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, c)
	if got, err := c.Token(t.Context(), names[1]); err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() after Vault recovered = %q, %v; want the fresh token", got, err)
	}
	if logins, _ := f.counts(); logins != 3 {
		t.Errorf("logins = %d, want 3 after recovery", logins)
	}
}

func TestForcedLoginIsNotRateLimitedByDeniedRelogin(t *testing.T) {
	f, c, clk := setup(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) { f.tokens = map[string]bool{} })
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, c)
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()

	// park the next 403 re-login's flight at its first clock read, in tokenValid with c.mu held
	var gate sync.Once
	entered, release := make(chan struct{}), make(chan struct{})
	c.now = func() time.Time {
		gate.Do(func() {
			close(entered)
			<-release
		})
		return clk.now()
	}
	denied := make(chan error, 1)
	go func() { _, err := c.relogin(t.Context(), tok, loginDenied); denied <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("denied re-login never read the clock")
	}
	forced := make(chan error, 1)
	fctx := &doneSignal{Context: t.Context(), called: make(chan struct{})}
	go func() { _, err := c.relogin(fctx, "", loginForced); forced <- err }()
	select {
	case <-fctx.called:
	case <-time.After(5 * time.Second):
		t.Fatal("forced login never registered its flight")
	}
	close(release)

	for name, ch := range map[string]chan error{"denied": denied, "forced": forced} {
		select {
		case err := <-ch:
			if name == "denied" && !errors.Is(err, ErrDenied) {
				t.Errorf("403 re-login within minReloginAge = %v, want ErrDenied", err)
			}
			if name == "forced" && err != nil {
				t.Errorf("forced login = %v, want a fresh login", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s re-login did not return within 5s", name)
		}
	}
	if logins, _ := f.counts(); logins != 3 {
		t.Errorf("logins = %d, want 3: first, 403 re-login, forced", logins)
	}
}

// doneSignal closes called on the first Done call; relogin first calls Done
// once its flight is registered.
type doneSignal struct {
	context.Context
	once   sync.Once
	called chan struct{}
}

func (d *doneSignal) Done() <-chan struct{} {
	d.once.Do(func() { close(d.called) })
	return d.Context.Done()
}

func TestUnavailableDeniedReloginDoesNotOutliveNewerLogin(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	var park atomic.Bool
	arrived, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && park.CompareAndSwap(true, false) {
			close(arrived)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"errors": []string{"unavailable"}})
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c, _ := newClient(t, testConfig(t, srv.URL), nil)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()

	park.Store(true)
	denied := make(chan error, 1)
	go func() { _, err := c.relogin(t.Context(), tok, loginDenied); denied <- err }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("403 re-login never reached Vault")
	}
	if _, err := c.relogin(t.Context(), "", loginForced); err != nil {
		t.Fatalf("forced login = %v, want a fresh login", err)
	}
	close(release)
	select {
	case err := <-denied:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("403 re-login = %v, want ErrUnavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("403 re-login did not return within 5s")
	}
	c.mu.Lock()
	stale := c.deniedReloginErr
	c.mu.Unlock()
	if stale != nil {
		t.Errorf("deniedReloginErr = %v, want nil after a newer login", stale)
	}

	f.set(func(f *fakeVault) { f.tokens = map[string]bool{} })
	if _, err := c.Token(t.Context(), "b@example.com"); !errors.Is(err, ErrDenied) {
		t.Fatalf("403 on the newer token within minReloginAge = %v, want ErrDenied", err)
	}
}

func TestSequential403sOnDifferentPaths(t *testing.T) {
	f, c, clk := setup(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	for _, n := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		f.put(n, map[string]any{"oauth_token": setupTok})
	}
	if _, err := c.Token(t.Context(), "seed@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	revoke := func() { f.set(func(f *fakeVault) { f.tokens = map[string]bool{} }) }

	revoke()
	if _, err := c.Token(t.Context(), "a@example.com"); err != nil {
		t.Fatalf("first 403: %v, want a re-login", err)
	}
	revoke()
	clk.advance(minReloginAge - time.Second)
	if _, err := c.Token(t.Context(), "b@example.com"); !errors.Is(err, ErrDenied) {
		t.Fatalf("second 403 within minReloginAge: %v, want ErrDenied", err)
	}
	if logins, _ := f.counts(); logins != 2 {
		t.Errorf("logins within minReloginAge = %d, want 2", logins)
	}
	clk.advance(2 * time.Second)
	if _, err := c.Token(t.Context(), "c@example.com"); err != nil {
		t.Fatalf("403 past minReloginAge: %v, want a re-login", err)
	}
	if logins, _ := f.counts(); logins != 3 {
		t.Errorf("logins past minReloginAge = %d, want 3", logins)
	}
}

func TestHTTPClientTrustsVaultCACert(t *testing.T) {
	isolateEnv(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	get := func(c *http.Client) error {
		resp, err := c.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	c, err := HTTPClient(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := get(c); err == nil {
		t.Fatal("untrusted certificate accepted without VAULT_CACERT")
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULT_CACERT", ca)
	if c, err = HTTPClient(false); err != nil {
		t.Fatal(err)
	}
	if c.Timeout != 0 {
		t.Errorf("Timeout = %v, want none so the caller's applies", c.Timeout)
	}
	if err := get(c); err != nil {
		t.Errorf("GET with VAULT_CACERT: %v", err)
	}
}

func TestHTTPClientRejectsSkipVerifyWithoutOptIn(t *testing.T) {
	isolateEnv(t)
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	if _, err := HTTPClient(false); err == nil || !strings.Contains(err.Error(), "VAULT_SKIP_VERIFY") {
		t.Errorf("HTTPClient() err = %v, want one naming VAULT_SKIP_VERIFY", err)
	}
	if _, err := HTTPClient(true); err != nil {
		t.Errorf("with VAULT_ALLOW_INSECURE_HTTP: HTTPClient() = %v", err)
	}
}

func TestInvalidateRereadsAtOnce(t *testing.T) {
	f, c, _ := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	c.Invalidate(testName, setupTok)
	got, err := c.Token(t.Context(), testName)
	if err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() after Invalidate = %q, %v; want the rotated token within the TTL", got, err)
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2", reads)
	}
	c.Invalidate("bad/name", setupTok)
}

func TestInvalidateIgnoresStaleRejection(t *testing.T) {
	f, c, _ := setup(t)
	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	c.Invalidate(testName, setupTok)
	got, err := c.Token(t.Context(), testName)
	if err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() = %q, %v", got, err)
	}
	if _, reads := f.counts(); reads != 1 {
		t.Errorf("reads = %d, want 1: a rejection of an older token must not evict the newer one", reads)
	}
}

func TestInvalidateBurstReadsOnce(t *testing.T) {
	f, c, _ := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			c.Invalidate(testName, setupTok)
			if got, err := c.Token(context.Background(), testName); err != nil || got != "sk-ant-oat01-rotated" {
				errs <- fmt.Errorf("Token() = %q, %v", got, err)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: %d rejections of one token must share one re-read", reads, n)
	}
}

// recv receives from ch, failing the test if nothing arrives in time.
func recv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting on a channel")
	}
	var zero T
	return zero
}

// heldVault fronts f; while hold is set, a KV read answers with the secret as
// it was when the read arrived, once release closes.
func heldVault(t *testing.T, f *fakeVault) (url string, hold *atomic.Bool, arrived <-chan struct{}, release chan struct{}) {
	t.Helper()
	hold = new(atomic.Bool)
	arr := make(chan struct{}, 1)
	release = make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hold.Load() || r.Method != http.MethodGet {
			f.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		f.ServeHTTP(rec, r)
		arr <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hold, arr, release
}

func TestInvalidateBeatsReadInFlight(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	url, hold, arrived, release := heldVault(t, f)
	c, clk := newClient(t, testConfig(t, url), nil)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)

	hold.Store(true)
	old := make(chan string, 1)
	go func() {
		v, _ := c.Token(context.Background(), testName)
		old <- v
	}()
	recv(t, arrived)
	hold.Store(false)
	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	c.Invalidate(testName, setupTok)

	got, err := c.Token(t.Context(), testName)
	if err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() = %q, %v; want a new read, not the one in flight before Invalidate", got, err)
	}
	close(release)
	if v := recv(t, old); v != setupTok {
		t.Errorf("in-flight caller got %q, want the value its read saw", v)
	}
	waitIdle(t, c)
	got, err = c.Token(t.Context(), testName)
	if err != nil || got != "sk-ant-oat01-rotated" {
		t.Errorf("Token() after the old read finished = %q, %v; it must not have refilled the cache", got, err)
	}
	if _, reads := f.counts(); reads != 3 {
		t.Errorf("reads = %d, want 3", reads)
	}
}

func TestInvalidateLeavesReadInFlightAlone(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.put(testName, map[string]any{"oauth_token": "sk-ant-oat01-rotated"})
	url, hold, arrived, release := heldVault(t, f)
	c, _ := newClient(t, testConfig(t, url), nil)

	hold.Store(true)
	first := make(chan string, 1)
	go func() {
		v, _ := c.Token(context.Background(), testName)
		first <- v
	}()
	recv(t, arrived)
	hold.Store(false)
	c.Invalidate(testName, setupTok)
	close(release)
	if v := recv(t, first); v != "sk-ant-oat01-rotated" {
		t.Fatalf("in-flight caller got %q", v)
	}
	waitIdle(t, c)
	if got, err := c.Token(t.Context(), testName); err != nil || got != "sk-ant-oat01-rotated" {
		t.Fatalf("Token() = %q, %v", got, err)
	}
	if _, reads := f.counts(); reads != 1 {
		t.Errorf("reads = %d, want 1: the read in flight must have filled the cache", reads)
	}
}

func TestInvalidateDeadTokenReadsOncePerWindow(t *testing.T) {
	f, c, clk := setup(t)
	f.put(testName, map[string]any{"oauth_token": setupTok})
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		c.Invalidate(testName, setupTok)
		if got, err := c.Token(t.Context(), testName); err != nil || got != setupTok {
			t.Fatalf("Token() = %q, %v", got, err)
		}
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: a token Vault still holds is re-read once per window", reads)
	}
	clk.advance(reinvalidateAfter)
	c.Invalidate(testName, setupTok)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	if _, reads := f.counts(); reads != 3 {
		t.Errorf("reads = %d, want 3 after the window", reads)
	}
}

// queuedVault fronts f; while hold is set, each KV read arrives on the
// returned channel and is answered when the channel it carries is closed.
func queuedVault(t *testing.T, f *fakeVault) (url string, hold *atomic.Bool, arrived <-chan chan struct{}) {
	t.Helper()
	hold = new(atomic.Bool)
	arr := make(chan chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hold.Load() || r.Method != http.MethodGet {
			f.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		f.ServeHTTP(rec, r)
		release := make(chan struct{})
		arr <- release
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hold, arr
}

func TestInvalidatedFlightEndingKeepsNewerFlightShared(t *testing.T) {
	isolateEnv(t)
	f, _ := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 86400 })
	f.put(testName, map[string]any{"oauth_token": setupTok})
	url, hold, arrived := queuedVault(t, f)
	c, clk := newClient(t, testConfig(t, url), nil)
	if _, err := c.Token(t.Context(), testName); err != nil {
		t.Fatal(err)
	}
	clk.advance(2 * time.Hour)

	hold.Store(true)
	old := make(chan struct{})
	go func() {
		defer close(old)
		_, _ = c.Token(context.Background(), testName)
	}()
	relOld := recv(t, arrived)
	c.Invalidate(testName, setupTok)
	newer := make(chan struct{})
	go func() {
		defer close(newer)
		_, _ = c.Token(context.Background(), testName)
	}()
	relNewer := recv(t, arrived)
	close(relOld)
	recv(t, old)
	hold.Store(false)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, _ = c.Token(ctx, testName)
	close(relNewer)
	recv(t, newer)
	waitIdle(t, c)
	if _, reads := f.counts(); reads != 3 {
		t.Errorf("reads = %d, want 3: a caller during the newer read must share it", reads)
	}
}
