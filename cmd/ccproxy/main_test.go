package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/server"
)

const runMainEnv = "CCPROXY_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		return
	}
	if err := os.Setenv("METRICS_ADDR", "127.0.0.1:0"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func run(ctx context.Context, args ...string) (string, error) {
	var out syncBuffer
	err := runTo(ctx, &out, args...)
	return out.String(), err
}

func runTo(ctx context.Context, out io.Writer, args ...string) error {
	root := newRootCmd()
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs(args)
	return root.ExecuteContext(ctx)
}

// syncBuffer is a bytes.Buffer safe to read while the server writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestVersionFlag(t *testing.T) {
	out, err := run(t.Context(), "--version")
	if err != nil {
		t.Fatal(err)
	}
	if out != version+"\n" {
		t.Errorf("output = %q, want %q", out, version+"\n")
	}
}

func TestServeStopsCleanlyWhenCancelled(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	out, err := run(ctx, "serve")
	if err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(out, `"msg":"ccproxy listening"`) {
		t.Errorf("no startup log in %q", out)
	}
}

func TestServeReportsAddressInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	t.Setenv("LISTEN_ADDR", ln.Addr().String())

	if _, err := run(t.Context(), "serve"); err == nil {
		t.Fatal("serve succeeded on an address already in use")
	}
}

func TestSecondSignalKillsDrainingServer(t *testing.T) {
	const key = "sk-ccp-example"
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer upstream.Close()
	defer close(release)

	sum := sha256.Sum256([]byte(key))
	dev := filepath.Join(t.TempDir(), "dev.json")
	if err := os.WriteFile(dev, []byte(`{"subscription":{"name":"user@example.com","oauth_token":"sk-ant-oat01-example"},"key_sha256":["`+hex.EncodeToString(sum[:])+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], "serve")
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "LISTEN_ADDR=127.0.0.1:0", "UPSTREAM_URL="+upstream.URL,
		"DEV_CONFIG_FILE="+dev, "VAULT_ADDR=", "DB_HOST=", "OIDC_ISSUER_URL=")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read startup log: %v", err)
	}
	var started struct{ Addr string }
	if err := json.Unmarshal(line, &started); err != nil {
		t.Fatalf("startup log %q: %v", line, err)
	}

	// a request stuck upstream holds the drain open
	held, err := net.Dial("tcp", started.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if _, err := io.WriteString(held, "GET /v1/models HTTP/1.1\r\nHost: x\r\nX-Api-Key: "+key+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// net/http drops a request it finishes reading after shutdown starts, so wait until held is in its handler
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("held request did not reach upstream within 10s")
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, err := net.Dial("tcp", started.Addr)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener still open 10s after SIGTERM")
		}
	}

	// the first signal must start a drain, not end the process
	if err := held.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var ne net.Error
	if _, err := held.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("held connection read = %v, want a timeout while the server drains", err)
	}

	// repeat the signal: default handling returns shortly after the drain starts
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	giveUp := time.After(10 * time.Second)
	for done := false; !done; {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
			done = true
		case <-giveUp:
			t.Fatal("server still running 10s after repeated SIGTERMs")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("server ended with %v, want it killed by the second SIGTERM", cmd.ProcessState)
	}
}

func TestServeRejectsBadConfig(t *testing.T) {
	for _, tc := range []struct{ name, env, value string }{
		{"missing dev config", "DEV_CONFIG_FILE", "/nonexistent/dev.json"},
		{"bad upstream", "UPSTREAM_URL", "not-a-url"},
		{"bad drain timeout", "DRAIN_TIMEOUT", "forever"},
		{"bad vault addr", "VAULT_ADDR", "vault.example.com:8200"},
		{"bad vault cache ttl", "VAULT_CACHE_TTL", "0s"},
		{"bad vault request timeout", "VAULT_REQUEST_TIMEOUT", "0s"},
		{"http vault addr", "VAULT_ADDR", "http://vault.example.com:8200"},
		{"bad insecure flag", "VAULT_ALLOW_INSECURE_HTTP", "maybe"},
		{"missing pricing file", "PRICING_FILE", "/nonexistent/pricing.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
			t.Setenv(tc.env, tc.value)
			if _, err := run(t.Context(), "serve"); err == nil {
				t.Fatal("serve succeeded")
			}
		})
	}
}

func TestServeRejectsInvalidPricingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pricing.json")
	if err := os.WriteFile(path, []byte(`{"claude-opus-4-8": {"input": -1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("PRICING_FILE", path)
	_, err := run(t.Context(), "serve")
	if err == nil || !strings.Contains(err.Error(), "pricing file") {
		t.Fatalf("serve error = %v, want a pricing file error", err)
	}
}

func TestServeRejectsDBWithoutVault(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("DB_HOST", "db.example.com")
	t.Setenv("DB_NAME", "ccproxy")
	const want = "DB_HOST is set but VAULT_ADDR is not"
	if _, err := run(t.Context(), "serve"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("serve err = %v, want the config error %q", err, want)
	}
}

func TestServeRejectsDevConfigWithDB(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "dev.json")
	content := `{"subscription":{"name":"user@example.com"},"key_sha256":["` + strings.Repeat("0", 64) + `"]}`
	if err := os.WriteFile(dev, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"LISTEN_ADDR": "127.0.0.1:0", "DEV_CONFIG_FILE": dev,
		"VAULT_ADDR": "https://vault.example.com:8200", "VAULT_DB_CREDENTIALS_PATH": "service/ccproxy/postgres",
		"DB_HOST": "db.example.com", "DB_NAME": "ccproxy",
	} {
		t.Setenv(k, v)
	}
	const want = "unset it when DB_HOST is set"
	if _, err := run(t.Context(), "serve"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("serve err = %v, want %q", err, want)
	}
}

func TestRunServeClosesOpenStoreOnShutdown(t *testing.T) {
	s := &fakeStore{}
	db := newDBOpener(func(context.Context, bool) (dbStore, error) { return s, nil }, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	err := runServe(ctx, nil, db, func(ctx context.Context) error {
		for db.Ready() != nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-ctx.Done()
		return nil
	})
	if err != nil {
		t.Fatalf("runServe: %v", err)
	}
	if n := s.closed.Load(); n != 1 {
		t.Errorf("store closed %d times, want once", n)
	}
	if err := db.Ready(); !errors.Is(err, errDBNotOpen) {
		t.Errorf("Ready() after runServe = %v, want errDBNotOpen", err)
	}
}

func TestRunServeStopsOpenerWhenServeFails(t *testing.T) {
	var attempts atomic.Int32
	db := newDBOpener(func(context.Context, bool) (dbStore, error) {
		attempts.Add(1)
		return nil, errors.New("connection refused")
	}, slog.New(slog.DiscardHandler))
	db.minBackoff, db.maxBackoff = time.Hour, time.Hour

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	done := make(chan error, 1)
	go func() {
		done <- runServe(t.Context(), nil, db, func(ctx context.Context) error {
			for attempts.Load() == 0 {
				time.Sleep(time.Millisecond)
			}
			return server.Serve(ctx, ln, http.NotFoundHandler(), server.Options{})
		})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("runServe returned nil, want the listener error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runServe hung after serve failed while the database was retrying")
	}
}

func TestServeRequiresDevTokenWithoutVault(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "dev.json")
	content := `{"subscription":{"name":"user@example.com"},"key_sha256":["` + strings.Repeat("0", 64) + `"]}`
	if err := os.WriteFile(dev, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("DEV_CONFIG_FILE", dev)
	t.Setenv("VAULT_ADDR", "")
	if _, err := run(t.Context(), "serve"); err == nil || !strings.Contains(err.Error(), "oauth_token is required") {
		t.Fatalf("serve err = %v, want a missing oauth_token error", err)
	}
}

func TestServeReadsSetupTokenFromVault(t *testing.T) {
	const key = "sk-ccp-example"
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/kubernetes/login":
			_, _ = io.WriteString(w, `{"auth":{"client_token":"vault-token","lease_duration":600}}`)
		case r.URL.Path == "/v1/kv/data/service/ccproxy/subscriptions/user@example.com" && r.Header.Get("X-Vault-Token") == "vault-token":
			_, _ = io.WriteString(w, `{"data":{"data":{"oauth_token":"sk-ant-oat01-from-vault"}}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":["permission denied"]}`)
		}
	}))
	defer vaultSrv.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	sum := sha256.Sum256([]byte(key))
	dev := filepath.Join(dir, "dev.json")
	if err := os.WriteFile(dev, []byte(`{"subscription":{"name":"user@example.com"},"key_sha256":["`+hex.EncodeToString(sum[:])+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	jwt := filepath.Join(dir, "jwt")
	if err := os.WriteFile(jwt, []byte("example-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	for k, v := range map[string]string{
		"LISTEN_ADDR": addr, "UPSTREAM_URL": upstream.URL, "DEV_CONFIG_FILE": dev,
		"VAULT_ADDR": vaultSrv.URL, "VAULT_ALLOW_INSECURE_HTTP": "true", "VAULT_K8S_TOKEN_PATH": jwt, "VAULT_TOKEN": "", "VAULT_NAMESPACE": "",
		"VAULT_MAX_RETRIES": "0", "VAULT_AGENT_ADDR": "", "VAULT_CACERT": "", "VAULT_K8S_MOUNT": "",
	} {
		t.Setenv(k, v)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := run(ctx, "serve"); done <- err }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()

	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := http.Get("http://" + addr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("readyz not 200 within 10s of start")
		}
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "Bearer sk-ant-oat01-from-vault" {
		t.Errorf("upstream saw %d %q, want the Vault setup-token", resp.StatusCode, body)
	}
}

func TestServeRejectsDevTokenWithVault(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "dev.json")
	content := `{"subscription":{"name":"user@example.com","oauth_token":"sk-ant-oat01-example"},"key_sha256":["` + strings.Repeat("0", 64) + `"]}`
	if err := os.WriteFile(dev, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("DEV_CONFIG_FILE", dev)
	t.Setenv("VAULT_ADDR", "https://vault.example.com:8200")
	t.Setenv("VAULT_AGENT_ADDR", "")
	t.Setenv("VAULT_SKIP_VERIFY", "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := run(ctx, "serve")
	if err == nil || !strings.Contains(err.Error(), "oauth_token must be omitted when VAULT_ADDR is set") {
		t.Fatalf("serve err = %v, want a conflicting oauth_token error", err)
	}
	if strings.Contains(err.Error(), "sk-ant-oat01-example") || strings.Contains(err.Error(), "user@example.com") {
		t.Errorf("error %q leaks the dev config", err)
	}
}

func TestServeStaysUpWhileDatabaseDown(t *testing.T) {
	var dbReads atomic.Int32
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/kubernetes/login":
			_, _ = io.WriteString(w, `{"auth":{"client_token":"vault-token","lease_duration":600}}`)
		case r.URL.Path == "/v1/kv/data/service/ccproxy/postgres" && r.Header.Get("X-Vault-Token") == "vault-token":
			dbReads.Add(1)
			_, _ = io.WriteString(w, `{"data":{"data":{"username":"ccproxy","password":"example-password"}}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":["permission denied"]}`)
		}
	}))
	defer vaultSrv.Close()

	dir := t.TempDir()
	jwt := filepath.Join(dir, "jwt")
	if err := os.WriteFile(jwt, []byte("example-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	free := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		return ln.Addr().String()
	}
	addr := free()
	_, dbPort, _ := net.SplitHostPort(free())
	for k, v := range map[string]string{
		"LISTEN_ADDR": addr, "DEV_CONFIG_FILE": "",
		"VAULT_ADDR": vaultSrv.URL, "VAULT_ALLOW_INSECURE_HTTP": "true", "VAULT_K8S_TOKEN_PATH": jwt, "VAULT_TOKEN": "", "VAULT_NAMESPACE": "",
		"VAULT_MAX_RETRIES": "0", "VAULT_AGENT_ADDR": "", "VAULT_CACERT": "", "VAULT_K8S_MOUNT": "",
		"VAULT_DB_CREDENTIALS_PATH": "service/ccproxy/postgres",
		"DB_HOST":                   "127.0.0.1", "DB_PORT": dbPort, "DB_NAME": "ccproxy", "DB_SSLMODE": "disable",
	} {
		t.Setenv(k, v)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	var out syncBuffer
	go func() { done <- runTo(ctx, &out, "serve") }()

	get := func(path string) (int, string) {
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			return 0, err.Error()
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if code, _ := get("/healthz"); code == http.StatusOK && dbReads.Load() > 0 && strings.Contains(out.String(), "database open failed") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("healthz not 200 or database open failure not logged within 10s of start")
		}
	}
	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "database") {
		t.Errorf("readyz = %d %q, want 503 naming the database", code, body)
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", "sk-ccp-example")
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Errorf("request: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("request while the database is down = %d, want 503 (fail closed)", resp.StatusCode)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop while the database was down")
	}
	if strings.Contains(out.String(), "example-password") {
		t.Errorf("log holds the password: %s", out.String())
	}
}

func TestProxyOptionsZeroBodyDisablesBuffering(t *testing.T) {
	f := config.Failover{Cooldown: time.Minute, MaxCooldown: time.Hour}
	if got := proxyOptions(f).MaxReplayBody; got >= 0 {
		t.Errorf("MaxReplayBody = %d for FAILOVER_MAX_BODY_BYTES=0, want negative so the proxy default does not apply", got)
	}
	f.MaxBodyBytes, f.BodyBudgetBytes = 1024, 4096
	if o := proxyOptions(f); o.MaxReplayBody != 1024 || o.ReplayBudget != 4096 || o.Cooldown != time.Minute || o.MaxCooldown != time.Hour {
		t.Errorf("proxyOptions = %+v", o)
	}
}
