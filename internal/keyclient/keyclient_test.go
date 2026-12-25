package keyclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	saJWT      = "sa-jwt-secret-value"
	vaultToken = "hvs.vault-token-secret"
	idJWT      = "eyJ.identity-jwt-secret.sig"
	theKey     = "sk-ccp-thekeysecret"
)

type fakes struct {
	vault, proxy *httptest.Server
	mu           sync.Mutex
	logins       int
	loginBody    map[string]string
	loginPath    string
	idToken      string
	idPath       string
	namespace    string
	auth         string
	exchangeBody map[string]string
	calls        []string
	revoked      []string

	loginStatus, idStatus, exchangeStatus, revokeStatus int
	loginErrs                                           []string
	exchangeMsg                                         string
	idBlock                                             chan struct{}
}

func newFakes(t *testing.T) *fakes {
	t.Helper()
	f := &fakes{}
	f.vault = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.idBlock != nil && strings.HasPrefix(r.URL.Path, "/v1/identity/oidc/token/") {
			select {
			case <-f.idBlock:
			case <-r.Context().Done():
			}
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/login"):
			f.logins++
			f.calls = append(f.calls, "login")
			f.loginPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&f.loginBody)
			if f.loginStatus != 0 {
				w.WriteHeader(f.loginStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": f.loginErrs})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": vaultToken}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/identity/oidc/token/"):
			f.calls = append(f.calls, "identity")
			f.idPath = r.URL.Path
			f.idToken = r.Header.Get("X-Vault-Token")
			f.namespace = r.Header.Get("X-Vault-Namespace")
			if f.idStatus != 0 {
				w.WriteHeader(f.idStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied for " + f.idToken}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": idJWT}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/token/revoke-self":
			f.calls = append(f.calls, "revoke")
			f.revoked = append(f.revoked, r.Header.Get("X-Vault-Token"))
			if f.revokeStatus != 0 {
				w.WriteHeader(f.revokeStatus)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	f.proxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/ccproxy/v1/keys" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&f.exchangeBody)
		w.Header().Set("Content-Type", "application/json")
		if f.exchangeStatus != 0 {
			w.WriteHeader(f.exchangeStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]string{"type": "permission_error", "message": f.exchangeMsg}})
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "k1", "key": theKey, "expires_at": "2026-12-29T00:00:00Z"})
	}))
	t.Cleanup(f.vault.Close)
	t.Cleanup(f.proxy.Close)
	return f
}

func (f *fakes) config(t *testing.T) Config {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(saJWT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"VAULT_ADDR":                f.vault.URL + "/",
		"VAULT_ALLOW_INSECURE_HTTP": "true",
		"VAULT_K8S_TOKEN_PATH":      tok,
		"CCPROXY_URL":               f.proxy.URL,
		"CCPROXY_ROLE":              "agents",
	}
	cfg, err := FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func fetch(t *testing.T, cfg Config) (string, error) {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	c := &Client{Vault: &http.Client{}, Proxy: &http.Client{}}
	r, err := c.Fetch(context.Background(), cfg)
	return r.Key, err
}

func assertNoSecrets(t *testing.T, err error) {
	t.Helper()
	for _, s := range []string{saJWT, vaultToken, idJWT, theKey} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks a secret: %v", err)
		}
	}
}

func TestFetchFullFlow(t *testing.T) {
	f := newFakes(t)
	cfg := f.config(t)
	cfg.VaultNamespace = "team"
	cfg.TTL = "8h"
	key, err := fetch(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if key != theKey {
		t.Fatalf("key = %q", key)
	}
	if f.loginPath != "/v1/auth/kubernetes/login" || f.loginBody["role"] != "default" || f.loginBody["jwt"] != saJWT {
		t.Fatalf("login path %q body %v", f.loginPath, f.loginBody)
	}
	if f.idPath != "/v1/identity/oidc/token/ccproxy" || f.idToken != vaultToken || f.namespace != "team" {
		t.Fatalf("identity path %q token %q namespace %q", f.idPath, f.idToken, f.namespace)
	}
	if f.auth != "Bearer "+idJWT || f.exchangeBody["role"] != "agents" || f.exchangeBody["ttl"] != "8h" {
		t.Fatalf("exchange auth %q body %v", f.auth, f.exchangeBody)
	}
	if !slices.Equal(f.calls, []string{"login", "identity", "revoke"}) || !slices.Equal(f.revoked, []string{vaultToken}) {
		t.Fatalf("vault calls %q, revoked %q", f.calls, f.revoked)
	}
}

func TestFetchRevokeFailureIgnored(t *testing.T) {
	f := newFakes(t)
	f.revokeStatus = http.StatusForbidden
	key, err := fetch(t, f.config(t))
	if err != nil || key != theKey {
		t.Fatalf("key %q err %v", key, err)
	}
	if !slices.Equal(f.revoked, []string{vaultToken}) {
		t.Fatalf("revoked %q", f.revoked)
	}
}

func TestFetchCustomMountAndRoles(t *testing.T) {
	f := newFakes(t)
	cfg := f.config(t)
	cfg.K8sMount, cfg.K8sRole, cfg.OIDCRole = "k8s/a/b", "agent", "ccp"
	if _, err := fetch(t, cfg); err != nil {
		t.Fatal(err)
	}
	if f.loginPath != "/v1/auth/k8s/a/b/login" || f.loginBody["role"] != "agent" || f.idPath != "/v1/identity/oidc/token/ccp" {
		t.Fatalf("login %q role %q identity %q", f.loginPath, f.loginBody["role"], f.idPath)
	}
}

func TestFetchSkipsLoginWithVaultToken(t *testing.T) {
	f := newFakes(t)
	cfg := f.config(t)
	cfg.VaultToken = "hvs.given"
	cfg.TokenPath = filepath.Join(t.TempDir(), "missing")
	if _, err := fetch(t, cfg); err != nil {
		t.Fatal(err)
	}
	if f.logins != 0 || f.idToken != "hvs.given" || len(f.revoked) != 0 {
		t.Fatalf("logins = %d, identity token header %q, revoked %q", f.logins, f.idToken, f.revoked)
	}
}

func TestFetchStageErrors(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakes, cfg *Config)
		stage string
		want  string
	}{
		{"missing token file", func(_ *fakes, cfg *Config) { cfg.TokenPath = "/nonexistent/token" }, StageLogin, "read service-account token"},
		{"login denied echoing jwt", func(f *fakes, _ *Config) {
			f.loginStatus = http.StatusForbidden
			f.loginErrs = []string{"invalid role name", "bad jwt " + saJWT}
		}, StageLogin, "HTTP 403: invalid role name; bad jwt [redacted]"},
		{"identity denied echoing token", func(f *fakes, _ *Config) { f.idStatus = http.StatusForbidden }, StageIdentity, "HTTP 403: permission denied for [redacted]"},
		{"exchange forbidden", func(f *fakes, _ *Config) {
			f.exchangeStatus = http.StatusForbidden
			f.exchangeMsg = "role does not admit " + idJWT
		}, StageExchange, "HTTP 403: role does not admit [redacted]"},
		{"proxy down", func(f *fakes, cfg *Config) { cfg.ProxyURL = "http://127.0.0.1:1" }, StageExchange, "POST 127.0.0.1:1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakes(t)
			cfg := f.config(t)
			tc.setup(f, &cfg)
			_, err := fetch(t, cfg)
			var se *StageError
			if !errors.As(err, &se) || se.Stage != tc.stage {
				t.Fatalf("err = %v, want stage %q", err, tc.stage)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			assertNoSecrets(t, err)
			if tc.stage == StageIdentity && !slices.Equal(f.revoked, []string{vaultToken}) {
				t.Fatalf("revoked %q, want the login token", f.revoked)
			}
		})
	}
}

func TestFetchTimeout(t *testing.T) {
	f := newFakes(t)
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(block) })
	cfg := f.config(t)
	cfg.ProxyURL = slow.URL
	cfg.Timeout = 100 * time.Millisecond
	_, err := fetch(t, cfg)
	var se *StageError
	if !errors.As(err, &se) || se.Stage != StageExchange || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidate(t *testing.T) {
	base := func() Config {
		return Config{VaultAddr: "https://vault.example.com", ProxyURL: "http://ccproxy.example.com:8000/", Role: "agents", K8sMount: "kubernetes", OIDCRole: "ccproxy"}
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.ProxyURL != "http://ccproxy.example.com:8000" || c.Timeout != DefaultTimeout {
		t.Fatalf("normalised %q timeout %v", c.ProxyURL, c.Timeout)
	}
	cases := map[string]func(*Config){
		"VAULT_ADDR: not set":         func(c *Config) { c.VaultAddr = "" },
		"VAULT_ADDR must be https":    func(c *Config) { c.VaultAddr = "http://vault.example.com" },
		"CCPROXY_URL: not set":        func(c *Config) { c.ProxyURL = "" },
		"CCPROXY_URL: want":           func(c *Config) { c.ProxyURL = "https://u:p@ccproxy.example.com" },
		"no role":                     func(c *Config) { c.Role = "" },
		"VAULT_K8S_MOUNT":             func(c *Config) { c.K8sMount = "a/../b" },
		"CCPROXY_OIDC_ROLE":           func(c *Config) { c.OIDCRole = "x?y" },
		"--ttl \"500ms\"":             func(c *Config) { c.TTL = "500ms" },
		"--ttl \"forever\": want a d": func(c *Config) { c.TTL = "forever" },
	}
	for want, mut := range cases {
		c := base()
		mut(&c)
		err := c.Validate()
		var se *StageError
		if !errors.As(err, &se) || se.Stage != StageConfig || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestFromEnvDefaults(t *testing.T) {
	c, err := FromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if c.K8sMount != DefaultK8sMount || c.K8sRole != DefaultK8sRole || c.OIDCRole != DefaultOIDCRole || c.TokenPath != "" || c.AllowInsecureHTTP {
		t.Fatalf("defaults = %+v", c)
	}
	if _, err := FromEnv(func(k string) string {
		if k == "VAULT_ALLOW_INSECURE_HTTP" {
			return "maybe"
		}
		return ""
	}); err == nil {
		t.Fatal("bad VAULT_ALLOW_INSECURE_HTTP accepted")
	}
}

func TestFetchRevokesAfterIdentityTimeout(t *testing.T) {
	f := newFakes(t)
	f.idBlock = make(chan struct{})
	t.Cleanup(func() { close(f.idBlock) })
	cfg := f.config(t)
	cfg.Timeout = 100 * time.Millisecond
	_, err := fetch(t, cfg)
	var se *StageError
	if !errors.As(err, &se) || se.Stage != StageIdentity || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.revoked, []string{vaultToken}) {
		t.Fatalf("revoked %q, want the login token", f.revoked)
	}
}

func TestTokenPathFallback(t *testing.T) {
	dir := t.TempDir()
	sa := filepath.Join(dir, "sa")
	if err := os.WriteFile(sa, []byte(saJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	old := tokenCandidates
	t.Cleanup(func() { tokenCandidates = old })

	tokenCandidates = []string{filepath.Join(dir, "missing"), sa}
	if p, err := (&run{}).tokenPath(); err != nil || p != sa {
		t.Fatalf("missing projected token: path %q err %v", p, err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "token"), []byte(saJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	tokenCandidates = []string{filepath.Join(locked, "token"), sa}
	f := newFakes(t)
	cfg := f.config(t)
	cfg.TokenPath = ""
	_, err := fetch(t, cfg)
	var se *StageError
	if !errors.As(err, &se) || se.Stage != StageLogin || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("err = %v, want a login error naming permission denied", err)
	}
	if f.logins != 0 {
		t.Fatalf("logins = %d, want no fallback login", f.logins)
	}
}
