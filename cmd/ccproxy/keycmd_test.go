package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	keyVaultToken = "hvs.cmd-vault-token"
	keyJWT        = "eyJ.cmd-identity-jwt.sig"
	keyValue      = "sk-ccp-cmdkey"
)

type execCall struct {
	argv0 string
	argv  []string
	env   []string
}

type keyEnvT struct {
	env      map[string]string
	exchange int
	execs    []execCall
	execErr  error
	self     string
}

func newKeyTest(t *testing.T) *keyEnvT {
	t.Helper()
	k := &keyEnvT{}
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != keyVaultToken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": keyJWT}})
	}))
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+keyJWT {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if k.exchange != 0 {
			w.WriteHeader(k.exchange)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"x","message":"nope"}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"k1","key":"` + keyValue + `","expires_at":"2026-12-29T00:00:00Z"}`))
	}))
	t.Cleanup(vaultSrv.Close)
	t.Cleanup(proxySrv.Close)
	k.env = map[string]string{
		"VAULT_ADDR":                vaultSrv.URL,
		"VAULT_TOKEN":               keyVaultToken,
		"VAULT_ALLOW_INSECURE_HTTP": "true",
		"CCPROXY_URL":               proxySrv.URL + "/",
		"CCPROXY_ROLE":              "agents",
	}
	return k
}

func (k *keyEnvT) run(args ...string) (string, error) {
	cmd := newKeyCmdWith(keyDeps{
		getenv:  func(s string) string { return k.env[s] },
		environ: func() []string { return []string{"PATH=/bin", "ANTHROPIC_API_KEY=stale", "HOME=/home/x"} },
		exec: func(argv0 string, argv, env []string) error {
			k.execs = append(k.execs, execCall{argv0, argv, env})
			return k.execErr
		},
		lookPath:   func(s string) (string, error) { return "/usr/bin/" + s, nil },
		executable: func() (string, error) { return k.self, nil },
		vaultHTTP:  func(bool) (*http.Client, error) { return &http.Client{}, nil },
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestKeyPrint(t *testing.T) {
	k := newKeyTest(t)
	out, err := k.run("print")
	if err != nil {
		t.Fatal(err)
	}
	if out != keyValue+"\n" {
		t.Fatalf("out = %q", out)
	}
}

func TestKeyPrintEnv(t *testing.T) {
	k := newKeyTest(t)
	out, err := k.run("print", "--env")
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimSuffix(k.env["CCPROXY_URL"], "/")
	want := "export ANTHROPIC_BASE_URL='" + base + "'\n" +
		"export ANTHROPIC_API_KEY='" + keyValue + "'\n" +
		"export ANTHROPIC_AUTH_TOKEN='" + keyValue + "'\n"
	if out != want {
		t.Fatalf("out = %q, want %q", out, want)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote(`a'b`); got != `'a'\''b'` {
		t.Fatalf("got %s", got)
	}
}

func TestKeyRoleFlagOverridesEnv(t *testing.T) {
	k := newKeyTest(t)
	delete(k.env, "CCPROXY_ROLE")
	if _, err := k.run("print"); err == nil || !strings.Contains(err.Error(), "config: no role") {
		t.Fatalf("err = %v", err)
	}
	if _, err := k.run("print", "--role", "agents"); err != nil {
		t.Fatal(err)
	}
}

func TestKeyExec(t *testing.T) {
	k := newKeyTest(t)
	if _, err := k.run("exec", "--", "claude", "-p", "hi"); err != nil {
		t.Fatal(err)
	}
	if len(k.execs) != 1 {
		t.Fatalf("execs = %d", len(k.execs))
	}
	c := k.execs[0]
	if c.argv0 != "/usr/bin/claude" || !slices.Equal(c.argv, []string{"claude", "-p", "hi"}) {
		t.Fatalf("exec %q %q", c.argv0, c.argv)
	}
	base := strings.TrimSuffix(k.env["CCPROXY_URL"], "/")
	want := []string{"PATH=/bin", "HOME=/home/x", "ANTHROPIC_BASE_URL=" + base, "ANTHROPIC_API_KEY=" + keyValue, "ANTHROPIC_AUTH_TOKEN=" + keyValue}
	if !slices.Equal(c.env, want) {
		t.Fatalf("env = %q, want %q", c.env, want)
	}
}

func TestKeyExecFlagsAfterCommandBelongToIt(t *testing.T) {
	k := newKeyTest(t)
	if _, err := k.run("--role", "agents", "exec", "claude", "-p", "--timeout", "x"); err != nil {
		t.Fatal(err)
	}
	if got := k.execs[0].argv; !slices.Equal(got, []string{"claude", "-p", "--timeout", "x"}) {
		t.Fatalf("argv = %q", got)
	}
}

func TestKeyExecFailures(t *testing.T) {
	k := newKeyTest(t)
	k.exchange = http.StatusForbidden
	_, err := k.run("exec", "--", "claude")
	if err == nil || !strings.HasPrefix(err.Error(), "exchange: HTTP 403: nope") || len(k.execs) != 0 {
		t.Fatalf("err = %v, execs = %d", err, len(k.execs))
	}
	k.exchange = 0
	k.execErr = errors.New("permission denied")
	_, err = k.run("exec", "--", "claude")
	if err == nil || err.Error() != "exec claude: permission denied" {
		t.Fatalf("err = %v", err)
	}
	if _, err := k.run("exec"); err == nil {
		t.Fatal("exec without a command succeeded")
	}
}

func TestKeyExchangeRedirectNotFollowed(t *testing.T) {
	k := newKeyTest(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"k1","key":"` + keyValue + `","expires_at":"2026-12-29T00:00:00Z"}`))
	}))
	t.Cleanup(target.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	k.env["CCPROXY_URL"] = redirect.URL
	_, err := k.run("print")
	if err == nil || !strings.HasPrefix(err.Error(), "exchange: HTTP 307") {
		t.Fatalf("err = %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target got %d requests", n)
	}
}

func TestKeyErrorsHoldNoSecrets(t *testing.T) {
	k := newKeyTest(t)
	k.env["VAULT_TOKEN"] = "hvs.wrong-token"
	_, err := k.run("print")
	if err == nil || !strings.HasPrefix(err.Error(), "identity token: HTTP 403") {
		t.Fatalf("err = %v", err)
	}
	for _, s := range []string{"hvs.wrong-token", keyJWT, keyValue} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks a secret: %v", err)
		}
	}
}

func TestKeyInstall(t *testing.T) {
	k := newKeyTest(t)
	k.self = filepath.Join(t.TempDir(), "ccproxy-src")
	if err := os.WriteFile(k.self, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, err := k.run("install", dir)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "ccproxy")
	if out != dst+"\n" {
		t.Fatalf("out = %q", out)
	}
	raw, err := os.ReadFile(dst)
	if err != nil || string(raw) != "binary" {
		t.Fatalf("copied %q, %v", raw, err)
	}
	fi, err := os.Stat(dst)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
	if _, err := k.run("install", filepath.Join(dir, "missing")); err == nil || !strings.HasPrefix(err.Error(), "install: ") {
		t.Fatalf("err = %v", err)
	}
}

func TestKeyUnknownSubcommand(t *testing.T) {
	for _, args := range [][]string{{"key", "pritn"}, {"key", "--role", "x", "pritn"}} {
		root := newRootCmd()
		var out, errOut bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs(args)
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), `unknown command "pritn" for "ccproxy key"`) {
			t.Fatalf("%q: err = %v", args, err)
		}
		if out.Len() != 0 {
			t.Fatalf("%q: stdout = %q, want nothing", args, out.String())
		}
	}
}

func TestKeyNoArgsHelpOnStderr(t *testing.T) {
	cmd := newKeyCmdWith(keyDeps{})
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || !strings.Contains(errOut.String(), "Usage:") {
		t.Fatalf("stdout %q stderr %q", out.String(), errOut.String())
	}
}
