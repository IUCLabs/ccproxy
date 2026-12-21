package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
)

const (
	dbPath     = "service/ccproxy/postgres"
	dbURL      = "/v1/kv/data/" + dbPath
	dbUser     = "ccproxy"
	dbPassword = "pg-password-example"
)

func setupDB(t *testing.T) (*fakeVault, *Client, *clock) {
	t.Helper()
	isolateEnv(t)
	f, srv := newFakeVault(t)
	cfg := testConfig(t, srv.URL)
	cfg.DBCredentialsPath = "/" + dbPath + "/"
	c, clk := newClient(t, cfg, nil)
	f.set(func(f *fakeVault) {
		f.secrets[dbURL] = map[string]any{"username": dbUser, "password": dbPassword}
	})
	return f, c, clk
}

func assertNoPassword(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, dbPassword) || strings.Contains(strings.ToLower(s), hex.EncodeToString([]byte(dbPassword))) {
		t.Errorf("%q contains the password", s)
	}
}

func TestDBCredentialsReadsUsernameAndPassword(t *testing.T) {
	f, c, _ := setupDB(t)
	got, err := c.DBCredentials(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != dbUser || got.Password() != dbPassword {
		t.Errorf("DBCredentials() = %v, want username %q and the password", got, dbUser)
	}
	if f.requestURI[0] != dbURL {
		t.Errorf("request URI = %q, want %q", f.requestURI[0], dbURL)
	}
	if _, err := c.DBCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if logins, reads := f.counts(); logins != 1 || reads != 1 {
		t.Errorf("logins, reads = %d, %d, want 1, 1: the second call is cached", logins, reads)
	}
}

func TestDBCredentialsSecretErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]any
		want string
	}{
		{"missing username", map[string]any{"password": dbPassword}, "username"},
		{"missing password", map[string]any{"username": dbUser}, "password"},
		{"empty password", map[string]any{"username": dbUser, "password": ""}, "password"},
		{"non-string password", map[string]any{"username": dbUser, "password": 42}, "password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, _ := setupDB(t)
			f.set(func(f *fakeVault) { f.secrets[dbURL] = tc.data })
			_, err := c.DBCredentials(t.Context())
			if !errors.Is(err, ErrMissingField) || !strings.HasSuffix(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrMissingField naming %s", err, tc.want)
			}
			assertNoPassword(t, err.Error())
		})
	}
	f, c, _ := setupDB(t)
	f.set(func(f *fakeVault) { delete(f.secrets, dbURL) })
	if _, err := c.DBCredentials(t.Context()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret: err = %v, want ErrNotFound", err)
	}
}

func TestDBCredentialsNotConfigured(t *testing.T) {
	f, c, _ := setup(t)
	_, err := c.DBCredentials(t.Context())
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
	if logins, reads := f.counts(); logins+reads != 0 {
		t.Errorf("logins, reads = %d, %d, want no Vault calls", logins, reads)
	}
}

func TestNewValidatesDBCredentialsPath(t *testing.T) {
	isolateEnv(t)
	for _, tc := range []struct {
		name, path, want string
	}{
		{"query", "a?b", "invalid VAULT_DB_CREDENTIALS_PATH"},
		{"double slash", "a//b", "invalid VAULT_DB_CREDENTIALS_PATH"},
		{"dot segment", "a/../b", "invalid VAULT_DB_CREDENTIALS_PATH"},
		{"only slashes", "//", "invalid VAULT_DB_CREDENTIALS_PATH"},
		{"under subscriptions", config.DefaultVaultSubscriptionsPath + "/db", "must not be under VAULT_SUBSCRIPTIONS_PATH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, "https://vault.example.com:8200")
			cfg.DBCredentialsPath = tc.path
			if _, err := New(cfg, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New() err = %v, want one mentioning %s", err, tc.want)
			}
		})
	}
	for _, p := range []string{config.DefaultVaultSubscriptionsPath + "-db", "service/ccproxy"} {
		cfg := testConfig(t, "https://vault.example.com:8200")
		cfg.DBCredentialsPath = p
		if _, err := New(cfg, nil); err != nil {
			t.Errorf("New() with path %q = %v", p, err)
		}
	}
}

func TestDBCredentialsStaleServedWhenUnavailable(t *testing.T) {
	f, c, clk := setupDB(t)
	var logs bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := c.DBCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	for range 3 {
		got, err := c.DBCredentials(t.Context())
		if err != nil || got.Password() != dbPassword {
			t.Fatalf("DBCredentials() = %v, %v; want the cached credentials", got, err)
		}
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: one failed refresh, then the stale copy", reads)
	}
	assertNoPassword(t, logs.String())

	clk.advance(staleGrace)
	if _, err := c.DBCredentials(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("past the stale grace: err = %v, want ErrUnavailable", err)
	}
}

func TestDBCredentialsDenialIsCached(t *testing.T) {
	f, c, clk := setupDB(t)
	f.set(func(f *fakeVault) { f.denyAll = true })
	for range 3 {
		if _, err := c.DBCredentials(t.Context()); !errors.Is(err, ErrDenied) {
			t.Fatalf("err = %v, want ErrDenied", err)
		}
	}
	if logins, reads := f.counts(); logins != 2 || reads != 2 {
		t.Errorf("logins, reads = %d, %d, want 2, 2: the denial is remembered", logins, reads)
	}
	f.set(func(f *fakeVault) { f.denyAll = false })
	clk.advance(deniedTTL)
	if got, err := c.DBCredentials(t.Context()); err != nil || got.Username != dbUser {
		t.Fatalf("after the policy is fixed: DBCredentials() = %v, %v", got, err)
	}
}

func TestCredentialsNeverRevealPassword(t *testing.T) {
	_, c, _ := setupDB(t)
	creds, err := c.DBCredentials(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	type exported struct{ Creds Credentials }
	type unexported struct{ creds Credentials }
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		l := slog.New(h)
		l.Info("db", "creds", creds)
		l.Info("db", slog.Group("g", "creds", creds))
		l.Info("db", "nested", exported{creds}, "hidden", unexported{creds}, "ptr", &exported{creds})
	}
	out := buf.String()
	assertNoPassword(t, out)
	if !strings.Contains(out, `"username":"`+dbUser+`"`) || !strings.Contains(out, "creds.password_set=true") {
		t.Errorf("log output lacks the username or password_set: %s", out)
	}
	for _, v := range []any{creds, &creds, exported{creds}, unexported{creds}, &unexported{creds}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%T"} {
			assertNoPassword(t, fmt.Sprintf(verb, v))
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		assertNoPassword(t, string(b))
	}
	if got := creds.Password(); got != dbPassword {
		t.Errorf("Password() = %q, want the password", got)
	}
}

func TestNewCredentials(t *testing.T) {
	c := NewCredentials("app", "pw")
	if c.Username != "app" || c.Password() != "pw" {
		t.Errorf("NewCredentials = %q/%q", c.Username, c.Password())
	}
	if strings.Contains(fmt.Sprintf("%+v", c), "pw") {
		t.Error("formatted credentials hold the password")
	}
}

func TestRefreshDBCredentialsBypassesFreshCache(t *testing.T) {
	const rotated = "pg-password-rotated"
	f, c, _ := setupDB(t)
	if _, err := c.DBCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { f.secrets[dbURL] = map[string]any{"username": dbUser, "password": rotated} })
	if got, err := c.DBCredentials(t.Context()); err != nil || got.Password() != dbPassword {
		t.Fatalf("cached DBCredentials() = %v, %v; want the cached password", got, err)
	}
	got, err := c.RefreshDBCredentials(t.Context())
	if err != nil || got.Password() != rotated {
		t.Fatalf("RefreshDBCredentials() = %v, %v; want the rotated password", got, err)
	}
	if got, err := c.DBCredentials(t.Context()); err != nil || got.Password() != rotated {
		t.Fatalf("DBCredentials() after refresh = %v, %v; want the rotated password cached", got, err)
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: the first read and the forced one", reads)
	}
}

func TestRefreshDBCredentialsBacksOffWhenUnavailable(t *testing.T) {
	f, c, _ := setupDB(t)
	c.log = slog.New(slog.DiscardHandler)
	if _, err := c.DBCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeVault) { f.kvStatus = http.StatusServiceUnavailable })
	for range 3 {
		got, err := c.RefreshDBCredentials(t.Context())
		if err != nil || got.Password() != dbPassword {
			t.Fatalf("RefreshDBCredentials() = %v, %v; want the cached credentials", got, err)
		}
	}
	if _, reads := f.counts(); reads != 2 {
		t.Errorf("reads = %d, want 2: one failed forced refresh, then the back-off", reads)
	}
}

func TestRefreshDBCredentialsKeepsDenial(t *testing.T) {
	f, c, _ := setupDB(t)
	f.set(func(f *fakeVault) { f.denyAll = true })
	if _, err := c.DBCredentials(t.Context()); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	_, before := f.counts()
	if _, err := c.RefreshDBCredentials(t.Context()); !errors.Is(err, ErrDenied) {
		t.Fatalf("refresh err = %v, want the remembered ErrDenied", err)
	}
	if _, after := f.counts(); after != before {
		t.Errorf("reads %d -> %d: a remembered denial was retried", before, after)
	}
}
