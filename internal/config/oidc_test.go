package config

import (
	"strings"
	"testing"
)

func TestLoadOIDC(t *testing.T) {
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "")
	t.Setenv("OIDC_ISSUER_URL", "")
	t.Setenv("OIDC_AUDIENCE", "")
	t.Setenv("OIDC_ADMIN_AUDIENCE", "")
	if c := load(t); c.OIDC != (OIDC{Audience: "ccproxy", AdminAudience: "ccproxy-admin"}) || c.OIDC.Enabled() {
		t.Errorf("defaults = %+v", c.OIDC)
	}
	t.Setenv("OIDC_ISSUER_URL", "https://vault.example.com/v1/identity/oidc")
	t.Setenv("OIDC_AUDIENCE", "ccproxy-test")
	t.Setenv("OIDC_ADMIN_AUDIENCE", "ccproxy-test-admin")
	want := OIDC{IssuerURL: "https://vault.example.com/v1/identity/oidc", Audience: "ccproxy-test", AdminAudience: "ccproxy-test-admin"}
	if c := load(t); c.OIDC != want || !c.OIDC.Enabled() {
		t.Errorf("overrides = %+v, want %+v", c.OIDC, want)
	}
}

func TestLoadOIDCRejectsSharedAudience(t *testing.T) {
	t.Setenv("OIDC_ISSUER_URL", "https://vault.example.com/v1/identity/oidc")
	t.Setenv("OIDC_AUDIENCE", "")
	t.Setenv("OIDC_ADMIN_AUDIENCE", "ccproxy")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OIDC_ADMIN_AUDIENCE") {
		t.Errorf("default audience reused: err = %v, want an OIDC_ADMIN_AUDIENCE error", err)
	}
	t.Setenv("OIDC_AUDIENCE", "shared")
	t.Setenv("OIDC_ADMIN_AUDIENCE", "shared")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OIDC_ADMIN_AUDIENCE") {
		t.Errorf("equal overrides: err = %v, want an OIDC_ADMIN_AUDIENCE error", err)
	}
	t.Setenv("OIDC_ISSUER_URL", "")
	if _, err := Load(); err != nil {
		t.Errorf("OIDC off: err = %v, want audiences unchecked", err)
	}
}

func TestLoadOIDCInsecureHTTP(t *testing.T) {
	t.Setenv("OIDC_ISSUER_URL", "http://127.0.0.1:8200/v1/identity/oidc")
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VAULT_ALLOW_INSECURE_HTTP") {
		t.Errorf("Load() err = %v, want an https error", err)
	}
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "true")
	if c := load(t); c.OIDC.IssuerURL != "http://127.0.0.1:8200/v1/identity/oidc" {
		t.Errorf("IssuerURL = %q", c.OIDC.IssuerURL)
	}
}

func TestLoadRejectsBadOIDCIssuer(t *testing.T) {
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "true")
	for _, v := range []string{
		"vault.example.com",
		"/v1/identity/oidc",
		"ftp://vault.example.com/v1/identity/oidc",
		"https:///v1/identity/oidc",
		"https://vault.example.com/v1/identity/oidc?x=1",
		"https://vault.example.com/v1/identity/oidc#frag",
		"https://user:pass@vault.example.com/v1/identity/oidc",
		"://bad",
	} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("OIDC_ISSUER_URL", v)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER_URL") {
				t.Fatalf("Load() err = %v, want an OIDC_ISSUER_URL error", err)
			}
			if strings.Contains(err.Error(), "pass") {
				t.Errorf("error echoes the URL: %v", err)
			}
		})
	}
}
