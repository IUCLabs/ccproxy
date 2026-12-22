package config

import (
	"strings"
	"testing"
)

func TestLoadOIDC(t *testing.T) {
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "")
	t.Setenv("OIDC_ISSUER_URL", "")
	t.Setenv("OIDC_AUDIENCE", "")
	if c := load(t); c.OIDC != (OIDC{Audience: "ccproxy"}) || c.OIDC.Enabled() {
		t.Errorf("defaults = %+v", c.OIDC)
	}
	t.Setenv("OIDC_ISSUER_URL", "https://vault.example.com/v1/identity/oidc")
	t.Setenv("OIDC_AUDIENCE", "ccproxy-test")
	want := OIDC{IssuerURL: "https://vault.example.com/v1/identity/oidc", Audience: "ccproxy-test"}
	if c := load(t); c.OIDC != want || !c.OIDC.Enabled() {
		t.Errorf("overrides = %+v, want %+v", c.OIDC, want)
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
