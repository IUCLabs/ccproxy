package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IUCLabs/ccproxy/internal/config"
)

func TestNewKeysHandler(t *testing.T) {
	t.Setenv("VAULT_SKIP_VERIFY", "")
	t.Setenv("VAULT_AGENT_ADDR", "")
	db := newDBOpener(func(context.Context, bool) (dbStore, error) { return &fakeStore{}, nil }, discardLog())
	oidc := config.OIDC{IssuerURL: "https://vault.example.com/v1/identity/oidc", Audience: "ccproxy"}

	if h, err := newKeysHandler(config.Config{}, db, nil, discardLog()); h != nil || err != nil {
		t.Errorf("OIDC off: handler %v, err %v; want neither", h, err)
	}
	if _, err := newKeysHandler(config.Config{OIDC: oidc}, nil, nil, discardLog()); err == nil || !strings.Contains(err.Error(), "DB_HOST") {
		t.Errorf("OIDC without DB: err = %v, want one naming DB_HOST", err)
	}
	h, err := newKeysHandler(config.Config{OIDC: oidc}, db, nil, discardLog())
	if err != nil || h == nil {
		t.Fatalf("handler %v, err %v", h, err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ccproxy/v1/keys", strings.NewReader(`{"role":"agents"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", rec.Code)
	}

	t.Setenv("VAULT_SKIP_VERIFY", "true")
	if _, err := newKeysHandler(config.Config{OIDC: oidc}, db, nil, discardLog()); err == nil || !strings.Contains(err.Error(), "VAULT_SKIP_VERIFY") {
		t.Errorf("VAULT_SKIP_VERIFY: err = %v, want it rejected", err)
	}
}

func TestServeRejectsOIDCWithoutDB(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("DB_HOST", "")
	t.Setenv("OIDC_ISSUER_URL", "https://vault.example.com/v1/identity/oidc")
	const want = "OIDC_ISSUER_URL is set but DB_HOST is not"
	if _, err := run(t.Context(), "serve"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("serve err = %v, want %q", err, want)
	}
}
