package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/server"
	"github.com/IUCLabs/ccproxy/internal/store"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

type fakeAdminStore struct {
	fakeStore
	err error
	// onCall runs inside each admin method, before it returns.
	onCall func()
	calls  atomic.Int32
}

func (f *fakeAdminStore) call() error {
	f.calls.Add(1)
	if f.onCall != nil {
		f.onCall()
	}
	return f.err
}

func (f *fakeAdminStore) PutSubscription(_ context.Context, sub store.Subscription) (store.Subscription, error) {
	return sub, f.call()
}

func (f *fakeAdminStore) ListSubscriptions(context.Context) ([]store.Subscription, error) {
	return []store.Subscription{{Alias: "sub-1"}}, f.call()
}

func (f *fakeAdminStore) DeleteSubscription(context.Context, string) error { return f.call() }

func (f *fakeAdminStore) PutRole(_ context.Context, r store.Role) (store.Role, error) {
	return r, f.call()
}

func (f *fakeAdminStore) ListRoles(context.Context) ([]store.Role, error) {
	return []store.Role{{Name: "agents"}}, f.call()
}

func (f *fakeAdminStore) DeleteRole(context.Context, string) error { return f.call() }

func (f *fakeAdminStore) ListKeys(context.Context, store.KeyFilter) ([]store.Key, error) {
	return []store.Key{{ID: "key-1"}}, f.call()
}

func (f *fakeAdminStore) RevokeKey(_ context.Context, id, _ string) (store.Key, bool, error) {
	return store.Key{ID: id}, true, f.call()
}

func (f *fakeAdminStore) RevokeKeys(context.Context, store.KeyFilter, string) (int64, error) {
	return 3, f.call()
}

// adminCalls runs every admin method of s and returns their errors.
func adminCalls(ctx context.Context, s adminStore) map[string]error {
	errs := map[string]error{}
	_, errs["PutSubscription"] = s.PutSubscription(ctx, store.Subscription{Alias: "sub-1"})
	_, errs["ListSubscriptions"] = s.ListSubscriptions(ctx)
	errs["DeleteSubscription"] = s.DeleteSubscription(ctx, "sub-1")
	_, errs["PutRole"] = s.PutRole(ctx, store.Role{Name: "agents"})
	_, errs["ListRoles"] = s.ListRoles(ctx)
	errs["DeleteRole"] = s.DeleteRole(ctx, "agents")
	_, errs["ListKeys"] = s.ListKeys(ctx, store.KeyFilter{})
	_, _, errs["RevokeKey"] = s.RevokeKey(ctx, "key-1", "admin")
	_, errs["RevokeKeys"] = s.RevokeKeys(ctx, store.KeyFilter{}, "admin")
	return errs
}

var storeSentinels = []error{store.ErrNotFound, store.ErrInvalid, store.ErrConflict, store.ErrInUse}

func TestRedactingStoreKeepsSentinels(t *testing.T) {
	const password = "s3cr/et@pw"
	for _, sentinel := range storeSentinels {
		t.Run(sentinel.Error(), func(t *testing.T) {
			wrapped := fmt.Errorf("%w: detail", sentinel)
			inner := &fakeAdminStore{fakeStore: fakeStore{lookupErr: wrapped}, err: wrapped}
			s := redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", password)}
			errs := adminCalls(t.Context(), s)
			_, errs["GetRole"] = s.GetRole(t.Context(), "agents")
			_, errs["CreateKey"] = s.CreateKey(t.Context(), store.NewKey{})
			for m, err := range errs {
				var dbErr *dbError
				if !errors.Is(err, sentinel) || errors.As(err, &dbErr) {
					t.Errorf("%s err = %#v, want %v passed through", m, err, sentinel)
				}
			}
		})
	}
}

func TestRedactingStoreRedactsAdminErrors(t *testing.T) {
	const password = "s3cr/et@pw"
	inner := &fakeAdminStore{err: errors.New("auth failed for " + password)}
	s := redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", password)}
	for m, err := range adminCalls(t.Context(), s) {
		if err == nil || strings.Contains(err.Error(), password) || !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("%s err = %v, want it redacted", m, err)
		}
	}
	if n := inner.calls.Load(); n != 9 {
		t.Errorf("calls = %d, want 9", n)
	}

	s = redactingStore{dbStore: &fakeStore{}}
	for m, err := range adminCalls(t.Context(), s) {
		if !errors.Is(err, errNoAdmin) {
			t.Errorf("%s on a store without it = %v, want errNoAdmin", m, err)
		}
	}
}

func TestDBOpenerAdminFollowsTheOpenStore(t *testing.T) {
	o := newDBOpener(nil, discardLog())
	for m, err := range adminCalls(t.Context(), o) {
		if !errors.Is(err, errDBNotOpen) {
			t.Errorf("%s before open = %v, want errDBNotOpen", m, err)
		}
	}
	s := &fakeAdminStore{}
	o.store = s
	for m, err := range adminCalls(t.Context(), o) {
		if err != nil {
			t.Errorf("%s = %v", m, err)
		}
	}
	if k, changed, err := o.RevokeKey(t.Context(), "key-7", "admin"); err != nil || k.ID != "key-7" || !changed {
		t.Errorf("RevokeKey = %+v, %v, %v", k, changed, err)
	}
	if n, err := o.RevokeKeys(t.Context(), store.KeyFilter{}, "admin"); err != nil || n != 3 {
		t.Errorf("RevokeKeys = %d, %v", n, err)
	}
}

func TestWithStoreDoesNotRetrySentinels(t *testing.T) {
	for _, sentinel := range storeSentinels {
		t.Run(sentinel.Error(), func(t *testing.T) {
			fresh := &fakeAdminStore{}
			o := newDBOpener(nil, discardLog())
			old := &fakeAdminStore{err: fmt.Errorf("%w: detail", sentinel)}
			old.onCall = func() {
				o.mu.Lock()
				o.store = fresh
				o.mu.Unlock()
			}
			o.store = old
			if _, err := o.PutRole(t.Context(), store.Role{Name: "agents"}); !errors.Is(err, sentinel) {
				t.Errorf("PutRole err = %v, want %v", err, sentinel)
			}
			if old.calls.Load() != 1 || fresh.calls.Load() != 0 {
				t.Errorf("calls old, new = %d, %d; want 1, 0", old.calls.Load(), fresh.calls.Load())
			}
		})
	}

	fresh := &fakeAdminStore{}
	o := newDBOpener(nil, discardLog())
	old := &fakeAdminStore{err: errors.New("closed pool")}
	old.onCall = func() {
		o.mu.Lock()
		o.store = fresh
		o.mu.Unlock()
	}
	o.store = old
	if _, err := o.PutRole(t.Context(), store.Role{Name: "agents"}); err != nil {
		t.Errorf("PutRole across a swap = %v, want the new store's answer", err)
	}
	if old.calls.Load() != 1 || fresh.calls.Load() != 1 {
		t.Errorf("calls old, new = %d, %d; want 1, 1", old.calls.Load(), fresh.calls.Load())
	}
}

func TestNewAdminHandler(t *testing.T) {
	t.Setenv("VAULT_SKIP_VERIFY", "")
	t.Setenv("VAULT_AGENT_ADDR", "")
	db := newDBOpener(nil, discardLog())
	oidc := config.OIDC{IssuerURL: "https://vault.example.com/v1/identity/oidc", Audience: "ccproxy", AdminAudience: "ccproxy-admin"}

	if h, err := newAdminHandler(config.Config{}, db, discardLog()); h != nil || err != nil {
		t.Errorf("OIDC off: handler %v, err %v; want neither", h, err)
	}
	if _, err := newAdminHandler(config.Config{OIDC: oidc}, nil, discardLog()); err == nil || !strings.Contains(err.Error(), "DB_HOST") {
		t.Errorf("OIDC without DB: err = %v, want one naming DB_HOST", err)
	}
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	if _, err := newAdminHandler(config.Config{OIDC: oidc}, db, discardLog()); err == nil || !strings.Contains(err.Error(), "VAULT_SKIP_VERIFY") {
		t.Errorf("VAULT_SKIP_VERIFY: err = %v, want it rejected", err)
	}
}

type testIssuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &testIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                is.srv.URL,
			"jwks_uri":                              is.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		b64 := base64.RawURLEncoding
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": b64.EncodeToString(key.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

func (is *testIssuer) token(t *testing.T, aud string) string {
	t.Helper()
	b64 := base64.RawURLEncoding
	now := time.Now()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	body, _ := json.Marshal(map[string]any{
		"iss": is.srv.URL, "aud": aud, "sub": "entity-1",
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	in := b64.EncodeToString(hdr) + "." + b64.EncodeToString(body)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, is.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func TestAudiencesSeparateExchangeAndAdmin(t *testing.T) {
	t.Setenv("VAULT_SKIP_VERIFY", "")
	t.Setenv("VAULT_AGENT_ADDR", "")
	t.Setenv("VAULT_CACERT", "")
	t.Setenv("VAULT_CAPATH", "")
	is := newTestIssuer(t)
	cfg := config.Config{OIDC: config.OIDC{IssuerURL: is.srv.URL, Audience: "ccproxy", AdminAudience: "ccproxy-admin"}}
	cfg.Vault.AllowInsecureHTTP = true
	db := newDBOpener(nil, discardLog())
	db.store = &fakeAdminStore{}
	keys, err := newKeysHandler(cfg, db, nil, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	adm, err := newAdminHandler(cfg, db, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	h := server.Handler(http.NotFoundHandler(), nil, keys, adm)
	exchangeTok, adminTok := is.token(t, "ccproxy"), is.token(t, "ccproxy-admin")

	for _, tc := range []struct {
		name, method, path, tok string
		want                    int
	}{
		{"exchange token on admin", http.MethodGet, "/ccproxy/v1/roles", exchangeTok, http.StatusUnauthorized},
		{"exchange token lists keys", http.MethodGet, "/ccproxy/v1/keys", exchangeTok, http.StatusUnauthorized},
		{"admin token exchanges", http.MethodPost, "/ccproxy/v1/keys", adminTok, http.StatusUnauthorized},
		{"admin token on admin", http.MethodGet, "/ccproxy/v1/roles", adminTok, http.StatusOK},
		{"admin token lists keys", http.MethodGet, "/ccproxy/v1/keys", adminTok, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"role":"agents"}`))
			r.Header.Set("Authorization", "Bearer "+tc.tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}

	r := httptest.NewRequest(http.MethodPost, "/ccproxy/v1/keys", strings.NewReader(`{"role":"agents"}`))
	r.Header.Set("Authorization", "Bearer "+exchangeTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusNotFound {
		t.Errorf("exchange token exchanging: status = %d, want past authentication: %s", rec.Code, rec.Body)
	}
}
