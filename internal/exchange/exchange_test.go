package exchange

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/keyauth"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const goodToken = "header.payload.signature"

var now = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

type fakeVerifier struct {
	id  identity.Identity
	err error
	raw string
}

func (f *fakeVerifier) Verify(_ context.Context, raw string) (identity.Identity, error) {
	f.raw = raw
	if raw != goodToken {
		return identity.Identity{}, fmt.Errorf("%w: bad signature", identity.ErrInvalidToken)
	}
	return f.id, f.err
}

// memStore keeps keys in memory and applies MaxActive as the real store does.
type memStore struct {
	mu        sync.Mutex
	roles     map[string]store.Role
	keys      []store.Key
	hashes    map[string][]byte
	roleErr   error
	createErr error
	gets      int
}

func newMemStore(roles ...store.Role) *memStore {
	s := &memStore{roles: map[string]store.Role{}, hashes: map[string][]byte{}}
	for _, r := range roles {
		s.roles[r.Name] = r
	}
	return s
}

func (s *memStore) GetRole(_ context.Context, name string) (store.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.roleErr != nil {
		return store.Role{}, s.roleErr
	}
	r, ok := s.roles[name]
	if !ok {
		return store.Role{}, store.ErrNotFound
	}
	return r, nil
}

func (s *memStore) CreateKey(_ context.Context, n store.NewKey) (store.Key, error) {
	if err := n.Validate(); err != nil {
		return store.Key{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createErr != nil {
		return store.Key{}, s.createErr
	}
	k := store.Key{
		ID: fmt.Sprintf("key-%d", len(s.keys)+1), Role: n.Role, Subject: n.Subject, ClientName: n.ClientName,
		IssuedAt: now.Add(time.Duration(len(s.keys)) * time.Second), ExpiresAt: n.ExpiresAt,
	}
	s.keys = append(s.keys, k)
	s.hashes[k.ID] = n.Hash
	if n.MaxActive > 0 {
		active := 0
		for i := len(s.keys) - 1; i >= 0; i-- {
			o := &s.keys[i]
			if o.Role != n.Role || o.Subject != n.Subject || o.RevokedAt != nil {
				continue
			}
			if active++; active > n.MaxActive {
				o.RevokedAt, o.RevokedReason = &now, store.RevokedMaxKeysPerClient
			}
		}
	}
	return k, nil
}

func (s *memStore) active(subject string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, k := range s.keys {
		if k.Subject == subject && k.RevokedAt == nil {
			ids = append(ids, k.ID)
		}
	}
	return ids
}

var agents = store.Role{
	Name:                 "agents",
	TTL:                  168 * time.Hour,
	MaxTTL:               720 * time.Hour,
	MaxKeysPerClient:     2,
	BoundServiceAccounts: []string{"agents/default"},
}

var podIdentity = identity.Identity{Subject: "entity-1", Namespace: "agents", ServiceAccount: "default"}

type fixture struct {
	h     *Handler
	v     *fakeVerifier
	store *memStore
	logs  *bytes.Buffer
}

func newFixture(roles ...store.Role) *fixture {
	var logs bytes.Buffer
	v := &fakeVerifier{id: podIdentity}
	s := newMemStore(roles...)
	h := New(v, s, slog.New(slog.NewJSONHandler(&logs, nil)), Options{Now: func() time.Time { return now }})
	return &fixture{h: h, v: v, store: s, logs: &logs}
}

func (f *fixture) do(auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/ccproxy/v1/keys", strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

func errorType(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Type != "error" || body.Error.Message == "" {
		t.Fatalf("body %q is not an API error: %v", rec.Body, err)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	return body.Error.Type
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) Response {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestIssuesKey(t *testing.T) {
	f := newFixture(agents)
	rec := f.do("Bearer "+goodToken, `{"role":"agents"}`)
	resp := decode(t, rec)
	if !strings.HasPrefix(resp.Key, keyauth.Prefix) || resp.ID != "key-1" {
		t.Errorf("response = %+v", resp)
	}
	if want := now.Add(agents.TTL); !resp.ExpiresAt.Equal(want) {
		t.Errorf("expires_at = %v, want role ttl %v", resp.ExpiresAt, want)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	k := f.store.keys[0]
	if k.Subject != "entity-1" || k.ClientName != "agents/default" || k.Role != "agents" {
		t.Errorf("stored key = %+v", k)
	}
	if h := keyauth.Hash(resp.Key); !bytes.Equal(f.store.hashes[k.ID], h[:]) {
		t.Error("stored hash is not the key's SHA-256")
	}
	if f.v.raw != goodToken {
		t.Errorf("verified token %q", f.v.raw)
	}
	if strings.Contains(f.logs.String(), resp.Key) || strings.Contains(f.logs.String(), goodToken) {
		t.Errorf("logs hold the key or token: %s", f.logs)
	}
	if !strings.Contains(f.logs.String(), `"key_id":"key-1"`) {
		t.Errorf("issue not logged: %s", f.logs)
	}
}

func TestBindings(t *testing.T) {
	byGroup := store.Role{Name: "by-group", TTL: time.Hour, MaxTTL: time.Hour, BoundGroups: []string{"devs"}}
	byEntity := store.Role{Name: "by-entity", TTL: time.Hour, MaxTTL: time.Hour, BoundEntities: []string{"entity-2"}}
	for _, tc := range []struct {
		name string
		role string
		id   identity.Identity
		want int
	}{
		{"service account", "agents", podIdentity, http.StatusCreated},
		{"other service account", "agents", identity.Identity{Subject: "entity-1", Namespace: "other", ServiceAccount: "default"}, http.StatusForbidden},
		{"group", "by-group", identity.Identity{Subject: "entity-1", Groups: []string{"ops", "devs"}}, http.StatusCreated},
		{"no group", "by-group", identity.Identity{Subject: "entity-1", Groups: []string{"ops"}}, http.StatusForbidden},
		{"entity", "by-entity", identity.Identity{Subject: "entity-2"}, http.StatusCreated},
		{"other entity", "by-entity", identity.Identity{Subject: "entity-1"}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(agents, byGroup, byEntity)
			f.v.id = tc.id
			rec := f.do("Bearer "+goodToken, `{"role":"`+tc.role+`"}`)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if tc.want == http.StatusForbidden && len(f.store.keys) != 0 {
				t.Error("key stored for a denied caller")
			}
		})
	}
}

func TestUnknownAndUnboundRolesLookTheSame(t *testing.T) {
	f := newFixture(agents)
	f.v.id = identity.Identity{Subject: "entity-9"}
	denied := f.do("Bearer "+goodToken, `{"role":"agents"}`)
	unknown := f.do("Bearer "+goodToken, `{"role":"nope"}`)
	badName := f.do("Bearer "+goodToken, `{"role":"Not A Role"}`)
	for _, rec := range []*httptest.ResponseRecorder{denied, unknown, badName} {
		if rec.Code != http.StatusForbidden || errorType(t, rec) != "permission_error" {
			t.Errorf("status = %d, body %s", rec.Code, rec.Body)
		}
	}
	if denied.Body.String() != unknown.Body.String() || unknown.Body.String() != badName.Body.String() {
		t.Errorf("bodies differ: %q %q %q", denied.Body, unknown.Body, badName.Body)
	}
	if f.store.gets != 2 {
		t.Errorf("store reads = %d, want 2: an invalid name is not looked up", f.store.gets)
	}
}

func TestTTL(t *testing.T) {
	for _, tc := range []struct {
		ttl  string
		want time.Duration
	}{
		{"", agents.TTL},
		{"1h", time.Hour},
		{"500h", 500 * time.Hour},
		{"720h", agents.MaxTTL},
		{"10000h", agents.MaxTTL},
	} {
		t.Run(tc.ttl, func(t *testing.T) {
			f := newFixture(agents)
			body := `{"role":"agents"}`
			if tc.ttl != "" {
				body = `{"role":"agents","ttl":"` + tc.ttl + `"}`
			}
			resp := decode(t, f.do("Bearer "+goodToken, body))
			if want := now.Add(tc.want); !resp.ExpiresAt.Equal(want) {
				t.Errorf("expires_at = %v, want %v", resp.ExpiresAt, want)
			}
		})
	}
}

func TestCapRevokesOldest(t *testing.T) {
	f := newFixture(agents)
	for range 3 {
		decode(t, f.do("Bearer "+goodToken, `{"role":"agents"}`))
	}
	if got := f.store.active("entity-1"); len(got) != 2 || got[0] != "key-2" || got[1] != "key-3" {
		t.Errorf("active keys = %v, want [key-2 key-3]", got)
	}
	if k := f.store.keys[0]; k.RevokedReason != store.RevokedMaxKeysPerClient {
		t.Errorf("oldest key = %+v, want revoked for the cap", k)
	}
}

func TestUnauthenticated(t *testing.T) {
	f := newFixture(agents)
	for _, auth := range []string{"", "Bearer", "Bearer ", "Basic " + goodToken, goodToken, "Bearer not-a-jwt"} {
		rec := f.do(auth, `{"role":"agents"}`)
		if rec.Code != http.StatusUnauthorized || errorType(t, rec) != "authentication_error" {
			t.Errorf("Authorization %q: status = %d", auth, rec.Code)
		}
	}
	if len(f.store.keys) != 0 || f.store.gets != 0 {
		t.Error("store touched for an unauthenticated caller")
	}
}

func TestIssuerUnavailable(t *testing.T) {
	f := newFixture(agents)
	f.v.err = fmt.Errorf("%w: discovery failed", identity.ErrIssuerUnavailable)
	rec := f.do("Bearer "+goodToken, `{"role":"agents"}`)
	if rec.Code != http.StatusServiceUnavailable || errorType(t, rec) != "api_error" {
		t.Errorf("status = %d, body %s", rec.Code, rec.Body)
	}
}

func TestStoreUnavailable(t *testing.T) {
	down := errors.New("connection refused")
	for name, set := range map[string]func(*memStore){
		"get role":   func(s *memStore) { s.roleErr = down },
		"create key": func(s *memStore) { s.createErr = down },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(agents)
			set(f.store)
			rec := f.do("Bearer "+goodToken, `{"role":"agents"}`)
			if rec.Code != http.StatusServiceUnavailable || errorType(t, rec) != "api_error" {
				t.Errorf("status = %d, body %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestRoleDeletedBeforeInsert(t *testing.T) {
	f := newFixture(agents)
	f.store.createErr = fmt.Errorf("%w: keys_role_fkey", store.ErrNotFound)
	if rec := f.do("Bearer "+goodToken, `{"role":"agents"}`); rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestBadRequests(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"empty", ``, http.StatusBadRequest},
		{"not json", `role=agents`, http.StatusBadRequest},
		{"no role", `{}`, http.StatusBadRequest},
		{"unknown field", `{"role":"agents","ttl_seconds":5}`, http.StatusBadRequest},
		{"two objects", `{"role":"agents"}{"role":"agents"}`, http.StatusBadRequest},
		{"bad ttl", `{"role":"agents","ttl":"soon"}`, http.StatusBadRequest},
		{"negative ttl", `{"role":"agents","ttl":"-1h"}`, http.StatusBadRequest},
		{"sub-second ttl", `{"role":"agents","ttl":"500ms"}`, http.StatusBadRequest},
		{"too large", `{"role":"agents","ttl":"` + strings.Repeat("1", MaxBodyBytes) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(agents)
			rec := f.do("Bearer "+goodToken, tc.body)
			if rec.Code != tc.want || errorType(t, rec) != "invalid_request_error" {
				t.Errorf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if len(f.store.keys) != 0 {
				t.Error("key stored for a bad request")
			}
		})
	}
}
