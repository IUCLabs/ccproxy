package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const (
	goodToken     = "header.payload.signature"
	wrongAudToken = "header.other-aud.signature"
	downToken     = "header.down.signature"
	subName       = "user@example.com"
	subName2      = "other@example.com"
	secret        = "sk-ant-oat01-do-not-leak"
)

var (
	t0     = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	caller = identity.Identity{Subject: "entity-admin-1", Namespace: "infra", ServiceAccount: "terraform"}
)

type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, raw string) (identity.Identity, error) {
	switch raw {
	case goodToken:
		return caller, nil
	case wrongAudToken:
		return identity.Identity{}, fmt.Errorf("%w: audience mismatch", identity.ErrInvalidToken)
	case downToken:
		return identity.Identity{}, fmt.Errorf("%w: discovery failed", identity.ErrIssuerUnavailable)
	}
	return identity.Identity{}, fmt.Errorf("%w: bad signature", identity.ErrInvalidToken)
}

// memStore mirrors the real store's validation and sentinel errors.
type memStore struct {
	mu    sync.Mutex
	subs  map[string]store.Subscription
	roles map[string]store.Role
	keys  []store.Key
	// filters records each ListKeys and RevokeKeys filter.
	filters []store.KeyFilter
	err     error
	calls   int
	clock   int
}

func newMemStore() *memStore {
	return &memStore{subs: map[string]store.Subscription{}, roles: map[string]store.Role{}}
}

func (s *memStore) enter() (func(), error) {
	s.mu.Lock()
	s.calls++
	return s.mu.Unlock, s.err
}

func (s *memStore) tick() time.Time {
	s.clock++
	return t0.Add(time.Duration(s.clock) * time.Second)
}

func (s *memStore) PutSubscription(_ context.Context, sub store.Subscription) (store.Subscription, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return store.Subscription{}, err
	}
	if err := sub.Validate(); err != nil {
		return store.Subscription{}, err
	}
	for _, o := range s.subs {
		if o.Name == sub.Name && o.Alias != sub.Alias {
			return store.Subscription{}, fmt.Errorf("%w: subscriptions_name_key", store.ErrConflict)
		}
	}
	now := s.tick()
	sub.CreatedAt, sub.UpdatedAt = now, now
	if old, ok := s.subs[sub.Alias]; ok {
		sub.CreatedAt = old.CreatedAt
	}
	s.subs[sub.Alias] = sub
	return sub, nil
}

func (s *memStore) GetSubscription(_ context.Context, alias string) (store.Subscription, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return store.Subscription{}, err
	}
	sub, ok := s.subs[alias]
	if !ok {
		return store.Subscription{}, store.ErrNotFound
	}
	return sub, nil
}

func (s *memStore) ListSubscriptions(context.Context) ([]store.Subscription, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return nil, err
	}
	out := []store.Subscription{}
	for _, sub := range s.subs {
		out = append(out, sub)
	}
	slices.SortFunc(out, func(a, b store.Subscription) int { return strings.Compare(a.Alias, b.Alias) })
	return out, nil
}

func (s *memStore) DeleteSubscription(_ context.Context, alias string) error {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return err
	}
	if _, ok := s.subs[alias]; !ok {
		return store.ErrNotFound
	}
	for _, r := range s.roles {
		if slices.Contains(r.Subscriptions, alias) {
			return fmt.Errorf("%w: listed by a role", store.ErrInUse)
		}
	}
	delete(s.subs, alias)
	return nil
}

func (s *memStore) PutRole(_ context.Context, r store.Role) (store.Role, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return store.Role{}, err
	}
	if err := r.Validate(); err != nil {
		return store.Role{}, err
	}
	for _, a := range r.Subscriptions {
		if _, ok := s.subs[a]; !ok {
			return store.Role{}, fmt.Errorf("%w: role lists 1 unknown subscription(s)", store.ErrInvalid)
		}
	}
	now := s.tick()
	r.CreatedAt, r.UpdatedAt = now, now
	if old, ok := s.roles[r.Name]; ok {
		r.CreatedAt = old.CreatedAt
	}
	s.roles[r.Name] = r
	return r, nil
}

func (s *memStore) GetRole(_ context.Context, name string) (store.Role, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return store.Role{}, err
	}
	r, ok := s.roles[name]
	if !ok {
		return store.Role{}, store.ErrNotFound
	}
	return r, nil
}

func (s *memStore) ListRoles(context.Context) ([]store.Role, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return nil, err
	}
	out := []store.Role{}
	for _, r := range s.roles {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b store.Role) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *memStore) DeleteRole(_ context.Context, name string) error {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return err
	}
	if _, ok := s.roles[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.roles, name)
	return nil
}

func (s *memStore) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

type env struct {
	t     *testing.T
	store *memStore
	h     http.Handler
	logs  *bytes.Buffer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	logs := &bytes.Buffer{}
	st := newMemStore()
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return &env{t: t, store: st, h: New(fakeVerifier{}, st, log, Options{}), logs: logs}
}

func (e *env) doToken(token, method, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) do(method, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.doToken(goodToken, method, path, body)
}

func expect(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d; body %s", rec.Code, status, rec.Body)
	}
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %T: %v", v, err)
	}
	return v
}

func expectError(t *testing.T, rec *httptest.ResponseRecorder, status int, typ string) adminapi.Error {
	t.Helper()
	expect(t, rec, status)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	e := decodeBody[adminapi.Error](t, rec)
	if e.Type != "error" || e.Error.Type != typ || e.Error.Message == "" {
		t.Fatalf("error body = %+v, want type %q", e, typ)
	}
	return e
}

func TestSubscriptionCRUD(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/ccproxy/v1/subscriptions", "")
	expect(t, rec, 200)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"subscriptions":[]}` {
		t.Fatalf("empty list = %s", got)
	}

	rec = e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`)
	expect(t, rec, 200)
	created := decodeBody[adminapi.Subscription](t, rec)
	if created.Alias != "team-a" || created.Name != subName || !created.Enabled || created.TokenExpiresAt != nil {
		t.Fatalf("created = %+v", created)
	}

	rec = e.do("GET", "/ccproxy/v1/subscriptions/team-a", "")
	expect(t, rec, 200)
	if got := decodeBody[adminapi.Subscription](t, rec); got != created {
		t.Fatalf("get = %+v, want %+v", got, created)
	}

	rec = e.do("GET", "/ccproxy/v1/subscriptions", "")
	expect(t, rec, 200)
	list := decodeBody[adminapi.SubscriptionList](t, rec)
	if len(list.Subscriptions) != 1 || list.Subscriptions[0] != created {
		t.Fatalf("list = %+v", list)
	}

	expect(t, e.do("DELETE", "/ccproxy/v1/subscriptions/team-a", ""), 204)
	expectError(t, e.do("GET", "/ccproxy/v1/subscriptions/team-a", ""), 404, "not_found_error")
	expectError(t, e.do("DELETE", "/ccproxy/v1/subscriptions/team-a", ""), 404, "not_found_error")
}

func TestSubscriptionPutReplacesAndIsIdempotent(t *testing.T) {
	e := newEnv(t)
	exp := t0.Add(365 * 24 * time.Hour)
	body := `{"alias":"team-a","name":"` + subName + `","enabled":false,"token_expires_at":"` + exp.Format(time.RFC3339) + `"}`
	first := decodeBody[adminapi.Subscription](t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", body))
	if first.Enabled || first.TokenExpiresAt == nil || !first.TokenExpiresAt.Equal(exp) {
		t.Fatalf("first = %+v", first)
	}
	second := decodeBody[adminapi.Subscription](t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", body))
	if second.Alias != first.Alias || second.Name != first.Name || second.Enabled != first.Enabled ||
		!second.TokenExpiresAt.Equal(*first.TokenExpiresAt) || !second.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("second = %+v, first = %+v", second, first)
	}

	// Omitted fields reset: enabled to true, token_expires_at to null; name changes.
	rec := e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName2+`"}`)
	expect(t, rec, 200)
	third := decodeBody[adminapi.Subscription](t, rec)
	if third.Name != subName2 || !third.Enabled || third.TokenExpiresAt != nil || !third.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("third = %+v", third)
	}
	if len(e.store.subs) != 1 {
		t.Fatalf("store has %d subscriptions", len(e.store.subs))
	}
}

func TestSubscriptionNameConflict(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`), 200)
	rec := e.do("PUT", "/ccproxy/v1/subscriptions/team-b", `{"name":"`+subName+`"}`)
	body := rec.Body.String()
	expectError(t, rec, 409, "conflict_error")
	if strings.Contains(body, subName) {
		t.Fatalf("conflict response quotes the name: %s", body)
	}
	if strings.Contains(e.logs.String(), subName) {
		t.Fatalf("log contains the name: %s", e.logs)
	}
}

func TestSubscriptionInUse(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`), 200)
	expect(t, e.do("PUT", "/ccproxy/v1/roles/agents", `{"subscriptions":["team-a"],"ttl_seconds":60,"max_ttl_seconds":120}`), 200)
	expectError(t, e.do("DELETE", "/ccproxy/v1/subscriptions/team-a", ""), 409, "conflict_error")
}

func TestRoleCRUD(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/ccproxy/v1/roles", "")
	expect(t, rec, 200)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"roles":[]}` {
		t.Fatalf("empty list = %s", got)
	}
	expect(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`), 200)

	rec = e.do("PUT", "/ccproxy/v1/roles/agents", `{
		"name":"agents","subscriptions":["team-a"],"ttl_seconds":3600,"max_ttl_seconds":86400,
		"max_keys_per_client":2,"bound_service_accounts":["agents/default"],
		"bound_groups":["admins"],"bound_entities":["entity-1"]}`)
	expect(t, rec, 200)
	created := decodeBody[adminapi.Role](t, rec)
	want := adminapi.Role{
		Name: "agents", Subscriptions: []string{"team-a"}, TTLSeconds: 3600, MaxTTLSeconds: 86400,
		MaxKeysPerClient: 2, BoundServiceAccounts: []string{"agents/default"},
		BoundGroups: []string{"admins"}, BoundEntities: []string{"entity-1"},
		CreatedAt: created.CreatedAt, UpdatedAt: created.UpdatedAt,
	}
	if !roleEqual(created, want) {
		t.Fatalf("created = %+v", created)
	}
	if got := e.store.roles["agents"]; got.TTL != time.Hour || got.MaxTTL != 24*time.Hour {
		t.Fatalf("stored ttl = %v/%v", got.TTL, got.MaxTTL)
	}

	if got := decodeBody[adminapi.Role](t, e.do("GET", "/ccproxy/v1/roles/agents", "")); !roleEqual(got, created) {
		t.Fatalf("get = %+v", got)
	}
	list := decodeBody[adminapi.RoleList](t, e.do("GET", "/ccproxy/v1/roles", ""))
	if len(list.Roles) != 1 || !roleEqual(list.Roles[0], created) {
		t.Fatalf("list = %+v", list)
	}

	expect(t, e.do("DELETE", "/ccproxy/v1/roles/agents", ""), 204)
	expectError(t, e.do("GET", "/ccproxy/v1/roles/agents", ""), 404, "not_found_error")
	expectError(t, e.do("DELETE", "/ccproxy/v1/roles/agents", ""), 404, "not_found_error")
	expect(t, e.do("DELETE", "/ccproxy/v1/subscriptions/team-a", ""), 204)
}

func roleEqual(a, b adminapi.Role) bool {
	return a.Name == b.Name && slices.Equal(a.Subscriptions, b.Subscriptions) &&
		a.TTLSeconds == b.TTLSeconds && a.MaxTTLSeconds == b.MaxTTLSeconds &&
		a.MaxKeysPerClient == b.MaxKeysPerClient &&
		slices.Equal(a.BoundServiceAccounts, b.BoundServiceAccounts) &&
		slices.Equal(a.BoundGroups, b.BoundGroups) && slices.Equal(a.BoundEntities, b.BoundEntities) &&
		a.CreatedAt.Equal(b.CreatedAt) && a.UpdatedAt.Equal(b.UpdatedAt)
}

func TestRolePutFullReplaceAndEmptyArrays(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`), 200)
	full := `{"subscriptions":["team-a"],"ttl_seconds":60,"max_ttl_seconds":120,"max_keys_per_client":3,"bound_groups":["g"]}`
	first := decodeBody[adminapi.Role](t, e.do("PUT", "/ccproxy/v1/roles/agents", full))
	second := decodeBody[adminapi.Role](t, e.do("PUT", "/ccproxy/v1/roles/agents", full))
	if !first.CreatedAt.Equal(second.CreatedAt) || !slices.Equal(first.Subscriptions, second.Subscriptions) ||
		first.MaxKeysPerClient != second.MaxKeysPerClient {
		t.Fatalf("not idempotent: %+v vs %+v", first, second)
	}

	rec := e.do("PUT", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":60}`)
	expect(t, rec, 200)
	raw := rec.Body.String()
	for _, f := range []string{"subscriptions", "bound_service_accounts", "bound_groups", "bound_entities"} {
		if !strings.Contains(raw, `"`+f+`":[]`) {
			t.Fatalf("%s not [] in %s", f, raw)
		}
	}
	if strings.Contains(raw, "null") {
		t.Fatalf("null in %s", raw)
	}
	if got := e.store.roles["agents"]; got.MaxKeysPerClient != 0 || len(got.Subscriptions) != 0 || len(got.BoundGroups) != 0 {
		t.Fatalf("not replaced: %+v", got)
	}
}

func TestRolePutValidation(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		name, path, body, want string
	}{
		{"missing ttl", "/ccproxy/v1/roles/agents", `{"max_ttl_seconds":60}`, "ttl_seconds"},
		{"missing max ttl", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60}`, "max_ttl_seconds"},
		{"zero ttl", "/ccproxy/v1/roles/agents", `{"ttl_seconds":0,"max_ttl_seconds":60}`, "ttl_seconds"},
		{"overflow ttl", "/ccproxy/v1/roles/agents", `{"ttl_seconds":9223372036854775807,"max_ttl_seconds":9223372036854775807}`, "ttl_seconds"},
		{"max below ttl", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":30}`, "max_ttl_seconds must be whole seconds and at least ttl_seconds"},
		{"name mismatch", "/ccproxy/v1/roles/agents", `{"name":"others","ttl_seconds":60,"max_ttl_seconds":60}`, ""},
		{"unknown subscription", "/ccproxy/v1/roles/agents", `{"subscriptions":["nope"],"ttl_seconds":60,"max_ttl_seconds":60}`, ""},
		{"bad path name", "/ccproxy/v1/roles/Agents", `{"ttl_seconds":60,"max_ttl_seconds":60}`, ""},
		{"string ttl", "/ccproxy/v1/roles/agents", `{"ttl_seconds":"1h","max_ttl_seconds":60}`, "ttl_seconds"},
		{"negative cap", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":60,"max_keys_per_client":-1}`, "max_keys_per_client"},
		{"cap above int32", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":60,"max_keys_per_client":2147483648}`, "max_keys_per_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := expectError(t, e.do("PUT", tc.path, tc.body), 400, "invalid_request_error")
			if !strings.Contains(got.Error.Message, tc.want) {
				t.Fatalf("message %q, want it to mention %q", got.Error.Message, tc.want)
			}
		})
	}
	if len(e.store.roles) != 0 {
		t.Fatalf("store has roles: %v", e.store.roles)
	}
}

func TestSubscriptionPutValidation(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		name, path, body string
	}{
		{"missing name", "/ccproxy/v1/subscriptions/team-a", `{"enabled":true}`},
		{"alias mismatch", "/ccproxy/v1/subscriptions/team-a", `{"alias":"team-b","name":"` + subName + `"}`},
		{"bad name", "/ccproxy/v1/subscriptions/team-a", `{"name":"a/b"}`},
		{"empty body", "/ccproxy/v1/subscriptions/team-a", ``},
		{"not json", "/ccproxy/v1/subscriptions/team-a", `name=x`},
		{"two objects", "/ccproxy/v1/subscriptions/team-a", `{"name":"` + subName + `"}{}`},
		{"created_at", "/ccproxy/v1/subscriptions/team-a", `{"name":"` + subName + `","created_at":"2026-01-01T00:00:00Z"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectError(t, e.do("PUT", tc.path, tc.body), 400, "invalid_request_error")
		})
	}
	for _, v := range []string{`"tomorrow"`, `5`, `"2026-13-01T00:00:00Z"`} {
		t.Run("token_expires_at "+v, func(t *testing.T) {
			got := expectError(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`","token_expires_at":`+v+`}`), 400, "invalid_request_error")
			msg := got.Error.Message
			if !strings.Contains(msg, "token_expires_at") || strings.Contains(msg, strings.Trim(v, `"`)) {
				t.Fatalf("message %q, want token_expires_at named without the value", msg)
			}
		})
	}
	if len(e.store.subs) != 0 {
		t.Fatalf("store has subscriptions")
	}
}

func TestEmailShapedAliasRejectedBeforeStore(t *testing.T) {
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			e := newEnv(t)
			rec := e.do(method, "/ccproxy/v1/subscriptions/user%40example.com", `{"name":"`+subName+`"}`)
			body := rec.Body.String()
			expectError(t, rec, 400, "invalid_request_error")
			if e.store.callCount() != 0 {
				t.Fatalf("store called %d times", e.store.callCount())
			}
			if strings.Contains(body, subName) || strings.Contains(e.logs.String(), subName) {
				t.Fatalf("name leaked: body %s log %s", body, e.logs)
			}
		})
	}
}

func TestSecretFieldRejected(t *testing.T) {
	e := newEnv(t)
	rec := e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`","oauth_token":"`+secret+`"}`)
	body := rec.Body.String()
	er := expectError(t, rec, 400, "invalid_request_error")
	if !strings.Contains(er.Error.Message, "oauth_token") {
		t.Fatalf("message does not name the field: %q", er.Error.Message)
	}
	if strings.Contains(body, secret) || strings.Contains(e.logs.String(), secret) {
		t.Fatalf("secret leaked: body %s log %s", body, e.logs)
	}
	if e.store.callCount() != 0 {
		t.Fatalf("store called")
	}
}

func TestOversizedBody(t *testing.T) {
	e := newEnv(t)
	body := `{"name":"` + strings.Repeat("a", MaxBodyBytes) + `"}`
	expectError(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", body), 413, "invalid_request_error")
	expectError(t, e.do("PUT", "/ccproxy/v1/roles/agents", body), 413, "invalid_request_error")
	if e.store.callCount() != 0 {
		t.Fatalf("store called")
	}
}

func TestStoreErrorStatuses(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		typ    string
	}{
		{fmt.Errorf("%w: role lists 1 unknown subscription(s)", store.ErrInvalid), 400, "invalid_request_error"},
		{store.ErrNotFound, 404, "not_found_error"},
		{fmt.Errorf("%w: subscriptions_name_key", store.ErrConflict), 409, "conflict_error"},
		{fmt.Errorf("%w: listed by a role", store.ErrInUse), 409, "conflict_error"},
		{errors.New("dial tcp 127.0.0.1:5432: connection refused"), 503, "api_error"},
		{context.DeadlineExceeded, 503, "api_error"},
	} {
		for _, req := range []struct{ method, path, body string }{
			{"GET", "/ccproxy/v1/subscriptions", ""},
			{"GET", "/ccproxy/v1/subscriptions/team-a", ""},
			{"PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"` + subName + `"}`},
			{"DELETE", "/ccproxy/v1/subscriptions/team-a", ""},
			{"GET", "/ccproxy/v1/roles", ""},
			{"GET", "/ccproxy/v1/roles/agents", ""},
			{"PUT", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":60}`},
			{"DELETE", "/ccproxy/v1/roles/agents", ""},
			{"GET", "/ccproxy/v1/keys", ""},
			{"DELETE", "/ccproxy/v1/keys/" + keyA, ""},
			{"POST", "/ccproxy/v1/keys/revoke", `{"subject":"entity-1"}`},
		} {
			t.Run(fmt.Sprintf("%v/%s %s", tc.err, req.method, req.path), func(t *testing.T) {
				e := newEnv(t)
				e.store.err = tc.err
				rec := e.do(req.method, req.path, req.body)
				body := rec.Body.String()
				er := expectError(t, rec, tc.status, tc.typ)
				if tc.status == 503 && strings.Contains(er.Error.Message, "connection refused") {
					t.Fatalf("internal error echoed: %q", er.Error.Message)
				}
				if strings.Contains(body, subName) || strings.Contains(e.logs.String(), subName) {
					t.Fatalf("name leaked")
				}
				if strings.Contains(e.logs.String(), "admin action") {
					t.Fatalf("failed request audited: %s", e.logs)
				}
			})
		}
	}
}

func TestStoreTimeout(t *testing.T) {
	st := &deadlineStore{memStore: newMemStore()}
	h := New(fakeVerifier{}, st, slog.New(slog.DiscardHandler), Options{StoreTimeout: 3 * time.Second})
	req := httptest.NewRequest("GET", "/ccproxy/v1/subscriptions", nil)
	req.Header.Set("Authorization", "Bearer "+goodToken)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if st.left <= 0 || st.left > 3*time.Second {
		t.Fatalf("store deadline in %v, want within 3s", st.left)
	}
}

type deadlineStore struct {
	*memStore
	left time.Duration
}

func (d *deadlineStore) ListSubscriptions(ctx context.Context) ([]store.Subscription, error) {
	if dl, ok := ctx.Deadline(); ok {
		d.left = time.Until(dl)
	}
	return d.memStore.ListSubscriptions(ctx)
}

func TestAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		status int
		typ    string
		reason string
	}{
		{"no token", "", 401, "authentication_error", "missing_token"},
		{"basic auth", "Basic dXNlcjpwYXNz", 401, "authentication_error", "missing_token"},
		{"bad token", "Bearer garbage", 401, "authentication_error", "invalid_token"},
		{"wrong audience", "Bearer " + wrongAudToken, 401, "authentication_error", "invalid_token"},
		{"issuer down", "Bearer " + downToken, 503, "api_error", "issuer_unavailable"},
	} {
		for _, req := range []struct{ method, path, body string }{
			{"GET", "/ccproxy/v1/subscriptions", ""},
			{"PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"` + subName + `","oauth_token":"` + secret + `"}`},
			{"DELETE", "/ccproxy/v1/subscriptions/user%40example.com", ""},
			{"PUT", "/ccproxy/v1/roles/agents", `{"ttl_seconds":60,"max_ttl_seconds":60}`},
			{"DELETE", "/ccproxy/v1/roles/agents", ""},
			{"GET", "/ccproxy/v1/keys", ""},
			{"DELETE", "/ccproxy/v1/keys/" + keyA, ""},
			{"POST", "/ccproxy/v1/keys/revoke", `{"role":"agents"}`},
			{"GET", "/ccproxy/v1/unknown", ""},
		} {
			t.Run(tc.name+"/"+req.method+" "+req.path, func(t *testing.T) {
				e := newEnv(t)
				r := httptest.NewRequest(req.method, req.path, strings.NewReader(req.body))
				if tc.header != "" {
					r.Header.Set("Authorization", tc.header)
				}
				rec := httptest.NewRecorder()
				e.h.ServeHTTP(rec, r)
				body := rec.Body.String()
				expectError(t, rec, tc.status, tc.typ)
				if e.store.callCount() != 0 {
					t.Fatalf("store called while unauthenticated")
				}
				logs := e.logs.String()
				if !strings.Contains(logs, `"reason":"`+tc.reason+`"`) {
					t.Fatalf("log lacks reason %s: %s", tc.reason, logs)
				}
				for _, leak := range []string{subName, secret} {
					if strings.Contains(body, leak) || strings.Contains(logs, leak) {
						t.Fatalf("%q leaked", leak)
					}
				}
			})
		}
	}
}

func TestBodyNotReadBeforeAuth(t *testing.T) {
	e := newEnv(t)
	body := &trackingReader{r: strings.NewReader(`{"name":"` + subName + `"}`)}
	r := httptest.NewRequest("PUT", "/ccproxy/v1/subscriptions/team-a", body)
	r.Header.Set("Authorization", "Bearer garbage")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	expect(t, rec, 401)
	if body.read {
		t.Fatalf("body read before authentication")
	}
}

type trackingReader struct {
	r    io.Reader
	read bool
}

func (t *trackingReader) Read(p []byte) (int, error) {
	t.read = true
	return t.r.Read(p)
}

func TestAuditLog(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("GET", "/ccproxy/v1/subscriptions", ""), 200)
	expect(t, e.do("PUT", "/ccproxy/v1/subscriptions/team-a", `{"name":"`+subName+`"}`), 200)
	expect(t, e.do("GET", "/ccproxy/v1/subscriptions/team-a", ""), 200)
	expect(t, e.do("PUT", "/ccproxy/v1/roles/agents", `{"subscriptions":["team-a"],"ttl_seconds":60,"max_ttl_seconds":60}`), 200)
	expect(t, e.do("GET", "/ccproxy/v1/roles", ""), 200)
	expect(t, e.do("DELETE", "/ccproxy/v1/roles/agents", ""), 204)
	expect(t, e.do("DELETE", "/ccproxy/v1/subscriptions/team-a", ""), 204)

	logs := e.logs.String()
	if strings.Contains(logs, subName) {
		t.Fatalf("log contains a subscription name: %s", logs)
	}
	type entry struct {
		Level    string
		Msg      string
		Action   string
		Alias    string
		Role     string
		Identity struct {
			Sub            string
			ServiceAccount string `json:"service_account"`
		}
	}
	var got []entry
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		var en entry
		if err := json.Unmarshal([]byte(line), &en); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if en.Msg != "admin action" || en.Level != "INFO" {
			t.Fatalf("unexpected log line: %s", line)
		}
		if en.Identity.Sub != caller.Subject || en.Identity.ServiceAccount != "infra/terraform" {
			t.Fatalf("identity = %+v", en.Identity)
		}
		got = append(got, en)
	}
	want := []entry{
		{Action: "subscription.put", Alias: "team-a"},
		{Action: "role.put", Role: "agents"},
		{Action: "role.delete", Role: "agents"},
		{Action: "subscription.delete", Alias: "team-a"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d audit lines, want %d: %s", len(got), len(want), logs)
	}
	for i := range want {
		if got[i].Action != want[i].Action || got[i].Alias != want[i].Alias || got[i].Role != want[i].Role {
			t.Fatalf("line %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/", "/ccproxy/v1/keys/", "/ccproxy/v1/keys/a/b", "/ccproxy/v1/subscriptions/", "/ccproxy/v1/subscriptions/a/b", "/ccproxy/v1/roles/a/b"} {
		expectError(t, e.do("GET", path, ""), 404, "route_not_found_error")
	}
	rec := e.do("POST", "/ccproxy/v1/subscriptions", "{}")
	expectError(t, rec, 405, "invalid_request_error")
	if got := rec.Header().Get("Allow"); got != "GET" {
		t.Fatalf("Allow = %q", got)
	}
	rec = e.do("PATCH", "/ccproxy/v1/roles/agents", "{}")
	expectError(t, rec, 405, "invalid_request_error")
	if got := rec.Header().Get("Allow"); got != "GET, PUT, DELETE" {
		t.Fatalf("Allow = %q", got)
	}
	if e.store.callCount() != 0 {
		t.Fatalf("store called")
	}
}
