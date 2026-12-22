package adminapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/admin/admintest"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const token = "header.payload.signature"

const (
	keyA = "00000000-0000-4000-8000-00000000000a"
	keyB = "00000000-0000-4000-8000-00000000000b"
	keyC = "00000000-0000-4000-8000-00000000000c"
)

type recorded struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *recorded) last() *http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reqs[len(r.reqs)-1]
}

func newClient(t *testing.T) (*adminapi.Client, *admintest.Store, *recorded) {
	t.Helper()
	st := admintest.NewStore()
	h := admintest.Handler(token, st)
	rec := &recorded{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, r.Clone(context.Background()))
		rec.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return &adminapi.Client{Endpoint: srv.URL + "/", Token: token, HTTPClient: srv.Client()}, st, rec
}

func ptr[T any](v T) *T { return &v }

func TestSubscriptionRoundTrip(t *testing.T) {
	c, _, rec := newClient(t)
	ctx := t.Context()
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	got, err := c.PutSubscription(ctx, "team-a", adminapi.PutSubscriptionRequest{Name: "user@example.com", Enabled: ptr(false), TokenExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if got.Alias != "team-a" || got.Name != "user@example.com" || got.Enabled || got.TokenExpiresAt == nil || !got.TokenExpiresAt.Equal(exp) {
		t.Fatalf("put = %+v", got)
	}
	if r := rec.last(); r.Method != http.MethodPut || r.URL.Path != "/ccproxy/v1/subscriptions/team-a" || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request = %s %s %q", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
	}

	one, err := c.GetSubscription(ctx, "team-a")
	if err != nil || one.Name != "user@example.com" {
		t.Fatalf("get = %+v, %v", one, err)
	}
	list, err := c.ListSubscriptions(ctx)
	if err != nil || len(list) != 1 || list[0].Alias != "team-a" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := c.DeleteSubscription(ctx, "team-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetSubscription(ctx, "team-a"); !adminapi.IsNotFound(err) {
		t.Fatalf("get after delete = %v, want not found", err)
	}
	if err := c.DeleteSubscription(ctx, "team-a"); !adminapi.IsNotFound(err) {
		t.Fatalf("second delete = %v, want not found", err)
	}
}

func TestRoleRoundTrip(t *testing.T) {
	c, _, _ := newClient(t)
	ctx := t.Context()
	if _, err := c.PutSubscription(ctx, "team-a", adminapi.PutSubscriptionRequest{Name: "user@example.com"}); err != nil {
		t.Fatal(err)
	}
	req := adminapi.PutRoleRequest{
		Subscriptions:        []string{"team-a"},
		TTLSeconds:           ptr(int64(3600)),
		MaxTTLSeconds:        ptr(int64(86400)),
		MaxKeysPerClient:     3,
		BoundServiceAccounts: []string{"agents/runner"},
		BoundGroups:          []string{"admins"},
	}
	got, err := c.PutRole(ctx, "agents", req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "agents" || got.TTLSeconds != 3600 || got.MaxTTLSeconds != 86400 || got.MaxKeysPerClient != 3 ||
		len(got.Subscriptions) != 1 || len(got.BoundServiceAccounts) != 1 || got.BoundEntities == nil {
		t.Fatalf("put = %+v", got)
	}
	one, err := c.GetRole(ctx, "agents")
	if err != nil || one.TTLSeconds != 3600 {
		t.Fatalf("get = %+v, %v", one, err)
	}
	list, err := c.ListRoles(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "agents" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	err = c.DeleteSubscription(ctx, "team-a")
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Type != "conflict_error" || apiErr.Message != "subscription is still in use" {
		t.Fatalf("delete in-use subscription = %#v", err)
	}

	if err := c.DeleteRole(ctx, "agents"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetRole(ctx, "agents"); !adminapi.IsNotFound(err) {
		t.Fatalf("get after delete = %v, want not found", err)
	}
}

func TestKeys(t *testing.T) {
	c, st, rec := newClient(t)
	ctx := t.Context()
	t0 := admintest.Now
	st.AddKeys(
		store.Key{ID: keyA, Role: "agents", Subject: "entity-1", ClientName: "laptop", IssuedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour)},
		store.Key{ID: keyB, Role: "agents", Subject: "entity-2", IssuedAt: t0.Add(-2 * time.Hour), ExpiresAt: t0.Add(time.Hour)},
		store.Key{ID: keyC, Role: "ci", Subject: "entity-1", IssuedAt: t0.Add(-3 * time.Hour), ExpiresAt: t0.Add(-time.Minute)},
	)

	list, err := c.ListKeys(ctx, adminapi.KeyFilter{Role: "agents", Active: ptr(true), Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Keys) != 1 || list.Keys[0].ID != keyA || !list.Truncated {
		t.Fatalf("list = %+v", list)
	}
	q := rec.last().URL.Query()
	if q.Get("role") != "agents" || q.Get("active") != "true" || q.Get("limit") != "1" || q.Has("subject") {
		t.Fatalf("query = %v", q)
	}

	all, err := c.ListKeys(ctx, adminapi.KeyFilter{})
	if err != nil || len(all.Keys) != 3 || all.Truncated || rec.last().URL.RawQuery != "" {
		t.Fatalf("list all = %+v, %v, query %q", all, err, rec.last().URL.RawQuery)
	}

	k, err := c.RevokeKey(ctx, keyA)
	if err != nil || k.RevokedAt == nil || k.RevokedReason != "admin" {
		t.Fatalf("revoke = %+v, %v", k, err)
	}
	if _, err := c.RevokeKey(ctx, "00000000-0000-4000-8000-0000000000ff"); !adminapi.IsNotFound(err) {
		t.Fatalf("revoke unknown = %v, want not found", err)
	}

	n, err := c.RevokeKeys(ctx, adminapi.RevokeKeysRequest{Subject: "entity-1"})
	if err != nil || n.Revoked != 1 {
		t.Fatalf("revoke keys = %+v, %v", n, err)
	}
	_, err = c.RevokeKeys(ctx, adminapi.RevokeKeysRequest{})
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Message != "role or subject is required" {
		t.Fatalf("revoke keys without filter = %#v", err)
	}
}

func TestBearerHeader(t *testing.T) {
	c, _, rec := newClient(t)
	if _, err := c.ListRoles(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := rec.last().Header.Get("Authorization"); got != "Bearer "+token {
		t.Fatalf("Authorization = %q", got)
	}

	c.Token = "wrong"
	_, err := c.ListRoles(t.Context())
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Type != "authentication_error" {
		t.Fatalf("bad token = %#v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error %q echoes the token", err)
	}
}

func TestPathEscaping(t *testing.T) {
	c, _, rec := newClient(t)
	_, err := c.GetSubscription(t.Context(), "a/b?c")
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
		t.Fatalf("get = %#v, want 400 from alias validation", err)
	}
	r := rec.last()
	if r.URL.EscapedPath() != "/ccproxy/v1/subscriptions/a%2Fb%3Fc" || r.URL.RawQuery != "" {
		t.Fatalf("path = %q query = %q", r.URL.EscapedPath(), r.URL.RawQuery)
	}

	if _, err := c.RevokeKey(t.Context(), "../roles/x"); err == nil {
		t.Fatal("revoke with slash id succeeded")
	}
	if got := rec.last().URL.EscapedPath(); got != "/ccproxy/v1/keys/..%2Froles%2Fx" {
		t.Fatalf("path = %q", got)
	}
}

func TestAPIErrorWithoutErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "<html>bad gateway</html>", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := &adminapi.Client{Endpoint: srv.URL, Token: token}
	_, err := c.ListSubscriptions(t.Context())
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || apiErr.Type != "" || apiErr.Message != "Bad Gateway" {
		t.Fatalf("err = %#v", err)
	}
	if adminapi.IsNotFound(err) {
		t.Fatal("502 reported as not found")
	}
}

func TestResponseTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"roles":["`))
		_, _ = w.Write([]byte(strings.Repeat("x", adminapi.MaxResponseBytes)))
	}))
	defer srv.Close()
	c := &adminapi.Client{Endpoint: srv.URL, Token: token}
	if _, err := c.ListRoles(t.Context()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want size error", err)
	}
}

func TestBadEndpoint(t *testing.T) {
	for _, ep := range []string{"", "ccproxy.example.com", "ftp://ccproxy.example.com", "http://"} {
		c := &adminapi.Client{Endpoint: ep, Token: token}
		if _, err := c.ListRoles(t.Context()); err == nil || !strings.Contains(err.Error(), "endpoint") {
			t.Errorf("endpoint %q: err = %v", ep, err)
		}
	}
}
