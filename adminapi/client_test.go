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
	c, st, _ := newClient(t)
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

	st.AddKeys(store.Key{ID: keyA, Role: "agents", Subject: "entity-1", IssuedAt: admintest.Now, ExpiresAt: admintest.Now.Add(time.Hour)})
	if err := c.DeleteRole(ctx, "agents"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetRole(ctx, "agents"); !adminapi.IsNotFound(err) {
		t.Fatalf("get after delete = %v, want not found", err)
	}
	if kl, err := c.ListKeys(ctx, adminapi.KeyFilter{Role: "agents"}); err != nil || len(kl.Keys) != 0 {
		t.Fatalf("keys after role delete = %+v, %v", kl, err)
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

func TestRouteChangingSegments(t *testing.T) {
	c, _, rec := newClient(t)
	ctx := t.Context()
	for _, v := range []string{"", ".", ".."} {
		calls := map[string]func() error{
			"get subscription": func() error { _, err := c.GetSubscription(ctx, v); return err },
			"put subscription": func() error {
				_, err := c.PutSubscription(ctx, v, adminapi.PutSubscriptionRequest{Name: "n"})
				return err
			},
			"delete subscription": func() error { return c.DeleteSubscription(ctx, v) },
			"get role":            func() error { _, err := c.GetRole(ctx, v); return err },
			"put role":            func() error { _, err := c.PutRole(ctx, v, adminapi.PutRoleRequest{}); return err },
			"delete role":         func() error { return c.DeleteRole(ctx, v) },
			"revoke key":          func() error { _, err := c.RevokeKey(ctx, v); return err },
		}
		for name, call := range calls {
			err := call()
			var apiErr *adminapi.APIError
			if err == nil || errors.As(err, &apiErr) || adminapi.IsNotFound(err) {
				t.Errorf("%s %q: err = %#v, want a client-side error", name, v, err)
			}
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.reqs) != 0 {
		t.Fatalf("%d requests sent", len(rec.reqs))
	}
}

func TestNotFoundNeedsErrorType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "<html>404</html>", http.StatusNotFound)
	}))
	defer srv.Close()
	c := &adminapi.Client{Endpoint: srv.URL, Token: token}
	_, err := c.GetRole(t.Context(), "r")
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("err = %#v", err)
	}
	if adminapi.IsNotFound(err) {
		t.Fatal("non-JSON 404 reported as not found")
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

func TestLoopbackHTTPEndpoint(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.2", "[::1]"} {
		var sent bool
		c := &adminapi.Client{Endpoint: "http://" + host + ":1", Token: token, HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { sent = true; return nil, errors.New("stop") }),
		}}
		if _, err := c.ListRoles(t.Context()); err == nil || strings.Contains(err.Error(), "endpoint") || !sent {
			t.Errorf("host %s: sent = %v err = %v", host, sent, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBadEndpoint(t *testing.T) {
	for _, ep := range []string{"", "ccproxy.example.com", "ftp://ccproxy.example.com", "http://", "https://",
		"https://ccproxy.example.com?x=1", "https://ccproxy.example.com/?", "https://ccproxy.example.com#frag",
		"https://u:p@ccproxy.example.com", "http://ccproxy.example.com", "http://10.0.0.1:8080", "http://[::ffff:10.0.0.1]"} {
		want := "endpoint"
		if strings.Contains(ep, "@") {
			want = "userinfo"
		}
		c := &adminapi.Client{Endpoint: ep, Token: token}
		if _, err := c.ListRoles(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("endpoint %q: err = %v, want %q", ep, err, want)
		}
	}
}

func TestNilHTTPClientUsesDefaultClient(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	orig := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = orig })
	http.DefaultClient.Transport = srv.Client().Transport

	c := &adminapi.Client{Endpoint: srv.URL, Token: token}
	_, err := c.ListRoles(t.Context())
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Fatalf("err = %#v", err)
	}
	if hits != 1 {
		t.Fatalf("%d requests reached the server, want 1", hits)
	}
	if http.DefaultClient.CheckRedirect != nil {
		t.Fatal("http.DefaultClient's CheckRedirect was changed")
	}
}

func TestUnknownRouteIsNotNotFound(t *testing.T) {
	c, _, _ := newClient(t)
	c.Endpoint += "wrong-prefix"
	_, err := c.ListRoles(t.Context())
	var apiErr *adminapi.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Type != "route_not_found_error" {
		t.Fatalf("err = %#v", err)
	}
	if adminapi.IsNotFound(err) {
		t.Fatal("unknown route reported as not found")
	}
	c, _, _ = newClient(t)
	if _, err := c.GetRole(t.Context(), "missing"); !adminapi.IsNotFound(err) {
		t.Fatalf("missing role: err = %v, want not found", err)
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write([]byte(`{"roles":[]}`))
	}))
	defer target.Close()
	for _, loc := range []string{target.URL + "/ccproxy/v1/roles", "/elsewhere"} {
		hits = 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			http.Redirect(w, r, loc, http.StatusTemporaryRedirect)
		}))
		hc := srv.Client()
		c := &adminapi.Client{Endpoint: srv.URL, Token: token, HTTPClient: hc}
		_, err := c.ListRoles(t.Context())
		srv.Close()
		var apiErr *adminapi.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
			t.Fatalf("%s: err = %#v", loc, err)
		}
		if hits != 1 {
			t.Fatalf("%s: %d requests reached servers, want 1", loc, hits)
		}
		if hc.CheckRedirect != nil {
			t.Fatalf("%s: caller's CheckRedirect was changed", loc)
		}
	}
}

func TestValidateEndpoint(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		want     string
	}{
		{"https://ccproxy.example.com", ""},
		{"https://ccproxy.example.com/", ""},
		{"https://ccproxy.example.com:8443/base", ""},
		{"http://localhost:8080", ""},
		{"http://LOCALHOST", ""},
		{"http://127.0.0.1:1", ""},
		{"http://127.0.0.2", ""},
		{"http://[::1]:1", ""},
		{"", "http or https URL"},
		{"ccproxy.example.com", "http or https URL"},
		{"ftp://ccproxy.example.com", "http or https URL"},
		{"https://", "http or https URL"},
		{"https://ccproxy.example.com?x=1", "http or https URL"},
		{"https://ccproxy.example.com/?", "http or https URL"},
		{"https://ccproxy.example.com#frag", "http or https URL"},
		{"https://u:p@ccproxy.example.com", "must not contain userinfo"},
		{"http://ccproxy.example.com", "must use https"},
		{"http://10.0.0.1:8080", "must use https"},
		{"http://[::ffff:10.0.0.1]", "must use https"},
	} {
		err := adminapi.ValidateEndpoint(tc.endpoint)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("ValidateEndpoint(%q) = %v, want %q", tc.endpoint, err, tc.want)
		}
		c := &adminapi.Client{Endpoint: tc.endpoint, Token: token, HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("stop") }),
		}}
		if _, cerr := c.ListRoles(t.Context()); (err == nil) != (cerr != nil && !strings.Contains(cerr.Error(), "endpoint")) {
			t.Errorf("client and ValidateEndpoint disagree on %q: %v vs %v", tc.endpoint, cerr, err)
		}
	}
}
