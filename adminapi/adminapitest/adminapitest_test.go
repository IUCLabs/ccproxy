package adminapitest_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/adminapi/adminapitest"
)

func ptr[T any](v T) *T { return &v }

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var e *adminapi.APIError
	if !errors.As(err, &e) || e.Status != status {
		t.Fatalf("err = %v, want HTTP %d", err, status)
	}
}

func TestServerLoopback(t *testing.T) {
	srv, c := adminapitest.NewServer(t)
	u, err := url.Parse(srv.URL)
	if err != nil || u.Hostname() != "127.0.0.1" {
		t.Fatalf("server URL %q, err %v", srv.URL, err)
	}
	if err := adminapi.ValidateEndpoint(c.Endpoint); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsOtherTokens(t *testing.T) {
	srv, _ := adminapitest.NewServer(t)
	c := &adminapi.Client{Endpoint: srv.URL, Token: "wrong", HTTPClient: srv.Client()}
	_, err := c.ListRoles(t.Context())
	wantStatus(t, err, http.StatusUnauthorized)
}

func TestRoundTrip(t *testing.T) {
	_, c := adminapitest.NewServer(t)
	ctx := t.Context()

	if _, err := c.GetSubscription(ctx, "max"); !adminapi.IsNotFound(err) {
		t.Fatalf("get missing subscription = %v, want not found", err)
	}
	sub, err := c.PutSubscription(ctx, "max", adminapi.PutSubscriptionRequest{Name: "ops@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if sub.Alias != "max" || sub.Name != "ops@example.com" || !sub.Enabled {
		t.Fatalf("put subscription = %+v", sub)
	}
	got, err := c.GetSubscription(ctx, "max")
	if err != nil || got != sub {
		t.Fatalf("get subscription = %+v, %v; want %+v", got, err, sub)
	}
	_, err = c.PutSubscription(ctx, "other", adminapi.PutSubscriptionRequest{Name: "ops@example.com"})
	wantStatus(t, err, http.StatusConflict)

	if _, err := c.GetRole(ctx, "agents"); !adminapi.IsNotFound(err) {
		t.Fatalf("get missing role = %v, want not found", err)
	}
	role, err := c.PutRole(ctx, "agents", adminapi.PutRoleRequest{
		Subscriptions: []string{"max"}, TTLSeconds: ptr(int64(3600)), MaxTTLSeconds: ptr(int64(7200)),
		BoundServiceAccounts: []string{"ns/sa"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if role.Name != "agents" || len(role.Subscriptions) != 1 || role.TTLSeconds != 3600 {
		t.Fatalf("put role = %+v", role)
	}
	if got, err := c.GetRole(ctx, "agents"); err != nil || got.Name != "agents" || got.MaxTTLSeconds != 7200 {
		t.Fatalf("get role = %+v, %v", got, err)
	}

	wantStatus(t, c.DeleteSubscription(ctx, "max"), http.StatusConflict)

	if err := c.DeleteRole(ctx, "agents"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteRole(ctx, "agents"); !adminapi.IsNotFound(err) {
		t.Fatalf("delete missing role = %v, want not found", err)
	}
	if err := c.DeleteSubscription(ctx, "max"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetSubscription(ctx, "max"); !adminapi.IsNotFound(err) {
		t.Fatalf("get deleted subscription = %v, want not found", err)
	}
}

func TestServersAreIndependent(t *testing.T) {
	_, a := adminapitest.NewServer(t)
	_, b := adminapitest.NewServer(t)
	if _, err := a.PutSubscription(t.Context(), "max", adminapi.PutSubscriptionRequest{Name: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetSubscription(t.Context(), "max"); !adminapi.IsNotFound(err) {
		t.Fatalf("second server sees first's subscription: %v", err)
	}
}
