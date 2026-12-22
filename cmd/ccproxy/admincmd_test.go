package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/admin/admintest"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const adminToken = "eyJ.admin-token-do-not-print.sig"

type adminCall struct {
	method, path, query, auth string
	body                      []byte
}

type adminEnv struct {
	t     *testing.T
	store *admintest.Store
	url   string
	mu    sync.Mutex
	calls []adminCall
}

func newAdminEnv(t *testing.T) *adminEnv {
	t.Helper()
	e := &adminEnv{t: t, store: admintest.NewStore()}
	h := admintest.Handler(adminToken, e.store)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.calls = append(e.calls, adminCall{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), body})
		e.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	e.url = srv.URL
	t.Setenv(envAdminEndpoint, srv.URL)
	t.Setenv(envAdminToken, adminToken)
	return e
}

func (e *adminEnv) last() adminCall {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		e.t.Fatal("no request reached the server")
	}
	return e.calls[len(e.calls)-1]
}

func (e *adminEnv) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func (e *adminEnv) lastBody(v any) {
	e.t.Helper()
	if err := json.Unmarshal(e.last().body, v); err != nil {
		e.t.Fatalf("request body: %v", err)
	}
}

func runAdmin(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(append([]string{"admin"}, args...))
	err := root.ExecuteContext(t.Context())
	if strings.Contains(out.String(), adminToken) || (err != nil && strings.Contains(err.Error(), adminToken)) {
		t.Fatalf("token printed: out %q err %v", out.String(), err)
	}
	return out.String(), err
}

func mustAdmin(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runAdmin(t, "", args...)
	if err != nil {
		t.Fatalf("admin %v: %v\n%s", args, err, out)
	}
	return out
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdminSubscriptionFlags(t *testing.T) {
	e := newAdminEnv(t)
	out := mustAdmin(t, "subscription", "put", "team-a", "--name", "user@example.com", "--enabled=false", "--token-expires-at", "2027-01-31T00:00:00Z")
	c := e.last()
	if c.method != http.MethodPut || c.path != "/ccproxy/v1/subscriptions/team-a" || c.auth != "Bearer "+adminToken {
		t.Fatalf("call = %+v", c)
	}
	var req adminapi.PutSubscriptionRequest
	e.lastBody(&req)
	if req.Name != "user@example.com" || req.Enabled == nil || *req.Enabled || req.TokenExpiresAt == nil ||
		!req.TokenExpiresAt.Equal(time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("body = %s", c.body)
	}
	if !strings.Contains(out, "ALIAS") || !strings.Contains(out, "team-a") || !strings.Contains(out, "false") {
		t.Fatalf("table = %q", out)
	}

	mustAdmin(t, "subscription", "put", "team-b", "--name", "other@example.com")
	if body := string(e.last().body); strings.Contains(body, "enabled") || strings.Contains(body, "token_expires_at") {
		t.Fatalf("unset flags sent: %s", body)
	}

	out = mustAdmin(t, "subscription", "list")
	if strings.Index(out, "team-a") > strings.Index(out, "team-b") || !strings.Contains(out, "other@example.com") {
		t.Fatalf("list = %q", out)
	}
	mustAdmin(t, "subscription", "get", "team-b")
	if p := e.last().path; p != "/ccproxy/v1/subscriptions/team-b" {
		t.Fatalf("get path = %q", p)
	}
	if out := mustAdmin(t, "subscription", "delete", "team-b"); !strings.Contains(out, "deleted subscription team-b") {
		t.Fatalf("delete = %q", out)
	}
	if e.last().method != http.MethodDelete {
		t.Fatal("delete did not send DELETE")
	}
}

func TestAdminSubscriptionFile(t *testing.T) {
	e := newAdminEnv(t)
	p := writeFile(t, `{"name":"user@example.com","enabled":false}`)
	mustAdmin(t, "subscription", "put", "team-a", "-f", p)
	var req adminapi.PutSubscriptionRequest
	e.lastBody(&req)
	if req.Name != "user@example.com" || req.Enabled == nil || *req.Enabled {
		t.Fatalf("body = %s", e.last().body)
	}

	if _, err := runAdmin(t, `{"name":"other@example.com"}`, "subscription", "put", "team-b", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	e.lastBody(&req)
	if req.Name != "other@example.com" {
		t.Fatalf("stdin body = %s", e.last().body)
	}

	n := e.count()
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"flag with file", []string{"subscription", "put", "x", "-f", p, "--name", "user@example.com"}, "cannot be combined with --name"},
		{"unknown field", []string{"subscription", "put", "x", "-f", writeFile(t, `{"nam":"user@example.com"}`)}, "unknown field"},
		{"two objects", []string{"subscription", "put", "x", "-f", writeFile(t, `{"name":"a"} {"name":"b"}`)}, "one JSON object"},
		{"trailing bracket", []string{"subscription", "put", "x", "-f", writeFile(t, `{"name":"a"}]`)}, "one JSON object"},
		{"trailing brace", []string{"subscription", "put", "x", "-f", writeFile(t, `{"name":"a"}}`)}, "one JSON object"},
		{"missing name", []string{"subscription", "put", "x"}, "--name or -f is required"},
		{"bad time", []string{"subscription", "put", "x", "--name", "user@example.com", "--token-expires-at", "tomorrow"}, "RFC 3339"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runAdmin(t, "", tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if e.count() != n {
		t.Fatal("a rejected command reached the server")
	}
}

func TestAdminFileErrorsHideContent(t *testing.T) {
	e := newAdminEnv(t)
	n := e.count()
	for _, body := range []string{
		`{"name":"x","token_expires_at":"user@example.com"}`,
		`{"user@example.com":1}`,
		`{"name":"user@example.com","enabled":"user@example.com"}`,
		`{"name":"user@example.com"`,
		`{"name":"x"} user@example.com`,
		`user@example.com`,
	} {
		_, err := runAdmin(t, "", "subscription", "put", "x", "-f", writeFile(t, body))
		if err == nil || strings.Contains(err.Error(), "user@example.com") || strings.Contains(err.Error(), "example") {
			t.Errorf("%s: err = %v", body, err)
		}
	}
	if e.count() != n {
		t.Fatal("a rejected command reached the server")
	}
}

func TestAdminRoleFlags(t *testing.T) {
	e := newAdminEnv(t)
	mustAdmin(t, "subscription", "put", "team-a", "--name", "user@example.com")
	mustAdmin(t, "subscription", "put", "team-b", "--name", "other@example.com")
	out := mustAdmin(t, "role", "put", "agents", "--subscriptions", "team-a,team-b", "--ttl", "24h", "--max-ttl", "720h",
		"--max-keys-per-client", "3", "--bound-service-accounts", "agents/runner", "--bound-groups", "admins", "--bound-groups", "ops",
		"--bound-entities", "entity-1")
	c := e.last()
	if c.method != http.MethodPut || c.path != "/ccproxy/v1/roles/agents" {
		t.Fatalf("call = %+v", c)
	}
	var req adminapi.PutRoleRequest
	e.lastBody(&req)
	if *req.TTLSeconds != 86400 || *req.MaxTTLSeconds != 2592000 || req.MaxKeysPerClient != 3 ||
		strings.Join(req.Subscriptions, ",") != "team-a,team-b" || strings.Join(req.BoundGroups, ",") != "admins,ops" ||
		strings.Join(req.BoundServiceAccounts, ",") != "agents/runner" || strings.Join(req.BoundEntities, ",") != "entity-1" {
		t.Fatalf("body = %s", c.body)
	}
	if !strings.Contains(out, "24h0m0s") || !strings.Contains(out, "team-a,team-b") {
		t.Fatalf("table = %q", out)
	}

	p := writeFile(t, `{"ttl_seconds":60,"max_ttl_seconds":120}`)
	mustAdmin(t, "role", "put", "ci", "-f", p)
	e.lastBody(&req)
	if *req.TTLSeconds != 60 || *req.MaxTTLSeconds != 120 {
		t.Fatalf("file body = %s", e.last().body)
	}

	out = mustAdmin(t, "role", "list")
	if !strings.Contains(out, "agents") || !strings.Contains(out, "ci") {
		t.Fatalf("list = %q", out)
	}
	mustAdmin(t, "role", "get", "ci")
	if p := e.last().path; p != "/ccproxy/v1/roles/ci" {
		t.Fatalf("get path = %q", p)
	}
	if out := mustAdmin(t, "role", "delete", "ci"); !strings.Contains(out, "deleted role ci") {
		t.Fatalf("delete = %q", out)
	}
}

func TestAdminRoleDurations(t *testing.T) {
	e := newAdminEnv(t)
	n := e.count()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--ttl", "1500ms", "--max-ttl", "1h"}, "--ttl must be a positive whole number of seconds"},
		{[]string{"--ttl", "500ms", "--max-ttl", "1h"}, "--ttl must be"},
		{[]string{"--ttl", "1h", "--max-ttl", "0s"}, "--max-ttl must be"},
		{[]string{"--ttl", "-1h", "--max-ttl", "1h"}, "--ttl must be"},
		{[]string{"--max-ttl", "1h"}, "--ttl must be"},
		{[]string{"--ttl", "1h", "--max-ttl", "1h", "-f", "x.json"}, "cannot be combined with --ttl"},
	} {
		_, err := runAdmin(t, "", append([]string{"role", "put", "agents"}, tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err = %v, want %q", tc.args, err, tc.want)
		}
	}
	if e.count() != n {
		t.Fatal("a rejected command reached the server")
	}
	mustAdmin(t, "role", "put", "agents", "--ttl", "90s", "--max-ttl", "1h30m")
	var req adminapi.PutRoleRequest
	e.lastBody(&req)
	if *req.TTLSeconds != 90 || *req.MaxTTLSeconds != 5400 {
		t.Fatalf("body = %s", e.last().body)
	}
}

func seedAdminKeys(e *adminEnv) {
	now := time.Now().UTC()
	revoked := now.Add(-time.Minute)
	e.store.AddKeys(
		store.Key{ID: "00000000-0000-4000-8000-00000000000a", Role: "agents", Subject: "entity-1", ClientName: "laptop", IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)},
		store.Key{ID: "00000000-0000-4000-8000-00000000000b", Role: "agents", Subject: "entity-2", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour), RevokedAt: &revoked, RevokedReason: "max_keys_per_client"},
	)
}

func TestAdminKeys(t *testing.T) {
	e := newAdminEnv(t)
	seedAdminKeys(e)

	out := mustAdmin(t, "key", "list", "--role", "agents", "--subject", "entity-1", "--active=true", "--limit", "5")
	if q := e.last().query; q != "active=true&limit=5&role=agents&subject=entity-1" {
		t.Fatalf("query = %q", q)
	}
	if e.last().path != "/ccproxy/v1/keys" || !strings.Contains(out, "laptop") {
		t.Fatalf("list = %q", out)
	}

	mustAdmin(t, "key", "list")
	if q := e.last().query; q != "" {
		t.Fatalf("unset filters sent: %q", q)
	}
	out = mustAdmin(t, "key", "list", "--active=false")
	if q := e.last().query; q != "active=false" || !strings.Contains(out, "revoked (max_keys_per_client)") {
		t.Fatalf("query %q, out %q", q, out)
	}

	out = mustAdmin(t, "key", "list", "--limit", "1")
	if !strings.Contains(out, "more keys matched than --limit 1") {
		t.Fatalf("truncation not reported: %q", out)
	}

	out = mustAdmin(t, "key", "revoke", "00000000-0000-4000-8000-00000000000a")
	if c := e.last(); c.method != http.MethodDelete || c.path != "/ccproxy/v1/keys/00000000-0000-4000-8000-00000000000a" {
		t.Fatalf("revoke call = %+v", c)
	}
	if !strings.Contains(out, "revoked (admin)") {
		t.Fatalf("revoke = %q", out)
	}

	seedAdminKeys(e)
	out = mustAdmin(t, "key", "revoke-all", "--subject", "entity-1")
	var req adminapi.RevokeKeysRequest
	e.lastBody(&req)
	if e.last().path != "/ccproxy/v1/keys/revoke" || req.Subject != "entity-1" || req.Role != "" {
		t.Fatalf("revoke-all body = %s", e.last().body)
	}
	if !strings.Contains(out, "revoked 1 key(s)") {
		t.Fatalf("revoke-all = %q", out)
	}

	n := e.count()
	if _, err := runAdmin(t, "", "key", "revoke-all"); err == nil || !strings.Contains(err.Error(), "--role or --subject") {
		t.Fatalf("revoke-all without filter: %v", err)
	}
	if e.count() != n {
		t.Fatal("revoke-all without filter reached the server")
	}
}

func TestAdminJSONOutput(t *testing.T) {
	e := newAdminEnv(t)
	seedAdminKeys(e)
	mustAdmin(t, "subscription", "put", "team-a", "--name", "user@example.com")

	var subs adminapi.SubscriptionList
	if err := json.Unmarshal([]byte(mustAdmin(t, "-o", "json", "subscription", "list")), &subs); err != nil {
		t.Fatal(err)
	}
	if len(subs.Subscriptions) != 1 || subs.Subscriptions[0].Name != "user@example.com" {
		t.Fatalf("subscriptions = %+v", subs)
	}
	var keys adminapi.KeyList
	if err := json.Unmarshal([]byte(mustAdmin(t, "key", "list", "--output", "json", "--limit", "1")), &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys.Keys) != 1 || !keys.Truncated {
		t.Fatalf("keys = %+v", keys)
	}
	var res adminapi.RevokeKeysResponse
	if err := json.Unmarshal([]byte(mustAdmin(t, "-o", "json", "key", "revoke-all", "--role", "agents")), &res); err != nil {
		t.Fatal(err)
	}
	if res.Revoked != 1 {
		t.Fatalf("revoked = %d", res.Revoked)
	}
	if out := mustAdmin(t, "-o", "json", "subscription", "delete", "team-a"); out != "" {
		t.Fatalf("json delete printed %q", out)
	}
	if _, err := runAdmin(t, "", "-o", "yaml", "role", "list"); err == nil || !strings.Contains(err.Error(), "table or json") {
		t.Fatalf("bad output: %v", err)
	}
}

func TestAdminEndpointAndToken(t *testing.T) {
	e := newAdminEnv(t)

	t.Setenv(envAdminEndpoint, "")
	if _, err := runAdmin(t, "", "role", "list"); err == nil || !strings.Contains(err.Error(), "no endpoint") {
		t.Fatalf("missing endpoint: %v", err)
	}
	mustAdmin(t, "--endpoint", e.url, "role", "list")

	t.Setenv(envAdminEndpoint, e.url)
	t.Setenv(envAdminToken, "")
	if _, err := runAdmin(t, "", "role", "list"); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("missing token: %v", err)
	}
	if _, err := runAdmin(t, "", "--token-file", writeFile(t, " \n"), "role", "list"); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("blank token file: %v", err)
	}

	mustAdmin(t, "--token-file", writeFile(t, adminToken+"\n"), "role", "list")
	if a := e.last().auth; a != "Bearer "+adminToken {
		t.Fatalf("file token auth = %q", a)
	}

	if _, err := runAdmin(t, adminToken+"\n", "--token-file", "-", "role", "list"); err != nil {
		t.Fatal(err)
	}
	if a := e.last().auth; a != "Bearer "+adminToken {
		t.Fatalf("stdin token auth = %q", a)
	}

	t.Setenv(envAdminToken, "stale-env-token")
	mustAdmin(t, "--token-file", writeFile(t, adminToken), "role", "list")
	if a := e.last().auth; a != "Bearer "+adminToken {
		t.Fatalf("--token-file did not take precedence: %q", a)
	}

	if _, err := runAdmin(t, adminToken, "--token-file", "-", "subscription", "put", "x", "-f", "-"); err == nil || !strings.Contains(err.Error(), "both read stdin") {
		t.Fatalf("double stdin: %v", err)
	}
	if _, err := runAdmin(t, "", "--token-file", filepath.Join(t.TempDir(), "missing"), "role", "list"); err == nil || !strings.Contains(err.Error(), "token file") {
		t.Fatalf("missing token file: %v", err)
	}
}

func TestAdminAPIErrors(t *testing.T) {
	e := newAdminEnv(t)
	out, err := runAdmin(t, "", "subscription", "get", "nope")
	if err == nil || !strings.Contains(err.Error(), "subscription not found") || !strings.Contains(out, "subscription not found") {
		t.Fatalf("not found: err %v out %q", err, out)
	}

	t.Setenv(envAdminToken, "wrong-token")
	if _, err := runAdmin(t, "", "role", "list"); err == nil || !strings.Contains(err.Error(), "invalid identity token") {
		t.Fatalf("bad token: %v", err)
	}
	if a := e.last().auth; a != "Bearer wrong-token" {
		t.Fatalf("auth = %q", a)
	}
}

func TestAdminTokenNotInHelp(t *testing.T) {
	newAdminEnv(t)
	out := mustAdmin(t, "--help")
	if strings.Contains(out, "--token ") || !strings.Contains(out, "--token-file") {
		t.Fatalf("help = %q", out)
	}
}
