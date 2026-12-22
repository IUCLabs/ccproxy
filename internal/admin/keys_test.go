package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const (
	keyA = "00000000-0000-4000-8000-00000000000a"
	keyB = "00000000-0000-4000-8000-00000000000b"
	keyC = "00000000-0000-4000-8000-00000000000c"
	keyD = "00000000-0000-4000-8000-00000000000d"
)

// keyNow is the fake store's notion of now for Active.
var keyNow = t0.Add(24 * time.Hour)

func isUUID(id string) bool {
	return len(id) == 36 && strings.Count(id, "-") == 4
}

func (s *memStore) ListKeys(_ context.Context, f store.KeyFilter) ([]store.Key, error) {
	unlock, err := s.enter()
	defer unlock()
	s.filters = append(s.filters, f)
	if err != nil {
		return nil, err
	}
	out := []store.Key{}
	for _, k := range s.keys {
		if (f.Role == "" || k.Role == f.Role) && (f.Subject == "" || k.Subject == f.Subject) &&
			(f.Active == nil || *f.Active == k.Active(keyNow)) {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b store.Key) int {
		if c := b.IssuedAt.Compare(a.IssuedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (s *memStore) RevokeKey(_ context.Context, id, reason string) (store.Key, bool, error) {
	unlock, err := s.enter()
	defer unlock()
	if err != nil {
		return store.Key{}, false, err
	}
	if !isUUID(id) {
		return store.Key{}, false, store.ErrNotFound
	}
	for i, k := range s.keys {
		if k.ID == id {
			if k.RevokedAt != nil {
				return k, false, nil
			}
			now := s.tick()
			k.RevokedAt, k.RevokedReason = &now, reason
			s.keys[i] = k
			return k, true, nil
		}
	}
	return store.Key{}, false, store.ErrNotFound
}

func (s *memStore) RevokeKeys(_ context.Context, f store.KeyFilter, reason string) (int64, error) {
	unlock, err := s.enter()
	defer unlock()
	s.filters = append(s.filters, f)
	if err != nil {
		return 0, err
	}
	if f.Role == "" && f.Subject == "" {
		return 0, fmt.Errorf("%w: bulk revoke needs a role or a subject", store.ErrInvalid)
	}
	var n int64
	for i, k := range s.keys {
		if k.RevokedAt == nil && (f.Role == "" || k.Role == f.Role) && (f.Subject == "" || k.Subject == f.Subject) {
			now := s.tick()
			s.keys[i].RevokedAt, s.keys[i].RevokedReason = &now, reason
			n++
		}
	}
	return n, nil
}

// seedKeys adds, newest first: an active key, a capped (revoked) key, an
// expired but unrevoked key, and an active key under another role.
func seedKeys(e *env) {
	revoked := t0.Add(2 * time.Hour)
	used := t0.Add(3 * time.Hour)
	e.store.keys = []store.Key{
		{ID: keyA, Role: "agents", Subject: "entity-1", ClientName: "laptop", IssuedAt: t0.Add(4 * time.Hour), ExpiresAt: t0.Add(48 * time.Hour), LastUsedAt: &used},
		{ID: keyB, Role: "agents", Subject: "entity-1", IssuedAt: t0.Add(time.Hour), ExpiresAt: t0.Add(48 * time.Hour), RevokedAt: &revoked, RevokedReason: store.RevokedMaxKeysPerClient},
		{ID: keyC, Role: "agents", Subject: "entity-2", IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{ID: keyD, Role: "ci", Subject: "entity-2", IssuedAt: t0.Add(5 * time.Hour), ExpiresAt: t0.Add(48 * time.Hour)},
	}
}

func listIDs(t *testing.T, e *env, query string) adminapi.KeyList {
	t.Helper()
	rec := e.do("GET", "/ccproxy/v1/keys"+query, "")
	expect(t, rec, 200)
	return decodeBody[adminapi.KeyList](t, rec)
}

func ids(l adminapi.KeyList) string {
	out := make([]string, len(l.Keys))
	for i, k := range l.Keys {
		out[i] = k.ID[len(k.ID)-1:]
	}
	return strings.Join(out, "")
}

func TestKeyListFilters(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/ccproxy/v1/keys", "")
	expect(t, rec, 200)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"keys":[],"truncated":false}` {
		t.Fatalf("empty list = %s", got)
	}

	seedKeys(e)
	for _, tc := range []struct{ query, want string }{
		{"", "dabc"},
		{"?active=true", "da"},
		{"?active=false", "bc"},
		{"?role=agents", "abc"},
		{"?subject=entity-2", "dc"},
		{"?role=agents&subject=entity-2&active=false", "c"},
		{"?role=missing", ""},
		{"?role=&subject=", "dabc"},
	} {
		if got := listIDs(t, e, tc.query); ids(got) != tc.want || got.Truncated {
			t.Errorf("%q = %s truncated=%v, want %s", tc.query, ids(got), got.Truncated, tc.want)
		}
	}
}

func TestKeyListLimitAndTruncated(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)
	for _, tc := range []struct {
		query     string
		want      string
		truncated bool
		asked     int
	}{
		{"", "dabc", false, DefaultKeyLimit + 1},
		{"?limit=2", "da", true, 3},
		{"?limit=3", "dab", true, 4},
		{"?limit=4", "dabc", false, 5},
		{"?limit=5000", "dabc", false, MaxKeyLimit + 1},
		{"?limit=1&active=false", "b", true, 2},
	} {
		e.store.filters = nil
		got := listIDs(t, e, tc.query)
		if ids(got) != tc.want || got.Truncated != tc.truncated {
			t.Errorf("%q = %s truncated=%v, want %s truncated=%v", tc.query, ids(got), got.Truncated, tc.want, tc.truncated)
		}
		if len(e.store.filters) != 1 || e.store.filters[0].Limit != tc.asked {
			t.Errorf("%q asked the store for %+v, want limit %d", tc.query, e.store.filters, tc.asked)
		}
	}
}

func TestKeyListQueryValidation(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)
	for _, q := range []string{
		"?active=yes",
		"?active=1",
		"?active=",
		"?limit=0",
		"?limit=-1",
		"?limit=abc",
		"?limit=5001",
		"?limit=99999999999999999999",
		"?role=user%40example.com",
		"?role=a&role=b",
		"?state=user%40example.com",
		"?subject=user%40example.com",
		"?subject=user@example.com",
		"?role=agents&subject=user%40example.com",
		"?subject=" + strings.Repeat("a", 129),
		"?subject=entity%2F1",
		"?role=agents;active=true",
		"?active=true;subject=user%40example.com",
		"?subject=%zz",
		"?subject=user%40example.com&x=%zz",
	} {
		rec := e.do("GET", "/ccproxy/v1/keys"+q, "")
		body := rec.Body.String()
		er := expectError(t, rec, 400, "invalid_request_error")
		if strings.Contains(body, subName) || strings.Contains(e.logs.String(), subName) {
			t.Errorf("%q: value echoed: %s", q, er.Error.Message)
		}
	}
	if e.store.callCount() != 0 {
		t.Fatalf("store called for invalid queries")
	}
}

func TestKeyResponsesHoldNoKeyMaterial(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)
	want := []string{"client_name", "expires_at", "id", "issued_at", "last_used_at", "revoked_at", "revoked_reason", "role", "subject"}
	check := func(raw json.RawMessage) {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("decode key: %v", err)
		}
		fields := make([]string, 0, len(m))
		for f := range m {
			fields = append(fields, f)
		}
		slices.Sort(fields)
		if !slices.Equal(fields, want) {
			t.Fatalf("key fields = %v, want %v", fields, want)
		}
	}
	var list struct{ Keys []json.RawMessage }
	if err := json.Unmarshal(e.do("GET", "/ccproxy/v1/keys", "").Body.Bytes(), &list); err != nil || len(list.Keys) != 4 {
		t.Fatalf("list = %d keys, %v", len(list.Keys), err)
	}
	for _, k := range list.Keys {
		check(k)
	}
	rec := e.do("DELETE", "/ccproxy/v1/keys/"+keyA, "")
	expect(t, rec, 200)
	check(rec.Body.Bytes())
}

func TestRevokeKeyIsIdempotent(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)

	rec := e.do("DELETE", "/ccproxy/v1/keys/"+keyA, "")
	expect(t, rec, 200)
	first := decodeBody[adminapi.Key](t, rec)
	if first.ID != keyA || first.RevokedAt == nil || first.RevokedReason != RevokedAdmin || first.ClientName != "laptop" || first.LastUsedAt == nil {
		t.Fatalf("revoked = %+v", first)
	}
	again := decodeBody[adminapi.Key](t, e.do("DELETE", "/ccproxy/v1/keys/"+keyA, ""))
	if !again.RevokedAt.Equal(*first.RevokedAt) || again.RevokedReason != RevokedAdmin {
		t.Fatalf("second revoke = %+v, want original %v", again, first.RevokedAt)
	}

	capped := decodeBody[adminapi.Key](t, e.do("DELETE", "/ccproxy/v1/keys/"+keyB, ""))
	if capped.RevokedReason != store.RevokedMaxKeysPerClient || !capped.RevokedAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("already revoked key = %+v, want its original revocation", capped)
	}

	for _, id := range []string{"not-a-uuid", "12345", "00000000-0000-4000-8000-000000000999"} {
		expectError(t, e.do("DELETE", "/ccproxy/v1/keys/"+id, ""), 404, "not_found_error")
	}
}

func TestRevokeKeys(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)

	rec := e.do("POST", "/ccproxy/v1/keys/revoke", `{"subject":"entity-2"}`)
	expect(t, rec, 200)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"revoked":2}` {
		t.Fatalf("revoke by subject = %s", got)
	}
	if got := decodeBody[adminapi.RevokeKeysResponse](t, e.do("POST", "/ccproxy/v1/keys/revoke", `{"role":"agents"}`)); got.Revoked != 1 {
		t.Fatalf("revoke by role = %d, want 1 (others already revoked)", got.Revoked)
	}
	if got := decodeBody[adminapi.RevokeKeysResponse](t, e.do("POST", "/ccproxy/v1/keys/revoke", `{"role":"agents","subject":"entity-1"}`)); got.Revoked != 0 {
		t.Fatalf("repeat revoke = %d, want 0", got.Revoked)
	}
	if l := listIDs(t, e, "?active=true"); len(l.Keys) != 0 {
		t.Fatalf("active after bulk revoke = %s", ids(l))
	}
	last := e.store.filters[len(e.store.filters)-2]
	if last.Role != "agents" || last.Subject != "entity-1" || last.Active != nil || last.Limit != 0 {
		t.Fatalf("store filter = %+v", last)
	}
}

func TestRevokeKeysValidation(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)
	for _, body := range []string{
		`{}`,
		`{"role":"","subject":""}`,
		`{"role":"user@example.com"}`,
		`{"role":"agents","active":true}`,
		`{"role":"agents"} {}`,
		`{"subject":"user@example.com"}`,
		`{"role":"agents","subject":"user@example.com"}`,
		`{"subject":"entity/1"}`,
		`[]`,
		``,
	} {
		rec := e.do("POST", "/ccproxy/v1/keys/revoke", body)
		resp := rec.Body.String()
		expectError(t, rec, 400, "invalid_request_error")
		if strings.Contains(resp, subName) || strings.Contains(e.logs.String(), subName) {
			t.Errorf("%q: value echoed: %s", body, resp)
		}
	}
	if e.store.callCount() != 0 {
		t.Fatalf("store called for invalid bulk revokes")
	}
}

func TestKeyAuditLog(t *testing.T) {
	e := newEnv(t)
	seedKeys(e)
	expect(t, e.do("GET", "/ccproxy/v1/keys", ""), 200)
	expect(t, e.do("DELETE", "/ccproxy/v1/keys/"+keyD, ""), 200)
	expect(t, e.do("DELETE", "/ccproxy/v1/keys/"+keyD, ""), 200)
	expect(t, e.do("DELETE", "/ccproxy/v1/keys/"+keyB, ""), 200)
	expect(t, e.do("POST", "/ccproxy/v1/keys/revoke", `{"role":"agents","subject":"entity-1"}`), 200)
	expectError(t, e.do("DELETE", "/ccproxy/v1/keys/"+keyD[:35]+"0", ""), 404, "not_found_error")

	type entry struct {
		Level    string
		Msg      string
		Action   string
		KeyID    string `json:"key_id"`
		Role     string
		Subject  string
		Count    *int64
		Identity struct{ Sub string }
	}
	var got []entry
	for line := range strings.SplitSeq(strings.TrimSpace(e.logs.String()), "\n") {
		var en entry
		if err := json.Unmarshal([]byte(line), &en); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if en.Msg != "admin action" || en.Level != "INFO" || en.Identity.Sub != caller.Subject {
			t.Fatalf("unexpected log line: %s", line)
		}
		got = append(got, en)
	}
	if len(got) != 2 {
		t.Fatalf("got %d audit lines, want 2: %s", len(got), e.logs)
	}
	if g := got[0]; g.Action != "key.revoke" || g.KeyID != keyD || g.Role != "ci" || g.Count != nil {
		t.Fatalf("key.revoke line = %+v", g)
	}
	if g := got[1]; g.Action != "keys.revoke" || g.Role != "agents" || g.Subject != "entity-1" || g.Count == nil || *g.Count != 1 {
		t.Fatalf("keys.revoke line = %+v", g)
	}
}

func TestKeyRouting(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct{ method, path, allow string }{
		// POST /ccproxy/v1/keys is the key exchange, mounted outside this handler.
		{"POST", "/ccproxy/v1/keys", "GET"},
		{"DELETE", "/ccproxy/v1/keys", "GET"},
		{"GET", "/ccproxy/v1/keys/" + keyA, "DELETE"},
		{"GET", "/ccproxy/v1/keys/revoke", "POST"},
		{"DELETE", "/ccproxy/v1/keys/revoke", "POST"},
	} {
		rec := e.do(tc.method, tc.path, `{"role":"agents"}`)
		expectError(t, rec, 405, "invalid_request_error")
		if got := rec.Header().Get("Allow"); got != tc.allow {
			t.Errorf("%s %s Allow = %q, want %q", tc.method, tc.path, got, tc.allow)
		}
	}
	if e.store.callCount() != 0 {
		t.Fatalf("store called")
	}
}
