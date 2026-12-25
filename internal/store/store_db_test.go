package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/golib/pg"
	"github.com/IUCLabs/golib/pg/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/ccproxy/migrations"
)

// testDSN reaches a throwaway Postgres container; empty under -short.
var testDSN string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dsn, terminate, err := pgtest.StartPostgres(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\nrun go test -short to skip database tests\n", err)
		os.Exit(1)
	}
	testDSN = dsn
	code := m.Run()
	terminate()
	os.Exit(code)
}

func testStore(t *testing.T) *Store {
	t.Helper()
	pgtest.SkipIfShort(t)
	ctx := context.Background()
	s, err := Open(ctx, testDSN, Options{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	if _, err := s.pool.Exec(ctx, `TRUNCATE keys, roles, subscriptions`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return s
}

func hashOf(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

func seedRole(t *testing.T, s *Store, maxKeys int) Role {
	t.Helper()
	ctx := context.Background()
	if _, err := s.PutSubscription(ctx, Subscription{Name: testName, Alias: testAlias, Enabled: true}); err != nil {
		t.Fatalf("put subscription: %v", err)
	}
	r := validRole()
	r.MaxKeysPerClient = maxKeys
	got, err := s.PutRole(ctx, r)
	if err != nil {
		t.Fatalf("put role: %v", err)
	}
	return got
}

func issue(t *testing.T, s *Store, key, subject string, maxActive int) Key {
	t.Helper()
	k, err := s.CreateKey(context.Background(), NewKey{
		Hash:      hashOf(key),
		Role:      "agents",
		Subject:   subject,
		ExpiresAt: time.Now().Add(time.Hour),
		MaxActive: maxActive,
	})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	return k
}

func TestOpenIsIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Go(func() {
			again, err := Open(ctx, testDSN, Options{})
			if err == nil {
				again.Close()
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent open: %v", err)
		}
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0001_init.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema_migrations rows = %d, %v", n, err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
}

func TestSubscriptionCRUD(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	exp := time.Now().Add(365 * 24 * time.Hour).Truncate(time.Microsecond)

	got, err := s.PutSubscription(ctx, Subscription{Name: testName, Alias: testAlias, Enabled: true, TokenExpiresAt: &exp})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if got.Name != testName || got.Alias != testAlias || !got.Enabled || !got.TokenExpiresAt.Equal(exp) {
		t.Fatalf("put returned %+v", got)
	}
	created := got.CreatedAt

	const renamed = "renamed@example.com"
	if _, err := s.PutSubscription(ctx, Subscription{Name: renamed, Alias: testAlias}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	got, err = s.GetSubscription(ctx, testAlias)
	if err != nil || got.Name != renamed || got.Enabled || got.TokenExpiresAt != nil || !got.CreatedAt.Equal(created) {
		t.Fatalf("get after rename = %+v, %v; want the new name and created_at %v", got, err, created)
	}

	_, err = s.PutSubscription(ctx, Subscription{Name: renamed, Alias: "max-b"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("second alias taking a name = %v, want ErrConflict", err)
	}
	if strings.Contains(err.Error(), "example.com") {
		t.Fatalf("conflict error %q leaks the name", err)
	}
	if _, err := s.PutSubscription(ctx, Subscription{Name: "other@example.com", Alias: "max-b"}); err != nil {
		t.Fatalf("put second: %v", err)
	}
	if _, err := s.PutSubscription(ctx, Subscription{Name: renamed, Alias: "max-b"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("renaming onto a taken name = %v, want ErrConflict", err)
	}
	list, err := s.ListSubscriptions(ctx)
	if err != nil || len(list) != 2 || list[0].Alias != testAlias || list[1].Alias != "max-b" || list[1].Name != "other@example.com" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	if _, err := s.GetSubscription(ctx, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get by name = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSubscription(ctx, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete by name = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSubscription(ctx, "max-b"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetSubscription(ctx, "max-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSubscription(ctx, "max-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing = %v, want ErrNotFound", err)
	}
}

func TestRoleSurvivesSubscriptionRename(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)

	r := validRole()
	r.Subscriptions = []string{testAlias, "max-missing"}
	if _, err := s.PutRole(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("role listing an unknown alias = %v, want ErrInvalid", err)
	}

	if _, err := s.PutSubscription(ctx, Subscription{Name: "renamed@example.com", Alias: testAlias, Enabled: true}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	got, err := s.GetRole(ctx, "agents")
	if err != nil || len(got.Subscriptions) != 1 || got.Subscriptions[0] != testAlias {
		t.Fatalf("role after rename = %+v, %v", got, err)
	}
	if err := s.DeleteSubscription(ctx, testAlias); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete renamed subscription in use = %v, want ErrInUse", err)
	}
}

func TestRoleCRUD(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	r := validRole()
	if _, err := s.PutRole(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("role naming a missing subscription = %v, want ErrInvalid", err)
	}

	got := seedRole(t, s, 5)
	if got.TTL != r.TTL || got.MaxTTL != r.MaxTTL || got.MaxKeysPerClient != 5 ||
		len(got.Subscriptions) != 1 || got.Subscriptions[0] != testAlias ||
		len(got.BoundServiceAccounts) != 1 || len(got.BoundGroups) != 0 {
		t.Fatalf("put returned %+v", got)
	}

	if err := s.DeleteSubscription(ctx, testAlias); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete subscription in use = %v, want ErrInUse", err)
	}

	r.TTL, r.MaxTTL = time.Hour, 10*365*24*time.Hour
	r.BoundGroups = []string{"ops"}
	if _, err := s.PutRole(ctx, r); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err := s.GetRole(ctx, "agents")
	if err != nil || got.TTL != time.Hour || got.MaxTTL != r.MaxTTL || len(got.BoundGroups) != 1 {
		t.Fatalf("get after update = %+v, %v", got, err)
	}
	list, err := s.ListRoles(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}

	issue(t, s, "sk-ccp-a", "agents/default", 0)
	if err := s.DeleteRole(ctx, "agents"); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	if _, err := s.LookupKey(ctx, hashOf("sk-ccp-a")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("key of deleted role = %v, want ErrNotFound", err)
	}
	if err := s.DeleteRole(ctx, "agents"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing role = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSubscription(ctx, testAlias); err != nil {
		t.Fatalf("delete freed subscription: %v", err)
	}
}

func TestKeyLifecycle(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)

	k := issue(t, s, "sk-ccp-a", "agents/default", 0)
	if k.ID == "" || k.Role != "agents" || !k.Active(time.Now()) {
		t.Fatalf("created %+v", k)
	}
	if _, err := s.CreateKey(ctx, NewKey{Hash: hashOf("sk-ccp-a"), Role: "agents", Subject: "x", ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate hash = %v, want ErrConflict", err)
	}
	if _, err := s.CreateKey(ctx, NewKey{Hash: hashOf("sk-ccp-b"), Role: "missing", Subject: "x", ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown role = %v, want ErrNotFound", err)
	}
	if _, err := s.CreateKey(ctx, NewKey{Hash: hashOf("sk-ccp-b"), Role: "agents", Subject: "x", ExpiresAt: time.Now().Add(-time.Hour)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("past expiry = %v, want ErrInvalid", err)
	}

	got, err := s.LookupKey(ctx, hashOf("sk-ccp-a"))
	if err != nil || got.ID != k.ID {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	if _, err := s.LookupKey(ctx, hashOf("sk-ccp-unknown")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lookup unknown = %v, want ErrNotFound", err)
	}
	if _, err := s.GetKey(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get unknown id = %v, want ErrNotFound", err)
	}

	used := time.Now().Truncate(time.Microsecond)
	if err := s.TouchKeys(ctx, map[string]time.Time{k.ID: used, "00000000-0000-0000-0000-000000000000": used}); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := s.TouchKeys(ctx, map[string]time.Time{k.ID: used.Add(-time.Hour)}); err != nil {
		t.Fatalf("touch older: %v", err)
	}
	got, err = s.GetKey(ctx, k.ID)
	if err != nil || got.LastUsedAt == nil || !got.LastUsedAt.Equal(used) {
		t.Fatalf("last_used_at = %v, %v; want %v", got.LastUsedAt, err, used)
	}

	revoked, changed, err := s.RevokeKey(ctx, k.ID, "admin")
	if err != nil || !changed || revoked.RevokedAt == nil || revoked.RevokedReason != "admin" || revoked.Active(time.Now()) {
		t.Fatalf("revoke = %+v, %v, %v", revoked, changed, err)
	}
	again, changed, err := s.RevokeKey(ctx, k.ID, "later")
	if err != nil || changed || again.RevokedReason != "admin" || !again.RevokedAt.Equal(*revoked.RevokedAt) {
		t.Fatalf("re-revoke = %+v, %v, %v; want original kept, unchanged", again, changed, err)
	}
	if _, _, err := s.RevokeKey(ctx, "00000000-0000-4000-8000-000000000999", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke missing = %v, want ErrNotFound", err)
	}
}

func TestListAndBulkRevoke(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	a := issue(t, s, "sk-ccp-a", "agents/default", 0)
	issue(t, s, "sk-ccp-b", "agents/default", 0)
	issue(t, s, "sk-ccp-c", "ci/runner", 0)

	all, err := s.ListKeys(ctx, KeyFilter{})
	if err != nil || len(all) != 3 {
		t.Fatalf("list all = %d, %v", len(all), err)
	}
	bySubject, err := s.ListKeys(ctx, KeyFilter{Role: "agents", Subject: "agents/default"})
	if err != nil || len(bySubject) != 2 {
		t.Fatalf("list by subject = %d, %v", len(bySubject), err)
	}

	if _, _, err := s.RevokeKey(ctx, a.ID, "admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	active, err := s.ListKeys(ctx, KeyFilter{Active: new(true)})
	if err != nil || len(active) != 2 {
		t.Fatalf("list active = %d, %v", len(active), err)
	}

	n, err := s.RevokeKeys(ctx, KeyFilter{Subject: "agents/default"}, "bulk")
	if err != nil || n != 1 {
		t.Fatalf("bulk revoke by subject = %d, %v; want 1 (one already revoked)", n, err)
	}
	n, err = s.RevokeKeys(ctx, KeyFilter{Role: "agents"}, "bulk")
	if err != nil || n != 1 {
		t.Fatalf("bulk revoke by role = %d, %v", n, err)
	}
	active, err = s.ListKeys(ctx, KeyFilter{Active: new(true)})
	if err != nil || len(active) != 0 {
		t.Fatalf("active after bulk revoke = %d, %v", len(active), err)
	}
}

func TestListKeysActiveStatesLimitAndOrder(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	oldest := issue(t, s, "sk-ccp-old", "agents/default", 0)
	middle := issue(t, s, "sk-ccp-mid", "agents/default", 0)
	newest := issue(t, s, "sk-ccp-new", "agents/default", 0)
	tied := issue(t, s, "sk-ccp-tie", "agents/default", 0)
	_, err := s.pool.Exec(ctx, `
UPDATE keys SET issued_at = v.issued, expires_at = v.issued + v.ttl
FROM (VALUES
    ($1::uuid, now() - interval '3 hours', interval '1 hour'),
    ($2::uuid, now() - interval '2 hours', interval '4 hours'),
    ($3::uuid, now() - interval '1 hour', interval '4 hours'),
    ($4::uuid, now() - interval '1 hour', interval '4 hours')
) AS v (id, issued, ttl)
WHERE keys.id = v.id`, oldest.ID, middle.ID, newest.ID, tied.ID)
	if err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if _, _, err := s.RevokeKey(ctx, middle.ID, "admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	ids := func(ks []Key) []string {
		out := make([]string, len(ks))
		for i, k := range ks {
			out[i] = k.ID
		}
		return out
	}
	tieFirst, tieSecond := newest.ID, tied.ID
	if tieFirst < tieSecond {
		tieFirst, tieSecond = tieSecond, tieFirst
	}

	for _, tc := range []struct {
		name string
		f    KeyFilter
		want []string
	}{
		{"all", KeyFilter{}, []string{tieFirst, tieSecond, middle.ID, oldest.ID}},
		{"active", KeyFilter{Active: new(true)}, []string{tieFirst, tieSecond}},
		{"inactive includes expired", KeyFilter{Active: new(false)}, []string{middle.ID, oldest.ID}},
		{"limit", KeyFilter{Limit: 3}, []string{tieFirst, tieSecond, middle.ID}},
		{"limit with active", KeyFilter{Active: new(false), Limit: 1}, []string{middle.ID}},
	} {
		got, err := s.ListKeys(ctx, tc.f)
		if err != nil || strings.Join(ids(got), ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s = %v, %v; want %v", tc.name, ids(got), err, tc.want)
		}
	}

	n, err := s.RevokeKeys(ctx, KeyFilter{Subject: "agents/default", Active: new(false), Limit: 1}, "bulk")
	if err != nil || n != 3 {
		t.Fatalf("bulk revoke ignoring active and limit = %d, %v; want 3 unrevoked", n, err)
	}
}

func TestCreateKeyCapsActivePerSubject(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 2)

	first := issue(t, s, "sk-ccp-1", "agents/default", 2)
	issue(t, s, "sk-ccp-2", "agents/default", 2)
	other := issue(t, s, "sk-ccp-x", "ci/runner", 2)
	third := issue(t, s, "sk-ccp-3", "agents/default", 2)

	active, err := s.ListKeys(ctx, KeyFilter{Subject: "agents/default", Active: new(true)})
	if err != nil || len(active) != 2 {
		t.Fatalf("active = %d, %v; want 2", len(active), err)
	}
	if active[0].ID != third.ID {
		t.Fatalf("newest active key = %s, want %s", active[0].ID, third.ID)
	}
	got, err := s.GetKey(ctx, first.ID)
	if err != nil || got.Active(time.Now()) || got.RevokedReason != RevokedMaxKeysPerClient {
		t.Fatalf("oldest key = %+v, %v; want revoked by the cap", got, err)
	}
	if got, err := s.GetKey(ctx, other.ID); err != nil || !got.Active(time.Now()) {
		t.Fatalf("other subject's key = %+v, %v; want untouched", got, err)
	}
}

func TestCreateKeyCapUnderConcurrency(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 3)

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			_, err := s.CreateKey(ctx, NewKey{
				Hash:      hashOf("sk-ccp-concurrent-" + strconv.Itoa(i)),
				Role:      "agents",
				Subject:   "agents/default",
				ExpiresAt: time.Now().Add(time.Hour),
				MaxActive: 3,
			})
			if err != nil {
				t.Errorf("create: %v", err)
			}
		})
	}
	wg.Wait()
	active, err := s.ListKeys(ctx, KeyFilter{Subject: "agents/default", Active: new(true)})
	if err != nil || len(active) != 3 {
		t.Fatalf("active = %d, %v; want 3", len(active), err)
	}
}

func TestPurgeKeys(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	live := issue(t, s, "sk-ccp-live", "agents/default", 0)
	gone := issue(t, s, "sk-ccp-gone", "agents/default", 0)
	if _, _, err := s.RevokeKey(ctx, gone.ID, "admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	n, ran, err := s.PurgeKeys(ctx, time.Now().Add(-time.Hour))
	if err != nil || !ran || n != 0 {
		t.Fatalf("purge before revocation = %d, %v, %v; want nothing purged", n, ran, err)
	}
	n, ran, err = s.PurgeKeys(ctx, time.Now().Add(time.Minute))
	if err != nil || !ran || n != 1 {
		t.Fatalf("purge = %d, %v, %v; want 1", n, ran, err)
	}
	if _, err := s.GetKey(ctx, gone.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged key = %v, want ErrNotFound", err)
	}
	if _, err := s.GetKey(ctx, live.ID); err != nil {
		t.Fatalf("live key: %v", err)
	}
}

func TestCountActiveKeys(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	issue(t, s, "sk-ccp-a", "agents/default", 0)
	issue(t, s, "sk-ccp-b", "agents/other", 0)
	gone := issue(t, s, "sk-ccp-c", "agents/default", 0)
	if _, _, err := s.RevokeKey(ctx, gone.ID, "admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got, err := s.CountActiveKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["agents"] != 2 {
		t.Errorf("CountActiveKeys = %v, want agents:2", got)
	}
}

func TestTouchKeysSkipsLockedRows(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	held := issue(t, s, "sk-ccp-held", "agents/default", 0)
	free := issue(t, s, "sk-ccp-free", "agents/default", 0)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT id FROM keys WHERE id = $1::text::uuid FOR UPDATE`, held.ID); err != nil {
		t.Fatalf("lock row: %v", err)
	}

	used := time.Now().Truncate(time.Microsecond)
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.TouchKeys(tctx, map[string]time.Time{held.ID: used, free.ID: used}); err != nil {
		t.Fatalf("touch with a locked row = %v; want it skipped, not waited on", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	got, err := s.GetKey(ctx, free.ID)
	if err != nil || got.LastUsedAt == nil || !got.LastUsedAt.Equal(used) {
		t.Fatalf("free key last_used_at = %v, %v; want %v", got.LastUsedAt, err, used)
	}
	got, err = s.GetKey(ctx, held.ID)
	if err != nil || got.LastUsedAt != nil {
		t.Fatalf("locked key last_used_at = %v, %v; want unset", got.LastUsedAt, err)
	}
}

func TestRevokeKeysWaitsForLockedRow(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	held := issue(t, s, "sk-ccp-held", "agents/default", 0)
	issue(t, s, "sk-ccp-free", "agents/default", 0)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE keys SET revoked_at = now(), revoked_reason = 'admin' WHERE id = $1::text::uuid`, held.ID); err != nil {
		t.Fatalf("revoke in tx: %v", err)
	}

	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := s.RevokeKeys(ctx, KeyFilter{Subject: "agents/default"}, "bulk")
		done <- result{n, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("RevokeKeys returned %d, %v while a row was locked; want it to wait", r.n, r.err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	r := <-done
	if r.err != nil || r.n != 1 {
		t.Fatalf("RevokeKeys = %d, %v; want 1, the other key already revoked", r.n, r.err)
	}
	got, err := s.GetKey(ctx, held.ID)
	if err != nil || got.RevokedReason != "admin" {
		t.Fatalf("held key = %+v, %v; want the first revocation kept", got, err)
	}
}

func TestCreateKeyCapSkipsKeyRevokedWhileWaiting(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 2)
	first := issue(t, s, "sk-ccp-1", "agents/default", 2)
	second := issue(t, s, "sk-ccp-2", "agents/default", 2)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE keys SET revoked_at = now(), revoked_reason = 'admin' WHERE id = $1::text::uuid`, second.ID); err != nil {
		t.Fatalf("revoke in tx: %v", err)
	}

	type result struct {
		k   Key
		err error
	}
	done := make(chan result, 1)
	go func() {
		k, err := s.CreateKey(ctx, NewKey{
			Hash:      hashOf("sk-ccp-3"),
			Role:      "agents",
			Subject:   "agents/default",
			ExpiresAt: time.Now().Add(time.Hour),
			MaxActive: 2,
		})
		done <- result{k, err}
	}()
	time.Sleep(200 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("create: %v", r.err)
	}

	active, err := s.ListKeys(ctx, KeyFilter{Subject: "agents/default", Active: new(true)})
	if err != nil || len(active) != 2 || active[0].ID != r.k.ID || active[1].ID != first.ID {
		t.Fatalf("active = %+v, %v; want the new key and the first", active, err)
	}
	got, err := s.GetKey(ctx, second.ID)
	if err != nil || got.RevokedReason != "admin" {
		t.Fatalf("second key = %+v, %v; want the admin revocation kept", got, err)
	}
}

// seedKeys inserts n active keys for subject under role "agents" in one
// statement; salt keeps hashes unique across calls.
func seedKeys(t *testing.T, s *Store, salt, subject string, n int) {
	t.Helper()
	_, err := s.pool.Exec(context.Background(), `
INSERT INTO keys (hash, role, subject, expires_at)
SELECT sha256(convert_to($1 || g::text, 'UTF8')), 'agents', $2, now() + interval '1 hour'
FROM generate_series(1, $3) AS g`, salt, subject, n)
	if err != nil {
		t.Fatalf("seed keys: %v", err)
	}
}

// sortedKeyIDs returns every key id in the order Postgres sorts uuids.
func sortedKeyIDs(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT id::text FROM keys ORDER BY id`)
	if err != nil {
		t.Fatalf("list ids: %v", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("list ids: %v", err)
	}
	return ids
}

// lockKeys begins a transaction holding FOR UPDATE locks on ids and returns it
// with its backend pid. It is rolled back at cleanup.
func lockKeys(t *testing.T, s *Store, nowait bool, ids ...string) (pgx.Tx, int32, error) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	var pid int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatalf("backend pid: %v", err)
	}
	q := `SELECT id FROM keys WHERE id = ANY ($1::text[]::uuid[]) ORDER BY id FOR UPDATE`
	if nowait {
		q += ` NOWAIT`
	}
	_, err = tx.Exec(ctx, q, ids)
	return tx, pid, err
}

// waitBlockedBy waits until some backend is waiting on a lock held by pid.
func waitBlockedBy(t *testing.T, s *Store, pid int32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		var blocked bool
		err := s.pool.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid)))`, pid).Scan(&blocked)
		if err != nil {
			t.Fatalf("waiting for a backend blocked by %d: %v", pid, err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no backend blocked by %d: %v", pid, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// seedKeysReversed inserts n active keys for subject under role "agents" with
// fixed ids, highest id first, so a table scan meets them in the reverse of id
// order. It returns the ids in id order.
func seedKeysReversed(t *testing.T, s *Store, subject string, n int) []string {
	t.Helper()
	ctx := context.Background()
	_, err := s.pool.Exec(ctx, `
INSERT INTO keys (id, hash, role, subject, expires_at)
SELECT ('00000000-0000-0000-0000-' || lpad(g::text, 12, '0'))::uuid,
       sha256(convert_to('reversed' || g::text, 'UTF8')), 'agents', $1, now() + interval '1 hour'
FROM generate_series($2::int, 1, -1) AS g`, subject, n)
	if err != nil {
		t.Fatalf("seed keys: %v", err)
	}
	ids := sortedKeyIDs(t, s)
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM keys ORDER BY ctid`)
	if err != nil {
		t.Fatalf("list ids by ctid: %v", err)
	}
	physical, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("list ids by ctid: %v", err)
	}
	if len(ids) != n || len(physical) != n {
		t.Fatalf("seeded %d keys (%d by ctid), want %d", len(ids), len(physical), n)
	}
	for i := range ids {
		if physical[i] != ids[n-1-i] {
			t.Fatalf("physical order %v is not the reverse of id order %v", physical, ids)
		}
	}
	return ids
}

// testLocksKeysInIDOrder checks that op locks every key in id order: with the
// lowest id held, op waits with every higher id still free; with the highest
// held, op waits holding every lower id. Keys are seeded in reverse physical
// order so a locker that follows the table scan fails both cases. whileBlocked,
// if set, runs while op waits; done checks op's result once it finishes.
func testLocksKeysInIDOrder(t *testing.T, op func(ctx context.Context, s *Store) error, whileBlocked func(t *testing.T, s *Store), done func(t *testing.T, s *Store)) {
	t.Helper()
	for _, tc := range []struct {
		name        string
		held        func(ids []string) string
		probe       func(ids []string) []string
		probeLocked bool
	}{
		{
			name:  "lowest held, higher ids untouched",
			held:  func(ids []string) string { return ids[0] },
			probe: func(ids []string) []string { return ids[1:] },
		},
		{
			name:        "highest held, lower ids already locked",
			held:        func(ids []string) string { return ids[len(ids)-1] },
			probe:       func(ids []string) []string { return ids[:len(ids)-1] },
			probeLocked: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			ctx := context.Background()
			seedRole(t, s, 0)
			ids := seedKeysReversed(t, s, "agents/default", 5)

			holder, pid, err := lockKeys(t, s, false, tc.held(ids))
			if err != nil {
				t.Fatalf("hold: %v", err)
			}
			errc := make(chan error, 1)
			octx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			go func() { errc <- op(octx, s) }()
			waitBlockedBy(t, s, pid)

			for _, id := range tc.probe(ids) {
				probe, _, err := lockKeys(t, s, true, id)
				switch {
				case tc.probeLocked && pgCode(err) != "55P03":
					t.Errorf("NOWAIT on lower id %s = %v; want lock_not_available, op holding it", id, err)
				case !tc.probeLocked && err != nil:
					t.Errorf("NOWAIT on higher id %s = %v; want it free while op waits on the lowest", id, err)
				}
				if err := probe.Rollback(ctx); err != nil {
					t.Fatalf("rollback probe: %v", err)
				}
			}
			if whileBlocked != nil {
				whileBlocked(t, s)
			}
			if err := holder.Rollback(ctx); err != nil {
				t.Fatalf("rollback holder: %v", err)
			}
			if err := <-errc; err != nil {
				t.Fatalf("op: %v", err)
			}
			done(t, s)
		})
	}
}

func TestRevokeKeysLocksInIDOrder(t *testing.T) {
	testLocksKeysInIDOrder(t,
		func(ctx context.Context, s *Store) error {
			n, err := s.RevokeKeys(ctx, KeyFilter{Subject: "agents/default"}, "bulk")
			if err == nil && n != 5 {
				err = fmt.Errorf("revoked %d keys, want 5", n)
			}
			return err
		},
		nil,
		func(t *testing.T, s *Store) {
			var n int
			if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM keys WHERE revoked_at IS NULL`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("active keys = %d, %v; want 0", n, err)
			}
		},
	)
}

func TestPurgeKeysLocksInIDOrder(t *testing.T) {
	testLocksKeysInIDOrder(t,
		func(ctx context.Context, s *Store) error {
			n, ran, err := s.PurgeKeys(ctx, time.Now().Add(2*time.Hour))
			if err == nil && (!ran || n != 5) {
				err = fmt.Errorf("purge = %d, ran %v; want 5 purged", n, ran)
			}
			return err
		},
		nil,
		func(t *testing.T, s *Store) {
			var n int
			if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM keys`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("keys left = %d, %v; want every key purged", n, err)
			}
		},
	)
}

func TestDeleteRoleLocksRoleThenKeysInIDOrder(t *testing.T) {
	testLocksKeysInIDOrder(t,
		func(ctx context.Context, s *Store) error { return s.DeleteRole(ctx, "agents") },
		func(t *testing.T, s *Store) {
			ctx := context.Background()
			tx, err := s.pool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `SELECT name FROM roles WHERE name = $1 FOR KEY SHARE NOWAIT`, "agents")
			if pgCode(err) != "55P03" {
				t.Errorf("FOR KEY SHARE NOWAIT on the role = %v; want lock_not_available, DeleteRole holding it before its keys", err)
			}
		},
		func(t *testing.T, s *Store) {
			ctx := context.Background()
			if _, err := s.GetRole(ctx, "agents"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("role after delete = %v, want ErrNotFound", err)
			}
			var n int
			if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM keys`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("keys left = %d, %v; want the role's keys deleted", n, err)
			}
		},
	)
}

// raceNoDeadlock runs revoke and other together rounds times, failing on any
// error, a deadlock above all.
func raceNoDeadlock(t *testing.T, rounds int, setup func(round int), revoke, other func(ctx context.Context) error) {
	t.Helper()
	for round := range rounds {
		setup(round)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, f := range []func(context.Context) error{revoke, other} {
			wg.Go(func() {
				<-start
				errs <- f(ctx)
			})
		}
		close(start)
		wg.Wait()
		cancel()
		close(errs)
		for err := range errs {
			if pgCode(err) == "40P01" {
				t.Fatalf("round %d: deadlock: %v", round, err)
			}
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
}

func TestRevokeKeysAndPurgeKeysDoNotDeadlock(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	seedRole(t, s, 0)
	raceNoDeadlock(t, 25,
		func(round int) {
			seedKeys(t, s, "purge-"+strconv.Itoa(round)+"-", "agents/default", 200)
		},
		func(ctx context.Context) error {
			_, err := s.RevokeKeys(ctx, KeyFilter{Role: "agents"}, "bulk")
			return err
		},
		func(ctx context.Context) error {
			_, ran, err := s.PurgeKeys(ctx, time.Now().Add(2*time.Hour))
			if err == nil && !ran {
				err = errors.New("purge did not run")
			}
			return err
		},
	)
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM keys`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("keys left = %d, %v; want every key purged", n, err)
	}
}

func TestRevokeKeysAndDeleteRoleDoNotDeadlock(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raceNoDeadlock(t, 25,
		func(round int) {
			seedRole(t, s, 0)
			seedKeys(t, s, "role-"+strconv.Itoa(round)+"-", "agents/default", 200)
		},
		func(ctx context.Context) error {
			_, err := s.RevokeKeys(ctx, KeyFilter{Subject: "agents/default"}, "bulk")
			return err
		},
		func(ctx context.Context) error { return s.DeleteRole(ctx, "agents") },
	)
	if _, err := s.GetRole(ctx, "agents"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("role after delete = %v, want ErrNotFound", err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM keys`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("keys left = %d, %v; want the role's keys deleted", n, err)
	}
}

func TestOpenMigrateTimeout(t *testing.T) {
	pgtest.SkipIfShort(t)
	ctx := context.Background()
	holder, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = holder.Close(ctx) }()
	// another replica holding the migration lock
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock($1)`, pg.LockKey(migrations.LockName)); err != nil {
		t.Fatalf("lock: %v", err)
	}

	start := time.Now()
	s, err := Open(ctx, testDSN, Options{MigrateTimeout: 300 * time.Millisecond})
	if err == nil {
		s.Close()
		t.Fatal("Open succeeded while the migration lock was held")
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("Open took %v, want it cut off by MigrateTimeout", d)
	}
}
