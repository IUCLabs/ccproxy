package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/golib/pg/pgtest"
)

// testDSN reaches a throwaway Postgres container; empty when none could start.
var testDSN string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dsn, terminate, err := pgtest.StartPostgres(context.Background())
	if err != nil {
		// No container runtime: tests skip via testStore.
		os.Exit(m.Run())
	}
	testDSN = dsn
	code := m.Run()
	terminate()
	os.Exit(code)
}

func testStore(t *testing.T) *Store {
	t.Helper()
	if testDSN == "" {
		t.Skip("no Postgres container; skipping database test")
	}
	ctx := context.Background()
	s, err := Open(ctx, testDSN, nil)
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
	if _, err := s.PutSubscription(ctx, Subscription{Name: testName, Alias: "max-a", Enabled: true}); err != nil {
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
			again, err := Open(ctx, testDSN, nil)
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

	got, err := s.PutSubscription(ctx, Subscription{Name: testName, Alias: "max-a", Enabled: true, TokenExpiresAt: &exp})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if got.Name != testName || got.Alias != "max-a" || !got.Enabled || !got.TokenExpiresAt.Equal(exp) {
		t.Fatalf("put returned %+v", got)
	}

	if _, err := s.PutSubscription(ctx, Subscription{Name: testName, Alias: "max-b"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err = s.GetSubscription(ctx, testName)
	if err != nil || got.Alias != "max-b" || got.Enabled || got.TokenExpiresAt != nil {
		t.Fatalf("get after update = %+v, %v", got, err)
	}

	if _, err := s.PutSubscription(ctx, Subscription{Name: "other@example.com", Alias: "max-b"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate alias = %v, want ErrConflict", err)
	}
	if _, err := s.PutSubscription(ctx, Subscription{Name: "other@example.com", Alias: "max-c"}); err != nil {
		t.Fatalf("put second: %v", err)
	}
	list, err := s.ListSubscriptions(ctx)
	if err != nil || len(list) != 2 || list[0].Alias != "max-b" || list[1].Alias != "max-c" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	if err := s.DeleteSubscription(ctx, "other@example.com"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetSubscription(ctx, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSubscription(ctx, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing = %v, want ErrNotFound", err)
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
		len(got.Subscriptions) != 1 || got.Subscriptions[0] != testName ||
		len(got.BoundServiceAccounts) != 1 || len(got.BoundGroups) != 0 {
		t.Fatalf("put returned %+v", got)
	}

	if err := s.DeleteSubscription(ctx, testName); !errors.Is(err, ErrInUse) {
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
	if err := s.DeleteSubscription(ctx, testName); err != nil {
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

	revoked, err := s.RevokeKey(ctx, k.ID, "admin")
	if err != nil || revoked.RevokedAt == nil || revoked.RevokedReason != "admin" || revoked.Active(time.Now()) {
		t.Fatalf("revoke = %+v, %v", revoked, err)
	}
	again, err := s.RevokeKey(ctx, k.ID, "later")
	if err != nil || again.RevokedReason != "admin" || !again.RevokedAt.Equal(*revoked.RevokedAt) {
		t.Fatalf("re-revoke = %+v, %v; want original kept", again, err)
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

	if _, err := s.RevokeKey(ctx, a.ID, "admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	active, err := s.ListKeys(ctx, KeyFilter{Active: true})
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
	active, err = s.ListKeys(ctx, KeyFilter{Active: true})
	if err != nil || len(active) != 0 {
		t.Fatalf("active after bulk revoke = %d, %v", len(active), err)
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

	active, err := s.ListKeys(ctx, KeyFilter{Subject: "agents/default", Active: true})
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
	active, err := s.ListKeys(ctx, KeyFilter{Subject: "agents/default", Active: true})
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
	if _, err := s.RevokeKey(ctx, gone.ID, "admin"); err != nil {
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
