package keyauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const (
	goodKey = Prefix + "good"
	subName = "user@example.com"
)

var errDown = errors.New("connection refused")

type fakeStore struct {
	mu      sync.Mutex
	keys    map[string]store.Key
	roles   map[string]store.Role
	err     error
	lookups int
	block   chan struct{}
	ctxErr  error
	noDL    bool
}

func newFakeStore(now time.Time) *fakeStore {
	return &fakeStore{
		keys: map[string]store.Key{
			string(hashOf(goodKey)): {ID: "k1", Role: "agents", ExpiresAt: now.Add(time.Hour)},
		},
		roles: map[string]store.Role{"agents": {Name: "agents", Subscriptions: []string{subName, "other@example.com"}}},
	}
}

func hashOf(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

func (f *fakeStore) LookupKey(ctx context.Context, hash []byte) (store.Key, error) {
	f.mu.Lock()
	f.lookups++
	block := f.block
	f.ctxErr = ctx.Err()
	_, hasDL := ctx.Deadline()
	f.noDL = !hasDL
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return store.Key{}, f.err
	}
	k, ok := f.keys[string(hash)]
	if !ok {
		return store.Key{}, store.ErrNotFound
	}
	return k, nil
}

func (f *fakeStore) GetRole(_ context.Context, name string) (store.Role, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return store.Role{}, f.err
	}
	r, ok := f.roles[name]
	if !ok {
		return store.Role{}, store.ErrNotFound
	}
	return r, nil
}

func (f *fakeStore) set(fn func(f *fakeStore)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func setup(t *testing.T) (*Authenticator, *fakeStore, *clock, *bytes.Buffer) {
	t.Helper()
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	var buf bytes.Buffer
	a := New(s, slog.New(slog.NewJSONHandler(&buf, nil)), Options{Now: c.Now})
	return a, s, c, &buf
}

func wantPrincipal(t *testing.T, a *Authenticator, key string) {
	t.Helper()
	p, err := a.Authenticate(t.Context(), key)
	if err != nil {
		t.Fatalf("Authenticate() err = %v, want accepted", err)
	}
	if p.Subscription != subName {
		t.Fatalf("Subscription = %q, want the role's first", p.Subscription)
	}
}

func wantErr(t *testing.T, a *Authenticator, key string, want error) {
	t.Helper()
	if _, err := a.Authenticate(t.Context(), key); !errors.Is(err, want) {
		t.Fatalf("Authenticate() err = %v, want %v", err, want)
	}
}

func TestRejectsKeyWithoutPrefixWithoutLookup(t *testing.T) {
	a, s, _, _ := setup(t)
	for _, k := range []string{"", "sk-ant-api03-x", "SK-CCP-good", "good"} {
		wantErr(t, a, k, proxy.ErrInvalidKey)
	}
	if n := s.count(); n != 0 {
		t.Errorf("lookups = %d, want 0", n)
	}
}

func TestAcceptsAndCachesForPositiveTTL(t *testing.T) {
	a, s, c, _ := setup(t)
	wantPrincipal(t, a, goodKey)
	c.advance(DefaultPositiveTTL - time.Second)
	wantPrincipal(t, a, goodKey)
	if n := s.count(); n != 1 {
		t.Fatalf("lookups = %d within the positive TTL, want 1", n)
	}
	c.advance(time.Second)
	wantPrincipal(t, a, goodKey)
	if n := s.count(); n != 2 {
		t.Errorf("lookups = %d after the positive TTL, want 2", n)
	}
}

func TestRevocationTakesEffectAfterPositiveTTL(t *testing.T) {
	a, s, c, _ := setup(t)
	wantPrincipal(t, a, goodKey)
	s.set(func(f *fakeStore) {
		k := f.keys[string(hashOf(goodKey))]
		revoked := c.now
		k.RevokedAt = &revoked
		f.keys[string(hashOf(goodKey))] = k
	})
	wantPrincipal(t, a, goodKey)
	c.advance(DefaultPositiveTTL)
	wantErr(t, a, goodKey, proxy.ErrInvalidKey)
}

func TestUnknownKeyCachedForNegativeTTL(t *testing.T) {
	a, s, c, _ := setup(t)
	const unknown = Prefix + "unknown"
	wantErr(t, a, unknown, proxy.ErrInvalidKey)
	c.advance(DefaultNegativeTTL - time.Millisecond)
	wantErr(t, a, unknown, proxy.ErrInvalidKey)
	if n := s.count(); n != 1 {
		t.Fatalf("lookups = %d within the negative TTL, want 1", n)
	}
	s.set(func(f *fakeStore) {
		f.keys[string(hashOf(unknown))] = store.Key{Role: "agents", ExpiresAt: c.now.Add(time.Hour)}
	})
	c.advance(time.Millisecond)
	wantPrincipal(t, a, unknown)
}

func TestRejectsInactiveKeysAndMissingRoles(t *testing.T) {
	a, s, c, _ := setup(t)
	revoked := c.now.Add(-time.Minute)
	s.set(func(f *fakeStore) {
		f.keys[string(hashOf(Prefix+"revoked"))] = store.Key{Role: "agents", ExpiresAt: c.now.Add(time.Hour), RevokedAt: &revoked}
		f.keys[string(hashOf(Prefix+"expired"))] = store.Key{Role: "agents", ExpiresAt: c.now}
		f.keys[string(hashOf(Prefix+"orphan"))] = store.Key{Role: "gone", ExpiresAt: c.now.Add(time.Hour)}
		f.keys[string(hashOf(Prefix+"empty"))] = store.Key{Role: "empty", ExpiresAt: c.now.Add(time.Hour)}
		f.roles["empty"] = store.Role{Name: "empty"}
	})
	for _, k := range []string{"revoked", "expired", "orphan"} {
		wantErr(t, a, Prefix+k, proxy.ErrInvalidKey)
	}
	wantErr(t, a, Prefix+"empty", ErrNoSubscription)
}

func TestKeyExpiringInCacheIsRejectedWithoutLookup(t *testing.T) {
	a, s, c, _ := setup(t)
	s.set(func(f *fakeStore) {
		f.keys[string(hashOf(goodKey))] = store.Key{Role: "agents", ExpiresAt: c.now.Add(10 * time.Second)}
	})
	wantPrincipal(t, a, goodKey)
	c.advance(10 * time.Second)
	s.set(func(f *fakeStore) { f.err = errDown })
	wantErr(t, a, goodKey, proxy.ErrInvalidKey)
	if n := s.count(); n != 1 {
		t.Errorf("lookups = %d, want 1: an expired key needs no lookup", n)
	}
}

func TestOutageServesCachedKeysForStaleGraceThenFailsClosed(t *testing.T) {
	a, s, c, buf := setup(t)
	wantPrincipal(t, a, goodKey)
	s.set(func(f *fakeStore) { f.err = errDown })

	c.advance(DefaultPositiveTTL)
	wantPrincipal(t, a, goodKey)
	c.advance(DefaultStaleGrace - time.Second)
	wantPrincipal(t, a, goodKey)
	if n := strings.Count(buf.String(), "serving cached keys"); n != 1 {
		t.Errorf("outage logged %d times, want once: %s", n, buf)
	}

	c.advance(time.Second)
	_, err := a.Authenticate(t.Context(), goodKey)
	if !errors.Is(err, errDown) || errors.Is(err, proxy.ErrInvalidKey) {
		t.Fatalf("err past stale grace = %v, want the database error", err)
	}

	s.set(func(f *fakeStore) { f.err = nil })
	wantPrincipal(t, a, goodKey)
	if !strings.Contains(buf.String(), "key lookups recovered") {
		t.Errorf("recovery not logged: %s", buf)
	}
}

func TestOutageFailsClosedWithoutCachedAcceptance(t *testing.T) {
	a, s, c, _ := setup(t)
	const unknown = Prefix + "unknown"
	wantErr(t, a, unknown, proxy.ErrInvalidKey)
	s.set(func(f *fakeStore) { f.err = errDown })
	c.advance(DefaultNegativeTTL)
	for _, k := range []string{unknown, goodKey} {
		_, err := a.Authenticate(t.Context(), k)
		if !errors.Is(err, errDown) {
			t.Errorf("%s: err = %v, want the database error", k, err)
		}
	}
}

func TestConcurrentMissesShareOneLookup(t *testing.T) {
	a, s, _, _ := setup(t)
	block := make(chan struct{})
	s.set(func(f *fakeStore) { f.block = block })
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Go(func() {
			_, err := a.Authenticate(t.Context(), goodKey)
			errs <- err
		})
	}
	for s.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(block)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Authenticate() err = %v", err)
		}
	}
	if n := s.count(); n != 1 {
		t.Errorf("lookups = %d, want 1 shared lookup", n)
	}
}

func TestLookupIgnoresCallerCancellationButHasDeadline(t *testing.T) {
	a, s, _, _ := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Authenticate(ctx, goodKey); err != nil {
		t.Fatalf("Authenticate() err = %v", err)
	}
	s.set(func(f *fakeStore) {
		if f.ctxErr != nil || f.noDL {
			t.Errorf("lookup ctx err = %v, has deadline = %v; want live with a deadline", f.ctxErr, !f.noDL)
		}
	})
}

func TestCacheBounded(t *testing.T) {
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	a := New(s, slog.New(slog.DiscardHandler), Options{Now: c.Now, MaxEntries: 2})
	for _, k := range []string{"a", "b", "c"} {
		wantErr(t, a, Prefix+k, proxy.ErrInvalidKey)
	}
	if got := len(a.cache); got != 2 {
		t.Fatalf("cache holds %d entries, want 2", got)
	}
	wantErr(t, a, Prefix+"c", proxy.ErrInvalidKey)
	if n := s.count(); n != 4 {
		t.Errorf("lookups = %d, want 4: the uncached key is looked up again", n)
	}
	c.advance(DefaultNegativeTTL)
	wantPrincipal(t, a, goodKey)
	if _, ok := a.cache[[sha256.Size]byte(hashOf(goodKey))]; !ok || len(a.cache) != 1 {
		t.Errorf("cache = %d entries, want expired entries swept and the new key cached", len(a.cache))
	}
}

func TestOutageServesStaleWithoutLookupDuringBackOff(t *testing.T) {
	a, s, c, _ := setup(t)
	const other = Prefix + "other"
	s.set(func(f *fakeStore) { f.keys[string(hashOf(other))] = f.keys[string(hashOf(goodKey))] })
	wantPrincipal(t, a, goodKey)
	wantPrincipal(t, a, other)
	s.set(func(f *fakeStore) { f.err = errDown })
	c.advance(DefaultPositiveTTL)
	before := s.count()

	wantPrincipal(t, a, goodKey)
	if got := s.count() - before; got != 1 {
		t.Fatalf("lookups = %d, want 1 to find the outage", got)
	}
	// another key, and more requests, within the back-off skip the database
	c.advance(DefaultNegativeTTL - time.Second)
	for range 3 {
		wantPrincipal(t, a, goodKey)
		wantPrincipal(t, a, other)
	}
	if got := s.count() - before; got != 1 {
		t.Errorf("lookups = %d, want 1: stale keys are served without retrying during the back-off", got)
	}
	// unknown keys still try the database, and fail closed
	wantErr(t, a, Prefix+"unknown", errDown)

	c.advance(DefaultNegativeTTL)
	s.set(func(f *fakeStore) { f.err = nil })
	n := s.count()
	wantPrincipal(t, a, goodKey)
	if s.count() == n {
		t.Error("no lookup after the back-off ended")
	}
	c.advance(time.Second)
	n = s.count()
	wantPrincipal(t, a, other)
	if s.count() == n {
		t.Error("back-off kept after a lookup succeeded")
	}
}
