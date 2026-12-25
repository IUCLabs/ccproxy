package keyauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const (
	goodKey   = Prefix + "good"
	subName   = "user@example.com"
	subAlias  = "max-a"
	otherName = "other@example.com"
)

var errDown = errors.New("connection refused")

type fakeStore struct {
	mu      sync.Mutex
	keys    map[string]store.Key
	roles   map[string]store.Role
	subs    map[string]store.Subscription
	subGets int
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
		roles: map[string]store.Role{"agents": {Name: "agents", Subscriptions: []string{subAlias, "max-b"}}},
		subs: map[string]store.Subscription{
			subAlias: {Name: subName, Alias: subAlias, Enabled: true},
			"max-b":  {Name: otherName, Alias: "max-b", Enabled: true},
		},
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

func (f *fakeStore) GetSubscription(_ context.Context, alias string) (store.Subscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subGets++
	if f.err != nil {
		return store.Subscription{}, f.err
	}
	sub, ok := f.subs[alias]
	if !ok {
		return store.Subscription{}, store.ErrNotFound
	}
	return sub, nil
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
	want := []proxy.Subscription{{Alias: subAlias, Name: subName}, {Alias: "max-b", Name: otherName}}
	if !slices.Equal(p.Subscriptions, want) {
		t.Fatalf("Subscriptions = %+v, want the role's enabled ones in order %+v", p.Subscriptions, want)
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

func TestCacheFullOfRejectedKeysStillCachesAcceptedOnes(t *testing.T) {
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	a := New(s, slog.New(slog.DiscardHandler), Options{Now: c.Now, MaxEntries: 2})
	for _, k := range []string{"a", "b"} {
		wantErr(t, a, Prefix+k, proxy.ErrInvalidKey)
	}
	// both rejections are still fresh, so the sweep frees nothing
	wantPrincipal(t, a, goodKey)
	if _, ok := a.cache[[sha256.Size]byte(hashOf(goodKey))]; !ok || len(a.cache) != 2 {
		t.Fatalf("cache = %d entries, want the accepted key cached in place of a rejected one", len(a.cache))
	}
	before := s.count()
	wantPrincipal(t, a, goodKey)
	if s.count() != before {
		t.Error("accepted key looked up again: not cached")
	}

	// a rejected key never evicts an accepted one
	s.set(func(f *fakeStore) { f.keys[string(hashOf(Prefix+"two"))] = f.keys[string(hashOf(goodKey))] })
	wantPrincipal(t, a, Prefix+"two")
	wantErr(t, a, Prefix+"c", proxy.ErrInvalidKey)
	for _, k := range []string{goodKey, Prefix + "two"} {
		if _, ok := a.cache[[sha256.Size]byte(hashOf(k))]; !ok {
			t.Errorf("accepted key %q evicted", k)
		}
	}
}

func TestCarriesEnabledSubscriptionsInRoleOrder(t *testing.T) {
	a, s, _, _ := setup(t)
	s.set(func(f *fakeStore) {
		f.subs[subAlias] = store.Subscription{Name: subName, Alias: subAlias}
		f.subs["max-c"] = store.Subscription{Name: "third@example.com", Alias: "max-c", Enabled: true}
		f.roles["agents"] = store.Role{Name: "agents", Subscriptions: []string{"max-c", "gone", subAlias, "max-b"}}
	})
	p, err := a.Authenticate(t.Context(), goodKey)
	want := []proxy.Subscription{{Alias: "max-c", Name: "third@example.com"}, {Alias: "max-b", Name: otherName}}
	if err != nil || !slices.Equal(p.Subscriptions, want) {
		t.Errorf("Authenticate() = %+v, %v; want %+v: enabled, existing, in role order", p.Subscriptions, err, want)
	}
}

func TestClientIdentityFromKey(t *testing.T) {
	a, s, c, _ := setup(t)
	s.set(func(f *fakeStore) {
		f.keys[string(hashOf(goodKey))] = store.Key{ID: "k1", Role: "agents", Subject: "ent-1", ClientName: "laptop", ExpiresAt: c.now.Add(time.Hour)}
		f.keys[string(hashOf(Prefix+"other"))] = store.Key{ID: "k2", Role: "agents", Subject: "ent-1", ClientName: "ci", ExpiresAt: c.now.Add(time.Hour)}
		f.keys[string(hashOf(Prefix+"same"))] = store.Key{ID: "k3", Role: "agents", Subject: "ent-1", ClientName: "laptop", ExpiresAt: c.now.Add(time.Hour)}
	})
	client := func(key string) string {
		p, err := a.Authenticate(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		return p.Client
	}
	one, other, same := client(goodKey), client(Prefix+"other"), client(Prefix+"same")
	if one == "" || one == other || one != same {
		t.Errorf("Client = %q, %q, %q; want set, distinct per client name, equal for the same subject and client", one, other, same)
	}
}

func TestRenamedSubscriptionAfterCacheExpiry(t *testing.T) {
	a, s, c, _ := setup(t)
	wantPrincipal(t, a, goodKey)
	const renamed = "renamed@example.com"
	s.set(func(f *fakeStore) {
		f.subs[subAlias] = store.Subscription{Name: renamed, Alias: subAlias, Enabled: true}
	})
	wantPrincipal(t, a, goodKey)
	c.advance(DefaultPositiveTTL)
	p, err := a.Authenticate(t.Context(), goodKey)
	if err != nil || len(p.Subscriptions) == 0 || p.Subscriptions[0] != (proxy.Subscription{Alias: subAlias, Name: renamed}) {
		t.Errorf("Authenticate() after rename = %+v, %v; want %q under the same alias", p.Subscriptions, err, renamed)
	}
}

func TestNoEnabledSubscriptionIsCached(t *testing.T) {
	a, s, c, _ := setup(t)
	s.set(func(f *fakeStore) {
		for name, sub := range f.subs {
			sub.Enabled = false
			f.subs[name] = sub
		}
	})
	wantErr(t, a, goodKey, ErrNoSubscription)
	wantErr(t, a, goodKey, ErrNoSubscription)
	s.set(func(f *fakeStore) {
		if f.lookups != 1 || f.subGets != 2 {
			t.Errorf("key, subscription lookups = %d, %d; want 1, 2: the result is cached", f.lookups, f.subGets)
		}
		f.subs["max-b"] = store.Subscription{Name: otherName, Alias: "max-b", Enabled: true}
	})
	c.advance(DefaultPositiveTTL)
	p, err := a.Authenticate(t.Context(), goodKey)
	if err != nil || !slices.Equal(p.Subscriptions, []proxy.Subscription{{Alias: "max-b", Name: otherName}}) {
		t.Errorf("Authenticate() after re-enabling = %+v, %v; want the enabled subscription", p.Subscriptions, err)
	}
}

func TestSubscriptionLookupFailureFailsClosed(t *testing.T) {
	a, s, _, _ := setup(t)
	s.roles["agents"] = store.Role{Name: "agents", Subscriptions: []string{"broken"}}
	s.subs = nil
	failing := &subFailStore{fakeStore: s}
	a.store = failing
	wantErr(t, a, goodKey, errDown)
	if _, ok := a.cache[[sha256.Size]byte(hashOf(goodKey))]; ok {
		t.Error("a key whose subscription lookup failed was cached")
	}
}

type subFailStore struct{ *fakeStore }

func (subFailStore) GetSubscription(context.Context, string) (store.Subscription, error) {
	return store.Subscription{}, errDown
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

type useLog struct {
	mu   sync.Mutex
	uses []string
	at   []time.Time
}

func (u *useLog) Used(id string, at time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.uses = append(u.uses, id)
	u.at = append(u.at, at)
}

func (u *useLog) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.uses)
}

func TestReportsUseOnMissHitAndStaleServe(t *testing.T) {
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	u := &useLog{}
	a := New(s, slog.New(slog.DiscardHandler), Options{Now: c.Now, Used: u.Used})

	wantPrincipal(t, a, goodKey)
	c.advance(time.Second)
	wantPrincipal(t, a, goodKey)
	c.advance(DefaultPositiveTTL)
	s.set(func(f *fakeStore) { f.err = errDown })
	wantPrincipal(t, a, goodKey)

	if u.count() != 3 {
		t.Fatalf("uses = %v, want one per accepted request", u.uses)
	}
	for i, id := range u.uses {
		if id != "k1" {
			t.Errorf("use %d id = %q, want the key's id", i, id)
		}
	}
	if !u.at[2].Equal(c.Now()) {
		t.Errorf("stale-serve use at %v, want %v", u.at[2], c.Now())
	}
}

func TestDoesNotReportRejectedKeys(t *testing.T) {
	c := &clock{now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	s := newFakeStore(c.now)
	s.keys[string(hashOf(Prefix+"nosub"))] = store.Key{ID: "k2", Role: "empty", ExpiresAt: c.now.Add(time.Hour)}
	s.roles["empty"] = store.Role{Name: "empty"}
	u := &useLog{}
	a := New(s, slog.New(slog.DiscardHandler), Options{Now: c.Now, Used: u.Used})

	wantErr(t, a, Prefix+"unknown", proxy.ErrInvalidKey)
	wantErr(t, a, Prefix+"nosub", ErrNoSubscription)
	wantPrincipal(t, a, goodKey)
	c.advance(2 * time.Hour)
	wantErr(t, a, goodKey, proxy.ErrInvalidKey)

	if u.count() != 1 {
		t.Errorf("uses = %v, want only the one accepted request", u.uses)
	}
}

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		key, hash := Generate()
		if !strings.HasPrefix(key, Prefix) || len(key) != len(Prefix)+keyLen {
			t.Fatalf("key has wrong shape: prefix %v, length %d", strings.HasPrefix(key, Prefix), len(key))
		}
		if strings.Trim(key[len(Prefix):], keyChars) != "" {
			t.Fatal("key has characters outside base62")
		}
		if want := sha256.Sum256([]byte(key)); !bytes.Equal(hash, want[:]) || len(hash) != store.HashLen {
			t.Fatal("hash is not the key's SHA-256")
		}
		if seen[key] {
			t.Fatal("duplicate key")
		}
		seen[key] = true
	}
}
