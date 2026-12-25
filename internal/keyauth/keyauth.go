// Package keyauth checks sk-ccp- virtual keys against the store. Results are
// cached per replica, so most requests never reach the database.
package keyauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

// Prefix starts every virtual key ccproxy issues.
const Prefix = "sk-ccp-"

// keyChars is the base62 alphabet of the random part of a key.
const keyChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// keyLen is the length of the random part: 43 base62 characters carry
// 256 bits.
const keyLen = 43

// Generate returns a new random key and its hash for the store.
func Generate() (string, []byte) {
	out := make([]byte, 0, len(Prefix)+keyLen)
	out = append(out, Prefix...)
	buf := make([]byte, 64)
	for len(out) < cap(out) {
		_, _ = rand.Read(buf)
		for _, b := range buf {
			// 248 = 4*62, so taking b%62 below it is unbiased.
			if b < 248 && len(out) < cap(out) {
				out = append(out, keyChars[b%62])
			}
		}
	}
	key := string(out)
	h := Hash(key)
	return key, h[:]
}

// Hash is the digest the store keeps of key.
func Hash(key string) [sha256.Size]byte { return sha256.Sum256([]byte(key)) }

// Defaults for Options.
const (
	DefaultPositiveTTL   = 30 * time.Second
	DefaultNegativeTTL   = 5 * time.Second
	DefaultStaleGrace    = 5 * time.Minute
	DefaultLookupTimeout = 2 * time.Second
	DefaultMaxEntries    = 100_000
)

// ErrNoSubscription reports a valid key whose role names no enabled
// subscription.
var ErrNoSubscription = proxy.ErrNoSubscription

// maxEvictProbes bounds the search for a rejected key to evict for an
// accepted one, so a cache full of accepted keys costs O(1) per miss.
const maxEvictProbes = 64

// Store is the part of *store.Store the authenticator reads.
type Store interface {
	LookupKey(ctx context.Context, hash []byte) (store.Key, error)
	GetRole(ctx context.Context, name string) (store.Role, error)
	GetSubscription(ctx context.Context, alias string) (store.Subscription, error)
}

// Options tune the cache. Zero fields take the defaults.
type Options struct {
	// PositiveTTL is how long an accepted key is trusted without a lookup;
	// revocation takes effect within it.
	PositiveTTL time.Duration
	// NegativeTTL is how long a rejected key is rejected without a lookup.
	NegativeTTL time.Duration
	// StaleGrace is how long past PositiveTTL an accepted key keeps working
	// while the database cannot be reached. For NegativeTTL after a failed
	// lookup such keys are served without trying the database again, so a
	// hanging database does not add LookupTimeout to every request.
	StaleGrace time.Duration
	// LookupTimeout bounds one database lookup.
	LookupTimeout time.Duration
	// MaxEntries bounds the cache; past it an accepted key evicts a rejected
	// one, and otherwise new results are not cached.
	MaxEntries int
	// Used, if set, is called with the key id and time of every accepted
	// request, cached or not. It runs on the request path, so it must not block.
	Used func(id string, at time.Time)
	// Metrics, if set, counts cache results.
	Metrics *metrics.Metrics
	// Now replaces time.Now in tests.
	Now func() time.Time
}

type entry struct {
	valid     bool
	id        string
	principal proxy.Principal
	keyExpiry time.Time
	fetched   time.Time
}

// Authenticator implements proxy.Authenticator over a Store. It is safe for
// concurrent use.
type Authenticator struct {
	store Store
	log   *slog.Logger
	opts  Options

	flight singleflight.Group
	// stale is set while cached keys are being served through an outage, so
	// the outage is logged once rather than per request.
	stale atomic.Bool

	mu        sync.Mutex
	cache     map[[sha256.Size]byte]entry
	lastSweep time.Time
	// failedAt is when the last lookup failed, zero once one succeeds.
	failedAt time.Time
}

// New returns an Authenticator reading keys from s.
func New(s Store, log *slog.Logger, opts Options) *Authenticator {
	if opts.PositiveTTL <= 0 {
		opts.PositiveTTL = DefaultPositiveTTL
	}
	if opts.NegativeTTL <= 0 {
		opts.NegativeTTL = DefaultNegativeTTL
	}
	if opts.StaleGrace <= 0 {
		opts.StaleGrace = DefaultStaleGrace
	}
	if opts.LookupTimeout <= 0 {
		opts.LookupTimeout = DefaultLookupTimeout
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Authenticator{store: s, log: log, opts: opts, cache: map[[sha256.Size]byte]entry{}}
}

// Authenticate implements proxy.Authenticator. A key that is unknown, revoked
// or expired gets proxy.ErrInvalidKey. When the database cannot answer, a key
// accepted within PositiveTTL+StaleGrace is still accepted; anything else
// gets the database error, so the request fails closed.
func (a *Authenticator) Authenticate(ctx context.Context, key string) (proxy.Principal, error) {
	if !strings.HasPrefix(key, Prefix) {
		return proxy.Principal{}, proxy.ErrInvalidKey
	}
	hash := Hash(key)
	now := a.opts.Now()
	cached, ok, failedAt := a.get(hash)
	if ok && (a.fresh(cached, now) || (cached.valid && !now.Before(cached.keyExpiry))) {
		if cached.valid && now.Before(cached.keyExpiry) {
			a.opts.Metrics.KeyCache(metrics.CacheHit)
		} else {
			a.opts.Metrics.KeyCache(metrics.CacheNegative)
		}
		return a.accept(cached, now)
	}
	stale := ok && cached.valid && now.Before(cached.fetched.Add(a.opts.PositiveTTL+a.opts.StaleGrace))
	if stale && !failedAt.IsZero() && now.Before(failedAt.Add(a.opts.NegativeTTL)) {
		a.opts.Metrics.KeyCache(metrics.CacheStale)
		return a.accept(cached, now)
	}
	v, err, _ := a.flight.Do(string(hash[:]), func() (any, error) {
		// shared by every waiter, so one caller's cancellation must not fail the rest
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.opts.LookupTimeout)
		defer cancel()
		e, err := a.fetch(lctx, hash)
		a.setFailed(err)
		return e, err
	})
	if err == nil {
		a.opts.Metrics.KeyCache(metrics.CacheMiss)
		if a.stale.Swap(false) {
			a.log.Info("key lookups recovered")
		}
		return a.accept(v.(entry), a.opts.Now())
	}
	if stale {
		a.opts.Metrics.KeyCache(metrics.CacheStale)
		if !a.stale.Swap(true) {
			a.log.Warn("key lookup failed; serving cached keys", "err", err, "stale_grace", a.opts.StaleGrace)
		}
		return a.accept(cached, now)
	}
	a.opts.Metrics.KeyCache(metrics.CacheMiss)
	return proxy.Principal{}, err
}

func (a *Authenticator) fetch(ctx context.Context, hash [sha256.Size]byte) (entry, error) {
	k, err := a.store.LookupKey(ctx, hash[:])
	if errors.Is(err, store.ErrNotFound) {
		return a.put(hash, entry{fetched: a.opts.Now()}), nil
	}
	if err != nil {
		return entry{}, err
	}
	if !k.Active(a.opts.Now()) {
		return a.put(hash, entry{fetched: a.opts.Now()}), nil
	}
	role, err := a.store.GetRole(ctx, k.Role)
	if errors.Is(err, store.ErrNotFound) {
		return a.put(hash, entry{fetched: a.opts.Now()}), nil
	}
	if err != nil {
		return entry{}, err
	}
	e := entry{valid: true, id: k.ID, keyExpiry: k.ExpiresAt, fetched: a.opts.Now()}
	e.principal.Client = k.Subject + "\x00" + k.ClientName
	e.principal.Role = k.Role
	e.principal.ClientName = k.ClientName
	if e.principal.ClientName == "" {
		e.principal.ClientName = k.Subject
	}
	for _, alias := range role.Subscriptions {
		sub, err := a.store.GetSubscription(ctx, alias)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return entry{}, err
		}
		if sub.Enabled {
			e.principal.Subscriptions = append(e.principal.Subscriptions, proxy.Subscription{Alias: alias, Name: sub.Name})
		}
	}
	return a.put(hash, e), nil
}

// accept answers a request from e and reports an accepted key to Used.
func (a *Authenticator) accept(e entry, now time.Time) (proxy.Principal, error) {
	p, err := e.result(now)
	if err == nil && a.opts.Used != nil {
		a.opts.Used(e.id, now)
	}
	return p, err
}

func (e entry) result(now time.Time) (proxy.Principal, error) {
	if !e.valid || !now.Before(e.keyExpiry) {
		return proxy.Principal{}, proxy.ErrInvalidKey
	}
	if len(e.principal.Subscriptions) == 0 {
		return proxy.Principal{}, ErrNoSubscription
	}
	return e.principal, nil
}

func (a *Authenticator) fresh(e entry, now time.Time) bool {
	ttl := a.opts.NegativeTTL
	if e.valid {
		ttl = a.opts.PositiveTTL
	}
	return now.Before(e.fetched.Add(ttl))
}

// useful reports whether e can still answer a request: fresh, or a valid key
// inside the stale grace.
func (a *Authenticator) useful(e entry, now time.Time) bool {
	if e.valid {
		return now.Before(e.keyExpiry) && now.Before(e.fetched.Add(a.opts.PositiveTTL+a.opts.StaleGrace))
	}
	return a.fresh(e, now)
}

func (a *Authenticator) get(hash [sha256.Size]byte) (entry, bool, time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.cache[hash]
	return e, ok, a.failedAt
}

func (a *Authenticator) setFailed(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failedAt = time.Time{}
	if err != nil {
		a.failedAt = a.opts.Now()
	}
}

// put caches e and returns it. A full cache is swept of entries that can no
// longer answer, at most once per NegativeTTL so a flood of unknown keys does
// not sweep on every request; if it is still full, an accepted e evicts a
// rejected entry, so such a flood cannot keep accepted keys out, and
// otherwise e is not cached.
func (a *Authenticator) put(hash [sha256.Size]byte, e entry) entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.cache[hash]; !ok && len(a.cache) >= a.opts.MaxEntries {
		now := a.opts.Now()
		if !now.Before(a.lastSweep.Add(a.opts.NegativeTTL)) {
			a.lastSweep = now
			for h, old := range a.cache {
				if !a.useful(old, now) {
					delete(a.cache, h)
				}
			}
		}
		if len(a.cache) >= a.opts.MaxEntries && (!e.valid || !a.evictRejected()) {
			return e
		}
	}
	a.cache[hash] = e
	return e
}

// evictRejected deletes one cached rejected key, probing at most
// maxEvictProbes entries, and reports whether it found one.
func (a *Authenticator) evictRejected() bool {
	probes := 0
	for h, old := range a.cache {
		if !old.valid {
			delete(a.cache, h)
			return true
		}
		if probes++; probes >= maxEvictProbes {
			break
		}
	}
	return false
}
