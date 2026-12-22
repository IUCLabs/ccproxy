// Package admintest provides an in-memory store and a fixed-token verifier
// for tests that serve the real admin handler.
package admintest

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/IUCLabs/ccproxy/internal/admin"
	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/store"
)

// Now is the store's clock origin and its notion of now for Key.Active.
var Now = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

// Verifier accepts only Token.
type Verifier struct{ Token string }

// Verify implements admin.Verifier.
func (v Verifier) Verify(_ context.Context, raw string) (identity.Identity, error) {
	if raw == "" || raw != v.Token {
		return identity.Identity{}, fmt.Errorf("%w: bad signature", identity.ErrInvalidToken)
	}
	return identity.Identity{Subject: "entity-admin", Namespace: "test", ServiceAccount: "admin"}, nil
}

// Handler returns the real admin handler over s, accepting token.
func Handler(token string, s *Store) http.Handler {
	return admin.New(Verifier{Token: token}, s, slog.New(slog.DiscardHandler), admin.Options{})
}

// Store is an in-memory admin.Store with the real store's validation and
// sentinel errors.
type Store struct {
	mu    sync.Mutex
	subs  map[string]store.Subscription
	roles map[string]store.Role
	keys  []store.Key
	clock int
}

var _ admin.Store = (*Store)(nil)

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{subs: map[string]store.Subscription{}, roles: map[string]store.Role{}}
}

// AddKeys seeds key records.
func (s *Store) AddKeys(keys ...store.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, keys...)
}

func (s *Store) tick() time.Time {
	s.clock++
	return Now.Add(time.Duration(s.clock) * time.Second)
}

// PutSubscription implements admin.Store.
func (s *Store) PutSubscription(_ context.Context, sub store.Subscription) (store.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := sub.Validate(); err != nil {
		return store.Subscription{}, err
	}
	for _, o := range s.subs {
		if o.Name == sub.Name && o.Alias != sub.Alias {
			return store.Subscription{}, fmt.Errorf("%w: subscriptions_name_key", store.ErrConflict)
		}
	}
	now := s.tick()
	sub.CreatedAt, sub.UpdatedAt = now, now
	if old, ok := s.subs[sub.Alias]; ok {
		sub.CreatedAt = old.CreatedAt
	}
	s.subs[sub.Alias] = sub
	return sub, nil
}

// GetSubscription implements admin.Store.
func (s *Store) GetSubscription(_ context.Context, alias string) (store.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub, ok := s.subs[alias]
	if !ok {
		return store.Subscription{}, store.ErrNotFound
	}
	return sub, nil
}

// ListSubscriptions implements admin.Store.
func (s *Store) ListSubscriptions(context.Context) ([]store.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Subscription, 0, len(s.subs))
	for _, sub := range s.subs {
		out = append(out, sub)
	}
	slices.SortFunc(out, func(a, b store.Subscription) int { return strings.Compare(a.Alias, b.Alias) })
	return out, nil
}

// DeleteSubscription implements admin.Store.
func (s *Store) DeleteSubscription(_ context.Context, alias string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.subs[alias]; !ok {
		return store.ErrNotFound
	}
	for _, r := range s.roles {
		if slices.Contains(r.Subscriptions, alias) {
			return fmt.Errorf("%w: listed by a role", store.ErrInUse)
		}
	}
	delete(s.subs, alias)
	return nil
}

// PutRole implements admin.Store.
func (s *Store) PutRole(_ context.Context, r store.Role) (store.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.Validate(); err != nil {
		return store.Role{}, err
	}
	for _, a := range r.Subscriptions {
		if _, ok := s.subs[a]; !ok {
			return store.Role{}, fmt.Errorf("%w: role lists 1 unknown subscription(s)", store.ErrInvalid)
		}
	}
	now := s.tick()
	r.CreatedAt, r.UpdatedAt = now, now
	if old, ok := s.roles[r.Name]; ok {
		r.CreatedAt = old.CreatedAt
	}
	s.roles[r.Name] = r
	return r, nil
}

// GetRole implements admin.Store.
func (s *Store) GetRole(_ context.Context, name string) (store.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[name]
	if !ok {
		return store.Role{}, store.ErrNotFound
	}
	return r, nil
}

// ListRoles implements admin.Store.
func (s *Store) ListRoles(context.Context) ([]store.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Role, 0, len(s.roles))
	for _, r := range s.roles {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b store.Role) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// DeleteRole implements admin.Store.
func (s *Store) DeleteRole(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.roles[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.roles, name)
	s.keys = slices.DeleteFunc(s.keys, func(k store.Key) bool { return k.Role == name })
	return nil
}

// ListKeys implements admin.Store, newest first.
func (s *Store) ListKeys(_ context.Context, f store.KeyFilter) ([]store.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []store.Key{}
	for _, k := range s.keys {
		if matches(k, f) && (f.Active == nil || *f.Active == k.Active(Now)) {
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

// RevokeKey implements admin.Store.
func (s *Store) RevokeKey(_ context.Context, id, reason string) (store.Key, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.keys {
		if k.ID != id {
			continue
		}
		if k.RevokedAt != nil {
			return k, false, nil
		}
		now := s.tick()
		k.RevokedAt, k.RevokedReason = &now, reason
		s.keys[i] = k
		return k, true, nil
	}
	return store.Key{}, false, store.ErrNotFound
}

// RevokeKeys implements admin.Store.
func (s *Store) RevokeKeys(_ context.Context, f store.KeyFilter, reason string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Role == "" && f.Subject == "" {
		return 0, fmt.Errorf("%w: bulk revoke needs a role or a subject", store.ErrInvalid)
	}
	var n int64
	for i, k := range s.keys {
		if k.RevokedAt == nil && matches(k, f) {
			now := s.tick()
			s.keys[i].RevokedAt, s.keys[i].RevokedReason = &now, reason
			n++
		}
	}
	return n, nil
}

func matches(k store.Key, f store.KeyFilter) bool {
	return (f.Role == "" || k.Role == f.Role) && (f.Subject == "" || k.Subject == f.Subject)
}
