package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/IUCLabs/ccproxy/internal/admin"
	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/store"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

var errNoAdmin = errors.New("store cannot serve the admin API")

// adminStore is the part of admin.Store beyond dbStore.
type adminStore interface {
	PutSubscription(ctx context.Context, sub store.Subscription) (store.Subscription, error)
	ListSubscriptions(ctx context.Context) ([]store.Subscription, error)
	DeleteSubscription(ctx context.Context, alias string) error
	PutRole(ctx context.Context, r store.Role) (store.Role, error)
	ListRoles(ctx context.Context) ([]store.Role, error)
	DeleteRole(ctx context.Context, name string) error
	ListKeys(ctx context.Context, f store.KeyFilter) ([]store.Key, error)
	RevokeKey(ctx context.Context, id, reason string) (store.Key, bool, error)
	RevokeKeys(ctx context.Context, f store.KeyFilter, reason string) (int64, error)
}

var (
	_ adminStore  = (*store.Store)(nil)
	_ adminStore  = redactingStore{}
	_ admin.Store = (*dbOpener)(nil)
)

// newAdminHandler returns the admin API handler, accepting only OIDC_ADMIN_AUDIENCE, or nil when OIDC is off.
func newAdminHandler(cfg config.Config, db *dbOpener, log *slog.Logger) (http.Handler, error) {
	if !cfg.OIDC.Enabled() {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("OIDC_ISSUER_URL is set but DB_HOST is not: the admin API manages the database")
	}
	client, err := vault.HTTPClient(cfg.Vault.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	v, err := identity.New(cfg.OIDC.IssuerURL, cfg.OIDC.AdminAudience, identity.Options{HTTPClient: client})
	if err != nil {
		return nil, err
	}
	return admin.New(v, db, log, admin.Options{}), nil
}

func asAdmin(s dbStore) (adminStore, error) {
	a, ok := s.(adminStore)
	if !ok {
		return nil, errNoAdmin
	}
	return a, nil
}

type revoked struct {
	key     store.Key
	changed bool
}

func (s redactingStore) PutSubscription(ctx context.Context, sub store.Subscription) (store.Subscription, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return store.Subscription{}, err
	}
	out, err := a.PutSubscription(ctx, sub)
	return out, s.redact(err)
}

func (s redactingStore) ListSubscriptions(ctx context.Context) ([]store.Subscription, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return nil, err
	}
	out, err := a.ListSubscriptions(ctx)
	return out, s.redact(err)
}

func (s redactingStore) DeleteSubscription(ctx context.Context, alias string) error {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return err
	}
	return s.redact(a.DeleteSubscription(ctx, alias))
}

func (s redactingStore) PutRole(ctx context.Context, r store.Role) (store.Role, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return store.Role{}, err
	}
	out, err := a.PutRole(ctx, r)
	return out, s.redact(err)
}

func (s redactingStore) ListRoles(ctx context.Context) ([]store.Role, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return nil, err
	}
	out, err := a.ListRoles(ctx)
	return out, s.redact(err)
}

func (s redactingStore) DeleteRole(ctx context.Context, name string) error {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return err
	}
	return s.redact(a.DeleteRole(ctx, name))
}

func (s redactingStore) ListKeys(ctx context.Context, f store.KeyFilter) ([]store.Key, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return nil, err
	}
	out, err := a.ListKeys(ctx, f)
	return out, s.redact(err)
}

func (s redactingStore) RevokeKey(ctx context.Context, id, reason string) (store.Key, bool, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return store.Key{}, false, err
	}
	k, changed, err := a.RevokeKey(ctx, id, reason)
	return k, changed, s.redact(err)
}

func (s redactingStore) RevokeKeys(ctx context.Context, f store.KeyFilter, reason string) (int64, error) {
	a, err := asAdmin(s.dbStore)
	if err != nil {
		return 0, err
	}
	n, err := a.RevokeKeys(ctx, f, reason)
	return n, s.redact(err)
}

// withAdmin runs f through withStore on the open store's admin methods.
func withAdmin[T any](o *dbOpener, f func(adminStore) (T, error)) (T, error) {
	return withStore(o, func(s dbStore) (T, error) {
		a, err := asAdmin(s)
		if err != nil {
			var zero T
			return zero, err
		}
		return f(a)
	})
}

// PutSubscription implements admin.Store on whichever store is open.
func (o *dbOpener) PutSubscription(ctx context.Context, sub store.Subscription) (store.Subscription, error) {
	return withAdmin(o, func(a adminStore) (store.Subscription, error) { return a.PutSubscription(ctx, sub) })
}

// ListSubscriptions implements admin.Store on whichever store is open.
func (o *dbOpener) ListSubscriptions(ctx context.Context) ([]store.Subscription, error) {
	return withAdmin(o, func(a adminStore) ([]store.Subscription, error) { return a.ListSubscriptions(ctx) })
}

// DeleteSubscription implements admin.Store on whichever store is open.
func (o *dbOpener) DeleteSubscription(ctx context.Context, alias string) error {
	_, err := withAdmin(o, func(a adminStore) (struct{}, error) { return struct{}{}, a.DeleteSubscription(ctx, alias) })
	return err
}

// PutRole implements admin.Store on whichever store is open.
func (o *dbOpener) PutRole(ctx context.Context, r store.Role) (store.Role, error) {
	return withAdmin(o, func(a adminStore) (store.Role, error) { return a.PutRole(ctx, r) })
}

// ListRoles implements admin.Store on whichever store is open.
func (o *dbOpener) ListRoles(ctx context.Context) ([]store.Role, error) {
	return withAdmin(o, func(a adminStore) ([]store.Role, error) { return a.ListRoles(ctx) })
}

// DeleteRole implements admin.Store on whichever store is open.
func (o *dbOpener) DeleteRole(ctx context.Context, name string) error {
	_, err := withAdmin(o, func(a adminStore) (struct{}, error) { return struct{}{}, a.DeleteRole(ctx, name) })
	return err
}

// ListKeys implements admin.Store on whichever store is open.
func (o *dbOpener) ListKeys(ctx context.Context, f store.KeyFilter) ([]store.Key, error) {
	return withAdmin(o, func(a adminStore) ([]store.Key, error) { return a.ListKeys(ctx, f) })
}

// RevokeKey implements admin.Store on whichever store is open.
func (o *dbOpener) RevokeKey(ctx context.Context, id, reason string) (store.Key, bool, error) {
	r, err := withAdmin(o, func(a adminStore) (revoked, error) {
		k, changed, err := a.RevokeKey(ctx, id, reason)
		return revoked{k, changed}, err
	})
	return r.key, r.changed, err
}

// RevokeKeys implements admin.Store on whichever store is open.
func (o *dbOpener) RevokeKeys(ctx context.Context, f store.KeyFilter, reason string) (int64, error) {
	return withAdmin(o, func(a adminStore) (int64, error) { return a.RevokeKeys(ctx, f, reason) })
}
