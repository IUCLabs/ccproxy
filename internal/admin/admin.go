// Package admin serves the admin API: CRUD over subscriptions and roles for
// callers holding a Vault identity token issued for the admin audience.
// Subscription names may be emails, so they never appear in logs or errors.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/IUCLabs/ccproxy/adminapi"
	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

// MaxBodyBytes bounds a request body.
const MaxBodyBytes = 64 << 10

// DefaultStoreTimeout bounds the store calls of one request.
const DefaultStoreTimeout = 5 * time.Second

// Verifier checks an identity token; *identity.Verifier implements it.
type Verifier interface {
	Verify(ctx context.Context, raw string) (identity.Identity, error)
}

// Store is the part of *store.Store the handler uses.
type Store interface {
	PutSubscription(ctx context.Context, sub store.Subscription) (store.Subscription, error)
	GetSubscription(ctx context.Context, alias string) (store.Subscription, error)
	ListSubscriptions(ctx context.Context) ([]store.Subscription, error)
	DeleteSubscription(ctx context.Context, alias string) error
	PutRole(ctx context.Context, r store.Role) (store.Role, error)
	GetRole(ctx context.Context, name string) (store.Role, error)
	ListRoles(ctx context.Context) ([]store.Role, error)
	DeleteRole(ctx context.Context, name string) error
}

// Options tune the handler. Zero fields take the defaults.
type Options struct {
	StoreTimeout time.Duration
}

type handler struct {
	verifier Verifier
	store    Store
	log      *slog.Logger
	opts     Options
}

type identityKey struct{}

// New returns the admin API handler, serving full /ccproxy/v1/... paths.
func New(v Verifier, s Store, log *slog.Logger, opts Options) http.Handler {
	if opts.StoreTimeout <= 0 {
		opts.StoreTimeout = DefaultStoreTimeout
	}
	h := &handler{verifier: v, store: s, log: log, opts: opts}
	mux := http.NewServeMux()
	mux.HandleFunc("/ccproxy/v1/subscriptions", methods(map[string]http.HandlerFunc{
		http.MethodGet: h.listSubscriptions,
	}))
	mux.HandleFunc("/ccproxy/v1/subscriptions/{alias}", methods(map[string]http.HandlerFunc{
		http.MethodGet:    h.getSubscription,
		http.MethodPut:    h.putSubscription,
		http.MethodDelete: h.deleteSubscription,
	}))
	mux.HandleFunc("/ccproxy/v1/roles", methods(map[string]http.HandlerFunc{
		http.MethodGet: h.listRoles,
	}))
	mux.HandleFunc("/ccproxy/v1/roles/{name}", methods(map[string]http.HandlerFunc{
		http.MethodGet:    h.getRole,
		http.MethodPut:    h.putRole,
		http.MethodDelete: h.deleteRole,
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		proxy.WriteError(w, http.StatusNotFound, "not_found_error", "not found")
	})
	return h.authenticate(mux)
}

// methods dispatches on the request method, answering others with a JSON 405.
func methods(m map[string]http.HandlerFunc) http.HandlerFunc {
	allow := make([]string, 0, len(m))
	for _, k := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if m[k] != nil {
			allow = append(allow, k)
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if f := m[r.Method]; f != nil {
			f(w, r)
			return
		}
		w.Header().Set("Allow", strings.Join(allow, ", "))
		proxy.WriteError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
	}
}

// authenticate verifies the bearer token before anything reads the body.
func (h *handler) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := identity.Bearer(r.Header.Get("Authorization"))
		if !ok {
			h.log.Info("admin request rejected", "reason", "missing_token")
			proxy.WriteError(w, http.StatusUnauthorized, "authentication_error", "missing identity token")
			return
		}
		id, err := h.verifier.Verify(r.Context(), raw)
		if err != nil {
			if errors.Is(err, identity.ErrInvalidToken) {
				h.log.Info("admin request rejected", "reason", "invalid_token", "err", err)
				proxy.WriteError(w, http.StatusUnauthorized, "authentication_error", "invalid identity token")
				return
			}
			h.log.Warn("admin request failed", "reason", "issuer_unavailable", "err", err)
			proxy.WriteError(w, http.StatusServiceUnavailable, "api_error", "identity check unavailable")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

func callerOf(r *http.Request) identity.Identity {
	id, _ := r.Context().Value(identityKey{}).(identity.Identity)
	return id
}

func (h *handler) storeCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), h.opts.StoreTimeout)
}

func (h *handler) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	subs, err := h.store.ListSubscriptions(ctx)
	if err != nil {
		h.storeError(w, err, "subscription")
		return
	}
	out := adminapi.SubscriptionList{Subscriptions: make([]adminapi.Subscription, 0, len(subs))}
	for _, s := range subs {
		out.Subscriptions = append(out.Subscriptions, subscriptionOut(s))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) getSubscription(w http.ResponseWriter, r *http.Request) {
	alias, ok := pathAlias(w, r)
	if !ok {
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	s, err := h.store.GetSubscription(ctx, alias)
	if err != nil {
		h.storeError(w, err, "subscription")
		return
	}
	writeJSON(w, http.StatusOK, subscriptionOut(s))
}

func (h *handler) putSubscription(w http.ResponseWriter, r *http.Request) {
	alias, ok := pathAlias(w, r)
	if !ok {
		return
	}
	var req adminapi.PutSubscriptionRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Alias != "" && req.Alias != alias {
		badRequest(w, "alias in the body does not match the path")
		return
	}
	if req.Name == "" {
		badRequest(w, "name is required")
		return
	}
	sub := store.Subscription{
		Alias:          alias,
		Name:           req.Name,
		Enabled:        req.Enabled == nil || *req.Enabled,
		TokenExpiresAt: req.TokenExpiresAt,
	}
	if err := sub.Validate(); err != nil {
		h.storeError(w, err, "subscription")
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	got, err := h.store.PutSubscription(ctx, sub)
	if err != nil {
		h.storeError(w, err, "subscription")
		return
	}
	h.log.Info("admin action", "action", "subscription.put", "identity", callerOf(r), "alias", alias)
	writeJSON(w, http.StatusOK, subscriptionOut(got))
}

func (h *handler) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	alias, ok := pathAlias(w, r)
	if !ok {
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	if err := h.store.DeleteSubscription(ctx, alias); err != nil {
		h.storeError(w, err, "subscription")
		return
	}
	h.log.Info("admin action", "action", "subscription.delete", "identity", callerOf(r), "alias", alias)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) listRoles(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	roles, err := h.store.ListRoles(ctx)
	if err != nil {
		h.storeError(w, err, "role")
		return
	}
	out := adminapi.RoleList{Roles: make([]adminapi.Role, 0, len(roles))}
	for _, ro := range roles {
		out.Roles = append(out.Roles, roleOut(ro))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) getRole(w http.ResponseWriter, r *http.Request) {
	name, ok := pathRole(w, r)
	if !ok {
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	ro, err := h.store.GetRole(ctx, name)
	if err != nil {
		h.storeError(w, err, "role")
		return
	}
	writeJSON(w, http.StatusOK, roleOut(ro))
}

func (h *handler) putRole(w http.ResponseWriter, r *http.Request) {
	name, ok := pathRole(w, r)
	if !ok {
		return
	}
	var req adminapi.PutRoleRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Name != "" && req.Name != name {
		badRequest(w, "name in the body does not match the path")
		return
	}
	ttl, ok := seconds(w, "ttl_seconds", req.TTLSeconds)
	if !ok {
		return
	}
	maxTTL, ok := seconds(w, "max_ttl_seconds", req.MaxTTLSeconds)
	if !ok {
		return
	}
	role := store.Role{
		Name:                 name,
		Subscriptions:        nonNil(req.Subscriptions),
		TTL:                  ttl,
		MaxTTL:               maxTTL,
		MaxKeysPerClient:     req.MaxKeysPerClient,
		BoundServiceAccounts: nonNil(req.BoundServiceAccounts),
		BoundGroups:          nonNil(req.BoundGroups),
		BoundEntities:        nonNil(req.BoundEntities),
	}
	if err := role.Validate(); err != nil {
		h.storeError(w, err, "role")
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	got, err := h.store.PutRole(ctx, role)
	if err != nil {
		h.storeError(w, err, "role")
		return
	}
	h.log.Info("admin action", "action", "role.put", "identity", callerOf(r), "role", name)
	writeJSON(w, http.StatusOK, roleOut(got))
}

func (h *handler) deleteRole(w http.ResponseWriter, r *http.Request) {
	name, ok := pathRole(w, r)
	if !ok {
		return
	}
	ctx, cancel := h.storeCtx(r)
	defer cancel()
	if err := h.store.DeleteRole(ctx, name); err != nil {
		h.storeError(w, err, "role")
		return
	}
	h.log.Info("admin action", "action", "role.delete", "identity", callerOf(r), "role", name)
	w.WriteHeader(http.StatusNoContent)
}

func pathAlias(w http.ResponseWriter, r *http.Request) (string, bool) {
	alias := r.PathValue("alias")
	if store.ValidateAlias(alias) != nil {
		badRequest(w, "alias must be 1-63 characters of a-z, 0-9, '_' or '-', starting with a letter or digit")
		return "", false
	}
	return alias, true
}

func pathRole(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if store.ValidateRoleName(name) != nil {
		badRequest(w, "role name must be 1-63 characters of a-z, 0-9, '_' or '-', starting with a letter or digit")
		return "", false
	}
	return name, true
}

func seconds(w http.ResponseWriter, field string, v *int64) (time.Duration, bool) {
	if v == nil {
		badRequest(w, field+" is required")
		return 0, false
	}
	if *v < 1 || *v > math.MaxInt64/int64(time.Second) {
		badRequest(w, field+" must be a positive number of seconds")
		return 0, false
	}
	return time.Duration(*v) * time.Second, true
}

// decode reads one JSON object into v. Errors name a field at most, never a
// value, since a body may carry a credential.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, terr := dec.Token(); !errors.Is(terr, io.EOF) {
			badRequest(w, "request body must hold one JSON object")
			return false
		}
		return true
	}
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		proxy.WriteError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body too large")
		return false
	}
	if te, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && te.Field != "" {
		badRequest(w, "field "+quote(te.Field)+" has the wrong type")
		return false
	}
	// token_expires_at is the only time field in a request body.
	if _, ok := errors.AsType[*time.ParseError](err); ok || strings.HasPrefix(err.Error(), "Time.UnmarshalJSON:") {
		badRequest(w, "token_expires_at must be an RFC 3339 timestamp string")
		return false
	}
	if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		badRequest(w, "unknown field "+field)
		return false
	}
	badRequest(w, "request body must be a JSON object")
	return false
}

func quote(s string) string { return `"` + s + `"` }

// storeError maps store sentinels to statuses. Only ErrInvalid's text is
// returned: the store's validation messages never quote a subscription name.
func (h *handler) storeError(w http.ResponseWriter, err error, kind string) {
	switch {
	case errors.Is(err, store.ErrInvalid):
		badRequest(w, strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "))
	case errors.Is(err, store.ErrNotFound):
		proxy.WriteError(w, http.StatusNotFound, "not_found_error", kind+" not found")
	case errors.Is(err, store.ErrInUse):
		proxy.WriteError(w, http.StatusConflict, "conflict_error", kind+" is still in use")
	case errors.Is(err, store.ErrConflict):
		proxy.WriteError(w, http.StatusConflict, "conflict_error", kind+" conflicts with an existing "+kind)
	default:
		h.log.Warn("admin request failed", "reason", "store", "err", err)
		proxy.WriteError(w, http.StatusServiceUnavailable, "api_error", "store unavailable")
	}
}

func badRequest(w http.ResponseWriter, msg string) {
	proxy.WriteError(w, http.StatusBadRequest, "invalid_request_error", msg)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func subscriptionOut(s store.Subscription) adminapi.Subscription {
	return adminapi.Subscription{
		Alias:          s.Alias,
		Name:           s.Name,
		Enabled:        s.Enabled,
		TokenExpiresAt: s.TokenExpiresAt,
		CreatedAt:      s.CreatedAt,
		UpdatedAt:      s.UpdatedAt,
	}
}

func roleOut(r store.Role) adminapi.Role {
	return adminapi.Role{
		Name:                 r.Name,
		Subscriptions:        nonNil(r.Subscriptions),
		TTLSeconds:           int64(r.TTL / time.Second),
		MaxTTLSeconds:        int64(r.MaxTTL / time.Second),
		MaxKeysPerClient:     r.MaxKeysPerClient,
		BoundServiceAccounts: nonNil(r.BoundServiceAccounts),
		BoundGroups:          nonNil(r.BoundGroups),
		BoundEntities:        nonNil(r.BoundEntities),
		CreatedAt:            r.CreatedAt,
		UpdatedAt:            r.UpdatedAt,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
