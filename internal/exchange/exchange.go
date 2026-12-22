// Package exchange issues virtual keys to callers holding a Vault identity
// token that a role's bindings admit.
package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/keyauth"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/store"
)

// MaxBodyBytes bounds a request body.
const MaxBodyBytes = 4 << 10

// DefaultStoreTimeout bounds the store calls of one request.
const DefaultStoreTimeout = 5 * time.Second

// Verifier checks an identity token; *identity.Verifier implements it.
type Verifier interface {
	Verify(ctx context.Context, raw string) (identity.Identity, error)
}

// Store is the part of *store.Store the handler uses.
type Store interface {
	GetRole(ctx context.Context, name string) (store.Role, error)
	CreateKey(ctx context.Context, n store.NewKey) (store.Key, error)
}

// Options tune a Handler. Zero fields take the defaults.
type Options struct {
	StoreTimeout time.Duration
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Handler serves POST /ccproxy/v1/keys.
type Handler struct {
	verifier Verifier
	store    Store
	log      *slog.Logger
	opts     Options
}

// New returns a Handler issuing keys into s to callers v verifies.
func New(v Verifier, s Store, log *slog.Logger, opts Options) *Handler {
	if opts.StoreTimeout <= 0 {
		opts.StoreTimeout = DefaultStoreTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Handler{verifier: v, store: s, log: log, opts: opts}
}

// Request is the exchange request body.
type Request struct {
	Role string `json:"role"`
	// TTL, a Go duration such as "24h", asks for a lifetime other than the
	// role's ttl; it is clamped to the role's max_ttl.
	TTL string `json:"ttl,omitempty"`
}

// Response carries the key, which is shown only here.
type Response struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		proxy.WriteError(w, http.StatusUnauthorized, "authentication_error", "missing identity token")
		return
	}
	req, ttl, status, msg := readRequest(w, r)
	if status != 0 {
		proxy.WriteError(w, status, "invalid_request_error", msg)
		return
	}

	id, err := h.verifier.Verify(r.Context(), raw)
	if err != nil {
		if errors.Is(err, identity.ErrInvalidToken) {
			h.log.Info("key exchange rejected", "reason", "invalid_token", "err", err)
			proxy.WriteError(w, http.StatusUnauthorized, "authentication_error", "invalid identity token")
			return
		}
		h.log.Warn("key exchange failed", "reason", "issuer_unavailable", "err", err)
		proxy.WriteError(w, http.StatusServiceUnavailable, "api_error", "identity check unavailable")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.opts.StoreTimeout)
	defer cancel()
	// Unknown and unbound roles get the same answer, so callers cannot probe role names.
	var role store.Role
	if store.ValidateRoleName(req.Role) == nil {
		role, err = h.store.GetRole(ctx, req.Role)
	} else {
		err = store.ErrNotFound
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.storeFailed(w, err)
		return
	}
	if err != nil || !identity.Allowed(id, role) {
		h.log.Info("key exchange denied", "identity", id, "role_found", err == nil)
		h.forbidden(w)
		return
	}

	if ttl <= 0 {
		ttl = role.TTL
	}
	ttl = min(ttl, role.MaxTTL)
	key, hash := keyauth.Generate()
	k, err := h.store.CreateKey(ctx, store.NewKey{
		Hash:       hash,
		Role:       role.Name,
		Subject:    id.Subject,
		ClientName: id.ServiceAccountName(),
		ExpiresAt:  h.opts.Now().Add(ttl),
		MaxActive:  role.MaxKeysPerClient,
	})
	if errors.Is(err, store.ErrNotFound) {
		// The role was deleted after it was read.
		h.forbidden(w)
		return
	}
	if err != nil {
		h.storeFailed(w, err)
		return
	}
	h.log.Info("key issued", "key_id", k.ID, "role", role.Name, "identity", id, "expires_at", k.ExpiresAt)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(Response{ID: k.ID, Key: key, ExpiresAt: k.ExpiresAt})
}

func (h *Handler) forbidden(w http.ResponseWriter) {
	proxy.WriteError(w, http.StatusForbidden, "permission_error", "role not permitted")
}

func (h *Handler) storeFailed(w http.ResponseWriter, err error) {
	h.log.Warn("key exchange failed", "reason", "store", "err", err)
	proxy.WriteError(w, http.StatusServiceUnavailable, "api_error", "key store unavailable")
}

func bearer(v string) (string, bool) {
	scheme, tok, ok := strings.Cut(v, " ")
	tok = strings.TrimSpace(tok)
	return tok, ok && strings.EqualFold(scheme, "Bearer") && tok != ""
}

// readRequest decodes the body and parses its ttl; a non-zero status reports
// a bad request.
func readRequest(w http.ResponseWriter, r *http.Request) (Request, time.Duration, int, string) {
	var req Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return req, 0, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return req, 0, http.StatusBadRequest, "request body must be a JSON object such as {\"role\":\"<name>\"}"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return req, 0, http.StatusBadRequest, "request body must hold one JSON object"
	}
	if req.Role == "" {
		return req, 0, http.StatusBadRequest, "role is required"
	}
	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d < time.Second {
			return req, 0, http.StatusBadRequest, "ttl must be a Go duration of at least 1s, such as 24h"
		}
		ttl = d
	}
	return req, ttl, 0, ""
}
