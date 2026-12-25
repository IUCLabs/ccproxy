package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/IUCLabs/golib/pg"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/keyauth"
	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/store"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

const (
	dbMinBackoff     = time.Second
	dbMaxBackoff     = 30 * time.Second
	dbConnectTimeout = 30 * time.Second
	dbMigrateTimeout = 5 * time.Minute
	dbPingTimeout    = 2 * time.Second
	dbWatchInterval  = 10 * time.Second
	dbReopenAfter    = time.Minute
	// dbAuthReopenEvery rate-limits reopens on rejected credentials, so a
	// password Vault does not have yet does not reopen the pool per request.
	dbAuthReopenEvery = 30 * time.Second
)

var (
	errDBNotOpen     = errors.New("database not open")
	errDBUnreachable = errors.New("database unreachable")
	// errDBAuth matches an error from the database rejecting the credentials.
	errDBAuth = errors.New("database rejected credentials")
)

// dbStore is the part of *store.Store the opener, key checks and key
// exchange need.
type dbStore interface {
	keyauth.Store
	CreateKey(ctx context.Context, n store.NewKey) (store.Key, error)
	Ping(ctx context.Context) error
	Close()
}

type dbCredentials interface {
	DBCredentials(ctx context.Context) (vault.Credentials, error)
	RefreshDBCredentials(ctx context.Context) (vault.Credentials, error)
}

func dbDSN(cfg config.DB, creds vault.Credentials) string {
	return pg.DSN(cfg.Host, cfg.Port, creds.Username, creds.Password(), cfg.Name, cfg.SSLMode)
}

// redact removes password, raw and percent-escaped, from err's message.
func redact(err error, password string) string {
	return redactString(err.Error(), password)
}

func redactString(msg, password string) string {
	if password == "" {
		return msg
	}
	for _, p := range []string{password, url.UserPassword("", password).String()[1:], url.QueryEscape(password), url.PathEscape(password)} {
		if p != "" {
			msg = strings.ReplaceAll(msg, p, "[redacted]")
		}
	}
	return msg
}

// openDBAttempt reads credentials on every attempt, so a password rotated
// while the database was down is picked up by the next retry. With refresh it
// bypasses the Vault cache, which may still hold the rejected password.
func openDBAttempt(cfg config.DB, creds dbCredentials, open func(context.Context, string, *slog.Logger) (dbStore, error), log *slog.Logger) func(context.Context, bool) (dbStore, error) {
	return func(ctx context.Context, refresh bool) (dbStore, error) {
		read := creds.DBCredentials
		if refresh {
			read = creds.RefreshDBCredentials
		}
		c, err := read(ctx)
		if err != nil {
			return nil, err
		}
		s, err := open(ctx, dbDSN(cfg, c), redactingLogger(log, c.Password()))
		if err != nil {
			return nil, redactErr(err, c.Password())
		}
		return &redactingStore{dbStore: s, creds: c}, nil
	}
}

// dbError is a redacted driver error that still matches errDBAuth when the
// database rejected the credentials, and the context error that cut it short.
type dbError struct {
	msg  string
	auth bool
	ctx  error
}

func (e *dbError) Error() string { return e.msg }

func (e *dbError) Is(target error) bool {
	return (e.auth && target == errDBAuth) || (e.ctx != nil && target == e.ctx)
}

func contextErr(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	return nil
}

// isAuthFailure reports SQLSTATE 28P01 (invalid_password) or 28000
// (invalid_authorization_specification), which a new connection gets once the
// password it was opened with is rotated.
func isAuthFailure(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "28P01" || pgErr.Code == "28000")
}

// redactErr classifies err before its text, and so its type, is replaced.
func redactErr(err error, password string) error {
	return &dbError{msg: redact(err, password), auth: isAuthFailure(err), ctx: contextErr(err)}
}

// redactingStore strips the password it was opened with from errors.
type redactingStore struct {
	dbStore
	creds vault.Credentials
}

// isStoreSentinel reports a store sentinel, which carries no driver text and
// is a verdict on the request rather than a database failure.
func isStoreSentinel(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalid) ||
		errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInUse)
}

func (s redactingStore) redact(err error) error {
	if err == nil || isStoreSentinel(err) {
		return err
	}
	return redactErr(err, s.creds.Password())
}

func (s redactingStore) Ping(ctx context.Context) error {
	return s.redact(s.dbStore.Ping(ctx))
}

func (s redactingStore) LookupKey(ctx context.Context, hash []byte) (store.Key, error) {
	k, err := s.dbStore.LookupKey(ctx, hash)
	return k, s.redact(err)
}

func (s redactingStore) GetRole(ctx context.Context, name string) (store.Role, error) {
	r, err := s.dbStore.GetRole(ctx, name)
	return r, s.redact(err)
}

func (s redactingStore) GetSubscription(ctx context.Context, alias string) (store.Subscription, error) {
	sub, err := s.dbStore.GetSubscription(ctx, alias)
	return sub, s.redact(err)
}

func (s redactingStore) CreateKey(ctx context.Context, n store.NewKey) (store.Key, error) {
	k, err := s.dbStore.CreateKey(ctx, n)
	return k, s.redact(err)
}

func openStore(ctx context.Context, dsn string, log *slog.Logger) (dbStore, error) {
	s, err := store.Open(ctx, dsn, store.Options{
		Logger:         log,
		ConnectTimeout: dbConnectTimeout,
		MigrateTimeout: dbMigrateTimeout,
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// dbOpener opens the store in the background, retrying with backoff, so the
// process stays up and unready through a database outage. Once open, it
// reopens the store with fresh credentials when pings keep failing, or at
// once (rate-limited) when the database rejects its credentials, so a password
// rotated in Vault is picked up without a restart. Open pools keep their
// sessions after a rotation, so pings alone can keep passing while every new
// connection is refused.
type dbOpener struct {
	open            func(ctx context.Context, refresh bool) (dbStore, error)
	log             *slog.Logger
	sleep           func(context.Context, time.Duration) error
	now             func() time.Time
	minBackoff      time.Duration
	maxBackoff      time.Duration
	pingTimeout     time.Duration
	watchInterval   time.Duration
	reopenAfter     time.Duration
	authReopenEvery time.Duration
	m               *metrics.Metrics

	done chan struct{}
	// authFailed holds one pending signal that the open store's credentials were rejected.
	authFailed chan struct{}
	// closing tracks replaced stores still closing, so Close can wait for them.
	closing sync.WaitGroup

	mu          sync.Mutex
	store       dbStore
	openedAt    time.Time
	pingFailing bool
}

func newDBOpener(open func(ctx context.Context, refresh bool) (dbStore, error), log *slog.Logger) *dbOpener {
	return &dbOpener{
		open:            open,
		log:             log,
		sleep:           sleepCtx,
		now:             time.Now,
		minBackoff:      dbMinBackoff,
		maxBackoff:      dbMaxBackoff,
		pingTimeout:     dbPingTimeout,
		watchInterval:   dbWatchInterval,
		reopenAfter:     dbReopenAfter,
		authReopenEvery: dbAuthReopenEvery,
		done:            make(chan struct{}),
		authFailed:      make(chan struct{}, 1),
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run opens the store, then pings it every watchInterval and reopens it once
// pings have failed for reopenAfter, or at most every authReopenEvery once the
// database rejects the store's credentials, until ctx is done.
func (o *dbOpener) Run(ctx context.Context) {
	defer close(o.done)
	if !o.openStore(ctx, false) {
		return
	}
	var failingSince time.Time
	authPending := false
	for {
		// a reopen already pending waits out the rate limit without waking per signal
		woke, ok := o.waitTick(ctx, !authPending)
		if !ok {
			return
		}
		authPending = authPending || woke
		if authPending && o.now().Sub(o.openedTime()) >= o.authReopenEvery {
			o.log.Warn("database rejected credentials; reopening with fresh credentials")
			if !o.openStore(ctx, true) {
				return
			}
			authPending, failingSince = false, time.Time{}
			continue
		}
		if woke {
			continue
		}
		if o.ping() == nil {
			failingSince = time.Time{}
			continue
		}
		now := o.now()
		if failingSince.IsZero() {
			failingSince = now
		}
		if now.Sub(failingSince) < o.reopenAfter {
			continue
		}
		o.log.Warn("database ping failing; reopening with fresh credentials", "failing_for", now.Sub(failingSince))
		if !o.openStore(ctx, true) {
			return
		}
		authPending, failingSince = false, time.Time{}
	}
}

// waitTick sleeps watchInterval, cut short, if listen, by a credentials
// rejection, which it reports as woke. ok is false once ctx is done.
func (o *dbOpener) waitTick(ctx context.Context, listen bool) (woke, ok bool) {
	if !listen {
		return false, o.sleep(ctx, o.watchInterval) == nil
	}
	select {
	case <-o.authFailed:
		return true, true
	default:
	}
	wctx, cancel := context.WithCancel(ctx)
	got := make(chan bool, 1)
	go func() {
		select {
		case <-o.authFailed:
			got <- true
			cancel()
		case <-wctx.Done():
			got <- false
		}
	}()
	err := o.sleep(wctx, o.watchInterval)
	cancel()
	woke = <-got
	if !woke {
		select {
		case <-o.authFailed:
			woke = true
		default:
		}
	}
	if ctx.Err() != nil || (err != nil && !woke) {
		return false, false
	}
	return woke, true
}

func (o *dbOpener) openedTime() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.openedAt
}

// openStore opens a store, retrying with backoff, and swaps it in for the
// current one, which keeps serving until then. refresh, and any attempt after
// one refused for its credentials, re-reads them past the Vault cache. It
// returns false once ctx is done.
func (o *dbOpener) openStore(ctx context.Context, refresh bool) bool {
	backoff := o.minBackoff
	for {
		s, err := o.open(ctx, refresh)
		if err == nil {
			o.mu.Lock()
			old := o.store
			o.store = s
			o.openedAt = o.now()
			// old store's signals are stale; drained under mu, as signalAuthFailure sends
			select {
			case <-o.authFailed:
			default:
			}
			o.mu.Unlock()
			if old != nil {
				// pgxpool.Close waits for acquired conns, which a purge can hold for minutes
				o.closing.Go(old.Close)
			}
			o.log.Info("database open")
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		refresh = errors.Is(err, errDBAuth)
		o.m.DBError()
		o.log.Warn("database open failed", "err", err, "retry_in", backoff)
		if o.sleep(ctx, backoff) != nil {
			return false
		}
		backoff = min(backoff*2, o.maxBackoff)
	}
}

func (o *dbOpener) current() (dbStore, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.store == nil {
		return nil, errDBNotOpen
	}
	return o.store, nil
}

// withStore calls f on the open store. A call that fails, other than with a
// store sentinel, on a store swapped out meanwhile, and so maybe closed, is
// retried once on the new one. An auth failure on the open store signals Run
// to reopen it.
func withStore[T any](o *dbOpener, f func(dbStore) (T, error)) (T, error) {
	s, err := o.current()
	if err != nil {
		var zero T
		return zero, err
	}
	v, err := f(s)
	if err != nil && !isStoreSentinel(err) {
		if cur, cerr := o.current(); cerr == nil && cur != s {
			s = cur
			v, err = f(s)
		}
	}
	if errors.Is(err, errDBAuth) {
		o.signalAuthFailure(s)
	}
	if isDBError(err) {
		o.m.DBError()
	}
	return v, err
}

// isDBError reports a failure of the database itself, not a verdict on the
// request, a store lacking a method or a cancelled caller.
func isDBError(err error) bool {
	return err != nil && !isStoreSentinel(err) && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, errNoPurge) && !errors.Is(err, errNoAdmin) && !errors.Is(err, errNoCount)
}

func (o *dbOpener) signalAuthFailure(s dbStore) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.store == nil || o.store != s {
		return
	}
	select {
	case o.authFailed <- struct{}{}:
	default:
	}
}

// LookupKey implements keyauth.Store on whichever store is open.
func (o *dbOpener) LookupKey(ctx context.Context, hash []byte) (store.Key, error) {
	return withStore(o, func(s dbStore) (store.Key, error) { return s.LookupKey(ctx, hash) })
}

// GetRole implements keyauth.Store on whichever store is open.
func (o *dbOpener) GetRole(ctx context.Context, name string) (store.Role, error) {
	return withStore(o, func(s dbStore) (store.Role, error) { return s.GetRole(ctx, name) })
}

// GetSubscription implements keyauth.Store on whichever store is open.
func (o *dbOpener) GetSubscription(ctx context.Context, alias string) (store.Subscription, error) {
	return withStore(o, func(s dbStore) (store.Subscription, error) { return s.GetSubscription(ctx, alias) })
}

// CreateKey implements exchange.Store on whichever store is open.
func (o *dbOpener) CreateKey(ctx context.Context, n store.NewKey) (store.Key, error) {
	return withStore(o, func(s dbStore) (store.Key, error) { return s.CreateKey(ctx, n) })
}

// Ready reports whether the store has been opened. A failing ping does not
// make the replica unready: in a database outage every replica would leave
// the Service and cached keys could not be served through the stale grace.
// Run pings and reopens the store meanwhile.
func (o *dbOpener) Ready() error {
	_, err := o.current()
	return err
}

// ping reports whether the open store answers a ping. It logs only when the
// ping starts or stops failing, not on every call.
func (o *dbOpener) ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), o.pingTimeout)
	defer cancel()
	_, err := withStore(o, func(s dbStore) (struct{}, error) { return struct{}{}, s.Ping(ctx) })
	if errors.Is(err, errDBNotOpen) {
		return err
	}
	o.mu.Lock()
	changed := o.pingFailing != (err != nil)
	o.pingFailing = err != nil
	o.mu.Unlock()
	if err != nil {
		if changed {
			o.log.Warn("database ping failed", "err", err)
		}
		return errDBUnreachable
	}
	if changed {
		o.log.Info("database ping recovered")
	}
	return nil
}

// Close waits for Run to return, then closes the store if it was opened and
// waits for replaced stores to finish closing. The caller cancels Run's
// context first.
func (o *dbOpener) Close() {
	<-o.done
	o.mu.Lock()
	s := o.store
	o.store = nil
	o.mu.Unlock()
	if s != nil {
		s.Close()
	}
	o.closing.Wait()
}

// readiness combines the key source, Vault and database checks; nil checks
// are skipped.
func readiness(hasKeySource bool, vaultReady, dbReady func() error) func() error {
	return func() error {
		if !hasKeySource {
			return errNoKeySource
		}
		if vaultReady != nil {
			if err := vaultReady(); err != nil {
				return err
			}
		}
		if dbReady != nil {
			return dbReady()
		}
		return nil
	}
}

// redactingLogger returns log with password removed from every message and
// attribute, for library code such as migrations that logs driver errors.
func redactingLogger(log *slog.Logger, password string) *slog.Logger {
	if password == "" {
		return log
	}
	return slog.New(redactHandler{h: log.Handler(), password: password})
}

type redactHandler struct {
	h        slog.Handler
	password string
}

func (r redactHandler) Enabled(ctx context.Context, l slog.Level) bool { return r.h.Enabled(ctx, l) }

func (r redactHandler) Handle(ctx context.Context, rec slog.Record) error {
	out := slog.NewRecord(rec.Time, rec.Level, redactString(rec.Message, r.password), rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(r.attr(a))
		return true
	})
	return r.h.Handle(ctx, out)
}

func (r redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = r.attr(a)
	}
	return redactHandler{h: r.h.WithAttrs(out), password: r.password}
}

func (r redactHandler) WithGroup(name string) slog.Handler {
	return redactHandler{h: r.h.WithGroup(name), password: r.password}
}

func (r redactHandler) attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, redactString(v.String(), r.password))
	case slog.KindGroup:
		group := v.Group()
		out := make([]slog.Attr, len(group))
		for i, g := range group {
			out[i] = r.attr(g)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			return slog.String(a.Key, redactString(err.Error(), r.password))
		}
		return slog.String(a.Key, redactString(fmt.Sprint(v.Any()), r.password))
	}
	return slog.Attr{Key: a.Key, Value: v}
}
