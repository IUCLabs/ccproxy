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

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/keyauth"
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
)

var (
	errDBNotOpen     = errors.New("database not open")
	errDBUnreachable = errors.New("database unreachable")
)

// dbStore is the part of *store.Store the opener and key checks need.
type dbStore interface {
	keyauth.Store
	Ping(ctx context.Context) error
	Close()
}

type dbCredentials interface {
	DBCredentials(ctx context.Context) (vault.Credentials, error)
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

// openDBAttempt reads fresh credentials on every attempt, so a password
// rotated while the database was down is picked up by the next retry.
func openDBAttempt(cfg config.DB, creds dbCredentials, open func(context.Context, string, *slog.Logger) (dbStore, error), log *slog.Logger) func(context.Context) (dbStore, error) {
	return func(ctx context.Context) (dbStore, error) {
		c, err := creds.DBCredentials(ctx)
		if err != nil {
			return nil, err
		}
		s, err := open(ctx, dbDSN(cfg, c), redactingLogger(log, c.Password()))
		if err != nil {
			return nil, errors.New(redact(err, c.Password()))
		}
		return redactingStore{dbStore: s, creds: c}, nil
	}
}

// redactingStore strips the password it was opened with from errors.
type redactingStore struct {
	dbStore
	creds vault.Credentials
}

func (s redactingStore) redact(err error) error {
	// the store's sentinels carry no driver text and callers match on them
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return err
	}
	return errors.New(redact(err, s.creds.Password()))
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
// reopens the store with fresh credentials when pings keep failing, so a
// password rotated in Vault is picked up without a restart.
type dbOpener struct {
	open          func(context.Context) (dbStore, error)
	log           *slog.Logger
	sleep         func(context.Context, time.Duration) error
	now           func() time.Time
	minBackoff    time.Duration
	maxBackoff    time.Duration
	pingTimeout   time.Duration
	watchInterval time.Duration
	reopenAfter   time.Duration

	done chan struct{}

	mu          sync.Mutex
	store       dbStore
	pingFailing bool
}

func newDBOpener(open func(context.Context) (dbStore, error), log *slog.Logger) *dbOpener {
	return &dbOpener{
		open:          open,
		log:           log,
		sleep:         sleepCtx,
		now:           time.Now,
		minBackoff:    dbMinBackoff,
		maxBackoff:    dbMaxBackoff,
		pingTimeout:   dbPingTimeout,
		watchInterval: dbWatchInterval,
		reopenAfter:   dbReopenAfter,
		done:          make(chan struct{}),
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
// pings have failed for reopenAfter, until ctx is done.
func (o *dbOpener) Run(ctx context.Context) {
	defer close(o.done)
	if !o.openStore(ctx) {
		return
	}
	var failingSince time.Time
	for o.sleep(ctx, o.watchInterval) == nil {
		if o.Ready() == nil {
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
		if !o.openStore(ctx) {
			return
		}
		failingSince = time.Time{}
	}
}

// openStore opens a store, retrying with backoff, and swaps it in for the
// current one, which keeps serving until then. It returns false once ctx is
// done.
func (o *dbOpener) openStore(ctx context.Context) bool {
	backoff := o.minBackoff
	for {
		s, err := o.open(ctx)
		if err == nil {
			o.mu.Lock()
			old := o.store
			o.store = s
			o.mu.Unlock()
			if old != nil {
				old.Close()
			}
			o.log.Info("database open")
			return true
		}
		if ctx.Err() != nil {
			return false
		}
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

// LookupKey implements keyauth.Store on whichever store is open.
func (o *dbOpener) LookupKey(ctx context.Context, hash []byte) (store.Key, error) {
	s, err := o.current()
	if err != nil {
		return store.Key{}, err
	}
	return s.LookupKey(ctx, hash)
}

// GetRole implements keyauth.Store on whichever store is open.
func (o *dbOpener) GetRole(ctx context.Context, name string) (store.Role, error) {
	s, err := o.current()
	if err != nil {
		return store.Role{}, err
	}
	return s.GetRole(ctx, name)
}

// Ready reports whether the store is open and answers a ping. It logs only
// when the ping starts or stops failing, not on every probe.
func (o *dbOpener) Ready() error {
	s, err := o.current()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.pingTimeout)
	defer cancel()
	err = s.Ping(ctx)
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

// Close waits for Run to return, then closes the store if it was opened. The
// caller cancels Run's context first.
func (o *dbOpener) Close() {
	<-o.done
	o.mu.Lock()
	s := o.store
	o.store = nil
	o.mu.Unlock()
	if s != nil {
		s.Close()
	}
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
