package main

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/IUCLabs/golib/pg"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/store"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

const (
	dbMinBackoff     = time.Second
	dbMaxBackoff     = 30 * time.Second
	dbAttemptTimeout = 2 * time.Minute
	dbPingTimeout    = 2 * time.Second
)

var (
	errDBNotOpen     = errors.New("database not open")
	errDBUnreachable = errors.New("database unreachable")
)

// dbStore is the part of *store.Store the opener needs.
type dbStore interface {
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
	msg := err.Error()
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
		s, err := open(ctx, dbDSN(cfg, c), log)
		if err != nil {
			return nil, errors.New(redact(err, c.Password()))
		}
		return redactingStore{dbStore: s, password: c.Password()}, nil
	}
}

// redactingStore strips the password it was opened with from ping errors.
type redactingStore struct {
	dbStore
	password string
}

func (s redactingStore) Ping(ctx context.Context) error {
	if err := s.dbStore.Ping(ctx); err != nil {
		return errors.New(redact(err, s.password))
	}
	return nil
}

func openStore(ctx context.Context, dsn string, log *slog.Logger) (dbStore, error) {
	s, err := store.Open(ctx, dsn, log)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// dbOpener opens the store in the background, retrying with backoff, so the
// process stays up and unready through a database outage.
type dbOpener struct {
	open           func(context.Context) (dbStore, error)
	log            *slog.Logger
	sleep          func(context.Context, time.Duration) error
	minBackoff     time.Duration
	maxBackoff     time.Duration
	attemptTimeout time.Duration
	pingTimeout    time.Duration

	done chan struct{}

	mu          sync.Mutex
	store       dbStore
	pingFailing bool
}

func newDBOpener(open func(context.Context) (dbStore, error), log *slog.Logger) *dbOpener {
	return &dbOpener{
		open:           open,
		log:            log,
		sleep:          sleepCtx,
		minBackoff:     dbMinBackoff,
		maxBackoff:     dbMaxBackoff,
		attemptTimeout: dbAttemptTimeout,
		pingTimeout:    dbPingTimeout,
		done:           make(chan struct{}),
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

// Run tries to open the store until it succeeds or ctx is done.
func (o *dbOpener) Run(ctx context.Context) {
	defer close(o.done)
	backoff := o.minBackoff
	for {
		actx, cancel := context.WithTimeout(ctx, o.attemptTimeout)
		s, err := o.open(actx)
		cancel()
		if err == nil {
			o.mu.Lock()
			o.store = s
			o.mu.Unlock()
			o.log.Info("database open")
			return
		}
		if ctx.Err() != nil {
			return
		}
		o.log.Warn("database open failed", "err", err, "retry_in", backoff)
		if o.sleep(ctx, backoff) != nil {
			return
		}
		backoff = min(backoff*2, o.maxBackoff)
	}
}

// Ready reports whether the store is open and answers a ping. It logs only
// when the ping starts or stops failing, not on every probe.
func (o *dbOpener) Ready() error {
	o.mu.Lock()
	s := o.store
	o.mu.Unlock()
	if s == nil {
		return errDBNotOpen
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.pingTimeout)
	defer cancel()
	err := s.Ping(ctx)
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
