package main

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const reaperRunTimeout = 5 * time.Minute

var errNoPurge = errors.New("store cannot purge keys")

type keyPurger interface {
	PurgeKeys(ctx context.Context, cutoff time.Time) (n int64, ran bool, err error)
}

var _ keyPurger = (*store.Store)(nil)

// PurgeKeys redacts and classifies purge errors, as Ping does.
func (s redactingStore) PurgeKeys(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	p, ok := s.dbStore.(keyPurger)
	if !ok {
		return 0, false, errNoPurge
	}
	n, ran, err := p.PurgeKeys(ctx, cutoff)
	return n, ran, s.redact(err)
}

// purger returns o, or nil until Run has opened the store.
func (o *dbOpener) purger() keyPurger {
	if _, err := o.current(); err != nil {
		return nil
	}
	return o
}

type purgeResult struct {
	n   int64
	ran bool
}

// PurgeKeys purges on whichever store is open, through withStore so an auth
// failure signals a reopen and a store swapped mid-purge is retried.
func (o *dbOpener) PurgeKeys(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	r, err := withStore(o, func(s dbStore) (purgeResult, error) {
		p, ok := s.(keyPurger)
		if !ok {
			return purgeResult{}, errNoPurge
		}
		n, ran, err := p.PurgeKeys(ctx, cutoff)
		return purgeResult{n, ran}, err
	})
	return r.n, r.ran, err
}

// keyReaper periodically deletes keys that expired or were revoked more than
// Retention ago.
type keyReaper struct {
	purger    func() keyPurger
	retention time.Duration
	interval  time.Duration
	timeout   time.Duration
	log       *slog.Logger
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error
	jitter    func(time.Duration) time.Duration
}

func newKeyReaper(purger func() keyPurger, cfg config.Reaper, log *slog.Logger) *keyReaper {
	return &keyReaper{
		purger:    purger,
		retention: cfg.Retention,
		interval:  cfg.Interval,
		timeout:   min(reaperRunTimeout, cfg.Interval),
		log:       log,
		now:       time.Now,
		sleep:     sleepCtx,
		jitter:    func(d time.Duration) time.Duration { return rand.N(d) },
	}
}

// start runs the reaper until ctx is done; the returned func cancels it and
// waits, so the caller can close the store afterwards.
func (r *keyReaper) start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// Run purges once per interval until ctx is done. The first run is jittered so
// replicas started together do not all contend for the purge lock at once.
func (r *keyReaper) Run(ctx context.Context) {
	delay := r.jitter(r.interval)
	for {
		if r.sleep(ctx, delay) != nil {
			return
		}
		r.runOnce(ctx)
		delay = r.interval
	}
}

func (r *keyReaper) runOnce(ctx context.Context) {
	p := r.purger()
	if p == nil {
		r.log.Debug("key purge skipped: database not open")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	cutoff := r.now().Add(-r.retention)
	n, ran, err := p.PurgeKeys(ctx, cutoff)
	switch {
	case err != nil:
		// a purge cut short by shutdown is not worth a warning
		if !errors.Is(ctx.Err(), context.Canceled) {
			r.log.Warn("key purge failed", "err", err)
		}
	case !ran:
		r.log.Debug("key purge skipped: another replica holds the lock")
	default:
		r.log.Info("purged keys", "deleted", n, "cutoff", cutoff)
	}
}
