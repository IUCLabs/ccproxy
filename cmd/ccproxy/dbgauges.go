package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/store"
)

const (
	dbGaugesInterval = 2 * time.Minute
	dbGaugesTimeout  = 10 * time.Second
)

var errNoCount = errors.New("store cannot count keys")

type keyCounter interface {
	CountActiveKeys(ctx context.Context) (map[string]int64, error)
}

var _ keyCounter = (*store.Store)(nil)

// CountActiveKeys redacts errors, as Ping does.
func (s redactingStore) CountActiveKeys(ctx context.Context) (map[string]int64, error) {
	c, ok := s.dbStore.(keyCounter)
	if !ok {
		return nil, errNoCount
	}
	n, err := c.CountActiveKeys(ctx)
	return n, s.redact(err)
}

// CountActiveKeys counts on whichever store is open.
func (o *dbOpener) CountActiveKeys(ctx context.Context) (map[string]int64, error) {
	return withStore(o, func(s dbStore) (map[string]int64, error) {
		c, ok := s.(keyCounter)
		if !ok {
			return nil, errNoCount
		}
		return c.CountActiveKeys(ctx)
	})
}

type gaugeSource interface {
	keyCounter
	ListSubscriptions(ctx context.Context) ([]store.Subscription, error)
}

// dbGauges periodically sets the gauges read from the store: active keys per
// role and setup-token expiry per subscription.
type dbGauges struct {
	src      gaugeSource
	ready    func() error
	m        *metrics.Metrics
	log      *slog.Logger
	interval time.Duration
	timeout  time.Duration
	sleep    func(context.Context, time.Duration) error
}

func newDBGauges(db *dbOpener, m *metrics.Metrics, log *slog.Logger) *dbGauges {
	return &dbGauges{src: db, ready: db.Ready, m: m, log: log, interval: dbGaugesInterval, timeout: dbGaugesTimeout, sleep: sleepCtx}
}

// start runs until ctx is done; the returned func cancels it and waits.
func (g *dbGauges) start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// Run refreshes the gauges once the store is open and then every interval.
func (g *dbGauges) Run(ctx context.Context) {
	delay := time.Second
	for {
		if g.sleep(ctx, delay) != nil {
			return
		}
		delay = g.interval
		if g.ready() != nil {
			delay = time.Second
			continue
		}
		g.runOnce(ctx)
	}
}

func (g *dbGauges) runOnce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	counts, err := g.src.CountActiveKeys(ctx)
	if err != nil {
		g.log.Debug("counting active keys failed", "err", err)
	} else {
		g.m.SetKeysActive(counts)
	}
	subs, err := g.src.ListSubscriptions(ctx)
	if err != nil {
		g.log.Debug("listing subscriptions failed", "err", err)
		return
	}
	expiries := map[string]time.Time{}
	for _, s := range subs {
		if s.TokenExpiresAt != nil {
			expiries[s.Alias] = *s.TokenExpiresAt
		}
	}
	g.m.SetTokenExpiry(expiries)
}
