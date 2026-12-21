package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

type purgeCall struct {
	cutoff      time.Time
	hasDeadline bool
}

type fakePurger struct {
	fakeStore
	calls []purgeCall
	n     int64
	ran   bool
	err   error
}

func (f *fakePurger) PurgeKeys(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	_, ok := ctx.Deadline()
	f.calls = append(f.calls, purgeCall{cutoff: cutoff, hasDeadline: ok})
	return f.n, f.ran, f.err
}

var reaperNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// testReaper runs no more than ticks purges, recording every sleep.
func testReaper(purger func() keyPurger, ticks int, log *slog.Logger) (*keyReaper, *[]time.Duration) {
	r := newKeyReaper(purger, config.Reaper{Retention: 48 * time.Hour, Interval: time.Hour}, log)
	r.now = func() time.Time { return reaperNow }
	r.jitter = func(d time.Duration) time.Duration { return d / 4 }
	var sleeps []time.Duration
	r.sleep = func(ctx context.Context, d time.Duration) error {
		if len(sleeps) == ticks {
			return context.Canceled
		}
		sleeps = append(sleeps, d)
		return ctx.Err()
	}
	return r, &sleeps
}

func bufLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func TestKeyReaperPurgesEachIntervalAfterJitter(t *testing.T) {
	p := &fakePurger{n: 3, ran: true}
	log, buf := bufLog()
	r, sleeps := testReaper(func() keyPurger { return p }, 3, log)
	r.Run(t.Context())

	want := []time.Duration{15 * time.Minute, time.Hour, time.Hour}
	if len(*sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", *sleeps, want)
	}
	for i := range want {
		if (*sleeps)[i] != want[i] {
			t.Fatalf("sleeps = %v, want %v", *sleeps, want)
		}
	}
	if len(p.calls) != 3 {
		t.Fatalf("PurgeKeys called %d times, want 3", len(p.calls))
	}
	for _, c := range p.calls {
		if !c.cutoff.Equal(reaperNow.Add(-48 * time.Hour)) {
			t.Errorf("cutoff = %v, want now minus retention", c.cutoff)
		}
		if !c.hasDeadline {
			t.Error("purge ran without a deadline")
		}
	}
	if got := strings.Count(buf.String(), "msg=\"purged keys\" deleted=3"); got != 3 {
		t.Errorf("logged %d purge counts, want 3:\n%s", got, buf.String())
	}
}

func TestKeyReaperWaitsForDatabase(t *testing.T) {
	p := &fakePurger{ran: true}
	var open bool
	purger := func() keyPurger {
		if !open {
			open = true
			return nil
		}
		return p
	}
	r, _ := testReaper(purger, 2, discardLog())
	r.Run(t.Context())
	if len(p.calls) != 1 {
		t.Errorf("PurgeKeys called %d times, want 1 (skipped while the database was closed)", len(p.calls))
	}
}

func TestKeyReaperSurvivesErrorsAndLostLock(t *testing.T) {
	p := &fakePurger{err: errors.New("connection reset")}
	log, buf := bufLog()
	r, _ := testReaper(func() keyPurger { return p }, 2, log)
	r.Run(t.Context())
	if len(p.calls) != 2 {
		t.Fatalf("PurgeKeys called %d times after an error, want 2", len(p.calls))
	}
	if !strings.Contains(buf.String(), "level=WARN msg=\"key purge failed\"") {
		t.Errorf("error not logged as a warning:\n%s", buf.String())
	}

	p = &fakePurger{ran: false}
	log, buf = bufLog()
	r, _ = testReaper(func() keyPurger { return p }, 1, log)
	r.Run(t.Context())
	if out := buf.String(); strings.Contains(out, "purged keys") || strings.Contains(out, "WARN") {
		t.Errorf("a replica that lost the lock logged a purge or warning:\n%s", out)
	}
}

func TestKeyReaperQuietOnShutdownDuringPurge(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	log, buf := bufLog()
	r := newKeyReaper(func() keyPurger {
		cancel()
		return &fakePurger{err: context.Canceled}
	}, config.Reaper{Retention: time.Hour, Interval: time.Minute}, log)
	r.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	r.Run(ctx)
	if strings.Contains(buf.String(), "WARN") {
		t.Errorf("shutdown mid-purge logged a warning:\n%s", buf.String())
	}
}

func TestKeyReaperStopWaitsForRun(t *testing.T) {
	entered := make(chan struct{})
	r := newKeyReaper(func() keyPurger { return nil }, config.Reaper{Retention: time.Hour, Interval: time.Hour}, discardLog())
	r.sleep = func(ctx context.Context, d time.Duration) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	stop := r.start(t.Context())
	<-entered
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after cancelling the reaper")
	}
}

func TestDefaultJitterWithinInterval(t *testing.T) {
	r := newKeyReaper(nil, config.Reaper{Retention: time.Hour, Interval: time.Minute}, discardLog())
	for range 100 {
		if d := r.jitter(time.Minute); d < 0 || d >= time.Minute {
			t.Fatalf("jitter = %v, want within [0, 1m)", d)
		}
	}
}

func TestRedactingStorePurgeKeys(t *testing.T) {
	inner := &fakePurger{n: 2, ran: true, err: errors.New("auth failed for password s3cret")}
	o := newDBOpener(nil, discardLog())
	o.store = redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", "s3cret")}
	p := o.purger()
	if p == nil {
		t.Fatal("purger() = nil for an open store")
	}
	_, _, err := p.PurgeKeys(t.Context(), reaperNow)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("PurgeKeys error = %v, want it redacted", err)
	}

	o.store = redactingStore{dbStore: &fakeStore{}}
	if _, _, err := o.purger().PurgeKeys(t.Context(), reaperNow); !errors.Is(err, errNoPurge) {
		t.Errorf("PurgeKeys on a store without it = %v, want errNoPurge", err)
	}

	o.store = nil
	if o.purger() != nil {
		t.Error("purger() before open is not nil")
	}
}

func TestDBOpenerPurgeSignalsAuthFailure(t *testing.T) {
	p := &fakePurger{err: redactErr(connectAuthErr("28P01", ""), "")}
	o := newDBOpener(nil, discardLog())
	o.store = p
	if _, _, err := o.purger().PurgeKeys(t.Context(), reaperNow); !errors.Is(err, errDBAuth) {
		t.Fatalf("PurgeKeys err = %v, want errDBAuth", err)
	}
	select {
	case <-o.authFailed:
	default:
		t.Error("a purge refused for its credentials did not signal a reopen")
	}
}

func TestDBOpenerPurgeRetriesOnStoreSwappedMidCall(t *testing.T) {
	fresh := &fakePurger{n: 4, ran: true}
	o := newDBOpener(nil, discardLog())
	old := &swappingPurger{fakePurger: fakePurger{err: errors.New("closed pool")}, swap: func() {
		o.mu.Lock()
		o.store = fresh
		o.mu.Unlock()
	}}
	o.store = old
	n, ran, err := o.purger().PurgeKeys(t.Context(), reaperNow)
	if err != nil || n != 4 || !ran {
		t.Errorf("PurgeKeys across a swap = %d, %v, %v; want the new store's answer", n, ran, err)
	}
}

type swappingPurger struct {
	fakePurger
	swap func()
}

func (s *swappingPurger) PurgeKeys(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	s.swap()
	return s.fakePurger.PurgeKeys(ctx, cutoff)
}
