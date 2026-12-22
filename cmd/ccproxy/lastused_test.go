package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/ccproxy/internal/lastused"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

type fakeToucherStore struct {
	fakeStore
	used map[string]time.Time
	err  error
}

func (f *fakeToucherStore) TouchKeys(_ context.Context, used map[string]time.Time) error {
	f.used = used
	return f.err
}

func TestRedactingStoreTouchKeys(t *testing.T) {
	inner := &fakeToucherStore{err: errors.New("auth failed for password s3cret")}
	o := newDBOpener(nil, discardLog())
	o.store = redactingStore{dbStore: inner, creds: vault.NewCredentials("ccproxy", "s3cret")}
	tc := o.toucher()
	if tc == nil {
		t.Fatal("toucher() = nil for an open store")
	}
	batch := map[string]time.Time{"k1": reaperNow}
	if err := tc.TouchKeys(t.Context(), batch); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("TouchKeys error = %v, want it redacted", err)
	}
	if !inner.used["k1"].Equal(reaperNow) {
		t.Errorf("store got %v, want the batch", inner.used)
	}

	o.store = redactingStore{dbStore: &fakeStore{}}
	if err := o.toucher().TouchKeys(t.Context(), batch); !errors.Is(err, errNoTouch) {
		t.Errorf("TouchKeys on a store without it = %v, want errNoTouch", err)
	}

	o.store = nil
	if o.toucher() != nil {
		t.Error("toucher() before open is not nil")
	}
}

func TestDBOpenerTouchSignalsAuthFailure(t *testing.T) {
	o := newDBOpener(nil, discardLog())
	o.store = &fakeToucherStore{err: redactErr(connectAuthErr("28P01", ""), "")}
	if err := o.toucher().TouchKeys(t.Context(), map[string]time.Time{"k1": reaperNow}); !errors.Is(err, errDBAuth) {
		t.Fatalf("TouchKeys err = %v, want errDBAuth", err)
	}
	select {
	case <-o.authFailed:
	default:
		t.Error("a touch refused for its credentials did not signal a reopen")
	}
}

func TestRecorderQuietOnRedactedCancellation(t *testing.T) {
	inner := &fakeToucherStore{err: redactErr(context.Canceled, "")}
	o := newDBOpener(nil, discardLog())
	o.store = redactingStore{dbStore: inner}
	log, buf := bufLog()
	r := lastused.New(o.toucher, log, lastused.Options{})
	r.Used("k1", reaperNow)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.Flush(ctx)
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("a flush cut short by shutdown logged a warning:\n%s", buf)
	}

	inner.err, inner.used = nil, nil
	r.Flush(t.Context())
	if !inner.used["k1"].Equal(reaperNow) {
		t.Errorf("store got %v after retry, want the requeued batch", inner.used)
	}
}
