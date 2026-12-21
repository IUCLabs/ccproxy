package lastused

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var t0 = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

type fakeToucher struct {
	mu      sync.Mutex
	batches []map[string]time.Time
	err     error
	ctxErr  []error
	noDL    bool
}

func (f *fakeToucher) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, maps.Clone(used))
	f.ctxErr = append(f.ctxErr, ctx.Err())
	if _, ok := ctx.Deadline(); !ok {
		f.noDL = true
	}
	return f.err
}

func (f *fakeToucher) calls() []map[string]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.batches
}

func newRecorder(t *testing.T, f *fakeToucher, opts Options) (*Recorder, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return New(func() Toucher { return f }, log, opts), &buf
}

func TestFlushCoalescesToLatestUsePerKey(t *testing.T) {
	f := &fakeToucher{}
	r, _ := newRecorder(t, f, Options{})
	r.Used("a", t0.Add(2*time.Second))
	r.Used("a", t0)
	r.Used("b", t0.Add(time.Second))
	r.Used("", t0)
	r.Flush(t.Context())

	got := f.calls()
	if len(got) != 1 {
		t.Fatalf("TouchKeys calls = %d, want 1", len(got))
	}
	want := map[string]time.Time{"a": t0.Add(2 * time.Second), "b": t0.Add(time.Second)}
	if !maps.EqualFunc(got[0], want, time.Time.Equal) {
		t.Errorf("batch = %v, want %v", got[0], want)
	}
	if f.noDL {
		t.Error("flush ran without a deadline")
	}

	r.Flush(t.Context())
	if len(f.calls()) != 1 {
		t.Error("an empty flush called TouchKeys")
	}
}

func TestPendingIsBoundedAndDropsAreLogged(t *testing.T) {
	f := &fakeToucher{}
	r, buf := newRecorder(t, f, Options{MaxPending: 2})
	r.Used("a", t0)
	r.Used("b", t0)
	r.Used("c", t0)
	r.Used("a", t0.Add(time.Second))
	r.Flush(t.Context())

	got := f.calls()
	want := map[string]time.Time{"a": t0.Add(time.Second), "b": t0}
	if len(got) != 1 || !maps.EqualFunc(got[0], want, time.Time.Equal) {
		t.Fatalf("batches = %v, want %v: a known key still updates when full", got, want)
	}
	if !strings.Contains(buf.String(), "dropped=1") {
		t.Errorf("log = %q, want the drop count", buf.String())
	}

	buf.Reset()
	r.Used("c", t0)
	r.Flush(t.Context())
	if strings.Contains(buf.String(), "dropped") {
		t.Errorf("drop count not reset after a flush: %q", buf.String())
	}
}

func TestFailedFlushIsRetriedWithNewerUses(t *testing.T) {
	f := &fakeToucher{err: errors.New("connection refused")}
	r, buf := newRecorder(t, f, Options{})
	r.Used("a", t0)
	r.Used("b", t0)
	r.Flush(t.Context())
	if !strings.Contains(buf.String(), "connection refused") {
		t.Errorf("log = %q, want the flush error", buf.String())
	}

	r.Used("a", t0.Add(time.Minute))
	f.mu.Lock()
	f.err = nil
	f.mu.Unlock()
	r.Flush(t.Context())

	got := f.calls()
	want := map[string]time.Time{"a": t0.Add(time.Minute), "b": t0}
	if len(got) != 2 || !maps.EqualFunc(got[1], want, time.Time.Equal) {
		t.Fatalf("batches = %v, want retry %v", got, want)
	}
	r.Flush(t.Context())
	if len(f.calls()) != 2 {
		t.Error("a successful batch was flushed again")
	}
}

func TestRequeueAfterFailureStaysBounded(t *testing.T) {
	f := &fakeToucher{err: errors.New("down")}
	r, _ := newRecorder(t, f, Options{MaxPending: 2})
	r.Used("a", t0)
	r.Used("b", t0)
	r.Flush(t.Context())
	r.Used("c", t0)
	r.Flush(t.Context())

	r.mu.Lock()
	n := len(r.pending)
	r.mu.Unlock()
	if n > 2 {
		t.Errorf("pending = %d after failed flushes, want at most MaxPending", n)
	}
}

func TestFlushWaitsWhileDatabaseNotOpen(t *testing.T) {
	f := &fakeToucher{}
	var open bool
	r := New(func() Toucher {
		if !open {
			return nil
		}
		return f
	}, slog.New(slog.DiscardHandler), Options{})
	r.Used("a", t0)
	r.Flush(t.Context())
	if len(f.calls()) != 0 {
		t.Fatal("flushed before the database opened")
	}
	open = true
	r.Flush(t.Context())
	if got := f.calls(); len(got) != 1 || !got[0]["a"].Equal(t0) {
		t.Errorf("batches = %v, want the use held from before open", got)
	}
}

func TestStartFlushesEachIntervalAndOnStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeToucher{}
		r, _ := newRecorder(t, f, Options{Interval: time.Minute})
		ctx, cancel := context.WithCancel(t.Context())
		stop := r.Start(ctx)

		r.Used("a", t0)
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if n := len(f.calls()); n != 1 {
			t.Fatalf("flushes after one interval = %d, want 1", n)
		}

		r.Used("b", t0)
		// shutdown cancels the parent first; the last batch must still be written
		cancel()
		stop()
		got := f.calls()
		if len(got) != 2 || !got[1]["b"].Equal(t0) {
			t.Fatalf("batches = %v, want a final flush on stop", got)
		}
		if f.ctxErr[1] != nil {
			t.Errorf("final flush context err = %v, want live", f.ctxErr[1])
		}
	})
}
