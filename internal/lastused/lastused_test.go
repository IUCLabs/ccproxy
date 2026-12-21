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
	onTouch func()
}

func (f *fakeToucher) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onTouch != nil {
		f.onTouch()
	}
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

func TestStartFlushesWhenContextEndsBeforeStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeToucher{}
		r, _ := newRecorder(t, f, Options{Interval: time.Hour})
		ctx, cancel := context.WithCancel(t.Context())
		stop := r.Start(ctx)

		r.Used("a", t0)
		// the signal context ends long before stop runs after the drain
		cancel()
		synctest.Wait()
		got := f.calls()
		if len(got) != 1 || !got[0]["a"].Equal(t0) {
			t.Fatalf("batches = %v, want a flush as soon as ctx ends", got)
		}
		if f.ctxErr[0] != nil || f.noDL {
			t.Errorf("flush on ctx end: err = %v, no deadline = %v; want live and bounded", f.ctxErr[0], f.noDL)
		}

		r.Used("b", t0)
		stop()
		got = f.calls()
		if len(got) != 2 || len(got[1]) != 1 || !got[1]["b"].Equal(t0) {
			t.Fatalf("batches = %v, want stop to flush only the use made during the drain", got)
		}
	})
}

func TestFinalFlushWarnsWhenDatabaseNotOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		r := New(func() Toucher { return nil }, log, Options{Interval: time.Hour})
		stop := r.Start(t.Context())

		r.Used("a", t0)
		r.Flush(t.Context())
		if strings.Contains(buf.String(), "level=WARN") {
			t.Errorf("log = %q, want a routine skip below Warn", buf.String())
		}
		stop()
		if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "keys=1") {
			t.Errorf("log = %q, want a Warn counting the uses lost at shutdown", buf.String())
		}
	})
}

func TestFailedBatchSwappedBackWhenNothingNewer(t *testing.T) {
	f := &fakeToucher{err: errors.New("down")}
	r, _ := newRecorder(t, f, Options{})
	r.Used("a", t0)
	r.Used("b", t0)
	r.Flush(t.Context())

	r.mu.Lock()
	defer r.mu.Unlock()
	want := map[string]time.Time{"a": t0, "b": t0}
	if !maps.EqualFunc(r.pending, want, time.Time.Equal) {
		t.Errorf("pending = %v, want the failed batch %v", r.pending, want)
	}
}

func TestRequeueMergesInChunksKeepingNewerAndCap(t *testing.T) {
	old := requeueChunk
	requeueChunk = 2
	t.Cleanup(func() { requeueChunk = old })

	f := &fakeToucher{err: errors.New("down")}
	r, buf := newRecorder(t, f, Options{MaxPending: 5})
	for _, id := range []string{"a", "b", "c", "d"} {
		r.Used(id, t0)
	}
	f.onTouch = func() {
		r.Used("a", t0.Add(time.Minute))
		r.Used("e", t0)
		r.Used("f", t0)
	}
	r.Flush(t.Context())

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) != 5 {
		t.Fatalf("pending = %v, want MaxPending 5 keys", r.pending)
	}
	if !r.pending["a"].Equal(t0.Add(time.Minute)) {
		t.Errorf("a = %v, want the newer use kept over the failed batch", r.pending["a"])
	}
	for _, id := range []string{"e", "f"} {
		if _, ok := r.pending[id]; !ok {
			t.Errorf("use of %s made during the failed flush lost", id)
		}
	}
	if r.dropped != 0 {
		t.Errorf("dropped = %d, want retries kept out of the between-flushes count", r.dropped)
	}
	if !strings.Contains(buf.String(), "retries dropped") || !strings.Contains(buf.String(), "dropped=1") {
		t.Errorf("log = %q, want the one retry over the cap reported as such", buf.String())
	}
}

// hungToucher blocks each TouchKeys until its context ends, like a database
// that stops answering.
type hungToucher struct {
	mu       sync.Mutex
	calls    int
	hangFrom int
}

func (h *hungToucher) TouchKeys(ctx context.Context, _ map[string]time.Time) error {
	h.mu.Lock()
	h.calls++
	n := h.calls
	h.mu.Unlock()
	if n < h.hangFrom {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestShutdownFlushesShareOneDeadline(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hangFrom int
		drain    time.Duration
		want     time.Duration // from the signal to stop returning
		lost     string
	}{
		{"final flush after a short drain ends at the signal deadline", 2, 3 * time.Second, 10 * time.Second, "keys=1"},
		{"hung signal flush leaves the final flush only the floor", 1, 3 * time.Second, 10*time.Second + finalFloor, "keys=2"},
		{"long drain gets the floor", 1, time.Minute, time.Minute + finalFloor, "keys=2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &hungToucher{hangFrom: tc.hangFrom}
				var buf bytes.Buffer
				log := slog.New(slog.NewTextHandler(&buf, nil))
				r := New(func() Toucher { return h }, log, Options{Interval: time.Hour, Timeout: 10 * time.Second})
				ctx, cancel := context.WithCancel(t.Context())
				stop := r.Start(ctx)
				r.Used("a", t0)

				start := time.Now()
				cancel()
				time.Sleep(tc.drain)
				r.Used("b", t0)
				stop()
				if got := time.Since(start); got != tc.want {
					t.Errorf("shutdown took %v after the signal, want %v", got, tc.want)
				}
				if h.calls != 2 {
					t.Errorf("TouchKeys calls = %d, want the signal and final flushes", h.calls)
				}
				if !strings.Contains(buf.String(), "lost at shutdown") || !strings.Contains(buf.String(), tc.lost) {
					t.Errorf("log = %q, want the unwritten uses reported lost with %s", buf.String(), tc.lost)
				}
			})
		})
	}
}

func TestFinalFlushFailureIsReportedLostNotRequeued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeToucher{err: errors.New("connection refused")}
		r, buf := newRecorder(t, f, Options{Interval: time.Hour})
		stop := r.Start(t.Context())

		r.Used("a", t0)
		stop()
		log := buf.String()
		if !strings.Contains(log, "lost at shutdown") || !strings.Contains(log, "connection refused") || !strings.Contains(log, "keys=1") {
			t.Errorf("log = %q, want a Warn with the error and key count", log)
		}
		if n := strings.Count(log, "retrying"); n != 1 || len(f.calls()) != 2 {
			t.Errorf("log = %q with %d TouchKeys calls, want only the signal flush to promise the final retry", log, len(f.calls()))
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.pending) != 0 {
			t.Errorf("pending = %v, want nothing requeued after the final flush", r.pending)
		}
	})
}

func TestFinalFlushWithoutDatabaseReportsDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		r := New(func() Toucher { return nil }, log, Options{Interval: time.Hour, MaxPending: 1})
		stop := r.Start(t.Context())

		r.Used("a", t0)
		r.Used("b", t0)
		stop()
		if !strings.Contains(buf.String(), "keys=1") || !strings.Contains(buf.String(), "dropped=1") {
			t.Errorf("log = %q, want the lost keys and the drop count", buf.String())
		}
	})
}

// gatedToucher blocks its first TouchKeys until release closes or, with
// onCtx, until its context ends; it records each call's context error on entry.
type gatedToucher struct {
	mu      sync.Mutex
	release chan struct{}
	onCtx   bool
	batches []map[string]time.Time
	entry   []error
}

func (g *gatedToucher) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	g.mu.Lock()
	first := len(g.entry) == 0
	g.entry = append(g.entry, ctx.Err())
	g.mu.Unlock()
	if first {
		if g.onCtx {
			<-ctx.Done()
			return ctx.Err()
		}
		<-g.release
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.batches = append(g.batches, maps.Clone(used))
	return nil
}

func TestPeriodicFlushCancelledByShutdownIsRetriedQuietly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gatedToucher{onCtx: true}
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		r := New(func() Toucher { return g }, log, Options{Interval: time.Minute})
		ctx, cancel := context.WithCancel(t.Context())
		stop := r.Start(ctx)

		r.Used("a", t0)
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(g.batches) != 1 || !g.batches[0]["a"].Equal(t0) {
			t.Fatalf("batches = %v, want the interrupted batch written by the signal flush", g.batches)
		}
		stop()
		if strings.Contains(buf.String(), "level=WARN") {
			t.Errorf("log = %q, want no warning for a flush cut short by shutdown", buf.String())
		}
		if !strings.Contains(buf.String(), "flush interrupted") {
			t.Errorf("log = %q, want the interruption logged at debug", buf.String())
		}
	})
}

func TestTickAfterShutdownSkipsPeriodicFlush(t *testing.T) {
	// the ticker and ctx.Done are both ready, so run enough times that select
	// picks the tick
	for range 32 {
		synctest.Test(t, func(t *testing.T) {
			g := &gatedToucher{release: make(chan struct{})}
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, nil))
			r := New(func() Toucher { return g }, log, Options{Interval: time.Minute})
			ctx, cancel := context.WithCancel(t.Context())
			stop := r.Start(ctx)

			r.Used("a", t0)
			time.Sleep(time.Minute + time.Second)
			synctest.Wait()
			r.Used("b", t0)
			cancel()
			time.Sleep(time.Minute)
			close(g.release)
			synctest.Wait()
			stop()
			for i, err := range g.entry[1:] {
				if err != nil {
					t.Fatalf("flush %d began with context err %v, want no flush on the cancelled context", i+1, err)
				}
			}
			if len(g.batches) != 2 || !g.batches[1]["b"].Equal(t0) {
				t.Fatalf("batches = %v, want the signal flush to write b", g.batches)
			}
			if buf.Len() != 0 {
				t.Errorf("log = %q, want nothing logged", buf.String())
			}
		})
	}
}
