// Package lastused batches the times virtual keys were last used, so the
// request path only touches memory and the database sees one write per
// interval.
package lastused

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Defaults for Options.
const (
	DefaultInterval   = time.Minute
	DefaultTimeout    = 10 * time.Second
	DefaultMaxPending = 100_000
)

// Toucher stores last-use times by key id, ignoring times older than the
// stored one.
type Toucher interface {
	TouchKeys(ctx context.Context, used map[string]time.Time) error
}

// Options tune the Recorder. Zero fields take the defaults.
type Options struct {
	// Interval is the time between flushes.
	Interval time.Duration
	// Timeout bounds one flush.
	Timeout time.Duration
	// MaxPending bounds the keys held between flushes; uses of further keys
	// are dropped until the next flush.
	MaxPending int
}

// Recorder collects key uses in memory and flushes them to a Toucher. It is
// safe for concurrent use.
type Recorder struct {
	toucher func() Toucher
	log     *slog.Logger
	opts    Options

	mu      sync.Mutex
	pending map[string]time.Time
	dropped int
}

// New returns a Recorder flushing to the Toucher toucher returns, or skipping
// a flush while it returns nil.
func New(toucher func() Toucher, log *slog.Logger, opts Options) *Recorder {
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxPending <= 0 {
		opts.MaxPending = DefaultMaxPending
	}
	return &Recorder{toucher: toucher, log: log, opts: opts, pending: map[string]time.Time{}}
}

// Used notes that key id was used at at. It never blocks on the database.
func (r *Recorder) Used(id string, at time.Time) {
	if id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.merge(id, at)
}

// merge keeps the later of at and any pending time for id. r.mu must be held.
func (r *Recorder) merge(id string, at time.Time) {
	old, ok := r.pending[id]
	switch {
	case ok:
		if at.After(old) {
			r.pending[id] = at
		}
	case len(r.pending) < r.opts.MaxPending:
		r.pending[id] = at
	default:
		r.dropped++
	}
}

// requeueChunk bounds keys merged per hold of r.mu so Used is not stalled.
var requeueChunk = 1000

// Flush writes the pending uses. A failed batch is put back for the next
// flush, as far as MaxPending allows.
func (r *Recorder) Flush(ctx context.Context) {
	r.flush(ctx, false)
}

func (r *Recorder) flush(ctx context.Context, final bool) {
	// fetched before r.mu, which every authenticated request needs
	t := r.toucher()
	r.mu.Lock()
	batch, dropped := r.pending, r.dropped
	if len(batch) == 0 && dropped == 0 {
		r.mu.Unlock()
		return
	}
	if t == nil {
		r.mu.Unlock()
		if final && len(batch) > 0 {
			r.log.Warn("key last-used updates lost at shutdown: database not open", "keys", len(batch))
		} else {
			r.log.Debug("key last-used flush skipped: database not open", "pending", len(batch))
		}
		return
	}
	r.pending, r.dropped = map[string]time.Time{}, 0
	r.mu.Unlock()

	if dropped > 0 {
		r.log.Warn("key last-used updates dropped: too many keys between flushes", "dropped", dropped, "max_pending", r.opts.MaxPending)
	}
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	if err := t.TouchKeys(ctx, batch); err != nil {
		r.log.Warn("key last-used flush failed; retrying next flush", "err", err, "keys", len(batch))
		r.requeue(batch)
	}
}

// requeue merges a failed batch back into pending, keeping newer uses and
// the MaxPending cap.
func (r *Recorder) requeue(batch map[string]time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		r.pending = batch
		return
	}
	n := 0
	for id, at := range batch {
		r.merge(id, at)
		if n++; n%requeueChunk == 0 {
			r.mu.Unlock()
			r.mu.Lock()
		}
	}
}

// Start flushes every Interval and once when ctx is done; the returned stop
// flushes once more, so uses up to shutdown are kept, and waits for it. The
// caller stops it before closing the store.
func (r *Recorder) Start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(r.opts.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				// write uses from before shutdown now rather than after the drain
				r.Flush(context.WithoutCancel(ctx))
				return
			case <-t.C:
				r.Flush(ctx)
			}
		}
	}()
	return func() {
		cancel()
		<-done
		// the parent context is cancelled by shutdown, but the last batch must still land
		r.flush(context.WithoutCancel(ctx), true)
	}
}
