// Package lastused batches the times virtual keys were last used, so the
// request path only touches memory and the database sees one write per
// interval.
package lastused

import (
	"context"
	"errors"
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
	if !r.merge(id, at) {
		r.dropped++
	}
}

// merge keeps the later of at and any pending time for id, reporting false
// when id is new and pending is full. r.mu must be held.
func (r *Recorder) merge(id string, at time.Time) bool {
	old, ok := r.pending[id]
	switch {
	case ok:
		if at.After(old) {
			r.pending[id] = at
		}
	case len(r.pending) < r.opts.MaxPending:
		r.pending[id] = at
	default:
		return false
	}
	return true
}

// requeueChunk bounds keys merged per hold of r.mu so Used is not stalled.
var requeueChunk = 1000

// finalFloor is the least time the post-drain flush gets once the shared
// shutdown deadline has passed, so uses made during a long drain still land.
const finalFloor = 2 * time.Second

// Flush writes the pending uses, waiting at most Timeout. A failed batch is
// put back for the next flush, as far as MaxPending allows.
func (r *Recorder) Flush(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	r.flush(ctx, false)
}

// flush writes the pending uses within ctx. A final flush has no next flush,
// so a failed batch is reported lost rather than put back.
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
		if final {
			r.log.Warn("key last-used updates lost at shutdown: database not open", "keys", len(batch), "dropped", dropped)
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
	err := t.TouchKeys(ctx, batch)
	switch {
	case err == nil:
	case final:
		r.log.Warn("key last-used updates lost at shutdown: final flush failed", "err", err, "keys", len(batch))
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		r.log.Debug("key last-used flush interrupted; retrying next flush", "keys", len(batch))
		r.requeue(batch)
	default:
		r.log.Warn("key last-used flush failed; retrying next flush", "err", err, "keys", len(batch))
		r.requeue(batch)
	}
}

// requeue merges a failed batch back into pending, keeping newer uses and
// the MaxPending cap.
func (r *Recorder) requeue(batch map[string]time.Time) {
	r.mu.Lock()
	if len(r.pending) == 0 {
		r.pending = batch
		r.mu.Unlock()
		return
	}
	n, lost := 0, 0
	for id, at := range batch {
		if !r.merge(id, at) {
			lost++
		}
		if n++; n%requeueChunk == 0 {
			r.mu.Unlock()
			r.mu.Lock()
		}
	}
	r.mu.Unlock()
	if lost > 0 {
		r.log.Warn("key last-used retries dropped: pending full of newer uses", "dropped", lost, "max_pending", r.opts.MaxPending)
	}
}

// Start flushes every Interval and once when ctx is done; the returned stop
// flushes once more, so uses up to shutdown are kept, and waits for it. Both
// shutdown flushes share one deadline, Timeout after ctx ends, except that the
// last gets at least finalFloor; so, if the Toucher returns when its context
// ends, stop returns by the later of that deadline and finalFloor after it is
// called. Work the Toucher leaves behind, such as connections still closing,
// is not waited for. The caller stops it before closing the store.
func (r *Recorder) Start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var deadline time.Time
	go func() {
		defer close(done)
		t := time.NewTicker(r.opts.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				deadline = time.Now().Add(r.opts.Timeout)
				// write uses from before shutdown now rather than after the drain
				fctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
				r.flush(fctx, false)
				cancel()
				return
			case <-t.C:
				if ctx.Err() != nil {
					// shutdown began; the flush on ctx.Done follows
					continue
				}
				r.Flush(ctx)
			}
		}
	}()
	return func() {
		cancel()
		<-done
		d := deadline
		if floor := time.Now().Add(min(finalFloor, r.opts.Timeout)); floor.After(d) {
			d = floor
		}
		// the parent context is cancelled by shutdown, but the last batch must still land
		fctx, cancelFlush := context.WithDeadline(context.WithoutCancel(ctx), d)
		defer cancelFlush()
		r.flush(fctx, true)
	}
}
