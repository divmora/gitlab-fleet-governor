package webhook

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// RunFunc reconciles one GitLab instance ("" for a single-instance policy).
// scope is nil when a burst grew past the dispatcher's MaxScope and the
// whole fleet should be reconciled instead.
type RunFunc func(ctx context.Context, instance string, scope *config.TargetScope) error

// DispatcherOptions tunes how events are batched into runs.
type DispatcherOptions struct {
	// Debounce is how long the dispatcher waits for more events after the
	// latest one before starting a run (default 5s).
	Debounce time.Duration
	// MaxDelay caps how long the first event of a batch waits, so a steady
	// stream of events still produces runs (default 60s).
	MaxDelay time.Duration
	// MaxScope is the number of distinct projects and groups a batch may
	// name before it becomes one full-fleet run (default 500).
	MaxScope int
	// RunTimeout bounds each run (default 30m).
	RunTimeout time.Duration
}

func (o *DispatcherOptions) setDefaults() {
	if o.Debounce <= 0 {
		o.Debounce = 5 * time.Second
	}
	if o.MaxDelay <= 0 {
		o.MaxDelay = time.Minute
	}
	if o.MaxDelay < o.Debounce {
		o.MaxDelay = o.Debounce
	}
	if o.MaxScope <= 0 {
		o.MaxScope = 500
	}
	if o.RunTimeout <= 0 {
		o.RunTimeout = 30 * time.Minute
	}
}

// Dispatcher batches events per GitLab instance and runs at most one
// reconciliation per instance at a time. Events that arrive while a run is
// in progress go into the next batch, so a burst of events costs one or two
// runs rather than one per event.
type Dispatcher struct {
	run     RunFunc
	opts    DispatcherOptions
	metrics *Metrics

	mu      sync.Mutex
	ctx     context.Context
	wg      sync.WaitGroup
	workers map[string]*instanceWorker
}

type instanceWorker struct {
	name   string
	wake   chan struct{}
	batch  *scopeSet
	full   bool
	first  time.Time
	latest time.Time
}

// NewDispatcher returns a Dispatcher whose workers stop when ctx is done.
func NewDispatcher(ctx context.Context, run RunFunc, opts DispatcherOptions, m *Metrics) *Dispatcher {
	opts.setDefaults()
	return &Dispatcher{run: run, opts: opts, metrics: m, ctx: ctx, workers: map[string]*instanceWorker{}}
}

// Enqueue adds an event's scope to the instance's next batch.
func (d *Dispatcher) Enqueue(instance string, scope *config.TargetScope) {
	now := time.Now()
	d.mu.Lock()
	w, ok := d.workers[instance]
	if !ok {
		w = &instanceWorker{name: instance, wake: make(chan struct{}, 1)}
		d.workers[instance] = w
		d.wg.Add(1)
		go d.loop(w)
	}
	if w.batch == nil {
		w.batch = newScopeSet()
		w.first = now
	}
	w.batch.add(scope)
	w.latest = now
	if !w.full && w.batch.size() > d.opts.MaxScope {
		w.full = true
		slog.Warn("Webhook burst exceeds max scope; the next run reconciles the whole fleet",
			"instance", instance, "max_scope", d.opts.MaxScope)
	}
	d.metrics.setPending(instance, w.batch.size())
	d.mu.Unlock()

	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Wait blocks until every worker has stopped (after ctx is done).
func (d *Dispatcher) Wait() { d.wg.Wait() }

func (d *Dispatcher) loop(w *instanceWorker) {
	defer d.wg.Done()
	for {
		// Wait for the batch to settle: Debounce after the latest event,
		// but no longer than MaxDelay after the first.
		d.mu.Lock()
		pending := w.batch != nil
		var wait time.Duration
		if pending {
			due := w.latest.Add(d.opts.Debounce)
			if limit := w.first.Add(d.opts.MaxDelay); limit.Before(due) {
				due = limit
			}
			wait = time.Until(due)
		}
		d.mu.Unlock()

		if !pending {
			select {
			case <-d.ctx.Done():
				return
			case <-w.wake:
				continue
			}
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-d.ctx.Done():
				t.Stop()
				d.dropPending(w)
				return
			case <-w.wake:
				t.Stop()
				continue
			case <-t.C:
				continue
			}
		}

		d.mu.Lock()
		batch, full := w.batch, w.full
		w.batch, w.full = nil, false
		d.metrics.setPending(w.name, 0)
		d.mu.Unlock()

		var scope *config.TargetScope
		if !full {
			scope = batch.scope()
		}
		d.execute(w.name, scope, batch.events)
	}
}

func (d *Dispatcher) execute(instance string, scope *config.TargetScope, events int) {
	ctx, cancel := context.WithTimeout(d.ctx, d.opts.RunTimeout)
	defer cancel()

	reason := "full fleet (burst)"
	if scope != nil {
		reason = scope.Reason
	}
	slog.Info("Starting event-driven reconciliation", "instance", instance, "events", events, "reason", reason)
	start := time.Now()
	err := d.run(ctx, instance, scope)
	d.metrics.observeRun(instance, err, time.Since(start))
	if err != nil {
		slog.Error("Event-driven reconciliation failed", "instance", instance, "reason", reason, "error", err)
		return
	}
	slog.Info("Event-driven reconciliation finished", "instance", instance, "duration", time.Since(start).Round(time.Millisecond))
}

func (d *Dispatcher) dropPending(w *instanceWorker) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.batch != nil {
		slog.Warn("Shutting down with queued webhook events; the next scheduled run covers them",
			"instance", w.name, "events", w.batch.events)
		w.batch = nil
	}
}
