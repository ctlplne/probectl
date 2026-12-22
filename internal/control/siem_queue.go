// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SIEMSink takes security events for the SIEM.
type SIEMSink interface {
	Enqueue(ctx context.Context, e siem.Event) error
}

const (
	siemQueuePage  = 500
	siemQueueRetry = 30 * time.Second
)

// SIEMQueue keeps each tenant's security events in Postgres until the SIEM has
// accepted them, so a stalled SIEM delays neither the bus lane that raised an
// event nor another tenant's events, and a restart loses none. Delivery is
// at-least-once: an event sent just before a crash is sent again.
type SIEMQueue struct {
	pool  *pgxpool.Pool
	fw    *siem.Forwarder
	limit int
	post  time.Duration
	log   *slog.Logger
	wake  chan string

	running atomic.Bool
	mu      sync.Mutex
	busy    map[string]bool // tenants a worker is on; true means "look again"
	waiting map[string]siemWaiting
}

type siemWaiting struct {
	events int64
	oldest time.Duration
}

// NewSIEMQueue builds the queue over the forwarder. limit is how many events
// one tenant may have waiting before new ones are held back.
func NewSIEMQueue(pool *pgxpool.Pool, fw *siem.Forwarder, limit int, log *slog.Logger) *SIEMQueue {
	if log == nil {
		log = slog.Default()
	}
	return &SIEMQueue{pool: pool, fw: fw, limit: max(limit, 1), post: siemPostTimeout, log: log,
		wake: make(chan string, 1024), busy: map[string]bool{}, waiting: map[string]siemWaiting{}}
}

// Enqueue stores the event and returns. When the tenant's queue is full it waits
// for room, and when the database cannot take the event it falls back to the
// forwarder's memory: an event is never dropped.
func (q *SIEMQueue) Enqueue(ctx context.Context, e siem.Event) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	digest := crypto.Hash(raw)
	tctx := tenancy.WithTenant(ctx, tenancy.ID(e.TenantID))
	for waited := false; ; waited = true {
		var room bool
		err := tenancy.InTenant(tctx, q.pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
			room, err = (store.SIEMQueue{}).Add(ctx, sc, digest, raw, q.limit)
			return err
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			q.log.Warn("siem: cannot store the event, keeping it in memory", "tenant_id", e.TenantID, "error", err)
			return q.fw.Enqueue(ctx, e)
		}
		select {
		case q.wake <- e.TenantID:
		default: // the poller's next round finds it
		}
		if room {
			return nil
		}
		if !waited {
			q.log.Warn("siem: the tenant's queue is full, waiting for room", "tenant_id", e.TenantID, "limit", q.limit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Run delivers events as they are queued, until ctx is canceled. A stalled
// tenant holds one worker at most.
func (q *SIEMQueue) Run(ctx context.Context) error {
	q.running.Store(true)
	defer q.running.Store(false)
	var wg sync.WaitGroup
	for range siemDrainWorkers {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case tenantID := <-q.wake:
					q.deliver(ctx, tenantID)
				}
			}
		})
	}
	wg.Wait()
	return ctx.Err()
}

// Running reports whether this process delivers queued events.
func (q *SIEMQueue) Running() bool { return q.running.Load() }

// deliver sends what is due for one tenant. It returns at once when a worker of
// this process is already on that tenant, which then looks again.
func (q *SIEMQueue) deliver(ctx context.Context, tenantID string) {
	q.mu.Lock()
	if _, on := q.busy[tenantID]; on {
		q.busy[tenantID] = true
		q.mu.Unlock()
		return
	}
	q.busy[tenantID] = false
	q.mu.Unlock()
	for {
		more, err := q.deliverPage(ctx, tenantID)
		if err != nil && ctx.Err() == nil {
			q.log.Warn("siem: the queue pauses for this tenant", "tenant_id", tenantID, "error", err)
		}
		q.mu.Lock()
		again := q.busy[tenantID]
		if ctx.Err() != nil || err != nil || !more && !again {
			delete(q.busy, tenantID)
			q.mu.Unlock()
			return
		}
		q.busy[tenantID] = false
		q.mu.Unlock()
	}
}

func (q *SIEMQueue) deliverPage(ctx context.Context, tenantID string) (more bool, err error) {
	inTenant := func(ctx context.Context, fn func(context.Context, tenancy.Scope) error) error {
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), q.pool, fn)
	}
	var page []store.QueuedSIEMEvent
	if err := inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) (err error) {
		page, err = (store.SIEMQueue{}).Claim(ctx, sc, siemQueuePage, siemClaimLease)
		return err
	}); err != nil || len(page) == 0 {
		return false, err
	}
	events, digests := make([]siem.Event, 0, len(page)), make([][]byte, 0, len(page))
	for _, row := range page {
		var e siem.Event
		if err := json.Unmarshal(row.Event, &e); err != nil {
			return false, err // we wrote it, so this is a bug: leave it for an operator
		}
		e.TenantID = tenantID // the row's tenant, never the stored text
		events, digests = append(events, e), append(digests, row.Digest)
	}
	// No transaction is open while the SIEM answers.
	postCtx, cancel := context.WithTimeout(ctx, q.post)
	defer cancel()
	sent := q.fw.DeliverBatch(postCtx, events)
	settle, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	err = inTenant(settle, func(ctx context.Context, sc tenancy.Scope) error {
		if sent != nil {
			return (store.SIEMQueue{}).Retry(ctx, sc, digests, siemQueueRetry)
		}
		return (store.SIEMQueue{}).Done(ctx, sc, digests)
	})
	if sent != nil {
		return false, sent
	}
	return len(page) == siemQueuePage, err
}

// sample records how much waits for one tenant, for the metrics.
func (q *SIEMQueue) sample(ctx context.Context, tenantID string) error {
	var now siemWaiting
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), q.pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
		now.events, now.oldest, err = (store.SIEMQueue{}).Waiting(ctx, sc)
		return err
	}); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if now.events == 0 {
		delete(q.waiting, tenantID)
	} else {
		q.waiting[tenantID] = now
	}
	return nil
}

// RegisterMetrics publishes the queue on /metrics, summed over tenants.
func (q *SIEMQueue) RegisterMetrics(m *metrics.Registry) {
	if m == nil {
		return
	}
	total := func() (events int64, oldest time.Duration) {
		q.mu.Lock()
		defer q.mu.Unlock()
		for _, w := range q.waiting {
			events, oldest = events+w.events, max(oldest, w.oldest)
		}
		return events, oldest
	}
	m.Gauge("probectl_siem_queue_events", "Security events waiting for the SIEM, summed across tenants.",
		func() float64 { n, _ := total(); return float64(n) })
	m.Gauge("probectl_siem_queue_oldest_seconds", "How long the oldest waiting security event has waited for the SIEM.",
		func() float64 { _, age := total(); return age.Seconds() })
}
