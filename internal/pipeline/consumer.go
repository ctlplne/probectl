// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/fairness"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/usage"
)

// DefaultGroup is the consumer-group name for the control-plane result pipeline.
const DefaultGroup = "probectl-control"

const (
	defaultWriteWorkers        = 4
	defaultWriteQueuePerWorker = 16
)

// permanentWrite reports whether a store-write error is one the upstream will
// never accept on retry (a 4xx remote-write reject — out-of-order/too-old
// sample). The result, device, and flow retry loops all short-circuit on it
// and dead-letter immediately rather than burning the backoff budget on a
// write that cannot succeed (CORRECT-003).
func permanentWrite(err error) bool { return errors.Is(err, tsdb.ErrPermanentReject) }

// Consumer drains result messages from the bus and writes them to the TSDB.
type Consumer struct {
	bus        bus.Bus
	tsdb       tsdb.Writer
	group      string
	log        *slog.Logger
	namespaces []string          // siloed bus lanes (S-T2), known at startup
	nsTenants  map[string]string // namespace -> tenant id (lane authority, TENANT-101)
	binding    TenantBinding     // registry-backed verification; nil = unit tests
	strictLane bool              // WIRE-001: refuse the shared pooled lane for agent-published planes
	gate       *fairness.Gate    // per-tenant ingest bounds (S-T7); nil = unbounded

	rejectedTenant atomic.Uint64 // results dropped by tenant verification

	// Store-write resilience (U-019): bounded retry with jittered backoff,
	// then the dead-letter topic — telemetry loss is never silent.
	maxRetries int
	retryBase  time.Duration
	sleep      func(context.Context, time.Duration) // injectable for tests

	retried      atomic.Uint64 // write attempts beyond the first
	deadLettered atomic.Uint64 // records routed to the replayable DLQ after exhaustion
	// terminallyRejected counts records the store PERMANENTLY rejected
	// (tsdb.ErrPermanentReject — a 4xx remote-write: out-of-order/too-old/
	// malformed sample it will NEVER accept). These are terminal: dropped with a
	// metric+log, NOT re-queued to the replayable DLQ, because re-ingesting them
	// only earns the same rejection — which is how dead-letter replay looped
	// forever (RTO-17). Counted ONCE per record.
	terminallyRejected atomic.Uint64
	dropped            atomic.Uint64 // records lost entirely (DLQ publish ALSO failed)
	ledger             *integrityLedger

	// Write-stage decoupling (SCALE-001): decode/verify enqueue onto a
	// BOUNDED channel drained by writeWorkers goroutines doing the remote
	// write (+ retry/DLQ). Enqueue blocks when full — backpressure reaches
	// the bus consumer instead of an unbounded buffer. nil = synchronous
	// (unit tests calling handleLane directly keep the old behavior).
	writeCh                    chan writeItem
	writeWorkers               int
	writeQueueDepth            int
	writeQueueSaturated        atomic.Uint64
	writeQueueSaturationMetric *metrics.Counter
	terminallyRejectedMetric   *metrics.Counter // RTO-17: permanent-reject terminal drops

	// writeStagePanic counts panics recovered in the write-stage worker
	// goroutines (ING-40). The write stage drains writeCh on goroutines the
	// pipeline spawns itself, OUTSIDE any bus Subscribe handler, so a panic there
	// has no recover above it and crashes the whole process; recovering it fails
	// the record (redelivered) and keeps the worker — and the process — alive.
	writeStagePanic       atomic.Uint64
	writeStagePanicMetric *metrics.Counter

	// card caps per-agent/per-tenant series identities (U-017); always set.
	card *CardinalityLimiter
}

// ConsumerStats are the consumer's loss-accounting counters (U-019).
type ConsumerStats struct {
	Retried             uint64
	DeadLettered        uint64
	TerminallyRejected  uint64 // permanent (4xx) store rejects dropped terminally (RTO-17)
	Dropped             uint64
	WriteQueueSaturated uint64
	WriteStagePanics    uint64 // panics recovered in the write-stage workers (ING-40 — record failed, process preserved)
}

// Stats reports the cumulative retry/DLQ counters.
func (c *Consumer) Stats() ConsumerStats {
	return ConsumerStats{
		Retried:             c.retried.Load(),
		DeadLettered:        c.deadLettered.Load(),
		TerminallyRejected:  c.terminallyRejected.Load(),
		Dropped:             c.dropped.Load(),
		WriteQueueSaturated: c.writeQueueSaturated.Load(),
		WriteStagePanics:    c.writeStagePanic.Load(),
	}
}

// WriteStageConfig is the resolved worker/queue shape for the result write
// stage. QueueDepth is the bounded channel capacity; when unset it preserves
// the legacy workers*16 default.
type WriteStageConfig struct {
	Workers    int
	QueueDepth int
}

// WriteStageConfig returns the resolved write-stage worker and queue settings.
func (c *Consumer) WriteStageConfig() WriteStageConfig {
	workers := c.writeWorkers
	if workers <= 0 {
		workers = defaultWriteWorkers
	}
	queueDepth := c.writeQueueDepth
	if queueDepth <= 0 {
		queueDepth = workers * defaultWriteQueuePerWorker
	}
	if queueDepth < 1 {
		queueDepth = defaultWriteQueuePerWorker
	}
	return WriteStageConfig{Workers: workers, QueueDepth: queueDepth}
}

// WriteChDepth reports the current depth of the bounded write-stage queue
// (CORRECT-001 observability — how close the write stage is to backpressure).
// 0 when the decoupled stage is not running.
func (c *Consumer) WriteChDepth() int {
	if ch := c.writeCh; ch != nil {
		return len(ch)
	}
	return 0
}

// WriteChCapacity reports the currently running queue capacity, or the
// configured capacity when the consumer is not running yet.
func (c *Consumer) WriteChCapacity() int {
	if ch := c.writeCh; ch != nil {
		return cap(ch)
	}
	return c.WriteStageConfig().QueueDepth
}

// NewConsumer builds the result-pipeline consumer.
func NewConsumer(b bus.Bus, w tsdb.Writer, group string, log *slog.Logger) *Consumer {
	if group == "" {
		group = DefaultGroup
	}
	return &Consumer{
		bus: b, tsdb: w, group: group, log: log,
		maxRetries: 3,
		retryBase:  50 * time.Millisecond,
		sleep:      sleepCtx,
		card:       NewCardinalityLimiter(0, 0),
		ledger:     newIntegrityLedger("results"),
	}
}

// WithCardinalityCaps overrides the per-agent / per-tenant series caps
// (U-017); non-positive values keep the defaults.
func (c *Consumer) WithCardinalityCaps(perAgent, perTenant int) *Consumer {
	c.card = NewCardinalityLimiter(perAgent, perTenant)
	return c
}

// CardinalityStats exposes the series-cap rejection counters.
func (c *Consumer) CardinalityStats() CardinalityStats { return c.card.Stats() }

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// WithNamespaces adds siloed tenants' namespaced result lanes (S-T2). The
// control-plane lane supervisor rebuilds this consumer when the registry's
// namespace set changes, so a tenant siloed after boot is picked up without a
// process restart while the shared lane remains subscribed for pooled tenants.
func (c *Consumer) WithNamespaces(ns []string) *Consumer {
	c.namespaces = append(c.namespaces, ns...)
	return c
}

// WithNamespaceTenants supplies the namespace -> tenant map so namespaced
// lanes can be the AUTHORITATIVE tenant source for their records (TENANT-101).
func (c *Consumer) WithNamespaceTenants(m map[string]string) *Consumer {
	c.nsTenants = m
	return c
}

// WithTenantBinding installs registry-backed verification of agent-published
// results (the endpoint lanes) — the payload tenant is never authoritative
// (TENANT-101). It is REQUIRED before Run will open a verifying lane: see
// Run's fail-closed check.
func (c *Consumer) WithTenantBinding(b TenantBinding) *Consumer {
	c.binding = b
	return c
}

// WithStrictTenantLanes enables WIRE-001 strict-lane mode: agent-published
// planes are refused on the shared pooled lane and must arrive on a
// tenant-namespaced lane (broker-ACL isolated, forgery-proof). Defaults off so
// single-tenant/pooled deployments are unchanged; the control plane turns it on
// in the multi-tenant/regulated profile.
func (c *Consumer) WithStrictTenantLanes(strict bool) *Consumer {
	c.strictLane = strict
	return c
}

// IntegrityStats returns the aggregate receipt ledger for this consumer.
func (c *Consumer) IntegrityStats() IntegrityStats { return c.ledger.stats() }

// WithMetrics exports the aggregate receipt ledger and write-stage queue
// pressure at /metrics. Metrics are process-level only; no tenant labels appear
// here, preserving the tenant boundary on the self-observability surface.
func (c *Consumer) WithMetrics(reg *metrics.Registry) *Consumer {
	c.ledger.withMetrics(reg)
	c.writeQueueSaturationMetric = reg.Counter("probectl_pipeline_results_write_queue_saturated_total",
		"Times the result write-stage queue was observed full before enqueue; backpressure was applied to the bus consumer.")
	c.terminallyRejectedMetric = reg.Counter("probectl_pipeline_results_terminally_rejected_total",
		"Results the store permanently rejected (4xx remote-write: out-of-order/too-old/malformed) and dropped terminally — counted once per record, never re-queued to the replayable dead-letter topic (RTO-17).")
	c.writeStagePanicMetric = reg.Counter("probectl_pipeline_results_write_stage_panics_total",
		"Panics recovered in the result write-stage workers; the record was failed (offset left uncommitted → redelivered) and the process preserved rather than crashed (ING-40).")
	reg.Gauge("probectl_pipeline_results_write_queue_depth",
		"Current result write-stage queued records waiting for TSDB writes.", func() float64 {
			return float64(c.WriteChDepth())
		})
	reg.Gauge("probectl_pipeline_results_write_queue_capacity",
		"Configured result write-stage queue capacity.", func() float64 {
			return float64(c.WriteChCapacity())
		})
	return c
}

// resultTopics are the bus topics carrying resultv1.Result that the pipeline
// drains into the TSDB. Network-plane probe results (S6), endpoint/DEM results
// (S37) and real-user page views (S47b) share the canonical result schema, so
// one handler serves all three. Each topic gets its own consumer group so
// their offsets are independent. Siloed namespaces (S-T2) add one lane per
// (namespace × topic), each with its own group.
func (c *Consumer) resultTopics() []topicGroup {
	base := []topicGroup{
		// network results are published by the CONTROL PLANE after the mTLS
		// identity re-stamp (agenttransport.ingest) — the publisher is trusted.
		{topic: bus.NetworkResultsTopic, group: c.group},
		// endpoint results are published DIRECTLY by endpoint agents — the
		// payload tenant must be verified against the registry (TENANT-101).
		{topic: bus.EndpointResultsTopic, group: c.group + "-endpoint", verify: true},
		// RUM is published by the control plane's beacon ingest (server-side
		// tenant from the app key); records carry no agent id.
		{topic: bus.RUMEventsTopic, group: c.group + "-rum"},
	}
	out := base
	for _, ns := range c.namespaces {
		if !bus.ValidNamespace(ns) || ns == "" {
			continue
		}
		laneTenant := ""
		if c.nsTenants != nil {
			laneTenant = c.nsTenants[ns]
		}
		for _, b := range base {
			t, err := bus.TopicFor(ns, b.topic)
			if err != nil {
				continue // unreachable: ValidNamespace guarded above
			}
			out = append(out, topicGroup{
				topic:      t,
				group:      b.group + "-" + ns,
				verify:     b.verify,
				laneTenant: laneTenant, // the lane is authoritative (TENANT-101)
			})
		}
	}
	return out
}

type topicGroup struct {
	topic, group string
	verify       bool   // registry-verify the payload (agent-published lanes)
	laneTenant   string // non-empty: namespaced lane bound to one tenant
}

// Run subscribes to every result topic and writes each result to the TSDB until
// ctx is canceled. It blocks. The subscriptions run concurrently; a fatal error
// on any one cancels the rest and is returned.
func (c *Consumer) Run(ctx context.Context) error {
	subs := c.resultTopics()
	// Fail closed on the ONE guarantee the endpoint/DEM trust tier rests on
	// (threat model B9, S-3ae8162b). The endpoint agent asserts its tenant from
	// local YAML with no certificate, so its lane is a VERIFYING lane — and a
	// verifying lane with no binding verifies nothing. That used to be a
	// convention ("production remembers to wire it"); a consumer that skipped
	// WithTenantBinding still subscribed and still stored whatever tenant the
	// payload claimed. Refusing to start is the difference between a declared
	// trust tier and an accidental one.
	if c.binding == nil {
		for _, s := range subs {
			if s.verify {
				return fmt.Errorf("pipeline: refusing to consume %s without a tenant binding: "+
					"the lane verifies agent-published results against the registry, and without a "+
					"binding the payload's tenant claim would be authoritative (TENANT-101, fail closed)", s.topic)
			}
		}
	}
	topics := make([]string, len(subs))
	for i, s := range subs {
		topics[i] = s.topic
	}
	c.log.Info("result pipeline consumer starting", "topics", topics, "group", c.group)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// SCALE-001: the write stage. Decode/verify (the subscription handlers)
	// and the remote write run in separate stages joined by a bounded queue.
	writeCfg := c.WriteStageConfig()
	workers := writeCfg.Workers
	c.writeCh = make(chan writeItem, writeCfg.QueueDepth)
	var writeWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		writeWG.Add(1)
		go func() {
			defer writeWG.Done()
			for it := range c.writeCh {
				// CORRECT-001: report durability back. ING-40: recover a panic in
				// the write path so a buggy/poison record fails THIS record instead
				// of crashing the worker goroutine (and the whole process) — the
				// handler blocked on <-it.done would otherwise also hang forever.
				it.done <- c.writeOneRecovered(ctx, it)
			}
		}()
	}
	defer func() {
		close(c.writeCh)
		writeWG.Wait()
		c.writeCh = nil
	}()

	var wg sync.WaitGroup
	errs := make(chan error, len(subs))
	for _, s := range subs {
		wg.Add(1)
		go func(s topicGroup) {
			defer wg.Done()
			h := func(hctx context.Context, msg bus.Message) error { return c.handleLane(hctx, msg, s) }
			if err := c.bus.Subscribe(ctx, s.topic, s.group, h); err != nil && ctx.Err() == nil {
				c.log.Error("result subscription failed", "topic", s.topic, "error", err.Error())
				errs <- err
				cancel() // one topic's fatal error stops the others
			}
		}(s)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err // a clean ctx cancel pushes nothing → returns nil
		}
	}
	return nil
}

// WithFairness bounds per-tenant admission (S-T7): over-rate tenants are
// shed with accounting BEFORE the expensive section, so one tenant's burst
// cannot stall the shared pipeline. Wrapping the consumer makes the bound
// identical under Kafka and the lightweight bus modes.
func (c *Consumer) WithFairness(g *fairness.Gate) *Consumer {
	c.gate = g
	return c
}

// writeItem carries one decoded record's series to the write stage, plus the
// ORIGINAL message + decoded result for the DLQ path.
type writeItem struct {
	series []tsdb.Series
	msg    bus.Message
	r      *resultv1.Result
	// sourceTopic is the LANE the record arrived on. The DLQ path derives the
	// lane's OWN dead-letter topic from it (S-f02d4e59), so a parked record
	// keeps its originally-bound lane authority and replay re-enters the lane
	// that will re-apply that authority.
	sourceTopic string
	bytes       int        // ingest bytes to meter once the write is durable (CORRECT-005)
	done        chan error // CORRECT-001: write-stage signals durability back to the handler
}

// writeOneRecovered wraps writeOne with panic recovery for the write-stage
// worker goroutines (ING-40). Those workers drain writeCh OUTSIDE any bus
// Subscribe handler, so the bus-layer handler recover cannot catch a panic here:
// it would crash the worker goroutine and the whole process, and the handler
// blocked on <-it.done would hang. A recovered panic is converted into a write
// error — the record is treated exactly as a failed write (offset left
// uncommitted → redelivered; a permanently-panicking record is bounded by the
// bus's own redelivery cap), the worker survives to drain the next record, and
// the panic is counted (writeStagePanic / the metric) and logged WITHOUT the
// payload (docs/guardrails.md G7-6) so the failure is observable, never silent.
func (c *Consumer) writeOneRecovered(ctx context.Context, it writeItem) (err error) {
	defer func() {
		if r := recover(); r != nil {
			c.writeStagePanic.Add(1)
			if c.writeStagePanicMetric != nil {
				c.writeStagePanicMetric.Inc()
			}
			c.log.Error("result write stage recovered a panic — record failed, process preserved (ING-40)",
				"lane", it.sourceTopic, "panic", fmt.Sprint(r))
			err = fmt.Errorf("pipeline: write-stage panic: %v", r)
		}
	}()
	return c.writeOne(ctx, it)
}

// writeOne is the write stage's per-record body: store (with retry), then either
// meter on durability or dead-letter. It returns nil when the record is safely
// handled — durably stored OR dead-lettered (replayable, so the offset may
// advance) — and a non-nil error when the store is exhausted AND the DLQ
// publish could not be confirmed. The handler propagates that error so the bus
// leaves the offset UNCOMMITTED and redelivers the record (CORRECT-001).
func (c *Consumer) writeOne(ctx context.Context, it writeItem) error {
	if err := c.writeWithRetry(ctx, it.series); err != nil {
		// CORRECT-011: a context-cancellation error is an UNKNOWN outcome, not a
		// confirmed failure — the underlying batched write may have ALREADY landed
		// (BatchingWriter flushes under its own context, so one caller's cancel
		// does not abort the in-flight write). Dead-lettering here would risk a
		// double: the row both stored AND in the DLQ. Instead leave the offset
		// UNCOMMITTED and let redelivery + the row stores' idempotency/dedup
		// (CORRECT-002/003/004) settle it on replay. Never meter (unknown).
		if unknownWriteOutcome(ctx, err) {
			return err
		}
		// RTO-17: a PERMANENT reject (tsdb.ErrPermanentReject — a 4xx remote-write:
		// out-of-order/too-old/malformed sample) is TERMINAL. The store will never
		// accept it, so it must NOT land on the replayable DLQ: re-ingesting it
		// earns the identical rejection, which re-queues it, which replay drains
		// again — an unterminating loop that amplified the DLQ ~170x. Route it
		// terminally (counted ONCE, logged, dropped) so replay drains monotonically
		// and terminates. Only a TRANSIENT failure (store outage) is replayable.
		if permanentWrite(err) {
			c.terminalReject(it, err)
			return nil // terminally handled: safe to commit, never replayed
		}
		if routeErr := c.deadLetter(ctx, it, err); routeErr != nil {
			return routeErr // source offset remains uncommitted for redelivery
		}
		return nil // dead-lettered: replayable, safe to commit
	}
	if err := c.meterStored(ctx, it.r, it.bytes, it.msg); err != nil {
		return bus.RetryableDelivery(err) // source offset stays uncommitted, including past NATS poison limits
	}
	c.ledger.addStored(1)
	return nil
}

// WithWriteWorkers sets the write-stage parallelism (default 4 in Run).
func (c *Consumer) WithWriteWorkers(n int) *Consumer {
	if n > 0 {
		c.writeWorkers = n
	}
	return c
}

// WithWriteQueueDepth sets the bounded write-stage queue depth. Non-positive
// values keep the default workers*16 capacity.
func (c *Consumer) WithWriteQueueDepth(n int) *Consumer {
	if n > 0 {
		c.writeQueueDepth = n
	}
	return c
}

// handle decodes one result and writes its series. Malformed messages are
// dropped (they can never succeed); transient store-write failures are
// retried with jittered backoff and, after exhaustion, dead-lettered with
// the ORIGINAL bytes (U-019) — never silently lost.
func (c *Consumer) handle(ctx context.Context, msg bus.Message) error {
	return c.handleLane(ctx, msg, topicGroup{topic: bus.NetworkResultsTopic})
}

// handleLane is handle with the lane's tenant-authority context (TENANT-101):
// agent-published lanes (endpoint) verify the payload (tenant, agent) against
// the registry; namespaced lanes overwrite the tenant with the lane's.
func (c *Consumer) handleLane(ctx context.Context, msg bus.Message, lane topicGroup) error {
	c.ledger.addReceived(1)
	if refuse, held := refuseSharedOrQuarantined(ctx, c.log, lane.group, msg, lane.laneTenant); held != nil {
		return held
	} else if refuse {
		c.rejectedTenant.Add(1)
		c.ledger.addTenantRejected(1)
		return nil
	}
	// Fairness pre-admission (S-49d7cf45): shed on the CHEAPEST identity we
	// have — the lane tenant, else the bus key — BEFORE unmarshal and before
	// any registry verification lookup. Admission after decode still bounded
	// the store, but a flooding tenant bought CPU and verification-cache
	// pressure from every other tenant on the way there. The BYTES meter is
	// charged here because the size is known without decoding; the RESULTS
	// meter stays after decode, where the record is real and metering is
	// accurate.
	if !c.preAdmit(ctx, msg, lane) {
		return nil
	}
	var r resultv1.Result
	if err := proto.Unmarshal(msg.Value, &r); err != nil {
		c.ledger.addMalformed(1)
		c.log.Error("dropping malformed result", "error", err.Error())
		return nil
	}
	if lane.verify || lane.laneTenant != "" {
		binding := c.binding
		if !lane.verify {
			binding = nil // control-published lane: re-stamp only, no agent check
		}
		tenant, overwritten, verr := VerifyBatchTenantStrict(ctx, binding, lane.laneTenant, c.strictLane,
			[]Identity{{Tenant: r.GetTenantId(), Agent: r.GetAgentId(), Version: r.GetAgentVersion()}})
		if verr != nil {
			c.rejectedTenant.Add(1)
			c.ledger.addTenantRejected(1)
			noteTenantRejection()
			c.log.Error("REJECTED result: tenant verification failed (TENANT-101, fail closed)",
				"claimed_tenant", r.GetTenantId(), "agent_id", r.GetAgentId(),
				"lane_tenant", lane.laneTenant, "topic", lane.topic,
				"rejected_total", c.rejectedTenant.Load(), "error", verr.Error())
			return nil
		}
		if overwritten {
			c.log.Warn("result tenant overwritten by lane (payload disagreed)",
				"claimed_tenant", r.GetTenantId(), "lane_tenant", tenant, "topic", lane.topic)
		}
		r.TenantId = tenant
	} else {
		// ING-03 (docs/guardrails.md G7-1, fail closed): the pooled, shared lane
		// (network results, RUM). The control plane re-stamps the certificate /
		// app-key tenant and sets the bus KEY to it before publishing
		// (agenttransport.publishResult, serveRuntime.publishRUMEvent), so on
		// the trusted path the key and the payload carry the same tenant. But on
		// a shared Kafka/NATS deployment any bus-credential holder can also write
		// these topics, so the record's own tenant_id is untrusted. Bind the
		// record to the KEY tenant — the authenticated producer identity, which
		// per-principal broker ACLs must scope to one tenant — and reject a
		// record whose payload tenant disagrees, so a credential for tenant A
		// can never store a record under tenant B. The rejection is counted on
		// probectl_pipeline_tenant_rejected_total, like every other lane.
		// Use the hardened bus.TenantFromKey, which strips only the exact
		// |b[a-p] bucket suffix: a malformed suffix stays part of the key so the
		// comparison rejects it rather than silently stripping at the first '|'.
		keyTenant := bus.TenantFromKey(msg.Key)
		if keyTenant == "" || r.GetTenantId() != keyTenant {
			c.rejectedTenant.Add(1)
			c.ledger.addTenantRejected(1)
			noteTenantRejection()
			c.log.Error("REJECTED result: payload tenant disagrees with the bus key on a pooled lane (ING-03, fail closed)",
				"claimed_tenant", r.GetTenantId(), "key_tenant", keyTenant, "topic", lane.topic,
				"rejected_total", c.rejectedTenant.Load())
			return nil
		}
		r.TenantId = keyTenant
	}
	// Fairness (S-T7): per-tenant ingest bounds. Shed work is counted on the
	// gate (surfaced via /v1/fairness, the provider console, and TSDB series)
	// — never silent, never another tenant's problem. Shed messages are not
	// metered: billing reflects stored work.
	// The bytes meter was charged pre-decode against the lane/key identity;
	// the results meter is charged here against the VERIFIED tenant, so
	// metering follows the record that actually exists.
	if c.gate != nil && !c.gate.AdmitN(ctx, r.GetTenantId(), fairness.MeterResults, 1) {
		c.ledger.addFairnessShed(1)
		c.log.Debug("result shed by fairness bounds", "tenant_id", r.GetTenantId())
		return nil
	}
	// Cardinality caps (U-017): NEW series identities past the per-agent /
	// per-tenant caps are rejected per-series and counted; known identities
	// keep flowing, other tenants are untouched.
	series, cardStats := c.card.FilterDetailed(r.GetTenantId(), r.GetAgentId(), ResultToSeries(&r))
	if cardStats.LabelTruncated > 0 {
		c.ledger.addLabelTruncated(uint64(cardStats.LabelTruncated))
		c.log.Warn("series label value normalized by cardinality cap",
			"tenant_id", r.GetTenantId(), "agent_id", r.GetAgentId(),
			"normalized", cardStats.LabelTruncated, "normalized_total", c.card.Stats().LabelTruncated)
	}
	if cardStats.Dropped > 0 {
		c.ledger.addCardinalityDropped(uint64(cardStats.Dropped))
		c.log.Warn("series rejected by cardinality cap",
			"tenant_id", r.GetTenantId(), "agent_id", r.GetAgentId(),
			"rejected", cardStats.Dropped, "rejected_total", c.card.Stats().Dropped)
	}
	// CORRECT-005: a fully cardinality-dropped result stores nothing — it must
	// NOT be metered (the comment promised stored-only billing, but metering
	// fired here before the filter + write). Metering now happens ONLY after a
	// confirmed store write (meterStored), so cardinality-dropped and
	// dead-lettered results record zero, matching the flow plane.
	if len(series) == 0 {
		return nil
	}
	if ch := c.writeCh; ch != nil {
		// Decoupled (SCALE-001): block on the BOUNDED queue (backpressure), the
		// write stage owns retry + DLQ + metering-on-success. CORRECT-001: the
		// handler now WAITS for THIS record's durability before returning, so the
		// bus only commits the offset AFTER the write is durable-or-dead-lettered
		// (mirroring the agent→control ack-after-broker-durable barrier). Distinct
		// keys still process concurrently across the worker pool — the decode
		// stage of OTHER records keeps running while this one awaits its write.
		done := make(chan error, 1)
		if len(ch) >= cap(ch) {
			c.recordWriteQueueSaturation()
		}
		select {
		case ch <- writeItem{series: series, msg: msg, r: &r, sourceTopic: lane.topic, bytes: len(msg.Value), done: done}:
		case <-ctx.Done():
			return ctx.Err() // shutting down: don't commit a record we never wrote
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Synchronous path (unit tests, lightweight mode): same durability contract.
	return c.writeOne(ctx, writeItem{series: series, msg: msg, r: &r, sourceTopic: lane.topic, bytes: len(msg.Value)})
}

func (c *Consumer) recordWriteQueueSaturation() {
	c.writeQueueSaturated.Add(1)
	if c.writeQueueSaturationMetric != nil {
		c.writeQueueSaturationMetric.Inc()
	}
}

// meterStored records ingest usage for a result whose series actually landed in
// the store (CORRECT-005). Billing reflects STORED work — cardinality-dropped
// and dead-lettered results are never metered, mirroring flow.go. A no-op
// unless the ee/billing recorder is installed at the attach seam (S-T3).
func (c *Consumer) meterStored(ctx context.Context, r *resultv1.Result, bytes int, msg bus.Message) error {
	return usage.RecordEvent(ctx, r.GetTenantId(), msg.DeliveryID,
		usage.Delta{Meter: usage.MeterResultsIngested, Value: 1},
		usage.Delta{Meter: usage.MeterIngestBytes, Value: int64(bytes)})
}

// writeWithRetry attempts the store write up to 1+maxRetries times with
// exponential backoff + jitter (50ms, ~100ms, ~200ms by default). A canceled
// context stops retrying immediately.
func (c *Consumer) writeWithRetry(ctx context.Context, series []tsdb.Series) error {
	var err error
	for attempt := 0; ; attempt++ {
		if err = c.tsdb.Write(ctx, series); err == nil {
			return nil
		}
		if attempt >= c.maxRetries || ctx.Err() != nil || permanentWrite(err) {
			return err
		}
		c.retried.Add(1)
		backoff := c.retryBase << attempt
		c.sleep(ctx, backoff+time.Duration(rand.Int64N(int64(backoff)/2+1)))
	}
}

// preAdmit is the cheap pre-decode fairness check. It resolves the tenant
// from the lane (authoritative for namespaced/siloed lanes) or the bus key
// (tenant-keyed by every publisher), charges the payload size against that
// tenant's byte bound, and sheds with accounting on refusal. An unkeyed
// message carries no identity to bound, so it falls through to the
// post-decode admission rather than being charged to the wrong tenant.
func (c *Consumer) preAdmit(ctx context.Context, msg bus.Message, lane topicGroup) bool {
	if c.gate == nil {
		return true
	}
	tenant := lane.laneTenant
	if tenant == "" {
		tenant = string(tenantFromKey(msg.Key))
	}
	if tenant == "" {
		return true
	}
	if c.gate.AdmitN(ctx, tenant, fairness.MeterBytes, int64(len(msg.Value))) {
		return true
	}
	c.ledger.addFairnessShed(1)
	c.log.Debug("result shed by fairness bounds before decode", "tenant_id", tenant, "bytes", len(msg.Value))
	return false
}

// deadLetter routes the ORIGINAL message bytes to the record's LANE-specific
// dead-letter topic (tenant-keyed, replayable; S-f02d4e59) and accounts the
// outcome: the endpoint lane's dead letters park on the endpoint DLQ, a siloed
// lane's on its namespaced (tenant-bound ACL) DLQ — never a pooled topic — so
// replay re-enters through the lane that re-applies tenant verification. A DLQ
// resolution or publish failure is counted and leaves the source uncommitted.
func (c *Consumer) deadLetter(ctx context.Context, it writeItem, writeErr error) error {
	msg, r := it.msg, it.r
	dlqTopic, err := bus.DeadLetterTopicFor(it.sourceTopic)
	if err == nil {
		err = bus.PublishDurable(ctx, c.bus, dlqTopic, msg.Key, msg.Value)
	}
	if err != nil {
		c.dropped.Add(1)
		c.ledger.addDropped(1)
		c.log.Error("RESULT DLQ UNCONFIRMED: source offset uncommitted for redelivery",
			"tenant_id", r.GetTenantId(), "agent_id", r.GetAgentId(), "lane", it.sourceTopic,
			"write_error", writeErr.Error(), "dlq_error", err.Error(),
			"dropped_total", c.dropped.Load())
		return bus.DeadLetterUnavailable(fmt.Errorf("result dead-letter publish: %w", err))
	}
	c.deadLettered.Add(1)
	c.ledger.addDeadLettered(1)
	c.log.Error("store write exhausted retries — result dead-lettered (replayable)",
		"tenant_id", r.GetTenantId(), "agent_id", r.GetAgentId(),
		"topic", dlqTopic, "error", writeErr.Error(),
		"dead_lettered_total", c.deadLettered.Load())
	return nil
}

// terminalReject ends a PERMANENTLY-rejected record (tsdb.ErrPermanentReject: a
// 4xx remote-write — an out-of-order/too-old/malformed sample the store will
// NEVER accept). It is counted ONCE and logged, then dropped — deliberately NOT
// published to the lane's replayable dead-letter topic. Parking it there was the
// RTO-17 bug: dead-letter replay re-ingested it, the store re-rejected it, it
// returned to the DLQ, and the drain never terminated (~170x DLQ amplification).
// The only recovery for these samples is widening the receiver's out-of-order
// window (see tsdb.ErrPermanentReject / docs/ops/dead-letter-replay.md), an operator action
// outside replay — so dropping with a metric+log is honest, not silent loss.
func (c *Consumer) terminalReject(it writeItem, writeErr error) {
	r := it.r
	c.terminallyRejected.Add(1)
	if c.terminallyRejectedMetric != nil {
		c.terminallyRejectedMetric.Inc()
	}
	c.log.Error("result PERMANENTLY rejected by the store — dropped, NOT replayable "+
		"(widen the TSDB out-of-order ingestion window to accept late samples)",
		"tenant_id", r.GetTenantId(), "agent_id", r.GetAgentId(), "lane", it.sourceTopic,
		"error", writeErr.Error(), "terminally_rejected_total", c.terminallyRejected.Load())
}
