// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/fairness"
	devicev1 "github.com/ctlplne/probectl/internal/gen/probectl/device/v1"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// DeviceGroup is the consumer-group name for the device-telemetry pipeline.
const DeviceGroup = DefaultGroup + "-device"

// deviceMetricPrefix prefixes every device series (probectl.device.if.in.octets
// -> probectl_device_if_in_octets).
const deviceMetricPrefix = "probectl_device_"

// deviceLabelNames maps the OTel attributes promoted to (bounded-cardinality)
// labels — the ResultToSeries discipline applied to the device plane.
var deviceLabelNames = map[string]string{
	otel.AttrTenantID:              "tenant_id",
	otel.AttrAgentID:               "agent_id",
	otel.AttrDeviceAddress:         "device",
	otel.AttrDeviceName:            "device_name",
	otel.AttrDeviceSource:          "source",
	otel.AttrDeviceIfIndex:         "if_index",
	otel.AttrDeviceIfName:          "if_name",
	otel.AttrDeviceComponent:       "component",
	otel.AttrDevicePhysicalChannel: "physical_channel",
	otel.AttrDeviceSNMPProfile:     "snmp_profile",
	otel.AttrDeviceSNMPSystemOID:   "snmp_system_object_id",
	otel.AttrDeviceSNMPMIBObject:   "snmp_mib_object",
	otel.AttrDeviceSNMPObjectOID:   "snmp_oid",
	otel.AttrDeviceSNMPMetricUnit:  "snmp_unit",
}

// DeviceConsumer drains probectl.device.metrics into the TSDB, where the
// device plane becomes visible next to every other series (alerts, the AI
// query engine, dashboards).
type DeviceConsumer struct {
	bus   bus.Bus
	tsdb  tsdb.Writer
	group string
	log   *slog.Logger

	// Server-side tenant binding (TENANT-101) + siloed lanes (TENANT-107).
	binding    TenantBinding
	nsTenants  map[string]string
	strictLane bool // WIRE-001: refuse the shared pooled lane
	rejected   atomic.Uint64

	// SCALE-005: the device plane rides the SAME bounds as every other
	// plane — per-tenant rate (fairness gate) + per-(tenant,agent) series
	// cardinality caps. Verified absent in the Sprint 15 survey: the
	// consumer.go cap covers the RESULTS consumer only.
	gate *fairness.Gate
	card *CardinalityLimiter
	shed atomic.Uint64

	// Store-write resilience (Sprint 14, SCALE-008 residual): the device
	// plane now rides the SAME retry+DLQ contract as results — transient
	// TSDB failures retry with jittered backoff, exhaustion dead-letters the
	// ORIGINAL bytes, and loss is never silent.
	maxRetries               int
	retryBase                time.Duration
	sleep                    func(context.Context, time.Duration)
	retried                  atomic.Uint64
	deadLettered             atomic.Uint64
	dropped                  atomic.Uint64
	terminallyRejected       atomic.Uint64
	terminallyRejectedMetric *metrics.Counter
	ledger                   *integrityLedger
	lines                    LineSpeeds
}

// dropped reports device batches lost entirely (DLQ publish ALSO failed).
func (c *DeviceConsumer) droppedCount() uint64 { return c.dropped.Load() }

// deadLettered reports device batches routed to the DLQ after exhaustion.
func (c *DeviceConsumer) deadLetteredCount() uint64 { return c.deadLettered.Load() }

// integrityStats returns the aggregate receipt ledger for this consumer.
func (c *DeviceConsumer) integrityStats() IntegrityStats { return c.ledger.stats() }

// WithMetrics exports the aggregate receipt ledger at /metrics.
func (c *DeviceConsumer) WithMetrics(reg *metrics.Registry) *DeviceConsumer {
	c.ledger.withMetrics(reg)
	if reg != nil {
		c.terminallyRejectedMetric = reg.Counter("probectl_pipeline_device_terminally_rejected_total",
			"Device batches permanently rejected by the TSDB and dropped terminally, never requeued to a replayable dead-letter topic.")
	}
	return c
}

// WithTenantBinding installs registry-backed tenant verification (TENANT-101).
func (c *DeviceConsumer) WithTenantBinding(b TenantBinding) *DeviceConsumer {
	c.binding = b
	return c
}

// WithStrictTenantLanes enables WIRE-001 strict-lane mode: device batches are
// refused on the shared pooled lane and must arrive on a tenant-namespaced
// lane. Off by default; on in the multi-tenant/regulated profile.
func (c *DeviceConsumer) WithStrictTenantLanes(strict bool) *DeviceConsumer {
	c.strictLane = strict
	return c
}

// WithNamespaceTenants adds each siloed tenant's namespaced device lane
// (TENANT-107); the lane is the authoritative tenant for its records.
func (c *DeviceConsumer) WithNamespaceTenants(ns map[string]string) *DeviceConsumer {
	c.nsTenants = ns
	return c
}

// rejectedBatches reports batches dropped by tenant verification.
func (c *DeviceConsumer) rejectedBatches() uint64 { return c.rejected.Load() }

// NewDeviceConsumer builds the consumer.
func NewDeviceConsumer(b bus.Bus, w tsdb.Writer, log *slog.Logger) *DeviceConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &DeviceConsumer{
		bus: b, tsdb: w, group: DeviceGroup, log: log,
		maxRetries: 3, retryBase: 50 * time.Millisecond, sleep: sleepCtx,
		card:   NewCardinalityLimiter(0, 0),
		ledger: newIntegrityLedger("device"),
	}
}

// WithFairness bounds per-tenant device-plane admission (SCALE-005).
func (c *DeviceConsumer) WithFairness(g *fairness.Gate) *DeviceConsumer {
	c.gate = g
	return c
}

// WithCardinalityCaps applies the deployment's existing finite identity
// admission to device fleets. Configure it before Run, like the result plane.
func (c *DeviceConsumer) WithCardinalityCaps(perAgent, perTenant int) *DeviceConsumer {
	c.card = NewCardinalityLimiter(perAgent, perTenant)
	return c
}

// Run subscribes until ctx is canceled (shared lane + one lane per siloed
// tenant). It blocks.
func (c *DeviceConsumer) Run(ctx context.Context) error {
	subs := []laneSub{{topic: bus.DeviceMetricsTopic, group: c.group}}
	for ns, tid := range c.nsTenants {
		t, err := bus.TopicFor(ns, bus.DeviceMetricsTopic)
		if err != nil {
			return err // RED-006: malformed namespace is fatal, never shared-lane
		}
		subs = append(subs, laneSub{topic: t, group: c.group + "-" + ns, laneTenant: tid})
	}
	c.log.Info("device pipeline consumer starting", "topic", bus.DeviceMetricsTopic, "group", c.group, "lanes", len(subs))
	ctx2, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(subs))
	var wg sync.WaitGroup
	for _, s := range subs {
		wg.Add(1)
		go func(s laneSub) {
			defer wg.Done()
			h := func(hctx context.Context, msg bus.Message) error {
				return c.handleLane(hctx, msg, s.topic, s.laneTenant)
			}
			if err := c.bus.Subscribe(ctx2, s.topic, s.group, h); err != nil && ctx2.Err() == nil {
				c.log.Error("device subscription failed", "topic", s.topic, "error", err.Error())
				errs <- err
				cancel()
			}
		}(s)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// handleLane decodes one batch, VERIFIES its tenant (TENANT-101 — the
// payload is never authoritative), re-stamps, and writes its series.
// Unverifiable batches are dropped fail-closed and counted; transient write
// failures are logged and dropped (best-effort, matching the result pipeline).
func (c *DeviceConsumer) handleLane(ctx context.Context, msg bus.Message, laneTopic, laneTenant string) error {
	c.ledger.addReceived(1)
	if refuse, held := refuseSharedOrQuarantined(ctx, c.log, c.group, msg, laneTenant); held != nil {
		return held
	} else if refuse {
		c.rejected.Add(1)
		c.ledger.addTenantRejected(1)
		return nil
	}
	var batch devicev1.DeviceMetricBatch
	if err := proto.Unmarshal(msg.Value, &batch); err != nil {
		c.ledger.addMalformed(1)
		c.log.Error("dropping malformed device batch", "error", err.Error())
		return nil
	}
	if len(batch.Metrics) == 0 {
		return nil
	}
	ids := make([]Identity, len(batch.Metrics))
	for i, m := range batch.Metrics {
		ids[i] = Identity{Tenant: m.GetTenantId(), Agent: m.GetAgentId(), Version: batch.GetAgentVersion()}
	}
	tenant, overwritten, verr := VerifyBatchTenantStrict(ctx, c.binding, laneTenant, c.strictLane, ids)
	if verr != nil {
		c.rejected.Add(1)
		c.ledger.addTenantRejected(1)
		noteTenantRejection()
		c.log.Error("REJECTED device batch: tenant verification failed (fail closed)",
			"claimed_tenant", ids[0].Tenant, "agent_id", ids[0].Agent, "lane_tenant", laneTenant,
			"metrics", len(batch.Metrics), "rejected_total", c.rejected.Load(), "error", verr.Error())
		return nil
	}
	if overwritten {
		c.log.Warn("device batch tenant overwritten by lane (payload disagreed)",
			"claimed_tenant", ids[0].Tenant, "lane_tenant", tenant)
	}
	for _, m := range batch.Metrics {
		m.TenantId = tenant
	}
	// SCALE-005: per-tenant rate bound by the VERIFIED tenant, shed BEFORE
	// the expensive section — identical contract to the result pipeline.
	if c.gate != nil && !c.gate.AdmitN(ctx, tenant, fairness.MeterDeviceMetrics, int64(len(batch.Metrics))) {
		c.shed.Add(1)
		c.ledger.addFairnessShed(1)
		c.log.Debug("device batch shed by fairness bounds", "tenant_id", tenant, "metrics", len(batch.Metrics))
		return nil
	}
	agentID := batch.Metrics[0].GetAgentId()
	batch.Metrics = c.byLineSpeed(ctx, tenant, batch.Metrics)
	series := make([]tsdb.Series, 0, len(batch.Metrics))
	for _, m := range batch.Metrics {
		series = append(series, DeviceMetricToSeries(m))
	}
	// SCALE-005: series-cardinality cap per (tenant, agent) — a runaway
	// device fleet cannot mint unbounded identities.
	series, cardStats := c.card.FilterDetailed(tenant, agentID, series)
	if cardStats.LabelTruncated > 0 {
		c.ledger.addLabelTruncated(uint64(cardStats.LabelTruncated))
		c.log.Warn("device series label value normalized by cardinality cap",
			"tenant_id", tenant, "agent_id", agentID, "normalized", cardStats.LabelTruncated)
	}
	if cardStats.Dropped > 0 {
		c.ledger.addCardinalityDropped(uint64(cardStats.Dropped))
		c.log.Warn("device series rejected by cardinality cap",
			"tenant_id", tenant, "agent_id", agentID, "rejected", cardStats.Dropped)
	}
	if len(series) == 0 {
		return nil
	}
	// SCALE-008 residual: retry with jittered backoff; exhaustion routes the
	// ORIGINAL bytes to the device DLQ — never a silent drop.
	if err := c.writeWithRetry(ctx, series); err != nil {
		if unknownWriteOutcome(ctx, err) {
			return err
		}
		if permanentWrite(err) {
			c.terminallyRejected.Add(1)
			if c.terminallyRejectedMetric != nil {
				c.terminallyRejectedMetric.Inc()
			}
			c.log.Error("device batch PERMANENTLY rejected by the TSDB — dropped, not replayable",
				"tenant_id", tenant, "agent_id", agentID, "lane", laneTopic,
				"error", err.Error(), "terminally_rejected_total", c.terminallyRejected.Load())
			return nil
		}
		return c.deadLetter(ctx, msg, laneTopic, tenant, err)
	}
	c.ledger.addStored(1)
	return nil
}

// writeWithRetry mirrors the results pipeline's policy (U-019).
func (c *DeviceConsumer) writeWithRetry(ctx context.Context, series []tsdb.Series) error {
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

// deadLetter publishes the ORIGINAL message bytes to the device DLQ
// (tenant-keyed, replayable). A DLQ publish failure leaves the source offset uncommitted.
func (c *DeviceConsumer) deadLetter(ctx context.Context, msg bus.Message, laneTopic, tenant string, writeErr error) error {
	if c.bus == nil {
		c.dropped.Add(1)
		c.ledger.addDropped(1)
		c.log.Error("DEVICE DLQ UNAVAILABLE: source offset uncommitted for redelivery",
			"tenant_id", tenant, "write_error", writeErr.Error(), "dropped_total", c.dropped.Load())
		return bus.DeadLetterUnavailable(fmt.Errorf("device dead-letter bus unavailable: %w", writeErr))
	}
	dlqTopic, derr := bus.DeadLetterTopicFor(laneTopic)
	if derr == nil {
		derr = bus.PublishDurable(ctx, c.bus, dlqTopic, msg.Key, msg.Value)
	}
	if err := derr; err != nil {
		c.dropped.Add(1)
		c.ledger.addDropped(1)
		c.log.Error("DEVICE DLQ UNCONFIRMED: source offset uncommitted for redelivery",
			"tenant_id", tenant, "write_error", writeErr.Error(), "dlq_error", err.Error(),
			"dropped_total", c.dropped.Load())
		return bus.DeadLetterUnavailable(fmt.Errorf("device dead-letter publish: %w", err))
	}
	c.deadLettered.Add(1)
	c.ledger.addDeadLettered(1)
	c.log.Warn("device batch dead-lettered after write retries",
		"tenant_id", tenant, "topic", dlqTopic, "write_error", writeErr.Error())
	return nil
}

// DeviceMetricToSeries converts one device sample into a TSDB series with
// OTel-aligned, cardinality-bounded labels.
func DeviceMetricToSeries(m *devicev1.DeviceMetric) tsdb.Series {
	attrs := otel.DeviceMetricAttributes(m)
	if source := m.GetSnmpMetricSource(); source != nil && m.GetSource() == device.SourceSNMP &&
		device.ValidSNMPMetricSource(m.GetName(), m.GetUnit(), source.GetProfileId(), source.GetSystemObjectId(), source.GetMibObject(), source.GetOid()) {
		attrs[otel.AttrDeviceSNMPProfile] = source.GetProfileId()
		attrs[otel.AttrDeviceSNMPSystemOID] = source.GetSystemObjectId()
		attrs[otel.AttrDeviceSNMPMIBObject] = source.GetMibObject()
		attrs[otel.AttrDeviceSNMPObjectOID] = source.GetOid()
		attrs[otel.AttrDeviceSNMPMetricUnit] = m.GetUnit()
	}
	labels := make(map[string]string, len(deviceLabelNames))
	for otelKey, promName := range deviceLabelNames {
		if v, ok := attrs[otelKey]; ok {
			labels[promName] = v
		}
	}
	if m.GetName() == device.MetricReachable {
		// A poll that failed does not know the device's name. With the name on the good ones
		// only, the two would be two series, and an alert that a failure raised would never see
		// the device answer again.
		delete(labels, deviceLabelNames[otel.AttrDeviceName])
	}
	now := time.Now().UnixMilli()
	tms := m.GetTimeUnixNano() / int64(time.Millisecond)
	if tms == 0 {
		tms = now
	} else {
		tms = clampFutureSample(tms, now) // CORRECT-012: clamp far-future device/agent clocks
	}
	return tsdb.Series{
		Metric:     deviceMetricPrefix + sanitize(trimDevicePrefix(m.GetName())),
		Labels:     labels,
		Value:      m.GetValue(),
		TimeMillis: tms,
	}
}

// trimDevicePrefix drops the shared probectl.device. namespace before
// sanitizing, so series read probectl_device_<rest>.
func trimDevicePrefix(name string) string {
	const p = "probectl.device."
	if len(name) > len(p) && name[:len(p)] == p {
		return name[len(p):]
	}
	return name
}
