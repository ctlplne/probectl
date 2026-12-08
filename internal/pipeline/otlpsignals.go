// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"encoding/hex"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store/otelstore"
)

// OTLP traces + logs consumers (ARCH-001, Sprint 22): the receiver
// authenticates, tenant-scopes, and publishes each signal to its topic;
// these consumers drain the topics into the otelstore — the same
// receiver→bus→consumer→store shape as the Sprint 16 metrics plane, so all
// three OTLP signals are received + stored + queryable. Attribute sets are
// bounded at conversion (cardinality stance, U-017).

// otlpMaxAttrs bounds per-row stored attributes (resource + point, busiest
// first deterministically — sorted merge like the metrics plane).
const otlpMaxAttrs = 12

// otlpMaxBody bounds a stored log body (a log line, not a blob store).
const otlpMaxBody = 8 << 10

// SeverityText is a display token, not an alternate unbounded log body.
const otlpMaxSeverityText = 256

// OTLPTraceConsumer drains probectl.otlp.traces into the otelstore.
type OTLPTraceConsumer struct {
	bus      bus.Bus
	store    otelstore.Store
	log      *slog.Logger
	consumed atomic.Uint64
	shed     atomic.Uint64  // spans shed by the per-tenant fairness gate (SCALE-003)
	rejected atomic.Uint64  // resource tenant mismatches dropped fail-closed (TENANT-001)
	dlq      *otlpDLQ       // retry + dead-letter on store-write failure (SCALE-003)
	gate     *fairness.Gate // SCALE-003: per-tenant admission bound
	ledger   *integrityLedger

	nsTenants map[string]string
}

// NewOTLPTraceConsumer builds the consumer.
func NewOTLPTraceConsumer(b bus.Bus, st otelstore.Store, log *slog.Logger) *OTLPTraceConsumer {
	if log == nil {
		log = slog.Default()
	}
	ledger := newIntegrityLedger("otlp_traces")
	return &OTLPTraceConsumer{bus: b, store: st, log: log,
		dlq:    newOTLPDLQ(b, "traces", log, ledger),
		ledger: ledger}
}

// WithMetrics surfaces this consumer's dead-letter/drop counters at /metrics.
func (c *OTLPTraceConsumer) WithMetrics(reg *metrics.Registry) *OTLPTraceConsumer {
	c.ledger.withMetrics(reg)
	c.dlq.withMetrics(reg)
	return c
}

// WithFairness bounds per-tenant OTLP span admission (SCALE-003).
func (c *OTLPTraceConsumer) WithFairness(g *fairness.Gate) *OTLPTraceConsumer {
	c.gate = g
	return c
}

// WithNamespaceTenants subscribes the consumer to each siloed tenant's OTLP
// trace lane and treats that lane as the authoritative tenant source.
func (c *OTLPTraceConsumer) WithNamespaceTenants(ns map[string]string) *OTLPTraceConsumer {
	c.nsTenants = ns
	return c
}

// Run subscribes until ctx is canceled. It blocks.
func (c *OTLPTraceConsumer) Run(ctx context.Context) error {
	c.log.Info("otlp traces consumer starting", "topic", bus.OTLPTracesTopic, "lanes", len(c.nsTenants)+1)
	return RunLanes(ctx, c.bus, bus.OTLPTracesTopic, "otlp-traces", c.nsTenants, c.handleLane)
}

// rejectedTenant reports OTLP trace batches dropped by second-hop tenant
// verification (TENANT-001 / RED-001).
func (c *OTLPTraceConsumer) rejectedTenant() uint64 { return c.rejected.Load() }

// integrityStats returns the aggregate receipt ledger for this consumer.
func (c *OTLPTraceConsumer) integrityStats() IntegrityStats { return c.ledger.stats() }

func (c *OTLPTraceConsumer) handle(ctx context.Context, msg bus.Message) error {
	return c.handleLane(ctx, msg, "")
}

func (c *OTLPTraceConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	c.ledger.addReceived(1)
	var req coltracepb.ExportTraceServiceRequest
	if err := proto.Unmarshal(msg.Value, &req); err != nil {
		c.ledger.addMalformed(1)
		c.log.Warn("dropping malformed OTLP traces payload", "error", err.Error())
		return nil
	}
	tenant := otlpTenantFromLaneOrKey(msg, laneTenant)
	if err := scopeOTLPTracesToBusTenant(&req, tenant); err != nil {
		c.rejected.Add(1)
		c.ledger.addTenantRejected(1)
		noteTenantRejection()
		c.log.Warn("dropping OTLP traces with mismatched resource tenant",
			"tenant_id", tenant, "error", err.Error(), "rejected_total", c.rejected.Load())
		return nil
	}
	spans := convertSpansWithContext(ctx, &req, tenant)
	if len(spans) == 0 {
		return nil
	}
	// SCALE-003: per-tenant fairness shed before the store write.
	if c.gate != nil && !c.gate.AdmitN(ctx, tenant, fairness.MeterOTLPSeries, int64(len(spans))) {
		c.shed.Add(uint64(len(spans)))
		c.ledger.addFairnessShed(1)
		c.log.Debug("otlp spans shed by fairness bounds", "tenant_id", tenant, "spans", len(spans))
		return nil
	}
	// SCALE-003 / ARCH-002: retry the store write, then dead-letter the original
	// bytes (replayable) + count — no longer a silent best-effort drop.
	stored, err := c.dlq.process(ctx, msg, func(ctx context.Context) error {
		return c.store.WriteSpans(ctx, spans)
	})
	if err != nil {
		return err
	}
	if stored {
		c.consumed.Add(uint64(len(spans)))
		c.ledger.addStored(1)
	}
	return nil
}

// convertSpans flattens ResourceSpans into store rows. The receiver already
// stamped/verified the tenant resource attribute; the bus key carries the
// same tenant.
func convertSpans(req *coltracepb.ExportTraceServiceRequest, tenant string) []otelstore.Span {
	return convertSpansWithContext(context.Background(), req, tenant)
}

func convertSpansWithContext(ctx context.Context, req *coltracepb.ExportTraceServiceRequest, tenant string) []otelstore.Span {
	return convertSpansWithContextAt(ctx, req, tenant, time.Now().UTC())
}

func convertSpansWithContextAt(ctx context.Context, req *coltracepb.ExportTraceServiceRequest, tenant string, receivedAt time.Time) []otelstore.Span {
	var out []otelstore.Span
	pol := govern.TelemetryPIIPolicy(ctx, tenant)
	for _, rs := range req.GetResourceSpans() {
		resAttrs, service, _ := resourceInfo(rs.GetResource().GetAttributes(), pol)
		for _, ss := range rs.GetScopeSpans() {
			for _, sp := range ss.GetSpans() {
				start, dur := spanTimeAndDuration(sp, receivedAt)
				attrs := boundedAttrs(resAttrs, sp.GetAttributes(), pol)
				out = append(out, otelstore.Span{
					TenantID:          tenant,
					TraceID:           hex.EncodeToString(sp.GetTraceId()),
					SpanID:            hex.EncodeToString(sp.GetSpanId()),
					ParentSpanID:      hex.EncodeToString(sp.GetParentSpanId()),
					Name:              govern.RedactTelemetryText(pol, sp.GetName()),
					Kind:              spanKind(sp.GetKind()),
					Service:           service,
					Start:             start,
					Duration:          dur,
					StatusCode:        statusCode(sp.GetStatus()),
					Attrs:             attrs,
					SamplingThreshold: spanSamplingThreshold(sp),
				})
			}
		}
	}
	return out
}

func spanSamplingThreshold(span *tracepb.Span) string {
	const sampled = 1
	state := span.GetTraceState()
	// A server span with a parent may have inherited caller-controlled trace
	// state. The sampling comparison only accepts locally rooted server spans.
	if span.GetKind() != tracepb.Span_SPAN_KIND_SERVER || len(span.GetParentSpanId()) != 0 ||
		span.GetFlags()&sampled == 0 || len(state) > 512 {
		return ""
	}
	var otelState string
	for member := range strings.SplitSeq(state, ",") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(member), "ot="); ok {
			if otelState != "" || value == "" {
				return ""
			}
			otelState = value
		}
	}
	return parseSamplingThreshold(otelState)
}

func parseSamplingThreshold(otelState string) string {
	var threshold string
	for pair := range strings.SplitSeq(otelState, ";") {
		value, ok := strings.CutPrefix(pair, "th:")
		if !ok {
			continue
		}
		if threshold != "" || value == "" || len(value) > 14 || strings.IndexFunc(value, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'f')
		}) >= 0 {
			return ""
		}
		// OpenTelemetry permits omitting trailing zeroes from 56-bit th.
		threshold = strings.TrimRight(value, "0")
		if threshold == "" {
			threshold = "0"
		}
	}
	return threshold
}

func spanTimeAndDuration(sp *tracepb.Span, receivedAt time.Time) (time.Time, time.Duration) {
	receivedAt = normalizeReceiveTime(receivedAt)
	startUnix := sp.GetStartTimeUnixNano()
	endUnix := sp.GetEndTimeUnixNano()
	const maxUnixNanoInt64 = uint64(1<<63 - 1)

	start := receivedAt
	switch {
	case startUnix > maxUnixNanoInt64:
		noteSpanStartNormalized()
	case startUnix > 0:
		// CORRECT-006: clamp a far-future span start so it cannot poison
		// time-window queries / "latest" trace views.
		start = clampFutureTime(time.Unix(0, int64(startUnix)).UTC(), receivedAt)
	default:
		noteSpanStartNormalized()
	}

	var dur time.Duration
	if startUnix > 0 && endUnix > 0 && startUnix <= maxUnixNanoInt64 && endUnix <= maxUnixNanoInt64 {
		delta := int64(endUnix) - int64(startUnix)
		if delta > 0 {
			dur = time.Duration(delta)
		}
	}
	return start, dur
}

// OTLPLogConsumer drains probectl.otlp.logs into the otelstore.
type OTLPLogConsumer struct {
	bus      bus.Bus
	store    otelstore.Store
	log      *slog.Logger
	consumed atomic.Uint64
	shed     atomic.Uint64  // records shed by the per-tenant fairness gate (SCALE-003)
	rejected atomic.Uint64  // resource tenant mismatches dropped fail-closed (TENANT-001)
	dlq      *otlpDLQ       // retry + dead-letter on store-write failure (SCALE-003)
	gate     *fairness.Gate // SCALE-003: per-tenant admission bound
	ledger   *integrityLedger

	nsTenants map[string]string
}

// NewOTLPLogConsumer builds the consumer.
func NewOTLPLogConsumer(b bus.Bus, st otelstore.Store, log *slog.Logger) *OTLPLogConsumer {
	if log == nil {
		log = slog.Default()
	}
	ledger := newIntegrityLedger("otlp_logs")
	return &OTLPLogConsumer{bus: b, store: st, log: log,
		dlq:    newOTLPDLQ(b, "logs", log, ledger),
		ledger: ledger}
}

// WithMetrics surfaces this consumer's dead-letter/drop counters at /metrics.
func (c *OTLPLogConsumer) WithMetrics(reg *metrics.Registry) *OTLPLogConsumer {
	c.ledger.withMetrics(reg)
	c.dlq.withMetrics(reg)
	return c
}

// WithFairness bounds per-tenant OTLP log-record admission (SCALE-003).
func (c *OTLPLogConsumer) WithFairness(g *fairness.Gate) *OTLPLogConsumer {
	c.gate = g
	return c
}

// WithNamespaceTenants subscribes the consumer to each siloed tenant's OTLP log
// lane and treats that lane as the authoritative tenant source.
func (c *OTLPLogConsumer) WithNamespaceTenants(ns map[string]string) *OTLPLogConsumer {
	c.nsTenants = ns
	return c
}

// Run subscribes until ctx is canceled. It blocks.
func (c *OTLPLogConsumer) Run(ctx context.Context) error {
	c.log.Info("otlp logs consumer starting", "topic", bus.OTLPLogsTopic, "lanes", len(c.nsTenants)+1)
	return RunLanes(ctx, c.bus, bus.OTLPLogsTopic, "otlp-logs", c.nsTenants, c.handleLane)
}

// rejectedTenant reports OTLP log batches dropped by second-hop tenant
// verification (TENANT-001 / RED-001).
func (c *OTLPLogConsumer) rejectedTenant() uint64 { return c.rejected.Load() }

// integrityStats returns the aggregate receipt ledger for this consumer.
func (c *OTLPLogConsumer) integrityStats() IntegrityStats { return c.ledger.stats() }

func (c *OTLPLogConsumer) handle(ctx context.Context, msg bus.Message) error {
	return c.handleLane(ctx, msg, "")
}

func (c *OTLPLogConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	c.ledger.addReceived(1)
	var req collogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(msg.Value, &req); err != nil {
		c.ledger.addMalformed(1)
		c.log.Warn("dropping malformed OTLP logs payload", "error", err.Error())
		return nil
	}
	tenant := otlpTenantFromLaneOrKey(msg, laneTenant)
	if err := scopeOTLPLogsToBusTenant(&req, tenant); err != nil {
		c.rejected.Add(1)
		c.ledger.addTenantRejected(1)
		noteTenantRejection()
		c.log.Warn("dropping OTLP logs with mismatched resource tenant",
			"tenant_id", tenant, "error", err.Error(), "rejected_total", c.rejected.Load())
		return nil
	}
	recs := convertLogsWithContext(ctx, &req, tenant)
	if len(recs) == 0 {
		return nil
	}
	// SCALE-003: per-tenant fairness shed before the store write.
	if c.gate != nil && !c.gate.AdmitN(ctx, tenant, fairness.MeterOTLPSeries, int64(len(recs))) {
		c.shed.Add(uint64(len(recs)))
		c.ledger.addFairnessShed(1)
		c.log.Debug("otlp logs shed by fairness bounds", "tenant_id", tenant, "records", len(recs))
		return nil
	}
	// SCALE-003 / ARCH-002: retry the store write, then dead-letter the original
	// bytes (replayable) + count — no longer a silent best-effort drop.
	stored, err := c.dlq.process(ctx, msg, func(ctx context.Context) error {
		return c.store.WriteLogs(ctx, recs)
	})
	if err != nil {
		return err
	}
	if stored {
		c.consumed.Add(uint64(len(recs)))
		c.ledger.addStored(1)
	}
	return nil
}

// convertLogs flattens ResourceLogs into store rows.
func convertLogs(req *collogspb.ExportLogsServiceRequest, tenant string) []otelstore.LogRecord {
	return convertLogsWithContext(context.Background(), req, tenant)
}

func convertLogsWithContext(ctx context.Context, req *collogspb.ExportLogsServiceRequest, tenant string) []otelstore.LogRecord {
	var out []otelstore.LogRecord
	pol := govern.TelemetryPIIPolicy(ctx, tenant)
	for _, rl := range req.GetResourceLogs() {
		resAttrs, service, _ := resourceInfo(rl.GetResource().GetAttributes(), pol)
		for _, sl := range rl.GetScopeLogs() {
			for _, lr := range sl.GetLogRecords() {
				ts := lr.GetTimeUnixNano()
				if ts == 0 {
					ts = lr.GetObservedTimeUnixNano()
				}
				// An OTLP timestamp is uint64; casting values above MaxInt64
				// wraps them into 1969 and hides the row from retention/query windows.
				receivedAt := time.Now()
				logTS := receivedAt.UTC()
				if ts > 0 && ts <= uint64(1<<63-1) {
					logTS = clampFutureTime(time.Unix(0, int64(ts)).UTC(), receivedAt)
				}
				body := govern.RedactTelemetryText(pol, anyValueString(lr.GetBody()))
				if len(body) > otlpMaxBody {
					body = body[:otlpMaxBody]
				}
				out = append(out, otelstore.LogRecord{
					TenantID:     tenant,
					TS:           logTS,
					SeverityNum:  int32(lr.GetSeverityNumber()),
					SeverityText: normalizedOTLPSeverityText(pol, lr.GetSeverityText()),
					Service:      service,
					Body:         body,
					TraceID:      hex.EncodeToString(lr.GetTraceId()),
					SpanID:       hex.EncodeToString(lr.GetSpanId()),
					Attrs:        boundedAttrs(resAttrs, lr.GetAttributes(), pol),
				})
			}
		}
	}
	return out
}

func normalizedOTLPSeverityText(pol govern.Policy, value string) string {
	value = strings.ToValidUTF8(value, "")
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	value = govern.RedactTelemetryText(pol, strings.TrimSpace(value))
	if len(value) > otlpMaxSeverityText {
		end := otlpMaxSeverityText
		for end > 0 && !utf8.RuneStart(value[end]) {
			end--
		}
		value = value[:end]
	}
	return value
}

// --- shared conversion helpers ---

// resourceInfo extracts string resource attributes, the service name, and
// the receiver-stamped tenant.
func resourceInfo(kvs []*commonpb.KeyValue, pol govern.Policy) (attrs map[string]string, service, tenant string) {
	attrs = map[string]string{}
	for _, kv := range kvs {
		v := anyValueString(kv.GetValue())
		if v == "" {
			continue
		}
		switch kv.GetKey() {
		case "service.name":
			service = govern.RedactTelemetryText(pol, v)
		case "probectl.tenant.id":
			tenant = v
			continue // the tenant column carries it; never an attribute
		}
		attrs[kv.GetKey()] = govern.RedactTelemetryAttribute(pol, kv.GetKey(), v)
	}
	return attrs, service, tenant
}

// boundedAttrs merges resource + record attributes up to otlpMaxAttrs,
// deterministically (sorted), mirroring the metrics plane's label bound.
func boundedAttrs(res map[string]string, kvs []*commonpb.KeyValue, pol govern.Policy) map[string]string {
	merged := map[string]string{}
	addSorted := func(m map[string]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			if len(merged) >= otlpMaxAttrs {
				return
			}
			if _, ok := merged[k]; !ok {
				merged[k] = m[k]
			}
		}
	}
	addSorted(res)
	rec := map[string]string{}
	for _, kv := range kvs {
		if v := anyValueString(kv.GetValue()); v != "" {
			rec[kv.GetKey()] = govern.RedactTelemetryAttribute(pol, kv.GetKey(), v)
		}
	}
	addSorted(rec)
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// anyValueString renders the common OTLP value kinds as strings (non-string
// scalars included; composite kinds are skipped — bounded, not a blob dump).
func anyValueString(v *commonpb.AnyValue) string {
	switch x := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		return x.StringValue
	case *commonpb.AnyValue_IntValue:
		return strconv.FormatInt(x.IntValue, 10)
	case *commonpb.AnyValue_DoubleValue:
		return strconv.FormatFloat(x.DoubleValue, 'g', -1, 64)
	case *commonpb.AnyValue_BoolValue:
		if x.BoolValue {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func spanKind(k tracepb.Span_SpanKind) string {
	switch k {
	case tracepb.Span_SPAN_KIND_SERVER:
		return "server"
	case tracepb.Span_SPAN_KIND_CLIENT:
		return "client"
	case tracepb.Span_SPAN_KIND_PRODUCER:
		return "producer"
	case tracepb.Span_SPAN_KIND_CONSUMER:
		return "consumer"
	case tracepb.Span_SPAN_KIND_INTERNAL:
		return "internal"
	default:
		return "unspecified"
	}
}

func statusCode(s *tracepb.Status) string {
	switch s.GetCode() {
	case tracepb.Status_STATUS_CODE_OK:
		return "ok"
	case tracepb.Status_STATUS_CODE_ERROR:
		return "error"
	default:
		return "unset"
	}
}
