// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/otel/otlp"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// The Sprint 22 CI gate (ARCH-001): ALL THREE OTLP signals round-trip —
// authenticated HTTP receiver → tenant-scoped bus topic → consumer → store →
// tenant-scoped query. The HTTP handlers here are EXACTLY what an OTel
// Collector's otlphttp exporter posts to (ARCH-006), so this also pins the
// Collector-facing wire contract.
func TestOTLPThreeSignalRoundTrip(t *testing.T) {
	const tenant = "t-otlp"
	auth := otlp.NewTokenAuthenticator(map[string]string{"tok-1": tenant})
	b := bus.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Stores + consumers (the production wiring shape from main.go).
	tsdbStore := tsdb.NewMemory()
	signals := otelstore.NewMemory()
	mc := NewOTLPConsumer(b, tsdbStore, log)
	tc := NewOTLPTraceConsumer(b, signals, log)
	lc := NewOTLPLogConsumer(b, signals, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = mc.Run(ctx) }()
	go func() { _ = tc.Run(ctx) }()
	go func() { _ = lc.Run(ctx) }()
	for _, topic := range []string{bus.OTLPMetricsTopic, bus.OTLPTracesTopic, bus.OTLPLogsTopic} {
		if !b.WaitForSubscribers(ctx, topic, 1) {
			t.Fatalf("nobody subscribed to %s", topic)
		}
	}

	// The receiver sinks publish to the per-signal topics (tenant-keyed).
	sinks := otlp.Sinks{
		Metrics: otlp.NewBusSink(func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return b.Publish(ctx, bus.OTLPMetricsTopic, bus.TenantKey(tenant, entropy), payload)
		}),
		Traces: otlp.NewBusTraceSink(func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return b.Publish(ctx, bus.OTLPTracesTopic, bus.TenantKey(tenant, entropy), payload)
		}),
		Logs: otlp.NewBusLogSink(func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return b.Publish(ctx, bus.OTLPLogsTopic, bus.TenantKey(tenant, entropy), payload)
		}),
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	res := &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{
		Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "checkout"}},
	}}}

	// --- metrics ---
	mreq := &colmetricspb.ExportMetricsServiceRequest{ResourceMetrics: []*metricspb.ResourceMetrics{{
		Resource: res,
		ScopeMetrics: []*metricspb.ScopeMetrics{{Metrics: []*metricspb.Metric{{
			Name: "http_requests",
			Data: &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{DataPoints: []*metricspb.NumberDataPoint{{
				TimeUnixNano: uint64(now.UnixNano()),
				Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: 42},
			}}}},
		}}}},
	}}}
	postSignal(t, otlp.MetricsHTTPHandler(auth, sinks.Metrics, 0), mreq)

	// --- traces ---
	traceID := bytes.Repeat([]byte{0xAB}, 16)
	spanID := bytes.Repeat([]byte{0xCD}, 8)
	treq := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		Resource: res,
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId: traceID, SpanId: spanID, Name: "GET /cart",
			Kind:              tracepb.Span_SPAN_KIND_SERVER,
			StartTimeUnixNano: uint64(now.UnixNano()),
			EndTimeUnixNano:   uint64(now.Add(150 * time.Millisecond).UnixNano()),
			Status:            &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR},
			Attributes: []*commonpb.KeyValue{{
				Key: "http.route", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "/cart"}},
			}},
		}}}},
	}}}
	postSignal(t, otlp.TracesHTTPHandler(auth, sinks.Traces, 0), treq)

	// --- logs ---
	lreq := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: res,
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano:   uint64(now.UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_ERROR,
			SeverityText:   "ERROR",
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "checkout failed: card declined"}},
			TraceId:        traceID, SpanId: spanID,
		}}}},
	}}}
	postSignal(t, otlp.LogsHTTPHandler(auth, sinks.Logs, 0), lreq)

	// Settle: all three consumers stored their signal.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		spans, logs := signals.Len(tenant)
		if mc.consumedCount() >= 1 && spans >= 1 && logs >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// --- queryable, tenant-scoped ---
	series := tsdbStore.Query("probectl_otlp_http_requests", map[string]string{"tenant_id": tenant})
	if len(series) != 1 || series[0].Value != 42 {
		t.Fatalf("metrics signal must round-trip to a queryable tenant-labeled series: %+v", series)
	}

	spans, err := signals.QuerySpans(context.Background(), tenant, otelstore.SpanQuery{Service: "checkout"})
	if err != nil || len(spans) != 1 {
		t.Fatalf("traces signal must round-trip: %v %+v", err, spans)
	}
	sp := spans[0]
	if sp.TenantID != tenant || sp.Name != "GET /cart" || sp.Kind != "server" || sp.StatusCode != "error" {
		t.Fatalf("span fields wrong: %+v", sp)
	}
	if sp.TraceID != "abababababababababababababababab" || sp.Duration != 150*time.Millisecond {
		t.Fatalf("span identity/duration wrong: %+v", sp)
	}
	if sp.Attrs["http.route"] != "/cart" {
		t.Fatalf("span attrs must survive (bounded): %+v", sp.Attrs)
	}

	logs, err := signals.QueryLogs(context.Background(), tenant, otelstore.LogQuery{TraceID: sp.TraceID, MinSeverity: 17})
	if err != nil || len(logs) != 1 {
		t.Fatalf("logs signal must round-trip (trace-correlated, severity-floored): %v %+v", err, logs)
	}
	if logs[0].Body != "checkout failed: card declined" || logs[0].Service != "checkout" {
		t.Fatalf("log fields wrong: %+v", logs[0])
	}

	// Cross-tenant scoping: another tenant sees NOTHING.
	if got, _ := signals.QuerySpans(context.Background(), "t-other", otelstore.SpanQuery{}); len(got) != 0 {
		t.Fatalf("cross-tenant span leak: %+v", got)
	}
	if got, _ := signals.QueryLogs(context.Background(), "t-other", otelstore.LogQuery{}); len(got) != 0 {
		t.Fatalf("cross-tenant log leak: %+v", got)
	}
}

func TestOTLPZeroStartSpanUsesIngestTime(t *testing.T) {
	receivedAt := time.Date(2026, 7, 1, 18, 45, 0, 0, time.UTC)
	req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId:           bytes.Repeat([]byte{0xAA}, 16),
			SpanId:            bytes.Repeat([]byte{0xBB}, 8),
			Name:              "partial span",
			StartTimeUnixNano: 0,
			EndTimeUnixNano:   uint64(receivedAt.Add(time.Second).UnixNano()),
		}}}},
	}}}

	before := SpanStartNormalized()
	spans := convertSpansWithContextAt(context.Background(), req, "t-zero-span", receivedAt)
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}
	if !spans[0].Start.Equal(receivedAt) {
		t.Fatalf("zero-start span start = %s, want ingest time %s", spans[0].Start, receivedAt)
	}
	if spans[0].Duration != 0 {
		t.Fatalf("zero-start span duration = %s, want 0", spans[0].Duration)
	}
	if SpanStartNormalized() <= before {
		t.Fatal("zero-start span normalization was not counted")
	}

	store := otelstore.NewMemory()
	if err := store.WriteSpans(context.Background(), spans); err != nil {
		t.Fatal(err)
	}
	got, err := store.QuerySpans(context.Background(), "t-zero-span", otelstore.SpanQuery{
		Since: receivedAt.Add(-time.Second),
		Until: receivedAt.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "partial span" {
		t.Fatalf("normalized span must stay queryable in ingest window: %+v", got)
	}
}

func TestOTLPValidSpanDurationStillUsesRawStartAndEnd(t *testing.T) {
	start := time.Date(2026, 7, 1, 18, 45, 0, 0, time.UTC)
	req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId:           bytes.Repeat([]byte{0xCC}, 16),
			SpanId:            bytes.Repeat([]byte{0xDD}, 8),
			Name:              "valid span",
			StartTimeUnixNano: uint64(start.UnixNano()),
			EndTimeUnixNano:   uint64(start.Add(250 * time.Millisecond).UnixNano()),
		}}}},
	}}}

	spans := convertSpansWithContextAt(context.Background(), req, "t-valid-span", start.Add(time.Second))
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}
	if !spans[0].Start.Equal(start) {
		t.Fatalf("valid span start = %s, want %s", spans[0].Start, start)
	}
	if spans[0].Duration != 250*time.Millisecond {
		t.Fatalf("valid span duration = %s, want 250ms", spans[0].Duration)
	}
}

func TestOTLPTraceSamplingUsesProtocolMetadata(t *testing.T) {
	for _, test := range []struct {
		name, state, want string
		flags             uint32
	}{
		{"canonical short threshold", "vendorkey=value,ot=th:c000;rv:dddddddddddddd", "c", 1},
		{"always on", "ot=th:000", "0", 1},
		{"no threshold", "ot=rv:dddddddddddddd", "", 1},
		{"no sampled flag", "ot=th:c", "", 0},
		{"ambiguous threshold", "ot=th:0;th:c", "", 1},
		{"ambiguous member", "ot=th:0,ot=th:c", "", 1},
		{"invalid hexadecimal", "ot=th:C", "", 1},
		{"invalid width", "ot=th:00000000000000a", "", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			span := &tracepb.Span{Kind: tracepb.Span_SPAN_KIND_SERVER, TraceState: test.state, Flags: test.flags,
				Attributes: []*commonpb.KeyValue{kv("trace_sampling_threshold", "b")}}
			req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
				ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{span}}},
			}}}
			rows := convertSpans(req, "sampling-owner")
			if len(rows) != 1 || rows[0].TenantID != "sampling-owner" || rows[0].SamplingThreshold != test.want {
				t.Fatal("the original exporter metadata supplied an unexpected threshold", rows)
			}
			span.ParentSpanId = bytes.Repeat([]byte{0x1}, 8)
			if threshold := spanSamplingThreshold(span); threshold != "" {
				t.Fatal("inherited trace state provided permission to compare sampling windows", threshold)
			}
		})
	}
}

// PRIVACY-003: traces/logs are stored as bounded correlation receipts, not raw
// APM/log warehouse rows. The conversion layer must redact PII and secrets
// before memory/ClickHouse stores ever see the row.
func TestOTLPTraceLogPIIRedactedBeforeStoreRows(t *testing.T) {
	const tenant = "t-redact"
	now := time.Now().UTC()
	traceID := bytes.Repeat([]byte{0x11}, 16)
	spanID := bytes.Repeat([]byte{0x22}, 8)
	res := &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
		kv("service.name", "checkout-jane@example.com"),
		kv("host.ip", "10.1.2.3"),
		kv("deployment.token", "deploy-token-raw"),
	}}

	treq := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		Resource: res,
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId:           traceID,
			SpanId:            spanID,
			Name:              "GET /customers/jane@example.com from 203.0.113.42 token=raw-span-token",
			StartTimeUnixNano: uint64(now.UnixNano()),
			EndTimeUnixNano:   uint64(now.Add(time.Millisecond).UnixNano()),
			Attributes: []*commonpb.KeyValue{
				kv("enduser.id", "jane-user-42"),
				kv("authorization", "Bearer rawbearertoken123"),
				kv("http.url", "https://api.example.test/users/jane@example.com?token=raw-url-token"),
				kv("client.address", "198.51.100.9"),
			},
		}}}},
	}}}
	spans := convertSpans(treq, tenant)
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}

	lreq := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: res,
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano: uint64(now.UnixNano()),
			Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "login failed for jane@example.com from 198.51.100.9 api_key=raw-api-secret"}},
			TraceId:      traceID,
			SpanId:       spanID,
			Attributes: []*commonpb.KeyValue{
				kv("user.email", "jane@example.com"),
				kv("api.key", "raw-log-key"),
				kv("server.address", "203.0.113.42"),
			},
		}}}},
	}}}
	logs := convertLogs(lreq, tenant)
	if len(logs) != 1 {
		t.Fatalf("logs = %d, want 1", len(logs))
	}

	joined := fmt.Sprintf("%+v %+v", spans, logs)
	for _, leak := range []string{
		"jane@example.com",
		"jane-user-42",
		"10.1.2.3",
		"198.51.100.9",
		"203.0.113.42",
		"deploy-token-raw",
		"raw-span-token",
		"rawbearertoken123",
		"raw-url-token",
		"raw-api-secret",
		"raw-log-key",
	} {
		if strings.Contains(joined, leak) {
			t.Fatalf("stored OTLP rows leaked raw %q:\n%s", leak, joined)
		}
	}
	for _, want := range []string{"j***@example.com", "10.1.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "[redacted]"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("stored OTLP rows missing redacted marker %q:\n%s", want, joined)
		}
	}
	if spans[0].TraceID != "11111111111111111111111111111111" || logs[0].TraceID != spans[0].TraceID {
		t.Fatalf("correlation IDs must remain usable: span=%+v log=%+v", spans[0], logs[0])
	}
	if spans[0].Attrs["authorization"] != "[redacted]" || logs[0].Attrs["api.key"] != "[redacted]" {
		t.Fatalf("credential attributes must be marker-redacted: span=%+v log=%+v", spans[0].Attrs, logs[0].Attrs)
	}
}

// A push whose resource names ANOTHER tenant is rejected at the receiver for
// traces and logs exactly like metrics (the tenant-isolation contract).
func TestOTLPTraceLogTenantMismatchRejected(t *testing.T) {
	auth := otlp.NewTokenAuthenticator(map[string]string{"tok-1": "t1"})
	denySink := otlp.Sinks{
		Metrics: otlp.SinkFunc(func(context.Context, string, *colmetricspb.ExportMetricsServiceRequest) error { return nil }),
		Traces: otlp.TraceSinkFunc(func(context.Context, string, *coltracepb.ExportTraceServiceRequest) error {
			t.Fatal("a cross-tenant trace push must never reach the sink")
			return nil
		}),
		Logs: otlp.LogSinkFunc(func(context.Context, string, *collogspb.ExportLogsServiceRequest) error {
			t.Fatal("a cross-tenant log push must never reach the sink")
			return nil
		}),
	}
	foreign := &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{
		Key: "probectl.tenant.id", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "t-other"}},
	}}}

	treq := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{Resource: foreign}}}
	if code := postSignalCode(t, otlp.TracesHTTPHandler(auth, denySink.Traces, 0), treq); code != 403 {
		t.Fatalf("cross-tenant trace push: want 403, got %d", code)
	}
	lreq := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{Resource: foreign}}}
	if code := postSignalCode(t, otlp.LogsHTTPHandler(auth, denySink.Logs, 0), lreq); code != 403 {
		t.Fatalf("cross-tenant log push: want 403, got %d", code)
	}
}

func TestOTLPTraceLogBusTenantIsAuthoritative(t *testing.T) {
	signals := otelstore.NewMemory()
	tc := NewOTLPTraceConsumer(nil, signals, testLogger())
	lc := NewOTLPLogConsumer(nil, signals, testLogger())
	now := time.Now().UTC()

	traceID := bytes.Repeat([]byte{0xAA}, 16)
	spanID := bytes.Repeat([]byte{0xBB}, 8)
	treq := &coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
			kv("probectl.tenant.id", "tenant-b"),
			kv("service.name", "checkout"),
		}},
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId: traceID, SpanId: spanID, Name: "GET /forged",
			StartTimeUnixNano: uint64(now.UnixNano()),
			EndTimeUnixNano:   uint64(now.Add(time.Millisecond).UnixNano()),
		}}}},
	}}}
	tpayload, err := proto.Marshal(treq)
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.handle(context.Background(), bus.Message{Key: bus.TenantKey("tenant-a", "replay"), Value: tpayload}); err != nil {
		t.Fatalf("trace handle: %v", err)
	}
	if tc.rejectedTenant() != 1 {
		t.Fatalf("trace rejected tenant count = %d, want 1", tc.rejectedTenant())
	}

	lreq := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
			kv("probectl.tenant.id", "tenant-b"),
			kv("service.name", "checkout"),
		}},
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano: uint64(now.UnixNano()),
			Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "forged log"}},
		}}}},
	}}}
	lpayload, err := proto.Marshal(lreq)
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.handle(context.Background(), bus.Message{Key: bus.TenantKey("tenant-a", "replay"), Value: lpayload}); err != nil {
		t.Fatalf("log handle: %v", err)
	}
	if lc.rejectedTenant() != 1 {
		t.Fatalf("log rejected tenant count = %d, want 1", lc.rejectedTenant())
	}

	if got, _ := signals.QuerySpans(context.Background(), "tenant-b", otelstore.SpanQuery{}); len(got) != 0 {
		t.Fatalf("forged span landed in victim tenant: %+v", got)
	}
	if got, _ := signals.QueryLogs(context.Background(), "tenant-b", otelstore.LogQuery{}); len(got) != 0 {
		t.Fatalf("forged log landed in victim tenant: %+v", got)
	}
	if got, _ := signals.QuerySpans(context.Background(), "tenant-a", otelstore.SpanQuery{}); len(got) != 0 {
		t.Fatalf("mismatched span should be dropped, not restamped: %+v", got)
	}
	if got, _ := signals.QueryLogs(context.Background(), "tenant-a", otelstore.LogQuery{}); len(got) != 0 {
		t.Fatalf("mismatched log should be dropped, not restamped: %+v", got)
	}
}

// postSignal POSTs a protobuf export request through the real HTTP handler
// (bearer-authenticated) and asserts 200.
func postSignal(t *testing.T, h http.Handler, req proto.Message) {
	t.Helper()
	if code := postSignalCode(t, h, req); code != http.StatusOK {
		t.Fatalf("OTLP push: want 200, got %d", code)
	}
}

// postSignalCode POSTs and returns the status code.
func postSignalCode(t *testing.T, h http.Handler, req proto.Message) int {
	t.Helper()
	body, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer tok-1")
	r.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestOTLPLogSeverityTextFollowsGovernanceAtStoreAndExport(t *testing.T) {
	const privateEmail = "alice@example.com"
	req := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano: uint64(time.Now().UnixNano()),
			SeverityText: "ERROR " + privateEmail,
			Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: privateEmail}},
		}}}},
	}}}
	rows := convertLogsWithContext(context.Background(), req, "tenant-a")
	if len(rows) != 1 || strings.Contains(rows[0].Body, privateEmail) {
		t.Fatalf("log body governance fixture failed: %+v", rows)
	}
	if strings.Contains(rows[0].SeverityText, privateEmail) {
		t.Fatalf("stored severity text bypassed tenant PII policy: %q", rows[0].SeverityText)
	}
	redactLogsForExport(context.Background(), req, "tenant-a")
	if got := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0].SeverityText; strings.Contains(got, privateEmail) {
		t.Fatalf("exported severity text bypassed tenant PII policy: %q", got)
	}
}

func TestOTLPLogSeverityTextAndTimestampAreBounded(t *testing.T) {
	req := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano: ^uint64(0),
			SeverityText: strings.Repeat("🔥", 300) + "\n",
		}}}},
	}}}
	before := time.Now().Add(-time.Second)
	rows := convertLogsWithContext(context.Background(), req, "tenant-a")
	if len(rows) != 1 {
		t.Fatalf("log conversion returned %d rows", len(rows))
	}
	if rows[0].TS.Before(before) || rows[0].TS.After(time.Now().Add(time.Second)) {
		t.Fatalf("overflowed OTLP timestamp was not normalized to ingest time: %s", rows[0].TS)
	}
	if len(rows[0].SeverityText) > 256 || !utf8.ValidString(rows[0].SeverityText) || strings.ContainsAny(rows[0].SeverityText, "\r\n") {
		t.Fatalf("stored severity text was not a bounded UTF-8 token: %q", rows[0].SeverityText)
	}
	redactLogsForExport(context.Background(), req, "tenant-a")
	if got := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0].SeverityText; len(got) > 256 || !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("exported severity text was not a bounded UTF-8 token: %q", got)
	}
}
