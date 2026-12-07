// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// otlpFailWriter always fails the store write (forces the retry + DLQ path).
type otlpFailWriter struct{ writes int }

func (w *otlpFailWriter) Write(context.Context, []tsdb.Series) error {
	w.writes++
	return errors.New("store down")
}
func (w *otlpFailWriter) Close() error { return nil }

// otlpDLQBus records DLQ publishes (Subscribe unused — tests drive handle()).
type otlpDLQBus struct {
	mu        sync.Mutex
	published []bus.Message
	failPub   bool
}

func (b *otlpDLQBus) Publish(_ context.Context, topic string, key, value []byte) error {
	if b.failPub {
		return errors.New("dlq down")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.published = append(b.published, bus.Message{Topic: topic, Key: key, Value: value})
	return nil
}
func (b *otlpDLQBus) PublishDurable(ctx context.Context, topic string, key, value []byte) error {
	return b.Publish(ctx, topic, key, value)
}
func (b *otlpDLQBus) Subscribe(context.Context, string, string, bus.Handler) error { return nil }
func (b *otlpDLQBus) Close() error                                                 { return nil }

func oneGaugeRequest(tenant string) []byte {
	rm := &metricspb.ResourceMetrics{
		ScopeMetrics: []*metricspb.ScopeMetrics{{
			Metrics: []*metricspb.Metric{{Name: "m", Data: &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{
				DataPoints: []*metricspb.NumberDataPoint{{Value: &metricspb.NumberDataPoint_AsInt{AsInt: 1}}},
			}}}},
		}},
	}
	if tenant != "" {
		rm.Resource = &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kv("probectl.tenant.id", tenant)}}
	}
	payload, _ := proto.Marshal(&colmetricspb.ExportMetricsServiceRequest{ResourceMetrics: []*metricspb.ResourceMetrics{rm}})
	return payload
}

// SCALE-003 / ARCH-002: a store-write failure is RETRIED then dead-lettered
// (original bytes, replayable) and counted — never a silent best-effort drop.
func TestOTLPMetricsDeadLettersOnStoreFailure(t *testing.T) {
	dlqBus := &otlpDLQBus{}
	reg := metrics.New("test", "abc")
	c := NewOTLPConsumer(dlqBus, &otlpFailWriter{}, testLogger()).WithMetrics(reg)
	c.dlq.sleep = func(context.Context, time.Duration) {} // no real backoff in tests

	payload := oneGaugeRequest("t-dlq")
	key := bus.TenantKey("t-dlq", "a")
	if err := c.handle(context.Background(), bus.Message{Topic: bus.OTLPMetricsTopic, Key: key, Value: payload}); err != nil {
		t.Fatalf("handle must not error the stream: %v", err)
	}

	if c.consumedCount() != 0 {
		t.Fatalf("consumed = %d, want 0 (store failed)", c.consumedCount())
	}
	if st := c.dlq.stats(); st.DeadLettered != 1 || st.Dropped != 0 || st.Retried == 0 {
		t.Fatalf("dlq stats = %+v, want 1 dead-lettered, 0 dropped, >0 retried", st)
	}
	if len(dlqBus.published) != 1 || dlqBus.published[0].Topic != bus.DeadLetterOTLPMetricsTopic {
		t.Fatalf("expected one publish to %s, got %+v", bus.DeadLetterOTLPMetricsTopic, dlqBus.published)
	}
	if string(dlqBus.published[0].Value) != string(payload) {
		t.Fatal("dead-letter must carry the ORIGINAL bytes (replayable)")
	}
	if string(dlqBus.published[0].Key) != string(key) {
		t.Fatal("dead-letter must preserve the tenant key")
	}
	// Surfaced at /metrics.
	if reg.Counter("probectl_otlp_metrics_dead_lettered_total", "").Value() != 1 {
		t.Fatal("dead-letter counter must be surfaced in the metrics registry")
	}
}

// When the DLQ publish fails, count the attempt and leave the source uncommitted.
func TestOTLPMetricsDropWhenDLQAlsoFails(t *testing.T) {
	c := NewOTLPConsumer(&otlpDLQBus{failPub: true}, &otlpFailWriter{}, testLogger())
	c.dlq.sleep = func(context.Context, time.Duration) {}
	if err := c.handle(context.Background(), bus.Message{Topic: bus.OTLPMetricsTopic, Key: bus.TenantKey("t", "a"), Value: oneGaugeRequest("")}); !errors.Is(err, bus.ErrDeadLetterUnavailable) {
		t.Fatalf("store and DLQ failure must keep OTLP pending: %v", err)
	}
	if st := c.dlq.stats(); st.Dropped != 1 || st.DeadLettered != 0 {
		t.Fatalf("dlq stats = %+v, want 1 dropped (DLQ publish failed)", st)
	}
}

func TestOTLPMetricsContextCancelUnknownOutcomeDoesNotDLQ(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	dlqBus := &otlpDLQBus{}
	c := NewOTLPConsumer(dlqBus, &otlpFailWriter{}, testLogger())
	c.dlq.sleep = func(context.Context, time.Duration) {}

	err := c.handle(ctx, bus.Message{Key: bus.TenantKey("t-cancel", "a"), Value: oneGaugeRequest("t-cancel")})
	if err == nil {
		t.Fatal("handle returned nil for an unknown canceled OTLP write outcome")
	}
	if st := c.dlq.stats(); st.DeadLettered != 0 || st.Dropped != 0 || len(dlqBus.published) != 0 {
		t.Fatalf("unknown outcome must not DLQ/drop: stats=%+v published=%d", st, len(dlqBus.published))
	}
}

func TestOTLPDLQAccountsEverySignal(t *testing.T) {
	for _, tc := range []struct {
		signal       string
		dlqTopic     string
		ledgerSignal string
	}{
		{signal: "metrics", dlqTopic: bus.DeadLetterOTLPMetricsTopic, ledgerSignal: "otlp_metrics"},
		{signal: "traces", dlqTopic: bus.DeadLetterOTLPTracesTopic, ledgerSignal: "otlp_traces"},
		{signal: "logs", dlqTopic: bus.DeadLetterOTLPLogsTopic, ledgerSignal: "otlp_logs"},
	} {
		t.Run(tc.signal, func(t *testing.T) {
			reg := metrics.New("test", "abc")
			ledger := newIntegrityLedger(tc.ledgerSignal)
			ledger.withMetrics(reg)
			dlqBus := &otlpDLQBus{}
			dlq := newOTLPDLQ(dlqBus, tc.signal, testLogger(), ledger)
			dlq.withMetrics(reg)
			dlq.maxRetries = 1
			dlq.sleep = func(context.Context, time.Duration) {}

			source, ok := bus.SourceTopicForDeadLetter(tc.dlqTopic)
			if !ok {
				t.Fatalf("no source topic for %s", tc.dlqTopic)
			}
			msg := bus.Message{Topic: source, Key: bus.TenantKey("tenant-"+tc.signal, "agent-a"), Value: []byte("original-" + tc.signal)}
			attempts := 0
			stored, err := dlq.process(context.Background(), msg, func(context.Context) error {
				attempts++
				return errors.New("store down")
			})
			if err != nil {
				t.Fatalf("dead-lettered store failure must be handled: %v", err)
			}
			if stored {
				t.Fatal("stored = true after permanent store failure")
			}
			if attempts != 2 {
				t.Fatalf("write attempts = %d, want 2 (initial + one bounded retry)", attempts)
			}
			if st := dlq.stats(); st.Retried != 1 || st.DeadLettered != 1 || st.Dropped != 0 {
				t.Fatalf("dlq stats = %+v, want retried=1 dead-lettered=1 dropped=0", st)
			}
			if st := ledger.stats(); st.DeadLettered != 1 || st.Dropped != 0 {
				t.Fatalf("ledger stats = %+v, want dead-lettered=1 dropped=0", st)
			}
			if got := reg.Counter("probectl_otlp_"+tc.signal+"_dead_lettered_total", "").Value(); got != 1 {
				t.Fatalf("dead-letter counter = %d, want 1", got)
			}
			if got := reg.Counter("probectl_pipeline_"+tc.ledgerSignal+"_dead_lettered_total", "").Value(); got != 1 {
				t.Fatalf("pipeline dead-letter counter = %d, want 1", got)
			}
			if len(dlqBus.published) != 1 {
				t.Fatalf("published DLQ messages = %d, want 1", len(dlqBus.published))
			}
			got := dlqBus.published[0]
			if got.Topic != tc.dlqTopic || string(got.Key) != string(msg.Key) || string(got.Value) != string(msg.Value) {
				t.Fatalf("dead-letter must preserve topic/key/original bytes: got %+v want topic=%s key=%q value=%q",
					got, tc.dlqTopic, string(msg.Key), string(msg.Value))
			}

			dropReg := metrics.New("test", "abc")
			dropLedger := newIntegrityLedger(tc.ledgerSignal)
			dropLedger.withMetrics(dropReg)
			dropDLQ := newOTLPDLQ(&otlpDLQBus{failPub: true}, tc.signal, testLogger(), dropLedger)
			dropDLQ.withMetrics(dropReg)
			dropDLQ.maxRetries = 0
			dropDLQ.sleep = func(context.Context, time.Duration) {}

			stored, err = dropDLQ.process(context.Background(), msg, func(context.Context) error {
				return errors.New("store down")
			})
			if !errors.Is(err, bus.ErrDeadLetterUnavailable) {
				t.Fatalf("store and DLQ failure must keep the OTLP source pending: %v", err)
			}
			if stored {
				t.Fatal("stored = true after store+DLQ failure")
			}
			if st := dropDLQ.stats(); st.DeadLettered != 0 || st.Dropped != 1 {
				t.Fatalf("drop dlq stats = %+v, want dead-lettered=0 dropped=1", st)
			}
			if st := dropLedger.stats(); st.DeadLettered != 0 || st.Dropped != 1 {
				t.Fatalf("drop ledger stats = %+v, want dead-lettered=0 dropped=1", st)
			}
			if got := dropReg.Counter("probectl_otlp_"+tc.signal+"_dropped_total", "").Value(); got != 1 {
				t.Fatalf("drop counter = %d, want 1", got)
			}
			if got := dropReg.Counter("probectl_pipeline_"+tc.ledgerSignal+"_dropped_total", "").Value(); got != 1 {
				t.Fatalf("pipeline drop counter = %d, want 1", got)
			}
		})
	}
}

// A siloed OTLP source must never land in a pooled DLQ. The replay tool uses
// the DLQ topic to recover the original lane, so the source namespace is part
// of the isolation boundary (docs/guardrails.md G7-1).
func TestOTLPDLQPreservesSourceLaneAndRefusesUnknownTopic(t *testing.T) {
	for _, tc := range []struct {
		name, source, pooledDLQ string
	}{
		{"metrics", bus.OTLPMetricsTopic, bus.DeadLetterOTLPMetricsTopic},
		{"traces", bus.OTLPTracesTopic, bus.DeadLetterOTLPTracesTopic},
		{"logs", bus.OTLPLogsTopic, bus.DeadLetterOTLPLogsTopic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := bus.TopicFor("tenant-a", tc.source)
			if err != nil {
				t.Fatal(err)
			}
			b := &otlpDLQBus{}
			d := newOTLPDLQ(b, tc.name, testLogger(), newIntegrityLedger("otlp_"+tc.name))
			d.maxRetries = 0
			msg := bus.Message{Topic: source, Key: bus.TenantKey("tenant-a", "agent"), Value: []byte("original")}
			stored, err := d.process(context.Background(), msg, func(context.Context) error { return errors.New("store down") })
			if err != nil || stored || len(b.published) != 1 {
				t.Fatalf("siloed source not dead-lettered: stored=%t err=%v published=%+v", stored, err, b.published)
			}
			want, err := bus.DeadLetterTopicFor(source)
			if err != nil {
				t.Fatal(err)
			}
			got := b.published[0].Topic
			if got != want || got == tc.pooledDLQ {
				t.Fatalf("siloed source %q went to %q, want %q", source, got, want)
			}
			if replay, ok := bus.SourceTopicForDeadLetter(got); !ok || replay != source {
				t.Fatalf("DLQ %q replays to %q (ok=%t), want %q", got, replay, ok, source)
			}

			unknown := bus.Message{Topic: "unknown", Key: msg.Key, Value: msg.Value}
			if _, err := d.process(context.Background(), unknown, func(context.Context) error { return errors.New("store down") }); err == nil {
				t.Fatal("unknown source topic was accepted for DLQ routing")
			}
			if len(b.published) != 1 {
				t.Fatalf("unknown source published to a DLQ: %+v", b.published)
			}
		})
	}
}
