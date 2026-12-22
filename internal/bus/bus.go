// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/nats-io/nats.go"
)

// NetworkResultsTopic is the topic for network-plane probe results (S6). The
// convention is probectl.<type>.results / probectl.<type>.events.
const NetworkResultsTopic = "probectl.network.results"

// BGPEventsTopic carries routing-security signals from the BGP analyzer bridge
// (S14), tenant-tagged via the message key. BGP intentionally has no dead-letter
// topic: a correlation failure is returned to the bus so the source offset stays
// uncommitted and Kafka redelivers the event. Declare a BGP DLQ only alongside a
// real bounded-retry producer and replay consumer.
const BGPEventsTopic = "probectl.bgp.events"

// EBPFFlowsTopic carries L3/L4 flow + service-edge batches from the eBPF host
// agent (S20), tenant-tagged via the message key. Payload: ebpfv1.FlowBatch.
const EBPFFlowsTopic = "probectl.ebpf.flows"

// OTLPMetricsTopic carries OTLP metrics ingested by the OTLP receiver (S22),
// tenant-tagged via the message key. Payload: a marshaled OTLP
// ExportMetricsServiceRequest.
const OTLPMetricsTopic = "probectl.otlp.metrics"

// OTLPTracesTopic / OTLPLogsTopic carry the other two OTLP signals
// (ARCH-001, Sprint 22) — same tenant-keyed contract as metrics.
const (
	OTLPTracesTopic = "probectl.otlp.traces"
	OTLPLogsTopic   = "probectl.otlp.logs"
)

// FlowEventsTopic carries normalized device-flow batches (NetFlow v5/v9, IPFIX,
// sFlow v5) from the flow collector (S38), tenant-tagged via the message key.
// Payload: flowv1.FlowBatch. The control plane consumes it, enriches ASN/geo
// (S15), and persists to ClickHouse (internal/store/flowstore).
const FlowEventsTopic = "probectl.flow.events"

// FlowIngestQualityTopic carries bounded, secret-free current quality
// receipts for ACL-accepted flow exporters. Payload:
// flowv1.FlowIngestQualityBatch.
const FlowIngestQualityTopic = "probectl.flow.ingest-quality"

// DeviceMetricsTopic carries normalized device-telemetry batches (SNMP polls +
// gNMI/OpenConfig subscriptions, S39) from the device collector, tenant-tagged
// via the message key. Payload: devicev1.DeviceMetricBatch. The control plane
// consumes it and lands the samples in the TSDB.
const DeviceMetricsTopic = "probectl.device.metrics"

// DeviceCountersTopic preserves original typed SNMP counters, including
// decreases, for capacity processing independently of the legacy TSDB filter.
// Payload: devicev1.DeviceMetricBatch; consumers must use exact_counter and
// independently verify current sender/source authority, never the legacy value.
const DeviceCountersTopic = "probectl.device.counters"

// DeviceNeighborsTopic carries bounded, read-only LLDP/CDP snapshots from the
// device collector. Payload: devicev1.DeviceNeighborSnapshot.
const DeviceNeighborsTopic = "probectl.device.neighbors"

// DeviceCollectionOutcomesTopic carries bounded per-configured-target
// readiness receipts. Payload: devicev1.DeviceCollectionOutcomeBatch.
const DeviceCollectionOutcomesTopic = "probectl.device.collection-outcomes"

// DeviceTrapEventsTopic carries authenticated, normalized SNMP trap events from
// the device collector's trap receiver (RTP-10), tenant-tagged via the message
// key. Payload: devicev1.DeviceTrapEventBatch. The agent deduplicates replays
// (fingerprint) before publishing, so a retransmitted trap never re-emits.
const DeviceTrapEventsTopic = "probectl.device.trap-events"

// EndpointResultsTopic carries DEM results from the endpoint agent (S37) — WiFi /
// gateway / last-mile / session signals and the slowdown attribution — tenant-
// tagged via the message key. Payload: resultv1.Result (the canonical canary
// result schema), so it flows through the same pipeline → TSDB path.
const EndpointResultsTopic = "probectl.endpoint.results"

// DeadLetterDeviceTopic receives device-metric messages whose TSDB write
// exhausted retries (Sprint 14, SCALE-008 residual) — tenant-keyed,
// replayable, same contract as the results DLQ.
const DeadLetterDeviceTopic = "probectl.deadletter.device"

// DeadLetterFlowTopic receives flow-event batches whose store insert exhausted
// retries (CORRECT-010 / SCALE-005) — the ORIGINAL flowv1.FlowBatch bytes,
// tenant-keyed, replayable. Same contract as the device + results DLQs: the
// flow plane is now at real parity with the result pipeline, not merely
// claiming to be.
const DeadLetterFlowTopic = "probectl.deadletter.flow"

// DeadLetterResultsTopic receives result messages whose store write failed
// after bounded retries (U-019): the ORIGINAL serialized record, tenant-keyed,
// replayable. Telemetry loss is never silent — dead-lettering is counted and
// logged; operators alert on this topic's depth.
const DeadLetterResultsTopic = "probectl.deadletter.results"

// DeadLetterOTLP{Metrics,Traces,Logs}Topic receive externally-ingested OTLP
// messages whose store write exhausted retries (SCALE-003 / ARCH-002) — the
// ORIGINAL marshaled Export*ServiceRequest, tenant-keyed, replayable. Same
// contract as the results DLQ; one topic PER signal because each replays into
// its own consumer + store (a metrics payload can't be decoded by the trace
// consumer).
const (
	DeadLetterOTLPMetricsTopic = "probectl.deadletter.otlp.metrics"
	DeadLetterOTLPTracesTopic  = "probectl.deadletter.otlp.traces"
	DeadLetterOTLPLogsTopic    = "probectl.deadletter.otlp.logs"
)

// RUMEventsTopic carries real-user page views from the RUM beacon ingest
// (S47b) — validated, consent-gated, PII-redacted at the edge — tenant-tagged
// via the message key. Payload: resultv1.Result (canary_type "rum"; the
// canonical schema), so RUM flows through the same pipeline → TSDB path.
const RUMEventsTopic = "probectl.rum.events"

// AllTopics is the single registry of every topic a shipped producer publishes
// to (RTP-01). The control plane ensures all of them at boot so that on a broker
// with auto.create.topics.enable=false no plane — eBPF flows, flow
// ingest-quality, LLDP/CDP neighbors, device collection outcomes, OTLP
// traces/logs, or the flow/device/OTLP dead-letters — silently loses data. The
// gate test diffs this against the control plane's ensure list, so a new
// producer topic cannot be added without also being ensured.
func AllTopics() []string {
	topics := append([]string(nil), TenantLaneTopics()...)
	seen := map[string]bool{}
	for _, t := range topics {
		seen[t] = true
	}
	// The dead-letter topics are DERIVED from the lane→DLQ source of truth
	// (deadLetterBySource) so a lane whose DLQ name is computed at runtime — e.g.
	// the endpoint/RUM sub-DLQs `...results.endpoint`/`.rum` — is ensured, not
	// just the bare constants (RTP-01 reopen). Order is fixed for determinism.
	for _, dlq := range deadLetterTopicsSorted() {
		if !seen[dlq] {
			topics = append(topics, dlq)
			seen[dlq] = true
		}
	}
	return topics
}

// deadLetterTopicsSorted returns the distinct pooled dead-letter topics in a
// stable order.
func deadLetterTopicsSorted() []string {
	seen := map[string]bool{}
	var out []string
	for _, dlq := range deadLetterBySource {
		if !seen[dlq] {
			out = append(out, dlq)
			seen[dlq] = true
		}
	}
	sort.Strings(out)
	return out
}

// TenantLaneTopics is the subset of AllTopics that is published PER TENANT and
// therefore namespaced for siloed/hybrid tenants (RTP-01). The dead-letter
// topics are deployment-shared, not per-tenant, so they are ensured once (via
// AllTopics) and not namespaced.
func TenantLaneTopics() []string {
	return []string{
		NetworkResultsTopic, EndpointResultsTopic, RUMEventsTopic,
		FlowEventsTopic, FlowIngestQualityTopic,
		DeviceMetricsTopic, DeviceCountersTopic, DeviceNeighborsTopic, DeviceCollectionOutcomesTopic,
		DeviceTrapEventsTopic,
		EBPFFlowsTopic, BGPEventsTopic,
		OTLPMetricsTopic, OTLPTracesTopic, OTLPLogsTopic,
	}
}

// Message is one bus record. Key partitions the record (the tenant id, so a
// tenant's results stay ordered and co-located — pooled tenant-tagging).
type Message struct {
	Topic string
	Key   []byte
	Value []byte
	// DeliveryID names the broker record, constant across redelivery:
	// "<bus>:<lane>:<number>@<when the broker took it, in Unix ms>". Billing uses
	// it only after tenant verification and a successful store write.
	DeliveryID string
}

// Handler processes a consumed message.
type Handler func(ctx context.Context, msg Message) error

// Bus is the result/event transport. Payloads are Protobuf.
type Bus interface {
	// Publish sends value to topic, partitioned by key.
	Publish(ctx context.Context, topic string, key, value []byte) error
	// Subscribe consumes topic in the given consumer group, invoking handler for
	// each message until ctx is canceled. It blocks.
	Subscribe(ctx context.Context, topic, group string, handler Handler) error
	// Close releases resources.
	Close() error
}

// DurablePublisher confirms one record reached its broker before the caller
// acknowledges an upstream source message. Async Publish and a later Flush
// cannot attribute a failed broker acknowledgement to this particular record.
type DurablePublisher interface {
	PublishDurable(ctx context.Context, topic string, key, value []byte) error
}

// ErrRetryableDelivery marks an infrastructure failure whose source record
// must remain pending beyond the ordinary poison redelivery budget.
var ErrRetryableDelivery = errors.New("bus: retryable delivery failure")

// RetryableDelivery preserves the cause while marking a record as pending.
func RetryableDelivery(err error) error {
	return fmt.Errorf("%w: %w", ErrRetryableDelivery, err)
}

// ErrDeadLetterUnavailable marks a validated source record that could not be
// persisted or broker-confirmed on its dead-letter lane. A consumer must keep
// retrying it past the ordinary poison budget until the lane recovers.
var ErrDeadLetterUnavailable = errors.New("bus: dead-letter lane unavailable")

// DeadLetterUnavailable keeps the underlying failure available to operators
// while allowing a transport to distinguish an outage from a poison record.
func DeadLetterUnavailable(err error) error {
	return RetryableDelivery(fmt.Errorf("%w: %w", ErrDeadLetterUnavailable, err))
}

// PublishDurable fails closed when a bus cannot confirm a single record. A
// source consumer may then leave its offset uncommitted for redelivery.
func PublishDurable(ctx context.Context, b Bus, topic string, key, value []byte) error {
	if b == nil {
		return errors.New("bus: durable publisher is unavailable")
	}
	p, ok := b.(DurablePublisher)
	if !ok {
		return errors.New("bus: per-record broker confirmation is unavailable")
	}
	return p.PublishDurable(ctx, topic, key, value)
}

// Flusher is an optional Bus capability: block until everything published so
// far is durable/processed (or ctx expires). The async Kafka bus waits for
// broker acknowledgments; the in-memory bus waits until subscriber handlers
// have finished records already accepted by Publish. Callers that need a
// durability barrier before acking upstream (CORRECT-004 / RESIL-002)
// type-assert for it and treat a missing implementation as "already durable".
type Flusher interface {
	Flush(ctx context.Context) error
}

// GroupJanitor is an optional Bus capability: list the consumer groups nobody
// is consuming and delete them (DPR-109). The per-replica view groups are named
// after the process that owns them, so every restart and every rolling upgrade
// abandons a full set of them; without a sweep they accumulate on the broker
// and every lag dashboard reads them as enormous, permanent backlogs. A bus
// that cannot introspect groups simply does not implement this.
type GroupJanitor interface {
	// ListEmptyGroups returns groups the broker reports with no members.
	ListEmptyGroups(ctx context.Context) ([]string, error)
	// DeleteGroups removes groups and their committed offsets, returning the
	// ones actually deleted.
	DeleteGroups(ctx context.Context, groups []string) ([]string, error)
}

// SubscriberWaiter is an optional Bus capability: block until at least n
// subscribers are registered on a topic (or ctx is done). The in-memory bus is
// a LIVE pub/sub — it only delivers to subscribers present at publish time — so
// a producer that starts a consumer goroutine and then publishes must
// SYNCHRONIZE on the consumer's registration rather than sleep a guessed
// duration (TEST-002 / SCALE-003: a fixed sleep is non-deterministic under
// load and silently drops the messages published in the race window). Callers
// type-assert for it; on a bus without it (Kafka, where the broker persists
// and a group joins independently) the wait is unnecessary, so a missing
// implementation is treated as "ready".
type SubscriberWaiter interface {
	WaitForSubscribers(ctx context.Context, topic string, n int) bool
}

// StatsReporter is an optional Bus capability: the producer/consumer counters
// a deployment watches on /metrics. It exists as an INTERFACE rather than a
// concrete type because the metrics used to be registered only for the Kafka
// bus: any other transport silently published no bus counters at all, so the
// dashboard an operator relies on would have gone blank when they changed
// transports (DPR-119/P5 — readiness and observability must not depend on
// which implementation happens to be wired).
type StatsReporter interface {
	Stats() PublishStats
}

// LagReporter is an optional Bus capability: how far behind the bus this
// process's consumers are.
//
// DPR-141: every other integrity counter describes what happened to records the
// consumer RECEIVED. A consumer that has stopped consuming receives nothing, so
// every one of those counters flatlines — which is exactly what a quiet system
// looks like. Lag is the one number that separates "nothing to do" from "falling
// behind", and nothing exposed it.
//
// ok is false when the transport cannot report lag, so an operator sees an
// explicit "unavailable" rather than a zero that reads as healthy.
type LagReporter interface {
	// ConsumerLag reports the largest number of records not yet consumed across
	// every assignment this process holds, and how many assignments that covers.
	ConsumerLag() (maxLag int64, assignments int, ok bool)
}

// PublishFailureReporter is an optional Bus capability: the cumulative count of
// records that Publish ACCEPTED but that never reached the broker (failed after
// the client's retries, or shed at a full buffer), plus the last such error.
// An asynchronous bus returns nil from Publish long before the broker answers,
// so a producer that wants to know its records were delivered flushes and then
// reads these counters (DPR-071: the eBPF agent published oversized batches for
// hours while logging "emitted" — the rejections were only ever counted here).
type PublishFailureReporter interface {
	PublishFailures() (failed, shed uint64, last error)
}

// NoSubscriberReporter is an optional Bus capability: the cumulative count of
// records a publish discarded because the topic had NO subscriber at publish
// time. The in-memory lightweight bus is a LIVE pub/sub with no backlog, so a
// publish with no co-located consumer is an immediate, unrecoverable loss
// rather than a buffered record — in a STANDALONE collector process (memory
// mode, nothing subscribing in-process) that is every batch (ING-19). A
// networked broker persists independently of any live consumer, so it has
// nothing to report here and does not implement this; callers type-assert for
// it and treat a missing implementation as "not an in-process bus".
type NoSubscriberReporter interface {
	NoSubscriberDrops() uint64
}

// namespaceRe is the shape a per-tenant topic namespace must have (S-T2,
// siloed bus isolation): lowercase alphanumerics and hyphens, no dots — it
// becomes one topic segment.
var namespaceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Compose provisions one tenant principal per registry namespace (t-<slug>).
// A direct producer must use that same shape, or its login cannot be granted
// an exact lane ACL by the broker.
var tenantProducerNamespaceRe = regexp.MustCompile(`^t-[a-z0-9][a-z0-9-]{0,60}$`)

// ValidNamespace reports whether ns can namespace topics ("" = shared).
func ValidNamespace(ns string) bool { return ns == "" || namespaceRe.MatchString(ns) }

// TopicFor namespaces a base topic for a siloed tenant (S-T2):
// TopicFor("t-acme", "probectl.network.results") = "probectl.t-acme.network.results".
// An empty namespace returns the shared topic (pooled). A NON-empty invalid
// namespace is an ERROR (RED-006 — fail closed): a siloed tenant's traffic
// must never silently degrade onto the shared lane because its namespace was
// malformed.
func TopicFor(namespace, base string) (string, error) {
	if namespace == "" {
		return base, nil
	}
	if !namespaceRe.MatchString(namespace) {
		return "", fmt.Errorf("bus: invalid topic namespace %q (must match %s) — refusing shared-lane fallback", namespace, namespaceRe.String())
	}
	rest, ok := strings.CutPrefix(base, "probectl.")
	if !ok {
		return "", fmt.Errorf("bus: topic %q is not namespaceable (no probectl. prefix)", base)
	}
	return "probectl." + namespace + "." + rest, nil
}

// New builds a Bus for the given mode.
//
//	memory  VOLATILE lightweight: in-process, nothing survives a restart.
//	        Development and tests ONLY — never a production transport.
//	nats    DURABLE lightweight (DPR-119): one small NATS server with
//	        JetStream. Records are on disk and a consumer's position survives a
//	        restart and a rolling upgrade.
//	kafka   the default at scale.
//
// Both networked modes enforce the same transport policy (U-010): TLS and
// credentials, unless the explicit dev-only AllowPlaintext flag is set.
func New(mode string, brokers []string, sec Security, memOpts ...MemoryOption) (Bus, error) {
	switch mode {
	case "", "memory":
		return NewMemory(memOpts...), nil
	case "nats":
		if len(brokers) == 0 {
			return nil, fmt.Errorf("bus: nats mode requires %s (one or more nats:// or tls:// server URLs)", sec.key("BROKERS"))
		}
		if err := sec.ValidateForMode("nats"); err != nil {
			return nil, err
		}
		opts, err := sec.natsOpts()
		if err != nil {
			return nil, err
		}
		return NewNATS(brokers, sec.Stream, sec.MaxBufferedRecords, opts...)
	case "kafka":
		if len(brokers) == 0 {
			return nil, fmt.Errorf("bus: kafka mode requires %s", sec.key("BROKERS"))
		}
		if err := sec.ValidateForMode("kafka"); err != nil {
			return nil, err
		}
		opts, err := sec.kgoOpts()
		if err != nil {
			return nil, err
		}
		return NewKafka(brokers, sec.MaxBufferedRecords, opts...)
	default:
		return nil, fmt.Errorf("bus: unknown mode %q (want memory|nats|kafka)", mode)
	}
}

// NewTenantProducer builds the bus for a process that publishes for exactly one
// tenant and never consumes or administers broker streams. On NATS, its
// authenticated user is the lane namespace; the broker must grant that user
// publish on only probectl.<namespace>.> and subscribe on only its private
// reply inbox. The consumer resolves the namespace to the tenant registry,
// rather than treating a producer-supplied key or payload as authority
// (docs/guardrails.md G7-1, G7-12).
func NewTenantProducer(mode string, brokers []string, sec Security, tenantID, namespace string) (Bus, error) {
	if mode != "nats" {
		return New(mode, brokers, sec)
	}
	if tenantID == "" || !tenantProducerNamespaceRe.MatchString(namespace) {
		return nil, errors.New("bus: nats tenant producer requires a tenant id and valid nonempty bus namespace")
	}
	if !sec.TLSEnabled || sec.AllowPlaintext {
		return nil, errors.New("bus: nats tenant producer requires TLS without a plaintext override")
	}
	user := "tenant-" + namespace
	if sec.SASLUser != user || sec.SASLPassword == "" || (sec.SASLMechanism != "" && sec.SASLMechanism != "plain") {
		return nil, fmt.Errorf("bus: nats tenant producer requires the tenant-%s broker principal and a password", namespace)
	}
	if len(brokers) == 0 {
		return nil, fmt.Errorf("bus: nats mode requires %s (one or more tls:// server URLs)", sec.key("BROKERS"))
	}
	if err := sec.ValidateForMode("nats"); err != nil {
		return nil, err
	}
	opts, err := sec.natsOpts()
	if err != nil {
		return nil, err
	}
	opts = append(opts, nats.CustomInboxPrefix("_INBOX."+user))
	b, err := NewNATS(brokers, sec.Stream, sec.MaxBufferedRecords, opts...)
	if err != nil {
		return nil, err
	}
	b.producerNamespace = namespace
	b.producerTenant = tenantID
	return b, nil
}

// CheckStandalone checks the bus of a collector that runs on its own. The
// in-process memory bus delivers only to a consumer in the SAME process, which
// such a collector does not have, so every batch published to it is dropped
// (ING-19; counted via NoSubscriberReporter). A collector nobody gave a bus
// therefore refuses to start: it used to run, report itself ready and deliver
// nothing. Choosing memory by name still works, to try a collector out, with a
// LOUD warning. component names the binary for the operator.
func CheckStandalone(log *slog.Logger, component, mode string) error {
	switch mode {
	case "":
		return fmt.Errorf("%s: no bus is configured, so nothing would be delivered: set bus.mode to nats or kafka and name its brokers (memory tries the collector out and sends nothing)", component)
	case "memory":
		if log != nil {
			log.Warn("bus mode is the VOLATILE in-process memory bus: telemetry is DROPPED unless a consumer runs in THIS process — a standalone collector delivers nothing. Set a durable bus (PROBECTL_*_BUS_MODE=nats|kafka with brokers) for anything but an embedded single-process or test run.",
				"component", component,
				"bus_mode", "memory")
		}
	}
	return nil
}

// TenantBuckets is the sub-partition fan per tenant (Sprint 15, SCALE-007).
const TenantBuckets = 16

// TenantKey builds the partition key for tenant-owned records. With entropy
// (normally the AGENT id) it appends a stable hash bucket — tenant|bN — so a
// single large tenant spreads across up to TenantBuckets partitions instead
// of hot-spotting one (SCALE-007).
//
// Ordering trade-off, stated: per-tenant TOTAL order narrows to per-bucket
// order. Because the entropy is the agent id, each AGENT's stream keeps its
// FIFO (the order consumers actually rely on — per-key shard dispatch and
// Kafka partition order both follow the key); cross-agent interleaving within
// a tenant was never guaranteed under concurrent agents anyway. Empty entropy
// = the plain tenant key (single-writer planes keep total order).
func TenantKey(tenantID, entropy string) []byte {
	if entropy == "" {
		return []byte(tenantID)
	}
	var h uint32 = 2166136261 // FNV-1a, matching the consumer shard hash
	for i := 0; i < len(entropy); i++ {
		h ^= uint32(entropy[i])
		h *= 16777619
	}
	b := h % TenantBuckets
	return []byte(tenantID + "|b" + string(rune('a'+b)))
}

// TenantFromKey returns the authenticated tenant portion of a bus key produced
// by TenantKey. Plain tenant keys remain valid for single-writer topics. Only
// the exact |b[a-p] suffix is stripped; a malformed suffix stays part of the
// key so downstream tenant/payload comparison rejects it instead of guessing.
func TenantFromKey(key []byte) string {
	s := string(key)
	if len(s) < 3 || s[len(s)-3:len(s)-1] != "|b" {
		return s
	}
	bucket := s[len(s)-1]
	if bucket < 'a' || bucket >= 'a'+TenantBuckets {
		return s
	}
	return s[:len(s)-3]
}

// deadLetterBySource is the bijective lane→dead-letter mapping (Foundation-Loop
// S-f02d4e59). Each ingest lane parks its exhausted records on its OWN
// dead-letter topic, so a dead letter carries its originally-bound lane
// authority and replay re-enters the exact lane it left — the endpoint lane
// re-verifies agent bindings, tenant-bound lanes re-bind, and a record can
// never be laundered into the trusted network lane by a round trip through
// the DLQ. The network lane keeps the legacy shared name so pre-existing
// parked records remain replayable (the replayer re-verifies that residue).
var deadLetterBySource = map[string]string{
	NetworkResultsTopic:  DeadLetterResultsTopic,
	EndpointResultsTopic: DeadLetterResultsTopic + ".endpoint",
	RUMEventsTopic:       DeadLetterResultsTopic + ".rum",
	FlowEventsTopic:      DeadLetterFlowTopic,
	DeviceMetricsTopic:   DeadLetterDeviceTopic,
	OTLPMetricsTopic:     DeadLetterOTLPMetricsTopic,
	OTLPTracesTopic:      DeadLetterOTLPTracesTopic,
	OTLPLogsTopic:        DeadLetterOTLPLogsTopic,
}

// DeadLetterTopicFor returns the dead-letter topic for an ingest lane topic,
// including namespaced (siloed) lanes: a siloed lane's dead letters rest on a
// namespaced DLQ topic under the SAME tenant-bound ACLs as the lane itself,
// never on a pooled topic. Unknown topics are an error (fail closed).
func DeadLetterTopicFor(sourceTopic string) (string, error) {
	if dlq, ok := deadLetterBySource[sourceTopic]; ok {
		return dlq, nil
	}
	ns, base, ok := splitNamespaced(sourceTopic)
	if ok {
		if dlq, mapped := deadLetterBySource[base]; mapped {
			return TopicFor(ns, dlq)
		}
	}
	return "", fmt.Errorf("bus: no dead-letter topic for lane %q (fail closed)", sourceTopic)
}

// SourceTopicForDeadLetter inverts DeadLetterTopicFor, again including
// namespaced dead-letter topics.
func SourceTopicForDeadLetter(dlqTopic string) (string, bool) {
	for src, dlq := range deadLetterBySource {
		if dlq == dlqTopic {
			return src, true
		}
	}
	ns, base, ok := splitNamespaced(dlqTopic)
	if !ok {
		return "", false
	}
	for src, dlq := range deadLetterBySource {
		if dlq == base {
			namespaced, err := TopicFor(ns, src)
			if err != nil {
				return "", false
			}
			return namespaced, true
		}
	}
	return "", false
}

// splitNamespaced decomposes "probectl.<ns>.<rest>" into (ns, "probectl.<rest>")
// when <ns> is a valid namespace and the base is a known probectl topic shape.
func splitNamespaced(topic string) (ns, base string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(topic, "probectl.")
	if !hasPrefix {
		return "", "", false
	}
	seg, tail, found := strings.Cut(rest, ".")
	if !found || !namespaceRe.MatchString(seg) {
		return "", "", false
	}
	return seg, "probectl." + tail, true
}
