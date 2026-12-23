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
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// NATS is the DURABLE LIGHTWEIGHT bus: NATS with JetStream (DPR-119).
//
// The product advertised a "lightweight mode" for small deployments beside the
// Kafka default, and shipped only an in-process memory bus that loses every
// record when the process exits. So a deployment that wanted anything smaller
// than Kafka had no supported option at all — the chart's own README says
// volatile modes are unsupported for durable use, and it was right.
//
// The two are now named separately and never conflated:
//
//	volatile lightweight  — mode "memory": single process, nothing survives a
//	                        restart. Development and tests ONLY.
//	durable lightweight   — mode "nats": one small broker, records on disk,
//	                        durable consumers whose position survives a restart
//	                        and a rolling upgrade. Production-supportable.
//
// Everything the Kafka transport promises, this promises, because the same
// pipeline runs on top of it:
//
//   - a topic is a subject and a stream of its own, so per-tenant lanes stay
//     separate and a siloed tenant's records never share a lane with anyone;
//   - the record KEY (the authenticated tenant attribution that
//     internal/pipeline verifies) travels in a header, because NATS has no
//     partition key — a record without it is still delivered and still fails
//     tenant verification, exactly as an unkeyed Kafka record does;
//   - delivery is at-least-once and VERIFIED, never assumed (the DPR-071
//     contract): Publish is asynchronous and bounded, every publish is
//     acknowledged by the server, failures are counted and reportable, and
//     Flush is the durability barrier;
//   - a consumer group is a durable consumer, its position lives on the server,
//     and a message is acknowledged only after the handler returns nil;
//   - abandoned per-replica view consumers are sweepable (DPR-109), and the
//     server also expires them on its own after an inactivity threshold.
type NATS struct {
	conn   *nats.Conn
	js     jetstream.JetStream
	stream StreamPolicy
	// A tenant producer cannot consume, administer streams or publish outside
	// its broker-ACL-bound lane. The namespace maps to a tenant in the registry.
	producerNamespace string
	producerTenant    string

	workers    int
	maxPending int
	maxDeliver int // bounded redelivery: a poison record is terminated after this many attempts (ING-12)

	produced       atomic.Uint64
	failed         atomic.Uint64
	shed           atomic.Uint64
	handlerErr     atomic.Uint64
	handlerPanic   atomic.Uint64 // handler panics recovered (ING-40 — counted, never a process crash)
	handlerLost    atomic.Uint64 // poison records terminated after exhausting MaxDeliver — a counted loss, never silent
	ackErrors      atomic.Uint64 // JetStream ACK confirmations that failed (DPR-507)
	ackUnconfirmed atomic.Uint64 // cumulative processed messages left for broker redelivery after all confirmations failed
	nakErrors      atomic.Uint64 // JetStream NAK sends that failed (DPR-507)
	nakUnconfirmed atomic.Uint64 // cumulative handler-error messages left for AckWait after all NAK sends failed
	inflight       atomic.Int64
	lastFailure    atomic.Pointer[produceFailure]

	lagBook // DPR-141: how far behind its subscriptions are

	mu      sync.Mutex
	streams map[string]struct{} // topics whose stream this process has ensured
}

// StreamPolicy is the durability policy applied to every stream this bus
// creates. Zero values take the defaults below.
type StreamPolicy struct {
	// MaxAge is how long a record stays on the broker (Kafka's retention.ms).
	MaxAge time.Duration
	// Replicas is the JetStream replica count (1 on a single broker — the
	// point of the lightweight mode; 3 on a small cluster).
	Replicas int
	// InactiveThreshold expires a durable consumer nobody has used for this
	// long. It is the server-side half of the DPR-109 sweep.
	InactiveThreshold time.Duration
}

const (
	defaultNATSMaxAge            = 7 * 24 * time.Hour
	defaultNATSInactiveThreshold = 7 * 24 * time.Hour
	defaultNATSMaxPending        = 4096
	// defaultNATSMaxDeliver bounds how many times JetStream redelivers a record
	// whose handler keeps erroring before it is treated as poison and terminated
	// (ING-12). A transient error gets a few redeliveries; a permanently-failing
	// record cannot loop forever and wedge the consumer. Parity with the Kafka
	// transport's redelivery and the in-memory bus's memoryMaxRedeliver.
	defaultNATSMaxDeliver = 5
	// A processed batch must have a broker-confirmed ACK. Two bounded attempts
	// cover a transient lost reply/reconnect without waiting for AckWait, while a
	// persistent outage leaves the durable record pending for safe redelivery.
	natsAckConfirmTimeout  = 2 * time.Second
	natsAckConfirmAttempts = 2
	natsNakAttempts        = 2
	natsNakRetryDelay      = 250 * time.Millisecond
	// natsKeyHeader carries the Kafka-style record key. Tenant attribution
	// rides on it, so it is not optional metadata: the pipeline reads it.
	natsKeyHeader = "Probectl-Key"
)

// NewNATS connects to the given servers and prepares JetStream.
func NewNATS(servers []string, policy StreamPolicy, maxPending int, opts ...nats.Option) (*NATS, error) {
	if len(servers) == 0 {
		return nil, errors.New("bus: nats mode requires at least one server URL")
	}
	if policy.MaxAge <= 0 {
		policy.MaxAge = defaultNATSMaxAge
	}
	if policy.Replicas <= 0 {
		policy.Replicas = 1
	}
	if policy.InactiveThreshold <= 0 {
		policy.InactiveThreshold = defaultNATSInactiveThreshold
	}
	if maxPending <= 0 {
		maxPending = defaultNATSMaxPending
	}
	opts = append([]nats.Option{
		nats.Name("probectl"),
		nats.MaxReconnects(-1),
		nats.RetryOnFailedConnect(true),
		nats.ReconnectWait(time.Second),
	}, opts...)
	conn, err := nats.Connect(strings.Join(servers, ","), opts...)
	if err != nil {
		return nil, fmt.Errorf("bus: nats connect: %w", err)
	}
	js, err := jetstream.New(conn, jetstream.WithPublishAsyncMaxPending(maxPending))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("bus: jetstream: %w", err)
	}
	return &NATS{
		conn:       conn,
		js:         js,
		stream:     policy,
		workers:    1,
		maxPending: maxPending,
		maxDeliver: defaultNATSMaxDeliver,
		streams:    map[string]struct{}{},
	}, nil
}

// WithSubscribeWorkers shards each delivered batch across n workers by key,
// mirroring the Kafka bus (SCALE-001).
func (n *NATS) WithSubscribeWorkers(w int) *NATS {
	if w > 0 {
		n.workers = w
	}
	return n
}

// streamName maps a topic to a JetStream stream name. Stream names cannot
// contain dots, so the topic's segments are joined with underscores; the topic
// itself remains the subject, one stream per topic exactly as Kafka has one
// topic per topic.
func streamName(topic string) string {
	return strings.NewReplacer(".", "_", "*", "_", ">", "_", " ", "_").Replace(topic)
}

// durableName maps a consumer group to a JetStream durable name, which has the
// same character restrictions as a stream name.
func durableName(group string) string {
	return streamName(group)
}

// ensureStream creates the stream for a topic if this process has not already
// done so. Creating is idempotent, so a racing replica is not an error.
func (n *NATS) ensureStream(ctx context.Context, topic string) error {
	n.mu.Lock()
	_, done := n.streams[topic]
	n.mu.Unlock()
	if done {
		return nil
	}
	if _, err := n.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     streamName(topic),
		Subjects: []string{topic},
		// Records leave on age or size, never because a consumer read them:
		// several view groups read the same lane independently.
		Retention: jetstream.LimitsPolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    n.stream.MaxAge,
		Replicas:  n.stream.Replicas,
		Discard:   jetstream.DiscardOld,
	}); err != nil {
		return fmt.Errorf("bus: nats ensure stream for %s: %w", topic, err)
	}
	n.mu.Lock()
	n.streams[topic] = struct{}{}
	n.mu.Unlock()
	return nil
}

// Publish sends value to topic. It is ASYNCHRONOUS and bounded, like the Kafka
// producer: the call returns once the record is accepted, and the server's
// acknowledgment is accounted in the background (Stats / PublishFailures /
// Flush). A full in-flight window sheds rather than blocking the caller.
func (n *NATS) Publish(ctx context.Context, topic string, key, value []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := n.validateProducerLane(topic, key); err != nil {
		return err
	}
	if n.producerNamespace == "" {
		if err := n.ensureStream(context.WithoutCancel(ctx), topic); err != nil {
			n.failed.Add(1)
			n.recordFailure(topic, err)
			return err
		}
	}
	if n.inflight.Load() >= int64(n.maxPending) {
		n.shed.Add(1)
		return ErrPublishShed
	}
	msg := &nats.Msg{Subject: topic, Data: value, Header: nats.Header{}}
	if len(key) > 0 {
		msg.Header.Set(natsKeyHeader, string(key))
	}
	future, err := n.js.PublishMsgAsync(msg)
	if err != nil {
		if errors.Is(err, jetstream.ErrTooManyStalledMsgs) || errors.Is(err, nats.ErrMaxPayload) {
			n.shed.Add(1)
			return ErrPublishShed
		}
		n.failed.Add(1)
		n.recordFailure(topic, err)
		return fmt.Errorf("bus: nats publish: %w", err)
	}
	n.inflight.Add(1)
	go func() {
		defer n.inflight.Add(-1)
		select {
		case <-future.Ok():
			n.produced.Add(1)
		case e := <-future.Err():
			n.failed.Add(1)
			n.recordFailure(topic, e)
		}
	}()
	return nil
}

func (n *NATS) validateProducerLane(topic string, key []byte) error {
	if n.producerNamespace != "" &&
		(!strings.HasPrefix(topic, "probectl."+n.producerNamespace+".") || TenantFromKey(key) != n.producerTenant) {
		return errors.New("bus: nats tenant producer subject or key is outside its tenant lane")
	}
	return nil
}

// PublishDurable waits for this record's JetStream PubAck, preserving the same
// producer tenant lane and key checks as the asynchronous Publish path.
func (n *NATS) PublishDurable(ctx context.Context, topic string, key, value []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := n.validateProducerLane(topic, key); err != nil {
		return err
	}
	if n.producerNamespace == "" {
		if err := n.ensureStream(ctx, topic); err != nil {
			n.failed.Add(1)
			n.recordFailure(topic, err)
			return err
		}
	}
	msg := &nats.Msg{Subject: topic, Data: value, Header: nats.Header{}}
	if len(key) > 0 {
		msg.Header.Set(natsKeyHeader, string(key))
	}
	ack, err := n.js.PublishMsg(ctx, msg)
	if err != nil || ack == nil || ack.Stream != streamName(topic) {
		if err == nil {
			err = errors.New("JetStream returned no acknowledgement for the expected stream")
		}
		n.failed.Add(1)
		n.recordFailure(topic, err)
		return fmt.Errorf("bus: nats durable publish: %w", err)
	}
	n.produced.Add(1)
	return nil
}

// Flush blocks until every record published so far has been acknowledged by
// the server (or ctx expires). This is the durability barrier a caller uses
// before acking an upstream producer (CORRECT-004).
func (n *NATS) Flush(ctx context.Context) error {
	select {
	case <-n.js.PublishAsyncComplete():
	case <-ctx.Done():
		return n.flushError(ctx.Err())
	}
	// PublishAsyncComplete returns when the client has no pending publishes;
	// the accounting goroutines may still be finishing, so wait for them too.
	for n.inflight.Load() > 0 {
		select {
		case <-ctx.Done():
			return n.flushError(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil
}

func (n *NATS) flushError(err error) error {
	if err == nil {
		return nil
	}
	if f := n.lastFailure.Load(); f != nil {
		return fmt.Errorf("%w (last publish failure on %s: %v)", err, f.topic, f.err)
	}
	return err
}

// Healthy reports whether the NATS server is reachable (PLAT-09): a round-trip
// to the server fails when the connection is down, so /v1/diagnostics can
// surface a bus outage instead of silently reporting the result bus healthy
// while ingestion is stalled.
func (n *NATS) Healthy(_ context.Context) error {
	if !n.conn.IsConnected() {
		return fmt.Errorf("bus: nats not connected (%s)", n.conn.Status())
	}
	if _, err := n.conn.RTT(); err != nil {
		return fmt.Errorf("bus: nats round-trip failed: %w", err)
	}
	return nil
}

func (n *NATS) recordFailure(topic string, err error) {
	n.lastFailure.Store(&produceFailure{topic: topic, err: err})
}

// PublishFailures implements PublishFailureReporter (DPR-071): records that
// Publish accepted and the server never acknowledged, plus records shed at the
// bound, plus the last such error.
func (n *NATS) PublishFailures() (failed, shed uint64, last error) {
	if f := n.lastFailure.Load(); f != nil {
		last = fmt.Errorf("last publish failure on %s: %w", f.topic, f.err)
	}
	return n.failed.Load(), n.shed.Load(), last
}

// Stats reports the cumulative producer counters.
func (n *NATS) Stats() PublishStats {
	return PublishStats{
		Produced:       n.produced.Load(),
		Failed:         n.failed.Load(),
		Shed:           n.shed.Load(),
		Buffered:       n.inflight.Load(),
		HandlerErrors:  n.handlerErr.Load(),
		HandlerPanics:  n.handlerPanic.Load(),
		AckErrors:      n.ackErrors.Load(),
		AckUnconfirmed: n.ackUnconfirmed.Load(),
		NakErrors:      n.nakErrors.Load(),
		NakUnconfirmed: n.nakUnconfirmed.Load(),
	}
}

// Subscribe consumes topic through a durable consumer named after group until
// ctx is canceled. It blocks.
//
// Delivery is at-least-once with the SAME contract as the Kafka bus: a message
// is acknowledged only after the handler returns nil. A handler error leaves
// the message unacknowledged (counted in HandlerErrors) and the server
// redelivers it — the error return gates the ack, it is never discarded.
//
// Ordinary poison errors are bounded (ING-12). An authenticated record whose
// store and DLQ are both unavailable stays pending until either lane recovers.
// JetStream cannot distinguish those classes, so the application enforces the
// poison bound and the server permits redelivery.
func (n *NATS) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	return n.consume(ctx, topic, group, func(ctx context.Context, _ jetstream.MessagesContext, first jetstream.Msg) {
		n.handleMessage(ctx, first, handler)
	})
}

func (n *NATS) handleMessage(ctx context.Context, delivered jetstream.Msg, handler Handler) {
	msg, info := natsMessage(delivered)
	n.settle(ctx, delivered, info, recoverHandler(ctx, handler, msg, &n.handlerPanic))
}

// SubscribeBatch is Subscribe for a handler that takes all the messages that wait.
func (n *NATS) SubscribeBatch(ctx context.Context, topic, group string, handler BatchHandler) error {
	return n.consume(ctx, topic, group, func(ctx context.Context, waiting jetstream.MessagesContext, first jetstream.Msg) {
		delivered := []jetstream.Msg{first}
		for len(delivered) < maxBatchMessages {
			next, err := waiting.Next(jetstream.NextMaxWait(natsBatchWait))
			if err != nil {
				break // nothing waits, or the loop sees the same error at its next turn
			}
			delivered = append(delivered, next)
		}
		msgs, infos := make([]Message, len(delivered)), make([]natsDelivery, len(delivered))
		for i, each := range delivered {
			msgs[i], infos[i] = natsMessage(each)
		}
		eachKey(msgs, func(positions []int) {
			for i, err := range recoverBatch(ctx, handler, pick(msgs, positions), &n.handlerPanic) {
				at := positions[i]
				n.settle(ctx, delivered[at], infos[at], err)
			}
		})
	})
}

// natsBatchWait is how long a batch waits for one more message that is on its way.
const natsBatchWait = 2 * time.Millisecond

func (n *NATS) consume(ctx context.Context, topic, group string, take func(ctx context.Context, waiting jetstream.MessagesContext, first jetstream.Msg)) error {
	if n.producerNamespace != "" {
		return errors.New("bus: nats tenant producer cannot subscribe")
	}
	if err := n.ensureStream(ctx, topic); err != nil {
		return err
	}
	cons, err := n.js.CreateOrUpdateConsumer(ctx, streamName(topic), jetstream.ConsumerConfig{
		Durable:   durableName(group),
		AckPolicy: jetstream.AckExplicitPolicy,
		// A brand-new durable reads from the start so nothing buffered is lost;
		// an established one resumes from its own acknowledged position, which
		// is what survives a restart and a rolling upgrade.
		DeliverPolicy: jetstream.DeliverAllPolicy,
		FilterSubject: topic,
		AckWait:       30 * time.Second,
		MaxAckPending: 1024,
		// A broker-side cap would discard a valid source record during a
		// prolonged DLQ outage. handleMessage terminates ordinary poison at
		// n.maxDeliver; -1 lets recoverable DLQ failures outlive that bound.
		MaxDeliver: -1,
		// DPR-109: the server retires a durable nobody has used for this long,
		// so abandoned per-replica view consumers cannot pile up even if no
		// sweep ever runs.
		InactiveThreshold: n.stream.InactiveThreshold,
	})
	if err != nil {
		return fmt.Errorf("bus: nats consumer %s on %s: %w", group, topic, err)
	}

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go n.watch(watchCtx, natsLag(cons))

	iter, err := cons.Messages(jetstream.PullMaxMessages(256))
	if err != nil {
		return fmt.Errorf("bus: nats messages on %s: %w", topic, err)
	}
	defer iter.Stop()
	go func() {
		<-ctx.Done()
		iter.Stop()
	}()

	for ctx.Err() == nil {
		msg, err := iter.Next()
		if err != nil {
			if errors.Is(err, jetstream.ErrMsgIteratorClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("bus: nats fetch on %s: %w", topic, err)
		}
		take(ctx, iter, msg)
	}
	return nil
}

// natsDelivery is what the server says about one delivery of a message. The
// delivery count is what bounds redelivery.
type natsDelivery struct{ count, streamSeq uint64 }

func natsMessage(msg jetstream.Msg) (Message, natsDelivery) {
	info := natsDelivery{count: 1}
	m := Message{Topic: msg.Subject(), Value: msg.Data()}
	if md, err := msg.Metadata(); err == nil {
		info.streamSeq = md.Sequence.Stream
		if md.NumDelivered > 0 {
			info.count = md.NumDelivered
		}
		if md.Stream != "" && info.streamSeq != 0 {
			m.DeliveryID = fmt.Sprintf("nats:%s:%d@%d", md.Stream, info.streamSeq, md.Timestamp.UnixMilli())
		}
	}
	if h := msg.Headers().Get(natsKeyHeader); h != "" {
		m.Key = []byte(h)
	}
	return m, info
}

// settle tells the server what to do with one delivered message after the handler
// answered (ING-12). On success it acks. On a handler error it counts the error
// and, while the record is still BELOW its delivery bound, NAKs it for a delayed
// redelivery (at-least-once for transient errors). Once the bound is reached an
// ordinary error is poison and TERMINATED. A dead-letter outage is a recoverable
// infrastructure failure, so its message stays pending with a longer retry delay.
// A non-positive bound leaves ordinary poison unbounded. A panic arrives here as
// an error (ING-40), so a poison record is bounded the same way.
func (n *NATS) settle(ctx context.Context, msg jetstream.Msg, info natsDelivery, herr error) {
	numDelivered, streamSeq := info.count, info.streamSeq
	if herr != nil {
		n.handlerErr.Add(1)
		if numDelivered == 1 {
			// No payload or raw error: the source may contain tenant secrets. The
			// broker sequence lets a retained stream identify this exact batch.
			slog.Default().Warn("bus: handler failed; durable message will retry",
				"topic", msg.Subject(), "stream_seq", streamSeq)
		}
		retryable := errors.Is(herr, ErrRetryableDelivery)
		if !retryable && n.maxDeliver > 0 && numDelivered >= uint64(n.maxDeliver) {
			// Poison: stop the redelivery loop explicitly and count the loss.
			// Term tells the server never to redeliver this record again; the
			// loss is counted in HandlerLost so operators see it, never silent.
			n.handlerLost.Add(1)
			_ = msg.Term()
			return
		}
		// Transient (or still within the bound): leave it unacked for a delayed
		// redelivery. The delay keeps a failing record from spinning the consumer.
		retryDelay := time.Second
		if retryable {
			retryDelay = 30 * time.Second
		}
		for attempt := 0; attempt < natsNakAttempts; attempt++ {
			if err := msg.NakWithDelay(retryDelay); err == nil {
				return
			}
			n.nakErrors.Add(1)
			slog.Default().Warn("bus: NAK send failed; retrying bounded delivery request",
				"topic", msg.Subject(), "stream_seq", streamSeq, "attempt", attempt+1)
			if attempt+1 < natsNakAttempts {
				time.Sleep(natsNakRetryDelay)
			}
		}
		n.nakUnconfirmed.Add(1)
		slog.Default().Error("bus: NAK send failed; broker AckWait will redeliver",
			"topic", msg.Subject(), "stream_seq", streamSeq, "attempts", natsNakAttempts)
		return
	}
	// DPR-507: Ack is fire-and-forget and its error used to be ignored. A
	// successful handler could therefore leave one durable batch unacknowledged
	// while later batches passed, one possible path to the G2 attempt19 state.
	// The historical handler branch was not recorded.
	// DoubleAck confirms the broker's reply; retry only this ACK, never the
	// already-committed handler. If confirmation still fails, leave the record
	// pending so JetStream can redeliver it. Never Term a successful write.
	for attempt := 0; attempt < natsAckConfirmAttempts; attempt++ {
		ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), natsAckConfirmTimeout)
		err := msg.DoubleAck(ackCtx)
		cancel()
		if err == nil {
			return
		}
		n.ackErrors.Add(1)
		slog.Default().Warn("bus: processed message ACK confirmation failed; retrying",
			"topic", msg.Subject(), "stream_seq", streamSeq, "attempt", attempt+1)
	}
	n.ackUnconfirmed.Add(1)
	slog.Default().Error("bus: processed message ACK not confirmed; broker will redeliver",
		"topic", msg.Subject(), "stream_seq", streamSeq, "attempts", natsAckConfirmAttempts)
}

// HandlerLost returns how many poison records were terminated after exhausting
// their redelivery bound (ING-12). It is a real loss and is counted — never
// silent — mirroring the in-memory bus's HandlerLost.
func (n *NATS) HandlerLost() uint64 { return n.handlerLost.Load() }

// Close flushes what is in flight (bounded, so shutdown never hangs on a dead
// broker) and closes the connection.
func (n *NATS) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = n.Flush(ctx)
	n.conn.Close()
	return nil
}

// TopicsMissing returns the subset of topics with no stream yet (DPR-047).
// It never creates anything.
func (n *NATS) TopicsMissing(ctx context.Context, topics []string) ([]string, error) {
	if n.producerNamespace != "" {
		return nil, errors.New("bus: nats tenant producer cannot inspect streams")
	}
	if len(topics) == 0 {
		return nil, nil
	}
	have := map[string]struct{}{}
	names := n.js.StreamNames(ctx)
	for name := range names.Name() {
		have[name] = struct{}{}
	}
	if err := names.Err(); err != nil {
		return nil, fmt.Errorf("bus: nats list streams: %w", err)
	}
	var missing []string
	for _, t := range topics {
		if _, ok := have[streamName(t)]; !ok {
			missing = append(missing, t)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

// EnsureTopics creates a stream for every missing topic, returning the ones it
// created. partitions is accepted for interface parity and ignored: a JetStream
// stream is ordered as a whole, which is why the durable lightweight mode is
// for small deployments. replication maps to the stream's replica count.
func (n *NATS) EnsureTopics(ctx context.Context, topics []string, _ int32, replication int16) ([]string, error) {
	if n.producerNamespace != "" {
		return nil, errors.New("bus: nats tenant producer cannot administer streams")
	}
	missing, err := n.TopicsMissing(ctx, topics)
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 {
		return nil, nil
	}
	policy := n.stream
	if replication > 0 {
		policy.Replicas = int(replication)
	}
	var created []string
	for _, t := range missing {
		if _, err := n.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name:      streamName(t),
			Subjects:  []string{t},
			Retention: jetstream.LimitsPolicy,
			Storage:   jetstream.FileStorage,
			MaxAge:    policy.MaxAge,
			Replicas:  policy.Replicas,
			Discard:   jetstream.DiscardOld,
		}); err != nil {
			return created, fmt.Errorf("bus: nats refused to create stream for %s: %w", t, err)
		}
		created = append(created, t)
	}
	sort.Strings(created)
	return created, nil
}

// natsGroupIdle is how long a durable consumer must have been untouched before
// the sweep treats it as abandoned. A live consumer between fetches can show
// zero waiters for an instant; a consumer no process has fetched from in this
// long belongs to a process that is gone.
const natsGroupIdle = 5 * time.Minute

// ListEmptyGroups implements GroupJanitor (DPR-109): durable consumers that
// nobody is consuming. A consumer qualifies when no pull request is waiting on
// it, nothing is awaiting acknowledgment, and it has not delivered anything
// recently.
func (n *NATS) ListEmptyGroups(ctx context.Context) ([]string, error) {
	var empty []string
	streams := n.js.ListStreams(ctx)
	for si := range streams.Info() {
		st, err := n.js.Stream(ctx, si.Config.Name)
		if err != nil {
			return nil, fmt.Errorf("bus: nats open stream %s: %w", si.Config.Name, err)
		}
		consumers := st.ListConsumers(ctx)
		for ci := range consumers.Info() {
			if ci.NumWaiting > 0 || ci.NumAckPending > 0 || ci.PushBound {
				continue
			}
			idleSince := ci.Delivered.Last
			if idleSince == nil || ci.TimeStamp.Sub(*idleSince) > natsGroupIdle {
				empty = append(empty, ci.Name)
			}
		}
		if err := consumers.Err(); err != nil {
			return nil, fmt.Errorf("bus: nats list consumers: %w", err)
		}
	}
	if err := streams.Err(); err != nil {
		return nil, fmt.Errorf("bus: nats list streams: %w", err)
	}
	sort.Strings(empty)
	return dedupe(empty), nil
}

// DeleteGroups implements GroupJanitor: remove durable consumers and the
// position they hold. A consumer that is already gone is not an error.
func (n *NATS) DeleteGroups(ctx context.Context, groups []string) ([]string, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	want := map[string]struct{}{}
	for _, g := range groups {
		want[durableName(g)] = struct{}{}
	}
	var deleted []string
	var refused error
	streams := n.js.ListStreams(ctx)
	for si := range streams.Info() {
		for name := range want {
			err := n.js.DeleteConsumer(ctx, si.Config.Name, name)
			switch {
			case err == nil:
				deleted = append(deleted, name)
			case errors.Is(err, jetstream.ErrConsumerNotFound):
			default:
				if refused == nil {
					refused = fmt.Errorf("bus: nats refused to delete consumer %s: %w", name, err)
				}
			}
		}
	}
	if err := streams.Err(); err != nil && refused == nil {
		refused = fmt.Errorf("bus: nats list streams: %w", err)
	}
	sort.Strings(deleted)
	return dedupe(deleted), refused
}

func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
