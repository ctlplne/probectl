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
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

var (
	errClosed = errors.New("bus: closed")

	// ErrMemoryDropped is returned when the explicit in-memory drop policy
	// sheds a record because a subscriber buffer is full. Returning an error is
	// the important RESIL-002 contract: upstream senders must NOT ack/delete
	// their local copy after a known in-process drop.
	ErrMemoryDropped = errors.New("bus: memory subscriber buffer full - record dropped")
)

// DefaultMemoryBuffer is the per-subscriber channel depth when unset.
const DefaultMemoryBuffer = 1024

// Memory is an in-process Bus for the lightweight (<5 agent) mode and tests. It
// is a live pub/sub: a subscriber receives messages published after it
// subscribes, which matches the pipeline (the consumer starts at boot, before
// agents connect). Messages are not persisted.
type Memory struct {
	mu sync.Mutex
	// subs is topic -> consumer group -> members. The nesting IS the consumer
	// group semantics (S-901480ab): a message goes to EVERY group, but to
	// exactly ONE member within a group — the same contract Kafka gives. The
	// map used to be topic -> members with the group argument discarded, so
	// every subscriber saw every message and any reasoning about independent
	// offsets or replay isolation was Kafka-only, while lightweight mode is a
	// shipped deployment option.
	subs         map[string]map[string]*memoryGroup
	closed       bool
	bufSize      int
	dropOn       bool          // overflow policy: true = drop+count, false = block (U-079)
	dropped      atomic.Uint64 // messages dropped under the drop policy
	handlerErr   atomic.Uint64 // handler errors observed (CORRECT-007 — never silent)
	handlerLost  atomic.Uint64 // records dropped after redelivery attempts exhausted
	handlerPanic atomic.Uint64 // handler panics recovered (ING-40 — counted, never a process crash)
	noSub        atomic.Uint64 // records discarded because no subscriber was present (ING-19 — never silent)
	workers      int           // opt-in parallel handler workers; default preserves serial delivery

	flushMu   sync.Mutex
	inFlight  int
	flushWait chan struct{}
}

// memoryMaxRedeliver bounds how many times the in-memory bus re-delivers a
// record whose handler returned an error before giving up (CORRECT-007). A
// small bound matches the lightweight-mode contract: a transient handler error
// gets a few retries, but a permanently-failing handler cannot wedge the
// subscriber loop forever. Kafka redelivers via the uncommitted offset; this is
// the in-process analog. After the bound the record is counted as lost
// (HandlerLost) — never silently swallowed.
const memoryMaxRedeliver = 3

// MemoryOption configures the in-memory bus (U-079).
type MemoryOption func(*Memory)

// WithBuffer sets the per-subscriber channel depth (<=0 keeps the default).
func WithBuffer(n int) MemoryOption {
	return func(m *Memory) {
		if n > 0 {
			m.bufSize = n
		}
	}
}

// WithOverflowDrop selects the drop+count overflow policy: when a subscriber's
// buffer is full, the message is dropped, counted, and Publish returns
// ErrMemoryDropped rather than pretending the write succeeded. That keeps
// agent-side at-least-once buffers intact: the sender retries instead of
// deleting a frame that never reached storage.
func WithOverflowDrop() MemoryOption {
	return func(m *Memory) { m.dropOn = true }
}

// WithSubscribeWorkers parallelizes each in-memory subscription's handler path.
// The default remains one worker, preserving lightweight-mode serial delivery.
func WithSubscribeWorkers(n int) MemoryOption {
	return func(m *Memory) {
		if n > 1 {
			m.workers = n
		}
	}
}

// NewMemory returns an in-memory bus with the given options (defaults: 1024
// buffer, block-on-full, Flush waits for delivered handlers).
func NewMemory(opts ...MemoryOption) *Memory {
	m := &Memory{
		subs:      make(map[string]map[string]*memoryGroup),
		bufSize:   DefaultMemoryBuffer,
		flushWait: closedFlushWait(),
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Dropped returns the number of messages dropped under the drop overflow
// policy (always 0 under the default block policy).
func (m *Memory) Dropped() uint64 { return m.dropped.Load() }

// HandlerErrors returns how many times a subscriber handler returned an error
// (CORRECT-007). Each error triggers a bounded redelivery; this counts the
// errors, so they are observable rather than silently swallowed — parity with
// the Kafka bus's HandlerErrors counter.
func (m *Memory) HandlerErrors() uint64 { return m.handlerErr.Load() }

// HandlerLost returns how many records were dropped after their redelivery
// budget was exhausted (a permanently-failing handler). It is a real loss and
// is counted — never silent.
func (m *Memory) HandlerLost() uint64 { return m.handlerLost.Load() }

// HandlerPanics returns how many times a subscriber handler PANICKED and was
// recovered (ING-40) rather than crashing the process. A recovered panic is also
// surfaced as a handler error (bounded redelivery → HandlerLost), so the poison
// record is accounted like any other failure; this counter names the cause.
func (m *Memory) HandlerPanics() uint64 { return m.handlerPanic.Load() }

// NoSubscriberDrops returns how many records Publish discarded because the
// topic had NO subscriber registered at publish time. The in-memory bus is a
// LIVE pub/sub with no backlog, so such a record is dropped then and there — in
// a STANDALONE collector process (memory mode, nothing subscribing in-process)
// that is every batch (ING-19). It is counted so the loss is observable rather
// than reported as a silent Publish success, mirroring Dropped/HandlerLost.
// Satisfies NoSubscriberReporter, surfaced on each agent's metrics endpoint.
func (m *Memory) NoSubscriberDrops() uint64 { return m.noSub.Load() }

// memoryGroup is one consumer group's members on one topic, plus the
// round-robin cursor that spreads the topic's messages across them. Each member
// has its own buffered channel, so members progress independently — that is the
// in-process analog of independent offsets.
type memoryGroup struct {
	members []chan Message
	next    int
}

// ConsumerLag implements LagReporter for the in-process bus: a member's lag is
// the depth of its delivery channel, since a message sits there exactly until
// its handler takes it (DPR-141). ok is false with no subscribers at all —
// there is nothing to be behind on, and reporting zero would look like a
// healthy consumer rather than an absent one.
func (m *Memory) ConsumerLag() (int64, int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var maxLag int64
	var members int
	for _, groups := range m.subs {
		for _, g := range groups {
			for _, ch := range g.members {
				members++
				if d := int64(len(ch)); d > maxLag {
					maxLag = d
				}
			}
		}
	}
	if members == 0 {
		return 0, 0, false
	}
	return maxLag, members, true
}

// subscriberCount returns the live subscriber count for a topic under the
// lock — the race-free way for tests (and callers) to await registration.
// Reading m.subs directly races the Subscribe writer (caught by -race).
// It counts members across ALL groups: a caller waiting for its consumers to be
// ready cares that they are registered, not how they are grouped.
func (m *Memory) subscriberCount(topic string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, g := range m.subs[topic] {
		n += len(g.members)
	}
	return n
}

// WaitForSubscribers blocks until at least n subscribers are registered on
// topic, or ctx is done (TEST-002). It is the race-free replacement for the
// fixed pre-publish time.Sleep that tests used to "let the consumer
// subscribe": a live pub/sub bus only delivers to subscribers present at
// publish time, so a test must SYNCHRONIZE on registration, not guess a
// duration. Returns true once the count is reached, false if ctx ended first.
func (m *Memory) WaitForSubscribers(ctx context.Context, topic string, n int) bool {
	for {
		if m.subscriberCount(topic) >= n {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Millisecond):
		}
	}
}

// Publish delivers value to every consumer GROUP on topic, and within each
// group to exactly one member (round-robin) — Kafka's contract. In block mode
// it back-pressures until each selected member accepts the message. In explicit
// drop mode it still returns ErrMemoryDropped if a selected buffer was full, so
// upstream durability barriers can fail closed instead of ACKing lost telemetry.
func (m *Memory) Publish(ctx context.Context, topic string, key, value []byte) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errClosed
	}
	// One recipient per group, chosen under the same lock that advances the
	// cursor, so two concurrent publishes cannot pick the same member twice
	// while another member is never picked.
	var chans []chan Message
	for _, g := range m.subs[topic] {
		if len(g.members) == 0 {
			continue
		}
		chans = append(chans, g.members[g.next%len(g.members)])
		g.next = (g.next + 1) % len(g.members)
	}
	m.mu.Unlock()

	if len(chans) == 0 {
		// No subscriber on this topic: the in-memory bus has no backlog, so the
		// record is discarded here and now. Count it as loss (ING-19) rather than
		// returning nil as though it were delivered — a standalone collector in
		// memory mode (no co-located consumer) would otherwise drop every batch
		// while the publish path reported success. The count is surfaced on the
		// metrics endpoint and the collectors warn loudly at startup in this mode.
		m.noSub.Add(1)
		return nil
	}

	id, err := crypto.UUIDv4()
	if err != nil {
		return fmt.Errorf("bus: mint delivery identity: %w", err)
	}
	msg := Message{Topic: topic, Key: key, Value: value, DeliveryID: "memory:" + id}
	var dropped bool
	for _, ch := range chans {
		if m.dropOn {
			// Drop policy: never block the publisher — a slow/stuck subscriber
			// cannot deadlock the bus in a burst (U-079); the drop is counted
			// AND returned as an error (RESIL-002) so upstream does not ACK it.
			m.addInFlight()
			select {
			case ch <- msg:
			default:
				m.doneInFlight()
				m.dropped.Add(1)
				dropped = true
			}
			continue
		}
		m.addInFlight()
		select {
		case ch <- msg:
		case <-ctx.Done():
			m.doneInFlight()
			return ctx.Err()
		}
	}
	if dropped {
		return ErrMemoryDropped
	}
	return nil
}

// Subscribe joins group on topic and delivers that group's share of the
// messages to handler until ctx is canceled. Two subscribers in the same group
// SPLIT the topic; two subscribers in different groups each receive all of it.
func (m *Memory) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	return m.consume(ctx, topic, group, func(ctx context.Context, _ <-chan Message, first Message) {
		m.deliver(ctx, handler, first)
		m.doneInFlight()
	})
}

// SubscribeBatch is Subscribe for a handler that takes all the messages that wait.
func (m *Memory) SubscribeBatch(ctx context.Context, topic, group string, handler BatchHandler) error {
	return m.consume(ctx, topic, group, func(ctx context.Context, waiting <-chan Message, first Message) {
		msgs := []Message{first}
		for more := true; more && len(msgs) < maxBatchMessages; {
			select {
			case msg := <-waiting:
				msgs = append(msgs, msg)
			default:
				more = false
			}
		}
		eachKey(msgs, func(positions []int) {
			for i, err := range recoverBatch(ctx, handler, pick(msgs, positions), &m.handlerPanic) {
				if err != nil { // it goes the way of a message that failed on its own
					m.handlerErr.Add(1)
					m.deliver(ctx, handler.one, msgs[positions[i]])
				}
				m.doneInFlight()
			}
		})
	})
}

func (m *Memory) consume(ctx context.Context, topic, group string, take func(ctx context.Context, waiting <-chan Message, first Message)) error {
	ch := make(chan Message, m.bufSize)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errClosed
	}
	if m.subs[topic] == nil {
		m.subs[topic] = map[string]*memoryGroup{}
	}
	g := m.subs[topic][group]
	if g == nil {
		g = &memoryGroup{}
		m.subs[topic][group] = g
	}
	g.members = append(g.members, ch)
	m.mu.Unlock()
	defer func() {
		m.removeSub(topic, group, ch)
		for {
			select {
			case <-ch:
				m.doneInFlight()
			default:
				return
			}
		}
	}()

	if m.workers > 1 {
		var wg sync.WaitGroup
		for i := 0; i < m.workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-ctx.Done():
						return
					case msg := <-ch:
						take(ctx, ch, msg)
					}
				}
			}()
		}
		<-ctx.Done()
		wg.Wait()
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case msg := <-ch:
			// CORRECT-007: a handler error is no longer silently discarded — it is
			// counted and the record is REDELIVERED up to memoryMaxRedeliver times
			// (the in-process analog of Kafka's uncommitted-offset redelivery),
			// then counted as lost if the handler keeps failing. The handler that
			// has already accounted for a message (its own DLQ etc.) returns nil.
			take(ctx, ch, msg)
		}
	}
}

// deliver runs handler on msg, redelivering on error up to memoryMaxRedeliver
// times before counting the record lost (CORRECT-007). A canceled context stops
// retrying promptly so shutdown never hangs.
func (m *Memory) deliver(ctx context.Context, handler Handler, msg Message) {
	for attempt := 0; ; attempt++ {
		// ING-40: a handler PANIC is recovered and turned into an error here, so
		// it flows through this same bounded-redelivery loop instead of crashing
		// the Subscribe goroutine (and the process). The panic is counted
		// (handlerPanic) and logged without the payload.
		err := recoverHandler(ctx, handler, msg, &m.handlerPanic)
		if err == nil {
			return
		}
		m.handlerErr.Add(1)
		if ctx.Err() != nil {
			return
		}
		if !errors.Is(err, ErrRetryableDelivery) && attempt >= memoryMaxRedeliver {
			m.handlerLost.Add(1)
			return
		}
		if errors.Is(err, ErrRetryableDelivery) {
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return
			}
		}
	}
}

// Flush waits until every message accepted by Publish has finished its
// subscriber handler path. That turns the in-process bus into a real ACK
// barrier for the agent stream: memory mode is still not a broker, but a result
// is not acknowledged while it is merely sitting in a volatile Go channel.
func (m *Memory) Flush(ctx context.Context) error {
	for {
		m.flushMu.Lock()
		if m.inFlight == 0 {
			m.flushMu.Unlock()
			return nil
		}
		wait := m.flushWait
		m.flushMu.Unlock()

		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (m *Memory) addInFlight() {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	if m.inFlight == 0 {
		m.flushWait = make(chan struct{})
	}
	m.inFlight++
}

func (m *Memory) doneInFlight() {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	if m.inFlight == 0 {
		return
	}
	m.inFlight--
	if m.inFlight == 0 {
		close(m.flushWait)
	}
}

func closedFlushWait() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// Close marks the bus closed.
func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

func (m *Memory) removeSub(topic, group string, ch chan Message) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.subs[topic][group]
	if g == nil {
		return
	}
	for i, c := range g.members {
		if c == ch {
			g.members = append(g.members[:i], g.members[i+1:]...)
			break
		}
	}
	if len(g.members) == 0 {
		// Drop the empty group so a departed group stops being a delivery
		// target — otherwise Publish would keep selecting from an empty slice
		// and a later rejoin would inherit a stale cursor.
		delete(m.subs[topic], group)
		if len(m.subs[topic]) == 0 {
			delete(m.subs, topic)
		}
	}
}
