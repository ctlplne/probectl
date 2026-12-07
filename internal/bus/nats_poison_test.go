// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// fakeJSMsg is an in-memory jetstream.Msg that records the ack decision the
// consumer makes, so the real NATS.handleMessage can be driven without a broker.
// numDelivered is what the server stamps on each (re)delivery.
type fakeJSMsg struct {
	subject      string
	data         []byte
	hdr          nats.Header
	numDelivered uint64

	acks  int
	naks  int
	terms int
	// A fire-and-forget ACK can be accepted by the client without confirmation
	// from JetStream. The fake keeps those outcomes separate for DPR-507.
	doubleAckCalls    int
	doubleAckFailures int
	confirmed         bool
	nakCalls          int
	nakFailures       int
}

func (f *fakeJSMsg) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{NumDelivered: f.numDelivered}, nil
}
func (f *fakeJSMsg) Data() []byte         { return f.data }
func (f *fakeJSMsg) Headers() nats.Header { return f.hdr }
func (f *fakeJSMsg) Subject() string      { return f.subject }
func (f *fakeJSMsg) Reply() string        { return "" }
func (f *fakeJSMsg) Ack() error           { f.acks++; return nil }
func (f *fakeJSMsg) DoubleAck(context.Context) error {
	f.doubleAckCalls++
	if f.doubleAckCalls <= f.doubleAckFailures {
		return context.DeadlineExceeded
	}
	f.acks++
	f.confirmed = true
	return nil
}
func (f *fakeJSMsg) Nak() error { f.naks++; return nil }
func (f *fakeJSMsg) NakWithDelay(time.Duration) error {
	f.nakCalls++
	if f.nakCalls <= f.nakFailures {
		return context.DeadlineExceeded
	}
	f.naks++
	return nil
}
func (f *fakeJSMsg) InProgress() error           { return nil }
func (f *fakeJSMsg) Term() error                 { f.terms++; return nil }
func (f *fakeJSMsg) TermWithReason(string) error { f.terms++; return nil }

// DPR-507: the first durable G2 flow batch stayed pending while later batches
// passed. A successful handler is insufficient if its ACK is not confirmed by
// the broker. Simulate one lost ACK reply, then a healthy retry, and require the
// original delivery to become confirmed without replaying the handler.
func TestNATSSuccessfulHandlerConfirmsAckAfterLostReply(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: FlowEventsTopic, data: []byte("flow-batch"), hdr: nats.Header{}, doubleAckFailures: 1}
	called := 0
	n.handleMessage(context.Background(), msg, func(context.Context, Message) error {
		called++
		return nil
	})
	if !msg.confirmed {
		t.Fatal("successful flow handler left its JetStream batch unconfirmed until AckWait redelivery")
	}
	if called != 1 || msg.doubleAckCalls != 2 || msg.acks != 1 {
		t.Fatalf("handler calls=%d, confirmation attempts=%d, acknowledged=%d; want 1, 2, 1", called, msg.doubleAckCalls, msg.acks)
	}
	if got := n.Stats(); got.AckErrors != 1 || got.AckUnconfirmed != 0 {
		t.Fatalf("ack telemetry=%+v, want one failed reply and zero pending after recovery", got)
	}
}

func TestNATSPersistentAckFailureLeavesDurableMessagePending(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: FlowEventsTopic, data: []byte("flow-batch"), hdr: nats.Header{}, doubleAckFailures: natsAckConfirmAttempts}
	called := 0
	n.handleMessage(context.Background(), msg, func(context.Context, Message) error {
		called++
		return nil
	})
	if called != 1 || msg.acks != 0 || msg.terms != 0 || msg.doubleAckCalls != natsAckConfirmAttempts {
		t.Fatalf("handler calls=%d, acks=%d, terms=%d, confirmation attempts=%d; processed data must remain pending for broker redelivery", called, msg.acks, msg.terms, msg.doubleAckCalls)
	}
	if got := n.Stats(); got.AckErrors != natsAckConfirmAttempts || got.AckUnconfirmed != 1 {
		t.Fatalf("ack telemetry=%+v, want bounded failures and one pending message", got)
	}
}

// DPR-507: an early flow-handler error can leave a batch pending. If the
// negative acknowledgement itself fails once, retry it before falling back to
// the 30-second AckWait; never count an unsuccessful client send as a NAK.
func TestNATSTransientNakFailureRetriesWithoutWaitingForAckWait(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: FlowEventsTopic, data: []byte("flow-batch"), hdr: nats.Header{}, nakFailures: 1}
	n.handleMessage(context.Background(), msg, func(context.Context, Message) error {
		return context.DeadlineExceeded
	})
	if msg.nakCalls != 2 || msg.naks != 1 || msg.acks != 0 || msg.terms != 0 {
		t.Fatalf("NAK calls=%d, accepted NAKs=%d, ACKs=%d, terms=%d; want 2, 1, 0, 0", msg.nakCalls, msg.naks, msg.acks, msg.terms)
	}
	if got := n.Stats(); got.NakErrors != 1 || got.NakUnconfirmed != 0 {
		t.Fatalf("NAK telemetry=%+v, want one send error and zero pending after retry", got)
	}
}

func TestNATSPersistentNakFailureWaitsForBrokerRedelivery(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: FlowEventsTopic, data: []byte("flow-batch"), hdr: nats.Header{}, nakFailures: natsNakAttempts}
	n.handleMessage(context.Background(), msg, func(context.Context, Message) error {
		return context.DeadlineExceeded
	})
	if msg.nakCalls != natsNakAttempts || msg.naks != 0 || msg.acks != 0 || msg.terms != 0 {
		t.Fatalf("NAK calls=%d, accepted NAKs=%d, ACKs=%d, terms=%d; message must remain broker-pending", msg.nakCalls, msg.naks, msg.acks, msg.terms)
	}
	if got := n.Stats(); got.NakErrors != natsNakAttempts || got.NakUnconfirmed != 1 {
		t.Fatalf("NAK telemetry=%+v, want bounded failures and one pending message", got)
	}
}

// drive replays the server's redelivery loop against the real handleMessage: it
// keeps redelivering (with an incrementing delivery count) until the consumer
// either acks or terminates the record, or until a safety cap is reached. The
// cap stands in for "forever" — a consumer that never stops on its own hits it.
func drive(t *testing.T, n *NATS, msg *fakeJSMsg, handler Handler) (deliveries int) {
	t.Helper()
	const serverSafetyCap = 1000
	for attempt := 1; attempt <= serverSafetyCap; attempt++ {
		msg.numDelivered = uint64(attempt)
		n.handleMessage(context.Background(), msg, handler)
		deliveries = attempt
		if msg.acks > 0 || msg.terms > 0 {
			return deliveries
		}
	}
	return deliveries
}

// TestNATSPoisonMessageStopsAfterMaxDeliver is the ING-12 regression on the NATS
// transport, driven through the REAL NATS.handleMessage with a fake message (no
// broker). A permanently-failing record must be TERMINATED after MaxDeliver
// attempts — the server told to stop — and counted as lost, never Nak'd forever.
func TestNATSPoisonMessageStopsAfterMaxDeliver(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: NetworkResultsTopic, data: []byte("poison"), hdr: nats.Header{}}
	msg.hdr.Set(natsKeyHeader, "tenant-x")
	poison := func(context.Context, Message) error { return errors.New("permanently unprocessable") }

	deliveries := drive(t, n, msg, poison)

	if msg.acks != 0 {
		t.Fatalf("a failing handler must never ack (acks=%d)", msg.acks)
	}
	if msg.terms == 0 {
		t.Fatalf("poison record was redelivered %d times and never terminated — unbounded redelivery (ING-12)", deliveries)
	}
	if deliveries != defaultNATSMaxDeliver {
		t.Fatalf("terminated after %d deliveries, want MaxDeliver=%d", deliveries, defaultNATSMaxDeliver)
	}
	if msg.naks != defaultNATSMaxDeliver-1 {
		t.Fatalf("naks=%d, want %d (redeliver up to the bound, then terminate)", msg.naks, defaultNATSMaxDeliver-1)
	}
	if n.HandlerLost() != 1 {
		t.Fatalf("HandlerLost=%d, want 1 — a terminated poison record is a counted loss, never silent", n.HandlerLost())
	}
	if n.handlerErr.Load() != uint64(defaultNATSMaxDeliver) {
		t.Fatalf("HandlerErrors=%d, want %d", n.handlerErr.Load(), defaultNATSMaxDeliver)
	}
}

func TestNATSDeadLetterOutageRemainsPendingPastPoisonBudget(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "dead-letter outage", err: DeadLetterUnavailable(errors.New("broker unavailable"))},
		{name: "tenant registry outage", err: RetryableDelivery(errors.New("registry unavailable"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &NATS{maxDeliver: defaultNATSMaxDeliver}
			msg := &fakeJSMsg{subject: FlowEventsTopic, data: []byte("validated-flow"), hdr: nats.Header{}}
			for attempt := 1; attempt <= defaultNATSMaxDeliver+2; attempt++ {
				msg.numDelivered = uint64(attempt)
				n.handleMessage(t.Context(), msg, func(context.Context, Message) error { return tc.err })
			}
			if msg.acks != 0 || msg.terms != 0 || msg.naks != defaultNATSMaxDeliver+2 || n.HandlerLost() != 0 {
				t.Fatalf("infrastructure outage acknowledged or terminated source: acks=%d terms=%d naks=%d lost=%d",
					msg.acks, msg.terms, msg.naks, n.HandlerLost())
			}
		})
	}
}

// TestNATSUnboundedRedeliveryIsThePoisonLoop demonstrates the pre-ING-12
// behavior directly: with no delivery bound (maxDeliver<=0, which is what an
// unset MaxDeliver plus an unconditional Nak gave), the same poison record is
// Nak'd on every delivery and NEVER terminated — it loops until the test's
// safety cap, i.e. forever in production.
func TestNATSUnboundedRedeliveryIsThePoisonLoop(t *testing.T) {
	n := &NATS{maxDeliver: 0} // unbounded: the old behavior
	msg := &fakeJSMsg{subject: NetworkResultsTopic, data: []byte("poison"), hdr: nats.Header{}}
	poison := func(context.Context, Message) error { return errors.New("permanently unprocessable") }

	deliveries := drive(t, n, msg, poison)

	if msg.terms != 0 {
		t.Fatalf("an unbounded consumer must never terminate (that is the bug), terms=%d", msg.terms)
	}
	if deliveries != 1000 {
		t.Fatalf("an unbounded consumer must keep redelivering to the safety cap, stopped at %d", deliveries)
	}
	if n.HandlerLost() != 0 {
		t.Fatalf("the old behavior never counts a loss because it never gives up, HandlerLost=%d", n.HandlerLost())
	}
}

// TestNATSTransientErrorRetriesThenAcksWithinBound confirms the bound does not
// break at-least-once for transient failures: a record that fails twice then
// succeeds is redelivered and finally acked, never terminated.
func TestNATSTransientErrorRetriesThenAcksWithinBound(t *testing.T) {
	n := &NATS{maxDeliver: defaultNATSMaxDeliver}
	msg := &fakeJSMsg{subject: NetworkResultsTopic, data: []byte("v"), hdr: nats.Header{}}
	calls := 0
	handler := func(context.Context, Message) error {
		calls++
		if calls < 3 { // fail the first two deliveries, then succeed
			return errors.New("transient")
		}
		return nil
	}

	deliveries := drive(t, n, msg, handler)

	if msg.acks != 1 {
		t.Fatalf("a transient error must be redelivered until it succeeds, then acked exactly once; acks=%d", msg.acks)
	}
	if msg.terms != 0 {
		t.Fatalf("a record that eventually succeeds must never be terminated; terms=%d", msg.terms)
	}
	if deliveries != 3 || calls != 3 {
		t.Fatalf("want 3 deliveries ending in success (2 transient failures + 1 ok); deliveries=%d calls=%d", deliveries, calls)
	}
	if msg.naks != 2 {
		t.Fatalf("naks=%d, want 2 (one per transient failure)", msg.naks)
	}
	if n.HandlerLost() != 0 {
		t.Fatalf("HandlerLost=%d, want 0 (it succeeded within the bound)", n.HandlerLost())
	}
}
