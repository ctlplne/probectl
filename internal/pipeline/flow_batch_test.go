// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/entity"
	flowv1 "github.com/ctlplne/probectl/internal/gen/probectl/flow/v1"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// flowWrites remembers each write, and refuses those that hold a source address.
type flowWrites struct {
	flowstore.Store
	refuse string
	writes [][]flowstore.Row
}

func (s *flowWrites) Insert(_ context.Context, rows []flowstore.Row) error {
	if s.refuse != "" && slices.ContainsFunc(rows, func(r flowstore.Row) bool { return r.SrcAddr == s.refuse }) {
		return errors.New("the store refuses this row")
	}
	s.writes = append(s.writes, slices.Clone(rows))
	return nil
}

func flowsFrom(t *testing.T, tenant string, sources ...string) bus.Message {
	t.Helper()
	batch := &flowv1.FlowBatch{}
	for _, source := range sources {
		batch.Flows = append(batch.Flows, &flowv1.FlowRecord{TenantId: tenant, AgentId: "collector-" + tenant, ExporterAddress: "192.0.2.1", FlowProtocol: "ipfix",
			SourceAddress: source, DestinationAddress: "10.0.0.2", Bytes: 1500, Packets: 3, EndUnixNano: time.Now().UnixNano()})
	}
	value, err := proto.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	return bus.Message{Key: []byte(tenant), Value: value, DeliveryID: tenant + sources[0]}
}

// TestWaitingFlowsAreStoredWithOneWrite: a write waits for the store's own group, so a
// consumer that writes once for each message never catches up with a busy exporter. All
// that waits for one tenant goes together, and tenants never share a write.
func TestWaitingFlowsAreStoredWithOneWrite(t *testing.T) {
	st := &flowWrites{}
	c := NewFlowConsumer(&flowDLQBus{}, st, nil, testLogger())
	var msgs []bus.Message
	for i := range 40 {
		msgs = append(msgs, flowsFrom(t, "red", "10.1.0."+string(rune('0'+i%10)), "10.1.1.1"))
	}
	msgs = append(msgs, flowsFrom(t, "blue", "10.2.0.1"), bus.Message{Key: []byte("red"), Value: []byte("no protobuf")})
	for i, err := range c.handleBatch(t.Context(), msgs, bus.FlowEventsTopic, "") {
		if err != nil {
			t.Errorf("message %d: %v", i, err)
		}
	}
	if len(st.writes) != 2 || len(st.writes[0]) != 80 || len(st.writes[1]) != 1 {
		t.Fatalf("%d writes, want one of 80 flows and one of 1", len(st.writes))
	}
	for i, tenant := range []string{"red", "blue"} {
		if slices.ContainsFunc(st.writes[i], func(r flowstore.Row) bool { return r.TenantID != tenant }) {
			t.Errorf("the write of %s holds another tenant's flows", tenant)
		}
	}
	if stats := c.integrityStats(); stats.Received != 42 || stats.Stored != 41 || stats.Malformed != 1 {
		t.Errorf("the ledger: %+v", stats)
	}

	// A write has a size. What is over it goes with the next one.
	st.writes = nil
	big := make([]string, maxFlowWriteRows/2+1)
	for i := range big {
		big[i] = "10.3.0.1"
	}
	large := flowsFrom(t, "red", big...)
	if errs := c.handleBatch(t.Context(), []bus.Message{large, large, large}, bus.FlowEventsTopic, ""); !slices.Equal(errs, make([]error, 3)) || len(st.writes) != 3 {
		t.Errorf("three large messages: %v, %d writes", errs, len(st.writes))
	}
}

// TestOneRefusedFlowCostsNoOther: when a write of several messages fails, each goes
// alone, and only the one that the store refuses is dead-lettered.
func TestOneRefusedFlowCostsNoOther(t *testing.T) {
	st, dlq := &flowWrites{refuse: "10.9.9.9"}, &flowDLQBus{}
	c := NewFlowConsumer(dlq, st, nil, testLogger())
	c.sleep = func(context.Context, time.Duration) {}
	msgs := []bus.Message{flowsFrom(t, "red", "10.1.0.1"), flowsFrom(t, "red", "10.9.9.9"), flowsFrom(t, "red", "10.1.0.3")}
	if errs := c.handleBatch(t.Context(), msgs, bus.FlowEventsTopic, ""); !slices.Equal(errs, make([]error, 3)) {
		t.Fatal(errs)
	}
	if len(st.writes) != 2 || st.writes[0][0].SrcAddr != "10.1.0.1" || st.writes[1][0].SrcAddr != "10.1.0.3" {
		t.Errorf("stored %+v", st.writes)
	}
	if len(dlq.dlq) != 1 || string(dlq.dlq[0].Value) != string(msgs[1].Value) {
		t.Errorf("%d messages are dead-lettered, want the refused one", len(dlq.dlq))
	}
}

// TestFlowsWaitLongerForTheirRoutesWhenNothingElseWaits: evidence that comes late is lost
// for good, so a consumer that keeps up gives it time. One that is behind gives all of its
// messages one second together.
func TestFlowsWaitLongerForTheirRoutesWhenNothingElseWaits(t *testing.T) {
	for _, tc := range []struct {
		waiting     int
		least, most time.Duration
	}{{1, 4 * time.Second, 5 * time.Second}, {50, 0, time.Second}} {
		var until []time.Time
		c := NewFlowConsumer(&flowDLQBus{}, &flowWrites{}, nil, testLogger()).WithRoutingCaptures(func(ctx context.Context, sender string, witnesses []entity.FlowCaptureWitness) ([]entity.FlowCaptureReference, error) {
			at, _ := ctx.Value(routeEvidenceDeadline{}).(time.Time)
			until = append(until, at)
			refs := make([]entity.FlowCaptureReference, len(witnesses))
			for i, witness := range witnesses {
				key, err := entity.FlowCaptureKey(testCaptureTenant, sender, witness.RawDigest, witness.Input)
				if err != nil {
					return nil, err
				}
				refs[i] = entity.FlowCaptureReference{Key: key, CapturedAt: time.Now().UTC().Truncate(time.Microsecond)}
			}
			return refs, nil
		}, 1<<20, 1<<20)
		msgs := make([]bus.Message, tc.waiting)
		for i := range msgs {
			msgs[i] = flowsFrom(t, testCaptureTenant, "10.1.0.1")
		}
		began := time.Now()
		if errs := c.handleBatch(t.Context(), msgs, bus.FlowEventsTopic, ""); !slices.Equal(errs, make([]error, tc.waiting)) {
			t.Fatal(errs)
		}
		if len(until) != tc.waiting || until[0] != until[len(until)-1] {
			t.Fatalf("%d waiting: %d lookups, and not one deadline for all", tc.waiting, len(until))
		}
		if wait := until[0].Sub(began); wait < tc.least || wait > tc.most+time.Second/10 {
			t.Errorf("%d waiting: %v for the routes, want %v to %v", tc.waiting, wait, tc.least, tc.most)
		}
	}
}

const testCaptureTenant = "0a000000-0000-4000-8000-00000000000a"
