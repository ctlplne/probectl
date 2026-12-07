// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	bgpv1 "github.com/ctlplne/probectl/internal/gen/probectl/bgp/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/siem"
)

// DPR-079: a BGP hijack reached the incident timeline but never the SIEM;
// routing signals now go out like every other threat-plane signal, and the
// incident is still correlated.
func TestBGPRoutingSignalIsForwardedToTheSIEM(t *testing.T) {
	snk := &capSender{}
	fmtr, _ := siem.NewFormatter("cef")
	fw := siem.NewForwarder(fmtr, snk, siem.Config{BufferSize: 8, RetryBackoff: time.Millisecond}, testLog())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = fw.Run(ctx); close(done) }()

	store := incident.NewMemoryStore()
	cs := NewBGPIncidentConsumer(nil, incident.NewCorrelator(store, time.Hour, testLog()), testLog()).WithSIEM(fw)
	raw, err := proto.Marshal(&bgpv1.BGPEvent{
		TenantId: "t1", EventType: bgpv1.EventType_EVENT_TYPE_POSSIBLE_HIJACK, Severity: bgpv1.Severity_SEVERITY_CRITICAL,
		Prefix: "216.75.128.0/25", Message: "sub-prefix 216.75.128.0/25 announced by unexpected AS65010", NewOriginAsn: 65010,
		Collector: "rrc00", DetectedAtUnixNano: time.Now().UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.handleLane(ctx, bus.Message{Value: raw}, "t1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(snk.records()) == 1 })
	cancel()
	<-done
	rec := string(snk.records()[0])
	if !strings.Contains(rec, "bgp.possible_hijack") || !strings.Contains(rec, "216.75.128.0/25") || !strings.Contains(rec, "cat=threat") {
		t.Fatalf("unexpected SIEM record: %s", rec)
	}
	open, err := store.OpenIncidents(ctx, "t1")
	if err != nil || len(open) != 1 {
		t.Fatalf("the incident must still be correlated: %v %d", err, len(open))
	}
}

// An unavailable SIEM must not postpone a tenant's routing incident. The
// forwarder deliberately blocks on a full buffer, so correlation must finish
// before this export path is entered.
func TestBGPIncidentRecordedBeforeBlockedSIEMForEachTenant(t *testing.T) {
	fmtr, _ := siem.NewFormatter("cef")
	fw := siem.NewForwarder(fmtr, &capSender{}, siem.Config{BufferSize: 1}, testLog())
	if err := fw.Enqueue(context.Background(), siem.Event{TenantID: "existing"}); err != nil {
		t.Fatal(err)
	}
	st := incident.NewMemoryStore()
	cs := NewBGPIncidentConsumer(nil, incident.NewCorrelator(st, time.Hour, testLog()), testLog()).WithSIEM(fw)
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		raw, err := proto.Marshal(&bgpv1.BGPEvent{
			TenantId: tenant, EventType: bgpv1.EventType_EVENT_TYPE_POSSIBLE_HIJACK,
			Severity: bgpv1.Severity_SEVERITY_CRITICAL, Prefix: "203.0.113.0/24",
			Message: "unexpected origin", DetectedAtUnixNano: time.Now().UnixNano(),
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- cs.handleLane(ctx, bus.Message{Key: bus.TenantKey(tenant, "rrc00"), Value: raw}, tenant)
		}()
		deadline := time.After(time.Second)
		for {
			got, err := st.OpenIncidents(context.Background(), tenant)
			if err != nil {
				cancel()
				<-done
				t.Fatal(err)
			}
			if len(got) == 1 {
				if got[0].TenantID != tenant {
					cancel()
					<-done
					t.Fatalf("%s received foreign incident: %+v", tenant, got[0])
				}
				break
			}
			select {
			case <-deadline:
				cancel()
				<-done
				t.Fatalf("%s incident was delayed by full SIEM buffer", tenant)
			case <-time.After(time.Millisecond):
			}
		}
		select {
		case err := <-done:
			t.Fatalf("%s handler completed before SIEM backpressure was released: %v", tenant, err)
		default:
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("handle %s: %v", tenant, err)
		}
	}
	if got := st.Len(); got != 2 {
		t.Fatalf("incident store has %d tenants' records, want 2", got)
	}
}
