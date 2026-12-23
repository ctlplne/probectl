// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/pipeline"
)

type coverageTestBinding struct {
	err    error
	calls  int
	tenant string
}

func TestCoverageEvidenceRequiresAgentEventTimeAndClampsFuture(t *testing.T) {
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	if at, ok := coverageResultEventTime(&resultv1.Result{}, now); ok || !at.IsZero() {
		t.Fatalf("timestamp-free result established freshness: %s %t", at, ok)
	}
	future := &resultv1.Result{StartTimeUnixNano: now.Add(time.Minute).UnixNano()}
	if at, ok := coverageResultEventTime(future, now); !ok || !at.Equal(now) {
		t.Fatalf("future result established future freshness: %s %t", at, ok)
	}
	past := &resultv1.Result{StartTimeUnixNano: now.Add(-time.Minute).UnixNano()}
	if at, ok := coverageResultEventTime(past, now); !ok || !at.Equal(now.Add(-time.Minute)) {
		t.Fatalf("past result lost event time: %s %t", at, ok)
	}
}

func (b *coverageTestBinding) Verify(_ context.Context, tenant, _ string) error {
	b.calls++
	b.tenant = tenant
	return b.err
}

func TestCoverageEvidenceConsumerRejectsForgeryAndRetriesBindingOutage(t *testing.T) {
	const tenantA = "11111111-1111-4111-8111-111111111111"
	const tenantB = "22222222-2222-4222-8222-222222222222"
	result := &resultv1.Result{
		TenantId: tenantB, AgentId: "33333333-3333-4333-8333-333333333333",
		ResultId:   "44444444-4444-4444-8444-444444444444",
		Attributes: map[string]string{otel.AttrTestID: "55555555-5555-4555-8555-555555555555"},
	}
	encoded, err := proto.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	binding := &coverageTestBinding{err: pipeline.ErrBindingUnavailable}
	c := NewCoverageEvidenceConsumer(nil, nil, binding, nil)
	msg := bus.Message{Topic: bus.NetworkResultsTopic, Key: bus.TenantKey(tenantA, "one"), Value: encoded}
	if err := c.handleLane(t.Context(), msg, ""); err != nil || binding.calls != 0 {
		t.Fatalf("foreign payload was accepted for shared key: err=%v calls=%d", err, binding.calls)
	}
	msg.Key = bus.TenantKey(tenantB, "two")
	if err := c.handleLane(t.Context(), msg, ""); !errors.Is(err, bus.ErrRetryableDelivery) || binding.tenant != tenantB {
		t.Fatalf("registry outage was acknowledged: err=%v tenant=%s", err, binding.tenant)
	}
	// In a silo, the broker ACL-isolated lane takes precedence over payload.
	msg.Key = nil
	if err := c.handleLane(t.Context(), msg, tenantA); !errors.Is(err, bus.ErrRetryableDelivery) || binding.tenant != tenantA {
		t.Fatalf("silo lane did not bind authoritative tenant: err=%v tenant=%s", err, binding.tenant)
	}
	// A consumer that is stopping leaves the record to the broker as well, and says nothing: an
	// error in the log at every restart would teach people to skip those that mean something.
	var said bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&said, nil))
	stopping, stop := context.WithCancel(t.Context())
	stop()
	retries := CoverageEvidenceRetryTotal()
	if err := c.handleLane(stopping, msg, tenantA); !errors.Is(err, bus.ErrRetryableDelivery) || said.Len() != 0 || CoverageEvidenceRetryTotal() != retries {
		t.Fatalf("a stopping consumer: err=%v, %d retries more, log %q", err, CoverageEvidenceRetryTotal()-retries, said.String())
	}
	if err := c.Run(t.Context()); err == nil {
		t.Fatal("consumer ran without a database")
	}
}
