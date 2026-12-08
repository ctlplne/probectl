// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

// commitThenErrStore models the AUD-21 hazard the plain MemStore cannot: a
// store that DURABLY APPLIES a batch and THEN returns an error to the client (a
// transaction that committed on the server, whose commit ack the client never
// saw). It dedups on the batch's idempotency key, exactly as the real PGStore
// does through usage_flush_batches — so a retry of a batch it already applied is
// a no-op.
type commitThenErrStore struct {
	mu      sync.Mutex
	applied map[string]bool
	totals  map[counterKey]int64
	calls   int
	failAt  int // 1-based AddCounters call that persists then errors; 0 = never
}

func newCommitThenErrStore(failAt int) *commitThenErrStore {
	return &commitThenErrStore{applied: map[string]bool{}, totals: map[counterKey]int64{}, failAt: failAt}
}

func (s *commitThenErrStore) AddCounters(_ context.Context, deltas []CounterDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	id := batchIDOf(deltas)
	if id != "" && s.applied[id] {
		return nil // the batch already landed durably — idempotent no-op
	}
	for _, d := range deltas {
		s.totals[counterKey{tenant: d.TenantID, meter: d.Meter, period: d.Period}] += d.Delta
	}
	if id != "" {
		s.applied[id] = true
	}
	if s.calls == s.failAt {
		return context.DeadlineExceeded // committed, but the client sees an error
	}
	return nil
}

func (s *commitThenErrStore) total(tenant, meter string, period time.Time) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totals[counterKey{tenant: tenant, meter: meter, period: period}]
}

func (*commitThenErrStore) SetGauge(context.Context, string, string, time.Time, int64) error {
	return nil
}
func (*commitThenErrStore) Query(context.Context, time.Time, time.Time, string) ([]UsageRecord, error) {
	return nil, nil
}
func (*commitThenErrStore) QuotaFor(context.Context, string) (Quota, error) { return Quota{}, nil }
func (*commitThenErrStore) SetQuota(context.Context, Quota) error           { return nil }

// Direct batch/backfill writers still use AddCounters with a stable batch key.
// A committed batch whose acknowledgement was lost is not applied again.
func TestAddCountersNeverDoubleCountsOnCommitThenError(t *testing.T) {
	store := newCommitThenErrStore(1) // first AddCounters persists, then errors
	ctx := context.Background()
	batch := []CounterDelta{{TenantID: "tnA", Meter: usage.MeterResultsIngested,
		Period: PeriodStart(t0), Delta: 10, BatchID: "backfill-1"}}

	if err := store.AddCounters(ctx, batch); err == nil {
		t.Fatal("the fault-injected batch must surface the store error")
	}
	if err := store.AddCounters(ctx, batch); err != nil {
		t.Fatalf("retry batch: %v", err)
	}

	if got := store.total("tnA", usage.MeterResultsIngested, PeriodStart(t0)); got != 10 {
		t.Fatalf("AUD-21: commit-then-error double-counted: got %d, want 10", got)
	}
	// The retry must really have re-presented the batch (not silently dropped it).
	if store.calls < 2 {
		t.Fatalf("expected the backfill to retry the batch; got %d AddCounters calls", store.calls)
	}
}

func TestDurableEventSurvivesRecorderRestartAndDedupsTwoTenants(t *testing.T) {
	store := NewMemStore()
	ctx := context.Background()
	first := NewRecorder(store, testLog()).withClock(func() time.Time { return t0 })
	resultDeltas := []usage.Delta{
		{Meter: usage.MeterResultsIngested, Value: 1},
		{Meter: usage.MeterIngestBytes, Value: 512},
	}
	if err := first.RecordEvent(ctx, "tnA", "kafka:results:0:42", resultDeltas); err != nil {
		t.Fatal(err)
	}
	if err := first.RecordEvent(ctx, "tnB", "kafka:results:0:42", resultDeltas); err != nil {
		t.Fatal(err)
	}
	// Lose the process-local recorder, then replay the same broker delivery in
	// the next hour. Its original transaction is still present in the store.
	restarted := NewRecorder(store, testLog()).withClock(func() time.Time { return t0.Add(time.Hour) })
	if err := restarted.RecordEvent(ctx, "tnA", "kafka:results:0:42", resultDeltas); err != nil {
		t.Fatal(err)
	}
	store.failNextAdd()
	if err := restarted.RecordEvent(ctx, "tnA", "kafka:results:0:43", resultDeltas); err == nil {
		t.Fatal("store outage must fail the counted source event")
	}
	if err := restarted.RecordEvent(ctx, "tnA", "kafka:results:0:43", resultDeltas); err != nil {
		t.Fatal(err)
	}
	if err := restarted.RecordEvent(ctx, "tnA", "kafka:results:0:43", resultDeltas); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Query(ctx, t0.Add(-time.Hour), t0.Add(2*time.Hour), "")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	for _, row := range rows {
		counts[row.TenantID+"|"+row.Meter+"|"+row.PeriodStart.Format("15:04")] = row.Value
	}
	if counts["tnA|results_ingested|14:00"] != 1 || counts["tnA|ingest_bytes|14:00"] != 512 ||
		counts["tnB|results_ingested|14:00"] != 1 || counts["tnB|ingest_bytes|14:00"] != 512 ||
		counts["tnA|results_ingested|15:00"] != 1 || counts["tnA|ingest_bytes|15:00"] != 512 {
		t.Fatalf("crash/replay or tenant isolation changed usage: %+v", counts)
	}
}

type acknowledgedLateEventStore struct {
	*MemStore
	failOnce bool
}

func (s *acknowledgedLateEventStore) RecordEvent(ctx context.Context, tenantID, eventID string, deltas []CounterDelta) error {
	if err := s.MemStore.RecordEvent(ctx, tenantID, eventID, deltas); err != nil {
		return err
	}
	if s.failOnce {
		s.failOnce = false
		return context.DeadlineExceeded // committed, but the client missed the acknowledgement
	}
	return nil
}

func TestDurableEventCommitThenLostAckDoesNotDoubleOnRestart(t *testing.T) {
	store := &acknowledgedLateEventStore{MemStore: NewMemStore(), failOnce: true}
	ctx := context.Background()
	deltas := []usage.Delta{{Meter: usage.MeterFlowEvents, Value: 17}}
	first := NewRecorder(store, testLog()).withClock(func() time.Time { return t0 })
	if err := first.RecordEvent(ctx, "tnA", "nats:flow:24", deltas); err == nil {
		t.Fatal("lost commit acknowledgement was not reported")
	}
	restarted := NewRecorder(store, testLog()).withClock(func() time.Time { return t0.Add(time.Hour) })
	if err := restarted.RecordEvent(ctx, "tnA", "nats:flow:24", deltas); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Query(ctx, t0.Add(-time.Hour), t0.Add(2*time.Hour), "tnA")
	if err != nil || len(rows) != 1 || rows[0].Value != 17 || !rows[0].PeriodStart.Equal(PeriodStart(t0)) {
		t.Fatalf("ambiguous commit redelivery counted twice: rows=%+v err=%v", rows, err)
	}
}

// An erased tenant cannot create a fresh durable usage event; the active
// sibling can still record one through the same fenced recorder.
func TestDurableEventDropsAnErasedTenantsUsage(t *testing.T) {
	store := NewMemStore()
	r := NewRecorder(store, nil).WithWriterFence(erasedTenantFence{tenant: "tnErased"})
	ctx := context.Background()
	if err := r.RecordEvent(ctx, "tnA", "result-a", []usage.Delta{{Meter: usage.MeterResultsIngested, Value: 3}}); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordEvent(ctx, "tnErased", "result-erased", []usage.Delta{{Meter: usage.MeterResultsIngested, Value: 5}}); err != nil {
		t.Fatalf("erased tenant must be fenced before the store write: %v", err)
	}
	all, err := store.Query(ctx, time.Time{}, time.Now().Add(Period), "")
	if err != nil {
		t.Fatal(err)
	}
	var kept, erased int64
	for _, rec := range all {
		switch rec.TenantID {
		case "tnA":
			kept += rec.Value
		case "tnErased":
			erased += rec.Value
		}
	}
	if kept != 3 || erased != 0 {
		t.Fatalf("usage after fenced writes: tnA=%d, erased tenant=%d; want 3 and 0", kept, erased)
	}
}

// erasedTenantFence is the lifecycle writer fence with one tenant erased.
type erasedTenantFence struct{ tenant string }

func (f erasedTenantFence) WithTenantWrites(ctx context.Context, tenants []string, write func(context.Context) error) error {
	for _, id := range tenants {
		if id == f.tenant {
			return tenancy.ErrTenantWritesFenced
		}
	}
	return write(ctx)
}

func (f erasedTenantFence) WithPartitionedTenantWrites(ctx context.Context, tenants []string, write func(context.Context, map[string]error) error) error {
	fenced := map[string]error{}
	for _, id := range tenants {
		if id == f.tenant {
			fenced[id] = tenancy.ErrTenantWritesFenced
		}
	}
	return write(ctx, fenced)
}
