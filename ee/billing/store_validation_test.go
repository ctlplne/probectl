// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"errors"
	"testing"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

// A usage event that names no tenant, no source identity, another tenant's
// counter or a non-positive amount is refused before any database work, so the
// store here has no pool at all. An event with nothing to count is a no-op.
func TestRecordEventRefusesInvalidInputBeforeTheDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPGStore(nil)
	good := CounterDelta{TenantID: "tenant-a", Meter: usage.MeterResultsIngested, Period: PeriodStart(t0), Delta: 1}
	for name, c := range map[string]struct {
		tenant, event string
		deltas        []CounterDelta
	}{
		"no tenant":           {"", "kafka:results:0:1", []CounterDelta{good}},
		"no source identity":  {"tenant-a", "", []CounterDelta{good}},
		"another tenant's":    {"tenant-b", "kafka:results:0:1", []CounterDelta{good}},
		"unnamed meter":       {"tenant-a", "kafka:results:0:1", []CounterDelta{{TenantID: "tenant-a", Delta: 1}}},
		"non-positive amount": {"tenant-a", "kafka:results:0:1", []CounterDelta{{TenantID: "tenant-a", Meter: usage.MeterIngestBytes}}},
	} {
		if err := store.RecordEvent(ctx, c.tenant, c.event, c.deltas); err == nil {
			t.Errorf("%s: the event was accepted", name)
		}
	}
	if err := store.RecordEvent(ctx, "tenant-a", "kafka:results:0:1", nil); err != nil {
		t.Errorf("an event with nothing to count: %v", err)
	}
}

// The in-memory store models the same batch rules as PostgreSQL: a retried
// batch id lands once, a failed attempt persists nothing, and two tenants'
// counters never merge.
func TestMemStoreBatchesLandOnceAndStayPerTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	store.SetSlug("tenant-a", "acme")
	period := PeriodStart(t0)
	batch := func(id string) []CounterDelta {
		return []CounterDelta{
			{TenantID: "tenant-a", Meter: usage.MeterResultsIngested, Period: period, Delta: 3, BatchID: id},
			{TenantID: "tenant-b", Meter: usage.MeterResultsIngested, Period: period, Delta: 5, BatchID: id},
		}
	}
	store.failNextAdd()
	if err := store.AddCounters(ctx, batch("b1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("forced failure: %v", err)
	}
	for _, id := range []string{"b1", "b1", "b2"} { // the retry of b1 must not count twice
		if err := store.AddCounters(ctx, batch(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.AddCounters(ctx, nil); err != nil || batchIDOf(nil) != "" {
		t.Fatalf("empty batch: %v", err)
	}
	for tenant, want := range map[string]int64{"tenant-a": 6, "tenant-b": 10} {
		rows, err := store.Query(ctx, period, period.Add(Period), tenant)
		if err != nil || len(rows) != 1 || rows[0].TenantID != tenant || rows[0].Value != want {
			t.Fatalf("%s: rows=%+v err=%v, want one row of %d", tenant, rows, err, want)
		}
	}
	rows, _ := store.Query(ctx, period, period.Add(Period), "tenant-a")
	if rows[0].TenantSlug != "acme" {
		t.Errorf("slug = %q, want acme", rows[0].TenantSlug)
	}
	if len(Meters()) == 0 {
		t.Error("the canonical meter set is empty")
	}
}

// A quota change and its audit receipt land together or not at all.
func TestMemStoreQuotaChangeNeedsItsAuditReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	limit := 5
	quota := Quota{TenantID: "tenant-a", MaxAgents: &limit}
	if err := store.SetQuotaAudited(ctx, quota, nil); err == nil {
		t.Fatal("a quota change without an audit receipt was accepted")
	}
	refused := errors.New("audit refused")
	if err := store.SetQuotaAudited(ctx, quota, func(context.Context, tenancy.Querier) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("audit failure: %v", err)
	}
	if got, _ := store.QuotaFor(ctx, "tenant-a"); got.MaxAgents != nil {
		t.Fatalf("the quota changed although its audit receipt failed: %+v", got)
	}
	if err := store.SetQuotaAudited(ctx, quota, func(context.Context, tenancy.Querier) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.QuotaFor(ctx, "tenant-a"); got.MaxAgents == nil || *got.MaxAgents != 5 {
		t.Fatalf("the audited quota was not stored: %+v", got)
	}
}
