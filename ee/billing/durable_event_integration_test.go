// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package billing

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

func TestPGDurableUsageEventSurvivesRestartAndKeepsTenantScope(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	ids := make([]string, 2)
	for i := range ids {
		slug := fmt.Sprintf("it-usage-event-%d-%d", time.Now().UnixNano(), i)
		if err := pool.QueryRow(ctx,
			`INSERT INTO public.tenants (slug, name) VALUES ($1, $1) RETURNING id::text`, slug).Scan(&ids[i]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, tenant := range ids {
			_, _ = pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id = $1::uuid`, tenant)
		}
	})
	period := PeriodStart(time.Now())
	store := NewPGStore(pool)
	deltas := []usage.Delta{
		{Meter: usage.MeterResultsIngested, Value: 1},
		{Meter: usage.MeterIngestBytes, Value: 512},
	}
	first := NewRecorder(store, testLog()).withClock(func() time.Time { return period })
	for _, tenant := range ids {
		if err := first.RecordEvent(ctx, tenant, "kafka:results:0:42", deltas); err != nil {
			t.Fatal(err)
		}
	}
	// A new process has no pending map to recover, but the database claim and
	// both counters are already durable. A replay in the next hour is a no-op.
	restarted := NewRecorder(NewPGStore(pool), testLog()).withClock(func() time.Time { return period.Add(time.Hour) })
	if err := restarted.RecordEvent(ctx, ids[0], "kafka:results:0:42", deltas); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range ids {
		rows, err := store.Query(ctx, period.Add(-time.Hour), period.Add(2*time.Hour), tenant)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 {
			t.Fatalf("tenant %s has %d usage rows, want 2: %+v", tenant, len(rows), rows)
		}
		values := map[string]int64{}
		for _, row := range rows {
			if row.TenantID != tenant || !row.PeriodStart.Equal(period) {
				t.Fatalf("cross-tenant or replayed-period usage: %+v", row)
			}
			values[row.Meter] = row.Value
		}
		if values[usage.MeterResultsIngested] != 1 || values[usage.MeterIngestBytes] != 512 {
			t.Fatalf("tenant %s usage: %+v", tenant, values)
		}
	}
	var visible int
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(ids[0])), pool, func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx,
			`SELECT count(*) FROM public.usage_records WHERE tenant_id = $1::uuid`, ids[1]).Scan(&visible)
	}); err != nil {
		t.Fatal(err)
	}
	if visible != 0 {
		t.Fatalf("tenant A saw %d tenant B usage rows", visible)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(ids[0])), pool, func(ctx context.Context, sc tenancy.Scope) error {
		var visible int
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM public.usage_event_journal`).Scan(&visible)
	}); err == nil {
		t.Fatal("tenant app role could read provider-owned usage event identities")
	}
	// The provider role itself reaches one tenant's identities at a time
	// (docs/guardrails.md G7-1): none without a bound tenant, and only the
	// bound tenant's with one, even when the query names the sibling.
	for bound, want := range map[string][2]int{"": {0, 0}, ids[0]: {1, 0}, ids[1]: {0, 1}} {
		if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
			if bound != "" {
				if _, err := q.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1, true)`, bound); err != nil {
					return err
				}
			}
			for i, tenant := range ids {
				var n int
				if err := q.QueryRow(ctx,
					`SELECT count(*) FROM public.usage_event_journal WHERE tenant_id = $1::uuid`, tenant).Scan(&n); err != nil {
					return err
				}
				if n != want[i] {
					t.Errorf("provider bound to %q saw %d identities of tenant %d, want %d", bound, n, i, want[i])
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Even a caller that forgot the Go writer fence cannot recreate usage
	// after the lifecycle transition: the journal's database trigger refuses
	// the insert. The active sibling continues to count.
	if _, err := pool.Exec(ctx,
		`UPDATE public.tenants SET status='offboarding', audit_write_fenced_at=now() WHERE id=$1::uuid`, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := restarted.RecordEvent(ctx, ids[0], "kafka:results:0:43", deltas); err == nil {
		t.Fatal("offboarding tenant created a new usage event")
	}
	if err := restarted.RecordEvent(ctx, ids[1], "kafka:results:0:43", deltas); err != nil {
		t.Fatalf("active sibling was blocked by another tenant's fence: %v", err)
	}
	rows, err := store.Query(ctx, period.Add(-time.Hour), period.Add(2*time.Hour), ids[1])
	if err != nil || len(rows) != 4 {
		t.Fatalf("active sibling's next event missing: rows=%+v err=%v", rows, err)
	}
}
