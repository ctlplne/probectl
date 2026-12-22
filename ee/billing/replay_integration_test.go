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

// The journal forgets events after a week, and a replay is still not counted
// twice, while everything new is counted: a later record, another lane, and a
// topic that was made anew and numbers its records from zero again.
func TestUsageJournalForgetsOldEventsButNotThatTheyCounted(t *testing.T) {
	ctx := context.Background()
	pool := itPool(t)
	defer pool.Close()
	ids := make([]string, 2)
	for i := range ids {
		slug := fmt.Sprintf("it-usage-bound-%d-%d", time.Now().UnixNano(), i)
		if err := pool.QueryRow(ctx, `INSERT INTO public.tenants (slug, name) VALUES ($1, $1) RETURNING id::text`, slug).Scan(&ids[i]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id = ANY($1::uuid[])`, ids)
	})
	store := NewPGStore(pool)
	now := time.Now()
	old := now.Add(-10 * 24 * time.Hour)
	record := func(tenant, id string) {
		t.Helper()
		if err := NewRecorder(store, testLog()).RecordEvent(ctx, tenant, id, []usage.Delta{{Meter: usage.MeterResultsIngested, Value: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	counted := func(tenant string) (n int64) {
		t.Helper()
		rows, err := store.Query(ctx, now.Add(-time.Hour), now.Add(2*time.Hour), tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			n += row.Value
		}
		return n
	}
	at := func(lane string, position int, when time.Time) string {
		return fmt.Sprintf("kafka:results:%s:%d@%d", lane, position, when.UnixMilli())
	}
	for _, tenant := range ids {
		for position := 1; position <= 5; position++ {
			record(tenant, at("0", position, old))
		}
		record(tenant, "answer-1")
	}
	if _, err := pool.Exec(ctx, `UPDATE public.usage_event_journal SET recorded_at = $2 WHERE tenant_id = ANY($1::uuid[])`, ids, old.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	record(ids[0], at("0", 6, now)) // one event inside the window
	if n, err := store.PruneJournal(ctx, ids[0], now.Add(-JournalWindow)); err != nil || n != 6 {
		t.Fatalf("pruned %d events (%v), want 6", n, err)
	}
	var left [2]int
	for i, tenant := range ids {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.usage_event_journal WHERE tenant_id = $1::uuid`, tenant).Scan(&left[i]); err != nil {
			t.Fatal(err)
		}
	}
	if left != [2]int{1, 6} {
		t.Fatalf("the journal keeps %v events, want 1 and 6: only the first tenant was pruned", left)
	}
	base := counted(ids[0])
	for _, step := range []struct {
		name, id string
		adds     int64
	}{
		{"a replay of a forgotten event", at("0", 3, old), 0},
		{"the same without the broker's time", "kafka:results:0:3", 0},
		{"a replay of a remembered event", at("0", 6, now), 0},
		{"the next event", at("0", 7, now), 1},
		{"another lane", at("1", 1, now), 1},
		{"the first record of a topic made anew", at("0", 1, now), 1},
		{"and its replay", at("0", 1, now), 0},
	} {
		before := counted(ids[0])
		record(ids[0], step.id)
		if got := counted(ids[0]) - before; got != step.adds {
			t.Errorf("%s added %d, want %d", step.name, got, step.adds)
		}
	}
	if got := counted(ids[0]) - base; got != 3 {
		t.Errorf("counted %d new events, want 3", got)
	}
	// The provider role reaches one tenant's checkpoints at a time (G7-1).
	for bound, want := range map[string]int{"": 0, ids[0]: 1, ids[1]: 0} {
		if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
			if _, err := q.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1, true)`, bound); err != nil {
				return err
			}
			var n int
			if err := q.QueryRow(ctx, `SELECT count(*) FROM public.usage_event_checkpoints WHERE tenant_id = ANY($1::uuid[])`, ids).Scan(&n); err != nil {
				return err
			}
			if n != want {
				t.Errorf("bound to %q the provider role sees %d checkpoints, want %d", bound, n, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
