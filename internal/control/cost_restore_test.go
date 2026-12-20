// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

const (
	costRestoreRed  = "00000000-0000-4000-8000-00000000c041"
	costRestoreBlue = "00000000-0000-4000-8000-00000000c042"
)

var costRestoreNow = time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)

func costRestoreFlow(tenant string, at time.Time, bytes uint64) flowstore.Row {
	return flowstore.Row{TenantID: tenant, AgentID: "collector-1", Exporter: "192.0.2.1", Protocol: "ipfix",
		TS: at, StartTS: at.Add(-time.Second), SrcAddr: "10.0.1.5", DstAddr: "10.0.2.7", SrcPort: uint16(at.Unix() % 60000),
		DstPort: 443, Transport: "tcp", NetType: "ipv4", Bytes: bytes / 100, Sampling: 100, BytesScaled: bytes}
}

func costRestoreServer(t *testing.T, flows flowstore.Store) (*Server, *cost.Engine) {
	t.Helper()
	zones, err := cost.ParseZoneRules("10.0.1.0/24=us-east-1a,10.0.2.0/24=us-east-1b")
	if err != nil {
		t.Fatal(err)
	}
	engine := cost.NewEngine(cost.NewMapper(zones, nil), cost.DefaultPriceTable(), nil, func() time.Time { return costRestoreNow })
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithFlowStore(flows).WithCost(engine)
	if !srv.EnableCostRestore() {
		t.Fatal("restores were not enabled over a readable flow store")
	}
	return srv, engine
}

// TestRestoreCostRebuildsFromTheTenantsOwnFlows (FX-48, F41): a restart's
// restore rebuilds one tenant's month-to-date totals from its own stored
// flows only, prices them, leaves last month out, and never touches another
// tenant, which gets its own totals from its own restore.
func TestRestoreCostRebuildsFromTheTenantsOwnFlows(t *testing.T) {
	ctx := context.Background()
	mem := flowstore.NewMemory()
	if err := mem.Insert(ctx, []flowstore.Row{
		costRestoreFlow(costRestoreRed, time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC), 4<<30),
		costRestoreFlow(costRestoreRed, costRestoreNow.Add(-time.Hour), 6<<30),
		costRestoreFlow(costRestoreRed, time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC), 50<<30), // last month
		costRestoreFlow(costRestoreBlue, costRestoreNow.Add(-2*time.Hour), 1<<30),
	}); err != nil {
		t.Fatal(err)
	}
	srv, engine := costRestoreServer(t, mem)
	n, err := srv.RestoreCost(ctx, costRestoreRed)
	if err != nil || n != 2 {
		t.Fatalf("restored %d groups (%v), want 2", n, err)
	}
	red := engine.Summary(costRestoreRed)
	if red.TotalBytes != 10<<30 || red.ByClass[cost.ClassInterAZ].Bytes != 10<<30 || red.TotalUSD < 0.099 || red.TotalUSD > 0.101 {
		t.Fatalf("red summary = %+v; want this month's 10 GiB at $0.10", red)
	}
	if !red.DataSince.Equal(time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("red data_since = %v", red.DataSince)
	}
	if blue := engine.Summary(costRestoreBlue); blue.TotalBytes != 0 {
		t.Fatalf("CROSS-TENANT COST LEAK: restoring red gave blue %+v", blue)
	}
	if n, err := srv.RestoreCost(ctx, costRestoreBlue); err != nil || n != 1 || engine.Summary(costRestoreBlue).TotalBytes != 1<<30 {
		t.Fatalf("blue restored %d (%v): %+v", n, err, engine.Summary(costRestoreBlue))
	}
	if engine.Summary(costRestoreRed).TotalBytes != 10<<30 {
		t.Fatal("restoring blue changed red")
	}
}

// dayBudgetFlows is a flow store whose reads refuse any span longer than a
// day, and the whole of one day, as a store holding too many groups would.
type dayBudgetFlows struct {
	*flowstore.Memory
	tooLarge time.Time
	reads    []time.Time
}

func (d *dayBudgetFlows) PairHours(ctx context.Context, tenant string, from, to time.Time, limit int) ([]flowstore.PairHour, error) {
	d.reads = append(d.reads, from)
	if to.Sub(from) > 24*time.Hour || from.Equal(d.tooLarge) {
		return nil, flowstore.ErrGroupLimit
	}
	return d.Memory.PairHours(ctx, tenant, from, to, limit)
}

// TestRestoreCostKeepsTheNewestDaysOfALargeMonth: a month too large for one
// read is read a day at a time, newest first; the days after one that does
// not fit are kept whole, and data_since says where the totals start.
func TestRestoreCostKeepsTheNewestDaysOfALargeMonth(t *testing.T) {
	ctx := context.Background()
	flows := &dayBudgetFlows{Memory: flowstore.NewMemory(), tooLarge: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	if err := flows.Insert(ctx, []flowstore.Row{
		costRestoreFlow(costRestoreRed, time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), 8<<30),
		costRestoreFlow(costRestoreRed, time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC), 4<<30),
		costRestoreFlow(costRestoreRed, time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC), 2<<30),
		costRestoreFlow(costRestoreRed, costRestoreNow.Add(-time.Minute), 1<<30),
	}); err != nil {
		t.Fatal(err)
	}
	srv, engine := costRestoreServer(t, flows)
	if n, err := srv.RestoreCost(ctx, costRestoreRed); err != nil || n != 2 {
		t.Fatalf("restored %d groups (%v), want the two newest days' 2", n, err)
	}
	s := engine.Summary(costRestoreRed)
	if s.TotalBytes != 3<<30 || !s.DataSince.Equal(time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("summary = %d GiB since %v; want 3 GiB since 3 Dec 09:00", s.TotalBytes>>30, s.DataSince)
	}
	want := []time.Time{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	if len(flows.reads) != len(want) {
		t.Fatalf("reads started at %v, want %v", flows.reads, want)
	}
	for i := range want {
		if !flows.reads[i].Equal(want[i]) {
			t.Fatalf("reads started at %v, want %v", flows.reads, want)
		}
	}
}

// TestCostRefresherRestoresEachTenantOnceThenOnceMore: each listed tenant is
// restored when first seen and once more after the second-pass delay; a
// failed read is tried again; an unlisted tenant is forgotten.
func TestCostRefresherRestoresEachTenantOnceThenOnceMore(t *testing.T) {
	calls := map[string]int{}
	fail := true
	r := &CostMapsRefresher{log: logging.New(io.Discard, "error", "json"), secondPass: time.Hour}
	r.WithHistoryRestore(func(_ context.Context, tenant string) (int, error) {
		calls[tenant]++
		if tenant == costRestoreBlue && fail {
			return 0, errors.New("flow store unavailable")
		}
		return 1, nil
	})
	ctx := context.Background()
	tenants := []string{costRestoreRed, costRestoreBlue}
	r.RestoreDue(ctx, tenants)
	r.RestoreDue(ctx, tenants)
	if calls[costRestoreRed] != 1 || calls[costRestoreBlue] != 2 {
		t.Fatalf("calls = %v; want red once and blue retried", calls)
	}
	fail = false
	r.RestoreDue(ctx, tenants)
	for key, attempt := range r.attempts {
		attempt.first = attempt.first.Add(-2 * time.Hour)
		r.attempts[key] = attempt
	}
	r.RestoreDue(ctx, tenants)
	r.RestoreDue(ctx, tenants)
	if calls[costRestoreRed] != 2 || calls[costRestoreBlue] != 4 {
		t.Fatalf("calls = %v; want red twice and blue's two passes after its retry", calls)
	}
	r.RestoreDue(ctx, []string{costRestoreRed})
	if _, ok := r.attempts[costRestoreBlue]; ok {
		t.Fatal("a tenant no longer listed was not forgotten")
	}
}
