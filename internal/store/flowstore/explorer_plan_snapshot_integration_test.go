// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// One flow answer is assembled from several reads of the same table, and each
// read resolves the stored parts for itself. A writer keeps adding rows, to
// new groups and to groups that already exist, and merges parts, while a
// reader asks. Every answer must be whole: the listed rows and the remainder
// add up to the totals, and the totals are a whole number of stored rows per
// group counted. An answer that mixes two moments breaks one of those sums.
func TestClickHouseFlowPlanIsOneSnapshotWhileRowsArrive(t *testing.T) {
	store := explorerIntegrationStore(t)
	tenant := uuid.NewString()
	t.Cleanup(func() { cleanupExplorerFixtureTenant(t, store, tenant) })
	ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	plan := flow.QueryPlan{From: at.Add(-time.Minute), To: at.Add(time.Minute), DataSeries: "raw", GroupBy: []string{"src_port"},
		Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}, {Measure: "flows", Calculation: "total"}}, RowLimit: 3}
	const inserts, groups = 150, 6
	stop := make(chan struct{})
	var writer sync.WaitGroup
	var writeErr error
	t.Cleanup(writer.Wait) // before the tenant's rows are removed
	writer.Go(func() {
		defer close(stop)
		for i := range inserts {
			row := explorerFixtureRow(tenant)
			row.TS, row.StartTS = at.Add(time.Duration(i)*time.Millisecond), at.Add(-time.Second)
			// After the first rows every arrival joins an existing group: the
			// number of groups no longer moves, only what they hold.
			row.SrcPort, row.DstPort, row.BytesScaled = uint16(20000+i%groups), uint16(30000+i), 100
			if writeErr = store.Insert(ctx, []Row{row}); writeErr != nil {
				return
			}
			if i%25 == 24 {
				if writeErr = store.exec(ctx, "", "OPTIMIZE TABLE "+sharedFlowsTable+" FINAL", nil, nil); writeErr != nil {
					return
				}
			}
		}
	})
	number := func(value string) uint64 {
		t.Helper()
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			t.Fatal("answer metric is not a whole number", value)
		}
		return parsed
	}
	answers, retries := 0, 0
	for reading := true; reading; {
		select {
		case <-stop:
			reading = false
		default:
		}
		result, err := store.ExplorePlan(ctx, PlanQuery{TenantID: tenant, Plan: plan})
		if err != nil {
			t.Fatalf("answer %d while rows arrived: %v", answers, err)
		}
		answers++
		retries += result.SnapshotRetries
		bytes, flows := uint64(0), uint64(0)
		for _, row := range result.Rows {
			bytes, flows = bytes+number(row.Metrics["bytes:total"]), flows+number(row.Metrics["flows:total"])
		}
		if result.Other != nil {
			bytes, flows = bytes+number(result.Other.Metrics["bytes:total"]), flows+number(result.Other.Metrics["flows:total"])
		}
		totalBytes, totalFlows := number(result.Totals["bytes:total"]), number(result.Totals["flows:total"])
		if bytes != totalBytes || flows != totalFlows || totalBytes != totalFlows*100 || (totalFlows == 0) != (result.TotalGroups == 0) || uint64(result.TotalGroups) > totalFlows {
			t.Fatalf("answer %d mixes moments: rows+other=%d bytes/%d flows, totals=%d bytes/%d flows, groups=%d", answers, bytes, flows, totalBytes, totalFlows, result.TotalGroups)
		}
	}
	writer.Wait()
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	result, err := store.ExplorePlan(ctx, PlanQuery{TenantID: tenant, Plan: plan})
	if err != nil || result.TotalGroups != groups || result.Totals["flows:total"] != strconv.Itoa(inserts) || result.Totals["bytes:total"] != strconv.Itoa(inserts*100) {
		t.Fatal("the settled answer lost rows", result.TotalGroups, result.Totals, err)
	}
	t.Logf("%d whole answers while %d inserts and %d merges landed; %d reads were repeated", answers, inserts, inserts/25, retries)
}

// The same interleaving without timing, on the real store: rows land after
// the input was listed and before the statement runs. The statement, held
// under the listed marks, answers from the listed rows alone; the arrival
// belongs to the next answer. Merging the listed parts changes nothing. A
// merge that folds the arrival into a listed part is the one case the marks
// cannot separate, and the statement's own closing list reports it.
func TestClickHouseFlowPlanAnswersFromItsListedInputOnly(t *testing.T) {
	store := explorerIntegrationStore(t)
	tenants := []string{uuid.NewString(), uuid.NewString()}
	t.Cleanup(func() {
		for _, tenant := range tenants {
			cleanupExplorerFixtureTenant(t, store, tenant)
		}
	})
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	type lane struct {
		ctx  context.Context
		read planSteadyRead
	}
	var table string
	lanes := make([]lane, len(tenants))
	for i, tenant := range tenants {
		ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
		budget, err := explorerPlanBudget(ctx, store, tenant, store)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := flow.NormalizeQueryPlanWithVocabulary(flow.QueryPlan{From: at.Add(-time.Minute), To: at.Add(time.Minute), DataSeries: "raw", GroupBy: []string{"src_port"},
			Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}}}, time.Now(), flow.QueryVocabulary{})
		if err != nil {
			t.Fatal(err)
		}
		target, err := store.route(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := store.readLane(target, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if table, err = tableFor(target); err != nil {
			t.Fatal(err)
		}
		lanes[i] = lane{ctx: withExplorerBudget(ctx, budget), read: planSteadyRead{target: target, lane: reader, budget: budget, plan: plan, query: PlanQuery{TenantID: tenant, Plan: plan}}}
	}
	insert := func(i int, port uint16) {
		t.Helper()
		row := explorerFixtureRow(tenants[i])
		row.TS, row.StartTS, row.SrcPort, row.BytesScaled = at, at.Add(-time.Second), port, 100
		if err := store.Insert(lanes[i].ctx, []Row{row}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(i int) []planPart {
		t.Helper()
		parts, err := store.planInputs(lanes[i].ctx, lanes[i].read, table)
		if err != nil {
			t.Fatal(err)
		}
		return parts
	}
	// statement runs the answer's one statement under the given listed input,
	// exactly as planSteadyAnswer does after its own listing.
	statement := func(i int, listed []planPart) (PlanResult, error) {
		t.Helper()
		read, marks := lanes[i].read, planMarks(listed)
		sql, params, err := planSQLForMarks(marks, read.budget, read.plan, table, nil, tenants[i], nil, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		params["tenant"] = tenants[i]
		rows, err := store.explorerQueryRows(lanes[i].ctx, read.target, read.lane, tenants[i], sql, params)
		if err != nil {
			t.Fatal(err)
		}
		return decodeSteadyPlanRows(read.plan, rows, listed, marks)
	}
	merge := func() {
		t.Helper()
		if err := store.exec(t.Context(), "", "OPTIMIZE TABLE "+table+" FINAL", nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	// First tenant: an arrival after the list, then a merge that folds it in.
	insert(0, 20001)
	listed := list(0)
	if len(listed) != 1 {
		t.Fatal("the tenant's one stored part was not listed", listed)
	}
	if foreign := list(1); len(foreign) != 0 {
		t.Fatal("another tenant's list names this tenant's parts", foreign)
	}
	insert(0, 20002) // lands between the list and the statement
	got, err := statement(0, listed)
	if err != nil || got.TotalGroups != 1 || len(got.Rows) != 1 || got.Rows[0].Group["src_port"] != "20001" || got.Totals["bytes:total"] != "100" {
		t.Fatal("a row that arrived after the list entered the answer", got.TotalGroups, got.Rows, got.Totals, err)
	}
	if now := list(0); len(now) != 2 {
		t.Fatal("the arrival was not stored as its own part", now)
	}
	merge()
	if _, err := statement(0, listed); !errors.Is(err, errPlanInputMoved) {
		t.Fatal("a merge that folded a later arrival into a listed part went unseen", err)
	}
	result, err := store.ExplorePlan(lanes[0].ctx, PlanQuery{TenantID: tenants[0], Plan: lanes[0].read.plan})
	if err != nil || result.TotalGroups != 2 || result.Totals["bytes:total"] != "200" || result.SnapshotRetries != 0 {
		t.Fatal("the next answer does not hold both rows", result.TotalGroups, result.Totals, result.SnapshotRetries, err)
	}

	// Second tenant: the listed parts are merged among themselves, then a row
	// arrives. The answer is still exactly the listed rows.
	insert(1, 21001)
	insert(1, 21002)
	listed = list(1)
	if len(listed) != 2 {
		t.Fatal("the tenant's two stored parts were not listed", listed)
	}
	merge()
	insert(1, 21003)
	if now := list(1); len(now) != 2 || planMarks(now)[now[0].partition] <= planMarks(listed)[listed[0].partition] {
		t.Fatal("the listed parts were not merged into one beside the arrival", now)
	}
	got, err = statement(1, listed)
	if err != nil || got.TotalGroups != 2 || got.Totals["bytes:total"] != "200" {
		t.Fatal("a merge of the listed parts changed the answer, or the arrival entered it", got.TotalGroups, got.Totals, err)
	}
	for _, row := range got.Rows {
		if row.Group["src_port"] == "21003" {
			t.Fatal("the arrival is in the answer", got.Rows)
		}
	}
}
