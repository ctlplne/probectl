// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A question reads its own window. What else the tenant has stored, here more
// flows than one question may read, must not refuse it: a busy router stores
// that many within hours.
func TestClickHouseFlowQuestionAnswersPastALongHistory(t *testing.T) {
	store := explorerIntegrationStore(t)
	budget := DefaultExplorerBudget()
	budget.ReadRows = 50_000
	if err := AttachExplorerBudget(store, budget); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	for _, tc := range []struct {
		name string
		ages []time.Duration // of the older flows, before the window
	}{
		{"flows of the day before", []time.Duration{3 * time.Hour, 50 * time.Hour}},
		{"none since three days", []time.Duration{72 * time.Hour}},
		{"no history", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := uuid.NewString()
			ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
			t.Cleanup(func() { cleanupExplorerFixtureTenant(t, store, tenant) })
			rows := make([]Row, 20)
			for i := range rows {
				rows[i] = explorerFixtureRow(tenant)
				rows[i].TS = at.Add(time.Duration(i) * time.Millisecond)
				rows[i].StartTS = rows[i].TS.Add(-time.Second)
			}
			if err := store.Insert(ctx, rows); err != nil {
				t.Fatal(err)
			}
			for _, age := range tc.ages {
				if err := store.exec(ctx, "", "INSERT INTO "+sharedFlowsTable+" (tenant_id,agent_id,exporter,protocol,ts,start_ts,src_addr,dst_addr,dst_port,transport,bytes,packets,sampling,bytes_scaled,packets_scaled,row_id)"+
					" SELECT {tenant:String},'collector-1','192.0.2.1','ipfix',{at:DateTime64(3)}+number/1000,{at:DateTime64(3)},concat('10.0.',toString(intDiv(number,250)%250),'.',toString(number%250)),"+
					"'192.0.2.9',443,'tcp',100,1,1,100,1,concat('old-',toString(number)) FROM numbers(120000)",
					chParams{"tenant": tenant, "at": chTimeParam(at.Add(-age))}, nil); err != nil {
					t.Fatal(err)
				}
			}
			result, err := store.ExplorePlan(ctx, PlanQuery{TenantID: tenant, Plan: flow.QueryPlan{From: at.Add(-time.Minute), To: at.Add(time.Minute),
				GroupBy: []string{"dst_port"}, Metrics: []flow.QueryMetric{{Measure: "flows", Calculation: "total", Role: "primary"}}}})
			if err != nil {
				t.Fatalf("a question about 20 flows: %v", err)
			}
			if result.Totals["flows:total"] != "20" || result.Source != "raw" || result.Coverage == nil || !result.Coverage.CompleteInputs {
				t.Fatalf("answered %v from %s, want 20 raw flows with complete inputs", result.Totals, result.Source)
			}
		})
	}
}
