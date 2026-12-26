// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
)

// checkOnceInExplorer asks the Explorer for the bytes of each network, by what routers say alike and by what a
// router says of itself.
func checkOnceInExplorer(t *testing.T, open func(t *testing.T, tenant string, rows []Row) Store) {
	end := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	for i, c := range onceCases() {
		t.Run(c.name, func(t *testing.T) {
			tenant := fmt.Sprintf("probectl-once-explorer-%d-%d", time.Now().UnixNano(), i)
			rows := c.rows(tenant, end)
			if c.about != 0 {
				_, c.sent = sampledReports(tenant, end)
			}
			var reported uint64
			for _, r := range rows {
				reported += r.BytesScaled
			}
			store := open(t, tenant, rows)
			for _, q := range []struct {
				by    []string
				want  uint64
				about uint64
			}{
				{by: []string{"src_addr", "dst_addr"}, want: c.sent, about: c.about},
				{by: []string{"dst_port", "transport"}, want: c.sent, about: c.about},
				{by: []string{"dst_as_name"}, want: c.sent, about: c.about},
				{by: []string{"exporter"}, want: reported},
				{by: []string{"exporter", "dst_port"}, want: reported},
			} {
				answer, err := store.(interface {
					ExplorePlan(context.Context, PlanQuery) (PlanResult, error)
				}).ExplorePlan(t.Context(), PlanQuery{TenantID: tenant, Plan: flow.QueryPlan{
					From: end.Add(-61 * time.Minute), To: end, GroupBy: q.by, RowLimit: 500, View: "table",
					Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}},
				}})
				if err != nil {
					t.Fatalf("by %v: %v", q.by, err)
				}
				total, err := strconv.ParseUint(answer.Totals["bytes:total"], 10, 64)
				if err != nil || !near(total, q.want, q.about) {
					t.Errorf("by %v: %s bytes (%v), want %d", q.by, answer.Totals["bytes:total"], err, q.want)
				}
			}
		})
	}
}

func TestTheExplorerCountsTrafficOnce(t *testing.T) { checkOnceInExplorer(t, memoryWith) }
