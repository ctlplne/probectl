// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// TestQueryFlowEventsHonorsSrcFilter is the AI-07 regression. query_flows
// advertises a `src` (and `dst`) filter, but the backend ignored it — it chose
// a grouping and only ever filtered on `target`, so a query with src=X returned
// every top-talker regardless of source. Now src/dst actually filter the rows.
func TestQueryFlowEventsHonorsSrcFilter(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	flows := flowstore.NewMemory()
	if err := flows.Insert(ctx, []flowstore.Row{
		{TenantID: "t1", Exporter: "e", TS: now.Add(-time.Minute), SrcAddr: "10.0.0.1", DstAddr: "10.0.0.9", BytesScaled: 5000, PacketsScaled: 50},
		{TenantID: "t1", Exporter: "e", TS: now.Add(-time.Minute), SrcAddr: "10.0.0.2", DstAddr: "10.0.0.9", BytesScaled: 9000, PacketsScaled: 90},
	}); err != nil {
		t.Fatal(err)
	}
	src := changeEventsSource{flow: flows}
	rng := ai.TimeRange{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}

	rows, err := src.QueryEvents(ctx, "t1", map[string]string{"type": "flow", "src": "10.0.0.1"}, rng, 50)
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("AI-07: src=10.0.0.1 returned no rows though that source has flows")
	}
	for _, r := range rows {
		if r["target"] != "10.0.0.1" {
			t.Fatalf("AI-07: query_flows src=10.0.0.1 returned a non-matching source %v (filter ignored)", r["target"])
		}
	}
}

// TestTrafficEvidenceIsAboutTheQuestion: a question about a network gets the senders to that
// network, one about an address gets that address however small its traffic is, and the sizes
// carry a unit.
func TestTrafficEvidenceIsAboutTheQuestion(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	flows := flowstore.NewMemory()
	rows := []flowstore.Row{
		{TenantID: "t1", Exporter: "e", TS: now.Add(-time.Minute), SrcAddr: "198.51.100.7", DstAddr: "192.0.2.10", BytesScaled: 17_598_946_218, PacketsScaled: 50},
		{TenantID: "t2", Exporter: "e", TS: now.Add(-time.Minute), SrcAddr: "198.51.100.66", DstAddr: "192.0.2.10", BytesScaled: 99_000_000_000, PacketsScaled: 50},
	}
	for i := range 60 { // busier than what is asked about, and of no interest
		rows = append(rows, flowstore.Row{TenantID: "t1", Exporter: "e", TS: now.Add(-time.Minute), SrcAddr: "10.0.0.1",
			DstAddr: fmt.Sprintf("10.0.1.%d", i), BytesScaled: 50_000_000_000, PacketsScaled: 90})
	}
	if err := flows.Insert(ctx, rows); err != nil {
		t.Fatal(err)
	}
	src, rng := changeEventsSource{flow: flows}, ai.TimeRange{Start: now.Add(-time.Hour), End: now}
	for _, tc := range []struct {
		subject        map[string]string
		title, summary string
	}{
		{map[string]string{"prefix": "192.0.2.0/24"}, "198.51.100.7 sent 17.6 GB", "to 192.0.2.0/24 in one flow within 1 h"},
		{map[string]string{"target": "192.0.2.10"}, "192.0.2.10 received 17.6 GB", "in one flow within 1 h"},
		{map[string]string{"src": "198.51.100.7"}, "198.51.100.7 sent 17.6 GB", "in one flow within 1 h"},
	} {
		got, err := src.QueryEvents(ctx, "t1", tc.subject, rng, 20)
		if err != nil || len(got) != 1 || got[0]["title"] != tc.title || got[0]["summary"] != tc.summary {
			t.Errorf("%v: %v, %v; want one row %q, %q", tc.subject, got, err, tc.title, tc.summary)
		}
	}
}
