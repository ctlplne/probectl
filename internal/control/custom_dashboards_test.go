// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"fmt"
	"strings"
	"testing"
)

const boardTestA = "11111111-1111-4111-8111-111111111111"
const boardTestB = "22222222-2222-4222-8222-222222222222"

func validBoard() customDashboardRequest {
	return customDashboardRequest{
		Name: "  NOC wall ",
		Layout: customDashboardLayout{Window: "1h", Panels: []customDashboardPanel{
			{Kind: "test_metric", Title: " Checkout ", Metric: "latency", TestIDs: []string{strings.ToUpper(boardTestA)}},
			{Kind: "stat", Title: "Firing", Metric: "firing_alerts", Width: "full"},
			{Kind: "alerts", Title: "Alerts", TestIDs: []string{boardTestB}},
			{Kind: "flow_top", Title: "Talkers"},
			{Kind: "test_grid", Title: "Grid", Metric: "availability", TestIDs: []string{boardTestB}},
			{Kind: "flow_chart", Title: "Traffic", Metric: "site"},
		}},
	}
}

func TestCustomDashboardValidationNormalizesAGoodBoard(t *testing.T) {
	req := validBoard()
	tests, err := req.clean()
	if err != nil {
		t.Fatal(err)
	}
	if req.Name != "NOC wall" || req.Layout.Panels[0].Title != "Checkout" {
		t.Fatalf("text not trimmed: %q / %q", req.Name, req.Layout.Panels[0].Title)
	}
	for i, p := range req.Layout.Panels {
		if want := fmt.Sprintf("p%d", i+1); p.ID != want {
			t.Fatalf("panel %d id = %q, want %q", i, p.ID, want)
		}
	}
	if req.Layout.Panels[0].Width != "half" || req.Layout.Panels[1].Width != "full" {
		t.Fatalf("widths = %q, %q", req.Layout.Panels[0].Width, req.Layout.Panels[1].Width)
	}
	if got := req.Layout.Panels[3].Metric; got != "pair" {
		t.Fatalf("a board from before talkers could be split by anything else is split by %q, want pair", got)
	}
	if strings.Join(tests, ",") != boardTestA+","+boardTestB {
		t.Fatalf("referenced tests = %v, want both, lower-cased and sorted", tests)
	}
}

func TestCustomDashboardValidationRefusesBadBoards(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*customDashboardRequest)
		want   string
	}{
		{"no name", func(r *customDashboardRequest) { r.Name = " " }, "name"},
		{"unknown window", func(r *customDashboardRequest) { r.Layout.Window = "7d" }, "window"},
		{"no panels", func(r *customDashboardRequest) { r.Layout.Panels = nil }, "between 1 and 24 panels"},
		{"too many panels", func(r *customDashboardRequest) {
			for len(r.Layout.Panels) <= maxCustomDashboardPanels {
				r.Layout.Panels = append(r.Layout.Panels, customDashboardPanel{Kind: "flow_top", Title: "x"})
			}
		}, "between 1 and 24 panels"},
		{"unknown kind", func(r *customDashboardRequest) { r.Layout.Panels[3].Kind = "sql" }, "kind"},
		{"no title", func(r *customDashboardRequest) { r.Layout.Panels[3].Title = "" }, "title"},
		{"bad width", func(r *customDashboardRequest) { r.Layout.Panels[3].Width = "wide" }, "width"},
		{"duplicate ids", func(r *customDashboardRequest) { r.Layout.Panels[0].ID, r.Layout.Panels[1].ID = "a", "a" }, "unique"},
		{"bad id", func(r *customDashboardRequest) { r.Layout.Panels[0].ID = "a b" }, "unique"},
		{"chart without tests", func(r *customDashboardRequest) { r.Layout.Panels[0].TestIDs = nil }, "at least one test"},
		{"chart with an unknown measurement", func(r *customDashboardRequest) { r.Layout.Panels[0].Metric = "jitter" }, "metric must be one of"},
		{"count with tests", func(r *customDashboardRequest) { r.Layout.Panels[1].TestIDs = []string{boardTestA} }, "takes no tests"},
		{"count with a chart metric", func(r *customDashboardRequest) { r.Layout.Panels[1].Metric = "latency" }, "metric must be one of"},
		{"alerts with a metric", func(r *customDashboardRequest) { r.Layout.Panels[2].Metric = "latency" }, "takes no metric"},
		{"talkers split by a measurement", func(r *customDashboardRequest) { r.Layout.Panels[3].Metric = "latency" }, "metric must be one of"},
		{"grid without tests", func(r *customDashboardRequest) { r.Layout.Panels[4].TestIDs = nil }, "at least one test"},
		{"traffic split by nothing", func(r *customDashboardRequest) { r.Layout.Panels[5].Metric = "" }, "metric must be one of"},
		{"traffic of a test", func(r *customDashboardRequest) { r.Layout.Panels[5].TestIDs = []string{boardTestA} }, "takes no tests"},
		{"not a test id", func(r *customDashboardRequest) { r.Layout.Panels[0].TestIDs = []string{"../../etc"} }, "test UUIDs"},
		{"a selector injection", func(r *customDashboardRequest) { r.Layout.Panels[0].TestIDs = []string{`x"}or{a="`} }, "test UUIDs"},
		{"duplicate tests", func(r *customDashboardRequest) { r.Layout.Panels[0].TestIDs = []string{boardTestA, boardTestA} }, "distinct"},
		{"too many tests", func(r *customDashboardRequest) {
			ids := make([]string, maxCustomPanelTests+1)
			for i := range ids {
				ids[i] = strings.Replace(boardTestA, "1111", strings.Repeat(string(rune('a'+i)), 4), 1)
			}
			r.Layout.Panels[0].TestIDs = ids
		}, "at most 10 tests"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validBoard()
			tc.mutate(&req)
			_, err := req.clean()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("clean() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
