// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// Whoever stands before a screen can open the tools of its browser and ask what the page asks. So a screen may ask for
// what the panels of its board show, and not for what other boards could show: the board is read for each request.

// screenSeries are the series that a panel about tests draws, by its metric. The console asks for the same ones
// (web/src/api/customDashboards.ts).
var screenSeries = map[string]string{
	"latency":      "probectl_probe_duration_seconds",
	"availability": "probectl_probe_success",
	"loss":         "probectl_probe_loss_ratio",
	"rtt":          "probectl_probe_rtt_avg_ms",
}

// screenView is what the panels of one board show.
type screenView struct {
	window                    string
	tests                     []string // those that it names
	allTests, allAlerts       bool
	alerts, incidents, agents bool
	traffic                   []string // by what it is split
	series                    []string
}

func screenViewOf(layout []byte) screenView {
	var board customDashboardLayout
	if json.Unmarshal(layout, &board) != nil {
		return screenView{} // a board that nobody can read shows nothing
	}
	v := screenView{window: board.Window}
	for _, p := range board.Panels {
		v.tests = append(v.tests, p.TestIDs...)
		switch p.Kind {
		case "verdict":
			v.allTests, v.allAlerts, v.alerts, v.incidents = true, true, true, true
		case "test_state":
			v.allTests = v.allTests || len(p.TestIDs) == 0
		case "test_metric", "test_grid":
			v.agents = true
			for _, id := range p.TestIDs {
				v.series = append(v.series, screenSeries[p.Metric]+`{test_id="`+id+`"}`)
			}
		case "stat":
			v.incidents = v.incidents || p.Metric == "open_incidents"
			v.agents = v.agents || p.Metric == "agents_online"
			v.allTests = v.allTests || p.Metric == "failing_tests"
			if p.Metric == "firing_alerts" {
				v.alerts, v.allAlerts = true, true
			}
		case "alerts":
			v.alerts, v.allAlerts = true, v.allAlerts || len(p.TestIDs) == 0
		case "flow_top":
			by := p.Metric
			if by == "" { // as such a panel was before one could choose
				by = flowstore.ByPair
			}
			v.traffic = append(v.traffic, by)
		case "flow_chart":
			v.series = append(v.series, `probectl_flow_bits_per_second{by="`+p.Metric+`"}`)
		}
	}
	return v
}

// may says whether the board shows what a request asks for.
func (v screenView) may(board string, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case "/v1/custom-dashboards/" + board, "/v1/me", "/v1/tests": // a list of tests has those of the board only
		return true
	case "/v1/agents":
		return v.agents
	case "/v1/incidents":
		return v.incidents
	case "/v1/alerts/active":
		return v.alerts
	case "/v1/flows/top": // as the panel asks: no filter, no longer time and no longer list
		return slices.Contains(v.traffic, q.Get("by")) && q.Get("window") == v.window && q.Get("limit") == "10" && !q.Has("filter")
	case "/v1/grafana/api/v1/query_range":
		return slices.Contains(v.series, q.Get("query"))
	}
	return false
}

// screenOf returns what the screen that asks may see, and nil when somebody else asks.
func screenOf(r *http.Request) *screenView {
	p := auth.PrincipalFrom(r.Context())
	if p == nil || p.Screen == "" {
		return nil
	}
	v := screenViewOf(p.ScreenLayout)
	return &v
}

// forScreen leaves of a test what a board shows.
func forScreen(t store.Test) store.Test {
	t.Params = map[string]string{}
	return t
}

// agentForScreen leaves of an agent what a board shows: what it is called, and whether it is there.
func agentForScreen(a fleetAgentView) fleetAgentView {
	return fleetAgentView{Agent: store.Agent{ID: a.ID, Name: a.Name, Hostname: a.Hostname, Status: a.Status, LastSeenAt: a.LastSeenAt,
		Capabilities: []string{}, Labels: map[string]string{}}, HeartbeatState: a.HeartbeatState}
}

// alertsForScreen are the alerts of the tests that the board names, unless it is about all.
func (v *screenView) alertsForScreen(items []namedAlert) []namedAlert {
	if v == nil || v.allAlerts {
		return items
	}
	return slices.DeleteFunc(items, func(a namedAlert) bool { return !slices.Contains(v.tests, a.Labels["test_id"]) })
}
