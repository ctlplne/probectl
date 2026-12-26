// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestListShowsStatusAndLatency(t *testing.T) {
	latency := 12.34
	var out bytes.Buffer
	printTests(&out, []Test{
		{ID: "t1", Name: "checkout", Type: "http", Target: "https://shop.example/", IntervalSeconds: 60, Enabled: true,
			RunCheck: &TestRunCheck{State: "ok"}, Health: &TestHealth{State: "passing", LatencyMs: &latency}},
		{ID: "t2", Name: "db", Type: "tcp", Target: "10.0.0.5:5432", IntervalSeconds: 60, Enabled: true,
			RunCheck: &TestRunCheck{State: "will_not_run", Reason: "private_target"}},
		{ID: "t3", Name: "legacy", Type: "tcp", Target: "127.0.0.1:1", IntervalSeconds: 60, Enabled: true,
			Health: &TestHealth{State: "failing", LastError: "connection refused"}},
		{ID: "t4", Name: "page", Type: "browser", Target: "https://shop.example/", IntervalSeconds: 60, Enabled: true,
			RunCheck: &TestRunCheck{State: "refused", Reason: "needs_browser", RefusingAgents: []TestRefusingAgent{{AgentName: "a"}, {AgentName: "b"}}},
			Health:   &TestHealth{State: "passing", AgentsReporting: 1}},
		{ID: "t5", Name: "unseen", Type: "browser", Target: "https://shop.example/", IntervalSeconds: 60, Enabled: true,
			RunCheck: &TestRunCheck{State: "refused", Reason: "needs_browser"}, Health: &TestHealth{State: "no_data"}},
		{ID: "t6", Name: "call", Type: "agent", Target: "branch", IntervalSeconds: 60, Enabled: true,
			Health: &TestHealth{State: "degraded", Problem: "calls sound poor, 2.9 of 5"}},
	})
	got := out.String()
	for _, want := range []string{"poor: calls sound poor, 2.9 of 5", "STATUS", "LATENCY", "passing", "12.3ms", "will not run: private target", "failing: connection refused",
		"passing (2 refused: needs browser)", "refused: needs browser"} {
		if !strings.Contains(got, want) {
			t.Fatalf("test list lacks %q:\n%s", want, got)
		}
	}
}

func TestResultAndFlowTablesShowTheirMeasurements(t *testing.T) {
	var out bytes.Buffer
	printColumnItems(&out, []any{map[string]any{"type": "tcp", "target": "127.0.0.1:1", "agent_id": "a1", "success": false,
		"duration_ms": 0.5, "error": "connection refused", "observed_at": "2026-12-16T00:00:00.123456789Z"}}, resultColumns)
	if got := out.String(); !strings.Contains(got, "SUCCESS") || !strings.Contains(got, "connection refused") || !strings.Contains(got, "0.5") ||
		!strings.Contains(got, "2026-12-16T00:00:00Z") {
		t.Fatalf("result table:\n%s", got)
	}
	_, _, _, summary := genericDisplayFields(map[string]any{"key": "10.0.0.5", "bytes": float64(5 << 30), "packets": float64(9), "flows": float64(3), "exporter_count": float64(2)})
	if summary != "5.0 GiB, 9 packets, 3 flows; observed by 2 exporters" {
		t.Fatalf("flow summary = %q", summary)
	}
}

func TestSingleSubcommandGroupsNameTheCommandToRun(t *testing.T) {
	var out bytes.Buffer
	printSurfaceUsage(&out, surfaceCommands["me"])
	if !strings.Contains(out.String(), "Run: probectl me show") {
		t.Fatalf("usage:\n%s", out.String())
	}
}

// A test between two agents aims at an agent's ID, which tells nobody where it goes.
func TestTestListNamesTheAgentThatATestAimsAt(t *testing.T) {
	mayReadAgents := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/tests":
			_, _ = w.Write([]byte(`{"items":[{"id":"t1","name":"Branch to HQ","type":"agent","target":"0f3a","interval_seconds":30,"enabled":true},
				{"id":"t2","name":"Site","type":"http","target":"https://shop.example/","interval_seconds":30,"enabled":true}]}`))
		case r.URL.Path == "/v1/agents" && mayReadAgents:
			_, _ = w.Write([]byte(`{"items":[{"id":"0f3a","name":"hq"}]}`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	out, _, code := run(t, srv, "test", "list")
	if code != 0 || strings.Contains(out, "0f3a") || !strings.Contains(out, " hq ") || !strings.Contains(out, "https://shop.example/") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	mayReadAgents = false
	if out, _, code = run(t, srv, "test", "list"); code != 0 || !strings.Contains(out, "0f3a") {
		t.Fatalf("without the right to read agents: exit %d\n%s", code, out)
	}
}

// "No items." below a question about broken routes reads as good news. It was printed as well when nothing had looked.
func TestAnEmptyListSaysWhenNobodyLooked(t *testing.T) {
	for want, answer := range map[string]map[string]any{
		"No items.\n": {"bgp_running": true, "compared": float64(14), "signed_origins": map[string]any{"current": true}},
		"No items: nothing looks for them now (bgp_running is false).\n": {"bgp_running": false},
		"No items: the routes were not compared, because the list of signed origins was made at 2026-12-25T00:00:00Z and is too old.\n": {"bgp_running": true, "compared": float64(0),
			"signed_origins": map[string]any{"current": false, "as_of": "2026-12-25T00:00:00Z"}},
		"No items: the routes were not compared, because there is no list of signed origins.\n": {"bgp_running": true, "compared": float64(0), "signed_origins": map[string]any{"current": false}},
	} {
		answer["items"] = []any{}
		for _, columns := range [][]string{nil, {"prefix"}} {
			var out bytes.Buffer
			if code := printGenericColumns(&out, answer, false, http.MethodGet, columns); code != 0 || out.String() != want {
				t.Errorf("an empty list with columns %q prints %q (exit %d), want %q", columns, out.String(), code, want)
			}
		}
	}
}

func TestTheNeighborsOfARouterAreReadable(t *testing.T) {
	var out bytes.Buffer
	printColumnItems(&out, []any{map[string]any{"name": "r-dc", "neighbors": []any{
		map[string]any{"asn": float64(64510), "id": float64(3), "prefixes": float64(2)},
		map[string]any{"address": "100.64.20.2", "asn": float64(64502), "id": float64(2), "prefixes": float64(0), "down_reason": "shutdown"},
	}}}, []string{"name", "neighbors(address,asn,prefixes,down_reason)"})
	if want := "NAME  NEIGHBORS (ADDRESS ASN PREFIXES DOWN_REASON)\nr-dc  64510 2, 100.64.20.2 64502 0 shutdown\n"; out.String() != want {
		t.Errorf("the table is\n%swant\n%s", out.String(), want)
	}
}
