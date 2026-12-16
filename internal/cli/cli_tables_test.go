// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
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
	})
	got := out.String()
	for _, want := range []string{"STATUS", "LATENCY", "passing", "12.3ms", "will not run: private target", "failing: connection refused"} {
		if !strings.Contains(got, want) {
			t.Fatalf("test list lacks %q:\n%s", want, got)
		}
	}
}

func TestResultAndFlowTablesShowTheirMeasurements(t *testing.T) {
	var out bytes.Buffer
	printColumnItems(&out, []any{map[string]any{"type": "tcp", "target": "127.0.0.1:1", "agent_id": "a1", "success": false,
		"duration_ms": 0.5, "error": "connection refused", "observed_at": "2026-12-16T00:00:00Z"}}, resultColumns)
	if got := out.String(); !strings.Contains(got, "SUCCESS") || !strings.Contains(got, "connection refused") || !strings.Contains(got, "0.5") {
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
