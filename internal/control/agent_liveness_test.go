// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/store"
)

func TestAgentUpSeriesReportsOnlyAgentsWithLiveness(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	agents := []store.Agent{
		{ID: "a1", Name: "edge-1", Status: "online", CollectorPlane: "flow"},
		{ID: "a2", Name: "edge-2", Status: "offline"},
		{ID: "a3", Name: "new", Status: "registered"},
		{ID: "a4", Name: "gone", Status: "revoked"},
	}
	got := agentUpSeries("tenant-red", agents, now)
	if len(got) != 2 {
		t.Fatalf("got %d series, want online and offline only: %+v", len(got), got)
	}
	want := map[string]float64{"a1": 1, "a2": 0}
	for _, s := range got {
		if s.Metric != alert.AgentUpMetric || s.Labels["tenant_id"] != "tenant-red" || s.TimeMillis != now.UnixMilli() {
			t.Fatalf("series not tenant-labeled agent_up: %+v", s)
		}
		if v, ok := want[s.Labels["agent_id"]]; !ok || v != s.Value {
			t.Fatalf("agent %s value %v, want %v", s.Labels["agent_id"], s.Value, v)
		}
	}
	if got[0].Labels["plane"] != "flow" || got[0].Labels["agent_name"] != "edge-1" {
		t.Fatalf("labels must carry the agent name and plane: %+v", got[0].Labels)
	}
	if _, ok := got[1].Labels["plane"]; ok {
		t.Fatal("an agent with no collector plane must not get an empty plane label")
	}
}

func TestLivenessAlertsNameTheAgentOrDeviceInTheIncident(t *testing.T) {
	for _, tc := range []struct {
		metric      string
		labels      map[string]string
		plane, want string
	}{
		{alert.AgentUpMetric, map[string]string{"agent_id": "a1", "agent_name": "edge-1"}, "fleet", "agent:edge-1"},
		{alert.AgentUpMetric, map[string]string{"agent_id": "a1"}, "fleet", "agent:a1"},
		{alert.DeviceReachableMetric, map[string]string{"device": "192.0.2.9", "device_name": "core-1"}, "device", "core-1"},
		{alert.DeviceIfErrorsIncreaseMetric, map[string]string{"device": "192.0.2.9", "if_name": "ge-0/0/1"}, "device", "192.0.2.9 ge-0/0/1"},
	} {
		sig := signalFromAlert(alert.Alert{Metric: tc.metric, Labels: tc.labels, RuleName: "r", State: alert.StateFiring})
		if sig.Plane != tc.plane || sig.Target != tc.want {
			t.Fatalf("%s: plane %q target %q, want %q %q", tc.metric, sig.Plane, sig.Target, tc.plane, tc.want)
		}
		if want := "r on " + strings.TrimPrefix(tc.want, "agent:"); sig.Title != want {
			t.Errorf("%s: title %q, want %q", tc.metric, sig.Title, want)
		}
	}
}
