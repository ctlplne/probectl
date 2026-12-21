// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
)

// Measured decimals whose plain form carries a Luhn-valid card run must reach
// the caller exactly; responder and target text must still be redacted.
func TestNativePathRoundsAndInstantRunsCarryMeasuredDecimalsThroughRedaction(t *testing.T) {
	const id = "41111111-1111-4111-8111-111111111111"
	const fraction, wide, amex = 0.4111111111111111, 4222222222222.5, 12.345678000000001
	redact := ai.NewEgressGate(nil, nil, ai.DefaultRedaction).RedactForTenant
	forwarding := fraction
	at := time.Date(2026, 12, 21, 1, 25, 43, 0, time.UTC)
	node := path.HopNode{IP: "10.42.0.2", Sent: 3, Received: 2, LossRatio: fraction, RTTMinMs: amex, RTTAvgMs: wide, RTTMaxMs: fraction,
		ForwardingLossRatio: &forwarding, Hostname: "edge01.corp.example.com", Geo: &path.HopGeo{Lat: fraction, Lon: -fraction, City: "Lab"}}
	round := pathstore.Snapshot{ID: strings.Repeat("ab", 16), ObservedAt: at, Path: path.Path{Target: "db01.corp.example.com", TargetIP: "10.42.0.9", Hops: []path.Hop{{TTL: 1, Nodes: []path.HopNode{node}}}}}
	if plain, err := json.Marshal(round); err != nil || json.Valid([]byte(redact(string(plain), id))) {
		t.Fatal("fixture no longer shows plain hop measurements breaking under the card floor")
	}
	raw, err := marshalNativePathRounds([]pathstore.Snapshot{round})
	if err != nil {
		t.Fatal(err)
	}
	var rounds struct {
		Items []pathstore.Snapshot `json:"items"`
	}
	if err := json.Unmarshal([]byte(redact(string(raw), id)), &rounds); err != nil {
		t.Fatalf("native path rounds broke under redaction: %v", err)
	}
	if len(rounds.Items) != 1 || rounds.Items[0].ID != round.ID || len(rounds.Items[0].Path.Hops) != 1 || len(rounds.Items[0].Path.Hops[0].Nodes) != 1 {
		t.Fatal("native path round lost its identity or hops")
	}
	got := rounds.Items[0].Path.Hops[0].Nodes[0]
	if got.LossRatio != fraction || got.RTTMinMs != amex || got.RTTAvgMs != wide || got.RTTMaxMs != fraction || got.ForwardingLossRatio == nil || *got.ForwardingLossRatio != fraction ||
		got.Geo == nil || got.Geo.Lat != fraction || got.Geo.Lon != -fraction || got.Sent != 3 || got.Received != 2 {
		t.Fatal("hop measurements changed through mandatory redaction")
	}
	if got.IP == node.IP || got.Hostname == node.Hostname || rounds.Items[0].Path.Target == round.Path.Target {
		t.Fatal("responder or target text bypassed full default redaction")
	}

	result := json.RawMessage(`{"type":"icmp","target":"10.42.0.9","success":true,"duration_ms":0.4111111111111111,"metrics":{"rtt_avg_ms":4222222222222.5,"loss_ratio":0}}`)
	view := instantRunView{InstantRunSummary: store.InstantRunSummary{ID: id, TestID: id, CreatedAt: at, DispatchUntil: at.Add(time.Minute)},
		Agents: []store.InstantRunAgent{{AgentID: id, State: "completed", Result: result}}}
	raw, err = marshalNativeInstantRun(view)
	if err != nil {
		t.Fatal(err)
	}
	var run struct {
		ID     string `json:"id"`
		Agents []struct {
			AgentID string `json:"agent_id"`
			State   string `json:"state"`
			Result  struct {
				Target     string             `json:"target"`
				Success    bool               `json:"success"`
				DurationMs float64            `json:"duration_ms"`
				Metrics    map[string]float64 `json:"metrics"`
			} `json:"result"`
		} `json:"agents"`
	}
	if err := json.Unmarshal([]byte(redact(string(raw), id)), &run); err != nil {
		t.Fatalf("native instant run broke under redaction: %v", err)
	}
	if run.ID != id || len(run.Agents) != 1 || run.Agents[0].AgentID != id || run.Agents[0].State != "completed" || !run.Agents[0].Result.Success {
		t.Fatal("native instant run lost its typed identities or state")
	}
	if agent := run.Agents[0].Result; agent.DurationMs != fraction || agent.Metrics["rtt_avg_ms"] != wide || agent.Metrics["loss_ratio"] != 0 || len(agent.Metrics) != 2 {
		t.Fatal("instant result measurements changed through mandatory redaction")
	}
	if run.Agents[0].Result.Target == "10.42.0.9" {
		t.Fatal("instant result target bypassed full default redaction")
	}
}

// An integral octet gauge or a fractional reading can carry a card-shaped run;
// both must reach the caller exactly while device text stays redacted.
func TestNativeDeviceMetricsCarryGaugesThroughRedaction(t *testing.T) {
	redact := ai.NewEgressGate(nil, nil, ai.DefaultRedaction).RedactForTenant
	at := time.Date(2026, 12, 21, 1, 25, 43, 0, time.UTC)
	result := nativeDeviceMetrics{MetricsRunning: true, EffectiveLimit: 2, Items: []deviceMetricSummary{
		{Name: "edge01.corp.example.com", Metric: "ifHCInOctets", Value: 4111111111111111, LastSeen: at},
		{Name: "edge01.corp.example.com", Metric: "optical.rx.dbm", Value: -0.4111111111111111, LastSeen: at},
	}}
	if plain, err := json.Marshal(result); err != nil || json.Valid([]byte(redact(string(plain), "tenant-a"))) {
		t.Fatal("fixture no longer shows plain gauges breaking under the card floor")
	}
	raw, err := marshalNativeDeviceMetrics(result)
	if err != nil {
		t.Fatal(err)
	}
	var got nativeDeviceMetrics
	if err := json.Unmarshal([]byte(redact(string(raw), "tenant-a")), &got); err != nil {
		t.Fatalf("native device metrics broke under redaction: %v", err)
	}
	if !got.MetricsRunning || got.EffectiveLimit != 2 || len(got.Items) != 2 || got.Items[0].Value != 4111111111111111 || got.Items[1].Value != -0.4111111111111111 ||
		got.Items[0].Metric != "ifHCInOctets" || !got.Items[0].LastSeen.Equal(at) {
		t.Fatal("device gauges changed through mandatory redaction")
	}
	if got.Items[0].Name == result.Items[0].Name {
		t.Fatal("device text bypassed full default redaction")
	}
}
