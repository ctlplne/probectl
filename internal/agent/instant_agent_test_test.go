// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/testsync"
)

// recordingProbe stands in for icmp and records where it was aimed.
type recordingProbe struct {
	target  string
	targets *[]string
}

func (p recordingProbe) Describe() canary.Spec { return canary.Spec{Type: "icmp"} }

func (p recordingProbe) Run(context.Context) (canary.Result, error) {
	*p.targets = append(*p.targets, p.target)
	return canary.Result{Type: "icmp", Success: true, Metrics: map[string]float64{"rtt_ms": 1.5}}, nil
}

// FX-48 (F2): an on-demand run of an agent test probes the peer address the
// applied signed bundle advertised, as the test's schedule does. Before, the
// on-demand path had no peers and refused every agent test.
func TestAnOnDemandAgentTestProbesTheAdvertisedPeer(t *testing.T) {
	f := newSyncFixture(t)
	f.host.agentID = selfAgent
	var probed []string
	f.sync.reg.Register("icmp", func(cfg canary.Config) (canary.Canary, error) {
		return recordingProbe{target: cfg.Target, targets: &probed}, nil
	})
	f.sync.allowed["icmp"] = true
	def := agentTestDef("10000000-0000-4000-8000-000000000010", peerAgent, selfAgent, testspec.DirectionOneWay, nil)
	job := testsync.InstantAssignment{Test: def, ExpiresAt: time.Now().Add(time.Minute)}
	if _, outcome := f.sync.runInstantTest(t.Context(), job, time.Now()); outcome != "policy_refused" {
		t.Fatalf("before any signed bundle the agent knows no peer address, outcome = %q", outcome)
	}
	// The bundle carries the peers but no test this agent schedules, so only
	// the on-demand run below calls the probe.
	bundle := testsync.Bundle{TenantID: syncTenant, Epoch: 2,
		Peers: map[string]string{peerAgent: "203.0.113.20", selfAgent: "198.51.100.10"}}
	if err := f.sync.accept(f.sign(bundle), false); err != nil {
		t.Fatal(err)
	}
	result, outcome := f.sync.runInstantTest(t.Context(), job, time.Now())
	if outcome != "measured" || !result.Success || result.Metrics["rtt_ms"] != 1.5 {
		t.Fatalf("outcome = %q, result = %+v", outcome, result)
	}
	if len(probed) != 1 || probed[0] != "203.0.113.20" {
		t.Fatalf("probed %v, want the peer's advertised 203.0.113.20", probed)
	}
}

// A call takes its time: the patience of its test counts from its end. On
// demand it used to be cut off at the default of three seconds, which is how
// long a call lasts by default.
func TestAnOnDemandCallIsNotCutOff(t *testing.T) {
	f := newSyncFixture(t, func(c *TestSyncConfig) { c.AllowPrivateTargets = true })
	f.host.agentID = selfAgent
	f.sync.reg.Register("voice", canary.NewVoice)
	f.sync.allowed["voice"] = true
	key := bytes.Repeat([]byte{7}, 32)
	peer, err := canary.AnswerCalls("127.0.0.1", 0, 46, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	_, port, err := net.SplitHostPort(peer.Addr())
	if err != nil {
		t.Fatal(err)
	}
	bundle := testsync.Bundle{TenantID: syncTenant, Epoch: 2, CallKey: key, Peers: map[string]string{peerAgent: "127.0.0.1"}}
	if err := f.sync.accept(f.sign(bundle), false); err != nil {
		t.Fatal(err)
	}
	def := agentTestDef("10000000-0000-4000-8000-000000000014", peerAgent, selfAgent, testspec.DirectionOneWay, map[string]string{
		testspec.MeasureParam: testspec.MeasureVoice, testspec.VoicePortParam: port, "duration_seconds": "1", canary.AllowPrivateParam: "true",
	})
	def.TimeoutSeconds = 1
	job := testsync.InstantAssignment{Test: def, ExpiresAt: time.Now().Add(time.Minute)}
	result, outcome := f.sync.runInstantTest(t.Context(), job, time.Now())
	if outcome != "measured" || !result.Success || result.Metrics["voice.mos"] < 3 {
		t.Fatalf("outcome = %q, result = %+v, want a call that was heard to its end", outcome, result)
	}
}
