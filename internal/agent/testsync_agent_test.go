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
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/testsync"
)

const (
	selfAgent    = "00000000-0000-4000-8000-00000000000a"
	peerAgent    = "00000000-0000-4000-8000-00000000000b"
	otherAgent   = "00000000-0000-4000-8000-00000000000c"
	privateAgent = "00000000-0000-4000-8000-00000000000d"
)

func agentTestDef(id, target, sources, direction string, params map[string]string) testsync.Test {
	p := map[string]string{testspec.SourceAgentsParam: sources}
	if direction != "" {
		p[testspec.DirectionParam] = direction
	}
	for k, v := range params {
		p[k] = v
	}
	return testsync.Test{ID: id, Type: testspec.AgentType, Target: target, IntervalSeconds: 60, TimeoutSeconds: 3, Params: p}
}

// An agent runs an agent test only when the test names it, probing the
// address its peer advertised in the signed bundle; it neither runs nor
// refuses one between other agents, and refuses one it cannot run.
func TestAgentTestsRunOnlyOnTheirAgents(t *testing.T) {
	f := newSyncFixture(t, func(c *TestSyncConfig) { c.AllowPrivateTargets = true })
	f.host.agentID = selfAgent
	f.sync.reg.Register("icmp", canary.NewICMP)
	f.sync.allowed["icmp"] = true

	const (
		probesPeer       = "10000000-0000-4000-8000-000000000001"
		probesPeerBack   = "10000000-0000-4000-8000-000000000002"
		onlyTargeted     = "10000000-0000-4000-8000-000000000003"
		betweenOthers    = "10000000-0000-4000-8000-000000000004"
		peerWithoutAddr  = "10000000-0000-4000-8000-000000000005"
		privateNoExcept  = "10000000-0000-4000-8000-000000000006"
		privateWithExcpt = "10000000-0000-4000-8000-000000000007"
	)
	allowPrivate := map[string]string{canary.AllowPrivateParam: "true"}
	tests := []testsync.Test{
		agentTestDef(probesPeer, peerAgent, selfAgent, "", nil),
		agentTestDef(probesPeerBack, selfAgent, peerAgent, testspec.DirectionBoth, nil),
		agentTestDef(onlyTargeted, selfAgent, peerAgent, testspec.DirectionOneWay, nil),
		agentTestDef(betweenOthers, peerAgent, otherAgent, testspec.DirectionBoth, nil),
		agentTestDef(peerWithoutAddr, otherAgent, selfAgent, "", nil),
		agentTestDef(privateNoExcept, privateAgent, selfAgent, "", nil),
		agentTestDef(privateWithExcpt, privateAgent, selfAgent, "", allowPrivate),
	}
	peers := map[string]string{peerAgent: "203.0.113.20", selfAgent: "198.51.100.10", privateAgent: "10.20.0.7"}
	if err := f.sync.accept(f.sign(testsync.Bundle{TenantID: syncTenant, Epoch: 2, Tests: tests, Peers: peers}), false); err != nil {
		t.Fatal(err)
	}

	wantRunning := map[string]string{probesPeer: "203.0.113.20", probesPeerBack: "203.0.113.20", privateWithExcpt: "10.20.0.7"}
	if len(f.host.central) != len(wantRunning) {
		t.Fatalf("running %d central tests, want %d: %v", len(f.host.central), len(wantRunning), keys(f.host.central))
	}
	for id, target := range wantRunning {
		ct, ok := f.host.central[id]
		if !ok {
			t.Fatalf("test %s is not running", id)
		}
		if ct.sched.target != target {
			t.Errorf("test %s probes %q, want the peer's advertised %q", id, ct.sched.target, target)
		}
		// Results carry the hash of the definition as distributed, which names
		// agents rather than addresses, so the control plane matches them.
		for _, def := range tests {
			if def.ID == id {
				if want, _ := testspec.DefinitionHash(def); ct.hash != want || ct.sched.definitionHash != want {
					t.Errorf("test %s hash = %s, want the distributed definition's %s", id, ct.hash, want)
				}
			}
		}
	}
	wantRefused := map[string]string{peerWithoutAddr: "peer_address_unknown", privateNoExcept: "private_target"}
	if len(f.sync.refused) != len(wantRefused) {
		t.Fatalf("refused %v, want only %v (tests between other agents are not refusals)", f.sync.refused, wantRefused)
	}
	for _, r := range f.sync.refused {
		if wantRefused[r.GetTestId()] != r.GetReason() {
			t.Errorf("refused %s as %q, want %q", r.GetTestId(), r.GetReason(), wantRefused[r.GetTestId()])
		}
	}
}

// Without its local opt-in, an agent refuses an agent test whose peer has a
// private address even when the test carries the exception, as it does any
// central test (decision D-57).
func TestAgentTestPrivatePeerNeedsTheAgentsOwnOptIn(t *testing.T) {
	f := newSyncFixture(t)
	f.host.agentID = selfAgent
	f.sync.reg.Register("icmp", canary.NewICMP)
	f.sync.allowed["icmp"] = true
	def := agentTestDef("10000000-0000-4000-8000-000000000008", privateAgent, selfAgent, "",
		map[string]string{canary.AllowPrivateParam: "true"})
	if reason, _ := f.sync.admitOne(def, map[string]bool{}, map[string]string{privateAgent: "10.20.0.7"}); reason != "private_target" {
		t.Fatalf("refusal = %q, want private_target", reason)
	}
	// An agent that does not run icmp cannot run an agent test either.
	g := newSyncFixture(t)
	g.host.agentID = selfAgent
	def = agentTestDef("10000000-0000-4000-8000-000000000009", peerAgent, selfAgent, "", nil)
	if reason, _ := g.sync.admitOne(def, map[string]bool{}, map[string]string{peerAgent: "203.0.113.20"}); reason != "type_not_allowed" {
		t.Fatalf("refusal = %q, want type_not_allowed", reason)
	}
}

func keys(m map[string]*centralTest) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// An agent answers calls on the port of each test that calls it, for as long
// as the applied bundle has such a test, and on no other.
func TestAgentAnswersCallsWhileATestCallsIt(t *testing.T) {
	f := newSyncFixture(t, func(c *TestSyncConfig) { c.AllowPrivateTargets = true })
	f.host.agentID = selfAgent
	f.sync.reg.Register("voice", canary.NewVoice)
	f.sync.allowed["voice"] = true
	t.Cleanup(f.host.calls.close)

	const (
		callsSelf = "10000000-0000-4000-8000-000000000011"
		callsPeer = "10000000-0000-4000-8000-000000000012"
		elsewhere = "10000000-0000-4000-8000-000000000013"
	)
	port := freeUDPPort(t)
	call := map[string]string{
		testspec.MeasureParam: testspec.MeasureVoice, testspec.VoicePortParam: strconv.Itoa(port),
		canary.AllowPrivateParam: "true", "duration_seconds": "1",
	}
	key := bytes.Repeat([]byte{7}, 32)
	peers := map[string]string{selfAgent: "127.0.0.1", peerAgent: "127.0.0.1", otherAgent: "127.0.0.1"}
	accept := func(epoch int64, tests ...testsync.Test) {
		t.Helper()
		bundle := testsync.Bundle{TenantID: syncTenant, Epoch: epoch, Tests: tests, Peers: peers, CallKey: key}
		if err := f.sync.accept(f.sign(bundle), false); err != nil {
			t.Fatal(err)
		}
	}
	// ring calls the port as another agent of the tenant would.
	ring := func() bool {
		t.Helper()
		c, err := canary.NewVoice(canary.Config{Target: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			Timeout: 200 * time.Millisecond, Params: map[string]string{canary.AllowPrivateParam: "true", "duration_seconds": "1"}, CallKey: key})
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return res.Success
	}

	accept(2, agentTestDef(callsPeer, peerAgent, selfAgent, "", call), agentTestDef(elsewhere, peerAgent, otherAgent, testspec.DirectionBoth, call))
	if ring() {
		t.Fatal("answers although no test calls this agent")
	}
	caller, runs := f.host.central[callsPeer]
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(port)); !runs || caller.sched.target != want || len(f.host.central) != 1 {
		t.Fatalf("central tests = %v, want one that calls %s", keys(f.host.central), want)
	}
	// The agent that is called may hear of the test one pull later. A call before that
	// fails, and raises an alert, although nothing is wrong.
	if pull := f.sync.cfg.Interval.Std(); pull <= 0 || caller.sched.after != pull {
		t.Errorf("the first call waits %s, want the %s between two pulls", caller.sched.after, pull)
	}
	accept(3, agentTestDef(callsSelf, selfAgent, peerAgent, "", call))
	if !ring() {
		t.Fatal("does not answer the calls of a test that calls it")
	}
	if len(f.host.central) != 0 || len(f.sync.refused) != 0 {
		t.Fatalf("a called agent runs %v and refuses %v, want neither", keys(f.host.central), f.sync.refused)
	}
	accept(4)
	if ring() {
		t.Fatal("still answers after the test is gone")
	}

	// It says why it cannot answer: the port is somebody else's, or its own
	// settings leave out voice tests.
	taken, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	refusedAs := func(want string) {
		t.Helper()
		if len(f.sync.refused) != 1 || f.sync.refused[0].GetTestId() != callsSelf || f.sync.refused[0].GetReason() != want {
			t.Fatalf("refused = %v, want %s", f.sync.refused, want)
		}
	}
	accept(5, agentTestDef(callsSelf, selfAgent, peerAgent, "", call))
	refusedAs("call_port_unavailable")
	f.sync.allowed["voice"] = false
	accept(6, agentTestDef(callsSelf, selfAgent, peerAgent, "", call))
	refusedAs("type_not_allowed")
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}
