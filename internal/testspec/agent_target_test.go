// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec

import (
	"strings"
	"testing"
)

const (
	agentA = "00000000-0000-4000-8000-00000000000a"
	agentB = "00000000-0000-4000-8000-00000000000b"
	agentC = "00000000-0000-4000-8000-00000000000c"
)

func agentSpec(target string, params map[string]string) Spec {
	return Spec{Name: "a to b", Type: AgentType, Target: target, Params: params, Enabled: true}
}

func TestAgentTestValidation(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		params  map[string]string
		wantErr string
	}{
		{"one source", agentB, map[string]string{SourceAgentsParam: agentA}, ""},
		{"two sources one way", agentB, map[string]string{SourceAgentsParam: agentA + "," + agentC, DirectionParam: DirectionOneWay}, ""},
		{"both ways", agentB, map[string]string{SourceAgentsParam: agentA, DirectionParam: DirectionBoth}, ""},
		{"upper case and spaces are canonicalized", strings.ToUpper(agentB), map[string]string{SourceAgentsParam: " " + strings.ToUpper(agentA) + " "}, ""},
		{"target is not an agent id", "203.0.113.7", map[string]string{SourceAgentsParam: agentA}, "target must be the id"},
		{"no sources", agentB, nil, "at least one source"},
		{"blank sources", agentB, map[string]string{SourceAgentsParam: " "}, "at least one source"},
		{"source is not an id", agentB, map[string]string{SourceAgentsParam: "edge-1"}, "agent ids separated by commas"},
		{"target among sources", agentB, map[string]string{SourceAgentsParam: agentA + "," + agentB}, "both the target and a source"},
		{"duplicate source", agentB, map[string]string{SourceAgentsParam: agentA + "," + agentA}, "twice"},
		{"both ways with two sources", agentB, map[string]string{SourceAgentsParam: agentA + "," + agentC, DirectionParam: DirectionBoth}, "exactly one source"},
		{"unknown direction", agentB, map[string]string{SourceAgentsParam: agentA, DirectionParam: "sideways"}, "must be one_way or both"},
		{"a call", agentB, map[string]string{SourceAgentsParam: agentA, MeasureParam: " Voice "}, ""},
		{"a call on another port", agentB, map[string]string{SourceAgentsParam: agentA, MeasureParam: MeasureVoice, VoicePortParam: "16384"}, ""},
		{"unknown measure", agentB, map[string]string{SourceAgentsParam: agentA, MeasureParam: "video"}, "must be ping or voice"},
		{"a port that needs extra rights", agentB, map[string]string{SourceAgentsParam: agentA, MeasureParam: MeasureVoice, VoicePortParam: "53"}, "from 1024 to 65535"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Clean(agentSpec(tc.target, tc.params))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Clean: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("Clean error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// A called agent answers for as long as a test calls it: the target, and the
// source as well when the test goes both ways.
func TestAgentTestSaysWhoAnswersItsCalls(t *testing.T) {
	parse := func(params map[string]string) AgentTest {
		t.Helper()
		params[SourceAgentsParam] = agentA
		spec, err := Clean(agentSpec(agentB, params))
		if err != nil {
			t.Fatal(err)
		}
		at, err := ParseAgentTest(spec.Target, spec.Params)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	pings, calls := parse(map[string]string{}), parse(map[string]string{MeasureParam: MeasureVoice})
	both := parse(map[string]string{MeasureParam: MeasureVoice, DirectionParam: DirectionBoth})
	if pings.VoicePort != 0 || calls.VoicePort != DefaultVoicePort {
		t.Fatalf("ports = %d for pings and %d for a call", pings.VoicePort, calls.VoicePort)
	}
	for _, tc := range []struct {
		name  string
		test  AgentTest
		agent string
		want  bool
	}{
		{"pings need no answering agent", pings, agentB, false},
		{"the target answers", calls, agentB, true},
		{"the caller does not", calls, agentA, false},
		{"both do when both call", both, agentA, true},
		{"nobody else does", both, agentC, false},
	} {
		if got := tc.test.Answers(tc.agent); got != tc.want {
			t.Errorf("%s: Answers = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAgentTestTooManySources(t *testing.T) {
	ids := make([]string, 0, MaxSourceAgents+1)
	for i := 0; i <= MaxSourceAgents; i++ {
		ids = append(ids, "00000000-0000-4000-8000-0000000001"+string(rune('a'+i/16))+string("0123456789abcdef"[i%16]))
	}
	if _, err := Clean(agentSpec(agentB, map[string]string{SourceAgentsParam: strings.Join(ids, ",")})); err == nil ||
		!strings.Contains(err.Error(), "more than") {
		t.Fatalf("Clean with %d sources = %v, want a bound error", len(ids), err)
	}
}

// Equal tests hash equally however their ids were written, and Normalize
// never writes into the caller's params.
func TestAgentTestNormalizesIDs(t *testing.T) {
	in := map[string]string{SourceAgentsParam: strings.ToUpper(agentC) + ", " + agentA, DirectionParam: " One_Way "}
	got, err := Clean(agentSpec(strings.ToUpper(agentB), in))
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != agentB || got.Params[SourceAgentsParam] != agentA+","+agentC || got.Params[DirectionParam] != DirectionOneWay {
		t.Fatalf("normalized = %q %v", got.Target, got.Params)
	}
	if in[SourceAgentsParam] == got.Params[SourceAgentsParam] {
		t.Fatal("Normalize changed the caller's params map")
	}
	other, err := Clean(agentSpec(agentB, map[string]string{SourceAgentsParam: agentA + "," + agentC, DirectionParam: DirectionOneWay}))
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := DefinitionHash(ExecutableDefinition{ID: "t", Type: got.Type, Target: got.Target, Params: got.Params})
	h2, _ := DefinitionHash(ExecutableDefinition{ID: "t", Type: other.Type, Target: other.Target, Params: other.Params})
	if h1 != h2 {
		t.Fatal("the same agent test written two ways hashes differently")
	}
}

func TestAgentTestRoles(t *testing.T) {
	oneWay, err := ParseAgentTest(agentB, map[string]string{SourceAgentsParam: agentC + "," + agentA})
	if err != nil {
		t.Fatal(err)
	}
	both, err := ParseAgentTest(agentB, map[string]string{SourceAgentsParam: agentA, DirectionParam: DirectionBoth})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name               string
		test               AgentTest
		agent, peer, where string
		ok                 bool
	}{
		{"a source probes the target", oneWay, agentC, agentB, Forward, true},
		{"the target of a one-way test probes nothing", oneWay, agentB, "", "", false},
		{"a bystander probes nothing", both, agentC, "", "", false},
		{"the source of a two-way test probes the target", both, agentA, agentB, Forward, true},
		{"the target of a two-way test probes the source", both, agentB, agentA, Reverse, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer, where, ok := tc.test.Role(tc.agent)
			if peer != tc.peer || where != tc.where || ok != tc.ok {
				t.Fatalf("Role(%s) = %q %q %v, want %q %q %v", tc.agent, peer, where, ok, tc.peer, tc.where, tc.ok)
			}
		})
	}
	if got := both.Participants(); len(got) != 2 || got[0] != agentA || got[1] != agentB {
		t.Fatalf("Participants = %v", got)
	}
	if got := oneWay.Participants(); len(got) != 2 || got[0] != agentA || got[1] != agentC {
		t.Fatalf("Participants = %v, want the sorted sources", got)
	}
}

func TestValidAdvertiseAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"203.0.113.7":             true,
		"2001:db8::7":             true,
		"edge-1.example.net":      true,
		"edge1":                   true,
		"":                        false,
		"fe80::1%eth0":            false,
		"edge_1.example.net":      false,
		"-edge.example.net":       false,
		"edge-.example.net":       false,
		"edge..example.net":       false,
		"edge.example.net.":       false,
		"203.0.113.7:9000":        false,
		"edge 1":                  false,
		strings.Repeat("a", 64):   false,
		strings.Repeat("a.", 127): false,
	} {
		if got := ValidAdvertiseAddress(addr); got != want {
			t.Errorf("ValidAdvertiseAddress(%q) = %v, want %v", addr, got, want)
		}
	}
}
