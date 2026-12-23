// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Agent-to-agent tests. A test of type "agent" names one of the tenant's own
// agents as its target and lists the agents that probe it. Each source agent
// pings the target agent's advertised address and traces the route to it; a
// test that runs in both directions (one source only) also has the target
// probe the source, so the path view can show the route each way. A test that
// measures voice places a call instead of the pings: the agent at the other
// end answers it for as long as the test exists.
//
// The definition names agents, never addresses: an agent resolves its peer's
// address from the signed test bundle, the way a hostname target resolves in
// DNS, so the definition (and its hash) stays the same when an address
// changes. Every agent receives the whole bundle and runs only the agent
// tests it takes part in.
const (
	AgentType         = "agent"
	SourceAgentsParam = "source_agents"
	DirectionParam    = "direction"
	DirectionOneWay   = "one_way"
	DirectionBoth     = "both"
	// MaxSourceAgents bounds the agents one test makes probe its target.
	MaxSourceAgents = 20

	// MeasureParam is what the agents measure: the round trips of pings, or
	// how a phone call between them would sound.
	MeasureParam = "measure"
	MeasurePing  = "ping"
	MeasureVoice = "voice"
	// VoicePortParam is the UDP port that the called agent answers on. The
	// default is the one IANA keeps for RTP.
	VoicePortParam   = "port"
	DefaultVoicePort = 5004

	// Forward is a source agent's probes toward the target agent; Reverse is
	// the target agent's probes back toward the source.
	Forward = "forward"
	Reverse = "reverse"
)

var agentIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// AgentTest is an agent test's parsed participants.
type AgentTest struct {
	Target  string   // the target agent's id
	Sources []string // the source agents' ids, sorted
	Both    bool     // the target agent probes the source back
	// VoicePort is the UDP port that a called agent answers on; 0 for a test
	// that pings.
	VoicePort int
}

// ParseAgentTest reads an agent test's participants from its definition.
func ParseAgentTest(target string, params map[string]string) (AgentTest, error) {
	if !agentIDRE.MatchString(target) {
		return AgentTest{}, errors.New("target must be the id of one of this tenant's agents")
	}
	raw := params[SourceAgentsParam]
	if strings.TrimSpace(raw) == "" {
		return AgentTest{}, fmt.Errorf("params.%s must list at least one source agent id", SourceAgentsParam)
	}
	sources := strings.Split(raw, ",")
	if len(sources) > MaxSourceAgents {
		return AgentTest{}, fmt.Errorf("params.%s lists more than %d agents", SourceAgentsParam, MaxSourceAgents)
	}
	seen := make(map[string]bool, len(sources))
	for _, id := range sources {
		switch {
		case !agentIDRE.MatchString(id):
			return AgentTest{}, fmt.Errorf("params.%s must be agent ids separated by commas", SourceAgentsParam)
		case id == target:
			return AgentTest{}, errors.New("an agent cannot be both the target and a source")
		case seen[id]:
			return AgentTest{}, fmt.Errorf("params.%s lists agent %s twice", SourceAgentsParam, id)
		}
		seen[id] = true
	}
	slices.Sort(sources)
	test := AgentTest{Target: target, Sources: sources}
	switch params[DirectionParam] {
	case "", DirectionOneWay:
	case DirectionBoth:
		if len(sources) != 1 {
			return AgentTest{}, fmt.Errorf("params.%s both needs exactly one source agent", DirectionParam)
		}
		test.Both = true
	default:
		return AgentTest{}, fmt.Errorf("params.%s must be %s or %s", DirectionParam, DirectionOneWay, DirectionBoth)
	}
	switch params[MeasureParam] {
	case "", MeasurePing:
	case MeasureVoice:
		port, err := voicePort(params[VoicePortParam])
		if err != nil {
			return AgentTest{}, err
		}
		test.VoicePort = port
	default:
		return AgentTest{}, fmt.Errorf("params.%s must be %s or %s", MeasureParam, MeasurePing, MeasureVoice)
	}
	return test, nil
}

func voicePort(raw string) (int, error) {
	if raw == "" {
		return DefaultVoicePort, nil
	}
	// An agent without extra rights cannot listen below 1024.
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1024 || port > 65535 {
		return 0, fmt.Errorf("params.%s must be a UDP port from 1024 to 65535", VoicePortParam)
	}
	return port, nil
}

// Answers reports whether agentID answers the calls of this test.
func (a AgentTest) Answers(agentID string) bool {
	return a.VoicePort != 0 && (agentID == a.Target || a.Both && agentID == a.Sources[0])
}

// Participants lists every agent that probes in this test.
func (a AgentTest) Participants() []string {
	out := slices.Clone(a.Sources)
	if a.Both {
		out = append(out, a.Target)
	}
	return out
}

// Role is what agentID does in this test: the agent it probes and in which
// direction. ok is false for an agent that takes no part.
func (a AgentTest) Role(agentID string) (peer, direction string, ok bool) {
	if slices.Contains(a.Sources, agentID) {
		return a.Target, Forward, true
	}
	if a.Both && agentID == a.Target {
		return a.Sources[0], Reverse, true
	}
	return "", "", false
}

// normalizeAgentTest writes agent ids in one canonical form (lower case,
// sources sorted, no spaces), so equal tests hash equally. It copies params
// before changing them.
func normalizeAgentTest(s Spec) Spec {
	s.Target = strings.ToLower(s.Target)
	raw, ok := s.Params[SourceAgentsParam]
	if len(s.Params) == 0 {
		return s
	}
	params := maps.Clone(s.Params)
	if ok {
		var ids []string
		for _, id := range strings.Split(raw, ",") {
			if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		params[SourceAgentsParam] = strings.Join(ids, ",")
	}
	for _, name := range []string{DirectionParam, MeasureParam, VoicePortParam} {
		if value, given := params[name]; given {
			params[name] = strings.ToLower(strings.TrimSpace(value))
		}
	}
	s.Params = params
	return s
}

// MaxAdvertiseAddressLen bounds an agent's advertised address: a DNS name's
// limit, which every IP address literal fits in.
const MaxAdvertiseAddressLen = 253

// ValidAdvertiseAddress reports whether addr is an address an agent may
// advertise for other agents to probe: an IP address without a zone, or a DNS
// hostname. It says nothing about whether the address is safe to probe: the
// probing agent's target guard decides that after resolving it.
func ValidAdvertiseAddress(addr string) bool {
	if addr == "" || len(addr) > MaxAdvertiseAddressLen {
		return false
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.Zone() == ""
	}
	for _, label := range strings.Split(addr, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
