// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package testspec is the canonical schema for a probectl synthetic-test
// (canary) configuration: the field set, the valid types, defaults, and
// validation. It has no storage/control-plane imports so every producer of a test config — the
// REST API (S9), AI test authoring + auto-discovery (S26) — validates against the
// SAME schema, so an authored or discovered config can never be valid in one
// place and rejected in another.
package testspec

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/ctlplne/probectl/internal/browsercanary"
)

// Spec is a synthetic-test configuration.
type Spec struct {
	Name            string            `json:"name"`
	Type            string            `json:"type"`
	Target          string            `json:"target"`
	IntervalSeconds int               `json:"interval_seconds"`
	TimeoutSeconds  int               `json:"timeout_seconds"`
	Params          map[string]string `json:"params,omitempty"`
	Enabled         bool              `json:"enabled"`
}

// ValidTypes is the set of canary types (mirrors the agent's plugin registry),
// plus agent, which an agent runs with its icmp plugin toward a peer agent.
var ValidTypes = map[string]bool{
	"icmp": true, "tcp": true, "udp": true, "noop": true,
	"dns": true, "http": true, "voice": true, "sip": true, "browser": true,
	AgentType: true,
}

// Defaults applied by Normalize.
const (
	PathChangeAlertsParam  = "path_change_alerts"
	PathChangeLatencyParam = "path_change_min_latency_ms"
	// PathDSCPParam marks a test's path probes with a DSCP, so each hop shows
	// whether the network kept the marking: 0-63, or a name such as EF.
	PathDSCPParam              = "path_dscp"
	DefaultPathChangeLatencyMS = 10
	DefaultIntervalSeconds     = 60
	DefaultTimeoutSeconds      = 3
	maxNameLen                 = 200
	minInterval                = 1
	maxInterval                = 86400
	minTimeout                 = 1
	maxTimeout                 = 300
)

// DefaultTimeout is how long a test of a type waits for its answer, in seconds. A packet is back or lost within
// three. A whole web page often takes longer than that, and one in a real browser much longer: a healthy site read
// as failing (DPR-1363).
func DefaultTimeout(testType string) int {
	switch testType {
	case "http":
		return 10
	case "browser":
		return 60
	default:
		return DefaultTimeoutSeconds
	}
}

// Types returns the valid test types, sorted (for docs / schemas / messages).
func Types() []string {
	out := make([]string, 0, len(ValidTypes))
	for t := range ValidTypes {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Normalize trims fields and applies defaults (interval, timeout), returning a
// copy. It does not validate.
func Normalize(s Spec) Spec {
	s.Name = strings.TrimSpace(s.Name)
	s.Type = strings.TrimSpace(strings.ToLower(s.Type))
	s.Target = strings.TrimSpace(s.Target)
	if s.IntervalSeconds == 0 {
		s.IntervalSeconds = DefaultIntervalSeconds
	}
	if s.TimeoutSeconds == 0 {
		s.TimeoutSeconds = DefaultTimeout(s.Type)
	}
	if s.Type == AgentType {
		s = normalizeAgentTest(s)
	}
	return s
}

// Validate checks the schema rules on a (preferably normalized) spec, returning a
// descriptive error or nil. Messages match the REST API's wording so behavior is
// identical across producers. The target's shape is checked last, so a
// *TargetError means everything else about the spec is right.
func Validate(s Spec) error {
	if err := validateFields(s); err != nil {
		return err
	}
	return CheckTarget(s)
}

func validateFields(s Spec) error {
	if s.Name == "" || len(s.Name) > maxNameLen {
		return fmt.Errorf("name is required (1–%d characters)", maxNameLen)
	}
	if !ValidTypes[s.Type] {
		return fmt.Errorf("type must be one of %s", strings.Join(Types(), ", "))
	}
	if s.Type != "noop" && s.Target == "" {
		return fmt.Errorf("target is required")
	}
	if s.IntervalSeconds < minInterval || s.IntervalSeconds > maxInterval {
		return fmt.Errorf("interval_seconds must be between %d and %d", minInterval, maxInterval)
	}
	if s.TimeoutSeconds < minTimeout || s.TimeoutSeconds > maxTimeout {
		return fmt.Errorf("timeout_seconds must be between %d and %d", minTimeout, maxTimeout)
	}
	if value, present := s.Params[PathChangeAlertsParam]; present && value != "true" && value != "false" {
		return fmt.Errorf("%s must be true or false", PathChangeAlertsParam)
	}
	if value, present := s.Params[PathChangeLatencyParam]; present {
		if _, ok := parsePathChangeLatency(value); !ok {
			return fmt.Errorf("%s must be an integer between 1 and 60000", PathChangeLatencyParam)
		}
	}
	if _, err := PathDSCP(s.Params); err != nil {
		return err
	}
	if _, err := ParseRunOnAgents(s.Type, s.Params); err != nil {
		return err
	}
	if s.Type == AgentType {
		if _, err := ParseAgentTest(s.Target, s.Params); err != nil {
			return err
		}
	}
	if s.Type == browsercanary.Type {
		if err := browsercanary.ValidateDefinition(s.Target, s.Params); err != nil {
			return err
		}
	}
	_, err := ParseRoutingProbeBinding(s.Type, s.Target, s.Params)
	return err
}

// dscpNames are the per-hop behaviours' standard names (RFC 2474, 2597,
// 3246, 5865): class selectors, assured forwarding, voice admit and EF.
var dscpNames = map[string]uint8{
	"cs0": 0, "cs1": 8, "af11": 10, "af12": 12, "af13": 14, "cs2": 16, "af21": 18,
	"af22": 20, "af23": 22, "cs3": 24, "af31": 26, "af32": 28, "af33": 30,
	"cs4": 32, "af41": 34, "af42": 36, "af43": 38, "cs5": 40, "va": 44, "ef": 46,
	"cs6": 48, "cs7": 56,
}

// DSCPWords is a DSCP as an operator reads it: "EF (46)", or the bare number
// for a code point without a standard name.
func DSCPWords(value uint8) string {
	for name, v := range dscpNames {
		if v == value {
			return fmt.Sprintf("%s (%d)", strings.ToUpper(name), value)
		}
	}
	return fmt.Sprint(value)
}

// PathDSCP returns the DSCP a test's path probes carry: 0 when the test does
// not set path_dscp.
func PathDSCP(params map[string]string) (uint8, error) {
	raw := strings.TrimSpace(params[PathDSCPParam])
	if raw == "" {
		return 0, nil
	}
	if value, ok := dscpNames[strings.ToLower(raw)]; ok {
		return value, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 63 {
		return 0, fmt.Errorf("%s must be 0-63 or a DSCP name such as EF or AF41", PathDSCPParam)
	}
	return uint8(n), nil
}

// PathChangeOptions keeps rules for new, imported, and older test rows aligned.
func PathChangeOptions(params map[string]string) (notify bool, minLatencyMS float64) {
	value, ok := parsePathChangeLatency(params[PathChangeLatencyParam])
	if !ok {
		value = DefaultPathChangeLatencyMS
	}
	return params[PathChangeAlertsParam] != "false", float64(value)
}

func parsePathChangeLatency(raw string) (int, bool) {
	value, err := strconv.Atoi(raw)
	return value, err == nil && value >= 1 && value <= 60000
}

// Clean normalizes then validates, returning the cleaned spec or a validation
// error. This is the one call producers should use. With a *TargetError it also
// returns the spec, for an edit of a test saved before targets were checked.
func Clean(s Spec) (Spec, error) {
	n := Normalize(s)
	err := Validate(n)
	if err == nil {
		return n, nil
	}
	if _, targetOnly := errors.AsType[*TargetError](err); targetOnly {
		return n, err
	}
	return Spec{}, err
}
