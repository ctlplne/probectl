// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
)

// Run-check states for a test definition.
const (
	runCheckOK         = "ok"
	runCheckWillNotRun = "will_not_run" // the definition itself is refused by every agent
	runCheckRefused    = "refused"      // at least one agent reported refusing it
)

// testRunCheck says whether agents will run a test, and if not, why. A test
// that every agent refuses used to read as a healthy "enabled" test.
type testRunCheck struct {
	State          string              `json:"state"`
	Reason         string              `json:"reason,omitempty"`
	Detail         string              `json:"detail,omitempty"`
	RefusingAgents []testRefusingAgent `json:"refusing_agents,omitempty"`
}

type testRefusingAgent struct {
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Reason    string `json:"reason"`
}

const privateTargetDetail = "Agents refuse a private or loopback target unless the test allows it. " +
	"Set params.allow_private_targets to \"true\" (needs the test.allow_private permission), " +
	"and set test_sync.allow_private_targets: true in the config of an agent whose network you own."

const needsBrowserDetail = "This test renders its page, so only an agent with a browser runs it: " +
	"use the browser agent image, or set browser.driver to \"browser\" on an agent that has one."

const peerAddressDetail = "An agent-to-agent test needs an address for the agent it probes. " +
	"That agent reports one when it registers: set a2a.advertise_host in its config, or upgrade it."

const callPortDetail = "The agent that is called answers on a UDP port, params.port or 5004, " +
	"and something else on that computer uses it: choose another one."

// staticRunCheck is what the definition alone decides: a private target
// without the audited exception is refused by every agent.
func staticRunCheck(t store.Test) testRunCheck {
	if t.Type != "noop" && t.Target != "" && canary.PrivateTarget(t.Target) &&
		t.Params[canary.AllowPrivateParam] != "true" {
		return testRunCheck{State: runCheckWillNotRun, Reason: "private_target", Detail: privateTargetDetail}
	}
	return testRunCheck{State: runCheckOK}
}

// runCheck combines the static check with what agents reported.
func runCheck(t store.Test, refusals []store.AgentTestRefusal) testRunCheck {
	check := staticRunCheck(t)
	for _, r := range refusals {
		if r.TestID == t.ID {
			check.RefusingAgents = append(check.RefusingAgents,
				testRefusingAgent{AgentID: r.AgentID, AgentName: r.AgentName, Reason: r.Reason})
		}
	}
	if len(check.RefusingAgents) == 0 || check.State == runCheckWillNotRun {
		return check
	}
	reasons := map[string]int{}
	names := make([]string, 0, len(check.RefusingAgents))
	for _, a := range check.RefusingAgents {
		reasons[a.Reason]++
		names = append(names, fmt.Sprintf("%s (%s)", firstNonEmptyString(a.AgentName, a.AgentID), a.Reason))
	}
	top := ""
	for reason, n := range reasons {
		if top == "" || n > reasons[top] || (n == reasons[top] && reason < top) {
			top = reason
		}
	}
	check.State, check.Reason = runCheckRefused, top
	check.Detail = fmt.Sprintf("Refused by %d agent(s): %s.", len(names), strings.Join(names, ", "))
	switch top {
	case "private_target":
		check.Detail += " " + privateTargetDetail
	case "peer_address_unknown":
		check.Detail += " " + peerAddressDetail
	case "call_port_unavailable":
		check.Detail += " " + callPortDetail
	case "needs_browser":
		check.Detail += " " + needsBrowserDetail
	}
	return check
}

// Health states for a test's latest results.
const (
	healthPassing  = "passing"
	healthDegraded = "degraded" // it answers, and loses packets, sounds poor or takes much longer than usual
	healthFailing  = "failing"
	healthNoData   = "no_data"
)

const testHealthRecentPoints = 20

// testHealth summarizes a test's latest result on each agent and its recent
// runs, from the control plane's in-memory result view (it starts empty after
// a restart and fills as results arrive).
type testHealth struct {
	State           string            `json:"state"`
	LastRunAt       *time.Time        `json:"last_run_at,omitempty"`
	AgentsReporting int               `json:"agents_reporting"`
	AgentsFailing   int               `json:"agents_failing"`
	AgentsDegraded  int               `json:"agents_degraded"`
	LatencyMs       *float64          `json:"latency_ms,omitempty"`
	LossRatio       *float64          `json:"loss_ratio,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	Problem         string            `json:"problem,omitempty"` // LastError in words, or what is poor about its answers
	Since           *time.Time        `json:"since,omitempty"`
	SinceExact      bool              `json:"since_exact,omitempty"`
	UsualLowMs      *float64          `json:"usual_low_ms,omitempty"`
	UsualHighMs     *float64          `json:"usual_high_ms,omitempty"`
	Recent          []testHealthPoint `json:"recent"`
}

// steady notes since when a test works for every agent, or fails for the first of them, and what its
// times usually lie between.
func (h *testHealth) steady(m measurement) {
	if !m.Success && h.AgentsFailing == 1 { // the first that fails: what the others do no longer counts
		h.Since = nil
	}
	if m.Success == (h.AgentsFailing == 0) && !m.since.IsZero() &&
		(h.Since == nil || m.Success && m.since.After(*h.Since) || !m.Success && m.since.Before(*h.Since)) {
		h.Since, h.SinceExact = &m.since, m.changed
	}
	if high := inMillis(m.whole.at(0.9)); high > 0 {
		low := inMillis(m.whole.at(0.1))
		if h.UsualLowMs == nil || low < *h.UsualLowMs {
			h.UsualLowMs = &low
		}
		if h.UsualHighMs == nil || high > *h.UsualHighMs {
			h.UsualHighMs = &high
		}
	}
}

type testHealthPoint struct {
	At         time.Time `json:"at"`
	Success    bool      `json:"success"`
	DurationMs float64   `json:"duration_ms,omitempty"`
	LossRatio  *float64  `json:"loss_ratio,omitempty"`
}

func resultLoss(rv ResultView) *float64 {
	if v, ok := rv.Metrics["loss.ratio"]; ok {
		return &v
	}
	return nil
}

// silentAfter is how old the newest result of a test may be and still say how it is now: three rounds should have
// followed it.
func silentAfter(interval time.Duration) time.Duration {
	return max(3*interval, 5*time.Minute)
}

// testHealths builds one testHealth per requested test id.
func testHealths(measured []measurement, recent []ResultView, ids map[string]bool, now time.Time) map[string]*testHealth {
	out := make(map[string]*testHealth, len(ids))
	for id := range ids {
		out[id] = &testHealth{State: healthNoData, Recent: []testHealthPoint{}}
	}
	latencySum := map[string]float64{}
	latencyN := map[string]int{}
	var errorAt = map[string]time.Time{}
	slices.SortFunc(measured, func(a, b measurement) int { return cmp.Compare(seriesOf(a.ResultView), seriesOf(b.ResultView)) })
	for _, m := range measured {
		rv := m.ResultView
		h := out[rv.Attributes[otel.AttrTestID]]
		if h == nil {
			continue
		}
		id := rv.Attributes[otel.AttrTestID]
		if h.LastRunAt == nil || rv.ObservedAt.After(*h.LastRunAt) {
			at := rv.ObservedAt
			h.LastRunAt = &at
		}
		if now.Sub(rv.ObservedAt) > silentAfter(interval(rv)) {
			continue // its agent is off, was removed or runs other tests now
		}
		h.AgentsReporting++
		if !rv.Success {
			h.AgentsFailing++
			if rv.Error != "" && !rv.ObservedAt.Before(errorAt[id]) {
				h.LastError, h.Problem, errorAt[id] = rv.Error, alert.PlainFailure(rv.Error), rv.ObservedAt
			}
		} else if latency := latencyOf(rv); latency > 0 {
			latencySum[id] += latency
			latencyN[id]++
		}
		h.steady(m)
		if poor := m.poor(now); poor != "" {
			if h.AgentsDegraded++; h.Problem == "" {
				h.Problem = poor
			}
		}
		if loss := resultLoss(rv); loss != nil && (h.LossRatio == nil || *loss > *h.LossRatio) {
			h.LossRatio = loss
		}
	}
	for id, h := range out {
		switch {
		case h.AgentsReporting == 0:
		case h.AgentsFailing > 0:
			h.State = healthFailing
		case h.AgentsDegraded > 0:
			h.State = healthDegraded
		default:
			h.State = healthPassing
		}
		if latencyN[id] > 0 {
			avg := latencySum[id] / float64(latencyN[id])
			h.LatencyMs = &avg
		}
	}
	for i := len(recent) - 1; i >= 0; i-- { // newest first, then reversed below
		rv := recent[i]
		h := out[rv.Attributes[otel.AttrTestID]]
		if h == nil || len(h.Recent) >= testHealthRecentPoints {
			continue
		}
		h.Recent = append(h.Recent, testHealthPoint{At: rv.ObservedAt, Success: rv.Success, DurationMs: latencyOf(rv), LossRatio: resultLoss(rv)})
	}
	for _, h := range out {
		sort.Slice(h.Recent, func(a, b int) bool { return h.Recent[a].At.Before(h.Recent[b].At) })
	}
	return out
}

// latencyOf is how long the answer took: the round trip, for a test that
// measures one. Such a run lasts much longer, because it sends several packets
// and waits between them, or places a call of some seconds.
func latencyOf(rv ResultView) float64 {
	for _, average := range []string{"rtt.avg.ms", "connect.avg.ms"} { // a TCP test connects
		if ms, measured := rv.Metrics[average]; measured {
			return ms
		}
	}
	return rv.DurationMs
}

// testListItem is one test as the list and get endpoints return it.
type testListItem struct {
	store.Test
	RunCheck testRunCheck `json:"run_check"`
	Health   *testHealth  `json:"health,omitempty"`
	// Tags are there for somebody who may read tags.
	Tags map[string]string `json:"tags,omitzero"`
}
