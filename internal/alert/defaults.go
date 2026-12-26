// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

// The signals the default rule pack watches. Each is written as an explicit 1
// or 0 (or a non-negative increase), because a threshold rule reads the latest
// value of a series and cannot see a series that stopped arriving.
const (
	// ProbeSuccessMetric is 1 when a synthetic test run succeeded, else 0, one
	// series per test and agent (internal/pipeline ResultToSeries).
	ProbeSuccessMetric = "probectl_probe_success"
	// AgentUpMetric is 1 while an agent's last heartbeat or verified batch is
	// recent, 0 once it is not (internal/control agent liveness writer).
	AgentUpMetric = "probectl_agent_up"
	// DeviceReachableMetric is 1 after a successful device poll, 0 after a
	// failed one (internal/device runtime).
	DeviceReachableMetric = "probectl_device_reachable"
	// DeviceIfErrorsIncreaseMetric is how many input plus output errors an
	// interface counted since the previous poll (internal/device runtime).
	DeviceIfErrorsIncreaseMetric = "probectl_device_if_errors_increase"
	// RecentLossMetric is the share of a test's packets that were lost over the last
	// ten minutes, and over five rounds at least (internal/control connection quality
	// writer). One round has too few packets to judge a line by.
	RecentLossMetric = "probectl_probe_recent_loss_ratio"
	// RecentMOSMetric is how the last three calls of a test sounded, from 1 to 5.
	RecentMOSMetric = "probectl_probe_recent_mos"
	// AddedDelayMetric is how many milliseconds more than usual the way there and
	// back took in the last three rounds.
	AddedDelayMetric = "probectl_probe_added_delay_ms"
)

// The limits at which a connection that still answers counts as trouble: in the
// default rules, in the state of a test and in the search for a common cause.
const (
	LossyShare   = 0.05 // of the packets
	PoorCallMOS  = 3.6  // below it many people complain about a call
	SlowerMillis = 30   // the path view uses the same for one link
)

// DefaultRules is the rule pack every tenant starts with, so a failing test,
// a silent agent, an unreachable device, an interface taking errors, lost
// packets, a poor call or a slow way raises an alert and an incident before
// anyone writes a rule. The pack is seeded once, when a tenant is created (and
// by migrations 0286 and 0325 for tenants that existed before them); a rule an
// operator edits or deletes stays that way.
// The rules carry no notification channels: alerts and incidents appear in
// the console, and notification routing decides who is paged.
// TestFailingRuleName names the default rule that fires when a test fails.
const TestFailingRuleName = "Test failing"

func DefaultRules() []Rule {
	return []Rule{
		{
			Name: TestFailingRuleName, Enabled: true, Metric: ProbeSuccessMetric,
			Type: Threshold, Comparison: LT, Threshold: 1, ForN: 2, Severity: SeverityCritical,
		},
		{
			Name: "Agent offline", Enabled: true, Metric: AgentUpMetric,
			Type: Threshold, Comparison: LT, Threshold: 1, ForN: 2, Severity: SeverityWarning,
		},
		{
			Name: "Device unreachable", Enabled: true, Metric: DeviceReachableMetric,
			Type: Threshold, Comparison: LT, Threshold: 1, ForN: 2, Severity: SeverityCritical,
		},
		{
			Name: "Interface errors increasing", Enabled: true, Metric: DeviceIfErrorsIncreaseMetric,
			Type: Threshold, Comparison: GT, Threshold: 0, ForN: 2, Severity: SeverityWarning,
		},
		{
			Name: "Packets lost", Enabled: true, Metric: RecentLossMetric,
			Type: Threshold, Comparison: GTE, Threshold: LossyShare, ForN: 2, Severity: SeverityWarning,
		},
		{
			Name: "Poor calls", Enabled: true, Metric: RecentMOSMetric,
			Type: Threshold, Comparison: LT, Threshold: PoorCallMOS, ForN: 2, Severity: SeverityWarning,
		},
		{
			Name: "Slower than usual", Enabled: true, Metric: AddedDelayMetric,
			// A delay that is gone after a minute is no reason to look (DPR-1401).
			Type: Threshold, Comparison: GTE, Threshold: SlowerMillis, ForN: 5, Severity: SeverityWarning,
		},
	}
}
