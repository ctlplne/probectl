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
)

func TestProbeAlertSignalNamesTheServiceAndDropsStateNoise(t *testing.T) {
	a := alert.Alert{RuleID: "r1", RuleName: "Test failing", Metric: alert.ProbeSuccessMetric, State: alert.StateFiring,
		Labels: map[string]string{"server_address": "10.0.0.5", "server_port": "5432", "test_id": "t1"}}
	sig := signalFromAlert(a)
	if sig.Target != "10.0.0.5:5432" || sig.Title != "Test failing on 10.0.0.5:5432" {
		t.Fatalf("target %q title %q", sig.Target, sig.Title)
	}
	a.Labels = map[string]string{"server_address": "2001:db8::1", "server_port": "443"}
	if got := signalFromAlert(a).Target; got != "[2001:db8::1]:443" {
		t.Fatalf("IPv6 target = %q", got)
	}
	a.State = alert.StateResolved
	if got := signalFromAlert(a).Title; !strings.HasSuffix(got, "(resolved)") {
		t.Fatalf("resolved title = %q", got)
	}
}

func TestDescribeProbeAlertUsesTheTestNameAndRealError(t *testing.T) {
	a := alert.Alert{RuleName: "Test failing", Metric: alert.ProbeSuccessMetric, State: alert.StateFiring, Reason: "fails"}
	title, summary := describeProbeAlert(a, "legacy-tcp", "all 3 TCP connects to 127.0.0.1:1 failed")
	if title != "legacy-tcp failing: all 3 TCP connects to 127.0.0.1:1 failed" || summary != "all 3 TCP connects to 127.0.0.1:1 failed" {
		t.Fatalf("title %q summary %q", title, summary)
	}
	if title, summary := describeProbeAlert(a, "legacy-tcp", ""); title != "legacy-tcp failing" || summary != "legacy-tcp fails" {
		t.Fatalf("without an error: title %q summary %q", title, summary)
	}
	a.RuleName = "service down"
	if title, _ := describeProbeAlert(a, "checkout", "refused"); title != "checkout failing (service down): refused" {
		t.Fatalf("a custom rule must stay named next to the default one: %q", title)
	}
	a.Metric, a.RuleName = "probectl_probe_duration_seconds", "checkout slow"
	if title, _ := describeProbeAlert(a, "checkout", strings.Repeat("x", 300)); !strings.HasPrefix(title, "checkout: checkout slow: ") || len(title) > 160 {
		t.Fatalf("long error must be shortened in the title: %q", title)
	}
	a.State = alert.StateResolved
	if title, _ := describeProbeAlert(a, "checkout", "x"); title != "checkout recovered (checkout slow)" {
		t.Fatalf("resolved title = %q", title)
	}
}

func TestFindingRepeatsAdmitOncePerIntervalPerTenant(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	f := newFindingRepeats(time.Hour, 3)
	if !f.admit("red\x00a", now) || f.admit("red\x00a", now.Add(time.Minute)) {
		t.Fatal("a repeat inside the interval must be suppressed")
	}
	if !f.admit("blue\x00a", now) {
		t.Fatal("another tenant's finding must not be suppressed by red's")
	}
	if !f.admit("red\x00a", now.Add(time.Hour)) {
		t.Fatal("after the interval the finding is admitted again")
	}
	for i, k := range []string{"k1", "k2", "k3", "k4"} {
		if !f.admit(k, now.Add(2*time.Hour+time.Duration(i))) {
			t.Fatalf("new key %s must be admitted even past the cap", k)
		}
	}
	if len(f.seen) > 3 {
		t.Fatalf("map grew past its cap: %d", len(f.seen))
	}
}

// TestALaptopsOwnCheckIsNotCalledATest: the checks a laptop or a visitor's browser
// makes by itself share the metric of the tests, and their incidents say whose
// they are.
func TestALaptopsOwnCheckIsNotCalledATest(t *testing.T) {
	for _, tc := range []struct{ kind, agent, rule, state, want string }{
		{"endpoint.session", "Ana's laptop", alert.TestFailingRuleName, "firing", "Ana's laptop cannot reach https://example.com"},
		{"endpoint.session", "Ana's laptop", alert.TestFailingRuleName, "resolved", "Ana's laptop reaches https://example.com again"},
		{"endpoint.session", "a laptop", alert.TestFailingRuleName, "firing", "A laptop cannot reach https://example.com"},
		// Its verdict on its own Wi-Fi and router carries the address of a site, and says nothing about the site (DPR-1334).
		{"endpoint.attribution", "a laptop", alert.TestFailingRuleName, "firing", "A laptop has trouble with its own connection"},
		{"rum", "", alert.TestFailingRuleName, "firing", "Visitors see errors on https://example.com"},
		{"endpoint.attribution", "Ana's laptop", "My own rule", "firing", ""}, // a rule somebody named keeps its name
		{"http", "branch", alert.TestFailingRuleName, "firing", ""},
	} {
		title, _ := describeOwnCheck(alert.Alert{RuleName: tc.rule, State: alert.State(tc.state), Metric: alert.ProbeSuccessMetric,
			Labels: map[string]string{"canary_type": tc.kind, "server_address": "https://example.com"}}, alert.About{Agent: tc.agent})
		if title != tc.want {
			t.Errorf("%s of %q (%s, %s): title %q, want %q", tc.kind, tc.agent, tc.rule, tc.state, title, tc.want)
		}
	}
}

type laptopErrors map[string]string

func (l laptopErrors) SessionError(tenant, agent, target string) string {
	return l[tenant+" "+agent+" "+target]
}

// The alarm about a laptop's site used to give no reason (DPR-1334). It reads the newest error of that
// laptop, in its own tenant.
func TestALaptopsAlertSaysWhy(t *testing.T) {
	known := laptopErrors{"t1 l1 https://login.example": `dial tcp: lookup login.example on 10.0.0.53:53: i/o timeout`}
	site := alert.Alert{TenantID: "t1", RuleName: alert.TestFailingRuleName, Metric: alert.ProbeSuccessMetric, State: alert.StateFiring,
		Labels: map[string]string{"canary_type": "endpoint.session", "agent_id": "l1", "server_address": "https://login.example"}}
	about := aboutAlert(t.Context(), nil, nil, nil, known, site)
	if title, _ := describeOwnCheck(site, about); title != "A laptop cannot reach https://login.example: no name server gave an address for login.example" {
		t.Errorf("title %q", title)
	}
	other := site
	other.TenantID = "t2"
	if about := aboutAlert(t.Context(), nil, nil, nil, known, other); about.Detail != "" {
		t.Errorf("another tenant's alert says %q", about.Detail)
	}
	if about := aboutAlert(t.Context(), nil, nil, nil, nil, site); about.Detail != "" {
		t.Errorf("without a reader it says %q", about.Detail)
	}
}

// TestAnIncidentSaysWhatWasMeasured: the line under an incident is a sentence with a unit and the
// limit, not the name of a metric.
func TestAnIncidentSaysWhatWasMeasured(t *testing.T) {
	slow := alert.Alert{RuleName: "Shop is slow", State: alert.StateFiring, Metric: "probectl_probe_duration_seconds", Value: 3.0059,
		Reason: "took 3.01 s, more than 2 s"}
	title, summary := describeProbeAlert(slow, "checkout", "")
	if title != "checkout: Shop is slow" || summary != "checkout took 3.01 s, more than 2 s" {
		t.Errorf("a slow test: %q, %q", title, summary)
	}
	if _, summary = describeProbeAlert(slow, "checkout", "status 500"); summary != "checkout took 3.01 s, more than 2 s. It answered: status 500" {
		t.Errorf("a slow test that also failed: %q", summary)
	}
	device := signalFromAlert(alert.Alert{RuleName: "Device unreachable", State: alert.StateFiring, Metric: alert.DeviceReachableMetric,
		Labels: map[string]string{"device": "10.0.0.1", "device_name": "edge-1"}, Reason: "does not answer"})
	if device.Title != "Device unreachable on edge-1" || device.Summary != "edge-1 does not answer" {
		t.Errorf("a device: %q, %q", device.Title, device.Summary)
	}
}
