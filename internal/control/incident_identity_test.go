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
	a := alert.Alert{RuleName: "Test failing", Metric: alert.ProbeSuccessMetric, State: alert.StateFiring, Reason: "probectl_probe_success=0 lt 1"}
	title, summary := describeProbeAlert(a, "legacy-tcp", "all 3 TCP connects to 127.0.0.1:1 failed")
	if title != "legacy-tcp failing: all 3 TCP connects to 127.0.0.1:1 failed" || !strings.Contains(summary, "probectl_probe_success=0") {
		t.Fatalf("title %q summary %q", title, summary)
	}
	if title, _ := describeProbeAlert(a, "legacy-tcp", ""); title != "legacy-tcp failing" {
		t.Fatalf("no-error title = %q", title)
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
