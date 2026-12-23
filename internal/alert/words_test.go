// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// TestAnAlertIsSaidInWords: a person reads what happened with its unit and its limit. The name of
// a metric appears only for a metric that somebody chose by name.
func TestAnAlertIsSaidInWords(t *testing.T) {
	rule := func(metric string, comparison Comparison, limit float64) Rule {
		return Rule{Metric: metric, Type: Threshold, Comparison: comparison, Threshold: limit}
	}
	for _, tc := range []struct {
		rule             Rule
		bad, good        float64
		fires, recovered string
	}{
		{rule(ProbeSuccessMetric, LT, 1), 0, 1, "fails", "works again"},
		{rule(AgentUpMetric, LT, 1), 0, 1, "is offline", "is online again"},
		{rule(DeviceReachableMetric, LT, 1), 0, 1, "does not answer", "answers again"},
		{rule("probectl_device_if_oper_status", LT, 1), 0, 1, "is down", "is up again"},
		{rule("probectl_probe_duration_seconds", GT, 2), 3.005988668, 0.2104, "took 3.01 s, more than 2 s", "took 210 ms, back to normal"},
		{rule("probectl_probe_rtt_avg_ms", GTE, 100), 250.4, 12, "answered in 250 ms on average, not less than 100 ms", "answered in 12 ms on average, back to normal"},
		{rule("probectl_probe_loss_ratio", GT, 0.1), 0.333333, 0, "lost 33.3% of its packets, more than 10%", "lost 0% of its packets, back to normal"},
		{rule(DeviceIfErrorsIncreaseMetric, GT, 0), 1, 0, "counted 1 error since the last poll, more than 0 errors", "counted 0 errors since the last poll, back to normal"},
		{rule("probectl_device_if_utilization", GT, 80), 91.27, 40, "is 91.3% full, more than 80%", "is 40% full, back to normal"},
		{rule("probectl_device_if_in_bits_per_second", GT, 1e9), 1.234e9, 0, "takes in 1.23 Gbps, more than 1 Gbps", "takes in 0 bps, back to normal"},
		{rule("probectl_device_if_out_bits_per_second", LT, 5e6), 0, 6e6, "sends out 0 bps, less than 5 Mbps", "sends out 6 Mbps, back to normal"},
		{rule("probectl_device_cpu_utilization", LTE, 1), 1, 2, "uses 1% of its processor, not more than 1%", "uses 2% of its processor, back to normal"},
		{rule("probectl_device_sensor_temperature_celsius", GT, 65), 71.5, 50, "is at 71.5 °C, more than 65 °C", "is at 50 °C, back to normal"},
		{rule("my_queue_depth", GT, 1500), 123456, 3, "my_queue_depth is 123456, more than 1500", "my_queue_depth is 3, back to normal"},
		{rule("my_flag", EQ, 5), 5, 4, "my_flag is 5, exactly 5", "my_flag is 4, back to normal"},
		{rule(QueryMetric, GTE, 1), 1, 0, "the traffic is past the limit of the rule", "the traffic is within the limit of the rule"},
		{rule(PathHealthMetric, GTE, 1), 1, 0, "an interface on the path counts errors faster than the rule allows", "no interface on the path counts errors faster than the rule allows"},
	} {
		if got := thresholdReason(tc.rule, tc.bad, true); got != tc.fires {
			t.Errorf("%s at %g: %q, want %q", tc.rule.Metric, tc.bad, got, tc.fires)
		}
		if got := recoveredReason(tc.rule, tc.good, thresholdReason(tc.rule, tc.good, false)); got != tc.recovered {
			t.Errorf("%s back at %g: %q, want %q", tc.rule.Metric, tc.good, got, tc.recovered)
		}
	}
	slower := Rule{Metric: "probectl_probe_duration_seconds", Type: Baseline, Comparison: GT}
	if got := baselineReason(slower, 3.1, 0.4, true); got != "took 3.1 s, clearly more than its usual 400 ms" {
		t.Errorf("slower than usual: %q", got)
	}
	if got := baselineReason(slower, 0.41, 0.4, false); got != "took 410 ms, within its usual range" {
		t.Errorf("as usual: %q", got)
	}
}

// TestPeopleAreToldWhatHappenedAndWhere: every channel names the test, the agent, the rule and the
// page to open, once for all of them.
func TestPeopleAreToldWhatHappenedAndWhere(t *testing.T) {
	const link = "https://probectl.example/ui/alerts?alert=eval%3Aabc"
	mail, sent, lookups := &brandTestMail{}, &captureDoer{}, 0
	n := NewNotifier(ChannelDeps{Mail: mail, HTTPClient: sent, About: func(_ context.Context, a Alert) About {
		lookups++
		if a.TenantID != "t1" {
			t.Fatalf("looked up for tenant %q", a.TenantID)
		}
		return About{Name: "Checkout", Target: "https://shop.example/pay", Agent: "branch", Link: link}
	}}, discard())
	rule := Rule{TenantID: "t1", Channels: []ChannelSpec{
		{Type: "email", Recipients: []string{"noc@example.test"}},
		{Type: ChannelSlack, URL: "https://hooks.example/a"},
		{Type: ChannelTeams, URL: "https://hooks.example/b"},
		{Type: ChannelPagerDuty, Secret: "key"},
		{Type: ChannelOpsgenie, Secret: "key"},
	}}
	fires := Alert{TenantID: "t1", RuleID: "r1", RuleName: "Shop <slow>", State: StateFiring, Severity: SeverityWarning,
		Metric: "probectl_probe_duration_seconds", Value: 3.01, Reason: "took 3.01 s, more than 2 s", At: time.Date(2026, 12, 23, 11, 30, 40, 0, time.UTC)}
	if delivered := n.Deliver(t.Context(), rule, fires); delivered != 5 || lookups != 1 {
		t.Fatalf("delivered %d, looked up %d times; want 5 and once", delivered, lookups)
	}
	const said = "Checkout took 3.01 s, more than 2 s"
	if mail.subject != "[probectl][warning] "+said {
		t.Errorf("subject %q", mail.subject)
	}
	want := said + "\n\n- Address: https://shop.example/pay\n- Measured by: branch\n- Rule: Shop <slow>\n- Severity: warning\n" +
		"- When: 23 December 2026, 11:30:40 UTC\n\nOpen it: " + link + "\n"
	if mail.body != want {
		t.Errorf("mail:\n%s\nwant:\n%s", mail.body, want)
	}
	if text := sent.bodies[0]["text"]; text != "🔴 *"+said+"*\nprobectl, rule: Shop &lt;slow&gt; (warning), measured by branch\n"+link {
		t.Errorf("Slack: %q", text)
	}
	card, _ := json.Marshal(sent.bodies[1])
	if !strings.Contains(string(card), said) || !strings.Contains(string(card), `"type":"Action.OpenUrl"`) || !strings.Contains(string(card), `"url":"`+link+`"`) {
		t.Errorf("Teams: %s", card)
	}
	page, _ := sent.bodies[2]["payload"].(map[string]any)
	if page["summary"] != said || sent.bodies[2]["client_url"] != link {
		t.Errorf("PagerDuty: %v", sent.bodies[2])
	}
	if sent.bodies[3]["message"] != said || !strings.Contains(sent.bodies[3]["description"].(string), link) {
		t.Errorf("Opsgenie: %v", sent.bodies[3])
	}

	over := fires
	over.State, over.Reason = StateResolved, "took 210 ms, back to normal"
	rule.Channels = rule.Channels[:1]
	if n.Deliver(t.Context(), rule, over); mail.subject != "[probectl][resolved] Checkout took 210 ms, back to normal" {
		t.Errorf("subject when it is over: %q", mail.subject)
	}
}

// TestAnAlertWithoutAMeasureNamesItsRule: a trap, a traffic rule or an incident has no reading, so
// its line starts with the name that says what it is.
func TestAnAlertWithoutAMeasureNamesItsRule(t *testing.T) {
	for want, a := range map[string]Alert{
		"Attack on 192.0.2.0/24: the traffic stays above its limits": {RuleName: "Attack on 192.0.2.0/24", Reason: "the traffic stays above its limits", State: StateFiring},
		"Attack on 192.0.2.0/24 is over":                             {RuleName: "Attack on 192.0.2.0/24", State: StateResolved},
		"Link down on edge-1 Gi0/1: linkDown trap":                   {RuleName: "Link down", Metric: TrapMetric, Reason: "linkDown trap", State: StateFiring, Labels: map[string]string{"device": "edge-1", "if_name": "Gi0/1"}},
	} {
		if got := headline(a); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// TestAShortenedTextKeepsWholeLetters: a cut in the middle of a letter makes a message invalid.
func TestAShortenedTextKeepsWholeLetters(t *testing.T) {
	text := strings.Repeat("ü", 100)
	for n := 4; n < 40; n++ {
		got := truncate(text, n)
		if len(got) > n || !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
			t.Fatalf("truncate to %d: %q (%d bytes)", n, got, len(got))
		}
	}
	if truncate("short", 40) != "short" {
		t.Fatal("a short text must stay whole")
	}
}
