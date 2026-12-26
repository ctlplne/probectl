// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func incidentAlert(state State, severity, told Severity, title, reason string) Alert {
	began := time.Date(2026, 12, 26, 4, 39, 26, 0, time.UTC)
	a := Alert{RuleID: "incident-7", RuleName: title, TenantID: "t", State: state, Severity: severity, Reason: reason,
		Incident: &IncidentNews{Began: began, BeganAs: "Shop checkout: Slower than usual", Told: told}}
	if state == StateResolved {
		a.Incident.Over = began.Add(18*time.Minute + 53*time.Second)
	}
	return a
}

func TestAnIncidentInWords(t *testing.T) {
	const failing = "Shop checkout failing: it answered with status 500, expected was 200-399"
	for _, c := range []struct {
		alert Alert
		line  string
		facts string
		chat  string
	}{
		{incidentAlert(StateFiring, SeverityWarning, "", "Shop checkout: Slower than usual", "Shop checkout takes 34.5 ms longer than usual, the limit is 30 ms"),
			"Shop checkout: Slower than usual: Shop checkout takes 34.5 ms longer than usual, the limit is 30 ms",
			"Severity: warning | Began: 26 December 2026, 04:39:26 UTC",
			"probectl (warning)"},
		// What was so while it lasted is not so any more.
		{incidentAlert(StateResolved, SeverityWarning, "", "r-dc lost its session with AS64502", "Somebody switched it off. One other session of it is up."),
			"Over: r-dc lost its session with AS64502",
			"Severity: warning | Began: 26 December 2026, 04:39:26 UTC | Began as: Shop checkout: Slower than usual | Over since: 26 December 2026, 04:58:19 UTC | Lasted: 18 minutes",
			"probectl (warning), over since 26 December 2026, 04:58:19 UTC after 18 minutes"},
		// The title says it already.
		{incidentAlert(StateFiring, SeverityCritical, SeverityWarning, failing, "It answered with status 500, expected was 200-399."),
			failing,
			"Severity: critical | Began: 26 December 2026, 04:39:26 UTC | Began as: Shop checkout: Slower than usual",
			`probectl (critical), worse than before: it began at 26 December 2026, 04:39:26 UTC as "Shop checkout: Slower than usual"`},
		{incidentAlert(StateResolved, SeverityCritical, SeverityCritical, failing, "it answered with status 500, expected was 200-399"),
			"Over: " + failing,
			"Severity: critical | Began: 26 December 2026, 04:39:26 UTC | Began as: Shop checkout: Slower than usual | Over since: 26 December 2026, 04:58:19 UTC | Lasted: 18 minutes",
			"probectl (critical), over since 26 December 2026, 04:58:19 UTC after 18 minutes"},
	} {
		if got := headline(c.alert); got != c.line {
			t.Errorf("the headline is %q, want %q", got, c.line)
		}
		var lines []string
		for _, f := range facts(c.alert) {
			lines = append(lines, f.Text+": "+f.Value)
		}
		if got := strings.Join(lines, " | "); got != c.facts {
			t.Errorf("under it stands %q, want %q", got, c.facts)
		}
		if got := alertLines(t.Context(), c.alert, "*"); got[1] != c.chat {
			t.Errorf("a chat says %q, want %q", got[1], c.chat)
		}
	}
	for d, want := range map[time.Duration]string{
		42 * time.Second: "42 seconds", 62 * time.Second: "1 minute and 2 seconds", 18*time.Minute + 53*time.Second: "18 minutes",
		61 * time.Minute: "1 hour and 1 minute", 50 * time.Hour: "2 days and 2 hours", 0: "0 seconds",
	} {
		if got := howLong(d); got != want {
			t.Errorf("%v is %q, want %q", d, got, want)
		}
	}
}

// pager keeps what it was sent: what happened, and to which page.
type pager struct{ calls []string }

func (p *pager) Do(r *http.Request) (*http.Response, error) {
	var body struct {
		Action string `json:"event_action"`
		Key    string `json:"dedup_key"`
		Alias  string `json:"alias"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	switch {
	case body.Action != "":
		p.calls = append(p.calls, body.Action+" "+body.Key)
	case body.Alias != "":
		p.calls = append(p.calls, "trigger "+body.Alias)
	default:
		_, after, _ := strings.Cut(r.URL.Path, "/alerts/")
		p.calls = append(p.calls, "resolve "+strings.TrimSuffix(after, "/close"))
	}
	return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

// A pager does not ring again for a page that is open already. An incident that got worse is a new page, and the end
// of the incident ends the page that is open.
func TestAPagerRingsAgainWhenItGetsWorse(t *testing.T) {
	mild := incidentAlert(StateFiring, SeverityWarning, "", "Slow", "slow")
	worse := incidentAlert(StateFiring, SeverityCritical, SeverityWarning, "Failing", "failing")
	over := incidentAlert(StateResolved, SeverityCritical, SeverityCritical, "Failing", "failing")
	old := incidentAlert(StateResolved, SeverityWarning, "", "Slow", "slow") // told before the severity was kept
	first, second, legacy := alertDedupKey(mild), alertDedupKey(worse), alertDedupKey(old)
	if first == second || legacy == first || legacy != alertDedupKey(Alert{RuleID: "incident-7"}) {
		t.Fatalf("the pages are %s, %s and %s", first, second, legacy)
	}
	for _, kind := range []string{ChannelPagerDuty, ChannelOpsgenie} {
		p := &pager{}
		channel, err := NewIntegrationChannel(kind, "", "key", p)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range []Alert{mild, worse, over, old} {
			if err := channel.Notify(t.Context(), a); err != nil {
				t.Fatal(err)
			}
		}
		if want := []string{"trigger " + first, "resolve " + first, "trigger " + second, "resolve " + second, "resolve " + legacy}; !slices.Equal(p.calls, want) {
			t.Errorf("%s heard %q, want %q", kind, p.calls, want)
		}
	}
}
