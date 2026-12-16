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
	"strings"
	"testing"
)

type captureDoer struct {
	reqs   []*http.Request
	bodies []map[string]any
}

func (c *captureDoer) Do(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	c.reqs, c.bodies = append(c.reqs, r), append(c.bodies, body)
	return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func integrationAlert(state State) Alert {
	return Alert{RuleID: "r1", RuleName: "Test failing", TenantID: "t1", State: state, Severity: SeverityCritical,
		Labels: map[string]string{"server_address": "127.0.0.1", "test_id": "84a4f3df"}, Reason: "connection refused"}
}

func TestIntegrationChannelsSendEachProvidersShape(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		kind, url, secret string
		check             func(t *testing.T, d *captureDoer)
	}{
		{ChannelSlack, "https://hooks.slack.example/T/B/x", "", func(t *testing.T, d *captureDoer) {
			if text, _ := d.bodies[0]["text"].(string); !strings.Contains(text, "Test failing") || !strings.Contains(text, "127.0.0.1") || !strings.Contains(text, "connection refused") {
				t.Fatalf("slack text = %q", text)
			}
		}},
		{ChannelTeams, "https://teams.example/webhook", "", func(t *testing.T, d *captureDoer) {
			if d.bodies[0]["type"] != "message" || d.bodies[0]["attachments"] == nil {
				t.Fatalf("teams body = %+v", d.bodies[0])
			}
		}},
		{ChannelPagerDuty, "", "routing-key", func(t *testing.T, d *captureDoer) {
			if d.reqs[0].URL.String() != defaultPagerDutyURL || d.bodies[0]["routing_key"] != "routing-key" || d.bodies[0]["event_action"] != "trigger" {
				t.Fatalf("pagerduty trigger = %s %+v", d.reqs[0].URL, d.bodies[0])
			}
			if d.bodies[1]["event_action"] != "resolve" || d.bodies[1]["dedup_key"] != d.bodies[0]["dedup_key"] {
				t.Fatalf("pagerduty resolve must reuse the trigger's dedup key: %+v", d.bodies[1])
			}
		}},
		{ChannelOpsgenie, "", "genie-key", func(t *testing.T, d *captureDoer) {
			if d.reqs[0].Header.Get("Authorization") != "GenieKey genie-key" || d.bodies[0]["priority"] != "P1" {
				t.Fatalf("opsgenie create = %v %+v", d.reqs[0].Header, d.bodies[0])
			}
			alias, _ := d.bodies[0]["alias"].(string)
			if !strings.Contains(d.reqs[1].URL.Path, alias+"/close") {
				t.Fatalf("opsgenie resolve must close the created alias %q: %s", alias, d.reqs[1].URL)
			}
		}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			d := &captureDoer{}
			ch, err := NewIntegrationChannel(tc.kind, tc.url, tc.secret, d)
			if err != nil {
				t.Fatal(err)
			}
			if err := ch.Notify(ctx, integrationAlert(StateFiring)); err != nil {
				t.Fatal(err)
			}
			if err := ch.Notify(ctx, integrationAlert(StateResolved)); err != nil {
				t.Fatal(err)
			}
			tc.check(t, d)
		})
	}
}

func TestIntegrationChannelsRefusePlaintextAndIncompleteRules(t *testing.T) {
	ch, _ := NewIntegrationChannel(ChannelSlack, "http://hooks.example/x", "", &captureDoer{})
	if err := ch.Notify(t.Context(), integrationAlert(StateFiring)); err == nil {
		t.Fatal("a plaintext http destination must be refused")
	}
	base := Rule{Name: "r", Metric: ProbeSuccessMetric, Type: Threshold, Comparison: LT, Threshold: 1, Severity: SeverityCritical}
	for _, c := range []ChannelSpec{{Type: ChannelSlack}, {Type: ChannelTeams}, {Type: ChannelPagerDuty}, {Type: ChannelOpsgenie}, {Type: "carrier-pigeon"}} {
		r := base
		r.Channels = []ChannelSpec{c}
		if err := r.Validate(); err == nil {
			t.Fatalf("%s channel without its url or key must not validate", c.Type)
		}
	}
	r := base
	r.Channels = []ChannelSpec{{Type: ChannelPagerDuty, Secret: "k"}, {Type: ChannelSlack, URL: "https://hooks.example/x"}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
}
