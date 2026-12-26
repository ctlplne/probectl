// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
)

// Somebody stands before a screen, opens the tools of its browser, and asks what the page asks.
func TestAScreenMayAskWhatItsBoardShows(t *testing.T) {
	const shop, crm = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const series = "/v1/grafana/api/v1/query_range?query="
	flows := func(by, window, more string) string {
		return "/v1/flows/top?by=" + by + "&window=" + window + "&bucket=3m&limit=10" + more
	}
	everything := []string{"/v1/agents", "/v1/incidents", "/v1/alerts/active", flows("src", "1h", ""), flows("pair", "1h", ""),
		series + "probectl_probe_success%7Btest_id%3D%22" + shop + "%22%7D", series + "probectl_probe_success%7Btest_id%3D%22" + crm + "%22%7D",
		series + "probectl_flow_bits_per_second%7Bby%3D%22port%22%7D", series + "probectl_probe_success", series + "probectl_endpoint_wifi_rssi_dbm",
		flows("src", "720h", ""), flows("src", "1h", "&filter=dst:10.0.0.1"), "/v1/flows/top?by=src&window=1h&limit=1000", "/v1/audit", "/v1/users"}
	for name, c := range map[string]struct {
		panels string
		may    []string
	}{
		"is all well?":         {`{"kind":"verdict"}`, []string{"/v1/incidents", "/v1/alerts/active"}},
		"how tests are doing":  {`{"kind":"test_state","test_ids":["` + shop + `"]}`, nil},
		"a line of one test":   {`{"kind":"test_metric","metric":"availability","test_ids":["` + shop + `"]}`, []string{"/v1/agents", everything[5]}},
		"open incidents":       {`{"kind":"stat","metric":"open_incidents"}`, []string{"/v1/incidents"}},
		"agents online":        {`{"kind":"stat","metric":"agents_online"}`, []string{"/v1/agents"}},
		"firing alerts":        {`{"kind":"stat","metric":"firing_alerts"}`, []string{"/v1/alerts/active"}},
		"failing tests":        {`{"kind":"stat","metric":"failing_tests"}`, nil},
		"alerts of a test":     {`{"kind":"alerts","test_ids":["` + shop + `"]}`, []string{"/v1/alerts/active"}},
		"who sends most":       {`{"kind":"flow_top","metric":"src"}`, []string{flows("src", "1h", "")}},
		"traffic, as of old":   {`{"kind":"flow_top"}`, []string{flows("pair", "1h", "")}},
		"traffic over time":    {`{"kind":"flow_chart","metric":"port"}`, []string{everything[7]}},
		"what nobody can read": {`{"kind":`, nil},
	} {
		view := screenViewOf([]byte(`{"window":"1h","panels":[` + c.panels + `]}`))
		allowed := map[string]bool{"/v1/me": true, "/v1/tests": true, "/v1/custom-dashboards/b": true}
		for _, path := range c.may {
			allowed[path] = true
		}
		for _, path := range append([]string{"/v1/me", "/v1/tests", "/v1/custom-dashboards/b", "/v1/custom-dashboards/other", "/v1/custom-dashboards"}, everything...) {
			if got := view.may("b", httptest.NewRequest(http.MethodGet, path, nil)); got != allowed[path] {
				t.Errorf("%s: it may ask for %s: %v", name, path, got)
			}
			if view.may("b", httptest.NewRequest(http.MethodPost, path, nil)) {
				t.Errorf("%s: it may send something to %s", name, path)
			}
		}
	}
	// All tests are in the list only when the board is about all of them.
	for panel, all := range map[string]bool{`{"kind":"verdict"}`: true, `{"kind":"test_state"}`: true, `{"kind":"stat","metric":"failing_tests"}`: true,
		`{"kind":"test_state","test_ids":["` + shop + `"]}`: false, `{"kind":"flow_chart","metric":"port"}`: false} {
		if got := screenViewOf([]byte(`{"window":"1h","panels":[` + panel + `]}`)).allTests; got != all {
			t.Errorf("%s shows all tests: %v", panel, got)
		}
	}
}

// The console and the door name the same series. Otherwise a panel is empty on a screen and nowhere else.
func TestAScreenGetsTheSeriesThatTheConsoleDraws(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/api/customDashboards.ts")
	if err != nil {
		t.Fatal(err)
	}
	drawn := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^  (\w+): \{ series: '(probectl_probe_\w+)'`).FindAllStringSubmatch(string(raw), -1) {
		drawn[m[1]] = m[2]
	}
	for metric := range customTestMetrics {
		if screenSeries[metric] == "" || screenSeries[metric] != drawn[metric] {
			t.Errorf("%s is %q at the door and %q in the console", metric, screenSeries[metric], drawn[metric])
		}
	}
}

func TestACodeHasNoLetterThatSomebodyTakesForAnother(t *testing.T) {
	seen := map[rune]bool{}
	for range 200 {
		code, err := newScreenCode()
		if err != nil || len(code) != screenCodeLength {
			t.Fatalf("code %q, %v", code, err)
		}
		for _, c := range code {
			seen[c] = true
		}
	}
	for _, c := range "01IO" {
		if seen[c] {
			t.Errorf("a code has %q in it", c)
		}
	}
	if len(screenCodeLetters) != 32 || len(seen) != 32 {
		t.Errorf("%d letters in use of %d, want 32 of 32: a remainder would make some more likely", len(seen), len(screenCodeLetters))
	}
}
