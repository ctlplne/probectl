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

	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
)

func TestRunCheckFlagsTestsAgentsWillRefuse(t *testing.T) {
	refusals := []store.AgentTestRefusal{
		{TestRefusal: store.TestRefusal{TestID: "t-public", Reason: "type_not_allowed"}, AgentID: "a1", AgentName: "edge-1"},
	}
	for _, tc := range []struct {
		name   string
		test   store.Test
		state  string
		reason string
	}{
		{"private target without the exception", store.Test{ID: "t1", Type: "tcp", Target: "127.0.0.1:1"}, runCheckWillNotRun, "private_target"},
		{"private URL without the exception", store.Test{ID: "t2", Type: "http", Target: "https://10.0.0.5/health"}, runCheckWillNotRun, "private_target"},
		{"private target with the exception", store.Test{ID: "t3", Type: "tcp", Target: "127.0.0.1:1", Params: map[string]string{"allow_private_targets": "true"}}, runCheckOK, ""},
		{"public target", store.Test{ID: "t4", Type: "http", Target: "https://example.com/"}, runCheckOK, ""},
		{"targetless noop", store.Test{ID: "t5", Type: "noop"}, runCheckOK, ""},
		{"agent-reported refusal", store.Test{ID: "t-public", Type: "http", Target: "https://example.com/"}, runCheckRefused, "type_not_allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCheck(tc.test, refusals)
			if got.State != tc.state || got.Reason != tc.reason {
				t.Fatalf("run check = %+v, want %s/%s", got, tc.state, tc.reason)
			}
			if tc.state != runCheckOK && got.Detail == "" {
				t.Fatal("a refused test must say why")
			}
		})
	}
	if d := runCheck(store.Test{ID: "t-public", Type: "http", Target: "https://example.com/"}, refusals).Detail; !strings.Contains(d, "edge-1") {
		t.Fatalf("refusal detail must name the agent: %q", d)
	}
}

func TestRunCheckSaysWhichAgentsCanRenderAPage(t *testing.T) {
	refusals := []store.AgentTestRefusal{
		{TestRefusal: store.TestRefusal{TestID: "page", Reason: "needs_browser"}, AgentID: "a1", AgentName: "branch"},
	}
	got := runCheck(store.Test{ID: "page", Type: "browser", Target: "https://example.com/"}, refusals)
	if got.State != runCheckRefused || got.Reason != "needs_browser" || !strings.Contains(got.Detail, "browser agent image") {
		t.Fatalf("run check = %+v", got)
	}
}

// A ping that is answered in a tenth of a millisecond is not slow because its
// run waits between the packets, and a call is not slow because it lasts.
func TestLatencyOfATestIsItsRoundTrip(t *testing.T) {
	at := time.Unix(1_700_000_000, 0).UTC()
	run := ResultView{AgentID: "a1", Type: "voice", Success: true, DurationMs: 3324, ObservedAt: at,
		Metrics: map[string]float64{"rtt.avg.ms": 0.5}, Attributes: map[string]string{otel.AttrTestID: "call"}}
	page := ResultView{AgentID: "a1", Type: "http", Success: true, DurationMs: 62, ObservedAt: at,
		Metrics: map[string]float64{"http.total.ms": 62}, Attributes: map[string]string{otel.AttrTestID: "page"}}
	port := ResultView{AgentID: "a1", Type: "tcp", Success: true, DurationMs: 40, ObservedAt: at,
		Metrics: map[string]float64{"connect.avg.ms": 3}, Attributes: map[string]string{otel.AttrTestID: "port"}}
	all := []ResultView{run, page, port}
	got := testHealths(all, all, map[string]bool{"call": true, "page": true, "port": true})
	for id, want := range map[string]float64{"call": 0.5, "page": 62, "port": 3} {
		if h := got[id]; h.LatencyMs == nil || *h.LatencyMs != want || len(h.Recent) != 1 || h.Recent[0].DurationMs != want {
			t.Errorf("%s: health = %+v, want a latency of %v ms", id, h, want)
		}
	}
}

func TestTestHealthsSummariseLatestAndRecentPerTest(t *testing.T) {
	at := time.Unix(1_700_000_000, 0).UTC()
	rv := func(test, agent string, ok bool, ms float64, offset int, errText string) ResultView {
		return ResultView{AgentID: agent, Type: "tcp", Success: ok, DurationMs: ms, Error: errText,
			ObservedAt: at.Add(time.Duration(offset) * time.Second), Attributes: map[string]string{otel.AttrTestID: test}}
	}
	latest := []ResultView{
		rv("t1", "a1", true, 10, 30, ""), rv("t1", "a2", false, 0, 40, "connection refused"),
		rv("t2", "a1", true, 20, 35, ""), rv("other", "a1", false, 0, 1, "x"),
	}
	recent := []ResultView{rv("t1", "a1", true, 12, 10, ""), rv("t1", "a2", false, 0, 20, "connection refused"), rv("t2", "a1", true, 20, 35, "")}
	got := testHealths(latest, recent, map[string]bool{"t1": true, "t2": true, "t3": true})
	if h := got["t1"]; h.State != healthFailing || h.AgentsReporting != 2 || h.AgentsFailing != 1 || h.LastError != "connection refused" ||
		h.LatencyMs == nil || *h.LatencyMs != 10 || len(h.Recent) != 2 || !h.Recent[0].At.Before(h.Recent[1].At) {
		t.Fatalf("t1 health wrong: %+v", h)
	}
	if h := got["t2"]; h.State != healthPassing || h.LastRunAt == nil || !h.LastRunAt.Equal(at.Add(35*time.Second)) {
		t.Fatalf("t2 health wrong: %+v", h)
	}
	if h := got["t3"]; h.State != healthNoData || h.Recent == nil || len(h.Recent) != 0 {
		t.Fatalf("t3 must be no_data with an empty recent list: %+v", h)
	}
	if _, leaked := got["other"]; leaked {
		t.Fatal("health must cover only the requested tests")
	}
}
