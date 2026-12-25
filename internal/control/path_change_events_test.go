// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"reflect"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
)

func loopingPath(loops bool) *path.Path {
	p := &path.Path{TargetIP: "203.0.113.9", MeasurementFidelity: &path.MeasurementFidelity{Version: 1, HopVisibility: "full"}}
	ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	if loops {
		ips = []string{"10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.2"}
	}
	for i, ip := range ips {
		p.Hops = append(p.Hops, path.Hop{TTL: i + 1, Nodes: []path.HopNode{{IP: ip, Received: 1}}})
		if i > 0 {
			p.Links = append(p.Links, path.Link{TTL: i, From: ips[i-1], To: ip})
		}
	}
	return p
}

// A loop is confirmed by the second round in a row through a shared address,
// reported once, and forgotten when a round no longer loops.
func TestALoopIsConfirmedByTwoRoundsInARowAndReportedOnce(t *testing.T) {
	var state pathChangeState
	if advanceLoop(&state, loopingPath(true), "r1") != nil || state.LoopRound != "r1" {
		t.Fatalf("one looping round confirmed a loop: %+v", state)
	}
	found := advanceLoop(&state, loopingPath(true), "r2")
	if found == nil || found.firstRound != "r1" || len(found.loops) != 2 || !state.LoopReported {
		t.Fatalf("second looping round = %+v, state %+v", found, state)
	}
	if advanceLoop(&state, loopingPath(true), "r3") != nil {
		t.Fatal("a loop already reported was reported again")
	}
	if advanceLoop(&state, loopingPath(false), "r4") != nil || state.LoopRound != "" || state.LoopReported {
		t.Fatalf("a round without a loop did not clear the watch: %+v", state)
	}
	// A destination-only trace says nothing about loops.
	blind := loopingPath(true)
	blind.MeasurementFidelity.HopVisibility = "destination_only"
	if advanceLoop(&state, blind, "r5") != nil || state.LoopRound != "" {
		t.Fatalf("a destination-only trace started a loop watch: %+v", state)
	}
}

func TestPathChangeEventsNameWhatChangedAndAlertOnlyWhenWorse(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	way := pathChangeSubject{test: &store.Test{ID: "t1"}, target: "shop.example", vantage: "control_plane", key: "k", firstSeen: at}
	state := pathChangeState{Baseline: "b", Candidate: "c"}
	if event, alert := pathChangeEvent(way, state, "r", path.RoundChanges{}, nil); event != nil || alert {
		t.Fatal("an unchanged round produced an event")
	}

	route := path.RoundChanges{HopTTLs: []int{3}, OriginTTLs: []int{3}}
	event, alert := pathChangeEvent(way, state, "r", route, nil)
	if !alert || event.Title != "The route to shop.example changed" || event.Kind != change.KindRoute ||
		event.Summary != "Two traces in a row went another way: hop 3 is different, and hop 3 now belongs to another network." ||
		event.Target != "shop.example" || !event.OccurredAt.Equal(at) ||
		event.Attributes["changed_hops"] != "1" || event.Attributes["baseline_round_id"] != "b" {
		t.Fatalf("route change event = %+v", event)
	}
	slower := way
	slower.from, slower.before, slower.after = "hq", 12.04, 44.6
	event, _ = pathChangeEvent(slower, state, "r", path.RoundChanges{HopTTLs: []int{3, 4, 5}}, nil)
	if want := "Two traces in a row from hq went another way: hops 3, 4 and 5 are different. There and back takes 44.6 ms now, and took 12.0 ms before."; event.Summary != want {
		t.Fatalf("slower route says %q, want %q", event.Summary, want)
	}
	event, _ = pathChangeEvent(way, state, "r", path.RoundChanges{LatencySegments: []path.Link{{TTL: 2}}}, nil)
	if want := "Two traces in a row went the same way. The delay changed on 1 of the links."; event.Summary != want || event.Title != "The way to shop.example has another delay" {
		t.Fatalf("a delay that changed says %q: %q, want %q", event.Title, event.Summary, want)
	}

	// The same way that takes longer is no other route, and one that takes less is no trouble.
	slow := path.RoundChanges{LatencySegments: []path.Link{{TTL: 1, From: "10.22.0.1", To: "198.51.100.2"}, {TTL: 4}}}
	slower.to = "probe-a"
	event, alert = pathChangeEvent(slower, state, "r", slow, nil)
	if want := "Two traces in a row from hq went the same way. The delay changed on 2 of the links, the first of them between 10.22.0.1 and 198.51.100.2. " +
		"There and back takes 44.6 ms now, and took 12.0 ms before."; !alert || event.Title != "The way from hq to probe-a takes 33 ms longer" || event.Summary != want {
		t.Fatalf("a slower way says %q: %q", event.Title, event.Summary)
	}
	slower.before, slower.after = slower.after, slower.before
	if event, alert = pathChangeEvent(slower, state, "r", slow, nil); alert || event.Title != "The way from hq to probe-a takes 33 ms less" {
		t.Fatalf("a way that got faster: alert %t, %q", alert, event.Title)
	}

	bleached := path.RoundChanges{DSCP: &path.DSCPChange{Sent: 46, Before: 46, After: 0, TTL: 2}}
	event, alert = pathChangeEvent(way, state, "r", bleached, nil)
	if !alert || event.Title != "DSCP re-marking confirmed" || event.Kind != change.KindConfig ||
		event.Summary != "Probes sent as EF (46) now reach hop 2 as CS0 (0)." ||
		event.Attributes["dscp_after"] != "0" || event.Attributes["dscp_hop"] != "2" {
		t.Fatalf("re-marking event = %+v", event)
	}

	smaller := path.RoundChanges{MTU: &path.MTUChange{Before: 1500, After: 1400}}
	event, alert = pathChangeEvent(way, state, "r", smaller, nil)
	if !alert || event.Title != "Path MTU drop confirmed" || event.Summary != "Path MTU dropped from 1500 to 1400 bytes." {
		t.Fatalf("MTU drop event = %+v", event)
	}

	// Better than before goes on the timeline without raising an incident.
	better := path.RoundChanges{DSCP: &path.DSCPChange{Sent: 46, Before: 0, After: 46}, MTU: &path.MTUChange{Before: 0, After: 1500}}
	event, alert = pathChangeEvent(way, state, "r", better, nil)
	if alert || event.Title != "The path to shop.example changed" ||
		event.Summary != "Probes sent as EF (46) keep their marking again; routers received CS0 (0) before. Large probes get through again; the path carries 1500 bytes." {
		t.Fatalf("recovery event alert=%v %+v", alert, event)
	}

	loop := &loopFinding{firstRound: "r0", loops: path.RoutingLoops(loopingPath(true))}
	event, alert = pathChangeEvent(way, state, "r", path.RoundChanges{}, loop)
	if !alert || event.Title != "Routing loop confirmed" || event.Kind != change.KindRoute ||
		event.Summary != "Two rounds in a row came back to 10.0.0.1 (hops 1, 3) and 10.0.0.2 (hops 2, 4): a routing loop." ||
		event.Attributes["loop_addresses"] != "10.0.0.1 10.0.0.2" || event.Attributes["loop_first_round_id"] != "r0" {
		t.Fatalf("loop event = %+v", event)
	}
	if _, seen := event.Attributes["baseline_round_id"]; seen {
		t.Fatal("a loop alone cited a route baseline")
	}
	wantAttrs := map[string]string{"test_id": "t1", "vantage": "control_plane", "vantage_id": "k", "confirmed_round_id": "r",
		"confidence": "confirmed", "confirmation_rounds": "2"}
	for name, value := range wantAttrs {
		if event.Attributes[name] != value {
			t.Fatalf("attribute %s = %q", name, event.Attributes[name])
		}
	}
	if !reflect.DeepEqual(event.OccurredAt, at) || event.Ref != "t1" || event.Source != pathChangeSource {
		t.Fatalf("event identity = %+v", event)
	}
}

// The route change that an incident was made of used to be named as what changed "0 s before it began".
func TestAnIncidentIsNoCauseOfItself(t *testing.T) {
	at := time.Date(2026, 12, 25, 3, 46, 40, 0, time.UTC)
	moved := change.Event{ID: "moved", Source: pathChangeSource, Kind: change.KindRoute, Title: "The route to shop.example changed", Target: "shop.example", OccurredAt: at}
	policy := change.Event{ID: "policy", Source: "generic", Kind: change.KindConfig, Title: "edge: another way to the shop", Target: "shop.example", OccurredAt: at.Add(-12 * time.Second)}
	inc := &incident.Incident{Target: "shop.example:80", Signals: []incident.Signal{
		{Kind: pathChangeKind, Attributes: map[string]string{pathChangeIDAttr: "moved"}}, {Kind: "alert.firing"}}}
	left := change.Candidates(withoutOwnChanges([]change.Event{moved, policy}, inc), inc.Target, "", at, time.Hour)
	if len(left) != 1 || left[0].Event.ID != "policy" {
		t.Errorf("what changed before: %+v", left)
	}
	if plane := eventPlane(moved); plane != "path" || eventKind(moved, plane) != pathChangeKind || eventTypeMatches(moved, "bgp") {
		t.Errorf("a trace's news goes by %q, %q", plane, eventKind(moved, plane))
	}
	if learned := (change.Event{Source: "bgp", Kind: change.KindRoute}); eventPlane(learned) != "bgp" || !eventTypeMatches(learned, "routing") {
		t.Error("a routing table's news is no longer routing evidence")
	}
}
