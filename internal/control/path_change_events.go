// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testspec"
)

// pathChangeEvent is the one timeline event a round confirms, if any: a
// changed route, the probes' DSCP or the path MTU confirmed by two rounds,
// and a routing loop confirmed by two rounds in a row. alert reports whether
// anything in it is worse than before; a marking kept again or a higher MTU
// alone goes on the timeline without raising an incident.
func pathChangeEvent(test *store.Test, vantage, key string, state pathChangeState, id string,
	changes path.RoundChanges, loop *loopFinding, completed time.Time) (*change.Event, bool) {
	if changes.Empty() && loop == nil {
		return nil, false
	}
	attrs := map[string]string{
		"test_id": test.ID, "vantage": vantage, "vantage_id": key, "confirmed_round_id": id,
		"confidence": "confirmed", "confirmation_rounds": "2",
	}
	var titles, parts []string
	if !changes.Empty() {
		attrs["baseline_round_id"], attrs["candidate_round_id"] = state.Baseline, state.Candidate
		attrs["changed_hops"] = fmt.Sprint(len(changes.HopTTLs))
		attrs["changed_origins"] = fmt.Sprint(len(changes.OriginTTLs))
		attrs["changed_latency_segments"] = fmt.Sprint(len(changes.LatencySegments))
	}
	if changes.RouteChanged() {
		titles = append(titles, "Path change confirmed")
		parts = append(parts, fmt.Sprintf("Two rounds confirmed changes at %d hop positions, %d ASN positions and %d latency segments.",
			len(changes.HopTTLs), len(changes.OriginTTLs), len(changes.LatencySegments)))
	}
	if d := changes.DSCP; d != nil {
		attrs["dscp_sent"], attrs["dscp_before"], attrs["dscp_after"] = fmt.Sprint(d.Sent), fmt.Sprint(d.Before), fmt.Sprint(d.After)
		if d.TTL > 0 {
			attrs["dscp_hop"] = fmt.Sprint(d.TTL)
		}
		titles = append(titles, map[bool]string{true: "DSCP re-marking confirmed", false: "DSCP marking kept again"}[d.Degraded()])
		parts = append(parts, dscpSentence(*d))
	}
	if m := changes.MTU; m != nil {
		attrs["mtu_before"], attrs["mtu_after"] = fmt.Sprint(m.Before), fmt.Sprint(m.After)
		titles = append(titles, map[bool]string{true: "Path MTU drop confirmed", false: "Path MTU rose"}[m.Degraded()])
		parts = append(parts, mtuSentence(*m))
	}
	if loop != nil {
		addrs, ttls := make([]string, 0, len(loop.loops)), make([]string, 0, len(loop.loops))
		for _, l := range loop.loops {
			addrs = append(addrs, l.IP)
			ttls = append(ttls, l.IP+"@"+joinInts(l.TTLs, ","))
		}
		attrs["loop_addresses"], attrs["loop_hops"] = strings.Join(addrs, " "), strings.Join(ttls, " ")
		attrs["loop_first_round_id"] = loop.firstRound
		titles = append(titles, "Routing loop confirmed")
		parts = append(parts, loopSentence(loop.loops))
	}
	title := titles[0]
	if len(titles) > 1 {
		title = "Path change confirmed"
	}
	kind := change.KindConfig
	if changes.RouteChanged() || loop != nil {
		kind = change.KindRoute
	}
	event := &change.Event{Source: pathChangeSource, Kind: kind, Title: title, Summary: strings.Join(parts, " "),
		Ref: test.ID, Attributes: attrs, OccurredAt: completed}
	return event, changes.Degraded() || loop != nil
}

func dscpSentence(d path.DSCPChange) string {
	sent := testspec.DSCPWords(d.Sent)
	switch {
	case !d.Degraded():
		return fmt.Sprintf("Probes sent as %s keep their marking again; routers received %s before.", sent, testspec.DSCPWords(d.Before))
	case d.Before == d.Sent:
		return fmt.Sprintf("Probes sent as %s now reach hop %d as %s.", sent, d.TTL, testspec.DSCPWords(d.After))
	default:
		return fmt.Sprintf("Probes sent as %s now reach hop %d as %s, not %s as before.", sent, d.TTL,
			testspec.DSCPWords(d.After), testspec.DSCPWords(d.Before))
	}
}

func mtuSentence(m path.MTUChange) string {
	switch {
	case m.After == 0:
		return fmt.Sprintf("Large probes no longer get through; the path carried %d bytes before.", m.Before)
	case m.Before == 0:
		return fmt.Sprintf("Large probes get through again; the path carries %d bytes.", m.After)
	case m.Degraded():
		return fmt.Sprintf("Path MTU dropped from %d to %d bytes.", m.Before, m.After)
	default:
		return fmt.Sprintf("Path MTU rose from %d to %d bytes.", m.Before, m.After)
	}
}

func loopSentence(loops []path.RoutingLoop) string {
	shown := loops
	if len(shown) > 3 {
		shown = shown[:3]
	}
	parts := make([]string, 0, len(shown))
	for _, l := range shown {
		parts = append(parts, fmt.Sprintf("%s (hops %s)", l.IP, joinInts(l.TTLs, ", ")))
	}
	more := ""
	if len(loops) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(loops)-len(shown))
	}
	return fmt.Sprintf("Two rounds in a row came back to %s%s: a routing loop.", strings.Join(parts, " and "), more)
}

func joinInts(values []int, sep string) string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, fmt.Sprint(v))
	}
	return strings.Join(out, sep)
}

// pathChangeVantage says whether a saved round takes part in path-change
// evaluation, and as which vantage: a round that can establish a route
// change, or any full-visibility round, since one that stops short of the
// target still says whether the route loops.
func pathChangeVantage(p *path.Path) (string, bool) {
	if round, ok := path.NewChangeRound(p, nil); ok {
		return round.Vantage, true
	}
	if p == nil || p.Vantage == "" || p.MeasurementFidelity == nil || p.MeasurementFidelity.HopVisibility != "full" {
		return "", false
	}
	return p.Vantage, true
}
