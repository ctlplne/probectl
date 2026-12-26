// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A website that is down is one thing to know, however many agents ask for it. Each agent is a series of its own, and each
// of them told people that the website fails, and later that it works again.
//
// What only machines read stays as it is: an incident and a webhook hear of every place at once. People and pagers hear of
// the test: at once if it fails everywhere, or else after the other places had a minute to join in, with the places by name.
// They hear again if it got wider since, five minutes later at the earliest, and once more when the last place works again.

const (
	gatherPlaces = time.Minute
	widerAfter   = 5 * time.Minute
	// silentPlace is how long a place that measures nothing any more keeps the others from being told as well.
	silentPlace = 5 * time.Minute
	mostPlaces  = 20 // that a message names
)

// Places is where a test fails and where it works, by the names of the agents.
type Places struct {
	Failing []string
	More    int // that are not named
	Working int
}

// placeAlert is an alert about a test as one agent sees it.
type placeAlert struct {
	alert   Alert
	pending *pendingNotify // nil for one that is over
}

// testOf returns the test of an alert whose rule tells people, if more than one agent may see it.
func testOf(rule Rule, a Alert) string {
	if a.Labels["agent_id"] == "" || !strings.HasPrefix(a.Metric, "probectl_probe_") || !slices.ContainsFunc(rule.Channels, forPeople) {
		return ""
	}
	return a.Labels["test_id"]
}

func forPeople(spec ChannelSpec) bool   { return spec.Type != "webhook" }
func forMachines(spec ChannelSpec) bool { return spec.Type == "webhook" }

// tellPlaces passes on what several agents say of their tests, and returns what is new or over.
func (en *Engine) tellPlaces(ctx context.Context, rule Rule, said []placeAlert) []Alert {
	var acted []Alert
	tests := map[string][]placeAlert{}
	var order []string
	for _, one := range said {
		if en.passOn(ctx, rule, one) {
			acted = append(acted, one.alert)
		}
		test := testOf(rule, one.alert)
		if tests[test] == nil {
			order = append(order, test)
		}
		tests[test] = append(tests[test], one)
	}
	for _, test := range order {
		en.tellTest(ctx, rule, test, tests[test])
	}
	return acted
}

// passOn gives an alert to the incidents and the webhooks. One that waits for the others comes again at every pass, and is
// passed on once.
func (en *Engine) passOn(ctx context.Context, rule Rule, one placeAlert) bool {
	if one.pending != nil && !one.pending.reminder {
		en.mu.Lock()
		st := en.states[one.pending.key]
		again := st == nil || st.passedOn
		if st != nil {
			st.passedOn = true
		}
		en.mu.Unlock()
		if again {
			return false
		}
	}
	if en.sink != nil && !one.alert.sourceIncidentPublished {
		en.sink(ctx, one.alert)
	}
	if en.notifier != nil {
		en.notifier.deliverTo(ctx, rule, one.alert, forMachines)
	}
	return true
}

// testState is a test as all the agents see it that measure it for a rule.
type testState struct {
	burning []*seriesState // in the order in which they began
	working int
	well    *seriesState // one of those where it works
	told    time.Time    // when people heard last that it fails, or never in this episode
}

func (en *Engine) testStateLocked(rule Rule, test string, waiting map[string]bool) testState {
	out := testState{told: en.testsTold[rule.ID+"|"+test]}
	now := en.clock()
	for key, st := range en.states {
		if !strings.HasPrefix(key, rule.ID+"|") || st.labels["test_id"] != test || now.Sub(st.lastSeen) > silentPlace {
			continue
		}
		if st.firing {
			out.burning = append(out.burning, st)
			// After a change of the leader, only the places themselves know that people heard of them.
			if !waiting[key] && st.lastNotified.After(out.told) {
				out.told = st.lastNotified
			}
		} else {
			out.working++
			if out.well == nil || st.labels["agent_id"] < out.well.labels["agent_id"] {
				out.well = st
			}
		}
	}
	slices.SortFunc(out.burning, func(a, b *seriesState) int {
		return cmp.Or(a.since.Compare(b.since), strings.Compare(a.labels["agent_id"], b.labels["agent_id"]))
	})
	return out
}

// tellTest tells people about one test, if this is the moment.
func (en *Engine) tellTest(ctx context.Context, rule Rule, test string, said []placeAlert) {
	now := en.clock()
	mark := rule.ID + "|" + test
	var waiting []*pendingNotify // these want to be told
	keys, remind := map[string]bool{}, false
	for _, one := range said {
		if one.pending != nil {
			waiting = append(waiting, one.pending)
			keys[one.pending.key] = true
			remind = remind || one.pending.reminder
		}
	}
	en.mu.Lock()
	state := en.testStateLocked(rule, test, keys)
	for _, one := range said {
		if state.told.IsZero() && one.pending == nil && one.alert.wasTold {
			state.told = now
		}
	}
	var over Alert
	if len(state.burning) == 0 && len(said) > 0 {
		over = said[len(said)-1].alert
		if well := state.well; well != nil { // the last one to end may be an agent that was removed
			over = en.alert(rule, Sample{Labels: well.labels, Value: well.lastValue}, StateResolved, recoveredReason(rule, well.lastValue, well.lastReason))
		}
	}
	var places []Alert
	for _, st := range state.burning {
		a := en.alert(rule, Sample{Labels: st.labels, Value: st.lastValue}, StateFiring, st.lastReason)
		places = append(places, a)
	}
	en.mu.Unlock()

	if len(places) == 0 {
		en.setTold(mark, time.Time{})
		if !state.told.IsZero() && len(said) > 0 {
			en.tellPeople(ctx, rule, over, nil, state.working)
		}
		return
	}
	if len(waiting) == 0 { // some place works again, and others do not
		en.setTold(mark, state.told)
		return
	}
	ready := remind
	switch {
	case ready:
	case state.told.IsZero():
		ready = state.working == 0 || now.Sub(state.burning[0].since) >= gatherPlaces
	default:
		ready = now.Sub(state.told) >= widerAfter
	}
	if ready && en.tellPeople(ctx, rule, places[0], places, state.working) {
		en.setTold(mark, now)
		if remind { // one reminder is enough for all of them
			waiting = en.reminded(rule, test, now)
		}
		for _, pending := range waiting {
			if en.onNotify != nil {
				en.onNotify(pending.key, pending.state)
			}
		}
		return
	}
	en.setTold(mark, state.told)
	for _, pending := range waiting {
		if !pending.reminder {
			en.markUndelivered(pending) // it comes again with the next pass
		}
	}
}

func (en *Engine) setTold(mark string, at time.Time) {
	en.mu.Lock()
	defer en.mu.Unlock()
	if at.IsZero() {
		delete(en.testsTold, mark)
		return
	}
	if en.testsTold == nil {
		en.testsTold = map[string]time.Time{}
	}
	en.testsTold[mark] = at
}

// reminded starts the time until the next reminder for every place of a test.
func (en *Engine) reminded(rule Rule, test string, now time.Time) []*pendingNotify {
	en.mu.Lock()
	defer en.mu.Unlock()
	var out []*pendingNotify
	for key, st := range en.states {
		if strings.HasPrefix(key, rule.ID+"|") && st.labels["test_id"] == test && st.firing && !st.lastNotified.IsZero() {
			st.lastNotified = now
			out = append(out, &pendingNotify{key: key, state: NotifyState{FiringSince: st.since, LastNotified: now}})
		}
	}
	return out
}

// tellPeople sends one message about a test. With several places it names them.
func (en *Engine) tellPeople(ctx context.Context, rule Rule, a Alert, failing []Alert, working int) bool {
	if en.notifier == nil {
		return true
	}
	a = en.notifier.introduce(ctx, rule.Channels, a)
	if len(failing)+working > 1 {
		a.Places = &Places{Working: working}
		for i, one := range failing {
			if i == mostPlaces {
				a.Places.More = len(failing) - mostPlaces
				break
			}
			about := a.About
			if i > 0 {
				about = en.notifier.introduce(ctx, rule.Channels, one).About
			}
			a.Places.Failing = append(a.Places.Failing, cmp.Or(about.Agent, one.Labels["agent_name"], one.Labels["agent_id"]))
		}
	}
	a.Test = a.Labels["test_id"]
	return en.notifier.deliverTo(ctx, rule, a, forPeople) > 0
}

// at says at how many of the places it fails, or that it is well again at all of them.
func (p *Places) at(state State) string {
	failing := len(p.Failing) + p.More
	all := failing + p.Working
	switch {
	case state == StateResolved:
		return fmt.Sprintf("at all %d places", all)
	case p.Working == 0:
		return fmt.Sprintf("at all %d places", all)
	case failing == 1:
		return fmt.Sprintf("at %s, one of %d places", p.Failing[0], all)
	default:
		return fmt.Sprintf("at %d of %d places", failing, all)
	}
}

// names lists the places where it fails.
func (p *Places) names() string {
	names := strings.Join(p.Failing, ", ")
	if p.More > 0 {
		names += fmt.Sprintf(" and %d more", p.More)
	}
	return names
}
