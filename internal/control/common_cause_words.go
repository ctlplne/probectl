// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// inWords puts a cause into words: a title that stays the same for as long as the trouble lasts, and
// a summary with what shows it now, what speaks against anything else, and where to look first.
func (v *causeView) inWords(c *incident.Cause) *incident.SharedCause {
	w := causeWords{view: v, cause: c}
	out := &incident.SharedCause{ID: c.ID}
	switch c.ID.Kind {
	case incident.CausePlace:
		who := v.agentName(c.ID.Of)
		out.Title = "Connection trouble at " + who
		out.Summary = said(w.share("from or to "+who), w.numbers(), w.othersReach(), "Look at the line, the router and the provider of "+who+" first.")
	case incident.CauseBetween:
		ends := v.agentNames(c.ID.Ends())
		out.Title = "Connection trouble between " + listed(ends, len(ends))
		out.Summary = said(w.share("between them"), w.numbers(), w.bothReachTheRest(),
			"Look at what connects the two places first: a tunnel, a leased line or the providers on the way.")
	case incident.CauseNames:
		who := listed(v.agentNames(w.agents()), maxNamed)
		out.Title = "Names cannot be looked up"
		if c.ID.Of != "" || len(w.agents()) == 1 {
			out.Title += " at " + who
		}
		out.Summary = said(who+" got no address for "+listed(w.things(), maxNamed)+".", "Look at the name server that is asked there first.")
	case incident.CauseNetwork:
		out.Title = "Nothing answers in " + c.ID.Of
		out.Summary = said(listed(w.things(), maxNamed)+" "+verb(len(w.things()), "does", "do")+" not answer "+listed(v.agentNames(w.agents()), maxNamed)+
			", and all of it is in the network "+c.ID.Of+".", w.numbers(), "Look at that network and at the way into it first.")
	default:
		if c.ID.Of != serverItself {
			return nil // one machine: its signals share a target already
		}
		out.Title = "Several agents went silent at once"
		out.Summary = said(listed(v.agentNames(w.agents()), maxNamed)+" stopped reporting within a short time.",
			"Look at the network of the server that probectl runs on first.")
	}
	for _, i := range c.For {
		out.Explains = append(out.Explains, v.measurements[i])
	}
	return out
}

// inThePast turns the sentences of inWords into those of a trouble that is over.
var inThePast = strings.NewReplacer(
	" are in trouble:", " were in trouble:", " is in trouble:", " was in trouble:", "of the packets are lost", "of the packets were lost",
	"answers take ", "answers took ", " reaches ", " reached ", " reach ", " reached ", " does not answer ", " did not answer ", " do not answer ", " did not answer ",
	"that the two measure is fine.", "that the two measured was fine.", " does not report any more.", " had stopped reporting.",
)

// inTime tells some incidents as they are now: since when an open one is over, and the cause of one that
// is over in the past.
func inTime(ctx context.Context, sc tenancy.Scope, incidents ...*incident.Incident) error {
	if err := (store.Incidents{}).Recovered(ctx, sc, incidents...); err != nil {
		return err
	}
	for _, inc := range incidents {
		if inc != nil && inc.Cause != nil && (inc.RecoveredAt != nil || inc.Status == incident.StatusResolved) {
			past := *inc.Cause
			past.Summary = inThePast.Replace(past.Summary)
			inc.Cause = &past
		}
	}
	return nil
}

// pointersTo is what a function that changes the items of a list wants.
func pointersTo[T any](items []T) []*T {
	out := make([]*T, len(items))
	for i := range items {
		out[i] = &items[i]
	}
	return out
}

const maxNamed = 4 // names in one sentence

// causeWords are the parts of a summary.
type causeWords struct {
	view  *causeView
	cause *incident.Cause
}

// share says how many of the tests are in trouble, and which. A test that measures both directions is one test.
func (w causeWords) share(what string) string {
	bad, silent := w.tests(w.cause.For)
	well, _ := w.tests(w.cause.Against)
	all := len(distinct(slices.Sorted(slices.Values(slices.Concat(bad, well)))))
	part := fmt.Sprintf("%d of %d tests %s %s in trouble: ", len(bad), all, what, verb(len(bad), "is", "are"))
	switch {
	case all == 1:
		part = "The one test " + what + " is in trouble: "
	case len(bad) == all && all == 2:
		part = "Both tests " + what + " are in trouble: "
	case len(bad) == all:
		part = fmt.Sprintf("All %d tests %s are in trouble: ", all, what)
	}
	part += listed(bad, maxNamed) + "."
	if silent {
		part += " " + w.view.agentName(w.cause.ID.Of) + " itself does not report any more."
	}
	return part
}

// tests names the tests and checks among some looks, and says whether the sign of life of an agent is
// one of them.
func (w causeWords) tests(looks []int) (names []string, life bool) {
	for _, i := range looks {
		if w.view.looks[i].Host == serverItself {
			life = true
		} else {
			names = append(names, w.view.lines[i].name)
		}
	}
	slices.Sort(names)
	return distinct(names), life
}

// numbers says how bad the way is: the share of lost packets and the delay, where they were measured.
func (w causeWords) numbers() string {
	var lost []float64
	var now, usual []time.Duration
	for _, i := range w.cause.For {
		l := w.view.lines[i]
		if l.loss != nil {
			lost = append(lost, *l.loss)
		}
		if l.added >= slowerBy {
			now, usual = append(now, l.way), append(usual, l.usual)
		}
	}
	var parts []string
	if mean := average(lost); mean >= alert.LossyShare {
		parts = append(parts, percent(mean)+" of the packets are lost")
	}
	if len(now) > 0 {
		parts = append(parts, fmt.Sprintf("answers take %d ms instead of %d ms", average(now).Milliseconds(), average(usual).Milliseconds()))
	}
	if len(parts) == 0 {
		return ""
	}
	return "On average " + strings.Join(parts, ", and ") + "."
}

// othersReach names agents elsewhere that reach the same targets, which shows that the targets are well.
func (w causeWords) othersReach() string {
	mine := map[string]bool{}
	for _, i := range w.cause.For {
		if l := w.view.looks[i]; l.Peer == "" {
			mine[l.Host] = true
		}
	}
	var agents, things []string
	for i, l := range w.view.looks {
		if mine[l.Host] && l.Host != serverItself && l.Agent != w.cause.ID.Of && l.Trouble == incident.Fine {
			agents, things = append(agents, w.view.agentName(l.Agent)), append(things, w.view.lines[i].name)
		}
	}
	if len(agents) == 0 {
		return ""
	}
	slices.Sort(agents)
	slices.Sort(things)
	agents, things = distinct(agents), distinct(things)
	return listed(agents, maxNamed) + " " + verb(len(agents), "reaches", "reach") + " " + listed(things, maxNamed) + " without trouble."
}

// bothReachTheRest says that the two ends of a bad way are well otherwise.
func (w causeWords) bothReachTheRest() string {
	for _, l := range w.view.looks {
		if l.Trouble != incident.Fine && incident.Between(l.Agent, l.Peer) != w.cause.ID && slices.Contains(w.cause.ID.Ends(), l.Agent) {
			return ""
		}
	}
	return "Everything else that the two measure is fine."
}

// things are the names of what the cause explains, each once.
func (w causeWords) things() []string {
	names, _ := w.tests(w.cause.For)
	return names
}

func (w causeWords) agents() []string {
	var out []string
	for _, i := range w.cause.For {
		out = append(out, w.view.looks[i].Agent)
	}
	return distinct(out)
}

func (v *causeView) agentName(id string) string { return firstNonEmptyString(v.agents[id], "an agent") }

func (v *causeView) agentNames(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = v.agentName(id)
	}
	slices.Sort(out)
	return out
}

// listed is "a, b and c", or "a, b and 3 more".
func listed(names []string, most int) string {
	if len(names) > most {
		names = append(slices.Clone(names[:most-1]), fmt.Sprintf("%d more", len(names)-most+1))
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// said joins the sentences that have something to say.
func said(sentences ...string) string {
	return strings.Join(slices.DeleteFunc(sentences, func(s string) bool { return s == "" }), " ")
}

func verb(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func distinct(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func average[T float64 | time.Duration](values []T) T {
	if len(values) == 0 {
		return 0
	}
	var sum T
	for _, v := range values {
		sum += v
	}
	return sum / T(len(values))
}
