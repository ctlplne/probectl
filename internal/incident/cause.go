// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"cmp"
	"container/heap"
	"slices"
	"strings"
)

// One bad line makes many tests fail: every page, call and ping of an office. Grouped by target
// they are many incidents, and none of them names the line. What several agents see at the same
// time tells which one thing explains the most, and what works at that time tells what it is not.

// Trouble says what is wrong with a measurement, as far as that helps to find a common cause.
type Trouble int

const (
	// Fine means that the answer came whole and in time.
	Fine Trouble = iota
	// BadWay means that packets were lost, came late or did not come back.
	BadWay
	// NoAddress means that no name server gave an address, so nothing was sent.
	NoAddress
	// BadAnswer means that the machine was reached, and that its answer was wrong.
	BadAnswer
)

// Look is how one thing is doing at the moment as one agent sees it.
type Look struct {
	Agent   string // the agent that measures
	Peer    string // the agent at the other end, in a test between two agents
	Host    string // the machine that is measured
	Network string // the network that the machine stands in, if it is known
	Named   bool   // the agent asks a name server for the machine first
	Trouble Trouble
}

// CauseKind is what several troubles can have in common.
type CauseKind string

const (
	// CauseBetween is the way between two agents.
	CauseBetween CauseKind = "between"
	// CauseHost is one machine, as several agents see it. Its signals share a target already.
	CauseHost CauseKind = "host"
	// CauseNames is the name service, for everybody or for one agent.
	CauseNames CauseKind = "names"
	// CauseNetwork is a network with several machines in it.
	CauseNetwork CauseKind = "network"
	// CausePlace is where an agent stands: its line, its router, its provider.
	CausePlace CauseKind = "place"
	// CauseRoutes is that an agent reaches several destinations another way than before, although nothing fails.
	CauseRoutes CauseKind = "routes"
)

// narrowest orders the kinds for causes that explain equally much: what claims less goes first.
var narrowest = []CauseKind{CauseRoutes, CauseBetween, CauseHost, CauseNames, CauseNetwork, CausePlace}

// CauseID names one cause inside a tenant: its kind, and the agent, the pair of agents, the
// machine or the network that it is about.
type CauseID struct {
	Kind CauseKind
	Of   string
}

// String is the form in which an incident keeps it.
func (id CauseID) String() string { return string(id.Kind) + ":" + id.Of }

// Between names the way between two agents, whichever of them measured.
func Between(a, b string) CauseID {
	return CauseID{Kind: CauseBetween, Of: min(a, b) + "|" + max(a, b)}
}

// Ends are the two agents of a way, or the one that a cause is about.
func (id CauseID) Ends() []string {
	if id.Of == "" {
		return nil
	}
	return strings.Split(id.Of, "|")
}

// Cause is one thing that explains several troubles. For and Against are places in the list of
// looks: what it explains, and what works although it should not.
type Cause struct {
	ID           CauseID
	For, Against []int
}

func (c *Cause) score() int { return len(c.For) - len(c.Against) }

// holds says whether the cause is a good explanation: more speaks for it than against it, and it
// brings together at least two things that would else be two incidents.
func (c *Cause) holds(looks []Look) bool {
	if c.score() <= 0 {
		return false
	}
	if c.ID.Kind == CauseBetween {
		return len(c.For) > 1
	}
	others := map[string]bool{}
	for _, i := range c.For {
		others[c.ID.otherEnd(looks[i])] = true
	}
	return len(others) > 1
}

// otherEnd is what a look adds to a cause: for a machine who sees it, for everything else what is seen.
func (id CauseID) otherEnd(l Look) string {
	if id.Kind == CauseHost || (id.Kind == CausePlace && l.Agent != id.Of) {
		return l.Agent
	}
	return cmp.Or(l.Peer, l.Host)
}

type vote struct {
	id  CauseID
	yes bool
}

// votes says for which causes a look speaks, and against which.
func (l Look) votes() []vote {
	lost := l.Trouble == BadWay || l.Trouble == NoAddress
	votes := []vote{{CauseID{CausePlace, l.Agent}, lost}}
	if l.Peer != "" {
		return append(votes, vote{CauseID{CausePlace, l.Peer}, lost}, vote{Between(l.Agent, l.Peer), lost})
	}
	if l.Host == "" { // an agent's own sign of life says nothing about anything else
		return votes
	}
	votes = append(votes, vote{CauseID{CauseHost, l.Host}, l.Trouble != Fine})
	if l.Named && l.Trouble != BadWay {
		votes = append(votes, vote{CauseID{CauseNames, ""}, l.Trouble == NoAddress},
			vote{CauseID{CauseNames, l.Agent}, l.Trouble == NoAddress})
	}
	if l.Network != "" && l.Trouble != NoAddress {
		votes = append(votes, vote{CauseID{CauseNetwork, l.Network}, l.Trouble == BadWay})
	}
	return votes
}

// Touches are the causes that would explain the trouble of a look, whether they hold or not.
func (l Look) Touches() (ids []CauseID) {
	for _, v := range l.votes() {
		if v.yes {
			ids = append(ids, v.id)
		}
	}
	return ids
}

// Causes is what a list of looks has in common.
type Causes struct {
	// Best has one entry for each look: the cause that explains its trouble together with the most
	// others, or nil.
	Best []*Cause
	// holding are all causes that hold, also where another one explains more.
	holding map[CauseID]bool
}

// FindCauses says for each look what may be behind its trouble. It takes the cause that explains
// the most first, then the one that explains the most of what is left, until nothing holds.
func FindCauses(looks []Look) Causes {
	found := Causes{Best: make([]*Cause, len(looks)), holding: map[CauseID]bool{}}
	var open causeQueue
	for id, c := range tally(looks) {
		if c.holds(looks) {
			found.holding[id] = true
			open = append(open, c)
		}
	}
	heap.Init(&open)
	for open.Len() > 0 {
		c := heap.Pop(&open).(*Cause)
		left := slices.DeleteFunc(slices.Clone(c.For), func(i int) bool { return found.Best[i] != nil })
		if len(left) < len(c.For) {
			if c.For = left; c.holds(looks) {
				heap.Push(&open, c)
			}
			continue
		}
		for _, i := range c.For {
			found.Best[i] = c
		}
	}
	return found
}

// Fit are the causes that hold at the moment and explain the trouble of a look.
func (c Causes) Fit(l Look) []CauseID {
	return slices.DeleteFunc(l.Touches(), func(id CauseID) bool { return !c.holding[id] })
}

// Explaining is the cause of a look. For one that went well in its newest rounds, and of which an
// alert says that it is in trouble, it is the best cause of others that would explain it too.
func (c Causes) Explaining(i int, l Look) *Cause {
	if c.Best[i] != nil || l.Trouble != Fine {
		return c.Best[i]
	}
	l.Trouble = BadWay
	touches, best := l.Touches(), (*Cause)(nil)
	for _, other := range c.Best {
		if other != nil && slices.Contains(touches, other.ID) && (best == nil || other.score() > best.score()) {
			best = other
		}
	}
	return best
}

func tally(looks []Look) map[CauseID]*Cause {
	causes := map[CauseID]*Cause{}
	for i, l := range looks {
		for _, v := range l.votes() {
			c, ok := causes[v.id]
			if !ok {
				c = &Cause{ID: v.id}
				causes[v.id] = c
			}
			if v.yes {
				c.For = append(c.For, i)
			} else {
				c.Against = append(c.Against, i)
			}
		}
	}
	return causes
}

// causeQueue is a heap with the best explanation on top.
type causeQueue []*Cause

func (q causeQueue) Len() int { return len(q) }
func (q causeQueue) Less(i, j int) bool {
	a, b := q[i], q[j]
	return cmp.Or(cmp.Compare(b.score(), a.score()),
		cmp.Compare(slices.Index(narrowest, a.ID.Kind), slices.Index(narrowest, b.ID.Kind)),
		cmp.Compare(a.ID.Of, b.ID.Of)) < 0
}
func (q causeQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *causeQueue) Push(x any)   { *q = append(*q, x.(*Cause)) }
func (q *causeQueue) Pop() any {
	old := *q
	last := old[len(old)-1]
	*q = old[:len(old)-1]
	return last
}
