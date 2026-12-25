// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"fmt"
	"testing"
	"time"
)

// company is what two offices measure of a data center, a page in the Internet and each other.
// Every key is "agent>what", and trouble says what is wrong with it.
func company(trouble map[string]Trouble) (looks []Look, names []string) {
	add := func(l Look, name string) {
		l.Trouble = trouble[name]
		looks, names = append(looks, l), append(names, name)
	}
	for _, agent := range []string{"a", "b"} {
		for _, host := range []string{"shop", "login"} {
			add(Look{Agent: agent, Host: host, Network: "10.20.0.0/24", Named: true}, agent+">"+host)
		}
		add(Look{Agent: agent, Host: "crm", Network: "203.0.113.0/24", Named: true}, agent+">crm")
		peer := map[string]string{"a": "b", "b": "a"}[agent]
		add(Look{Agent: agent, Peer: peer, Host: "office-" + peer}, agent+">"+peer+" ping")
		add(Look{Agent: agent, Peer: peer, Host: "office-" + peer}, agent+">"+peer+" call")
	}
	return looks, names
}

func TestWhatFailuresHaveInCommon(t *testing.T) {
	cases := []struct {
		name    string
		trouble map[string]Trouble
		want    map[string]string // the best cause of each trouble; "" for none
	}{
		{"the line of one office loses packets",
			map[string]Trouble{"b>shop": NoAddress, "b>login": BadWay, "b>crm": BadWay, "a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay},
			map[string]string{"b>shop": "place:b", "b>login": "place:b", "b>crm": "place:b", "a>b ping": "place:b", "b>a ping": "place:b", "a>b call": "place:b", "b>a call": "place:b"}},
		{"one page of that office works at the moment",
			map[string]Trouble{"b>shop": BadWay, "b>crm": BadWay, "a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay},
			map[string]string{"b>shop": "place:b", "b>crm": "place:b", "a>b ping": "place:b", "a>b call": "place:b"}},
		{"only the way between the offices is bad",
			map[string]Trouble{"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay},
			map[string]string{"a>b ping": "between:a|b", "b>a call": "between:a|b"}},
		{"the data center is gone for everybody",
			map[string]Trouble{"a>shop": BadWay, "a>login": BadWay, "b>shop": BadWay, "b>login": BadWay},
			map[string]string{"a>shop": "network:10.20.0.0/24", "b>login": "network:10.20.0.0/24"}},
		{"two services of the data center answer with errors: that is no fault of the network",
			map[string]Trouble{"a>shop": BadAnswer, "a>login": BadAnswer, "b>shop": BadAnswer, "b>login": BadAnswer},
			map[string]string{"a>shop": "host:shop", "b>login": "host:login"}},
		{"the name server is down for everybody",
			map[string]Trouble{"a>shop": NoAddress, "a>login": NoAddress, "a>crm": NoAddress, "b>shop": NoAddress, "b>login": NoAddress, "b>crm": NoAddress},
			map[string]string{"a>shop": "names:", "b>crm": "names:"}},
		{"one office asks the wrong name server",
			map[string]Trouble{"b>shop": NoAddress, "b>login": NoAddress, "b>crm": NoAddress},
			map[string]string{"b>shop": "names:b", "b>crm": "names:b"}},
		{"one page is down for everybody",
			map[string]Trouble{"a>crm": BadWay, "b>crm": BadWay},
			map[string]string{"a>crm": "host:crm", "b>crm": "host:crm"}},
		{"one page fails for one office",
			map[string]Trouble{"b>crm": BadWay},
			map[string]string{"b>crm": ""}},
		{"a page is down for everybody while one office loses packets",
			map[string]Trouble{"a>crm": BadWay, "b>crm": BadWay, "b>shop": BadWay, "b>login": BadWay, "a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay, "b>a call": BadWay},
			map[string]string{"a>crm": "", "b>shop": "place:b", "a>b call": "place:b"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			looks, names := company(c.trouble)
			found := FindCauses(looks)
			for i, name := range names {
				if looks[i].Trouble == Fine && found.Best[i] != nil {
					t.Errorf("%s works, and got the cause %s", name, found.Best[i].ID)
				}
				want, asked := c.want[name]
				if !asked {
					continue
				}
				got := ""
				if found.Best[i] != nil {
					got = found.Best[i].ID.String()
				}
				if got != want {
					t.Errorf("%s: cause %q, want %q", name, got, want)
				}
			}
		})
	}
}

// An agent that measures hundreds of things always has a few in trouble. They are no fault of its line.
func TestAFewFailuresOfABusyAgentHaveNothingInCommon(t *testing.T) {
	var looks []Look
	for i := range 500 {
		l := Look{Agent: "hq", Host: fmt.Sprintf("host-%d", i), Network: fmt.Sprintf("10.%d.0.0/24", i%250), Named: true}
		if i%100 == 7 {
			l.Trouble = BadWay
		}
		looks = append(looks, l)
	}
	for i, best := range FindCauses(looks).Best {
		if best != nil {
			t.Fatalf("%s: cause %s, want none", looks[i].Host, best.ID)
		}
	}
}

// An agent that is offline measures nothing. What others measure to it shows that its place is cut off.
func TestAnOfflineAgentAndTheWaysToItAreOneCause(t *testing.T) {
	looks := []Look{
		{Agent: "b", Trouble: BadWay}, // no sign of life
		{Agent: "a", Peer: "b", Host: "office-b", Trouble: BadWay},
		{Agent: "a", Peer: "b", Host: "office-b", Trouble: BadWay},
		{Agent: "a", Host: "shop"}, {Agent: "a", Host: "crm"}, {Agent: "a"},
	}
	for i, best := range FindCauses(looks).Best[:3] {
		if best == nil || best.ID.String() != "place:b" {
			t.Errorf("look %d: %+v, want place:b", i, best)
		}
	}
	// The agent alone stopped: its machine still answers.
	looks[1].Trouble, looks[2].Trouble = Fine, Fine
	if best := FindCauses(looks).Best[0]; best != nil {
		t.Errorf("a stopped agent has the cause %s, want none", best.ID)
	}
}

// A signal may join the incident of any cause that holds and explains it, so that an incident does not
// break into two when the best explanation changes for a moment.
func TestALookKnowsEveryCauseThatExplainsIt(t *testing.T) {
	looks, names := company(map[string]Trouble{"b>shop": BadWay, "b>login": BadWay, "b>crm": BadWay,
		"a>b ping": BadWay, "b>a ping": BadWay, "a>b call": BadWay})
	found := FindCauses(looks)
	for i, name := range names {
		if name == "a>b ping" && fmt.Sprint(found.Fit(looks[i])) != "[place:b between:a|b]" {
			t.Errorf("fits %v, want the way between the two and the place b", found.Fit(looks[i]))
		}
	}
}

// An alert looks further back than the newest rounds. When it fires just as these went well, its
// signal belongs to the cause of the others all the same.
func TestAnAlertOfAMomentThatWentWellHasTheCauseOfTheOthers(t *testing.T) {
	looks, names := company(map[string]Trouble{"b>shop": BadWay, "b>login": BadWay, "a>b ping": BadWay, "b>a ping": BadWay, "b>a call": BadWay})
	found := FindCauses(looks)
	for i, name := range names {
		got, want := found.Explaining(i, looks[i]), map[string]string{"b>crm": "place:b", "a>b call": "place:b", "a>shop": ""}
		if id, asked := want[name]; asked && (got == nil) != (id == "") || got != nil && asked && got.ID.String() != id {
			t.Errorf("%s: %+v, want %q", name, got, id)
		}
	}
}

// Five thousand measurements that all fail at once are judged in well under a second.
func TestCausesOfAWholeFleetAreFoundQuickly(t *testing.T) {
	var looks []Look
	for i := range 5000 {
		looks = append(looks, Look{Agent: fmt.Sprintf("agent-%d", i%100), Host: fmt.Sprintf("host-%d", i%700),
			Network: fmt.Sprintf("10.%d.0.0/24", i%70), Named: true, Trouble: BadWay})
	}
	start := time.Now()
	found := FindCauses(looks)
	if took := time.Since(start); took > 5*time.Second { // about 50 ms on an idle machine
		t.Errorf("took %s", took)
	}
	for i := range found.Best {
		if found.Best[i] == nil {
			t.Fatalf("look %d has no cause although everything fails", i)
		}
	}
}
