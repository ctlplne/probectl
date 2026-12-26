// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testspec"
)

const (
	probeA = "641783ff-9f59-4841-9cb6-01c76e6e4a1a"
	probeB = "81101d8d-0d6e-4f0b-8f43-1c4f0a4c2b7e"
	laptop = "e6c0ba6d-52a1-4c3e-9b1e-7d2f6a5b4c3d"
)

// offices is a company with a data center and two offices, and what its agents measured every four
// minutes: good rounds for an hour, and then what spoil makes of the newest three.
type offices struct {
	now    time.Time
	rounds []ResultView
	tests  []store.Test
	agents []store.Agent
}

func newOffices(spoil func(test, agent string, round *ResultView)) *offices {
	o := &offices{now: time.Date(2026, 12, 25, 14, 45, 0, 0, time.UTC)}
	seen := o.now.Add(-20 * time.Second)
	for id, name := range map[string]string{probeA: "probe-a", probeB: "probe-b", laptop: "Anna laptop"} {
		o.agents = append(o.agents, store.Agent{ID: id, Name: name, Status: "online", LastSeenAt: &seen})
	}
	web := map[string]float64{"http.connect.ms": 11, "http.total.ms": 40}
	ping := map[string]float64{"loss.ratio": 0, "rtt.avg.ms": 21}
	call := map[string]float64{"loss.ratio": 0, "rtt.avg.ms": 21, "voice.mos": 4.4}
	for _, m := range []struct {
		test, kind, target, address, agent string
		params                             map[string]string
		good                               map[string]float64
	}{
		{"shop", "http", "http://shop.corp.example/checkout", "10.20.0.20", probeA, nil, web},
		{"shop", "http", "http://shop.corp.example/checkout", "10.20.0.20", probeB, nil, web},
		{"login", "http", "https://login.corp.example", "10.20.0.40", probeA, nil, web},
		{"login", "http", "https://login.corp.example", "10.20.0.40", probeB, nil, web},
		{"crm", "http", "http://crm.example", "203.0.113.10", probeA, nil, web},
		{"crm", "http", "http://crm.example", "203.0.113.10", probeB, nil, web},
		{"ping", "icmp", probeB, "10.22.0.10", probeA, map[string]string{"source_agents": probeA, "direction": "both"}, ping},
		{"ping", "icmp", probeB, "10.21.0.10", probeB, map[string]string{"source_agents": probeA, "direction": "both"}, ping},
		{"call", "voice", probeB, "10.22.0.10", probeA, map[string]string{"source_agents": probeA, "measure": "voice"}, call},
	} {
		known := strings.HasPrefix(m.target, "http")
		if len(o.tests) == 0 || o.tests[len(o.tests)-1].ID != m.test {
			t := store.Test{ID: m.test, Name: m.test + " of the company", Type: m.kind, Target: m.target, Params: m.params, Enabled: true, IntervalSeconds: 240}
			if !known {
				t.Type = testspec.AgentType
			}
			o.tests = append(o.tests, t)
		}
		for i := 60; i > 0; i -= 4 {
			round := ResultView{AgentID: m.agent, Type: m.kind, Target: m.target, Success: true, Metrics: map[string]float64{},
				Attributes: map[string]string{"probectl.test.id": m.test, "probectl.test.interval_seconds": "240", "network.peer.address": m.address},
				ObservedAt: o.now.Add(-time.Duration(i) * time.Minute)}
			if !known {
				round.Target = m.address
			}
			for name, value := range m.good {
				round.Metrics[name] = value
			}
			if i <= 12 {
				spoil(m.test, m.agent, &round)
			}
			o.rounds = append(o.rounds, round)
		}
	}
	return o
}

func (o *offices) results(tenant string) *LatestResults {
	results := NewLatestResults(0)
	for _, round := range o.rounds {
		results.Record(tenant, round)
	}
	return results
}

func (o *offices) view() *causeView {
	return newCauseView(o.now, o.results("t").measurements("t"), o.tests, o.agents)
}

func fails(round *ResultView, why string) {
	round.Success, round.Error = false, why
	delete(round.Attributes, "network.peer.address")
	round.Metrics = map[string]float64{}
}

// The office line of the evaluation of v0.7.12: 80 ms more and 11 percent lost. Pages fail now and
// then, calls sound poor, and the pings all "work".
func TestALossyLineIsNamedWithItsNumbers(t *testing.T) {
	v := newOffices(func(test, agent string, round *ResultView) {
		switch {
		case test == "ping", test == "call":
			round.Metrics["rtt.avg.ms"], round.Metrics["loss.ratio"] = 119, 0.11
			if test == "call" {
				round.Metrics["voice.mos"] = 2.9
			}
		case agent == probeB && test == "shop":
			fails(round, "Get \"http://shop.corp.example/checkout\": dial tcp: lookup shop.corp.example on 10.20.0.53:53: read udp 10.22.0.10:40000->10.20.0.53:53: i/o timeout")
		case agent == probeB:
			round.Metrics["http.connect.ms"] = 95
		}
	}).view()
	cause, fits, _ := v.explain(incident.MeasurementOf("shop", "", probeB))
	if cause == nil || cause.Title != "Connection trouble at probe-b" {
		t.Fatalf("cause %+v", cause)
	}
	want := "All 5 tests from or to probe-b are in trouble: call of the company, crm of the company, login of the company and 2 more. " +
		"On average 11% of the packets are lost, and answers take 109 ms instead of 17 ms. " +
		"probe-a reaches crm of the company, login of the company and shop of the company without trouble. " +
		"Look at the line, the router and the provider of probe-b first."
	if cause.Summary != want {
		t.Errorf("it says\n%s\nwant\n%s", cause.Summary, want)
	}
	if len(cause.Explains) != 6 || len(fits) == 0 {
		t.Errorf("explains %q, fits %v", cause.Explains, fits)
	}
	// Both offices see the calls and pings between them. They are of office B's line, whoever measured.
	if other, _, _ := v.explain(incident.MeasurementOf("ping", "", probeA)); other == nil || other.ID != cause.ID {
		t.Errorf("the ping from probe-a has the cause %+v", other)
	}
	if healthy, _, _ := v.explain(incident.MeasurementOf("no such test", "", probeA)); healthy != nil {
		t.Errorf("a measurement that nobody made has the cause %+v", healthy)
	}
}

func TestTheOtherCausesInWords(t *testing.T) {
	lookup := func(host string) string { return "dial tcp: lookup " + host + " on 10.20.0.53:53: i/o timeout" }
	cases := []struct {
		name           string
		spoil          func(test, agent string, round *ResultView)
		ask            string
		title, summary string
	}{
		{"only the way between the offices",
			func(test, _ string, round *ResultView) {
				if test == "ping" || test == "call" {
					round.Metrics["loss.ratio"] = 0.2
				}
			}, incident.MeasurementOf("call", "", probeA),
			"Connection trouble between probe-a and probe-b",
			"Both tests between them are in trouble: call of the company and ping of the company. On average 20% of the packets are lost. " +
				"Everything else that the two measure is fine. Look at what connects the two places first: a tunnel, a leased line or the providers on the way."},
		{"the name server is gone",
			func(test, _ string, round *ResultView) {
				if test == "shop" || test == "login" || test == "crm" {
					fails(round, lookup(test+".example"))
				}
			}, incident.MeasurementOf("crm", "", probeA),
			"Names cannot be looked up",
			"probe-a and probe-b got no address for crm of the company, login of the company and shop of the company. Look at the name server that is asked there first."},
		{"one office asks the wrong name server",
			func(test, agent string, round *ResultView) {
				if agent == probeB && test != "ping" {
					fails(round, lookup(test+".example"))
				}
			}, incident.MeasurementOf("crm", "", probeB),
			"Names cannot be looked up at probe-b",
			"probe-b got no address for crm of the company, login of the company and shop of the company. Look at the name server that is asked there first."},
		{"the data center is cut off",
			func(test, _ string, round *ResultView) {
				if test == "shop" || test == "login" {
					fails(round, "dial tcp 10.20.0.20:80: i/o timeout")
				}
			}, incident.MeasurementOf("shop", "", probeA),
			"Nothing answers in 10.20.0.0/24",
			"login of the company and shop of the company do not answer probe-a and probe-b, and all of it is in the network 10.20.0.0/24. " +
				"Look at that network and at the way into it first."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cause, _, _ := newOffices(c.spoil).view().explain(c.ask)
			if cause == nil || cause.Title != c.title || cause.Summary != c.summary {
				t.Errorf("got %+v\nwant %s\n%s", cause, c.title, c.summary)
			}
		})
	}
}

// An office that is cut off altogether: its agent is silent, and nobody reaches it.
func TestAnOfficeThatIsCutOff(t *testing.T) {
	o := newOffices(func(test, _ string, round *ResultView) {
		if test == "ping" || test == "call" {
			fails(round, "nothing came back from 10.22.0.10 (5 packets sent)")
		}
	})
	gone := o.now.Add(-7 * time.Minute)
	for i := range o.agents {
		if o.agents[i].ID == probeB {
			o.agents[i].Status, o.agents[i].LastSeenAt = "offline", &gone
		}
	}
	o.rounds = slices.DeleteFunc(o.rounds, func(round ResultView) bool { // nothing new came from there
		return round.AgentID == probeB && round.ObservedAt.After(o.now.Add(-20*time.Minute))
	})
	cause, _, _ := o.view().explain(incident.MeasurementOf("", serverItself, probeB))
	if cause == nil || cause.Title != "Connection trouble at probe-b" ||
		!strings.HasPrefix(cause.Summary, "Both tests from or to probe-b are in trouble: call of the company and ping of the company. probe-b itself does not report any more.") {
		t.Errorf("cause %+v", cause)
	}
}

// What stands for itself keeps its own incident: a page that is down for everybody, an error that the
// server itself gives, a laptop that sleeps, and rounds from before.
func TestWhatHasNoCommonCause(t *testing.T) {
	quiet := func(string, string, *ResultView) {}
	down := newOffices(func(test, _ string, round *ResultView) {
		if test == "crm" {
			fails(round, "dial tcp 203.0.113.10:80: i/o timeout")
		}
	})
	if cause, _, _ := down.view().explain(incident.MeasurementOf("crm", "", probeB)); cause != nil {
		t.Errorf("a page that is down for everybody has the cause %+v", cause)
	}
	errors := newOffices(func(test, _ string, round *ResultView) {
		if test == "shop" || test == "login" {
			round.Success, round.Error = false, "unexpected HTTP status 503 (want 200)"
		}
	})
	if cause, _, _ := errors.view().explain(incident.MeasurementOf("shop", "", probeB)); cause != nil {
		t.Errorf("two services that answer with errors have the cause %+v", cause)
	}
	asleep := newOffices(quiet)
	for _, host := range []string{"https://login.corp.example", "https://mail.corp.example"} {
		asleep.rounds = append(asleep.rounds, ResultView{AgentID: laptop, Type: "endpoint.session", Target: host, Error: "i/o timeout", ObservedAt: asleep.now.Add(-time.Hour)})
	}
	if cause, _, _ := asleep.view().explain(incident.MeasurementOf("", "https://login.corp.example", laptop)); cause != nil {
		t.Errorf("what a laptop saw an hour ago has the cause %+v", cause)
	}
	for i, round := range asleep.rounds {
		if round.AgentID == laptop {
			asleep.rounds[i].ObservedAt = asleep.now.Add(-time.Minute)
		}
	}
	cause, _, _ := asleep.view().explain(incident.MeasurementOf("", "https://login.corp.example", laptop))
	if cause == nil || cause.Title != "Connection trouble at Anna laptop" {
		t.Errorf("a laptop that reaches nothing has the cause %+v", cause)
	}
}

// Agents that go silent together point at the server that they report to.
func TestAgentsThatGoSilentTogether(t *testing.T) {
	o := newOffices(func(string, string, *ResultView) {})
	gone := o.now.Add(-6 * time.Minute)
	for i := range o.agents {
		o.agents[i].Status, o.agents[i].LastSeenAt = "offline", &gone
	}
	o.rounds = nil
	cause, _, _ := o.view().explain(incident.MeasurementOf("", serverItself, probeA))
	if cause == nil || cause.Title != "Several agents went silent at once" || !strings.HasPrefix(cause.Summary, "Anna laptop, probe-a and probe-b stopped reporting") {
		t.Errorf("cause %+v", cause)
	}
	// One that was switched off long ago is no news, and one that never connected neither.
	old := o.now.Add(-26 * time.Hour)
	o.agents[0].LastSeenAt, o.agents[1].LastSeenAt = &old, nil
	if v := o.view(); len(v.looks) != 1 {
		t.Errorf("%d signs of life, want 1", len(v.looks))
	}
}

// Twelve minutes after a line was repaired, an incident that was still open said that all of its tests are in
// trouble, and the next sentence that all of them pass (DPR-1348).
func TestATroubleThatIsOverIsToldInThePast(t *testing.T) {
	for now, then := range map[string]string{
		"All 5 tests from or to probe-b are in trouble: call, crm and ping. On average 11% of the packets are lost, and answers take 109 ms instead of 17 ms. probe-a reaches crm without trouble. Look at the line first.": "All 5 tests from or to probe-b were in trouble: call, crm and ping. On average 11% of the packets were lost, and answers took 109 ms instead of 17 ms. probe-a reached crm without trouble. Look at the line first.",
		"The one test between them is in trouble: call. Everything else that the two measure is fine.":                                                                                                                      "The one test between them was in trouble: call. Everything else that the two measured was fine.",
		"2 of 5 tests from or to probe-b are in trouble: call and ping. probe-b itself does not report any more. probe-a and probe-c reach crm without trouble.":                                                            "2 of 5 tests from or to probe-b were in trouble: call and ping. probe-b itself had stopped reporting. probe-a and probe-c reached crm without trouble.",
		"login and shop do not answer probe-a, and all of it is in the network 10.20.0.0/24.":                                                                                                                               "login and shop did not answer probe-a, and all of it is in the network 10.20.0.0/24.",
		"probe-a got no address for crm. Look at the name server that is asked there first.":                                                                                                                                "probe-a got no address for crm. Look at the name server that is asked there first.",
	} {
		if got := inThePast.Replace(now); got != then {
			t.Errorf("got  %s\nwant %s", got, then)
		}
	}
}

// One lock for all tenants was held while the database was read. A tenant whose store hangs held up the
// incidents and the alerts of everybody (DPR-1355).
func TestATenantWithASlowStoreHoldsUpNobodyElse(t *testing.T) {
	o := newOffices(func(string, string, *ResultView) {})
	hangs, reads := make(chan struct{}), 0
	f := NewCauseFinder(nil, o.results("quick"), slog.New(slog.DiscardHandler))
	f.read = func(ctx context.Context, tenant string) ([]store.Test, []store.Agent, error) {
		if tenant == "slow" {
			reads++
			close(hangs)
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		return o.tests, o.agents, nil
	}
	ended := make(chan error, 1)
	go func() {
		_, err := f.view(t.Context(), "slow")
		ended <- err
	}()
	<-hangs
	if view, err := f.view(t.Context(), "quick"); err != nil || view == nil {
		t.Fatalf("the other tenant gets %v, %v", view, err)
	}
	select {
	case err := <-ended:
		t.Fatalf("the slow store answered (%v), so this test proves nothing", err)
	default:
	}
	if err := <-ended; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the slow store ends with %v, want its deadline", err)
	}
	if _, err := f.view(t.Context(), "slow"); !errors.Is(err, errCauseNotRead) || reads != 1 {
		t.Fatalf("the next alert waited for the same store again: %v after %d reads", err, reads)
	}
}

// The name server of the company falls silent. Its pages cannot be looked up, and the test that asks it for a name gets
// no answer. That was three incidents, and none of them named it (DPR-1402).
func TestASilentNameServerIsOneCause(t *testing.T) {
	o := newOffices(func(test, _ string, round *ResultView) {
		if round.Type == "http" {
			fails(round, `dial tcp: lookup `+test+`.corp.example: i/o timeout`)
		}
	})
	o.tests = append(o.tests, store.Test{ID: "names", Name: "Company names", Type: "dns", Target: "shop.corp.example", Enabled: true, IntervalSeconds: 240})
	for _, agent := range []string{probeA, probeB} {
		for i := 60; i > 0; i -= 4 {
			round := ResultView{AgentID: agent, Type: "dns", Target: "shop.corp.example", Success: true, Metrics: map[string]float64{"dns.query.ms": 2},
				Attributes: map[string]string{"probectl.test.id": "names", "probectl.test.interval_seconds": "240"}, ObservedAt: o.now.Add(-time.Duration(i) * time.Minute)}
			if i <= 12 {
				fails(&round, "read udp 10.21.0.10:37393->10.20.0.53:53: i/o timeout")
			}
			o.rounds = append(o.rounds, round)
		}
	}
	v := o.view()
	for i, look := range v.looks {
		if look.Peer != "" || look.Host == serverItself {
			continue // the offices reach each other, and the server
		}
		cause := v.found.Best[i]
		if cause == nil || cause.ID.Kind != incident.CauseNames || cause.ID.Of != "" {
			t.Errorf("%s has the cause %+v, want the name service of everybody", v.measurements[i], cause)
			continue
		}
		if said := v.inWords(cause); said.Title != "Names cannot be looked up" || !strings.Contains(said.Summary, "Company names") ||
			!strings.Contains(said.Summary, "Look at the name server") {
			t.Errorf("it is called %q: %s", said.Title, said.Summary)
		}
	}
}
