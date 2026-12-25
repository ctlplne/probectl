// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"math"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
)

// The default rules judge what this writes. A call that is hard to follow and a line that loses one
// packet in nine used to pass every test, and nobody was told (DPR-1332).
func TestTheQualityOfConnectionsIsWritten(t *testing.T) {
	o := newOffices(func(test, _ string, round *ResultView) {
		if test == "call" {
			round.Metrics["rtt.avg.ms"], round.Metrics["loss.ratio"], round.Metrics["voice.mos"] = 119, 0.11, 2.9
		}
	})
	got := map[string]float64{}
	for _, s := range qualitySeries("t", o.results("t").measurements("t"), o.now) {
		if s.Labels["tenant_id"] != "t" || s.Labels["agent_id"] == "" || s.Labels["test_id"] == "" || s.Labels["server_address"] == "" || s.TimeMillis != o.now.UnixMilli() {
			t.Fatalf("a series without its labels: %+v", s)
		}
		got[s.Metric+" "+s.Labels["test_id"]+" "+s.Labels["agent_id"]] = s.Value
	}
	near := func(metric, test, agent string, want float64) {
		t.Helper()
		value, written := got[metric+" "+test+" "+agent]
		if !written || math.Abs(value-want) > 0.011 {
			t.Errorf("%s of %s is %v (written: %t), want %v", metric, test, value, written, want)
		}
	}
	near(alert.RecentMOSMetric, "call", probeA, 2.9)
	near(alert.AddedDelayMetric, "call", probeA, 98)
	near(alert.RecentLossMetric, "call", probeA, 0.066) // three of the last five rounds
	near(alert.RecentLossMetric, "ping", probeB, 0)
	near(alert.AddedDelayMetric, "ping", probeB, 0)
	near(alert.AddedDelayMetric, "shop", probeB, 0)
	for _, nothing := range []string{alert.RecentMOSMetric + " ping " + probeB, alert.RecentLossMetric + " shop " + probeA} {
		if value, written := got[nothing]; written {
			t.Errorf("%s is %v, and nobody measured it", nothing, value)
		}
	}
}

// Two rounds are too few to judge a line by, a test that no longer runs says nothing, and one that
// fails has no time.
func TestNothingIsWrittenWithoutEnoughRounds(t *testing.T) {
	o := newOffices(func(test, _ string, round *ResultView) {
		if test == "shop" {
			fails(round, "i/o timeout")
		}
	})
	young := newOffices(func(string, string, *ResultView) {})
	young.rounds = young.rounds[:0]
	for _, round := range o.rounds {
		if round.Attributes["probectl.test.id"] == "ping" && o.now.Sub(round.ObservedAt) < 9*time.Minute {
			young.rounds = append(young.rounds, round)
		}
	}
	if written := qualitySeries("t", young.results("t").measurements("t"), o.now); len(written) != 0 {
		t.Errorf("after two rounds it writes %+v", written)
	}
	if written := qualitySeries("t", o.results("t").measurements("t"), o.now.Add(3*time.Hour)); len(written) != 0 {
		t.Errorf("three hours after the last round it writes %d series", len(written))
	}
	for _, s := range qualitySeries("t", o.results("t").measurements("t"), o.now) {
		if s.Labels["test_id"] == "shop" {
			t.Errorf("a page that fails has %s = %v", s.Metric, s.Value)
		}
	}
}

// Eight minutes after a line was repaired, the page still said that it loses packets, because the share is that of
// ten minutes. Somebody on call wants to know whether it is over (DPR-1347).
func TestALineThatIsWellAgainIsNotBlamedForBefore(t *testing.T) {
	// rounds, newest first: well ones without loss, then twenty with one packet in eight lost.
	rounds := func(well int, packets float64) []ResultView {
		var out []ResultView
		for i := range well + 20 {
			loss := 0.0
			if i >= well {
				loss = 0.12
			}
			out = append(out, ResultView{Success: true, Metrics: map[string]float64{"loss.ratio": loss, "packets.sent": packets}})
		}
		return out
	}
	for name, tc := range map[string]struct {
		rounds []ResultView
		lost   bool
	}{
		"while it loses":                          {rounds(0, 5), true},
		"thirty packets in a row can be luck":     {rounds(6, 5), true},
		"thirty-five hardly":                      {rounds(7, 5), false},
		"one good call of 150 packets is no luck": {rounds(1, 150), false},
		"nobody knows how many packets":           {rounds(9, 0), true},
		"after an outage, the first good round":   {append(rounds(1, 5)[:1], ResultView{Metrics: map[string]float64{"loss.ratio": 1}}), false},
		"it never lost any":                       {rounds(3, 5)[:3], false},
	} {
		if loss := lossOf(tc.rounds); loss == nil || (*loss > 0) != tc.lost {
			t.Errorf("%s: %v, want loss %t", name, loss, tc.lost)
		}
	}
	if loss := lossOf([]ResultView{{Success: true}}); loss != nil {
		t.Errorf("a test that counts no packets has the loss %v", *loss)
	}
}
