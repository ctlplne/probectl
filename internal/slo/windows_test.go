// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

func TestBurnLadderParsesAndRefusesWhatItCannotUse(t *testing.T) {
	ladder, err := ParseBurnWindows("")
	if err != nil || len(ladder.windows) != 3 || ladder.windows[0].burn != 14.4 {
		t.Fatalf("the default ladder = %+v %v", ladder, err)
	}
	ladder, err = ParseBurnWindows(" page:2h/10m@10:critical , ticket:1d/2h@2:warning ")
	if err != nil || len(ladder.windows) != 2 {
		t.Fatalf("ladder = %+v %v", ladder, err)
	}
	page := ladder.windows[0]
	if page.name != "page" || page.long != 2*time.Hour || page.short != 10*time.Minute || page.burn != 10 || page.severity != incident.SeverityCritical {
		t.Fatalf("page window = %+v", page)
	}
	for _, bad := range []string{
		"page",                          // no windows
		"page:2h@10:critical",           // no short window
		"page:10m/2h@10:critical",       // short longer than long
		"page:2h/10m@0:critical",        // no burn
		"page:2h/10m@10:loud",           // unknown severity
		"Page:2h/10m@10:critical",       // not a lowercase name
		"a:2h/1h@1:info,a:3h/1h@1:info", // a name twice
		"a:2h/1h@1:info,b:2h/1h@1:info,c:2h/1h@1:info,d:2h/1h@1:info,e:2h/1h@1:info,f:2h/1h@1:info,g:2h/1h@1:info", // too many
	} {
		if _, err := ParseBurnWindows(bad); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func TestAConfiguredWindowAlertsWithItsOwnThresholdAndSeverity(t *testing.T) {
	ladder, err := ParseBurnWindows("strict:1h/5m@2:warning")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine([]SLO{parsed(t)}).WithBurnWindows(ladder).WithClock(func() time.Time { return sloT })
	var signals []incident.Signal
	for i := range 60 {
		// 5% failures burn the 1% budget at 5x: above 2, below the default 14.4.
		signals = append(signals, eng.ObserveResult("t1", "http", "checkout.acme.example", "", i%20 != 0,
			sloT.Add(-time.Duration(60-i)*time.Second))...)
	}
	if len(signals) != 1 || signals[0].Severity != incident.SeverityWarning || signals[0].Attributes["slo.window"] != "strict" {
		t.Fatalf("signals = %+v, want one warning from the strict window", signals)
	}
	statuses := eng.Statuses("t1")
	if len(statuses[0].BurnRates) != 1 || statuses[0].BurnRates[0].Window != "strict" || !statuses[0].BurnRates[0].Firing {
		t.Fatalf("burn rates = %+v", statuses[0].BurnRates)
	}
}

// sloWithLadder is the checkout SLO renamed, at objective 0.9, with an
// optional burn-windows annotation.
func sloWithLadder(t *testing.T, name, ladder string) SLO {
	t.Helper()
	doc := strings.Replace(checkoutSLO, "name: checkout-availability", "name: "+name, 1)
	doc = strings.Replace(doc, "target: 0.99", "target: 0.9", 1)
	if ladder != "" {
		doc = strings.Replace(doc, "  labels:\n", "  annotations:\n    probectl.io/burn-windows: \""+ladder+"\"\n  labels:\n", 1)
	}
	s, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAnSLOCanCarryItsOwnBurnLadder (FX-48, F42): an SLO whose document
// names its own ladder is judged by it; a sibling on the same results keeps
// the deployment's. Both report the windows they are judged by.
func TestAnSLOCanCarryItsOwnBurnLadder(t *testing.T) {
	own := sloWithLadder(t, "checkout-early", "early:1h/5m@0.4:warning")
	sibling := sloWithLadder(t, "checkout-default", "")
	eng := NewEngine([]SLO{own, sibling}).WithClock(func() time.Time { return sloT })
	var signals []incident.Signal
	for i := range 60 {
		// 5% failures burn a 10% budget at 0.5x: over 0.4, under the default ladder's lowest, 1.
		signals = append(signals, eng.ObserveResult("t1", "http", "checkout.acme.example", "", i%20 != 0,
			sloT.Add(-time.Duration(60-i)*time.Second))...)
	}
	if len(signals) != 1 || signals[0].Attributes["slo.name"] != "checkout-early" || signals[0].Attributes["slo.window"] != "early" ||
		signals[0].Severity != incident.SeverityWarning {
		t.Fatalf("signals = %+v, want one warning from checkout-early's own window", signals)
	}
	for _, status := range eng.Statuses("t1") {
		var names []string
		for _, rate := range status.BurnRates {
			names = append(names, rate.Window)
		}
		want := "fast,medium,slow"
		if status.Name == "checkout-early" {
			want = "early"
		}
		if strings.Join(names, ",") != want {
			t.Fatalf("%s reports windows %v, want %s", status.Name, names, want)
		}
	}
	exported, err := own.Export()
	if err != nil || !strings.Contains(string(exported), "probectl.io/burn-windows") {
		t.Fatalf("the export lost the ladder: %s %v", exported, err)
	}
}

func TestABadBurnLadderAnnotationIsRefusedWithItsPath(t *testing.T) {
	doc := strings.Replace(checkoutSLO, "  labels:\n", "  annotations:\n    probectl.io/burn-windows: \"page:5m/1h@2:critical\"\n  labels:\n", 1)
	if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "metadata.annotations[probectl.io/burn-windows]") {
		t.Fatalf("err = %v", err)
	}
}

func TestChangingAnSLOsLadderResetsItsFiringState(t *testing.T) {
	before := sloWithLadder(t, "checkout-early", "early:1h/5m@0.4:warning")
	after := sloWithLadder(t, "checkout-early", "early:1h/5m@0.8:warning")
	if !before.sameDefinition(before) || before.sameDefinition(after) || !before.sameSelector(after) {
		t.Fatal("a ladder change must count as a new definition over the same results")
	}
}
