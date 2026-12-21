// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/threat"
)

func TestDiscoverableDNSNameRefusesSpecialUseAndPlaceholderNames(t *testing.T) {
	for name, want := range map[string]bool{
		"redbank.example":      true,
		"payments-red.example": true,
		"intranet.corp":        true,
		"example.co.uk":        true,
		"in-addr.arpa":         false,
		"10.in-addr.arpa":      false,
		"home.arpa":            false,
		"printer.local":        false,
		"localhost":            false,
		"app.localhost":        false,
		"bad.invalid":          false,
		"hidden.onion":         false,
		"{id}.com":             false,
		"{id}.internal":        false,
		"wpad":                 false,
		"Redbank.example":      false,
		"":                     false,
	} {
		if got := discoverableDNSName(name); got != want {
			t.Errorf("discoverableDNSName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestResolverNameCountsKeepOnlyDiscoverableNamesPerMinute(t *testing.T) {
	minute := time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC)
	at := func(sec int) time.Time { return minute.Add(time.Duration(sec) * time.Second) }
	got, counts := resolverNameCounts([]threat.DNSObservation{
		{Source: "10.0.0.1", QName: "redbank.example", At: at(5)},
		{Source: "10.0.0.2", QName: "redbank.example", At: at(40)},
		{Source: "10.0.0.2", QName: "payments-red.example", At: at(12)},
		{Source: "10.0.0.3", QName: "10.in-addr.arpa", At: at(1)},
		{Source: "10.0.0.3", QName: "{id}.com", At: at(2)},
	})
	if !got.Equal(minute) || len(counts) != 2 {
		t.Fatalf("minute %v counts %+v", got, counts)
	}
	if counts[0].Domain != "payments-red.example" || counts[0].Lookups != 1 || !counts[0].LastSeen.Equal(at(12)) ||
		counts[1].Domain != "redbank.example" || counts[1].Lookups != 2 || !counts[1].LastSeen.Equal(at(40)) {
		t.Fatalf("counts = %+v", counts)
	}
	if _, none := resolverNameCounts([]threat.DNSObservation{{QName: "home.arpa", At: at(3)}}); len(none) != 0 {
		t.Fatalf("a minute of special-use names counted %+v", none)
	}
}

// The detectors judge a minute first; its names are counted only when the
// control plane keeps them, and never without NDR's lookup entry.
func TestResolverLookupSinkJudgesThenCountsOnlyWhenNDRIsOn(t *testing.T) {
	srv := testServer(nil)
	if srv.ResolverLookupSink() != nil {
		t.Fatal("with NDR off the lookup entry must stay nil, so lookups are refused")
	}
	var judged int
	srv.WithResolverLookupSink(func(_ context.Context, _, _ string, lookups []threat.DNSObservation) int {
		judged += len(lookups)
		return 2
	})
	srv.cfg.DNSTapNameDays = 7 // no pool: nothing to count into, and nothing fails
	sink := srv.ResolverLookupSink()
	signals := sink(context.Background(), "00000000-0000-0000-0000-000000000001", "lab-resolver",
		[]threat.DNSObservation{{QName: "redbank.example", At: time.Now()}})
	if signals != 2 || judged != 1 {
		t.Fatalf("signals %d judged %d, want the detectors' 2 for 1 lookup", signals, judged)
	}
}
