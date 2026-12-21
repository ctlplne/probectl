// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/threat"
)

// resolverLookup is what a resolver's listener sends for raw: the registered
// domain and the features computed from the raw name on the resolver host.
func resolverLookup(client, raw string, at time.Time, key []byte) threat.DNSObservation {
	f, _ := l7redact.ComputeDNSFeatures(raw, key)
	domain, _ := l7redact.DNSName(raw, true)
	return threat.DNSObservation{Source: client, QName: domain, At: at, Features: &threat.DNSFeatures{
		FirstLabelEntropy: f.FirstLabelEntropy, FirstLabelLength: f.FirstLabelLength, QNameBytes: f.QNameBytes,
		NameToken: string(f.NameToken), SubdomainToken: string(f.SubdomainToken)}}
}

// FX-48 (F37): a bound resolver's lookups reach the DGA and exfiltration
// detectors of the tenant whose resolver it is, each detection naming the
// resolver; the detections quote only registered domains, and a sibling
// tenant's ordinary lookups raise nothing.
func TestResolverLookupsRaiseDNSDetectionsInTheirTenant(t *testing.T) {
	detections := threat.NewDetectionStore(0)
	incidents := incident.NewMemoryStore()
	correlator := incident.NewCorrelator(incidents, time.Hour, intelTestLog())
	cs := NewNDRConsumer(nil, ndrEngine(t, nil), correlator, intelTestLog()).withDetections(detections)
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	key := l7redact.NewDNSKey()
	var infected, ordinary []threat.DNSObservation
	var raws []string
	for i := range 40 {
		dga := fmt.Sprintf("xq%dk7vz0my%dwt3hjb%dfp8c.rendezvous.example", i*7+13, i*31+5, i*17+3)
		tunnel := fmt.Sprintf("%s.%s.exfil.example.net", strings.Repeat(fmt.Sprintf("a%04x", i*977), 8), strings.Repeat("b", 50))
		raws = append(raws, dga, tunnel)
		when := at.Add(time.Duration(i) * time.Second)
		infected = append(infected, resolverLookup("10.9.8.7", dga, when, key), resolverLookup("10.9.8.7", tunnel, when, key))
		ordinary = append(ordinary, resolverLookup("10.1.1.1", fmt.Sprintf("www.site%d.example.org", i%5), when, key))
	}
	if raised := cs.ObserveResolverLookups(context.Background(), "t1", "lab-resolver", infected); raised < 2 {
		t.Fatalf("infected client raised %d signals", raised)
	}
	if raised := cs.ObserveResolverLookups(context.Background(), "t2", "sibling-resolver", ordinary); raised != 0 {
		t.Fatalf("ordinary lookups raised %d signals", raised)
	}
	if got := cs.ObserveResolverLookups(context.Background(), "", "lab-resolver", infected); got != 0 {
		t.Fatal("an unscoped minute was judged")
	}
	kinds := map[string]threat.Detection{}
	for _, d := range detections.List("t1") {
		kinds[d.Kind] = d
		for _, r := range raws {
			if strings.Contains(fmt.Sprint(d), r) || strings.Contains(fmt.Sprint(d), strings.SplitN(r, ".", 2)[0]) {
				t.Fatalf("a detection quotes a raw name: %+v", d)
			}
		}
	}
	dga, exfil := kinds["ndr.dns_dga"], kinds["ndr.dns_exfil"]
	if dga.Entity != "10.9.8.7" || exfil.Entity != "10.9.8.7" || dga.IncidentID == "" || exfil.IncidentID == "" {
		t.Fatalf("detections = %+v", kinds)
	}
	open, err := incidents.OpenIncidents(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	evidence := map[string]map[string]string{}
	for _, inc := range open {
		for _, sig := range inc.Signals {
			evidence[sig.Kind] = sig.Attributes
		}
	}
	for _, kind := range []string{"ndr.dns_dga", "ndr.dns_exfil"} {
		if evidence[kind]["dns.resolver.source_ref"] != "lab-resolver" {
			t.Fatalf("%s does not name its resolver: %v", kind, evidence[kind])
		}
	}
	if evidence["ndr.dns_exfil"]["dns.domain"] != "example.net" || evidence["ndr.dns_dga"]["dns.example"] != "rendezvous.example" {
		t.Fatalf("evidence = %v", evidence)
	}
	if len(detections.List("t2")) != 0 {
		t.Fatalf("the sibling tenant has detections: %+v", detections.List("t2"))
	}
	if sibling, _ := incidents.OpenIncidents(context.Background(), "t2"); len(sibling) != 0 {
		t.Fatalf("the sibling tenant has incidents: %+v", sibling)
	}
}
