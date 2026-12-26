// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/topology"
)

func mustRules(t *testing.T) []DetectionRule {
	t.Helper()
	rules, err := LoadRules("")
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func testEngine(t *testing.T, intel IntelSource, topo NeighborSource) *Engine {
	t.Helper()
	return NewEngine(mustRules(t), intel, topo)
}

var t0 = time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)

// --- DGA ---

// dgaNames simulates a malware DGA: long, high-entropy, base32-flavored
// labels (the sprint's "DGA set" fixture).
func dgaNames(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("xq%dk7vz0my%dwt3hjb%dfp8c.evil-rendezvous.example", i*7+13, i*31+5, i*17+3))
	}
	return out
}

func TestDGADetection(t *testing.T) {
	e := testEngine(t, nil, nil)
	var fired []incident.Signal
	for i, name := range dgaNames(25) {
		fired = append(fired, e.ObserveDNS("t1", DNSObservation{
			Source: "10.0.0.7", QName: name, At: t0.Add(time.Duration(i) * time.Second)})...)
	}
	var dga []incident.Signal
	for _, s := range fired {
		if s.Kind == "ndr.dns_dga" {
			dga = append(dga, s)
		}
	}
	if len(dga) != 1 {
		t.Fatalf("want exactly 1 DGA detection (suppression after the first), got %d (%+v)", len(dga), fired)
	}
	s := dga[0]
	if s.TenantID != "t1" || s.Target != "10.0.0.7" || s.Plane != "threat" {
		t.Fatalf("signal = %+v", s)
	}
	conf, _ := strconv.Atoi(s.Attributes["detector.confidence"])
	if conf < 50 {
		t.Fatalf("confidence = %d, want >= base", conf)
	}
	if s.Attributes["detector.rule"] != "ndr-dns-dga-default" || s.Attributes["dns.example"] == "" {
		t.Fatalf("evidence attrs = %+v", s.Attributes)
	}
}

func TestDGANormalNamesDoNotFire(t *testing.T) {
	e := testEngine(t, nil, nil)
	normal := []string{"www.example.com", "mail.example.com", "api.acme.example", "cdn.assets.example",
		"login.corp.example", "docs.example.com", "shop.example.com", "blog.example.com"}
	var fired []incident.Signal
	for i := 0; i < 30; i++ {
		fired = append(fired, e.ObserveDNS("t1", DNSObservation{
			Source: "10.0.0.7", QName: normal[i%len(normal)], At: t0.Add(time.Duration(i) * time.Second)})...)
	}
	for _, s := range fired {
		if s.Kind == "ndr.dns_dga" {
			t.Fatalf("normal lookups raised DGA: %+v", s)
		}
	}
}

// --- DNS exfil ---

func TestDNSExfilDetection(t *testing.T) {
	e := testEngine(t, nil, nil)
	var fired []incident.Signal
	// 40 unique long subdomains under one domain — encoded payload chunks
	// (~135 qname bytes each; 40 × 135 ≫ the 4096-byte threshold).
	for i := 0; i < 40; i++ {
		q := fmt.Sprintf("%0120d.tunnel.example", i) // 120-byte payload label
		fired = append(fired, e.ObserveDNS("t1", DNSObservation{
			Source: "10.0.0.9", QName: q, At: t0.Add(time.Duration(i) * time.Second)})...)
	}
	var hits []incident.Signal
	for _, s := range fired {
		if s.Kind == "ndr.dns_exfil" {
			hits = append(hits, s)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("want 1 exfil detection, got %d", len(hits))
	}
	if hits[0].Severity != incident.Severity("critical") {
		t.Fatalf("severity = %s", hits[0].Severity)
	}
	if hits[0].Attributes["dns.domain"] != "tunnel.example" {
		t.Fatalf("attrs = %+v", hits[0].Attributes)
	}
	// Tenant isolation: the same behavior in another tenant starts cold.
	if got := e.ObserveDNS("t2", DNSObservation{Source: "10.0.0.9",
		QName: "0001.tunnel.example", At: t0}); len(got) != 0 {
		t.Fatalf("cross-tenant state leak: %+v", got)
	}
}

// The exfil detector groups by the same registered domain the agent keys its
// subdomain tokens on (l7redact.RegisteredDomain: ICANN eTLD+1). The naive
// last-two-labels rule grouped every .co.uk domain into "co.uk": two quiet
// domains summed into one false detection, and a real one was reported
// against the public suffix.
func TestDNSExfilGroupsByTheICANNRegisteredDomain(t *testing.T) {
	exfil := func(e *Engine, names ...string) []incident.Signal {
		var hits []incident.Signal
		for i := 0; i < 40; i++ {
			q := fmt.Sprintf("%0120d.%s", i, names[i%len(names)])
			for _, s := range e.ObserveDNS("t1", DNSObservation{Source: "10.0.0.9", QName: q, At: t0.Add(time.Duration(i) * time.Second)}) {
				if s.Kind == "ndr.dns_exfil" {
					hits = append(hits, s)
				}
			}
		}
		return hits
	}
	if hits := exfil(testEngine(t, nil, nil), "tunnel.example.co.uk"); len(hits) != 1 || hits[0].Attributes["dns.domain"] != "example.co.uk" {
		t.Fatalf("exfil under a multi-label suffix = %+v, want one detection against example.co.uk", hits)
	}
	if hits := exfil(testEngine(t, nil, nil), "a.quiet-one.co.uk", "b.quiet-two.co.uk"); len(hits) != 0 {
		t.Fatalf("two domains under co.uk were summed into one detection: %+v", hits[0].Attributes)
	}
}

// --- beaconing ---

// Two routers keep their BGP session alive once a minute. The calls to port 179 were known as such, and the
// answers, from port 179 to any port, were reported as a callback.
func TestAnswersOfAPeriodicServiceAreNoBeacon(t *testing.T) {
	listed := opendata.NewIOCStore()
	listed.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "203.0.113.66",
		Source: "feodo_tracker", Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"}})
	for _, c := range []struct {
		name    string
		dst     string
		srcPort uint16
		fires   bool
	}{
		{"a BGP neighbor's answers", "203.0.113.2", 179, false},
		{"the same from another port", "203.0.113.2", 8443, true},
		{"the source port is not known", "203.0.113.2", 0, true},
		{"BGP's port, but the destination is on a threat list", "203.0.113.66", 179, true},
	} {
		engine := testEngine(t, listed, nil)
		fired := false
		for i := range 12 {
			fired = len(engine.ObserveFlow("t1", FlowObservation{Src: "203.0.113.1", SrcPort: c.srcPort, Dst: c.dst, DstPort: 55490,
				Bytes: 71, At: t0.Add(time.Duration(i) * time.Minute)})) > 0 || fired
		}
		if fired != c.fires {
			t.Errorf("%s: reported %v, want %v", c.name, fired, c.fires)
		}
	}
}

// A router's session to the product's own listener stays open for weeks, and flow records tell of it once a minute. It was
// reported as a callback (DPR-1394), as every long connection was: a login, a database, a tunnel.
func TestAConnectionThatStaysOpenIsNoBeacon(t *testing.T) {
	listed := opendata.NewIOCStore()
	listed.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "203.0.113.66",
		Source: "feodo_tracker", Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"}})
	same := func(int) uint16 { return 50123 }
	for _, c := range []struct {
		name, dst, transport string
		srcPort              func(call int) uint16
		fires                bool
	}{
		{"one TCP connection", "203.0.113.9", "tcp", same, false},
		{"two that stay open side by side", "203.0.113.9", "tcp", func(i int) uint16 { return 50123 + uint16(i%2) }, false},
		{"a new TCP connection each time", "203.0.113.9", "tcp", func(i int) uint16 { return 50123 + uint16(i) }, true},
		{"UDP knows no connections, and a callback may keep its port", "203.0.113.9", "udp", same, true},
		{"the transport is not known", "203.0.113.9", "", same, true},
		{"the source port is not known", "203.0.113.9", "tcp", func(int) uint16 { return 0 }, true},
		{"one TCP connection to a destination on a threat list", "203.0.113.66", "tcp", same, true},
	} {
		engine, fired := testEngine(t, listed, nil), false
		for i := range 40 {
			for _, s := range engine.ObserveFlow("t1", FlowObservation{Src: "10.20.0.1", SrcPort: c.srcPort(i), Dst: c.dst, DstPort: 1179, Transport: c.transport,
				Bytes: 71, At: t0.Add(time.Duration(i) * time.Minute)}) {
				fired = fired || s.Kind == "ndr.beaconing"
			}
		}
		if fired != c.fires {
			t.Errorf("%s: reported %v, want %v", c.name, fired, c.fires)
		}
	}
}

func TestBeaconingDetectionAndIntelBoost(t *testing.T) {
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "203.0.113.66",
		Source: "feodo_tracker", Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"}})

	plain := testEngine(t, nil, nil)
	boosted := testEngine(t, intel, nil)

	fire := func(e *Engine) []incident.Signal {
		var out []incident.Signal
		for i := 0; i < 12; i++ { // metronome: every 30s exactly
			out = append(out, e.ObserveFlow("t1", FlowObservation{
				Src: "10.0.0.5", Dst: "203.0.113.66", DstPort: 443, Bytes: 512,
				At: t0.Add(time.Duration(i) * 30 * time.Second)})...)
		}
		return out
	}
	confOf := func(sigs []incident.Signal) int {
		for _, s := range sigs {
			if s.Kind == "ndr.beaconing" {
				c, _ := strconv.Atoi(s.Attributes["detector.confidence"])
				return c
			}
		}
		return -1
	}
	plainConf, boostedConf := confOf(fire(plain)), confOf(fire(boosted))
	if plainConf < 0 || boostedConf < 0 {
		t.Fatal("beaconing did not fire")
	}
	if boostedConf <= plainConf {
		t.Fatalf("intel-listed destination must boost confidence: plain=%d boosted=%d", plainConf, boostedConf)
	}
	// The boosted signal carries the intel provenance.
	sigs := fire(testEngine(t, intel, nil))
	for _, s := range sigs {
		if s.Kind == "ndr.beaconing" {
			if s.Attributes["intel.source"] != "feodo_tracker" ||
				s.Attributes["intel.type"] != string(opendata.IOCTypeIP) ||
				s.Attributes["intel.category"] != opendata.CategoryBotnetC2 ||
				s.Attributes["intel.license"] != "abuse.ch CC0" {
				t.Fatalf("missing intel evidence: %+v", s.Attributes)
			}
		}
	}
}

// A second rule of a kind watches beside the first. The two used to share one
// history, so each observation counted twice: the heartbeat looked irregular
// and neither rule fired, while a name flood fired at half its threshold.
func TestTwoRulesOfOneKindKeepTheirOwnCount(t *testing.T) {
	rules := mustRules(t)
	for _, r := range slices.Clone(rules) {
		if r.Kind == KindBeaconing || r.Kind == KindDNSExfil {
			r.ID += "-second"
			rules = append(rules, r)
		}
	}
	engine := NewEngine(rules, nil, nil)
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	fired := map[string]int{}
	count := func(signals []incident.Signal) {
		for _, s := range signals {
			fired[s.Attributes["detector.rule"]]++
		}
	}
	for i := range 12 {
		count(engine.ObserveFlow("t1", FlowObservation{Src: "10.0.0.5", Dst: "203.0.113.9", DstPort: 443, Bytes: 200, At: start.Add(time.Duration(i) * time.Minute)}))
	}
	if fired["ndr-beaconing-default"] != 1 || fired["ndr-beaconing-default-second"] != 1 {
		t.Fatalf("a heartbeat under two rules fired %v, want once each", fired)
	}
	// 20 queries of over 200 bytes each: enough bytes, but short of 30 queries.
	for i := range 20 {
		name := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + fmt.Sprintf(".q%02d.example.com", i)
		count(engine.ObserveDNS("t1", DNSObservation{Source: "10.0.0.5", QName: name, At: start.Add(time.Duration(i) * time.Second)}))
	}
	if n := fired["ndr-dns-exfil-default"] + fired["ndr-dns-exfil-default-second"]; n != 0 {
		t.Fatalf("20 queries passed a threshold of 30 (%d signals)", n)
	}
}

func TestJitteredTrafficDoesNotBeacon(t *testing.T) {
	e := testEngine(t, nil, nil)
	// Human-ish traffic: irregular gaps (5s..50min, wild swings).
	gaps := []time.Duration{5 * time.Second, 3 * time.Minute, 11 * time.Second, 40 * time.Minute,
		90 * time.Second, 7 * time.Second, 25 * time.Minute, 2 * time.Second, 14 * time.Minute,
		33 * time.Second, 48 * time.Minute, 6 * time.Second}
	at := t0
	for _, g := range gaps {
		at = at.Add(g)
		for _, s := range e.ObserveFlow("t1", FlowObservation{
			Src: "10.0.0.5", Dst: "198.51.100.10", DstPort: 443, Bytes: 2048, At: at}) {
			if s.Kind == "ndr.beaconing" {
				t.Fatalf("jittered traffic raised beaconing: %+v", s)
			}
		}
	}
}

// --- egress volume ---

func TestEgressVolumeSpike(t *testing.T) {
	e := testEngine(t, nil, nil)
	var fired []incident.Signal
	// Baseline: ~1 MiB per observation, 15 samples (past cold start).
	for i := 0; i < 15; i++ {
		fired = append(fired, e.ObserveFlow("t1", FlowObservation{
			Src: "10.0.0.8", Dst: "198.51.100.20", DstPort: 443, Bytes: 1 << 20,
			At: t0.Add(time.Duration(i) * time.Minute)})...)
	}
	for _, s := range fired {
		if s.Kind == "ndr.egress_volume" {
			t.Fatalf("baseline raised a spike: %+v", s)
		}
	}
	// The spike: 64 MiB — 64x baseline, over min_bytes.
	spike := e.ObserveFlow("t1", FlowObservation{
		Src: "10.0.0.8", Dst: "198.51.100.20", DstPort: 443, Bytes: 64 << 20,
		At: t0.Add(20 * time.Minute)})
	var hit *incident.Signal
	for i := range spike {
		if spike[i].Kind == "ndr.egress_volume" {
			hit = &spike[i]
		}
	}
	if hit == nil {
		t.Fatal("64x egress spike did not fire")
	}
	if hit.Attributes["egress.ratio"] == "" || hit.Attributes["egress.baseline_bytes"] == "" {
		t.Fatalf("evidence = %+v", hit.Attributes)
	}
}

func TestEgressColdStartNeverFires(t *testing.T) {
	e := testEngine(t, nil, nil)
	// First-ever observation is huge — but with no baseline it must NOT fire.
	for _, s := range e.ObserveFlow("t1", FlowObservation{
		Src: "10.0.0.99", Dst: "198.51.100.20", DstPort: 443, Bytes: 1 << 30, At: t0}) {
		if s.Kind == "ndr.egress_volume" {
			t.Fatalf("cold start fired: %+v", s)
		}
	}
}

// --- egress intel (Tor / bad ASN) ---

func TestTorEgressDetection(t *testing.T) {
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "192.0.2.5",
		Source: "tor_exit", Category: opendata.CategoryTorExit, Confidence: 60, License: "tor bulk list"}})
	e := testEngine(t, intel, nil)

	sigs := e.ObserveFlow("t1", FlowObservation{
		Src: "10.0.0.4", Dst: "192.0.2.5", DstPort: 9001, Bytes: 4096, At: t0})
	var hit *incident.Signal
	for i := range sigs {
		if sigs[i].Kind == "ndr.egress_intel" {
			hit = &sigs[i]
		}
	}
	if hit == nil {
		t.Fatal("Tor egress did not fire")
	}
	if hit.Attributes["intel.category"] != "tor_exit" || hit.Attributes["intel.source"] != "tor_exit" ||
		hit.Attributes["intel.type"] != string(opendata.IOCTypeIP) || hit.Attributes["intel.license"] != "tor bulk list" {
		t.Fatalf("attrs = %+v", hit.Attributes)
	}
	if hit.Severity != incident.Severity("critical") {
		t.Fatalf("severity = %s", hit.Severity)
	}
}

func TestNDRIntelSignalsCarryLicenseAndType(t *testing.T) {
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{
		{Type: opendata.IOCTypeIP, Value: "203.0.113.66", Source: "feodo_tracker",
			Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"},
		{Type: opendata.IOCTypeIP, Value: "192.0.2.5", Source: "tor_exit",
			Category: opendata.CategoryTorExit, Confidence: 60, License: "tor bulk list"},
	})
	requireIntel := func(t *testing.T, attrs map[string]string, source, category, license string) {
		t.Helper()
		if attrs["intel.source"] != source ||
			attrs["intel.type"] != string(opendata.IOCTypeIP) ||
			attrs["intel.category"] != category ||
			attrs["intel.license"] != license {
			t.Fatalf("intel attrs = %+v", attrs)
		}
	}

	egress := testEngine(t, intel, nil)
	var egressHit *incident.Signal
	for _, s := range egress.ObserveFlow("t1", FlowObservation{
		Src: "10.0.0.4", Dst: "192.0.2.5", DstPort: 9001, Bytes: 4096, At: t0,
	}) {
		if s.Kind == "ndr.egress_intel" {
			egressHit = &s
		}
	}
	if egressHit == nil {
		t.Fatal("egress intel did not fire")
	}
	requireIntel(t, egressHit.Attributes, "tor_exit", opendata.CategoryTorExit, "tor bulk list")

	beacon := testEngine(t, intel, nil)
	var beaconHit *incident.Signal
	for i := 0; i < 12; i++ {
		for _, s := range beacon.ObserveFlow("t1", FlowObservation{
			Src: "10.0.0.5", Dst: "203.0.113.66", DstPort: 443, Bytes: 512,
			At: t0.Add(time.Duration(i) * 30 * time.Second),
		}) {
			if s.Kind == "ndr.beaconing" {
				beaconHit = &s
			}
		}
	}
	if beaconHit == nil {
		t.Fatal("beaconing did not fire")
	}
	requireIntel(t, beaconHit.Attributes, "feodo_tracker", opendata.CategoryBotnetC2, "abuse.ch CC0")
}

func TestBadASNEgressViaRuleOverride(t *testing.T) {
	dir := t.TempDir()
	override := `rules:
  - id: ndr-egress-intel-default
    version: 2
    kind: egress_intel
    name: Egress to hostile infrastructure
    severity: critical
    base_confidence: 60
    suppress: 30m
    thresholds: { min_confidence: 50 }
    lists: { bad_asns: ["64496"] }
`
	if err := writeFile(dir+"/override.yaml", override); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(rules, nil, nil)
	sigs := e.ObserveFlow("t1", FlowObservation{
		Src: "10.0.0.4", Dst: "198.51.100.30", DstPort: 443, DstASN: 64496, Bytes: 1024, At: t0})
	var hit *incident.Signal
	for i := range sigs {
		if sigs[i].Kind == "ndr.egress_intel" {
			hit = &sigs[i]
		}
	}
	if hit == nil {
		t.Fatal("bad-ASN egress did not fire")
	}
	if hit.Attributes["egress.asn"] != "64496" || hit.Attributes["detector.rule_version"] != "2" {
		t.Fatalf("attrs = %+v", hit.Attributes)
	}
}

// --- lateral movement ---

type fakeTopo struct{ known []string }

func (f fakeTopo) ForTenant(string) (topology.TenantStore, error) {
	return fakeTenantTopo(f), nil
}

type fakeTenantTopo struct{ known []string }

func (f fakeTenantTopo) ObservePath(topology.PathInput, time.Time)               {}
func (f fakeTenantTopo) ObserveServiceEdge(topology.ServiceEdgeInput, time.Time) {}
func (f fakeTenantTopo) ObserveRouting(topology.RoutingInput, time.Time)         {}
func (f fakeTenantTopo) ObserveDevice(topology.DeviceInput, time.Time)           {}
func (f fakeTenantTopo) ObservePhysicalAdjacency(topology.PhysicalAdjacencyInput, time.Time) {
}
func (f fakeTenantTopo) ReplacePhysicalAdjacencies(topology.PhysicalAdjacencySnapshot, time.Time) {
}
func (f fakeTenantTopo) ReplaceRoutes([]topology.RoutingInput, time.Time) {}
func (f fakeTenantTopo) InterfaceOwners() map[string]string               { return nil }

func (f fakeTenantTopo) IdentityConflicts() topology.IdentityConflictSnapshot {
	return topology.IdentityConflictSnapshot{}
}
func (f fakeTenantTopo) SnapshotAt(at time.Time) topology.Snapshot   { return topology.Snapshot{At: at} }
func (f fakeTenantTopo) Latest() topology.Snapshot                   { return topology.Snapshot{} }
func (f fakeTenantTopo) Neighbors(string, time.Time) []string        { return f.known }
func (f fakeTenantTopo) Traverse(string, string, time.Time) []string { return nil }

func TestLateralFanoutWithTopologyExclusion(t *testing.T) {
	// 11 distinct internal SMB destinations; 2 are KNOWN service neighbors
	// (S30) and must not count: effective fanout 9 < 10 → quiet. A 12th and
	// 13th unknown destination push it to 11 → fires.
	e := testEngine(t, nil, fakeTopo{known: []string{"10.0.1.1", "10.0.1.2"}})
	var fired []incident.Signal
	for i := 1; i <= 13; i++ {
		fired = append(fired, e.ObserveFlow("t1", FlowObservation{
			Src: "10.0.0.66", Dst: fmt.Sprintf("10.0.1.%d", i), DstPort: 445, Bytes: 100,
			At: t0.Add(time.Duration(i) * time.Second)})...)
	}
	var hits []incident.Signal
	for _, s := range fired {
		if s.Kind == "ndr.lateral" {
			hits = append(hits, s)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("want 1 lateral detection, got %d", len(hits))
	}
	if hits[0].Attributes["lateral.excluded"] != "2" {
		t.Fatalf("topology exclusion not applied: %+v", hits[0].Attributes)
	}
	fan, _ := strconv.Atoi(hits[0].Attributes["lateral.fanout"])
	if fan < 10 {
		t.Fatalf("fanout = %d", fan)
	}
}

func TestLateralIgnoresUnwatchedPortsAndEgress(t *testing.T) {
	e := testEngine(t, nil, nil)
	for i := 1; i <= 20; i++ {
		// Port 80 isn't in the watched east-west list; dst 198.x is egress.
		for _, s := range append(
			e.ObserveFlow("t1", FlowObservation{Src: "10.0.0.66", Dst: fmt.Sprintf("10.0.2.%d", i), DstPort: 80, At: t0.Add(time.Duration(i) * time.Second)}),
			e.ObserveFlow("t1", FlowObservation{Src: "10.0.0.66", Dst: fmt.Sprintf("198.51.100.%d", i), DstPort: 445, At: t0.Add(time.Duration(i) * time.Second)})...) {
			if s.Kind == "ndr.lateral" {
				t.Fatalf("unwatched/egress traffic raised lateral: %+v", s)
			}
		}
	}
}

// --- suppression + tunability ---

func TestSuppressionWindowAndReFire(t *testing.T) {
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "192.0.2.5",
		Source: "tor_exit", Category: opendata.CategoryTorExit, Confidence: 60}})
	e := testEngine(t, intel, nil)

	count := func(sigs []incident.Signal) int {
		n := 0
		for _, s := range sigs {
			if s.Kind == "ndr.egress_intel" {
				n++
			}
		}
		return n
	}
	flow := func(at time.Time) []incident.Signal {
		return e.ObserveFlow("t1", FlowObservation{Src: "10.0.0.4", Dst: "192.0.2.5", DstPort: 9001, At: at})
	}
	if count(flow(t0)) != 1 {
		t.Fatal("first observation must fire")
	}
	// Within the 30m suppress window: quiet, however many times it recurs.
	for i := 1; i <= 10; i++ {
		if count(flow(t0.Add(time.Duration(i)*time.Minute))) != 0 {
			t.Fatal("suppression window violated")
		}
	}
	// After the window: it fires again (the behavior persisted).
	if count(flow(t0.Add(31*time.Minute))) != 1 {
		t.Fatal("did not re-fire after the suppression window")
	}
}

func TestDisabledRuleIsSilent(t *testing.T) {
	dir := t.TempDir()
	off := `rules:
  - id: ndr-egress-intel-default
    version: 2
    kind: egress_intel
    name: Egress to hostile infrastructure
    severity: critical
    base_confidence: 60
    suppress: 30m
    enabled: false
`
	if err := writeFile(dir+"/off.yaml", off); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "192.0.2.5",
		Source: "tor_exit", Category: opendata.CategoryTorExit, Confidence: 60}})
	e := NewEngine(rules, intel, nil)
	for _, s := range e.ObserveFlow("t1", FlowObservation{Src: "10.0.0.4", Dst: "192.0.2.5", DstPort: 9001, At: t0}) {
		if s.Kind == "ndr.egress_intel" {
			t.Fatalf("disabled rule fired: %+v", s)
		}
	}
}

// --- detection recognizer + signals-only guarantee ---

func TestNDRSignalBecomesDetection(t *testing.T) {
	e := testEngine(t, nil, nil)
	var sig *incident.Signal
	for i, name := range dgaNames(25) {
		for _, s := range e.ObserveDNS("t1", DNSObservation{Source: "10.0.0.7", QName: name,
			At: t0.Add(time.Duration(i) * time.Second)}) {
			if s.Kind == "ndr.dns_dga" {
				s := s
				sig = &s
			}
		}
	}
	if sig == nil {
		t.Fatal("no DGA signal")
	}
	d, ok := DetectionFromSignal(*sig, "inc-7")
	if !ok {
		t.Fatal("NDR signal not recognized as a detection")
	}
	if d.Source != "ndr-dns-dga-default" || d.Category != "dns_dga" || d.IncidentID != "inc-7" {
		t.Fatalf("detection = %+v", d)
	}
	if d.Confidence < 50 {
		t.Fatalf("confidence = %d", d.Confidence)
	}
}

// The engine emits SIGNALS only: its outputs are incident.Signal values and
// nothing in the package exposes an enforcement/block surface (guardrail 9).
// This is a compile-time property; the test documents the wire contract.
func TestSignalsCarryNoActionFields(t *testing.T) {
	e := testEngine(t, nil, nil)
	sigs := e.ObserveFlow("t1", FlowObservation{Src: "10.0.0.1", Dst: "10.0.0.2", DstPort: 445, At: t0})
	for _, s := range sigs {
		for k := range s.Attributes {
			if strings.HasPrefix(k, "action") || strings.HasPrefix(k, "block") {
				t.Fatalf("signal carries an action-like attribute %q", k)
			}
		}
	}
}

// DPR-072: on the lab the shipped beaconing rule fired on ClickHouse's own
// liveness probe (::1 → ::1:9440 every 5s, jitter 0.2%) — a 64%-confidence
// "C2-heartbeat pattern", an incident and a SIEM event for a pod talking to
// itself. Loopback and same-host flows are not callbacks and never beacon; a
// metronome to ANOTHER host on the same port still does.
func TestSelfTrafficNeverBeacons(t *testing.T) {
	fire := func(e *Engine, src, dst string, port uint16) []incident.Signal {
		var out []incident.Signal
		for i := 0; i < 24; i++ {
			out = append(out, e.ObserveFlow("t1", FlowObservation{
				Src: src, Dst: dst, DstPort: port, Bytes: 128,
				At: t0.Add(time.Duration(i) * 5 * time.Second)})...)
		}
		return out
	}
	beacons := func(sigs []incident.Signal) int {
		n := 0
		for _, s := range sigs {
			if s.Kind == "ndr.beaconing" {
				n++
			}
		}
		return n
	}
	for _, tc := range []struct{ src, dst string }{
		{"::1", "::1"},
		{"127.0.0.1", "127.0.0.1"},
		{"10.244.0.27", "10.244.0.27"},
		{"10.244.0.27", "127.0.0.1"},
		{"clickhouse-0", "clickhouse-0"},
	} {
		if n := beacons(fire(testEngine(t, nil, nil), tc.src, tc.dst, 9440)); n != 0 {
			t.Errorf("%s → %s:9440 raised %d beaconing signal(s); self-traffic is never a callback", tc.src, tc.dst, n)
		}
	}
	if n := beacons(fire(testEngine(t, nil, nil), "10.244.0.27", "10.244.0.9", 9440)); n == 0 {
		t.Fatal("a metronome to another host must still beacon (the detector was not disabled)")
	}
}

// DPR-076: the lab's first beaconing detection after the loopback fix was
// Docker's own gateway (172.23.0.4 → 192.168.65.254:8080 every 15 s) at 89%
// confidence — a keepalive between two private addresses. A metronome to an
// internal destination stays a signal but is labeled and scored down by the
// rule's internal_penalty; the same metronome to an external host is not.
func TestInternalBeaconIsScoredDown(t *testing.T) {
	fire := func(dst string) []incident.Signal {
		e := testEngine(t, nil, nil)
		var out []incident.Signal
		for i := 0; i < 12; i++ {
			out = append(out, e.ObserveFlow("t1", FlowObservation{
				Src: "172.23.0.4", Dst: dst, DstPort: 8080, Bytes: 64,
				At: t0.Add(time.Duration(i) * 15 * time.Second)})...)
		}
		return out
	}
	pick := func(sigs []incident.Signal) (int, string) {
		for _, s := range sigs {
			if s.Kind == "ndr.beaconing" {
				c, _ := strconv.Atoi(s.Attributes["detector.confidence"])
				return c, s.Attributes["beacon.scope"]
			}
		}
		return -1, ""
	}
	extConf, extScope := pick(fire("203.0.113.9"))
	intConf, intScope := pick(fire("192.168.65.254"))
	if extConf < 0 || intConf < 0 {
		t.Fatalf("beaconing did not fire: external=%d internal=%d", extConf, intConf)
	}
	if extScope != "external" || intScope != "internal" {
		t.Errorf("scope evidence: external=%q internal=%q", extScope, intScope)
	}
	if intConf != extConf-30 {
		t.Errorf("internal destination must be scored down by internal_penalty (30): external=%d internal=%d", extConf, intConf)
	}
}

// DPR-075: the read-back surface must show a rule the overlay switched off as
// enabled:false, not drop it — evaluation still ignores it.
func TestAllRulesKeepsDisabledRulesForReadBack(t *testing.T) {
	off := false
	rules := []DetectionRule{
		{ID: "ndr-dns-dga-default", Version: 2, Kind: KindDNSDGA, Name: "DGA (off)", Severity: "warning", BaseConfidence: 50, Enabled: &off},
		{ID: "ndr-beaconing-default", Version: 2, Kind: KindBeaconing, Name: "beacon", Severity: "warning", BaseConfidence: 45},
	}
	e := NewEngine(rules, nil, nil)
	if got := e.Rules(); len(got) != 1 || got[0].ID != "ndr-beaconing-default" {
		t.Fatalf("Rules() must hold only enabled rules: %+v", got)
	}
	all := e.AllRules()
	if len(all) != 2 || all[0].ID != "ndr-beaconing-default" || all[1].ID != "ndr-dns-dga-default" || all[1].On() {
		t.Fatalf("AllRules() must keep the disabled rule, sorted, reported off: %+v", all)
	}
}

// Monitoring, time and routing protocols repeat like a clock because that is their job,
// and so do the tenant's own tests. None of them is a callback, unless threat-intel knows
// the destination.
func TestWhatRepeatsByDesignIsNoBeacon(t *testing.T) {
	intel := opendata.NewIOCStore()
	intel.Load([]opendata.IOC{{Type: opendata.IOCTypeIP, Value: "203.0.113.66",
		Source: "feodo_tracker", Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"}})
	fire := func(e *Engine, tenant, dst string, port uint16, before func(at time.Time)) *incident.Signal {
		var found *incident.Signal
		for i := range 12 {
			at := t0.Add(time.Duration(i) * time.Minute)
			if before != nil {
				before(at)
			}
			for _, s := range e.ObserveFlow(tenant, FlowObservation{Src: "10.0.0.5", Dst: dst, DstPort: port, Bytes: 90, At: at}) {
				if s.Kind == "ndr.beaconing" {
					found = &s
				}
			}
		}
		return found
	}
	for name, flow := range map[string]struct {
		dst  string
		port uint16
	}{
		"an SNMP poll": {"10.0.0.1", 161}, "NetFlow to a collector": {"10.0.0.9", 2055}, "time from the internet": {"203.0.113.123", 123},
		"a BGP session": {"203.0.113.1", 179}, "a ping": {"203.0.113.8", 2048},
	} {
		if s := fire(testEngine(t, intel, nil), "t1", flow.dst, flow.port, nil); s != nil {
			t.Errorf("%s was reported as beaconing: %s", name, s.Summary)
		}
	}
	if fire(testEngine(t, intel, nil), "t1", "203.0.113.66", 123, nil) == nil {
		t.Error("a listed command server on the NTP port went unreported")
	}

	// One tenant tests a website every minute. Its own traffic is quiet; the same
	// traffic of another tenant, who has no such test, is not.
	engine := testEngine(t, nil, nil)
	probe := func(at time.Time) { engine.ObserveProbe("t1", "203.0.113.80", 443, at) }
	if s := fire(engine, "t1", "203.0.113.80", 443, probe); s != nil {
		t.Errorf("the tenant's own test was reported as beaconing: %s", s.Summary)
	}
	if fire(engine, "t2", "203.0.113.80", 443, nil) == nil {
		t.Error("one tenant's test silenced another tenant's detection")
	}
	if fire(engine, "t1", "203.0.113.80", 8443, nil) == nil {
		t.Error("a test on one port silenced another port")
	}
}

// Inside the network a steady caller is nearly always a health check. It stays on the
// Security page as information; only a call to the outside is a warning.
func TestAnInternalBeaconIsInformation(t *testing.T) {
	severity := func(dst string) incident.Severity {
		engine := testEngine(t, nil, nil)
		for i := range 12 {
			for _, s := range engine.ObserveFlow("t1", FlowObservation{Src: "10.0.0.5", Dst: dst, DstPort: 8080, Bytes: 90, At: t0.Add(time.Duration(i) * time.Minute)}) {
				if s.Kind == "ndr.beaconing" {
					return s.Severity
				}
			}
		}
		return ""
	}
	for dst, want := range map[string]incident.Severity{
		"10.0.0.9": incident.SeverityInfo, "198.18.2.10": incident.SeverityInfo, "203.0.113.9": incident.SeverityWarning,
	} {
		if got := severity(dst); got != want {
			t.Errorf("beaconing to %s is %q, want %q", dst, got, want)
		}
	}
}
