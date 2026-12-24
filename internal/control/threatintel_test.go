// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
)

func intelTestLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func loadedIOCStore() *opendata.IOCStore {
	s := opendata.NewIOCStore()
	s.Load([]opendata.IOC{
		{Type: opendata.IOCTypeIP, Value: "192.0.2.66", Source: "feodo_tracker", Category: opendata.CategoryBotnetC2, Confidence: 90, License: "abuse.ch CC0"},
		{Type: opendata.IOCTypeCIDR, Value: "198.51.100.0/24", Source: "spamhaus_drop", Category: opendata.CategorySpam, Confidence: 90},
		{Type: opendata.IOCTypeDomain, Value: "evil.example", Source: "urlhaus", Category: opendata.CategoryMalware, Confidence: 80},
		{Type: opendata.IOCTypeIP, Value: "192.0.2.5", Source: "tor_exit", Category: opendata.CategoryTorExit, Confidence: 50},
	})
	return s
}

// A peer IP on a botnet-C2 feed becomes a tenant-scoped, critical threat-plane
// signal carrying full source attribution (signal, not block — guardrail 9).
func TestIOCConsumerSignalsIPMatch(t *testing.T) {
	cs := NewIOCConsumer(nil, nil, loadedIOCStore(), nil)
	r := &resultv1.Result{TenantId: "t", CanaryType: "icmp", ServerAddress: "192.0.2.66", StartTimeUnixNano: time.Now().UnixNano()}
	sigs := cs.signals(r)
	if len(sigs) != 1 {
		t.Fatalf("want 1 signal, got %+v", sigs)
	}
	s := sigs[0]
	if s.Plane != "threat" || s.Kind != "ioc.botnet_c2" || s.TenantID != "t" || s.Target != "192.0.2.66" {
		t.Errorf("signal = %+v", s)
	}
	if s.Severity != incident.SeverityCritical {
		t.Errorf("severity = %s, want critical", s.Severity)
	}
	if s.Attributes["intel.source"] != "feodo_tracker" || s.Attributes["intel.confidence"] != "90" ||
		s.Attributes["intel.indicator"] != "192.0.2.66" || s.Attributes["intel.license"] != "abuse.ch CC0" {
		t.Errorf("provenance attrs = %+v", s.Attributes)
	}
	if s.Attributes["observed.canary_type"] != "icmp" {
		t.Errorf("missing observed canary type: %+v", s.Attributes)
	}
}

func TestIOCConsumerCIDRPortAndDomain(t *testing.T) {
	cs := NewIOCConsumer(nil, nil, loadedIOCStore(), nil)

	// IP inside a loaded CIDR, with a :port stripped before scoring
	sigs := cs.signals(&resultv1.Result{TenantId: "t", CanaryType: "tcp", ServerAddress: "198.51.100.9:443", StartTimeUnixNano: time.Now().UnixNano()})
	if len(sigs) != 1 || sigs[0].Kind != "ioc.spam" || sigs[0].Target != "198.51.100.9" || sigs[0].Attributes["intel.indicator"] != "198.51.100.0/24" {
		t.Fatalf("cidr/port match = %+v", sigs)
	}

	// hostname target scored against the domain feed
	sigs = cs.signals(&resultv1.Result{TenantId: "t", CanaryType: "http", ServerAddress: "evil.example", StartTimeUnixNano: time.Now().UnixNano()})
	if len(sigs) != 1 || sigs[0].Kind != "ioc.malware" {
		t.Fatalf("domain match = %+v", sigs)
	}

	// a Tor exit (confidence 50) is a low-severity, tunable context signal
	sigs = cs.signals(&resultv1.Result{TenantId: "t", CanaryType: "icmp", ServerAddress: "192.0.2.5", StartTimeUnixNano: time.Now().UnixNano()})
	if len(sigs) != 1 || sigs[0].Severity != incident.SeverityInfo {
		t.Fatalf("tor-exit severity = %+v", sigs)
	}
}

// peerHost must pull the host out of HTTP(S)/browser URL targets (so they
// enrich to an IP/ASN like ICMP/TCP), while still stripping plain host:port and
// passing bare hosts/IPs through unchanged (RTP-13).
func TestPeerHostExtractsURLHost(t *testing.T) {
	cases := []struct{ addr, want string }{
		{"http://203.0.113.10/", "203.0.113.10"},             // URL → IP host
		{"https://[2001:db8::1]:8443/path", "2001:db8::1"},   // URL → bracketed IPv6 host
		{"http://web.example:8080/x", "web.example"},         // URL → hostname
		{"web.testland.example:443", "web.testland.example"}, // plain host:port (unchanged behavior)
		{"10.9.7.7:443", "10.9.7.7"},                         // IPv4:port
		{"10.9.0.1", "10.9.0.1"},                             // bare IPv4
		{"2001:db8::1", "2001:db8::1"},                       // bare IPv6
		{"", ""},
	}
	for _, c := range cases {
		if got := peerHost(c.addr); got != c.want {
			t.Errorf("peerHost(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func TestIOCConsumerNoMatch(t *testing.T) {
	cs := NewIOCConsumer(nil, nil, loadedIOCStore(), nil)
	if s := cs.signals(&resultv1.Result{TenantId: "t", ServerAddress: "8.8.8.8"}); s != nil {
		t.Errorf("a clean IP should yield no signals: %+v", s)
	}
	if s := cs.signals(&resultv1.Result{TenantId: "t", ServerAddress: ""}); s != nil {
		t.Errorf("no address should yield no signals: %+v", s)
	}
}

func TestBuildThreatIntelGating(t *testing.T) {
	// OFF by default (no phone-home)
	if _, _, ok := BuildThreatIntel(&config.Config{ThreatIntelEnabled: false}, intelTestLog()); ok {
		t.Error("threat-intel must be OFF unless explicitly enabled")
	}
	// enabled with a known feed -> store + refresher
	store, refr, ok := BuildThreatIntel(&config.Config{ThreatIntelEnabled: true, ThreatIntelRefresh: time.Hour, ThreatIntelFeeds: []string{"feodo_tracker"}}, intelTestLog())
	if !ok || store == nil || refr == nil {
		t.Fatal("enabled threat-intel should build a store + refresher")
	}
	// enabled but no KNOWN feeds -> nothing to load -> disabled (graceful)
	if _, _, ok := BuildThreatIntel(&config.Config{ThreatIntelEnabled: true, ThreatIntelFeeds: []string{"bogus"}}, intelTestLog()); ok {
		t.Error("a feed list with no known feeds should disable threat-intel")
	}
	// A feed whose publisher wants a personal key is read from a mirror, and is named when there is none.
	var said strings.Builder
	keyed := &config.Config{ThreatIntelEnabled: true, ThreatIntelRefresh: time.Hour, ThreatIntelFeeds: []string{"urlhaus", "feodo_tracker"}}
	_, refr, _ = BuildThreatIntel(keyed, slog.New(slog.NewTextHandler(&said, nil)))
	if got := refr.Status(); len(got) != 1 || got[0].Descriptor.Name != "feodo_tracker" || !strings.Contains(said.String(), "feed=urlhaus setting=PROBECTL_THREATINTEL_MIRROR") {
		t.Errorf("without a mirror: %+v, and the log says %q", got, said.String())
	}
	keyed.ThreatIntelMirror = "file:///srv/feeds"
	if _, refr, _ = BuildThreatIntel(keyed, intelTestLog()); len(refr.Status()) != 2 {
		t.Errorf("with a mirror: %+v", refr.Status())
	}
}
