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
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/path"
)

// recordingASN is an open-data source that names every address it is asked
// about and remembers which ones those were.
type recordingASN struct {
	mu    sync.Mutex
	asked []string
}

func (r *recordingASN) Descriptor() opendata.Descriptor {
	return opendata.Descriptor{Name: "test-asn", Kind: opendata.KindASN}
}

func (r *recordingASN) Enrich(_ context.Context, addr netip.Addr, e *opendata.Enrichment) error {
	r.mu.Lock()
	r.asked = append(r.asked, addr.String())
	r.mu.Unlock()
	e.ASN, e.ASName, e.Prefix, e.CountryCode = 13335, "CLOUDFLARENET", "1.1.1.0/24", "US"
	e.Latitude, e.Longitude, e.City = 37.77, -122.41, "San Francisco"
	e.Sources = append(e.Sources, opendata.Provenance{Source: "test-asn"})
	return nil
}

type fakeResolver struct {
	mu      sync.Mutex
	calls   int
	answers map[string][]string
	block   bool
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if names, ok := f.answers[addr]; ok {
		return names, nil
	}
	return nil, errors.New("no PTR record")
}

func identityPath() *path.Path {
	operatorGeo := &path.HopGeo{Lat: 1, Lon: 2, City: "Operator City", Source: "operator"}
	return &path.Path{Hops: []path.Hop{
		{TTL: 1, Nodes: []path.HopNode{{IP: "192.168.68.1"}}},
		{TTL: 2, Nodes: []path.HopNode{{IP: "100.64.3.1"}}},
		{TTL: 3, Nodes: []path.HopNode{{IP: "8.8.4.4", Geo: operatorGeo}}},
		{TTL: 4, Nodes: []path.HopNode{{IP: "1.1.1.1"}}},
	}}
}

// Only public responders are named. A private or shared-space hop is the
// tenant's own; it is never sent to an outside source or a shared resolver.
func TestHopIdentityNamesOnlyPublicResponders(t *testing.T) {
	src := &recordingASN{}
	ips := opendata.NewEnricher(slog.New(slog.DiscardHandler))
	ips.Register(src)
	resolver := &fakeResolver{answers: map[string][]string{"1.1.1.1": {"One.One.One.One."}}}
	h := &hopIdentity{ips: ips, names: newReverseNames(resolver), budget: time.Second}

	p := identityPath()
	h.Enrich(context.Background(), p)

	slices.Sort(src.asked)
	if !slices.Equal(src.asked, []string{"1.1.1.1", "8.8.4.4"}) {
		t.Fatalf("looked up %v; want only the two public responders", src.asked)
	}
	if resolver.calls != 2 {
		t.Fatalf("reverse lookups = %d, want 2 (public responders only)", resolver.calls)
	}
	for _, private := range []int{0, 1} {
		n := p.Hops[private].Nodes[0]
		if n.Network != nil || n.Hostname != "" || n.Geo != nil {
			t.Fatalf("private hop %s was named: %+v", n.IP, n)
		}
	}
	public := p.Hops[3].Nodes[0]
	if public.Network == nil || public.Network.ASN != 13335 || public.Network.Name != "CLOUDFLARENET" ||
		public.Network.Prefix != "1.1.1.0/24" || !slices.Equal(public.Network.Sources, []string{"test-asn"}) {
		t.Fatalf("network = %+v", public.Network)
	}
	if public.Hostname != "one.one.one.one" {
		t.Fatalf("hostname = %q, want the cleaned PTR name", public.Hostname)
	}
	if public.Geo == nil || public.Geo.City != "San Francisco" || public.Geo.Source != "open-data" {
		t.Fatalf("geo = %+v, want the open-data location", public.Geo)
	}
	if kept := p.Hops[2].Nodes[0].Geo; kept == nil || kept.City != "Operator City" {
		t.Fatalf("the operator's own location was replaced: %+v", kept)
	}
}

func TestHopIdentityLooksEachAddressUpOncePerHistory(t *testing.T) {
	src := &recordingASN{}
	ips := opendata.NewEnricher(slog.New(slog.DiscardHandler))
	ips.Register(src)
	h := &hopIdentity{ips: ips, budget: time.Second}
	h.Enrich(context.Background(), identityPath(), identityPath(), identityPath())
	if len(src.asked) != 2 {
		t.Fatalf("three rounds asked %d times, want each public address once: %v", len(src.asked), src.asked)
	}
}

// A lookup that outlives the budget leaves the hop unnamed rather than
// holding the response, and is not cached as a miss.
func TestHopIdentityBudgetServesSlowHopsUnnamed(t *testing.T) {
	resolver := &fakeResolver{block: true}
	h := &hopIdentity{names: newReverseNames(resolver), budget: 50 * time.Millisecond}
	p := identityPath()
	began := time.Now()
	h.Enrich(context.Background(), p)
	if took := time.Since(began); took > time.Second {
		t.Fatalf("enrichment held the response for %s", took)
	}
	if p.Hops[3].Nodes[0].Hostname != "" {
		t.Fatalf("a timed-out lookup named the hop: %q", p.Hops[3].Nodes[0].Hostname)
	}
	if n := len(h.names.entries); n != 0 {
		t.Fatalf("a budget timeout was cached as %d entries", n)
	}
}

func TestReverseNamesCacheAndClean(t *testing.T) {
	resolver := &fakeResolver{answers: map[string][]string{
		"9.9.9.9": {"dns9.quad9.net."},
		"6.6.6.6": {"bad<script>.example."},
	}}
	names := newReverseNames(resolver)
	clock := time.Unix(1_800_000_000, 0)
	names.now = func() time.Time { return clock }
	ctx := context.Background()

	if got := names.lookup(ctx, "9.9.9.9"); got != "dns9.quad9.net" {
		t.Fatalf("name = %q", got)
	}
	if got := names.lookup(ctx, "6.6.6.6"); got != "" {
		t.Fatalf("an implausible name was accepted: %q", got)
	}
	_ = names.lookup(ctx, "9.9.9.9")
	_ = names.lookup(ctx, "6.6.6.6")
	if resolver.calls != 2 {
		t.Fatalf("resolver calls = %d, want 2 (both answers cached)", resolver.calls)
	}
	clock = clock.Add(reverseMissTTL + time.Second)
	_ = names.lookup(ctx, "9.9.9.9") // still within the name TTL
	_ = names.lookup(ctx, "6.6.6.6") // the miss expired
	if resolver.calls != 3 {
		t.Fatalf("resolver calls = %d, want 3 (only the expired miss asked again)", resolver.calls)
	}
}

func TestPublicHop(t *testing.T) {
	for ip, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "2606:4700:4700::1111": true,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.68.1": false, "100.64.0.1": false,
		"198.18.0.1": false, "127.0.0.1": false, "169.254.1.1": false, "fd00::1": false,
		"fe80::1": false, "not-an-ip": false, "::ffff:10.0.0.1": false,
	} {
		if got := publicHop(ip); got != want {
			t.Errorf("publicHop(%q) = %v, want %v", ip, got, want)
		}
	}
}
