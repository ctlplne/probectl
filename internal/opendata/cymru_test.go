// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestCymruOriginName(t *testing.T) {
	if got := cymruOriginName(netip.MustParseAddr("1.2.3.4")); got != "4.3.2.1.origin.asn.cymru.com" {
		t.Errorf("v4 name = %q", got)
	}
	v6 := cymruOriginName(netip.MustParseAddr("2001:db8::1"))
	if !strings.HasSuffix(v6, ".origin6.asn.cymru.com") {
		t.Errorf("v6 name = %q, want origin6 zone", v6)
	}
	if !strings.HasPrefix(v6, "1.0.0.0.") { // last nibble of ::1 reversed first
		t.Errorf("v6 name = %q, want reversed-nibble prefix", v6)
	}
}

func TestParseCymruOrigin(t *testing.T) {
	asn, prefix, cc, reg, ok := parseCymruOrigin([]string{"23028 13335 | 1.1.1.0/24 | US | arin | 2010-07-14"})
	if !ok || asn != 23028 || prefix != "1.1.1.0/24" || cc != "US" || reg != "arin" {
		t.Fatalf("got asn=%d prefix=%q cc=%q reg=%q ok=%v", asn, prefix, cc, reg, ok)
	}
	if _, _, _, _, ok := parseCymruOrigin([]string{"garbage"}); ok {
		t.Error("malformed record should not parse")
	}
	if _, _, _, _, ok := parseCymruOrigin(nil); ok {
		t.Error("empty txts should not parse")
	}
}

func TestCymruEnrich(t *testing.T) {
	res := fakeResolver{txts: map[string][]string{
		"4.3.2.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | US | arin | 2010-07-14"},
		"AS13335.asn.cymru.com":        {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"},
	}}
	e := &Enrichment{IP: "1.2.3.4"}
	if err := NewCymru(res).Enrich(context.Background(), netip.MustParseAddr("1.2.3.4"), e); err != nil {
		t.Fatal(err)
	}
	if e.ASN != 13335 || e.Prefix != "1.1.1.0/24" || e.CountryCode != "US" || e.RIR != "arin" {
		t.Errorf("enrichment = %+v", e)
	}
	if e.ASName != "CLOUDFLARENET, US" {
		t.Errorf("as_name = %q", e.ASName)
	}
	if len(e.Sources) != 1 || e.Sources[0].Source != "team-cymru" {
		t.Errorf("provenance = %+v", e.Sources)
	}
}

func TestCymruResolverErrorPropagates(t *testing.T) {
	// A resolver error must surface so the Enricher can mark the source degraded.
	err := NewCymru(fakeResolver{err: errors.New("dns down")}).
		Enrich(context.Background(), netip.MustParseAddr("1.2.3.4"), &Enrichment{})
	if err == nil {
		t.Fatal("expected a lookup error")
	}
}

func TestCymruNoMappingIsNotAnError(t *testing.T) {
	for name, resolver := range map[string]fakeResolver{
		"an empty answer": {txts: map[string][]string{}},
		"no such name":    {err: &net.DNSError{Err: "no such host", Name: "4.3.2.1.origin.asn.cymru.com", IsNotFound: true}},
	} {
		e := &Enrichment{}
		if err := NewCymru(resolver).Enrich(context.Background(), netip.MustParseAddr("1.2.3.4"), e); err != nil {
			t.Fatalf("%s: absence of data should not error: %v", name, err)
		}
		if e.ASN != 0 || len(e.Sources) != 0 {
			t.Errorf("%s: no data should add nothing: %+v", name, e)
		}
	}
}

// askedResolver keeps every name it is asked for.
type askedResolver struct{ names []string }

func (r *askedResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.names = append(r.names, name)
	return nil, nil
}

// A question to an outsider carries the address, so an address that is not the internet's own
// is never asked about.
func TestCymruIsNeverAskedAboutAnInternalAddress(t *testing.T) {
	resolver := &askedResolver{}
	source := NewCymru(resolver)
	for _, text := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.9", "100.64.3.4", "198.18.1.10", "169.254.1.1", "127.0.0.1", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:10.1.2.3"} {
		if err := source.Enrich(t.Context(), netip.MustParseAddr(text), &Enrichment{}); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	if len(resolver.names) != 0 {
		t.Errorf("an outsider was told about %v", resolver.names)
	}
	if err := source.Enrich(t.Context(), netip.MustParseAddr("::ffff:1.2.3.4"), &Enrichment{}); err != nil || !slices.Equal(resolver.names, []string{"4.3.2.1.origin.asn.cymru.com"}) {
		t.Errorf("a public address was asked about as %v (%v)", resolver.names, err)
	}
}
