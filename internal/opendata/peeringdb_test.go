// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const pdbNetixlan = `{"data":[
  {"ix_id":31,"name":"DE-CIX Frankfurt","ipaddr4":"80.81.192.1","ipaddr6":"2001:7f8::1","speed":100000},
  {"ix_id":18,"name":"AMS-IX","ipaddr4":"80.249.208.1","ipaddr6":"","speed":40000}
]}`

func TestPeeringDBEnrichAndCache(t *testing.T) {
	doer := &fakeDoer{fn: func(req *http.Request) (*http.Response, error) {
		if !strings.Contains(req.URL.String(), "asn=13335") {
			t.Errorf("unexpected url %s", req.URL)
		}
		return jsonResp(http.StatusOK, pdbNetixlan), nil
	}}
	s := NewPeeringDB(doer)

	e := &Enrichment{ASN: 13335}
	if err := s.Enrich(context.Background(), netip.Addr{}, e); err != nil {
		t.Fatal(err)
	}
	if len(e.IXPs) != 2 || e.IXPs[0].Name != "DE-CIX Frankfurt" || e.IXPs[0].IXID != 31 || e.IXPs[0].SpeedM != 100000 {
		t.Fatalf("ixps = %+v", e.IXPs)
	}
	if len(e.Sources) != 1 || e.Sources[0].Source != "peeringdb" {
		t.Errorf("provenance = %+v", e.Sources)
	}

	// A second lookup of the same ASN is served from cache (no extra HTTP call).
	if err := s.Enrich(context.Background(), netip.Addr{}, &Enrichment{ASN: 13335}); err != nil {
		t.Fatal(err)
	}
	if doer.calls != 1 {
		t.Errorf("expected 1 HTTP call (cached), got %d", doer.calls)
	}
}

func TestPeeringDBNoASNSkips(t *testing.T) {
	doer := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		t.Fatal("PeeringDB must not be queried without an ASN")
		return nil, nil
	}}
	if err := NewPeeringDB(doer).Enrich(context.Background(), netip.Addr{}, &Enrichment{ASN: 0}); err != nil {
		t.Fatal(err)
	}
	if doer.calls != 0 {
		t.Errorf("expected 0 calls, got %d", doer.calls)
	}
}

func TestPeeringDBErrorStatus(t *testing.T) {
	doer := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusServiceUnavailable, ""), nil
	}}
	if err := NewPeeringDB(doer).Enrich(context.Background(), netip.Addr{}, &Enrichment{ASN: 1}); err == nil {
		t.Fatal("a non-200 status should error")
	}
}

func TestPeeringDBCacheExpiresAndDoesNotShareMutableResults(t *testing.T) {
	doer := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, pdbNetixlan), nil
	}}
	s := NewPeeringDB(doer).(*peeringDBSource)
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	first := &Enrichment{ASN: 13335}
	if err := s.Enrich(t.Context(), netip.Addr{}, first); err != nil || len(first.IXPs) != 2 {
		t.Fatal("first PeeringDB result unavailable", err)
	}
	first.IXPs[0].Name = "caller-mutated"
	second := &Enrichment{ASN: 13335}
	if err := s.Enrich(t.Context(), netip.Addr{}, second); err != nil || second.IXPs[0].Name != "DE-CIX Frankfurt" || doer.calls != 1 {
		t.Fatalf("cached public data aliased a caller or refetched early: %+v, calls=%d, err=%v", second.IXPs, doer.calls, err)
	}
	now = now.Add(peeringDBCacheTTL)
	if err := s.Enrich(t.Context(), netip.Addr{}, &Enrichment{ASN: 13335}); err != nil || doer.calls != 2 {
		t.Fatalf("stale PeeringDB ASN entry was never refreshed: calls=%d, err=%v", doer.calls, err)
	}
}

func TestPeeringDBASNCacheAndResponseHaveFiniteBounds(t *testing.T) {
	doer := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"data":[]}`), nil
	}}
	s := NewPeeringDB(doer).(*peeringDBSource)
	s.maxEntries = 2
	for _, asn := range []uint32{1, 2, 3, 1} {
		if err := s.Enrich(t.Context(), netip.Addr{}, &Enrichment{ASN: asn}); err != nil {
			t.Fatal(err)
		}
	}
	if doer.calls != 4 || len(s.cache) != 2 {
		t.Fatalf("ASN cache escaped its cap or failed to evict: calls=%d entries=%d", doer.calls, len(s.cache))
	}
	large := &fakeDoer{fn: func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, strings.Repeat(" ", (1<<20)+1)), nil
	}}
	if err := NewPeeringDB(large).Enrich(t.Context(), netip.Addr{}, &Enrichment{ASN: 42}); err == nil {
		t.Fatal("oversized PeeringDB response escaped complete input admission")
	}
}
