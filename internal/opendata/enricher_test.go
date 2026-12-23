// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/metrics"
)

// TestEnricherMergesAllPlanes is the S15 Done-when: an IP is enriched with
// ASN + geo + IXP + allocation from independent sources, each recording
// provenance, with PeeringDB keyed on the ASN a prior source resolved.
func TestEnricherMergesAllPlanes(t *testing.T) {
	en := NewEnricher(discardLogger())
	en.Register(&fakeSource{desc: Descriptor{Name: "asn", Kind: KindASN}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.ASN, e.ASName = 13335, "CLOUDFLARENET"
		e.addProvenance(Descriptor{Name: "asn"}, "asn")
		return nil
	}})
	en.Register(&fakeSource{desc: Descriptor{Name: "geo", Kind: KindGeo}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode, e.City = "US", "San Francisco"
		e.addProvenance(Descriptor{Name: "geo"}, "geo")
		return nil
	}})
	en.Register(&fakeSource{desc: Descriptor{Name: "ixp", Kind: KindIXP}, fn: func(_ netip.Addr, e *Enrichment) error {
		if e.ASN == 0 { // depends on the ASN source running first
			return nil
		}
		e.IXPs = []IXP{{Name: "DE-CIX"}}
		e.addProvenance(Descriptor{Name: "ixp"}, "ixps")
		return nil
	}})
	en.Register(&fakeSource{desc: Descriptor{Name: "alloc", Kind: KindAllocation}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.RIR, e.AllocationStatus = "arin", "allocated"
		e.addProvenance(Descriptor{Name: "alloc"}, "alloc")
		return nil
	}})

	e, err := en.Enrich(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if e.ASN != 13335 || e.ASName != "CLOUDFLARENET" {
		t.Errorf("asn = %d/%q", e.ASN, e.ASName)
	}
	if e.CountryCode != "US" || e.City != "San Francisco" {
		t.Errorf("geo = %q/%q", e.CountryCode, e.City)
	}
	if len(e.IXPs) != 1 || e.IXPs[0].Name != "DE-CIX" {
		t.Errorf("ixps = %+v", e.IXPs)
	}
	if e.RIR != "arin" || e.AllocationStatus != "allocated" {
		t.Errorf("alloc = %q/%q", e.RIR, e.AllocationStatus)
	}
	if len(e.Sources) != 4 {
		t.Errorf("expected 4 provenance entries, got %d (%+v)", len(e.Sources), e.Sources)
	}
}

// TestEnricherDegradesOnFailure proves a failing source is logged + skipped and
// does NOT break enrichment (S15 Done-when, graceful degradation).
func TestEnricherDegradesOnFailure(t *testing.T) {
	en := NewEnricher(discardLogger())
	en.Register(&fakeSource{desc: Descriptor{Name: "good"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "US"
		return nil
	}})
	en.Register(&fakeSource{desc: Descriptor{Name: "bad"}, fn: func(_ netip.Addr, _ *Enrichment) error {
		return errors.New("upstream unavailable")
	}})

	e, err := en.Enrich(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("a source failure must not fail enrichment: %v", err)
	}
	if e.CountryCode != "US" {
		t.Error("the healthy source's contribution should still be present")
	}
	bad, _ := statusByName(en.Status(), "bad")
	if bad.Health.Status != "degraded" || bad.Health.LastError == "" {
		t.Errorf("bad source health = %+v, want degraded", bad.Health)
	}
	good, _ := statusByName(en.Status(), "good")
	if good.Health.Status != "ok" {
		t.Errorf("good source health = %+v, want ok", good.Health)
	}
}

func TestDegradedEnrichmentRetriesBeforeHealthyCacheTTL(t *testing.T) {
	en := NewEnricher(discardLogger())
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	en.cache.now = func() time.Time { return now }
	recovered := false
	src := &fakeSource{desc: Descriptor{Name: "flaky"}, fn: func(_ netip.Addr, e *Enrichment) error {
		if !recovered {
			return errors.New("temporary source failure")
		}
		e.CountryCode = "US"
		return nil
	}}
	en.Register(src)
	if partial, err := en.Enrich(t.Context(), "192.0.2.1"); err != nil || partial.CountryCode != "" || src.calls != 1 {
		t.Fatalf("first degraded lookup = %+v, calls=%d, err=%v", partial, src.calls, err)
	}
	recovered = true
	now = now.Add(30 * time.Second)
	if _, err := en.Enrich(t.Context(), "192.0.2.1"); err != nil || src.calls != 1 {
		t.Fatalf("short degraded cache did not shield the upstream: calls=%d, err=%v", src.calls, err)
	}
	now = now.Add(degradedCacheTTL)
	if complete, err := en.Enrich(t.Context(), "192.0.2.1"); err != nil || complete.CountryCode != "US" || src.calls != 2 {
		t.Fatalf("degraded cache hid source recovery for the healthy TTL: %+v, calls=%d, err=%v", complete, src.calls, err)
	}
}

func TestEnricherSkipsDisabledSource(t *testing.T) {
	en := NewEnricher(discardLogger(), withCacheTTL(0))
	src := &fakeSource{desc: Descriptor{Name: "src"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "US"
		return nil
	}}
	en.Register(src)
	en.SetEnabled("src", false)

	e, err := en.Enrich(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if src.calls != 0 || e.CountryCode != "" {
		t.Errorf("disabled source ran: calls=%d e=%+v", src.calls, e)
	}
	st, _ := statusByName(en.Status(), "src")
	if st.Health.Enabled || st.Health.Status != "disabled" {
		t.Errorf("status = %+v, want disabled", st.Health)
	}
}

func TestEnricherCachesByIP(t *testing.T) {
	en := NewEnricher(discardLogger()) // default 1h TTL
	src := &fakeSource{desc: Descriptor{Name: "src"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "US"
		return nil
	}}
	en.Register(src)

	for i := 0; i < 3; i++ {
		if _, err := en.Enrich(context.Background(), "1.1.1.1"); err != nil {
			t.Fatal(err)
		}
	}
	if src.calls != 1 {
		t.Errorf("expected 1 source call (cached), got %d", src.calls)
	}
}

func TestEnricherCacheMaxEntriesEvictsAndExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	en := NewEnricher(discardLogger(), withCacheTTL(time.Minute), WithCacheMaxEntries(3))
	en.cache.now = func() time.Time { return now }
	src := &fakeSource{desc: Descriptor{Name: "src"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "ZZ"
		return nil
	}}
	en.Register(src)

	for i := 1; i <= 5; i++ {
		if _, err := en.Enrich(context.Background(), fmt.Sprintf("203.0.113.%d", i)); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	st := en.cacheStats()
	if st.Entries > 3 || st.MaxEntries != 3 {
		t.Fatalf("cache size = %d/%d, want <=3/3", st.Entries, st.MaxEntries)
	}
	if st.Evictions == 0 {
		t.Fatalf("expected cap evictions after 5 unique IPs into cap=3: %+v", st)
	}
	if st.ApproxBytes <= 0 || st.ApproxBytes > int64(st.MaxEntries)*1024 {
		t.Fatalf("cache approximate bytes not bounded by cap: %+v", st)
	}
	if src.calls != 5 {
		t.Fatalf("source calls after unique IPs = %d, want 5", src.calls)
	}

	if _, err := en.Enrich(context.Background(), "203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	if src.calls != 5 {
		t.Fatalf("recent cached IP should hit before TTL expiry; calls=%d", src.calls)
	}

	now = now.Add(2 * time.Minute)
	if _, err := en.Enrich(context.Background(), "203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	st = en.cacheStats()
	if st.Entries > 3 {
		t.Fatalf("cache grew past cap after stale refresh: %+v", st)
	}
	if st.Expired == 0 {
		t.Fatalf("expected stale entries to expire: %+v", st)
	}
	if src.calls != 6 {
		t.Fatalf("expired entry should be refreshed once; calls=%d", src.calls)
	}
}

func TestEnricherCacheMetrics(t *testing.T) {
	reg := metrics.New("test", "abc")
	en := NewEnricher(discardLogger(), withCacheTTL(time.Minute), WithCacheMaxEntries(1)).WithMetrics(reg)
	src := &fakeSource{desc: Descriptor{Name: "src"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "ZZ"
		return nil
	}}
	en.Register(src)

	if _, err := en.Enrich(context.Background(), "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := en.Enrich(context.Background(), "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := en.Enrich(context.Background(), "203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	if got := reg.Counter("probectl_opendata_cache_hits_total", "").Value(); got != 1 {
		t.Fatalf("cache hit metric = %d, want 1", got)
	}
	if got := reg.Counter("probectl_opendata_cache_misses_total", "").Value(); got != 2 {
		t.Fatalf("cache miss metric = %d, want 2", got)
	}
	if got := reg.Counter("probectl_opendata_cache_evictions_total", "").Value(); got != 1 {
		t.Fatalf("cache eviction metric = %d, want 1", got)
	}

	rr := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/metrics", nil))
	body := rr.Body.String()
	for _, want := range []string{
		"probectl_opendata_cache_entries 1",
		"probectl_opendata_cache_max_entries 1",
		"probectl_opendata_cache_approx_bytes ",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, body)
		}
	}
}

func TestEnricherContainsPanic(t *testing.T) {
	en := NewEnricher(discardLogger())
	en.Register(&fakeSource{desc: Descriptor{Name: "panic"}, fn: func(_ netip.Addr, _ *Enrichment) error {
		panic("boom")
	}})
	en.Register(&fakeSource{desc: Descriptor{Name: "ok"}, fn: func(_ netip.Addr, e *Enrichment) error {
		e.CountryCode = "US"
		return nil
	}})

	e, err := en.Enrich(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("a panicking source must not crash enrichment: %v", err)
	}
	if e.CountryCode != "US" {
		t.Error("the healthy source should still apply after a panic")
	}
	st, _ := statusByName(en.Status(), "panic")
	if st.Health.Status != "degraded" {
		t.Errorf("panicking source health = %+v, want degraded", st.Health)
	}
}

func TestEnricherInvalidIP(t *testing.T) {
	if _, err := NewEnricher(discardLogger()).Enrich(context.Background(), "not-an-ip"); err == nil {
		t.Fatal("an invalid IP should error")
	}
}

func TestRegisterUnavailableIsVisibleAndNeverInvoked(t *testing.T) {
	en := NewEnricher(discardLogger(), withCacheTTL(0))
	src := &fakeSource{desc: Descriptor{Name: "geo"}, fn: func(netip.Addr, *Enrichment) error {
		return nil
	}}
	en.RegisterUnavailable(src, errors.New("open mmdb: no such file"))

	e, err := en.Enrich(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if src.calls != 0 {
		t.Fatalf("unavailable source was invoked %d times", src.calls)
	}
	if len(e.Sources) != 0 {
		t.Fatalf("unavailable source contributed provenance: %+v", e.Sources)
	}
	st, ok := statusByName(en.Status(), "geo")
	if !ok {
		t.Fatal("unavailable source missing from Status() — the whole point is visibility")
	}
	if st.Health.Enabled || st.Health.Status != "unavailable" || st.Health.LastError != "open mmdb: no such file" {
		t.Fatalf("status = %+v, want disabled/unavailable with the load error", st.Health)
	}
}

// With every other source off, an address list that could not be loaded still says so:
// silence would read as "this address belongs to no published service".
func TestAnUnavailableServiceListSaysSoOnItsOwn(t *testing.T) {
	en := NewEnricher(discardLogger())
	en.RegisterUnavailable(&ServiceRanges{}, errors.New("service ranges: no such file"))
	e, err := en.Enrich(t.Context(), "192.0.2.7")
	if err != nil || !en.Active() || len(e.Services) != 1 || e.Services[0].Status != "unavailable" {
		t.Fatalf("active=%t services=%+v err=%v, want one unavailable service list", en.Active(), e.Services, err)
	}
}
