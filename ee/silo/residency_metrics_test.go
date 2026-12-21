// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// planeSeries is a plane's TSDB in a test: it records each tenant's series.
type planeSeries struct {
	mu      sync.Mutex
	written map[string]int
}

func newPlaneSeries() *planeSeries { return &planeSeries{written: map[string]int{}} }

func (p *planeSeries) Write(_ context.Context, series []tsdb.Series) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range series {
		p.written[s.Labels[tsdb.TenantLabel]]++
	}
	return nil
}

func (p *planeSeries) Close() error { return nil }

func (p *planeSeries) count(tenant string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.written[tenant]
}

// FX-48 (F34): a plane's TSDB is configured per plane; a plane may not both
// pin and declare its metrics; a pinned tenant's series and reads go to its
// plane's TSDB, an unpinned tenant's to the default, and a plane that holds
// no metrics refuses them.
func TestPlaneTSDBConfigurationAndPlacement(t *testing.T) {
	ctx := context.Background()
	euSeries, euUpstream := newPlaneSeries(), promapi.NewUpstream("https://tsdb-eu.example:8428")
	open := func(plane, url string) (tsdb.Writer, *promapi.Upstream, error) {
		if plane != "eu" || url != "https://tsdb-eu.example:8428" {
			t.Fatalf("opened %s %s", plane, url)
		}
		return euSeries, euUpstream, nil
	}
	planes := twoPlanes(t)
	if err := ConfigureResidency(planes, "", "us=postgres,bus,metrics,objects"); err != nil {
		t.Fatal(err)
	}
	if err := ConfigurePlaneTSDBs(planes, "eu=https://tsdb-eu.example:8428", open); err != nil {
		t.Fatal(err)
	}
	if planes["eu"].Placement()[StoreMetrics] != PlacementPinned || planes["us"].Placement()[StoreMetrics] != PlacementInRegion {
		t.Fatalf("placement eu=%v us=%v", planes["eu"].Placement(), planes["us"].Placement())
	}
	for _, tc := range []struct{ inRegion, urls, want string }{
		{"", "mars=https://tsdb:8428", "unknown plane"},
		{"eu=metrics", "eu=https://tsdb-eu.example:8428", "both pins and declares"},
	} {
		planes := twoPlanes(t)
		if err := ConfigureResidency(planes, "", tc.inRegion); err != nil {
			t.Fatal(err)
		}
		if err := ConfigurePlaneTSDBs(planes, tc.urls, open); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("in-region=%q urls=%q: %v, want %q", tc.inRegion, tc.urls, err, tc.want)
		}
	}

	residencies := map[string]string{"t-eu": "eu", "t-us": "us", "t-pooled": "", "t-ap": "ap"}
	planes["ap"] = DataPlane{Name: "ap", CHURL: "https://ch-ap:8443"}
	metrics := residencyMetrics{planes: planes, residency: func(_ context.Context, tenant string) (string, error) {
		residency, ok := residencies[tenant]
		if !ok {
			return "", ErrUnknownTenant
		}
		return residency, nil
	}}
	if w, err := metrics.WriterFor(ctx, "t-eu"); err != nil || w != tsdb.Writer(euSeries) {
		t.Fatalf("eu writer = %v %v", w, err)
	}
	if u, err := metrics.UpstreamFor(ctx, "t-eu"); err != nil || u != euUpstream {
		t.Fatalf("eu upstream = %v %v", u, err)
	}
	for _, tenant := range []string{"t-us", "t-pooled"} {
		if w, err := metrics.WriterFor(ctx, tenant); err != nil || w != nil {
			t.Fatalf("%s should stay on the default TSDB: %v %v", tenant, w, err)
		}
	}
	if _, err := metrics.WriterFor(ctx, "t-ap"); !errors.Is(err, ErrResidencyUnaccounted) {
		t.Fatalf("a plane that holds no metrics was given the tenant's series: %v", err)
	}
	if _, err := metrics.UpstreamFor(ctx, "t-stranger"); !errors.Is(err, ErrUnknownTenant) {
		t.Fatalf("an unknown tenant's reads were placed: %v", err)
	}
	if len(metrics.Writers()) != 1 || len(metrics.Upstreams()) != 1 {
		t.Fatalf("plane TSDBs = %v %v", metrics.Writers(), metrics.Upstreams())
	}
}
