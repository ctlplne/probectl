// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/tenancy"
)

func twoPlanes(t *testing.T) map[string]DataPlane {
	t.Helper()
	planes, err := ParseDataPlanes("eu=https://ch-eu:8443;us=https://ch-us:8443")
	if err != nil {
		t.Fatal(err)
	}
	return planes
}

// FX-48 (F34): a plane accounts for each store by pinning it or declaring the
// shared service in-region; anything else is unaccounted.
func TestResidencyConfigurationAccountsForEveryStore(t *testing.T) {
	planes := twoPlanes(t)
	euDir := filepath.Join(t.TempDir(), "eu-objects")
	if err := ConfigureResidency(planes, "eu="+euDir, "eu=postgres, bus,metrics;us=postgres"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{StoreClickHouse: PlacementPinned, StoreObjects: PlacementPinned,
		StorePostgres: PlacementInRegion, StoreBus: PlacementInRegion, StoreMetrics: PlacementInRegion}
	if got := planes["eu"].Placement(); !reflect.DeepEqual(got, want) || len(planes["eu"].Unaccounted()) != 0 {
		t.Fatalf("eu placement = %v", got)
	}
	if got := planes["us"].Unaccounted(); !reflect.DeepEqual(got, []string{StoreBus, StoreMetrics, StoreObjects}) {
		t.Fatalf("us unaccounted = %v", got)
	}
	for _, tc := range []struct{ dirs, inRegion, want string }{
		{"mars=" + euDir, "", "unknown plane"},
		{"eu=relative/dir", "", "must be absolute"},
		{"", "eu=postgres,kafka", "unknown store"},
		{"", "eu=clickhouse", "unknown store"},
		{"eu=" + euDir, "eu=objects", "both pins and declares"},
		{"eu", "", "malformed"},
		{"", "eu=postgres;eu=bus", "twice"},
	} {
		if err := ConfigureResidency(twoPlanes(t), tc.dirs, tc.inRegion); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("dirs=%q in-region=%q: %v, want %q", tc.dirs, tc.inRegion, err, tc.want)
		}
	}
}

// A pinned tenant's objects go to its plane's store, to the default store only
// when the plane declares it in-region, and nowhere when the plane cannot
// hold them.
func TestResidencyObjectsPlaceEachTenantsKeys(t *testing.T) {
	planes := twoPlanes(t)
	if err := ConfigureResidency(planes, "eu="+filepath.Join(t.TempDir(), "eu"), "us=objects"); err != nil {
		t.Fatal(err)
	}
	planes["ap"] = DataPlane{Name: "ap", CHURL: "https://ch-ap:8443"}
	residency := map[string]string{"t-eu": "eu", "t-us": "us", "t-ap": "ap", "t-pooled": "", "t-gone": "moon"}
	router := residencyObjects{planes: planes, residency: func(_ context.Context, id string) (string, error) {
		if plane, ok := residency[id]; ok {
			return plane, nil
		}
		return "", ErrUnknownTenant
	}}
	ctx := context.Background()
	if store, err := router.StoreFor(ctx, "t-eu"); err != nil || store != planes["eu"].Objects {
		t.Fatalf("eu tenant: %v %v", store, err)
	}
	for _, id := range []string{"t-us", "t-pooled"} {
		if store, err := router.StoreFor(ctx, id); err != nil || store != nil {
			t.Fatalf("%s should use the default store: %v %v", id, store, err)
		}
	}
	for _, id := range []string{"t-ap", "t-gone"} {
		if _, err := router.StoreFor(ctx, id); !errors.Is(err, ErrResidencyUnaccounted) {
			t.Fatalf("%s placed objects outside its plane: %v", id, err)
		}
	}
	if _, err := router.StoreFor(ctx, "t-unknown"); !errors.Is(err, ErrUnknownTenant) {
		t.Fatalf("an unknown tenant was placed: %v", err)
	}
	if stores := router.Stores(); len(stores) != 1 || stores[0] != planes["eu"].Objects {
		t.Fatalf("stores = %v", stores)
	}
}

// The supervisor quarantines a pinned tenant whose plane leaves a store
// unaccounted, names the stores, and leaves every other tenant routable.
func TestQuarantineHoldsATenantWhosePlaneLeavesAStoreUnaccounted(t *testing.T) {
	checks := &fakeChecks{planes: map[string]bool{"eu": true, "us": true},
		gaps: map[string][]string{"us": {StoreBus, StorePostgres}}}
	s, q, _, _ := testSupervisor(t, checks, []IsolatedTenant{
		{ID: "t-eu", Model: "siloed", Status: "active", Residency: "eu"},
		{ID: "t-us", Model: "hybrid", Status: "active", Residency: "us"},
		{ID: "t-pooled", Model: "pooled", Status: "active"},
	})
	held, err := s.Boot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].TenantID != "t-us" || held[0].Reason != tenancy.QuarantineResidencyUnaccounted ||
		!strings.Contains(held[0].Detail, "bus, postgres") || !strings.Contains(held[0].Remedy, "PROBECTL_DATAPLANE_IN_REGION") {
		t.Fatalf("quarantined = %+v", held)
	}
	for _, id := range []string{"t-eu", "t-pooled"} {
		if err := q.Check(id); err != nil {
			t.Fatalf("%s was refused: %v", id, err)
		}
	}
}
