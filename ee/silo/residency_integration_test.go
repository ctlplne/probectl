// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package silo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// residencyChecks takes the residency verdicts from the real provisioner and
// passes the database and ClickHouse catch-ups, which this test does not
// exercise.
type residencyChecks struct{ prov *Provisioner }

func (c residencyChecks) ValidResidency(name string) bool           { return c.prov.ValidResidency(name) }
func (c residencyChecks) ResidencyGaps(name string) []string        { return c.prov.ResidencyGaps(name) }
func (residencyChecks) CatchUp(context.Context, string) error       { return nil }
func (residencyChecks) CatchUpSchema(context.Context, string) error { return nil }
func (residencyChecks) CatchUpReaderScope(context.Context, string, string) error {
	return nil
}
func (residencyChecks) MissingSiloTables(context.Context, []string) (map[string][]string, error) {
	return nil, nil
}

// TestResidencyKeepsPinnedTenantsInTheirPlane (FX-48, F34) runs residency
// against the Postgres tenant registry and real directories. The "eu" plane
// pins its tenants' objects to its own store and declares the deployment's
// Postgres, bus and metrics in its region; the "us" plane accounts for none of
// them. An eu tenant's objects land only in eu's store and its isolation view
// shows every store accounted for; a pooled tenant stays on the default store;
// a us tenant is quarantined, its object writes are refused, and its view
// names the unaccounted stores; erasing the eu tenant empties eu's store.
func TestResidencyKeepsPinnedTenantsInTheirPlane(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	eu := mkTenant(t, pool, fmt.Sprintf("residency-eu-%d", stamp), "hybrid", "eu")
	us := mkTenant(t, pool, fmt.Sprintf("residency-us-%d", stamp), "hybrid", "us")
	pooled := mkTenant(t, pool, fmt.Sprintf("residency-pooled-%d", stamp), "pooled", "")
	t.Cleanup(func() { // tenant_quarantine rows go with their tenants (ON DELETE CASCADE)
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = ANY($1::uuid[])`, []string{eu, us, pooled})
	})
	planes, err := ParseDataPlanes("eu=https://ch-eu:8443;us=https://ch-us:8443")
	if err != nil {
		t.Fatal(err)
	}
	euDir, defaultDir := t.TempDir(), t.TempDir()
	if err := ConfigureResidency(planes, "eu="+euDir, "eu=postgres,bus,metrics"); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(pool, planes, 0)
	InstallResidencyObjects(router, planes)
	t.Cleanup(func() { objectstore.SetTenantRouter(nil) })
	def, err := objectstore.NewFS(defaultDir)
	if err != nil {
		t.Fatal(err)
	}
	routed := objectstore.Routed(def)

	put := func(tenant string) (string, error) {
		t.Helper()
		targets, err := router.TargetsFor(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		store, err := objectstore.ForTenantPrefix(routed, targets.ObjectPrefix, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return store.Key("browser/run.png"), store.Put(ctx, "browser/run.png", "image/png", []byte("screenshot of "+tenant))
	}
	exists := func(dir, key string) bool {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(key)))
		return err == nil
	}
	euKey, err := put(eu)
	if err != nil || !exists(euDir, euKey) || exists(defaultDir, euKey) {
		t.Fatalf("the eu tenant's object did not stay on eu's store: %v", err)
	}
	pooledKey, err := put(pooled)
	if err != nil || !exists(defaultDir, pooledKey) || exists(euDir, pooledKey) {
		t.Fatalf("the pooled tenant's object left the default store: %v", err)
	}
	if _, err := put(us); !errors.Is(err, ErrResidencyUnaccounted) {
		t.Fatalf("the us tenant wrote an object its plane cannot hold: %v", err)
	}
	euTargets, err := router.TargetsFor(ctx, eu)
	if err != nil {
		t.Fatal(err)
	}
	for store, placement := range euTargets.StorePlacement {
		if placement == PlacementUnaccounted {
			t.Fatalf("eu leaves %s unaccounted: %v", store, euTargets.StorePlacement)
		}
	}
	usTargets, err := router.TargetsFor(ctx, us)
	if err != nil || usTargets.StorePlacement[StoreObjects] != PlacementUnaccounted ||
		usTargets.StorePlacement[StoreClickHouse] != PlacementPinned {
		t.Fatalf("us placement = %v %v", usTargets.StorePlacement, err)
	}

	q := tenancy.NewQuarantine()
	s := NewQuarantineSupervisor(QuarantineConfig{Pool: pool, Checks: residencyChecks{NewProvisioner(pool, CHPlanes{}, planes, 0, nil)},
		Registry: q, Interval: 5 * time.Second, Planes: PlaneNames(planes), Replica: fmt.Sprintf("residency-%d", stamp),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	s.list = func(ctx context.Context) ([]IsolatedTenant, error) {
		all, err := s.listIsolated(ctx)
		var mine []IsolatedTenant
		for _, it := range all {
			if it.ID == eu || it.ID == us {
				mine = append(mine, it)
			}
		}
		return mine, err
	}
	held, err := s.Boot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].TenantID != us || held[0].Reason != tenancy.QuarantineResidencyUnaccounted {
		t.Fatalf("quarantined = %+v, want only the us tenant for an unaccounted store", held)
	}
	if err := q.Check(eu); err != nil {
		t.Fatalf("the eu tenant was refused: %v", err)
	}

	n, err := routed.DeletePrefix(ctx, euTargets.ObjectPrefix+"/")
	if err != nil || n != 1 || exists(euDir, euKey) {
		t.Fatalf("erasing the eu tenant left its object: %d %v", n, err)
	}
}
