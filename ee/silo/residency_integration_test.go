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
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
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
// against the Postgres tenant registry, real directories and two Kafka
// clusters. The "eu" plane pins its tenants' objects to its own store, its bus
// lanes to its own brokers and its series to its own TSDB, and declares the
// deployment's Postgres in its region; the "us" plane accounts for none of
// them. An eu tenant's objects, lanes and series land only on eu's store,
// brokers and TSDB and its isolation view shows every store accounted for; a
// pooled tenant stays on the defaults; a us tenant is quarantined, its object
// writes, lane publishes and series are refused, and its view names the
// unaccounted stores; erasing the eu tenant empties eu's store.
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
	if err := ConfigureResidency(planes, "eu="+euDir, "eu=postgres"); err != nil {
		t.Fatal(err)
	}
	// Each region's brokers: an in-process Kafka cluster per plane.
	defaultBus, _ := kafkaCluster(t)
	euBus, euBrokers := kafkaCluster(t)
	if err := ConfigurePlaneBuses(planes, "eu="+strings.Join(euBrokers, ","), func([]string) (bus.Bus, error) {
		return euBus, nil
	}); err != nil {
		t.Fatal(err)
	}
	// eu's own TSDB.
	euSeries := newPlaneSeries()
	if err := ConfigurePlaneTSDBs(planes, "eu=https://tsdb-eu.example:8428", func(string, string) (tsdb.Writer, *promapi.Upstream, error) {
		return euSeries, promapi.NewUpstream("https://tsdb-eu.example:8428"), nil
	}); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(pool, planes, 0)
	InstallResidencyObjects(router, planes)
	InstallResidencyBus(router, planes)
	InstallResidencyMetrics(router, planes)
	t.Cleanup(func() {
		objectstore.SetTenantRouter(nil)
		bus.SetNamespaceRouter(nil)
		tsdb.SetTenantRouter(nil)
		promapi.SetUpstreamRouter(nil)
	})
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
	if euTargets.StorePlacement[StoreBus] != PlacementPinned || euTargets.StorePlacement[StoreMetrics] != PlacementPinned {
		t.Fatalf("eu's bus and metrics are not pinned: %v", euTargets.StorePlacement)
	}

	// Metrics: the eu tenant's series land only on eu's TSDB, the pooled
	// tenant's on the default TSDB, and the us tenant's are refused.
	defaultSeries := newPlaneSeries()
	routedTSDB := tsdb.Routed(defaultSeries)
	point := func(tenant string) tsdb.Series {
		return tsdb.Series{Metric: "probectl_latency_ms", Labels: map[string]string{tsdb.TenantLabel: tenant}, Value: 12, TimeMillis: 1}
	}
	if err := routedTSDB.Write(ctx, []tsdb.Series{point(eu), point(pooled)}); err != nil {
		t.Fatal(err)
	}
	if euSeries.count(eu) != 1 || defaultSeries.count(eu) != 0 || defaultSeries.count(pooled) != 1 || euSeries.count(pooled) != 0 {
		t.Fatalf("series placement: eu TSDB %v, default TSDB %v", euSeries.written, defaultSeries.written)
	}
	if err := routedTSDB.Write(ctx, []tsdb.Series{point(us)}); !errors.Is(err, ErrResidencyUnaccounted) || defaultSeries.count(us) != 0 {
		t.Fatalf("the us tenant's series were written: %v", err)
	}

	// Bus lanes: the eu tenant's lane exists and is published only on eu's
	// brokers, the pooled tenant's on the default brokers, and the us
	// tenant's is refused.
	routedBus := bus.Routed(defaultBus)
	lane := func(targets tenancy.Targets) string {
		topic, err := bus.TopicFor(targets.BusNamespace, bus.NetworkResultsTopic)
		if err != nil {
			t.Fatal(err)
		}
		return topic
	}
	// A pooled tenant's targets name no namespace, but it still owns a lane
	// (DPR-049) under its slug.
	euLane, pooledLane := lane(euTargets), lane(tenancy.Targets{BusNamespace: BusNamespace(fmt.Sprintf("residency-pooled-%d", stamp))})
	ensurer := routedBus.(interface {
		EnsureTopics(context.Context, []string, int32, int16) ([]string, error)
	})
	if _, err := ensurer.EnsureTopics(ctx, []string{euLane, pooledLane}, 1, 1); err != nil {
		t.Fatal(err)
	}
	if missing, err := euBus.TopicsMissing(ctx, []string{euLane}); err != nil || len(missing) != 0 {
		t.Fatalf("the eu lane is not on eu's brokers: %v %v", missing, err)
	}
	if missing, err := defaultBus.TopicsMissing(ctx, []string{euLane}); err != nil || len(missing) != 1 {
		t.Fatalf("the eu lane exists on the default brokers: %v %v", missing, err)
	}
	if missing, err := defaultBus.TopicsMissing(ctx, []string{pooledLane}); err != nil || len(missing) != 0 {
		t.Fatalf("the pooled lane is not on the default brokers: %v %v", missing, err)
	}
	if err := routedBus.Publish(ctx, euLane, []byte(eu), []byte("eu result")); err != nil {
		t.Fatal(err)
	}
	if err := routedBus.Publish(ctx, lane(usTargets), []byte(us), []byte("us result")); !errors.Is(err, ErrResidencyUnaccounted) {
		t.Fatalf("the us tenant's lane was published: %v", err)
	}
	// Collector registration names the brokers each tenant's lanes run on.
	if plane, brokers, err := bus.LaneBrokers(ctx, euTargets.BusNamespace); err != nil || plane != "eu" ||
		strings.Join(brokers, ",") != strings.Join(euBrokers, ",") {
		t.Fatalf("eu lane brokers = %s %v %v", plane, brokers, err)
	}
	if _, brokers, err := bus.LaneBrokers(ctx, BusNamespace(fmt.Sprintf("residency-pooled-%d", stamp))); err != nil || brokers != nil {
		t.Fatalf("the pooled tenant's lanes are not on the default bus: %v %v", brokers, err)
	}
	if _, _, err := bus.LaneBrokers(ctx, usTargets.BusNamespace); !errors.Is(err, ErrResidencyUnaccounted) {
		t.Fatalf("the us tenant's lanes were given brokers: %v", err)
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
