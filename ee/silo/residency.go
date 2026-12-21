// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// Residency enforcement (FX-48, F34).
//
// A residency plane used to pin only a tenant's ClickHouse database; its
// Postgres control state, metrics, objects and bus traffic stayed on the
// deployment's shared services wherever those ran. Now every store that holds
// a pinned tenant's data must be accounted for by the tenant's plane: pinned
// to it (ClickHouse by PROBECTL_DATAPLANES, objects by
// PROBECTL_DATAPLANE_OBJECTSTORE_DIRS), or declared by the operator as running
// in that plane's region (PROBECTL_DATAPLANE_IN_REGION). A pinned tenant whose
// plane leaves any store unaccounted is quarantined (fail closed), its object
// keys are refused, and its isolation view lists each store's placement.

// The stores that hold a pinned tenant's data.
const (
	StoreClickHouse = "clickhouse"
	StorePostgres   = "postgres"
	StoreObjects    = "objects"
	StoreBus        = "bus"
	StoreMetrics    = "metrics"
)

// Placements a store can have on a plane.
const (
	PlacementPinned      = "pinned"
	PlacementInRegion    = "in_region"
	PlacementUnaccounted = "unaccounted"
)

var residencyStores = []string{StoreClickHouse, StorePostgres, StoreObjects, StoreBus, StoreMetrics}

// attestable stores are the shared services an operator may declare in-region.
var attestable = map[string]bool{StorePostgres: true, StoreObjects: true, StoreBus: true, StoreMetrics: true}

// ErrResidencyUnaccounted refuses an object operation its plane cannot hold.
var ErrResidencyUnaccounted = errors.New("silo: the tenant's residency plane does not account for this store")

// ConfigureResidency applies the per-plane object stores and in-region
// declarations to planes parsed from PROBECTL_DATAPLANES.
func ConfigureResidency(planes map[string]DataPlane, objectDirs, inRegion string) error {
	dirs, err := parsePlaneList("PROBECTL_DATAPLANE_OBJECTSTORE_DIRS", objectDirs)
	if err != nil {
		return err
	}
	for name, dir := range dirs {
		plane, ok := planes[name]
		if !ok {
			return fmt.Errorf("silo: PROBECTL_DATAPLANE_OBJECTSTORE_DIRS names unknown plane %q", name)
		}
		if !filepath.IsAbs(dir) {
			return fmt.Errorf("silo: plane %q object store directory must be absolute", name)
		}
		store, err := objectstore.NewFS(dir)
		if err != nil {
			return fmt.Errorf("silo: plane %q object store: %w", name, err)
		}
		plane.Objects, plane.ObjectsDir = store, dir
		planes[name] = plane
	}
	declared, err := parsePlaneList("PROBECTL_DATAPLANE_IN_REGION", inRegion)
	if err != nil {
		return err
	}
	for name, list := range declared {
		plane, ok := planes[name]
		if !ok {
			return fmt.Errorf("silo: PROBECTL_DATAPLANE_IN_REGION names unknown plane %q", name)
		}
		plane.InRegion = map[string]bool{}
		for _, store := range strings.Split(list, ",") {
			store = strings.TrimSpace(store)
			if !attestable[store] {
				return fmt.Errorf("silo: plane %q declares unknown store %q (postgres, objects, bus or metrics)", name, store)
			}
			if store == StoreObjects && plane.Objects != nil {
				return fmt.Errorf("silo: plane %q both pins and declares its object store", name)
			}
			plane.InRegion[store] = true
		}
		planes[name] = plane
	}
	return nil
}

// parsePlaneList parses "plane=value[;plane=value...]".
func parsePlaneList(key, raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(strings.TrimSpace(raw), ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("silo: malformed %s entry %q (want plane=value)", key, part)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("silo: %s names plane %q twice", key, name)
		}
		out[name] = value
	}
	return out, nil
}

// Placement reports, store by store, where this plane keeps a pinned
// tenant's data.
func (p DataPlane) Placement() map[string]string {
	out := make(map[string]string, len(residencyStores))
	for _, store := range residencyStores {
		switch {
		case store == StoreClickHouse && p.CHURL != "":
			out[store] = PlacementPinned
		case store == StoreObjects && p.Objects != nil:
			out[store] = PlacementPinned
		case store == StoreBus && p.Bus != nil:
			out[store] = PlacementPinned
		case store == StoreMetrics && p.TSDB != nil:
			out[store] = PlacementPinned
		case p.InRegion[store]:
			out[store] = PlacementInRegion
		default:
			out[store] = PlacementUnaccounted
		}
	}
	return out
}

// Unaccounted lists the stores this plane leaves outside its region.
func (p DataPlane) Unaccounted() []string {
	var out []string
	for store, placement := range p.Placement() {
		if placement == PlacementUnaccounted {
			out = append(out, store)
		}
	}
	sort.Strings(out)
	return out
}

// residencyObjects places each tenant's object keys on its plane.
type residencyObjects struct {
	planes    map[string]DataPlane
	residency func(ctx context.Context, tenantID string) (string, error)
}

// StoreFor returns the plane's object store, nil (the default) for an
// unpinned tenant or a plane that declares the default in-region, and a
// refusal for a plane that cannot hold objects.
func (r residencyObjects) StoreFor(ctx context.Context, tenantID string) (objectstore.Store, error) {
	name, err := r.residency(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return nil, nil
	}
	plane, ok := r.planes[name]
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: plane %q is not configured", ErrResidencyUnaccounted, name)
	case plane.Objects != nil:
		return plane.Objects, nil
	case plane.InRegion[StoreObjects]:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: objects on plane %q", ErrResidencyUnaccounted, name)
	}
}

// Stores lists every plane's own object store.
func (r residencyObjects) Stores() []objectstore.Store {
	names := make([]string, 0, len(r.planes))
	for name := range r.planes {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []objectstore.Store
	for _, name := range names {
		if store := r.planes[name].Objects; store != nil {
			out = append(out, store)
		}
	}
	return out
}

// ConfigurePlaneBuses gives each plane named in PROBECTL_DATAPLANE_BUS_BROKERS
// ("plane=broker,broker[;plane=...]") its own bus, built by open. Unknown
// planes, empty broker lists and a plane that both pins and declares its bus
// are refused.
func ConfigurePlaneBuses(planes map[string]DataPlane, raw string, open func(brokers []string) (bus.Bus, error)) error {
	entries, err := parsePlaneList("PROBECTL_DATAPLANE_BUS_BROKERS", raw)
	if err != nil {
		return err
	}
	for name, list := range entries {
		plane, ok := planes[name]
		if !ok {
			return fmt.Errorf("silo: PROBECTL_DATAPLANE_BUS_BROKERS names unknown plane %q", name)
		}
		var brokers []string
		for _, broker := range strings.Split(list, ",") {
			if broker = strings.TrimSpace(broker); broker != "" {
				brokers = append(brokers, broker)
			}
		}
		if len(brokers) == 0 {
			return fmt.Errorf("silo: plane %q names no bus brokers", name)
		}
		if plane.InRegion[StoreBus] {
			return fmt.Errorf("silo: plane %q both pins and declares its bus", name)
		}
		b, err := open(brokers)
		if err != nil {
			return fmt.Errorf("silo: plane %q bus: %w", name, err)
		}
		plane.Bus, plane.BusBrokers = b, brokers
		planes[name] = plane
	}
	return nil
}

// residencyBusIndexTTL bounds how long a namespace's plane is reused before
// the tenant registry is read again; a namespace not yet indexed refreshes at
// once.
const residencyBusIndexTTL = 5 * time.Second

// residencyBus places each tenant namespace's lanes on its plane's bus.
type residencyBus struct {
	planes map[string]DataPlane
	index  func(ctx context.Context) (map[string]string, error)
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]string
	built time.Time
}

// BusFor returns the plane's bus, nil (the default) for an unpinned tenant or
// a plane that declares the default bus in-region, and a refusal for a plane
// that cannot carry the lane or a namespace no tenant owns.
func (r *residencyBus) BusFor(ctx context.Context, namespace string) (bus.Bus, error) {
	_, plane, err := r.planeFor(ctx, namespace)
	if err != nil || plane == nil {
		return nil, err
	}
	return plane.Bus, nil
}

// LaneBrokers names the plane and brokers a namespace's lanes run on when the
// plane has its own; none when they run on the default bus.
func (r *residencyBus) LaneBrokers(ctx context.Context, namespace string) (string, []string, error) {
	residency, plane, err := r.planeFor(ctx, namespace)
	if err != nil || plane == nil {
		return residency, nil, err
	}
	return residency, plane.BusBrokers, nil
}

// planeFor returns the residency plane whose own bus carries namespace's
// lanes, or no plane when the default bus carries them.
func (r *residencyBus) planeFor(ctx context.Context, namespace string) (string, *DataPlane, error) {
	residency, known, err := r.lookup(ctx, namespace)
	if err != nil {
		return "", nil, err
	}
	if !known {
		return "", nil, fmt.Errorf("%w: no tenant owns bus namespace %q", ErrResidencyUnaccounted, namespace)
	}
	if residency == "" {
		return "", nil, nil
	}
	plane, ok := r.planes[residency]
	switch {
	case !ok:
		return residency, nil, fmt.Errorf("%w: plane %q is not configured", ErrResidencyUnaccounted, residency)
	case plane.Bus != nil:
		return residency, &plane, nil
	case plane.InRegion[StoreBus]:
		return residency, nil, nil
	default:
		return residency, nil, fmt.Errorf("%w: the bus on plane %q", ErrResidencyUnaccounted, residency)
	}
}

func (r *residencyBus) lookup(ctx context.Context, namespace string) (string, bool, error) {
	r.mu.Lock()
	residency, known := r.cache[namespace]
	fresh := r.now().Sub(r.built) < residencyBusIndexTTL
	r.mu.Unlock()
	if known && fresh {
		return residency, true, nil
	}
	index, err := r.index(ctx)
	if err != nil {
		return "", false, err
	}
	r.mu.Lock()
	r.cache, r.built = index, r.now()
	r.mu.Unlock()
	residency, known = index[namespace]
	return residency, known, nil
}

// Buses names every plane's own bus.
func (r *residencyBus) Buses() map[string]bus.Bus {
	out := map[string]bus.Bus{}
	for name, plane := range r.planes {
		if plane.Bus != nil {
			out[name] = plane.Bus
		}
	}
	return out
}

// InstallResidencyBus routes every routed bus's tenant lanes by the residency
// the router reads from the tenant registry.
func InstallResidencyBus(router *Router, planes map[string]DataPlane) {
	bus.SetNamespaceRouter(&residencyBus{planes: planes, index: router.NamespaceResidencies, now: time.Now})
}

// ConfigurePlaneTSDBs gives each plane named in PROBECTL_DATAPLANE_TSDB_URLS
// ("plane=url[;plane=url]") its own TSDB, opened by open. Unknown planes and
// a plane that both pins and declares its metrics are refused.
func ConfigurePlaneTSDBs(planes map[string]DataPlane, raw string, open func(plane, url string) (tsdb.Writer, *promapi.Upstream, error)) error {
	entries, err := parsePlaneList("PROBECTL_DATAPLANE_TSDB_URLS", raw)
	if err != nil {
		return err
	}
	for name, endpoint := range entries {
		plane, ok := planes[name]
		if !ok {
			return fmt.Errorf("silo: PROBECTL_DATAPLANE_TSDB_URLS names unknown plane %q", name)
		}
		if plane.InRegion[StoreMetrics] {
			return fmt.Errorf("silo: plane %q both pins and declares its metrics", name)
		}
		writer, upstream, err := open(name, endpoint)
		if err != nil {
			return fmt.Errorf("silo: plane %q tsdb: %w", name, err)
		}
		plane.TSDB, plane.TSDBUpstream, plane.TSDBURL = writer, upstream, endpoint
		planes[name] = plane
	}
	return nil
}

// residencyMetrics places each tenant's series, and the PromQL reads of them,
// on its plane's TSDB.
type residencyMetrics struct {
	planes    map[string]DataPlane
	residency func(ctx context.Context, tenantID string) (string, error)
}

// plane returns the plane whose own TSDB holds tenantID's series, no plane
// for an unpinned tenant or a plane that declares the default TSDB
// in-region, and a refusal for a plane that cannot hold them.
func (r residencyMetrics) plane(ctx context.Context, tenantID string) (*DataPlane, error) {
	residency, err := r.residency(ctx, tenantID)
	if err != nil || residency == "" {
		return nil, err
	}
	plane, ok := r.planes[residency]
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: plane %q is not configured", ErrResidencyUnaccounted, residency)
	case plane.TSDB != nil:
		return &plane, nil
	case plane.InRegion[StoreMetrics]:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: the metrics store on plane %q", ErrResidencyUnaccounted, residency)
	}
}

// WriterFor returns the plane's TSDB writer, nil for the default TSDB.
func (r residencyMetrics) WriterFor(ctx context.Context, tenantID string) (tsdb.Writer, error) {
	plane, err := r.plane(ctx, tenantID)
	if err != nil || plane == nil {
		return nil, err
	}
	return plane.TSDB, nil
}

// UpstreamFor returns the plane's PromQL upstream, nil for the default one.
func (r residencyMetrics) UpstreamFor(ctx context.Context, tenantID string) (*promapi.Upstream, error) {
	plane, err := r.plane(ctx, tenantID)
	if err != nil || plane == nil {
		return nil, err
	}
	return plane.TSDBUpstream, nil
}

// Writers names every plane's own TSDB writer.
func (r residencyMetrics) Writers() map[string]tsdb.Writer {
	out := map[string]tsdb.Writer{}
	for name, plane := range r.planes {
		if plane.TSDB != nil {
			out[name] = plane.TSDB
		}
	}
	return out
}

// Upstreams names every plane's own PromQL upstream.
func (r residencyMetrics) Upstreams() map[string]*promapi.Upstream {
	out := map[string]*promapi.Upstream{}
	for name, plane := range r.planes {
		if plane.TSDBUpstream != nil {
			out[name] = plane.TSDBUpstream
		}
	}
	return out
}

// InstallResidencyMetrics routes every routed TSDB writer's series and every
// PromQL upstream's reads by the residency the router reads from the tenant
// registry.
func InstallResidencyMetrics(router *Router, planes map[string]DataPlane) {
	metrics := residencyMetrics{planes: planes, residency: router.PinnedResidency}
	tsdb.SetTenantRouter(metrics)
	promapi.SetUpstreamRouter(metrics)
}

// InstallResidencyObjects routes every routed object store's tenant keys by
// the residency router reads from the tenant registry.
func InstallResidencyObjects(router *Router, planes map[string]DataPlane) {
	objectstore.SetTenantRouter(residencyObjects{planes: planes, residency: router.Residency})
}
