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

	"github.com/ctlplne/probectl/internal/objectstore"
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

// InstallResidencyObjects routes every routed object store's tenant keys by
// the residency router reads from the tenant registry.
func InstallResidencyObjects(router *Router, planes map[string]DataPlane) {
	objectstore.SetTenantRouter(residencyObjects{planes: planes, residency: router.Residency})
}
