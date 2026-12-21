// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenancy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Isolation models (F52, S-T2). Pooled is the default and stays core: shared
// stores, logical tenant_id scoping enforced at the storage+query layer.
// Siloed and hybrid are the stronger physical models (ee/, MSP bands):
//
//	pooled — shared Postgres (RLS), shared ClickHouse (tenant_id partition),
//	         shared bus topics (tenant-keyed), shared object store
//	         (tenant/<id>/ key prefix).
//	siloed — per-tenant Postgres SCHEMA (tenant-owned tables copied, RLS
//	         recreated — schema isolation on top of, not instead of, the GUC
//	         policies), per-tenant ClickHouse DATABASE (optionally on a
//	         residency-pinned data plane), per-tenant bus topic namespace,
//	         per-tenant object key namespace.
//	hybrid — shared control/config plane (pooled Postgres) with isolated DATA
//	         planes (ClickHouse database, bus namespace, object namespace).
//
// The MODEL is core vocabulary (config, migrations, the tenant record); the
// siloed/hybrid IMPLEMENTATION (provisioner + router) lives in ee/silo and is
// attached at the main.go seam when the license grants siloed_isolation.
type IsolationModel string

// The three isolation models.
const (
	IsolationPooled IsolationModel = "pooled"
	IsolationSiloed IsolationModel = "siloed"
	IsolationHybrid IsolationModel = "hybrid"
)

// ValidIsolationModel reports whether m names a known model ("" = pooled).
func ValidIsolationModel(m string) bool {
	switch IsolationModel(m) {
	case IsolationPooled, IsolationSiloed, IsolationHybrid, "":
		return true
	default:
		return false
	}
}

// Targets is where one tenant's data lives — the routing answer for every
// store. Zero values mean "the shared (pooled) target".
type Targets struct {
	Model IsolationModel
	// PGSchema is the tenant's Postgres schema ("" = public/pooled). Set only
	// for siloed tenants; hybrid keeps control state pooled.
	PGSchema string
	// CHDatabase is the tenant's ClickHouse database ("" = the shared one).
	CHDatabase string
	// CHBaseURL pins the tenant's ClickHouse data plane ("" = the deployment
	// default) — the S-T2 residency mechanism.
	CHBaseURL string
	// BusNamespace namespaces the tenant's bus topics ("" = shared topics).
	BusNamespace string
	// ObjectPrefix overrides the object-store key namespace ("" = the
	// standard tenant/<id>/ prefix).
	ObjectPrefix string
	// Residency is the operator-facing data-plane name ("" = default).
	Residency string
	// StorePlacement maps each store holding a pinned tenant's data to
	// "pinned", "in_region" or "unaccounted" (FX-48, F34; nil = unpinned).
	StorePlacement map[string]string
}

// Router resolves a tenant's isolation targets. Implementations MUST fail
// closed: a routing error must surface as an error, never silently degrade a
// siloed tenant to the pooled stores (the S-T2 watch-out — a pooled query
// must never touch a siloed tenant's data and vice versa).
type Router interface {
	// TargetsFor resolves where tenantID's data lives.
	TargetsFor(ctx context.Context, tenantID string) (Targets, error)
	// BusNamespaces lists every namespace with isolated bus topics (consumer
	// fan-out at startup).
	BusNamespaces(ctx context.Context) ([]string, error)
	// BusNamespaceTenants maps each isolated bus namespace to its tenant id —
	// the consumer side's AUTHORITATIVE tenant for records arriving on that
	// lane (TENANT-101: a namespaced lane is single-tenant by construction,
	// so the lane, not the payload, names the tenant).
	BusNamespaceTenants(ctx context.Context) (map[string]string, error)
}

// PooledRouter is the core default: every tenant routes to the shared stores.
type PooledRouter struct{}

// TargetsFor returns the pooled (zero) targets.
func (PooledRouter) TargetsFor(context.Context, string) (Targets, error) {
	return Targets{Model: IsolationPooled}, nil
}

// BusNamespaces lists every active tenant's lane namespace (DPR-049).
func (PooledRouter) BusNamespaces(ctx context.Context) ([]string, error) {
	tenants, err := PooledRouter{}.BusNamespaceTenants(ctx)
	if err != nil || len(tenants) == 0 {
		return nil, err
	}
	out := make([]string, 0, len(tenants))
	for ns := range tenants {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out, nil
}

// BusNamespaceTenants (DPR-049): even without the commercial router every
// active tenant owns a namespaced bus lane, because strict-lane mode (the
// multi-tenant/regulated default) refuses agent-published planes on the
// shared lane. The lister is installed by the control plane from its tenant
// registry; without one there are no tenant lanes (single-tenant dev).
func (PooledRouter) BusNamespaceTenants(ctx context.Context) (map[string]string, error) {
	pooledListerMu.RLock()
	fn := pooledLister
	pooledListerMu.RUnlock()
	if fn == nil {
		return nil, nil
	}
	return fn(ctx)
}

// NamespaceLister returns the active tenants' bus namespaces mapped to their
// tenant ids (BusNamespaceFor(slug) → id).
type NamespaceLister func(ctx context.Context) (map[string]string, error)

var (
	pooledListerMu sync.RWMutex
	pooledLister   NamespaceLister
)

// SetPooledNamespaceLister installs the tenant-registry lister the pooled
// router answers lane questions with (DPR-049).
func SetPooledNamespaceLister(fn NamespaceLister) {
	pooledListerMu.Lock()
	pooledLister = fn
	pooledListerMu.Unlock()
}

// BusNamespaceFor is the one definition of a tenant's bus namespace
// (probectl.<namespace>.<lane>): "t-" + slug, for pooled and siloed tenants
// alike (DPR-049).
func BusNamespaceFor(slug string) string { return "t-" + slug }

// ErrDDLLoginRequired refuses a siloed tenant's Postgres provisioning on a
// control plane that has no migration login: the serve login is
// least-privilege (TEN-01) and cannot create the silo schema. An operator-
// fixable deployment precondition, not an internal failure.
var ErrDDLLoginRequired = errors.New("siloed isolation runs its Postgres DDL as the migration login: set PROBECTL_MIGRATE_DATABASE_URL on the control plane (TEN-01)")

// SiloObjectPrefix is the one definition of a siloed or hybrid tenant's
// object-store key namespace, silo/<tenant-id> (a pooled tenant keeps the
// standard tenant/<id>/ prefix).
func SiloObjectPrefix(tenantID string) string { return "silo/" + strings.ToLower(tenantID) }

// DeclaredRouter answers from an isolation model declared in local
// configuration, for a process that serves one tenant and cannot read the
// tenant registry: an agent, which takes no configuration from the control
// plane (docs/adr/config-push.md). Only the object namespace follows the
// model; an agent publishes on the bus lane its own configuration names.
type DeclaredRouter struct{ Model IsolationModel }

// TargetsFor returns the declared model and, for siloed and hybrid, the
// tenant's silo object namespace.
func (r DeclaredRouter) TargetsFor(_ context.Context, tenantID string) (Targets, error) {
	t := Targets{Model: r.Model}
	if t.Model == "" {
		t.Model = IsolationPooled
	}
	if t.Model == IsolationSiloed || t.Model == IsolationHybrid {
		t.ObjectPrefix = SiloObjectPrefix(tenantID)
	}
	return t, nil
}

// BusNamespaces lists no lanes: the declaring process publishes on its own.
func (DeclaredRouter) BusNamespaces(context.Context) ([]string, error) { return nil, nil }

// BusNamespaceTenants maps no lanes (see BusNamespaces).
func (DeclaredRouter) BusNamespaceTenants(context.Context) (map[string]string, error) {
	return nil, nil
}

var (
	routerMu sync.RWMutex
	router   Router = PooledRouter{}
)

// SetRouter installs the deployment's isolation router. Called once at the
// main.go attach seam when the silo feature is licensed; the core-only build
// never calls it and stays pooled.
func SetRouter(r Router) {
	if r == nil {
		r = PooledRouter{}
	}
	routerMu.Lock()
	router = r
	routerMu.Unlock()
}

// CurrentRouter returns the installed router (pooled by default).
func CurrentRouter() Router {
	routerMu.RLock()
	defer routerMu.RUnlock()
	return router
}

// identRe is the shape a routed Postgres schema name must have (defense in
// depth — schemas are derived from UUIDs by the provisioner, never from user
// input, but InTenant still refuses anything else).
var identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// pgSchemaFor resolves the tenant's Postgres schema via the router, failing
// closed on routing errors or malformed schema names.
func pgSchemaFor(ctx context.Context, tenantID string) (string, error) {
	t, err := CurrentRouter().TargetsFor(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("tenancy: resolve isolation targets for %s: %w", tenantID, err)
	}
	if t.PGSchema == "" {
		return "", nil
	}
	if !identRe.MatchString(t.PGSchema) {
		return "", fmt.Errorf("tenancy: refusing malformed schema name %q", t.PGSchema)
	}
	return t.PGSchema, nil
}
