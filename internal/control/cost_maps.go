// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A tenant's own cost maps (FX-48, F41). The deployment-wide maps are refused
// in the multi-tenant and regulated profiles because they would
// cross-attribute tenants that share a prefix, which left those tenants'
// dollar totals at zero. A tenant's own zone, owner and budget maps price and
// attribute only its own flows, so every profile accepts them. Reads need
// metrics.read like the summary; writes need tenant.write. Each write is
// audited in its transaction and reloads the tenant's maps on this replica
// at once; every replica reloads all tenants each costMapsRefresh.

// permTenantWrite is "Modify tenant settings".
const permTenantWrite = "tenant.write"

// costMapsRefresh is how often a replica reloads every tenant's cost maps.
const costMapsRefresh = 30 * time.Second

func (s *Server) costMapsRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/cost/maps", s.handleGetCostMaps, ai.PermMetricsRead},
		{http.MethodPut, "/v1/cost/maps", s.handlePutCostMaps, permTenantWrite},
	}
}

// handleGetCostMaps serves GET /v1/cost/maps: the caller's tenant's own maps,
// empty at revision 0 when it has none.
func (s *Server) handleGetCostMaps(w http.ResponseWriter, r *http.Request) error {
	var maps store.TenantCostMaps
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			maps, err = (store.CostMaps{}).Get(ctx, sc)
			return err
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, maps)
	return nil
}

// handlePutCostMaps serves PUT /v1/cost/maps.
func (s *Server) handlePutCostMaps(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.costEngine == nil {
		return apierror.Conflict("cost attribution is turned off on this deployment (PROBECTL_COST_ENABLED=false)")
	}
	if s.pool == nil {
		return apierror.Unavailable("cost maps need the control-plane database")
	}
	var req store.TenantCostMaps
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Revision < 0 {
		return apierror.Validation("revision must be the one you read, 0 for a tenant with no maps")
	}
	if _, err := cost.ParseTenantMaps(cost.TenantMaps{Zones: req.Zones, Services: req.Services, Budgets: req.Budgets}); err != nil {
		return apierror.Validation(err.Error())
	}
	var saved store.TenantCostMaps
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if saved, err = (store.CostMaps{}).Put(ctx, sc, req); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "cost.maps_update", tenant, map[string]any{
			"revision": saved.Revision, "zones_set": saved.Zones != "", "services_set": saved.Services != "",
			"budgets_set": saved.Budgets != "",
		})
	}); err != nil {
		return err
	}
	if err := loadTenantCostMaps(r.Context(), s.pool, s.costEngine, tenant); err != nil {
		s.log.Warn("cost: reload of tenant maps failed; the next refresh retries", "tenant_id", tenant, "error", err)
	}
	writeJSON(w, http.StatusOK, saved)
	return nil
}

// loadTenantCostMaps reads tenant's maps under its RLS scope into engine. A
// stored set that no longer validates leaves the tenant on the deployment's
// maps and is reported.
func loadTenantCostMaps(ctx context.Context, pool *pgxpool.Pool, engine *cost.Engine, tenant string) error {
	var maps store.TenantCostMaps
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		maps, err = (store.CostMaps{}).Get(ctx, sc)
		return err
	}); err != nil {
		return err
	}
	rules, err := cost.ParseTenantMaps(cost.TenantMaps{Zones: maps.Zones, Services: maps.Services, Budgets: maps.Budgets})
	if err != nil {
		engine.SetTenantRules(tenant, cost.TenantRules{})
		return err
	}
	engine.SetTenantRules(tenant, rules)
	return nil
}

// CostMapsRefresher keeps one replica's cost engine in step with every
// tenant's own maps.
type CostMapsRefresher struct {
	pool        *pgxpool.Pool
	engine      *cost.Engine
	log         *slog.Logger
	interval    time.Duration
	listTenants func(context.Context) ([]store.Tenant, error)
	loaded      map[string]bool

	// restore rebuilds a tenant's month-to-date totals from the flow store
	// (F41); attempts and secondPass schedule it, off the refresh path.
	restore    func(context.Context, string) (int, error)
	attempts   map[string]costRestoreAttempt
	secondPass time.Duration
	restoring  atomic.Bool
}

// costRestoreAttempt is when a tenant was first restored and how many passes
// have succeeded.
type costRestoreAttempt struct {
	first time.Time
	done  int
}

// NewCostMapsRefresher builds the refresher over a non-nil engine.
func NewCostMapsRefresher(pool *pgxpool.Pool, engine *cost.Engine, log *slog.Logger) *CostMapsRefresher {
	if log == nil {
		log = slog.Default()
	}
	return &CostMapsRefresher{
		pool: pool, engine: engine, log: log, interval: costMapsRefresh, loaded: map[string]bool{},
		listTenants: func(ctx context.Context) ([]store.Tenant, error) { return store.NewTenants(pool).List(ctx) },
	}
}

// WithHistoryRestore rebuilds each active tenant's month-to-date totals from
// the flow store when the tenant is first seen and once more after a delay,
// for flows that reached the store late (FX-48, F41).
func (r *CostMapsRefresher) WithHistoryRestore(restore func(context.Context, string) (int, error)) *CostMapsRefresher {
	r.restore = restore
	return r
}

// Run syncs at once and then every interval until ctx ends.
func (r *CostMapsRefresher) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if err := r.Sync(ctx); err != nil {
			r.log.Warn("cost: maps refresh failed; retrying", "error", err)
		}
		r.restoreInBackground(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Sync loads each active tenant's maps and drops those of a tenant that is
// gone, suspended or quarantined.
func (r *CostMapsRefresher) Sync(ctx context.Context) error {
	tenants, err := r.listTenants(ctx)
	if err != nil {
		return err
	}
	active := map[string]bool{}
	for _, t := range tenants {
		if t.Status != "active" || tenancy.CheckQuarantine(t.ID) != nil {
			continue
		}
		active[t.ID] = true
		if err := loadTenantCostMaps(ctx, r.pool, r.engine, t.ID); err != nil {
			r.log.Warn("cost: tenant maps unavailable", "tenant_id", t.ID, "error", err)
			continue
		}
		r.loaded[t.ID] = true
	}
	for id := range r.loaded {
		if !active[id] {
			r.engine.SetTenantRules(id, cost.TenantRules{})
			delete(r.loaded, id)
		}
	}
	return nil
}

// restoreInBackground runs RestoreDue for the tenants whose maps are loaded,
// one run at a time and off the refresh path, so a slow flow store never holds
// up the maps.
func (r *CostMapsRefresher) restoreInBackground(ctx context.Context) {
	if r.restore == nil || !r.restoring.CompareAndSwap(false, true) {
		return
	}
	tenants := make([]string, 0, len(r.loaded))
	for id := range r.loaded {
		tenants = append(tenants, id)
	}
	sort.Strings(tenants)
	go func() {
		defer r.restoring.Store(false)
		r.RestoreDue(ctx, tenants)
	}()
}

// RestoreDue restores each tenant that is due: once when first seen and once
// more after the second-pass delay. A failed read is tried again on a later
// refresh; a tenant no longer listed is forgotten.
func (r *CostMapsRefresher) RestoreDue(ctx context.Context, tenants []string) {
	if r.restore == nil {
		return
	}
	if r.attempts == nil {
		r.attempts = map[string]costRestoreAttempt{}
	}
	wait := r.secondPass
	if wait <= 0 {
		wait = costRestoreSecondPass
	}
	now := time.Now()
	seen := map[string]bool{}
	for _, tenant := range tenants {
		seen[tenant] = true
		attempt := r.attempts[tenant]
		if attempt.done >= 2 || (attempt.done == 1 && now.Sub(attempt.first) < wait) || ctx.Err() != nil {
			continue
		}
		n, err := r.restore(ctx, tenant)
		if err != nil {
			r.log.Warn("cost: restoring totals from the flow store failed; retrying", "tenant_id", tenant, "error", err)
			continue
		}
		if attempt.done == 0 {
			attempt.first = now
		}
		attempt.done++
		r.attempts[tenant] = attempt
		r.log.Info("cost: restored month-to-date totals from the flow store", "tenant_id", tenant, "groups", n, "pass", attempt.done)
	}
	for tenant := range r.attempts {
		if !seen[tenant] {
			delete(r.attempts, tenant)
		}
	}
}
