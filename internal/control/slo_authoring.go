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
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Tenant-authored SLOs (FX-48, F42). A tenant creates, reads, edits and
// deletes its own OpenSLO v1 definitions; the engine evaluates them beside
// the deployment's PROBECTL_SLO_DIR definitions, which keep their names.
// Reads need metrics.read, like the statuses. Writes need alert.write,
// because a definition raises burn-rate alerts. Each write is audited in the
// same transaction and reloads the tenant's definitions in this replica at
// once; every replica reloads all tenants each sloDefinitionRefresh.

// sloDefinitionRefresh is how often a replica reloads every tenant's
// authored definitions, so a write on another replica reaches this one.
const sloDefinitionRefresh = 30 * time.Second

type sloDefinitionRequest struct {
	// Document is one OpenSLO v1 SLO document, YAML or JSON.
	Document string `json:"document"`
	// Revision is the revision the caller read; an edit of an older one is
	// refused. Ignored on create.
	Revision int `json:"revision,omitempty"`
}

// sloAuthoringTenant is the caller's tenant when SLO authoring can run.
func (s *Server) sloAuthoringTenant(r *http.Request) (string, error) {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return "", err
	}
	if s.sloEngine == nil {
		return "", apierror.Conflict("SLOs are turned off on this deployment (PROBECTL_SLO_ENABLED=false)")
	}
	if s.pool == nil {
		return "", apierror.Unavailable("SLO authoring needs the control-plane database")
	}
	return tenant, nil
}

// parseSLODefinition validates the request's document for tenant.
func (s *Server) parseSLODefinition(r *http.Request, tenant string) (sloDefinitionRequest, slo.SLO, string, error) {
	var req sloDefinitionRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, slo.SLO{}, "", err
	}
	def, canonical, err := slo.ParseAuthored([]byte(req.Document), tenant)
	if err != nil {
		return req, slo.SLO{}, "", apierror.Validation(err.Error())
	}
	return req, def, canonical, nil
}

// handleListSLODefinitions serves GET /v1/slos/definitions: the caller's
// tenant's own definitions with their documents and revisions.
func (s *Server) handleListSLODefinitions(w http.ResponseWriter, r *http.Request) error {
	items := []store.SLODefinition{}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			list, err := (store.SLODefinitions{}).List(ctx, sc)
			if list != nil {
				items = list
			}
			return err
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// handleGetSLODefinition serves GET /v1/slos/definitions/{name}.
func (s *Server) handleGetSLODefinition(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.NotFound("SLO definition not found")
	}
	var def *store.SLODefinition
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		def, err = (store.SLODefinitions{}).Get(ctx, sc, r.PathValue("name"))
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, def)
	return nil
}

// handleCreateSLODefinition serves POST /v1/slos/definitions.
func (s *Server) handleCreateSLODefinition(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.sloAuthoringTenant(r)
	if err != nil {
		return err
	}
	_, def, canonical, err := s.parseSLODefinition(r, tenant)
	if err != nil {
		return err
	}
	if s.sloEngine.DeploymentSLONames(tenant)[def.Name] {
		return apierror.Conflict("a deployment SLO already uses the name " + def.Name)
	}
	var created *store.SLODefinition
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if created, err = (store.SLODefinitions{}).Create(ctx, sc, def.Name, canonical); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "slo.create", def.Name, sloAuditData(def, created.Revision))
	}); err != nil {
		return err
	}
	s.reloadTenantSLOs(r.Context(), tenant)
	w.Header().Set("Location", "/v1/slos/definitions/"+def.Name)
	writeJSON(w, http.StatusCreated, created)
	return nil
}

// handleUpdateSLODefinition serves PUT /v1/slos/definitions/{name}.
func (s *Server) handleUpdateSLODefinition(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.sloAuthoringTenant(r)
	if err != nil {
		return err
	}
	req, def, canonical, err := s.parseSLODefinition(r, tenant)
	if err != nil {
		return err
	}
	name := r.PathValue("name")
	if def.Name != name {
		return apierror.Validation("metadata.name must stay " + name + "; create a new SLO to rename one")
	}
	if req.Revision < 1 {
		return apierror.Validation("revision is required: send the revision you read")
	}
	var updated *store.SLODefinition
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if updated, err = (store.SLODefinitions{}).Update(ctx, sc, name, canonical, req.Revision); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "slo.update", name, sloAuditData(def, updated.Revision))
	}); err != nil {
		return err
	}
	s.reloadTenantSLOs(r.Context(), tenant)
	writeJSON(w, http.StatusOK, updated)
	return nil
}

// handleDeleteSLODefinition serves DELETE /v1/slos/definitions/{name}.
func (s *Server) handleDeleteSLODefinition(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.sloAuthoringTenant(r)
	if err != nil {
		return err
	}
	name := r.PathValue("name")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.SLODefinitions{}).Delete(ctx, sc, name); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "slo.delete", name, nil)
	}); err != nil {
		return err
	}
	s.reloadTenantSLOs(r.Context(), tenant)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func sloAuditData(def slo.SLO, revision int) map[string]any {
	return map[string]any{
		"service": def.Service, "objective": def.Objective, "window": def.Window.String(),
		"canary_type": def.CanaryType, "target": def.Target, "test_id": def.TestID, "revision": revision,
	}
}

// reloadTenantSLOs replaces tenant's authored definitions in this replica's
// engine. A failure leaves the previous set until the next refresh.
func (s *Server) reloadTenantSLOs(ctx context.Context, tenant string) {
	defs, err := loadTenantSLOs(ctx, s.pool, tenant, s.log)
	if err != nil {
		s.log.Warn("slo: reload of tenant definitions failed; the next refresh retries", "tenant_id", tenant, "error", err)
		return
	}
	s.sloEngine.SetTenantDefinitions(tenant, defs)
}

// loadTenantSLOs reads tenant's authored definitions under its RLS scope. A
// stored document that no longer validates is skipped and logged, so one bad
// row never hides a tenant's other SLOs.
func loadTenantSLOs(ctx context.Context, pool *pgxpool.Pool, tenant string, log *slog.Logger) ([]slo.SLO, error) {
	var rows []store.SLODefinition
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		rows, err = (store.SLODefinitions{}).List(ctx, sc)
		return err
	}); err != nil {
		return nil, err
	}
	defs := make([]slo.SLO, 0, len(rows))
	for _, row := range rows {
		def, _, err := slo.ParseAuthored([]byte(row.Document), tenant)
		if err != nil {
			log.Warn("slo: a stored definition no longer validates; it is not evaluated", "tenant_id", tenant, "slo", row.Name, "error", err)
			continue
		}
		defs = append(defs, def)
	}
	return defs, nil
}

// SLODefinitionRefresher keeps one replica's engine in step with every
// tenant's authored definitions.
type SLODefinitionRefresher struct {
	pool        *pgxpool.Pool
	engine      *slo.Engine
	log         *slog.Logger
	interval    time.Duration
	listTenants func(context.Context) ([]store.Tenant, error)
	loaded      map[string]bool
	// restore rebuilds one SLO's window from the metric store (FX-48, F42);
	// nil keeps live counting only. attempts tracks each tenant, SLO and
	// selector: restored when first seen and again at each later pass.
	restore  func(context.Context, string, slo.SLO) (int, error)
	attempts map[string]sloRestoreAttempt
	passes   []time.Duration // nil is restorePasses
	// metric reads each metric-source SLO's counters (FX-48, F42); nil
	// leaves them unread. metricRead is each one's last read minute.
	metric     func(context.Context, string, slo.SLO, time.Time, time.Time, bool) error
	metricRead map[string]time.Time
}

type sloRestoreAttempt struct {
	first time.Time
	done  int
}

// WithHistoryRestore rebuilds each SLO's window from the metric store when
// the refresher first sees it (at startup, or when a tenant creates one or
// changes what it selects), and again at each later pass (restorePasses) for
// results that reached the store late.
func (r *SLODefinitionRefresher) WithHistoryRestore(restore func(context.Context, string, slo.SLO) (int, error)) *SLODefinitionRefresher {
	r.restore = restore
	return r
}

// WithMetricSource reads metric-source SLOs from the metric store at every
// new minute: the first read backfills the window without paging, later reads
// cover the minutes since the last read and an overlap for late samples.
func (r *SLODefinitionRefresher) WithMetricSource(read func(context.Context, string, slo.SLO, time.Time, time.Time, bool) error) *SLODefinitionRefresher {
	r.metric = read
	return r
}

// NewSLODefinitionRefresher builds the refresher over a non-nil engine.
func NewSLODefinitionRefresher(pool *pgxpool.Pool, engine *slo.Engine, log *slog.Logger) *SLODefinitionRefresher {
	if log == nil {
		log = slog.Default()
	}
	return &SLODefinitionRefresher{
		pool: pool, engine: engine, log: log, interval: sloDefinitionRefresh, loaded: map[string]bool{},
		listTenants: func(ctx context.Context) ([]store.Tenant, error) { return store.NewTenants(pool).List(ctx) },
	}
}

// Run syncs at once and then every interval until ctx ends.
func (r *SLODefinitionRefresher) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if err := r.Sync(ctx); err != nil {
			r.log.Warn("slo: definition refresh failed; retrying", "error", err)
		}
		r.RestoreDue(ctx)
		r.MetricDue(ctx, time.Now())
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// RestoreDue rebuilds every SLO window not yet restored for its current
// selector, and repeats the restore at each later pass (restorePasses). The
// restore merges idempotently, so a later pass only adds results that reached
// the metric store late.
func (r *SLODefinitionRefresher) RestoreDue(ctx context.Context) {
	if r.restore == nil {
		return
	}
	if r.attempts == nil {
		r.attempts = map[string]sloRestoreAttempt{}
	}
	now := time.Now()
	seen := map[string]bool{}
	for tenant := range r.loaded {
		for _, def := range r.engine.SLOsFor(tenant) {
			key := strings.Join([]string{tenant, def.Name, def.CanaryType, def.Target, def.TestID}, "\x00")
			seen[key] = true
			attempt := r.attempts[key]
			if !restoreDue(r.passes, attempt.first, attempt.done, now) || ctx.Err() != nil {
				continue
			}
			if _, err := r.restore(ctx, tenant, def); err != nil {
				r.log.Warn("slo: history restore read failed; retrying", "tenant_id", tenant, "slo", def.Name, "error", err)
				continue
			}
			if attempt.done == 0 {
				attempt.first = now
			}
			attempt.done++
			r.attempts[key] = attempt
		}
	}
	for key := range r.attempts {
		if !seen[key] {
			delete(r.attempts, key)
		}
	}
}

// MetricDue reads every metric-source SLO whose last read is before the
// current minute. A failed read is retried at the next pass from where the
// last good one ended.
func (r *SLODefinitionRefresher) MetricDue(ctx context.Context, now time.Time) {
	if r.metric == nil {
		return
	}
	if r.metricRead == nil {
		r.metricRead = map[string]time.Time{}
	}
	through := now.UTC().Truncate(time.Minute)
	seen := map[string]bool{}
	for tenant := range r.loaded {
		for _, def := range r.engine.SLOsFor(tenant) {
			if def.Metric == nil || ctx.Err() != nil {
				continue
			}
			key := strings.Join([]string{tenant, def.Name, def.Metric.String()}, "\x00")
			seen[key] = true
			last, read := r.metricRead[key]
			if read && !through.After(last) {
				continue
			}
			from := through.Add(-def.Window)
			if read {
				from = last.Add(-metricSLOOverlap)
			}
			if err := r.metric(ctx, tenant, def, from, through, read); err != nil {
				r.log.Warn("slo: metric read failed; retrying", "tenant_id", tenant, "slo", def.Name, "error", err)
				continue
			}
			r.metricRead[key] = through
		}
	}
	for key := range r.metricRead {
		if !seen[key] {
			delete(r.metricRead, key)
		}
	}
}

// Sync loads each active tenant's definitions and drops those of a tenant
// that is gone, suspended or quarantined. A tenant whose read fails keeps
// its previous set.
func (r *SLODefinitionRefresher) Sync(ctx context.Context) error {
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
		defs, err := loadTenantSLOs(ctx, r.pool, t.ID, r.log)
		if err != nil {
			r.log.Warn("slo: tenant definitions unavailable; keeping the previous set", "tenant_id", t.ID, "error", err)
			continue
		}
		r.engine.SetTenantDefinitions(t.ID, defs)
		r.loaded[t.ID] = true
	}
	for id := range r.loaded {
		if !active[id] {
			r.engine.SetTenantDefinitions(id, nil)
			delete(r.loaded, id)
		}
	}
	return nil
}
