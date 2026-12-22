// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Segmentation restore (FX-48, F43): after a restart, each tenant's live
// validator state (verdicts, violation evidence, coverage) is rebuilt from up
// to 30 days of the flows the flow store kept, read back as conversations
// through the tenant-scoped flow store.

// complianceRefresh is how often a replica lists the tenants, reloads the
// policies each declared and starts the rebuilds that are due.
const complianceRefresh = 30 * time.Second

// EnableComplianceRestore fixes the validator's handover when the flow store can
// be read back, and reports whether restores will run. Call it before the
// compliance consumer counts its first observation.
func (s *Server) EnableComplianceRestore() bool {
	if s.complianceEngine == nil {
		return false
	}
	if _, ok := flowstore.ConversationReaderOf(s.flowStore); !ok {
		return false
	}
	s.complianceEngine.EnableRestore()
	return true
}

// RestoreCompliance rebuilds tenant's segmentation state from its stored flows
// and returns how many conversations it counted. An error means the flow
// store could not be read and nothing was replaced, so the caller tries again.
func (s *Server) RestoreCompliance(ctx context.Context, tenant string) (int, error) {
	if s.complianceEngine == nil || tenant == "" {
		return 0, nil
	}
	reader, ok := flowstore.ConversationReaderOf(s.flowStore)
	if !ok {
		return 0, nil
	}
	x, from, before, ok := s.complianceEngine.BeginRestore(tenant)
	if !ok {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), restoreTimeout)
	defer cancel()
	read := func(ctx context.Context, from, to time.Time) ([]flowstore.Conversation, error) {
		return reader.Conversations(ctx, tenant, from, to, restoreGroups)
	}
	add := func(rows []flowstore.Conversation) {
		for _, c := range rows {
			x.Add(compliance.StoredConversation{Src: c.Src, Dst: c.Dst, DstPort: c.DstPort,
				Flows: c.Flows, Bytes: c.Bytes, First: c.First, Last: c.Last})
		}
	}
	if err := readNewestFirst(ctx, from, before, restoreTimeout/4, read, add); err != nil {
		return 0, err
	}
	return x.Commit(), nil
}

// ComplianceRefresher keeps one replica's validator in step with the policies the
// tenants declared, and rebuilds each active tenant's segmentation state from the
// flow store: when first listed, after each change of its policies, and again at
// each later pass (restorePasses), off the ingest path.
type ComplianceRefresher struct {
	pool        *pgxpool.Pool
	engine      *compliance.Engine
	listTenants func(context.Context) ([]store.Tenant, error)
	interval    time.Duration
	history     *historyRestore
	log         *slog.Logger
	loaded      map[string]bool
}

// NewComplianceRefresher builds the refresher over a non-nil engine. restore is
// Server.RestoreCompliance, or nil where the stored flows cannot be read back.
func NewComplianceRefresher(pool *pgxpool.Pool, engine *compliance.Engine, restore func(context.Context, string) (int, error), log *slog.Logger) *ComplianceRefresher {
	if log == nil {
		log = slog.Default()
	}
	return &ComplianceRefresher{
		pool: pool, engine: engine, loaded: map[string]bool{},
		listTenants: func(ctx context.Context) ([]store.Tenant, error) { return store.NewTenants(pool).List(ctx) },
		interval:    complianceRefresh,
		history:     &historyRestore{what: "segmentation state", restore: restore, version: engine.PolicyVersion, log: log},
		log:         log,
	}
}

// Sync loads the policies each active tenant declared and drops those of a tenant
// that is gone, suspended or quarantined. A tenant whose read fails keeps its
// previous set.
func (r *ComplianceRefresher) Sync(ctx context.Context) error {
	tenants, err := activeTenantIDs(ctx, r.listTenants)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		policies, err := loadSegmentationPolicies(ctx, r.pool, tenant, r.log)
		if err != nil {
			r.log.Warn("compliance: the tenant's policies are unavailable; keeping the previous set", "tenant_id", tenant, "error", err)
			continue
		}
		r.engine.SetTenantPolicies(tenant, policies)
		r.loaded[tenant] = true
	}
	for tenant := range r.loaded {
		if !slices.Contains(tenants, tenant) {
			r.engine.SetTenantPolicies(tenant, nil)
			delete(r.loaded, tenant)
		}
	}
	r.history.inBackground(ctx, tenants)
	return nil
}

// Run syncs at once and then every interval until ctx ends.
func (r *ComplianceRefresher) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if err := r.Sync(ctx); err != nil {
			r.log.Warn("compliance: refreshing the tenants' policies failed; retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// activeTenantIDs is the listed tenants that are active and not quarantined.
func activeTenantIDs(ctx context.Context, list func(context.Context) ([]store.Tenant, error)) ([]string, error) {
	tenants, err := list(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(tenants))
	for _, t := range tenants {
		if t.Status == "active" && tenancy.CheckQuarantine(t.ID) == nil {
			ids = append(ids, t.ID)
		}
	}
	return ids, nil
}
