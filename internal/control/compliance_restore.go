// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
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

// complianceRestoreRefresh is how often the restorer lists tenants.
const complianceRestoreRefresh = 30 * time.Second

// EnableComplianceRestore fixes the validator's handover when a segmentation
// policy is configured and the flow store can be read back, and reports
// whether restores will run. Call it before the compliance consumer counts its
// first observation.
func (s *Server) EnableComplianceRestore() bool {
	if s.complianceEngine == nil || !s.complianceEngine.HasPolicies() {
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

// ComplianceRestorer lists the active tenants and rebuilds each one's
// segmentation state from the flow store: when first listed and again at each
// later pass (restorePasses), off the ingest path.
type ComplianceRestorer struct {
	listTenants func(context.Context) ([]store.Tenant, error)
	interval    time.Duration
	history     *historyRestore
	log         *slog.Logger
}

// NewComplianceRestorer builds the restorer over restore, which is
// Server.RestoreCompliance in production.
func NewComplianceRestorer(pool *pgxpool.Pool, restore func(context.Context, string) (int, error), log *slog.Logger) *ComplianceRestorer {
	if log == nil {
		log = slog.Default()
	}
	return &ComplianceRestorer{
		listTenants: func(ctx context.Context) ([]store.Tenant, error) { return store.NewTenants(pool).List(ctx) },
		interval:    complianceRestoreRefresh,
		history:     &historyRestore{what: "segmentation state", restore: restore, log: log},
		log:         log,
	}
}

// Run lists tenants at once and then every interval until ctx ends.
func (r *ComplianceRestorer) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if tenants, err := activeTenantIDs(ctx, r.listTenants); err != nil {
			r.log.Warn("compliance: listing tenants to restore failed; retrying", "error", err)
		} else {
			r.history.inBackground(ctx, tenants)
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
