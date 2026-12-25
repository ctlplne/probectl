// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const incidentEndingsEvery = time.Minute

// IncidentEnder closes incidents in which everything is over: every alert in it stopped
// one correlation window ago, or nothing new came for the quiet time. People close what
// they close earlier; nobody has to clean up what ended by itself.
type IncidentEnder struct {
	pool     *pgxpool.Pool
	settled  time.Duration
	quiet    time.Duration
	resolved func(context.Context, incident.Incident)
	log      *slog.Logger
	now      func() time.Time
}

// NewIncidentEnder builds an ender. resolved is told about every incident it closed, so
// that a page or a ticket is closed too; it may be nil.
func NewIncidentEnder(pool *pgxpool.Pool, settled, quiet time.Duration, resolved func(context.Context, incident.Incident), log *slog.Logger) *IncidentEnder {
	return &IncidentEnder{pool: pool, settled: settled, quiet: quiet, resolved: resolved, log: log, now: time.Now}
}

// Run looks once a minute until ctx ends. One replica does this at a time.
func (e *IncidentEnder) Run(ctx context.Context) error {
	ticker := time.NewTicker(incidentEndingsEvery)
	defer ticker.Stop()
	for {
		if err := e.look(ctx); err != nil && ctx.Err() == nil {
			e.log.Warn("incident endings: some tenants could not be served", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (e *IncidentEnder) look(ctx context.Context) error {
	tenants, err := store.NewTenants(e.pool).List(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		if err := e.serve(ctx, tenancy.ID(tenant.ID)); err != nil {
			failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
		}
	}
	return failed
}

func (e *IncidentEnder) serve(ctx context.Context, tenant tenancy.ID) error {
	ctx = tenancy.WithTenant(ctx, tenant)
	now := e.now()
	var ended []incident.Incident
	err := pgIncidentStore{pool: e.pool}.WithTenantCorrelationLock(ctx, tenant.String(), func(ctx context.Context, locked incident.Store) error {
		sc := locked.(pgIncidentTxStore).scope
		firing, known, err := firingAlerts(ctx, sc, now, now.Add(-e.settled))
		if err != nil {
			return err
		}
		if ended, err = (store.Incidents{}).EndOver(ctx, sc, store.IncidentEndings{Settled: now.Add(-e.settled), Quiet: now.Add(-e.quiet),
			Firing: firing, AlertsKnown: known}); err != nil {
			return err
		}
		for _, inc := range ended {
			if err := audit.TenantRecord(ctx, sc, "system", "incident.resolve", inc.ID, map[string]any{"resolution": string(inc.Resolution)}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, inc := range ended {
		e.log.Info("incident ended by itself", "tenant_id", tenant.String(), "incident_id", inc.ID, "resolution", inc.Resolution)
		if e.resolved != nil {
			e.resolved(ctx, inc)
		}
	}
	return nil
}

// firingAlerts names the tenant's firing alerts the way their incidents know them. known is
// false unless the tenant's rules have been judged since before: until then silence means nothing.
func firingAlerts(ctx context.Context, sc tenancy.Scope, now, before time.Time) (firing []store.FiringAlert, known bool, err error) {
	known, err = (store.AlertActiveState{}).Settled(ctx, sc, now, before)
	if err != nil || !known {
		return nil, false, err
	}
	active, err := (store.AlertActiveState{}).List(ctx, sc)
	for _, a := range active {
		signal := signalFromAlert(alert.Alert{TenantID: sc.Tenant.String(), RuleID: a.RuleID, Metric: a.Metric, Labels: a.Labels})
		firing = append(firing, store.FiringAlert{RuleID: a.RuleID, Target: signal.Target, Agent: a.Labels["agent_id"]})
	}
	return firing, true, err
}
