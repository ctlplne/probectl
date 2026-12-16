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

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// agentLivenessPages bounds one tenant's read per tick: at the store's page
// size this covers fleets far beyond any single tenant we have seen, and an
// unbounded loop must never hold a tenant transaction open.
const agentLivenessPages = 20

// agentUpSeries turns a tenant's agents into one probectl_agent_up sample per
// agent the fleet view calls online (1) or offline (0). An agent that never
// connected, or was revoked, has no liveness to report and gets no series, so
// enrolling an agent does not page anyone before it first connects.
func agentUpSeries(tenant string, agents []store.Agent, now time.Time) []tsdb.Series {
	out := make([]tsdb.Series, 0, len(agents))
	for _, a := range agents {
		var value float64
		switch a.Status {
		case "online":
			value = 1
		case "offline":
			value = 0
		default:
			continue
		}
		labels := map[string]string{"tenant_id": tenant, "agent_id": a.ID, "agent_name": a.Name}
		if a.CollectorPlane != "" {
			labels["plane"] = a.CollectorPlane
		}
		out = append(out, tsdb.Series{Metric: alert.AgentUpMetric, Labels: labels, Value: value, TimeMillis: now.UnixMilli()})
	}
	return out
}

// tenantAgentUpSeries reads one tenant's agents inside its own storage scope.
func tenantAgentUpSeries(ctx context.Context, pool *pgxpool.Pool, tenant string, now time.Time) ([]tsdb.Series, error) {
	var series []tsdb.Series
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		after := ""
		for range agentLivenessPages {
			page, err := (store.Agents{}).ListPage(ctx, sc, after, store.DefaultAgentPageSize)
			if err != nil || len(page) == 0 {
				return err
			}
			series = append(series, agentUpSeries(tenant, page, now)...)
			after = page[len(page)-1].ID
		}
		return nil
	})
	return series, err
}

// writeAgentLiveness writes probectl_agent_up for every active, unquarantined
// tenant. One tenant's failure is logged and does not stop the others.
func writeAgentLiveness(ctx context.Context, pool *pgxpool.Pool, w tsdb.Writer, log *slog.Logger) {
	tenants, err := store.NewTenants(pool).List(ctx)
	if err != nil {
		log.Warn("agent liveness: list tenants failed", "error", err.Error())
		return
	}
	now := time.Now()
	for _, t := range tenants {
		if t.Status != "active" || tenancy.CheckQuarantine(t.ID) != nil {
			continue
		}
		series, err := tenantAgentUpSeries(ctx, pool, t.ID, now)
		if err != nil {
			log.Warn("agent liveness: read agents failed", "tenant_id", t.ID, "error", err.Error())
			continue
		}
		if len(series) == 0 {
			continue
		}
		if _, err := tsdb.WritePerTenant(ctx, w, series); err != nil {
			log.Warn("agent liveness: write failed", "tenant_id", t.ID, "error", err.Error())
		}
	}
}

// RunAgentLiveness writes probectl_agent_up every interval until ctx ends, so
// the default "Agent offline" rule can see an agent stop reporting: a series
// that simply stops arriving keeps its last value, so the 0 must be written.
func RunAgentLiveness(ctx context.Context, pool *pgxpool.Pool, w tsdb.Writer, interval time.Duration, log *slog.Logger) {
	if pool == nil || w == nil {
		return
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			writeAgentLiveness(ctx, pool, w, log)
		}
	}
}
