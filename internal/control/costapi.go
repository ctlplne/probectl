// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

// FinOps / egress-cost wiring (S44, F41): the cost engine consumes the flow
// stream the control plane already receives, attributes volume × public
// pricing to services/teams, and serves the summary at /v1/cost/summary.
// Budget breaches are SIGNALS into the incident pipeline (guardrail 9) —
// probectl never throttles traffic or touches the cloud bill.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/cost"
	flowv1 "github.com/ctlplne/probectl/internal/gen/probectl/flow/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// BuildCost builds the engine from config. Returns (nil, false, nil) when
// disabled; malformed zone/owner/budget/pricing config is a startup ERROR
// (fail closed — silently mispriced cost data is worse than none).
func BuildCost(cfg *config.Config, log *slog.Logger) (*cost.Engine, bool, error) {
	return buildCost(cfg, log, time.Now)
}

func buildCost(cfg *config.Config, log *slog.Logger, clock func() time.Time) (*cost.Engine, bool, error) {
	if cfg == nil || !cfg.CostEnabled {
		return nil, false, nil
	}
	// AI-09 (guardrail 7.1, fail closed): the zone/owner/budget maps below are
	// DEPLOYMENT-WIDE — one set applied to every tenant. In a pooled
	// multi-tenant deployment two tenants that share a prefix would be
	// cross-attributed (one tenant's bytes booked to the other's service/team)
	// and cross-alerted (a budget keyed on a shared owner fires for every
	// tenant that maps to it). The maps carry no tenant binding, so they are
	// single-tenant-only; the multi-tenant and regulated profiles refuse an
	// untenanted map rather than silently cross-attribute (mirrors the SLO
	// tenant-binding rule, DPR-068). Public pricing (list rates) is genuinely
	// deployment-wide and stays allowed.
	if cfg.DeploymentProfile == "multi-tenant" || cfg.DeploymentProfile == "regulated" {
		if set := untenantedCostMaps(cfg); len(set) > 0 {
			return nil, false, fmt.Errorf("cost: PROBECTL_DEPLOYMENT_PROFILE=%s refuses deployment-wide cost attribution config (%s): these maps are shared across every tenant, so two tenants sharing a prefix would be cross-attributed/cross-alerted (guardrail 7.1, fail closed). They carry no per-tenant binding and are single-tenant-only — unset them in this profile (cost then runs per-tenant in volume-only mode); see docs/configuration.md", cfg.DeploymentProfile, strings.Join(set, ", "))
		}
	}
	zones, err := cost.ParseZoneRules(cfg.CostZones)
	if err != nil {
		return nil, false, err
	}
	owners, err := cost.ParseOwnerRules(cfg.CostServices)
	if err != nil {
		return nil, false, err
	}
	budgets, err := cost.ParseBudgets(cfg.CostBudgets)
	if err != nil {
		return nil, false, err
	}
	var prices *cost.PriceTable
	if cfg.CostPriced {
		prices, err = cost.LoadPriceTable(cfg.CostPricesFile)
		if err != nil {
			return nil, false, err
		}
	}
	eng := cost.NewEngine(cost.NewMapper(zones, owners), prices, budgets, clock)
	if log != nil {
		log.Info("cost engine enabled",
			"zones", len(zones), "owners", len(owners), "budgets", len(budgets),
			"priced", prices != nil)
	}
	return eng, true, nil
}

// untenantedCostMaps names the deployment-wide cost-attribution config keys
// that are set (AI-09). These are the maps that would cross tenants in a pooled
// deployment — zone locality, service/team ownership, and budgets — so the
// multi-tenant/regulated profiles refuse them. Pricing is deliberately excluded:
// public list rates are the same for every tenant and never cross-attribute.
func untenantedCostMaps(cfg *config.Config) []string {
	set := untenantedAttributionMaps(cfg)
	if strings.TrimSpace(cfg.CostBudgets) != "" {
		set = append(set, "PROBECTL_COST_BUDGETS")
	}
	return set
}

// Carbon and cost share these deployment-wide address maps. Neither may
// apply them to tenant-owned flow in a multi-tenant deployment.
func untenantedAttributionMaps(cfg *config.Config) []string {
	var set []string
	if strings.TrimSpace(cfg.CostZones) != "" {
		set = append(set, "PROBECTL_COST_ZONES")
	}
	if strings.TrimSpace(cfg.CostServices) != "" {
		set = append(set, "PROBECTL_COST_SERVICES")
	}
	return set
}

// WithCost attaches the engine backing /v1/cost/summary. nil is a no-op
// (the endpoint reports cost_running=false).
func (s *Server) WithCost(e *cost.Engine) *Server {
	if e != nil {
		s.costEngine = e
	}
	return s
}

// handleCostSummary serves GET /v1/cost/summary — the caller's tenant's
// attributed spend, chatty pairs, trend, and budget status.
func (s *Server) handleCostSummary(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.costEngine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"cost_running": false})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cost_running": true,
		"summary":      s.costEngine.Summary(tid),
	})
	return nil
}

// CostConsumer feeds the engine from the flow topic and exports budget
// signals to the incident correlator.
type CostConsumer struct {
	engine     *cost.Engine
	bus        bus.Bus
	correlator *incident.Correlator
	log        *slog.Logger
	rejections *rejectionLogger       // DPR-074: fail-closed rejections, loud once per window
	binding    pipeline.TenantBinding // TENANT-101; nil = unit tests
	nsTenants  map[string]string
	// strictLane (RTP-02, WIRE-001): refuse agent-published flow batches on the
	// shared pooled lane so a forged registered pair cannot write another
	// tenant's cost/ESG accounting.
	strictLane bool
	gate       CostBudgetGate // DPR-080: once-only export of a budget breach across replicas
	once       *flowstore.OnceLive
}

// WithOnce counts traffic once that several routers in a row report.
func (cc *CostConsumer) WithOnce(once *flowstore.OnceLive) *CostConsumer {
	cc.once = once
	return cc
}

// CostBudgetGate decides, cluster-wide, whether THIS replica exports a
// budget-breach signal (DPR-080). Every replica evaluates the same flow stream
// in its own view group, so without the gate three replicas would file three
// incidents per breach and a replay after a rollout would file it again.
type CostBudgetGate interface {
	Claim(ctx context.Context, tenant, budgetKey, month string) (bool, error)
}

// WithBudgetGate installs the once-only export gate. nil (no database — the
// single-process/lightweight shapes) exports every breach locally.
func (cc *CostConsumer) WithBudgetGate(g CostBudgetGate) *CostConsumer {
	cc.gate = g
	return cc
}

type pgCostBudgetGate struct{ pool *pgxpool.Pool }

func (p pgCostBudgetGate) Claim(ctx context.Context, tenant, budgetKey, month string) (won bool, err error) {
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), p.pool, func(ctx context.Context, sc tenancy.Scope) error {
		won, err = (store.CostBudgetAlerted{}).Claim(ctx, sc, budgetKey, month)
		return err
	})
	return won, err
}

// NewPGCostBudgetGate returns the Postgres-backed once-only export gate.
func NewPGCostBudgetGate(pool *pgxpool.Pool) CostBudgetGate { return pgCostBudgetGate{pool: pool} }

// NewCostConsumer builds the consumer over a non-nil engine.
func NewCostConsumer(b bus.Bus, e *cost.Engine, c *incident.Correlator, log *slog.Logger) *CostConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &CostConsumer{engine: e, bus: b, correlator: c, log: log, rejections: newRejectionLogger(0)}
}

// Run subscribes to the shared flow topic plus every siloed-tenant lane until ctx ends.
func (cc *CostConsumer) Run(ctx context.Context) error {
	// DPR-080: a per-replica view group — every replica holds the full totals.
	return pipeline.RunLanes(ctx, cc.bus, bus.FlowEventsTopic, viewGroup("cost-flow"), cc.nsTenants, cc.handleLane)
}

// WithTenantBinding installs registry-backed tenant verification (TENANT-101).
func (cc *CostConsumer) WithTenantBinding(b pipeline.TenantBinding) *CostConsumer {
	cc.binding = b
	return cc
}

// WithNamespaceTenants subscribes the cost engine to each siloed tenant's flow lane.
func (cc *CostConsumer) WithNamespaceTenants(ns map[string]string) *CostConsumer {
	cc.nsTenants = ns
	return cc
}

// WithStrictTenantLanes refuses agent-published flow batches on the shared
// pooled lane (RTP-02, WIRE-001), requiring the tenant-namespaced lane.
func (cc *CostConsumer) WithStrictTenantLanes(strict bool) *CostConsumer {
	cc.strictLane = strict
	return cc
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (cc *CostConsumer) LaneFanoutEnabled() bool { return true }

func (cc *CostConsumer) handle(ctx context.Context, msg bus.Message) error {
	return cc.handleLane(ctx, msg, "")
}

func (cc *CostConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var batch flowv1.FlowBatch
	if err := proto.Unmarshal(msg.Value, &batch); err != nil {
		cc.log.Warn("cost: skipping malformed flow batch", "error", err)
		return nil
	}
	stampFlowBatchLaneTenant(&batch, laneTenant)
	if len(batch.GetFlows()) > 0 {
		ids := make([]pipeline.Identity, len(batch.GetFlows()))
		for i, f := range batch.GetFlows() {
			ids[i] = pipeline.Identity{Tenant: f.GetTenantId(), Agent: f.GetAgentId()}
		}
		// RTP-02: strict-lane rejection applies even without a binding; the
		// shared pooled lane is refused in strict mode so a forged registered
		// pair cannot write another tenant's cost/ESG accounting.
		if _, _, err := pipeline.VerifyBatchTenantStrict(ctx, cc.binding, laneTenant, cc.strictLane, ids); err != nil {
			cc.rejections.Log(cc.log, "REJECTED batch: tenant verification failed (fail closed)",
				[]string{"cost", "flow", ids[0].Tenant, ids[0].Agent, err.Error()},
				"view", "cost", "claimed_tenant", ids[0].Tenant, "agent_id", ids[0].Agent,
				"lane_tenant", laneTenant, "error", err.Error())
			return nil
		}
	}
	for _, f := range batch.GetFlows() {
		tenant := f.GetTenantId()
		if tenant == "" {
			continue // unscoped records are dropped (guardrail 1)
		}
		at := time.Unix(0, f.GetEndUnixNano())
		if f.GetEndUnixNano() == 0 {
			at = time.Unix(0, f.GetObservedAtUnixNano())
		}
		if !cc.once.Counts(ctx, tenant, f.GetSourceAddress(), f.GetDestinationAddress(), f.GetExporterAddress(), f.GetAgentId(), scaledFlowBytes(f), at) {
			continue
		}
		sigs := cc.engine.Observe(tenant, cost.FlowSample{
			Src:   f.GetSourceAddress(),
			Dst:   f.GetDestinationAddress(),
			Bytes: scaledFlowBytes(f),
			At:    at,
		})
		for _, sig := range sigs {
			if cc.gate != nil {
				won, err := cc.gate.Claim(ctx, sig.TenantID, sig.Target, sig.Attributes["cost.month"])
				switch {
				case err != nil:
					// Fail open on the gate only: a breach is never dropped because
					// the database blinked; a duplicate incident is the lesser harm.
					cc.log.Warn("cost: budget gate unavailable, exporting locally", "error", err,
						"tenant_id", sig.TenantID, "target", sig.Target)
				case !won:
					cc.log.Debug("cost: budget breach already exported by another replica",
						"tenant_id", sig.TenantID, "target", sig.Target, "month", sig.Attributes["cost.month"])
					continue
				}
			}
			if cc.correlator != nil {
				if _, err := cc.correlator.Ingest(ctx, sig); err != nil {
					cc.log.Warn("cost: correlate budget signal failed", "error", err)
				}
			}
			cc.log.Info("cost budget signal raised",
				"tenant_id", sig.TenantID, "target", sig.Target,
				"spent", sig.Attributes["cost.spent_usd"], "budget", sig.Attributes["cost.budget_usd"])
		}
	}
	return nil
}
