// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

// SLO wiring (S45, F42): the engine consumes the synthetic-result stream,
// tracks OpenSLO-defined SLIs per tenant, and serves statuses at /v1/slos
// (with OpenSLO export at /v1/slos/openslo). Burn-rate breaches are SIGNALS
// into the incident pipeline; the engine also closes the S43 what-if seam
// (SLO impact in failure simulations).

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/slo"
)

// BuildSLO loads the OpenSLO definitions and builds the engine. Returns
// (nil, false, nil) when disabled; a malformed definitions directory is a
// startup ERROR (an SLO the operator believes is tracked must actually be).
func BuildSLO(cfg *config.Config, log *slog.Logger) (*slo.Engine, bool, error) {
	if cfg == nil || !cfg.SLOEnabled {
		return nil, false, nil
	}
	// DPR-068: in the multi-tenant and regulated profiles every definition
	// must name its tenant; a deployment-wide definition is single-tenant only.
	requireTenant := cfg.DeploymentProfile == "multi-tenant" || cfg.DeploymentProfile == "regulated"
	defs, err := slo.LoadDir(cfg.SLODir, requireTenant)
	if err != nil {
		return nil, false, err
	}
	ladder, err := slo.ParseBurnWindows(cfg.SLOBurnWindows)
	if err != nil {
		return nil, false, fmt.Errorf("PROBECTL_SLO_BURN_WINDOWS: %w", err)
	}
	eng := slo.NewEngine(defs).WithBurnWindows(ladder)
	if log != nil {
		names := make([]string, 0, len(defs))
		for _, d := range eng.SLOs() {
			names = append(names, d.Name)
		}
		log.Info("slo engine enabled", "slos", names)
	}
	return eng, true, nil
}

// WithSLO attaches the engine backing /v1/slos. nil is a no-op (the endpoint
// reports slo_running=false).
func (s *Server) WithSLO(e *slo.Engine) *Server {
	if e != nil {
		s.sloEngine = e
	}
	return s
}

// handleSLOs serves GET /v1/slos — the caller's tenant's SLO statuses:
// attainment, error budget remaining, multi-window burn rates.
func (s *Server) handleSLOs(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.sloEngine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"slo_running": false, "items": []slo.Status{}})
		return nil
	}
	statuses := s.sloEngine.Statuses(tid)
	response := map[string]any{
		"slo_running": true,
		"items":       statuses,
	}
	// The evaluation boundary begins when this tenant supplies its first
	// observation for an applicable objective. Use the same snapshot as items.
	var since time.Time
	for _, status := range statuses {
		if !status.DataSince.IsZero() && (since.IsZero() || status.DataSince.Before(since)) {
			since = status.DataSince
		}
	}
	if !since.IsZero() {
		response["data_since"] = since
	}
	writeJSON(w, http.StatusOK, response)
	return nil
}

// handleSLOExport serves GET /v1/slos/openslo — the loaded definitions as an
// OpenSLO v1 YAML stream (lossless round-trip with other OpenSLO tooling).
// Definitions are deployment-level configuration; statuses are tenant-scoped.
func (s *Server) handleSLOExport(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.sloEngine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"slo_running": false})
		return nil
	}
	w.Header().Set("Content-Type", "application/yaml")
	first := true
	for _, d := range s.sloEngine.SLOsFor(tid) { // DPR-068: the caller's definitions only
		out, err := d.Export()
		if err != nil {
			return err
		}
		if !first {
			if _, err := w.Write([]byte("---\n")); err != nil {
				return nil // client went away mid-stream
			}
		}
		first = false
		if _, err := w.Write(out); err != nil {
			return nil
		}
	}
	return nil
}

// SLOConsumer feeds the engine from the synthetic-result stream and exports
// burn-rate signals to the incident correlator.
type SLOConsumer struct {
	engine     *slo.Engine
	bus        bus.Bus
	correlator *incident.Correlator
	log        *slog.Logger
	nsTenants  map[string]string // CORRECT-005: namespace -> tenant for siloed lanes
	clock      func() time.Time
}

// NewSLOConsumer builds the consumer over a non-nil engine.
func NewSLOConsumer(b bus.Bus, e *slo.Engine, c *incident.Correlator, log *slog.Logger) *SLOConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &SLOConsumer{engine: e, bus: b, correlator: c, log: log, clock: time.Now}
}

// WithNamespaceTenants subscribes the consumer to each siloed tenant's
// namespaced results lane (CORRECT-005), so SLO burn-rate is evaluated for
// siloed tenants too — not just pooled ones.
func (sc *SLOConsumer) WithNamespaceTenants(ns map[string]string) *SLOConsumer {
	sc.nsTenants = ns
	return sc
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (sc *SLOConsumer) LaneFanoutEnabled() bool { return true }

func (sc *SLOConsumer) receivedAt() time.Time {
	if sc != nil && sc.clock != nil {
		return sc.clock()
	}
	return time.Now()
}

// Run subscribes to the shared results topic plus every siloed-tenant lane
// until ctx ends (CORRECT-005).
func (sc *SLOConsumer) Run(ctx context.Context) error {
	return pipeline.RunLanes(ctx, sc.bus, bus.NetworkResultsTopic, "slo-results", sc.nsTenants, sc.handleLane)
}

func (sc *SLOConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var r resultv1.Result
	if err := proto.Unmarshal(msg.Value, &r); err != nil {
		sc.log.Warn("slo: skipping malformed result", "error", err)
		return nil
	}
	// A namespaced lane is authoritative (CORRECT-005); on the shared lane the
	// bus key is, and a disagreeing payload is refused (ING-03).
	if !bindResultTenant(&r, msg, laneTenant) {
		logUnboundResult(sc.log, "slo-results", &r, msg)
		return nil
	}
	tenant := r.GetTenantId()
	at := pipeline.ResultEventTime(&r, sc.receivedAt())
	// HTTP result envelopes retain the redacted URL as their display target.
	// SLO selectors use the documented server.address host, so a path or port
	// must not silently prevent a hostname-based definition from receiving data.
	target := r.GetServerAddress()
	if r.GetCanaryType() == "http" {
		if host := r.GetAttributes()[otel.AttrServerAddress]; host != "" {
			target = host
		} else {
			target = pathHost(target)
		}
	}
	sigs := sc.engine.ObserveResult(tenant, r.GetCanaryType(), target, r.GetAttributes()[otel.AttrTestID], r.GetSuccess(), at)
	for _, sig := range sigs {
		if sc.correlator != nil {
			if _, err := sc.correlator.Ingest(ctx, sig); err != nil {
				sc.log.Warn("slo: correlate burn signal failed", "error", err)
			}
		}
		sc.log.Info("slo burn-rate signal raised",
			"tenant_id", sig.TenantID, "slo", sig.Attributes["slo.name"],
			"window", sig.Attributes["slo.window"], "burn", sig.Attributes["slo.burn_long"])
	}
	return nil
}
