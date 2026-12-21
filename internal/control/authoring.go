// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/ai/author"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// buildAuthor wires the AI test-authoring engine (S26). It uses the configured
// model when one is set (reusing the S24 model config) and otherwise the
// deterministic, air-gapped heuristic — so authoring works with zero external
// calls by default.
func buildAuthor(cfg *config.Config, log *slog.Logger, gate *ai.EgressGate) *author.Engine {
	m := buildModel(cfg, log)
	if c, ok := m.(ai.RemoteCompleter); ok {
		// AIRCA-005: the authoring model rides the SAME egress gate as RCA
		// and MCP — per-tenant consent, redaction, audit. A remote authoring
		// call without consent is denied; the heuristic author still works.
		return author.NewEngine(author.NewModelAuthor(ai.NewGatedCompleter(c, gate), m.Name()))
	}
	return author.NewEngine(author.HeuristicAuthor{})
}

// --- /v1/ai/author + /v1/ai/discover handlers (propose only — never auto-apply) ---

type authorRequest struct {
	Prompt string `json:"prompt"`
}

// handleAIAuthor turns a natural-language request into a schema-valid test config
// pending the user's confirmation. It NEVER creates the test (docs/guardrails.md
// guardrail 8 — propose, human-gated); the user applies it via POST /v1/tests.
func (s *Server) handleAIAuthor(w http.ResponseWriter, r *http.Request) error {
	var req authorRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" || len(prompt) > 2000 {
		return apierror.Validation("prompt is required (1–2000 characters)")
	}
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	proposal, err := s.authorEngine.Author(r.Context(), prompt)
	if err != nil {
		// A remote model the tenant has not consented to is a refusal the
		// caller can act on, worded as RCA words it, not an outage.
		if errors.Is(err, ai.ErrEgressDenied) {
			return apierror.Forbidden("remote AI model egress is disabled for this tenant; enable tenant_governance.ai_remote_egress or use the air-gapped builtin/local model")
		}
		if errors.Is(err, author.ErrModelUnavailable) {
			s.log.Warn("ai author model unavailable", "error", err)
			return apierror.Unavailable("the authoring model is temporarily unavailable")
		}
		// ErrCannotAuthor (or an invalid generated config) → a 422 with guidance.
		return apierror.Validation(err.Error())
	}
	if s.pool != nil || s.routeAudit != nil {
		if auditErr := s.appendRouteAudit(r, "ai.author", "", map[string]any{"type": proposal.Spec.Type, "target": proposal.Spec.Target}); auditErr != nil {
			s.log.Warn("audit ai.author failed", "error", auditErr)
			return apierror.Unavailable("the AI audit trail is temporarily unavailable")
		}
	}
	writeJSON(w, http.StatusOK, proposal)
	return nil
}

const (
	discoverFlowWindow   = time.Hour
	discoverFlowLimit    = 20
	discoverFlowMinCount = 2
)

// handleAIDiscover proposes monitorable targets mined from the tenant's observed
// incidents, top flow destinations, eBPF service map and the names its bound
// resolvers answered. Each source is a separately permissioned, bounded read:
// test.write alone must never reveal flow metadata or a looked-up name.
// Results are ranked, thresholded, deduped, schema-validated, and returned as
// proposals only.
// maxInt is the largest value an int holds on this platform, used to saturate
// a uint64 row count instead of letting the conversion wrap (DPR-246).
const maxInt = uint64(^uint(0) >> 1)

func (s *Server) handleAIDiscover(w http.ResponseWriter, r *http.Request) error {
	principal := auth.PrincipalFrom(r.Context())
	if principal == nil {
		return apierror.Unauthorized("authentication required")
	}
	tenantID := strings.TrimSpace(principal.TenantID)
	if tenantID == "" {
		return apierror.Unauthorized("tenant identity required")
	}
	// Incident targets are incident.read data, not covered by the route's
	// test.write. Consult the ABAC chokepoint (which audits a deny) and read
	// incidents only when incident.read is granted — a caller without it still
	// receives flow-derived proposals, exactly as flow.read gates the flow read
	// below, but learns nothing from the incident plane (docs/guardrails.md G7-5).
	incidentReason, err := s.decide(r.Context(), principal, permIncidentRead, auth.RBACGlobal, nil)
	if err != nil {
		return err
	}
	incidentsAllowed := incidentReason == auth.DecisionAllowed
	var obs []author.Observation
	var existing []string
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			tests, e := store.Tests{}.ListAll(ctx, sc, 0)
			if e != nil {
				return e
			}
			for _, t := range tests {
				existing = append(existing, t.Target)
			}
			if !incidentsAllowed {
				return nil
			}
			incs, e := store.Incidents{}.ListDiscoveryCandidates(ctx, sc, store.DefaultIncidentListLimit)
			if e != nil {
				return e
			}
			counts := map[string]int{}
			for _, inc := range incs {
				target := inc.Target
				if target == "" {
					target = inc.Prefix
				}
				if target != "" {
					counts[target]++
				}
			}
			for target, n := range counts {
				obs = append(obs, author.Observation{Target: target, Kind: "incident", Count: n})
			}
			return nil
		}); err != nil {
			return err
		}
	}
	sourced, err := s.discoverPermittedSources(r.Context(), principal, tenantID)
	if err != nil {
		return err
	}
	obs = append(obs, sourced...)
	// Incident targets are already correlated signals (low noise), so a single
	// occurrence is worth proposing. Flow observations were separately filtered
	// to at least discoverFlowMinCount above.
	proposals := author.Discover(obs, existing, author.DiscoverOptions{MinCount: 1})
	writeJSON(w, http.StatusOK, map[string]any{"proposals": proposals})
	return nil
}

// discoverSource is one telemetry source discovery reads, behind its own
// read permission.
type discoverSource struct {
	permission string
	read       func(context.Context, string) ([]author.Observation, error)
}

// discoverPermittedSources reads each telemetry source the caller may read.
// Each is tenant-owned data behind its own RBAC grant AND its ABAC
// deny-override, even though the route's outer permission is test.write: a
// caller without one still receives the others' proposals but learns nothing
// from that plane. Flow destinations need flow.read, the eBPF service map
// topology.read, and the names the tenant's bound resolvers answered (FX-48,
// F45), which arrive on the security plane's lookup feed, threat.read.
func (s *Server) discoverPermittedSources(ctx context.Context, principal *auth.Principal, tenantID string) ([]author.Observation, error) {
	var obs []author.Observation
	for _, source := range []discoverSource{
		{permission: permFlowRead, read: s.discoverFlowObservations},
		{permission: ai.PermTopologyRead, read: s.discoverServiceObservations},
		{permission: permThreatRead, read: s.discoverDNSObservations},
	} {
		reason, err := s.decide(ctx, principal, source.permission, auth.RBACGlobal, nil)
		if err != nil {
			return nil, err
		}
		if reason != auth.DecisionAllowed {
			continue
		}
		found, err := source.read(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		obs = append(obs, found...)
	}
	return obs, nil
}

// discoverFlowObservations turns the tenant's busiest flow destinations into
// observations, each with the service its traffic used where one dominates.
func (s *Server) discoverFlowObservations(ctx context.Context, tenantID string) ([]author.Observation, error) {
	rows, err := s.flowStore.TopTalkers(ctx, flowstore.TopQuery{
		TenantID: tenantID,
		By:       flowstore.ByDst,
		Window:   discoverFlowWindow,
		Limit:    discoverFlowLimit,
	})
	if err != nil {
		return nil, apierror.Unavailable("flow-derived discovery is temporarily unavailable").Wrap(err)
	}
	counts := map[string]uint64{}
	for _, row := range rows {
		if row.Flows >= discoverFlowMinCount {
			counts[row.Key] = row.Flows
		}
	}
	services := s.discoverFlowServices(ctx, tenantID, counts, time.Now())
	obs := make([]author.Observation, 0, len(counts))
	for _, row := range rows {
		if _, ok := counts[row.Key]; !ok {
			continue
		}
		// DPR-246: bound BEFORE converting, not after. The old code did
		// count := int(row.Flows) and then corrected it, so on a value above
		// MaxInt the conversion had already wrapped negative and the
		// correctness depended on the follow-up check rather than on the
		// conversion being safe.
		count := int(maxInt)
		if row.Flows <= maxInt {
			count = int(row.Flows)
		}
		service := services[row.Key]
		obs = append(obs, author.Observation{Target: row.Key, Port: service.port, Protocol: service.transport, Kind: "flow", Count: count})
	}
	return obs, nil
}

// discoverServiceObservations turns the tenant's busiest eBPF service-map
// destinations of the last hour into observations (FX-48, F45): each
// destination workload and port with its connection count. An HTTP edge on a
// port other than 80 or 443 becomes an http:// target, so discovery proposes
// an HTTP check rather than a bare TCP connect.
func (s *Server) discoverServiceObservations(ctx context.Context, tenantID string) ([]author.Observation, error) {
	if s.ebpfStore == nil {
		return nil, nil
	}
	now := time.Now()
	edges, err := s.ebpfStore.TopEdges(ctx, tenantID, ebpfstore.EdgeQuery{Since: now.Add(-discoverFlowWindow), Until: now, Limit: 200})
	if err != nil {
		return nil, apierror.Unavailable("service-map discovery is temporarily unavailable").Wrap(err)
	}
	type service struct {
		workload string
		port     uint16
		http     bool
	}
	connections := map[service]uint64{}
	var order []service
	for _, edge := range edges {
		if edge.DstWorkload == "" || edge.DstPort == 0 {
			continue
		}
		key := service{workload: edge.DstWorkload, port: edge.DstPort, http: edge.L7Protocol == "http"}
		if _, seen := connections[key]; !seen {
			order = append(order, key)
		}
		connections[key] += edge.Connections
	}
	obs := make([]author.Observation, 0, len(order))
	for _, key := range order {
		count := connections[key]
		if count < discoverFlowMinCount || len(obs) == discoverFlowLimit {
			continue
		}
		target := key.workload
		if key.http && key.port != 80 && key.port != 443 {
			target = "http://" + net.JoinHostPort(key.workload, strconv.Itoa(int(key.port)))
		}
		n := int(maxInt)
		if count <= maxInt {
			n = int(count)
		}
		obs = append(obs, author.Observation{Target: target, Port: int(key.port), Protocol: "tcp", Kind: "service", Count: n})
	}
	return obs, nil
}

// discoverFlowService is the destination port and transport that carried most
// of one destination's flows in the discovery window.
type discoverFlowService struct {
	port      int
	transport string
	flows     uint64
}

// discoverFlowEphemeral is where ephemeral ports start on Linux. A destination
// whose busiest port is at or above it is a client receiving replies, not a
// service, so it keeps no port.
const discoverFlowEphemeral = 32768

// discoverFlowServices reads which destination port and transport carried
// most of each destination's flows, so a proposal tests the service the
// traffic used (HTTPS on 443, DNS on 53, TCP or UDP elsewhere) instead of
// pinging the address. A service counts only when it carries at least half of
// the destination's flows. Without plan support, or if the read fails, the
// destinations keep no port and the proposals stay as they were.
func (s *Server) discoverFlowServices(ctx context.Context, tenantID string, counts map[string]uint64, now time.Time) map[string]discoverFlowService {
	backend, ok := flowstore.PlanStoreOf(s.flowStore)
	if !ok || len(counts) == 0 {
		return nil
	}
	destinations := make([]string, 0, len(counts))
	for destination := range counts {
		destinations = append(destinations, destination)
	}
	sort.Strings(destinations)
	plan, err := flow.NormalizeQueryPlan(flow.QueryPlan{
		From: now.Add(-discoverFlowWindow), To: now, View: "table", BucketSeconds: 60,
		GroupBy: []string{"dst_addr", "dst_port", "transport"}, RowLimit: 200, PageSize: 200,
		Metrics: []flow.QueryMetric{{Measure: "flows", Calculation: "total", Role: "primary"}},
		Filter:  &flow.QueryFilterGroup{Conditions: []flow.QueryPredicate{{Field: "dst_addr", Op: flow.QueryIn, Values: destinations}}},
	}, now)
	if err == nil {
		var result flowstore.PlanResult
		if result, err = backend.ExplorePlan(ctx, flowstore.PlanQuery{TenantID: tenantID, Plan: plan}); err == nil {
			return dominantFlowServices(result.Rows, counts)
		}
	}
	s.log.Warn("flow discovery could not read service ports; proposing addresses only", "tenant_id", tenantID, "error", err)
	return nil
}

// dominantFlowServices keeps, per destination, the busiest TCP or UDP service
// below the ephemeral range when it carries at least half of the flows.
func dominantFlowServices(rows []flowstore.PlanRow, counts map[string]uint64) map[string]discoverFlowService {
	best := map[string]discoverFlowService{}
	for _, row := range rows {
		destination, transport := row.Group["dst_addr"], row.Group["transport"]
		port, portErr := strconv.Atoi(row.Group["dst_port"])
		flows, flowsErr := strconv.ParseUint(row.Metrics["flows:total"], 10, 64)
		if row.Other || portErr != nil || flowsErr != nil || port <= 0 || port >= discoverFlowEphemeral ||
			(transport != "tcp" && transport != "udp") || flows <= best[destination].flows {
			continue
		}
		best[destination] = discoverFlowService{port: port, transport: transport, flows: flows}
	}
	for destination, service := range best {
		if service.flows*2 < counts[destination] {
			delete(best, destination)
		}
	}
	return best
}
