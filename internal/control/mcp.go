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
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/ai/mcp"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/remediation"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// NewMCPServer builds probectl's MCP server (S25) over the tenant-scoped stores,
// the S23 query engine, and the S24 RCA analyzer. Entity configuration and
// reviewed, disabled NMS-alert tools perform audited, explicit operator writes;
// other tools are read-only. The
// tenant boundary, RBAC, and tenant ABAC deny policies are enforced at the MCP
// layer, with tenant + RBAC enforced again at the engine/stores (defense in
// depth).
func NewMCPServer(
	cfg *config.Config,
	log *slog.Logger,
	pool *pgxpool.Pool,
	pathStore pathstore.Store,
	ratePerMin int,
	aiGate *ai.EgressGate,
	gate *fairness.Gate,
	remed remediation.Service,
	sources ...AISources,
) *mcp.Server {
	return newMCPServer(cfg, log, pool, pathStore, ratePerMin, aiGate, gate, remed, nil, sources...)
}

// NewMCPServerWithPolicyLoader builds the colocated HTTP MCP transport with the
// control server's shared ABAC cache. Keeping this separate preserves the
// ordinary constructor while making production cache sharing explicit.
func NewMCPServerWithPolicyLoader(
	cfg *config.Config,
	log *slog.Logger,
	pool *pgxpool.Pool,
	pathStore pathstore.Store,
	ratePerMin int,
	aiGate *ai.EgressGate,
	gate *fairness.Gate,
	remed remediation.Service,
	policyLoader mcp.PolicyLoader,
	sources ...AISources,
) *mcp.Server {
	return newMCPServer(cfg, log, pool, pathStore, ratePerMin, aiGate, gate, remed, policyLoader, sources...)
}

func newMCPServer(
	cfg *config.Config,
	log *slog.Logger,
	pool *pgxpool.Pool,
	pathStore pathstore.Store,
	ratePerMin int,
	aiGate *ai.EgressGate,
	gate *fairness.Gate,
	remed remediation.Service,
	policyLoader mcp.PolicyLoader,
	sources ...AISources,
) *mcp.Server {
	if aiGate == nil {
		panic("control.NewMCPServer requires the shared AI egress gate")
	}
	if policyLoader == nil {
		if pool == nil {
			policyLoader = func(context.Context, string) ([]auth.Policy, error) {
				return nil, errors.New("MCP ABAC policy store is unavailable")
			}
		} else {
			policyLoader = newABACCache(pool).policies
		}
	}
	src := firstAISources(sources)
	backend := mcpBackend{
		pool:        pool,
		owner:       src.NativeFlow,
		engine:      buildEngineWithPolicyLoader(cfg, pool, policyLoader, src),
		analyzer:    buildAnalyzerWithPolicyLoader(cfg, log, pool, aiGate, policyLoader, src),
		pathStore:   pathStore,
		gate:        gate,
		remediation: remed,
	}
	// AIRCA-001/003: every tool call is consent-gated + redacted by the
	// caller-provided egress gate and audited to the tenant stream — including
	// denials. In the HTTP server this is the same pointer RCA and authoring use.
	options := []mcp.Option{mcp.WithRateLimit(ratePerMin), mcp.WithLogger(log), mcp.WithPolicyLoader(policyLoader), mcp.WithCallAudit(mcpCallAuditor(pool, log)), mcp.WithWriteFence(mcpWriteFence)}
	if cfg != nil {
		options = append(options, mcp.WithHTTPOrigins(cfg.MCPAllowedOrigins))
		limits := mcp.DefaultStdioLimits()
		if cfg.MCPStdioWorkers != 0 {
			limits.Workers = cfg.MCPStdioWorkers
		}
		if cfg.MCPStdioQueued != 0 {
			limits.Queued = cfg.MCPStdioQueued
		}
		options = append(options, mcp.WithStdioLimits(limits))
		httpBudget := mcp.DefaultHTTPWorkBudget()
		if cfg.MCPHTTPWorkTimeout != 0 {
			httpBudget.Timeout = cfg.MCPHTTPWorkTimeout
		}
		if cfg.MCPHTTPActiveRequests != 0 {
			httpBudget.ActiveRequests = cfg.MCPHTTPActiveRequests
		}
		options = append(options, mcp.WithHTTPWorkBudget(httpBudget))
	}
	renderBudget := configuredNativeFlowRenderBudget(cfg)
	if src.NativeFlow != nil {
		renderBudget = src.NativeFlow.flowRenderBudget
	}
	options = append(options, mcp.WithNativeFlowRenderBudget(renderBudget))
	if pool != nil {
		options = append(options, mcp.WithEntityBackend(mcpEntityBackend{pool: pool, pathStore: pathStore, policyLoader: policyLoader}))
		options = append(options, tagReadOptions(pool, policyLoader, src, gate)...)
		if src.NativeFlow != nil {
			options = append(options, mcp.WithProspectEngagementBackend(mcpProspectEngagementBackend{server: src.NativeFlow}))
			options = append(options, mcp.WithInstantTestStatus(src.NativeFlow.readNativeInstantTestStatus))
			if option, err := bgpVisibilityToolOption(src.NativeFlow); err != nil {
				log.Error("MCP BGP visibility schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := bgpASPathHistoryToolOption(src.NativeFlow); err != nil {
				log.Error("MCP AS path history schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := bmpSessionHistoryToolOption(src.NativeFlow); err != nil {
				log.Error("MCP BMP session history schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := bgpRPKIPostureToolOption(src.NativeFlow); err != nil {
				log.Error("MCP RPKI posture schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := deviceConfigPolicyToolOption(src.NativeFlow); err != nil {
				log.Error("MCP device configuration policy schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := devicePhysicalInventoryToolOption(src.NativeFlow); err != nil {
				log.Error("MCP device inventory schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := changeEffectsToolOption(src.NativeFlow); err != nil {
				log.Error("MCP change effect schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := changeTimelineToolOption(src.NativeFlow); err != nil {
				log.Error("MCP change timeline schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := deviceMetricsToolOption(src.NativeFlow); err != nil {
				log.Error("MCP device metric schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := deviceSyslogPatternsToolOption(src.NativeFlow); err != nil {
				log.Error("MCP device syslog pattern schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := pathHealthToolOption(src.NativeFlow); err != nil {
				log.Error("MCP path health schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			options = append(options, mcp.WithPathHistoryBackend(src.NativeFlow.nativePathHistory))
			options = append(options, mcp.WithKubernetesTopologyBackend(src.NativeFlow.nativeKubernetesTopology))
			options = append(options, mcp.WithCloudTopologyBackend(src.NativeFlow.nativeCloudTopology, backend.beginQuery))
			if option, err := topologyFailureToolOption(src.NativeFlow); err != nil {
				log.Error("MCP topology traffic schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := incidentCarrierToolOption(src.NativeFlow); err != nil {
				log.Error("MCP carrier schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := incidentDraftToolOption(src.NativeFlow); err != nil {
				log.Error("MCP incident draft schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := incidentVerdictToolOption(src.NativeFlow); err != nil {
				log.Error("MCP incident verdict schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := incidentImpactToolOption(src.NativeFlow); err != nil {
				log.Error("MCP incident impact schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := capacityAgreementToolOption(src.NativeFlow); err != nil {
				log.Error("MCP financial schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := peeringToolOption(src.NativeFlow); err != nil {
				log.Error("MCP peering schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := routingTransferToolOption(src.NativeFlow); err != nil {
				log.Error("MCP routing transfer schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := bgpRoutingBindingToolOption(src.NativeFlow); err != nil {
				log.Error("MCP routing binding schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if option, err := interfaceRoleToolOption(src.NativeFlow); err != nil {
				log.Error("MCP interface role schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, option)
			}
			if schemas, err := alertQueryToolSchemas(); err != nil {
				log.Error("MCP saved-query alert schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertQueryBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas))
			}
			if schemas, err := alertPathHealthToolSchemas(); err != nil {
				log.Error("MCP path-health alert schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertPathHealthBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas))
			}
			if schemas, err := alertSeasonalToolSchemas(); err != nil {
				log.Error("MCP seasonal alert schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertSeasonalSourceBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas))
			}
			if schemas, err := alertDependencyToolSchemas(); err != nil {
				log.Error("MCP alert dependency schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertDependencyBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas, int(flowstore.ExplorerQueryBudget(src.NativeFlow.flowStore).MemoryBytes/64)))
			}
			if schemas, err := alertTagToolSchemas(); err != nil {
				log.Error("MCP alert tag schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertTagBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas))
			}
			if schema, err := alertEvaluationToolSchema(); err != nil {
				log.Error("MCP alert evaluation schema is unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithAlertEvaluationBackend(mcpTagMutationBackend{server: src.NativeFlow}, schema))
			}
			if schemas, err := tagMutationToolSchemas(); err != nil {
				log.Error("MCP tag mutation schemas are unavailable", "error_class", mcp.ErrorClass(err))
			} else {
				options = append(options, mcp.WithTagMutationBackend(mcpTagMutationBackend{server: src.NativeFlow}, schemas))
			}
		}
		if cfg != nil && cfg.CMDBProvider == "netbox" {
			source := BuildCMDB(cfg, log)
			if src.NativeFlow != nil {
				if src.NativeFlow.cmdb == nil {
					src.NativeFlow.WithCMDB(source)
				}
				source = src.NativeFlow.cmdb
				options = append(options, mcp.WithNetBoxTagApplyBackend(mcpNetBoxTagApplyBackend{server: src.NativeFlow}))
			}
			options = append(options, mcp.WithNetBoxTagBackend(mcpNetBoxTagBackend{
				mcpTagBackend: tagReadBackend(pool, policyLoader, src, gate), source: source}))
		}
		imports := mcpNMSImportBackend{pool: pool, policyLoader: policyLoader, owner: src.NativeFlow}
		options = append(options, mcp.WithNMSImportBackend(imports))
		if src.NativeFlow != nil && src.NativeFlow.discoveryInventorySync != nil {
			options = append(options, mcp.WithNMSImportDiscovery(imports.NMSImportDiscovery))
		}
	}
	if src.NativeFlow != nil {
		if schemas, err := reportToolSchemas(); err != nil {
			log.Error("native report schemas are unavailable", "error_class", mcp.ErrorClass(err))
		} else {
			options = append(options, mcp.WithReportBackend(mcpReportBackend{server: src.NativeFlow}, schemas))
		}
		schemas, err := nativeFlowToolSchemas()
		if err != nil {
			log.Error("native MCP flow schemas are unavailable", "error_class", mcp.ErrorClass(err))
		} else {
			options = append(options, mcp.WithNativeFlowBackend(nativeMCPFlowBackend{src.NativeFlow}, schemas, src.NativeFlow.beginNativeMCPQuery))
		}
	}
	return mcp.New(backend, aiGate, options...)
}

// MCPPolicyLoader exposes the HTTP control plane's ABAC cache to the colocated
// MCP transport. Policy CRUD invalidation therefore takes effect on both
// surfaces immediately; standalone MCP builds their own cache in NewMCPServer.
func (s *Server) MCPPolicyLoader() mcp.PolicyLoader {
	if s == nil || s.abac == nil {
		return nil
	}
	return s.abac.policies
}

var errMCPCallAuditUnavailable = errors.New("mcp call audit store unavailable")

// mcpCallAuditor appends mcp.tool_call to the tenant's tamper-evident audit
// stream: who called which tool and the outcome (AIRCA-003). The immutable
// append is authoritative: a log line alone never permits the call to proceed.
func mcpCallAuditor(pool *pgxpool.Pool, log *slog.Logger) mcp.CallAudit {
	return func(ctx context.Context, ev mcp.CallEvent) error {
		log.Info("mcp tool call", "tenant_id", ev.TenantID, "user_id", ev.UserID,
			"tool", ev.Tool, "phase", ev.Phase, "allowed", ev.Allowed, "denial", ev.Denial)
		if pool == nil {
			log.Warn("failed to persist mcp.tool_call audit record", "tenant_id", ev.TenantID, "tool", ev.Tool, "error", "audit store unavailable")
			return errMCPCallAuditUnavailable
		}
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(ev.TenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			actor := ev.UserID
			if actor == "" {
				actor = "mcp-client"
			}
			_, err := audit.TenantAppend(ctx, sc, actor, "mcp.tool_call", ev.Tool, map[string]any{
				"phase": ev.Phase, "allowed": ev.Allowed, "denial": ev.Denial,
			})
			return err
		}); err != nil {
			// CODE-002: surface a failed MCP-call audit write. The server blocks
			// tool invocation/output when this hook returns an error.
			log.Warn("failed to persist mcp.tool_call audit record", "tenant_id", ev.TenantID, "tool", ev.Tool, "error_class", mcp.ErrorClass(err))
			return errMCPCallAuditUnavailable
		}
		return nil
	}
}

// mcpBackend implements mcp.Backend over the control-plane data sources. Every
// method scopes to the principal's tenant (the engine/stores enforce it), so a
// tool can never reach another tenant's data.
type mcpBackend struct {
	owner       *Server
	pool        *pgxpool.Pool
	engine      *ai.Engine
	analyzer    *ai.Analyzer
	pathStore   pathstore.Store
	gate        *fairness.Gate      // per-tenant query-cost guard (S-T7); nil = unbounded
	remediation remediation.Service // S-EE5 propose-only; nil = feature unlicensed
}

// mcpMaxListedTests is a hard per-call row ceiling. MCP has no streaming
// pagination in this catalog revision, so list_tests returns a bounded prefix
// plus an explicit truncated receipt instead of materializing the tenant's
// complete catalog.
const mcpMaxListedTests = store.DefaultTestPageSize

// beginQuery applies the per-tenant query-cost guard to the expensive MCP
// tools (the deployment-wide MCP rate limit still applies first). The
// returned release is never nil.
func (b mcpBackend) beginQuery(ctx context.Context, p *auth.Principal) (func(), error) {
	if b.gate == nil || p == nil {
		return func() {}, nil
	}
	return b.gate.BeginQuery(ctx, p.TenantID)
}

func (b mcpBackend) scope(ctx context.Context, p *auth.Principal, fn func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(p.TenantID)), b.pool, fn)
}

func (b mcpBackend) ListTests(ctx context.Context, p *auth.Principal) (mcp.TestsResult, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return mcp.TestsResult{}, err
	}
	defer release()

	var tests []store.Test
	if err := b.scope(ctx, p, func(ctx context.Context, sc tenancy.Scope) error {
		// Read one sentinel row past the public ceiling so truncation is exact,
		// while RLS still makes tenant scope the outermost boundary.
		t, e := store.Tests{}.ListPage(ctx, sc, "", mcpMaxListedTests+1)
		tests = t
		return e
	}); err != nil {
		return mcp.TestsResult{}, err
	}
	truncated := len(tests) > mcpMaxListedTests
	if truncated {
		tests = tests[:mcpMaxListedTests]
	}
	// Projection, not marshaling: TenantID and the free-form Params map stay
	// on this side of the boundary (see mcp.TestSummary).
	out := mcp.TestsResult{Tests: make([]mcp.TestSummary, 0, len(tests)), Limit: mcpMaxListedTests, Truncated: truncated}
	for _, t := range tests {
		out.Tests = append(out.Tests, mcp.TestSummary{
			ID:              t.ID,
			Name:            t.Name,
			Type:            t.Type,
			Target:          t.Target,
			IntervalSeconds: t.IntervalSeconds,
			TimeoutSeconds:  t.TimeoutSeconds,
			Enabled:         t.Enabled,
		})
	}
	return out, nil
}

func (b mcpBackend) GetPath(ctx context.Context, p *auth.Principal, target string) (mcp.PathResult, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return mcp.PathResult{}, err
	}
	defer release()

	pth, ok, err := b.pathStore.Latest(ctx, p.TenantID, target)
	if err != nil {
		return mcp.PathResult{}, err
	}
	if !ok {
		return mcp.PathResult{Found: false, Target: target}, nil
	}
	out := mcp.PathResult{
		Found:              true,
		Target:             pth.Target,
		Mode:               pth.Mode,
		DestinationReached: pth.DestinationReached,
		Hops:               make([]mcp.PathHop, 0, len(pth.Hops)),
	}
	for _, h := range pth.Hops {
		hop := mcp.PathHop{TTL: h.TTL, Nodes: make([]mcp.PathNode, 0, len(h.Nodes))}
		for _, n := range h.Nodes {
			hop.Nodes = append(hop.Nodes, mcp.PathNode{
				IP:        n.IP,
				Sent:      n.Sent,
				Received:  n.Received,
				LossRatio: n.LossRatio,
				RTTAvgMs:  n.RTTAvgMs,
				RTTMaxMs:  n.RTTMaxMs,
				MPLS:      len(n.MPLS) > 0,
			})
		}
		out.Hops = append(out.Hops, hop)
	}
	return out, nil
}

func (b mcpBackend) GetIncident(ctx context.Context, p *auth.Principal, id string) (mcp.IncidentResult, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return mcp.IncidentResult{}, err
	}
	defer release()

	inc, err := b.incident(ctx, p, id)
	if err != nil {
		return mcp.IncidentResult{}, err
	}
	return projectIncident(inc), nil
}

// projectIncident reduces a stored incident to the published contract. The
// per-signal Attributes map is the field this drops on purpose: any plane can
// add keys to it, and none of them are reviewed at this boundary.
func projectIncident(inc *incident.Incident) mcp.IncidentResult {
	if inc == nil {
		return mcp.IncidentResult{}
	}
	out := mcp.IncidentResult{
		ID:               inc.ID,
		Status:           string(inc.Status),
		Severity:         string(inc.Severity),
		Title:            inc.Title,
		Target:           inc.Target,
		Prefix:           inc.Prefix,
		StartedAt:        inc.StartedAt,
		LastSeenAt:       inc.LastSeenAt,
		ResolvedAt:       inc.ResolvedAt,
		SignalCount:      inc.SignalCount,
		SignalsTruncated: inc.SignalsTruncated,
		SignalsLimit:     inc.SignalsLimit,
		Signals:          make([]mcp.IncidentSignal, 0, len(inc.Signals)),
	}
	for _, sig := range inc.Signals {
		out.Signals = append(out.Signals, mcp.IncidentSignal{
			Plane:      sig.Plane,
			Kind:       sig.Kind,
			Severity:   string(sig.Severity),
			Title:      sig.Title,
			Summary:    sig.Summary,
			Target:     sig.Target,
			Prefix:     sig.Prefix,
			OccurredAt: sig.OccurredAt,
		})
	}
	return out
}

func (b mcpBackend) CorrelateIncident(ctx context.Context, p *auth.Principal, id string) (mcp.CorrelationResult, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return mcp.CorrelationResult{}, err
	}
	defer release()

	inc, err := b.incident(ctx, p, id)
	if err != nil {
		return mcp.CorrelationResult{}, err
	}
	// The incident IS the cross-plane correlation (S17): summarize which planes
	// contributed alongside the full timeline. The summary is a sorted list of
	// named counts, not a map keyed by plane, so the wire shape stays declared.
	counts := map[string]int{}
	for _, sig := range inc.Signals {
		counts[sig.Plane]++
	}
	planes := make([]mcp.PlaneSignals, 0, len(counts))
	for plane, n := range counts {
		planes = append(planes, mcp.PlaneSignals{Plane: plane, Count: n})
	}
	sort.Slice(planes, func(i, j int) bool { return planes[i].Plane < planes[j].Plane })
	return mcp.CorrelationResult{
		Incident:    projectIncident(inc),
		Planes:      planes,
		SignalCount: len(inc.Signals),
	}, nil
}

func (b mcpBackend) incident(ctx context.Context, p *auth.Principal, id string) (*incident.Incident, error) {
	var inc *incident.Incident
	err := b.scope(ctx, p, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.Incidents{}.Get(ctx, sc, id)
		inc = x
		if e != nil {
			return e
		}
		return inTime(ctx, sc, inc)
	})
	return inc, err
}

func (b mcpBackend) GetBGPEvents(ctx context.Context, p *auth.Principal, prefix string, limit int) (mcp.EventsResult, error) {
	return b.queryEvents(ctx, p, map[string]string{"type": "bgp", "prefix": prefix}, limit)
}

func (b mcpBackend) QueryFlows(ctx context.Context, p *auth.Principal, src, dst string, limit int) (mcp.EventsResult, error) {
	return b.queryEvents(ctx, p, map[string]string{"type": "flow", "src": src, "dst": dst}, limit)
}

// queryEvents goes through the S23 engine (events domain) — source RBAC+ABAC is
// checked again — and degrades gracefully when the events store is not wired in
// this deployment.
func (b mcpBackend) queryEvents(ctx context.Context, p *auth.Principal, sel map[string]string, limit int) (mcp.EventsResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	clean := map[string]string{}
	for k, v := range sel {
		if v != "" {
			clean[k] = v
		}
	}
	release, err := b.beginQuery(ctx, p) // fairness (S-T7)
	if err != nil {
		return mcp.EventsResult{}, err
	}
	retained := false
	defer func() {
		if !retained {
			release()
		}
	}()
	var scope *configEvidenceScope
	if b.owner != nil {
		scope = newConfigEvidenceScope(b.owner, p, mcp.CheckOriginatingCredential, ai.PermEventsRead, "ai.query")
		ctx = ai.WithCurrentEvidence(scope.withContext(ctx), scope.check)
	}
	res, err := b.engine.Query(ctx, p, ai.Query{Domain: ai.DomainEvents, Selector: clean, Limit: limit})
	if err != nil {
		if errors.Is(err, ai.ErrNoSource) {
			return mcp.EventsResult{Events: []ai.Row{}, Note: "the events store is not configured in this deployment"}, nil
		}
		return mcp.EventsResult{}, err
	}
	if scope != nil && len(scope.selected()) > 0 {
		if err := scope.check(ctx); err != nil {
			return mcp.EventsResult{}, err
		}
		if err := mcp.RetainNativePublication(ctx, scope.check, release); err != nil {
			return mcp.EventsResult{}, err
		}
		retained = true
	}
	// Engine.Query returns raw store rows. The internal, test-only correlate
	// helper applies its own reduction. This boundary is external, so the same
	// per-domain allow-list runs here.
	rows := mcp.SanitizeEventRows(res.Rows)
	for _, row := range rows {
		if reference, ok := row["routing"].(*change.RouteReference); ok && reference != nil {
			encoded, err := nativeRoutingChangeReference(*reference)
			if err != nil {
				return mcp.EventsResult{}, err
			}
			row["routing"] = encoded
		}
	}
	return mcp.EventsResult{Events: rows, Truncated: res.Truncated}, nil
}

func (b mcpBackend) ExplainDegradation(ctx context.Context, p *auth.Principal, question string, subject map[string]string) (ai.Answer, error) {
	release, err := b.beginQuery(ctx, p)
	if err != nil {
		return ai.Answer{}, err
	}
	retained := false
	defer func() {
		if !retained {
			release()
		}
	}()

	if b.owner == nil {
		return b.analyzer.Analyze(ctx, p, ai.Question{Text: question, Subject: subject})
	}
	scope := newConfigEvidenceScope(b.owner, p, mcp.CheckOriginatingCredential, ai.PermEventsRead, "ai.query")
	ctx = ai.WithCurrentEvidence(scope.withContext(ctx), scope.check)
	answer, err := b.analyzer.Analyze(ctx, p, ai.Question{Text: question, Subject: subject})
	if err != nil {
		return ai.Answer{}, err
	}
	if len(scope.selected()) > 0 {
		if err := mcp.RetainNativePublication(ctx, scope.check, release); err != nil {
			return ai.Answer{}, err
		}
		retained = true
	}
	for _, evidence := range answer.Evidence {
		if reference, ok := evidence.Fields["routing"].(*change.RouteReference); ok && reference != nil {
			encoded, err := nativeRoutingChangeReference(*reference)
			if err != nil {
				return ai.Answer{}, err
			}
			evidence.Fields["routing"] = encoded
		}
	}
	return answer, nil
}

// NewMCPAuthenticator resolves a control-plane bearer token to a principal: the
// token's tenant plus the owning user's effective permissions and ABAC subject
// attributes (RLS-scoped). The token lookup is pre-tenant (the token determines
// the tenant), like sessions.
func NewMCPAuthenticator(pool *pgxpool.Pool, status TenantStatusSource, requireMFA bool) mcp.Authenticator {
	return mcpAuthenticator{pool: pool, status: status, requireMFA: requireMFA}
}

// MCPAuthenticator builds an MCP authenticator that enforces THIS server's
// tenant-lifecycle and MFA policy, so the MCP listener gates tokens exactly as
// the /v1 edge does (AUTHZ-12).
func (s *Server) MCPAuthenticator() mcp.Authenticator {
	return NewMCPAuthenticator(s.pool, s.tenantStatus, s.requireMFA)
}

type mcpAuthenticator struct {
	pool       *pgxpool.Pool
	status     TenantStatusSource
	requireMFA bool
}

func (a mcpAuthenticator) Authenticate(ctx context.Context, bearer string) (*auth.Principal, error) {
	acceptedHash := crypto.Hash([]byte(bearer))
	res, err := store.NewMCPTokens(a.pool).AuthenticateFull(ctx, acceptedHash)
	if err != nil {
		return nil, err
	}
	tenantID := res.TenantID
	// D-62: a quarantined tenant's token is refused before any tenant read,
	// with the actionable cause (the MCP edges map it to 503).
	if err := tenancy.CheckQuarantine(tenantID); err != nil {
		return nil, err
	}
	if err := a.checkTenantPolicy(ctx, tenantID); err != nil {
		return nil, err
	}
	var p *auth.Principal
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), a.pool, func(ctx context.Context, sc tenancy.Scope) error {
		p, err = readMCPPrincipal(ctx, sc, res)
		return err
	})
	return p, err
}

// readMCPPrincipal reads what a token may do right now, in the caller's tenant
// transaction.
func readMCPPrincipal(ctx context.Context, sc tenancy.Scope, res store.AuthResult) (*auth.Principal, error) {
	grants, err := (store.Permissions{}).ForSubject(ctx, sc, "user", res.UserID)
	if err != nil {
		return nil, err
	}
	p, err := principalFromMCPAuthentication(res, grants)
	if err != nil {
		return nil, err
	}
	u, err := (store.Users{}).Get(ctx, sc, res.UserID)
	if err != nil {
		return nil, err
	}
	// A token for a deprovisioned user is rejected (AUTHZ-02).
	if u.Status != "active" {
		return nil, store.ErrInvalidToken
	}
	p.Email = u.Email
	p.DisplayName = u.DisplayName
	p.Attributes = composeSubjectAttributes(u.Attributes, p.MFASatisfied)
	// INV-03/RT-02: a scoped token exercises only its permission subset over MCP
	// too, not the owner's full RBAC.
	return narrowPrincipalToScopes(p, res.Scopes), nil
}

// mcpWriteFence makes every write transaction of a tool confirm the token first,
// in that transaction: it must still be live, and its user must still hold what
// the call was admitted with. The token row stays locked until the commit, so a
// revocation that returns has no write of that token behind it.
//
// Every transport authenticates with a token, so every one of its callers is
// fenced. A principal that never came from a token has none to hold.
func mcpWriteFence(ctx context.Context, p *auth.Principal) context.Context {
	if p == nil || !p.ViaBearerToken {
		return ctx
	}
	admitted := auth.ClonePrincipal(p)
	return tenancy.WithTenantTxGuard(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		if admitted.CredentialID == "" || sc.Tenant.String() != admitted.TenantID {
			return mcp.ErrForbidden
		}
		held, err := (store.MCPTokens{}).HoldScoped(ctx, sc, admitted.CredentialID)
		if errors.Is(err, store.ErrInvalidToken) {
			return mcp.ErrForbidden
		}
		if err != nil {
			return err
		}
		current, err := readMCPPrincipal(ctx, sc, held)
		if err != nil {
			return err
		}
		if !auth.SamePrincipalAuthority(admitted, current) {
			return mcp.ErrForbidden
		}
		return nil
	})
}

// checkTenantPolicy runs after the credential resolves its own tenant and before
// loading user/grant data. A payload tenant can never select the policy source.
func (a mcpAuthenticator) checkTenantPolicy(ctx context.Context, tenantID string) error {
	if err := checkTenantLifecycleContext(ctx, a.status, tenantID); err != nil {
		var domain *apierror.Error
		if errors.As(err, &domain) && domain.Kind == apierror.KindForbidden {
			return fmt.Errorf("%w: %s", mcp.ErrForbidden, domain.Message)
		}
		return err
	}
	if a.requireMFA {
		return fmt.Errorf("%w: multi-factor authentication required", mcp.ErrForbidden)
	}
	return nil
}

// ProposeRemediation implements the proposal-only MCP tool (S-EE5). It
// delegates to the remediation Service, which ALWAYS creates a state=proposed
// proposal — this path can never approve or execute. When the feature is
// unlicensed (no service installed), the tool errors. The proposer is recorded
// as the AI for display. The initiating account stays bound to the decision.
func (b mcpBackend) ProposeRemediation(ctx context.Context, p *auth.Principal, kind, title, rationale, target, incidentID string) (mcp.ProposalResult, error) {
	if b.remediation == nil {
		return mcp.ProposalResult{}, errors.New("remediation is not enabled in this deployment")
	}
	prop, err := b.remediation.Propose(auth.WithPrincipal(ctx, p), p.TenantID, "ai:propose_remediation", remediation.ProposeInput{
		Kind: remediation.Kind(kind), Title: title, Rationale: rationale,
		Target: target, IncidentID: incidentID,
	})
	if err != nil {
		return mcp.ProposalResult{}, err
	}
	return mcp.ProposalResult{
		ID:         prop.ID,
		Kind:       string(prop.Kind),
		Title:      prop.Title,
		Rationale:  prop.Rationale,
		Target:     prop.Target,
		IncidentID: prop.IncidentID,
		State:      string(prop.State),
		ProposedBy: prop.ProposedBy,
		CreatedAt:  prop.CreatedAt,
	}, nil
}

// Credential verification precedes this projection. Preserve only the current
// tenant/user and grants; stateless requests create no worker/history origin.
func principalFromMCPAuthentication(result store.AuthResult, grants []auth.PermissionGrant) (*auth.Principal, error) {
	return auth.PrincipalWithPermissionGrants(&auth.Principal{
		TenantID: result.TenantID, UserID: result.UserID, ViaBearerToken: true, CredentialID: result.TokenID,
	}, grants), nil
}
