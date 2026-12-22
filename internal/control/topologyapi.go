// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

// Topology + what-if API (S43, F40-full). GET /v1/topology serves the
// tenant's dependency graph (live, or AS IT WAS at ?at= — the versioned-graph
// contract); POST /v1/topology/whatif simulates a node/link failure and
// returns the predicted impact with its coverage/honesty block. GET
// /v1/topology/whatif/export reruns that same read-only calculation as an
// audited JSON download. The graph is
// fed by a consumer over the streams the control plane already receives
// (eBPF service edges, BGP events, device telemetry) plus path discoveries at
// save time. Tenant first, always: every read resolves the caller's tenant
// before touching the store (guardrail 1).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/entity"
	bgpv1 "github.com/ctlplne/probectl/internal/gen/probectl/bgp/v1"
	devicev1 "github.com/ctlplne/probectl/internal/gen/probectl/device/v1"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// WithTopology attaches the topology store backing /v1/topology and the
// what-if API. nil is a no-op (the endpoints report topology_running=false).
func (s *Server) WithTopology(st topology.Store) *Server {
	if st != nil {
		s.topo = st
		s.rebuildAnalyzer()
	}
	return s
}

// handleTopology serves GET /v1/topology[?at=RFC3339] — the caller's tenant's
// graph in the layout-agnostic viz shape, with the coverage block.
func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.topo == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"topology_running": false,
			"nodes":            []topology.VizNode{}, "edges": []topology.VizEdge{},
		})
		return nil
	}
	// No ?at → the LIVE graph (everything currently known); ?at → the graph
	// as it was at that instant (the versioned-graph contract).
	at, err := atParam(r, time.Time{})
	if err != nil {
		return err
	}
	graph, err := s.topo.ForTenant(tid)
	if err != nil {
		return apierror.Forbidden("tenant topology scope is invalid").Wrap(err)
	}
	var snap topology.Snapshot
	if at.IsZero() {
		snap = graph.Latest()
	} else {
		snap = graph.SnapshotAt(at)
	}
	viz := topology.ToViz(snap)
	projection := map[string]any{}
	contextID := r.URL.Query().Get("context_id")
	kubernetes := r.URL.Query().Get("include_kubernetes")
	if kubernetes != "" && kubernetes != "false" && kubernetes != "true" {
		return apierror.BadRequest("include_kubernetes must be true or false")
	}
	if kubernetes == "true" && contextID == "" {
		return apierror.BadRequest("Kubernetes topology requires context_id")
	}
	if contextID != "" {
		if s.pool == nil {
			return apierror.Unavailable("entity registry is not configured")
		}
		if err := s.authorize(r.Context(), auth.PrincipalFrom(r.Context()),
			"entities.read", auth.RBACGlobal, nil); err != nil {
			return err
		}
		checkedAt, truncated, err := s.projectTopologyEntities(r, tid, contextID, &viz)
		if err != nil {
			return err
		}
		projection["canonical_context_id"] = contextID
		projection["canonical_projection_current_at"] = checkedAt
		projection["canonical_projection_truncated"] = truncated
	}
	if kubernetes == "true" {
		if err := s.projectKubernetesTopology(r.Context(), entity.Scope{TenantID: tid, ContextID: contextID}, at, &viz, false); err != nil {
			return err
		}
	}
	if cloud := r.URL.Query().Get("include_cloud"); cloud != "" && cloud != "false" {
		if cloud != "true" {
			return apierror.BadRequest("include_cloud must be true or false")
		}
		if err := s.projectCloudTopology(r.Context(), tid, at, &viz); err != nil {
			return err
		}
		projection["cloud_latest_only"] = true
	}
	response := map[string]any{
		"topology_running": true,
		"at":               snap.At.UTC(),
		"nodes":            viz.Nodes,
		"edges":            viz.Edges,
		"coverage":         topology.SnapshotCoverage(snap),
	}
	for key, value := range projection {
		response[key] = value
	}
	writeJSON(w, http.StatusOK, response)
	return nil
}

func (s *Server) projectCloudTopology(ctx context.Context, tenant string, at time.Time, viz *topology.Viz) error {
	if s.pool == nil {
		return apierror.Unavailable("cloud topology inventory storage unavailable")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ctx = tenancy.WithTenant(ctx, tenancy.ID(tenant))
	var observations []topology.CloudInventory
	err := tenancy.InTenantReadSnapshot(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		observations, err = (store.CloudTopologyInventories{}).Visible(ctx, sc, at)
		return err
	})
	if err != nil {
		return err
	}
	for _, observation := range observations {
		if err := topology.ProjectCloudInventory(viz, observation); err != nil {
			return apierror.Unavailable("stored cloud topology could not be projected").Wrap(err)
		}
	}
	return nil
}

// projectTopologyEntities preserves stable graph node IDs for what-if and
// historical reads. Only an explicit operator context adds a current,
// bounded canonical projection; unresolved and conflicting IPs stay visible.
func (s *Server) projectTopologyEntities(r *http.Request, tenantID, contextID string,
	viz *topology.Viz) (time.Time, bool, error) {
	scope, err := (entity.Scope{TenantID: tenantID, ContextID: contextID}).Normalize()
	if err != nil {
		return time.Time{}, false, entityAPIError(err)
	}
	principal := auth.PrincipalFrom(r.Context())
	resource, err := s.entityResource(tenancy.WithTenant(r.Context(), tenancy.ID(tenantID)), scope)
	if err != nil {
		return time.Time{}, false, err
	}
	if err := s.authorize(r.Context(), principal, ai.PermEntitiesRead,
		auth.RBACGlobal, resource); err != nil {
		return time.Time{}, false, err
	}
	const maxProjectionAddresses = 640
	addresses := make([]string, 0, min(len(viz.Nodes), maxProjectionAddresses))
	seen := make(map[string]bool)
	nodeAddresses := make(map[int]string)
	truncated := false
	for i, node := range viz.Nodes {
		value := ""
		for _, prefix := range []string{"device:", "hop:", "host:"} {
			if rest, ok := strings.CutPrefix(node.ID, prefix); ok {
				value = rest
				break
			}
		}
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" {
			continue
		}
		canonical := address.Unmap().String()
		if !seen[canonical] {
			if len(addresses) == maxProjectionAddresses {
				truncated = true
				continue
			}
			seen[canonical] = true
			addresses = append(addresses, canonical)
		}
		nodeAddresses[i] = canonical
	}
	results, err := store.NewEntityRegistry(s.pool).ResolveAddresses(
		tenancy.WithTenant(r.Context(), tenancy.ID(tenantID)), scope, addresses)
	if err != nil {
		return time.Time{}, false, entityAPIError(err)
	}
	for _, result := range results {
		if err := s.authorizeEntityResolution(r.Context(), principal, result, resource); err != nil {
			return time.Time{}, false, err
		}
	}
	for i, address := range nodeAddresses {
		result := results[address]
		viz.Nodes[i].CanonicalStatus = string(result.Status)
		if result.Status == entity.Resolved {
			viz.Nodes[i].CanonicalEntityID = result.EntityID
		}
	}
	return time.Now().UTC(), truncated, nil
}

type whatIfRequest topology.FailureSimulationRequest

func (req whatIfRequest) hasTraffic() bool {
	return req.ContextID != "" || req.FailureInterfaceID != "" || req.TrafficFrom != "" ||
		req.TrafficTo != "" || req.RunoutUntil != "" || req.MaximumPollGap != ""
}

type whatIfResponse struct {
	topology.Impact
	Traffic *topologyFailureTraffic `json:"traffic,omitempty"`
}

// handleWhatIf serves POST /v1/topology/whatif — predicted impact of failing
// one element. Read-only: it simulates on a copy and never mutates the graph
// (observe-only; acting on predictions is S-EE5, human-gated).
func (s *Server) handleWhatIf(w http.ResponseWriter, r *http.Request) error {
	var req whatIfRequest
	if err := decodeJSONLimit(r, 1<<16, &req); err != nil {
		return err
	}
	return s.serveWhatIf(w, r, req, false)
}

// handleWhatIfExport returns the same observe-only prediction as an
// attachment. The audit-route policy classifies this endpoint as an export,
// so every download gets a tenant-scoped tamper-evident receipt.
func (s *Server) handleWhatIfExport(w http.ResponseWriter, r *http.Request) error {
	query := r.URL.Query()
	req := whatIfRequest{Target: query.Get("target"), At: query.Get("at"), ContextID: query.Get("context_id"),
		FailureInterfaceID: query.Get("failure_interface_id"), TrafficFrom: query.Get("traffic_from"),
		TrafficTo: query.Get("traffic_to"), RunoutUntil: query.Get("runout_until"), MaximumPollGap: query.Get("maximum_poll_gap")}
	return s.serveWhatIf(w, r, req, true)
}

func (s *Server) serveWhatIf(w http.ResponseWriter, r *http.Request, req whatIfRequest, export bool) error {
	attachment := func() {
		if export {
			w.Header().Set("Content-Disposition", `attachment; filename="probectl-topology-whatif.json"`)
		}
	}
	if !req.hasTraffic() {
		imp, err := s.simulateWhatIf(r, req)
		if err != nil {
			return err
		}
		attachment()
		writeJSON(w, http.StatusOK, imp)
		return nil
	}
	op, err := s.beginCapacityForecast(r)
	if err != nil {
		return topologyFailureError(err)
	}
	defer op.done()
	if deadline, ok := op.request.Context().Deadline(); ok {
		_ = http.NewResponseController(w).SetWriteDeadline(deadline.Add(15 * time.Second))
	}
	result, err := s.measureTopologyWhatIf(op, req)
	if err != nil {
		return err
	}
	body, err := json.Marshal(result)
	if err != nil {
		return apierror.Unavailable("complete traffic simulation output is unavailable")
	}
	if int64(len(body)) >= op.budget.ResponseBytes || int64(len(body)) >= op.budget.MemoryBytes/16 {
		return apierror.TooLarge("complete traffic simulation exceeds response admission")
	}
	if err := result.Traffic.checkPublication(); err != nil {
		return topologyFailureError(err)
	}
	current := s.resolvePrincipal(op.request)
	if current == nil {
		return unauthenticated(r)
	}
	if !auth.SamePrincipalAuthority(op.actor, current) {
		return apierror.Forbidden("credential authority changed; run a fresh simulation")
	}
	if err := op.request.Context().Err(); err != nil {
		return topologyFailureError(err)
	}
	attachment()
	writeJSON(w, http.StatusOK, json.RawMessage(body))
	return nil
}

func (s *Server) simulateWhatIf(r *http.Request, req whatIfRequest) (topology.Impact, error) {
	tid, err := s.principalTenant(r)
	if err != nil {
		return topology.Impact{}, err
	}
	if s.topo == nil {
		return topology.Impact{}, apierror.Unavailable("topology is not wired on this deployment")
	}
	if req.Target == "" {
		return topology.Impact{}, apierror.BadRequest("target (node or edge id) is required")
	}
	if _, err := s.topo.ForTenant(tid); err != nil {
		return topology.Impact{}, apierror.Forbidden("tenant topology scope is invalid").Wrap(err)
	}
	var at time.Time // zero = simulate over the live graph
	if req.At != "" {
		parsed, err := time.Parse(time.RFC3339, req.At)
		if err != nil {
			return topology.Impact{}, apierror.BadRequest("at must be RFC3339")
		}
		at = parsed
	}
	// The SLO engine (S45) feeds SLO impact into the simulation when wired;
	// a typed-nil must become a nil INTERFACE so Simulate's checks behave.
	var sloSrc topology.SLOSource
	if s.sloEngine != nil {
		sloSrc = s.sloEngine
	}
	// The served what-if paths (POST and the export GET) always run under an
	// explicit budget: an unbounded simulation on a synchronous handler is the
	// availability risk S-29804e53 names. Exhausting a bound yields a PARTIAL
	// result with a note, never a long-running request.
	imp, err := topology.SimulateWithBudget(s.topo, tid, req.Target, at, sloSrc, s.whatIfBudget())
	if err != nil {
		return topology.Impact{}, apierror.NotFound(err.Error())
	}
	return imp, nil
}

// atParam parses ?at=RFC3339 with a default.
func atParam(r *http.Request, def time.Time) (time.Time, error) {
	raw := r.URL.Query().Get("at")
	if raw == "" {
		return def, nil
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, apierror.BadRequest("at must be RFC3339")
	}
	return at, nil
}

// TopologyConsumer folds the streams the control plane already receives into
// the dependency graph: eBPF service edges (S20/S21), BGP routing events
// (S14), and device telemetry (S39). Path discoveries fold in at save time
// (see handleDiscoverPath). Unscoped records are dropped (guardrail 1).
type TopologyConsumer struct {
	// l7strip is the D-43 ingest strip (nil = metadata for every tenant).
	l7strip    *L7IngestStrip
	store      topology.Store
	bus        bus.Bus
	log        *slog.Logger
	rejections *rejectionLogger       // DPR-074: fail-closed rejections, loud once per window
	binding    pipeline.TenantBinding // TENANT-101; nil = unit tests
	clock      func() time.Time
	ledger     *topologyIntegrityLedger
	nsTenants  map[string]string
	// ebpf is the durable eBPF aggregate store (ARCH-008). When set, every
	// verified service edge is also persisted, so the differentiator plane has
	// history and survives a restart instead of living only in the RAM graph.
	// nil = not wired (in-RAM graph only, the previous behavior).
	ebpf ebpfstore.Store
	// neighbors is the durable current-evidence store for LLDP/CDP snapshots.
	// The graph remains a derived view; persistence happens before bus ack.
	neighbors device.NeighborStore
	// collectionOutcomes stores the bounded readiness receipt independently
	// from adjacency snapshots, so failure cannot be interpreted as empty.
	collectionOutcomes device.CollectionOutcomeStore
	// strictLane refuses agent-published records on the shared pooled lane.
	// Tenant-namespaced broker lanes remain authoritative (WIRE-001).
	strictLane bool
}

// WithL7IngestStrip wires the D-43 ingest strip (shared by every eBPF consumer).
func (tc *TopologyConsumer) WithL7IngestStrip(st *L7IngestStrip) *TopologyConsumer {
	tc.l7strip = st
	return tc
}

// WithEBPFStore wires durable persistence of eBPF service-edge aggregates
// (ARCH-008). nil keeps the in-RAM-only behavior.
func (tc *TopologyConsumer) WithEBPFStore(s ebpfstore.Store) *TopologyConsumer {
	tc.ebpf = s
	return tc
}

// WithDeviceNeighborStore wires forced-RLS current-evidence persistence.
func (tc *TopologyConsumer) WithDeviceNeighborStore(s device.NeighborStore) *TopologyConsumer {
	tc.neighbors = s
	return tc
}

// WithDeviceCollectionOutcomeStore wires forced-RLS current receipt persistence.
func (tc *TopologyConsumer) WithDeviceCollectionOutcomeStore(s device.CollectionOutcomeStore) *TopologyConsumer {
	tc.collectionOutcomes = s
	return tc
}

// WithStrictTenantLanes requires agent-published topology inputs to arrive on
// a tenant-namespaced lane. This applies before any graph or neighbor write.
func (tc *TopologyConsumer) WithStrictTenantLanes(strict bool) *TopologyConsumer {
	tc.strictLane = strict
	return tc
}

// NewTopologyConsumer builds the consumer over a non-nil store.
func NewTopologyConsumer(b bus.Bus, st topology.Store, log *slog.Logger) *TopologyConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &TopologyConsumer{store: st, bus: b, log: log, clock: time.Now, ledger: newTopologyIntegrityLedger(), rejections: newRejectionLogger(0)}
}

// WithTenantBinding installs registry-backed tenant verification (TENANT-101)
// for the agent-published planes this view derives from. Run refuses nil;
// isolated direct-handler unit tests may omit it.
func (tc *TopologyConsumer) WithTenantBinding(b pipeline.TenantBinding) *TopologyConsumer {
	tc.binding = b
	return tc
}

// WithNamespaceTenants subscribes topology to each siloed tenant's telemetry
// lane. The lane tenant overrides the payload tenant before graph mutation.
func (tc *TopologyConsumer) WithNamespaceTenants(ns map[string]string) *TopologyConsumer {
	tc.nsTenants = ns
	return tc
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (tc *TopologyConsumer) LaneFanoutEnabled() bool { return true }

func (tc *TopologyConsumer) receivedAt() time.Time {
	if tc != nil && tc.clock != nil {
		return tc.clock()
	}
	return time.Now()
}

// rejectBatch verifies a batch's claimed identities and reports whether the
// batch must be dropped (fail closed) — counted, never silent.
func (tc *TopologyConsumer) rejectBatch(ctx context.Context, plane, laneTenant string, ids []pipeline.Identity) bool {
	if len(ids) == 0 || (tc.binding == nil && !tc.strictLane) {
		return false
	}
	if _, _, err := pipeline.VerifyBatchTenantStrict(ctx, tc.binding, laneTenant, tc.strictLane, ids); err != nil {
		tc.rejections.Log(tc.log, "REJECTED batch: tenant verification failed (TENANT-101, fail closed)",
			[]string{"topology", plane, ids[0].Tenant, ids[0].Agent, err.Error()},
			"view", "topology", "plane", plane, "claimed_tenant", ids[0].Tenant,
			"agent_id", ids[0].Agent, "error", err.Error())
		tc.rejectTenant(plane)
		return true
	}
	return false
}

func (tc *TopologyConsumer) rejectTenant(plane string) {
	tc.ledger.addRejected(plane, 1)
	pipeline.RecordTenantRejection()
}

// Run subscribes until ctx is canceled. The topology graph is a pure in-RAM
// view, so it uses PER-REPLICA consumer groups (viewGroup) — each replica fans
// in the whole stream and builds the complete graph, making /v1/topology
// coherent at any replica count (ARCH-003).
func (tc *TopologyConsumer) Run(ctx context.Context) error {
	if tc.binding == nil {
		return errors.New("topology: tenant binding required to consume telemetry")
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return pipeline.RunLanes(gctx, tc.bus, bus.EBPFFlowsTopic, viewGroup("topology-ebpf"), tc.nsTenants, tc.handleEBPFLane)
	})
	g.Go(func() error {
		return pipeline.RunLanes(gctx, tc.bus, bus.BGPEventsTopic, viewGroup("topology-bgp"), tc.nsTenants, tc.handleBGPLane)
	})
	g.Go(func() error {
		return pipeline.RunLanes(gctx, tc.bus, bus.DeviceMetricsTopic, viewGroup("topology-device"), tc.nsTenants, tc.handleDeviceLane)
	})
	g.Go(func() error {
		return pipeline.RunLanes(gctx, tc.bus, bus.DeviceNeighborsTopic, viewGroup("topology-device-neighbors"), tc.nsTenants, tc.handleDeviceNeighborLane)
	})
	g.Go(func() error {
		return pipeline.RunLanes(gctx, tc.bus, bus.DeviceCollectionOutcomesTopic, viewGroup("topology-device-collection-outcomes"), tc.nsTenants, tc.handleDeviceCollectionOutcomeLane)
	})
	return g.Wait()
}

func (tc *TopologyConsumer) handleEBPF(ctx context.Context, msg bus.Message) error {
	return tc.handleEBPFLane(ctx, msg, "")
}

func (tc *TopologyConsumer) handleEBPFLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	tc.ledger.addReceived("ebpf", 1)
	// D-43: the shared ingest door — lane tenant first, then the L7 strip.
	// This consumer persists to the eBPF store, so its strip is the counted one.
	batch, err := decodeEBPFBatch(ctx, tc.l7strip, msg, laneTenant, true)
	if err != nil {
		tc.ledger.addMalformed("ebpf", 1)
		tc.log.Warn("topology: skipping malformed ebpf batch", "error", err)
		return nil
	}
	// Edges carry a tenant but no agent, so the batch names its own observer
	// (DPR-1104) and every flow must agree with it. A batch from an older agent
	// names none, and its flows alone say who sent it. Whoever is named is
	// verified against the registry below; a mixed batch is an injection vector.
	ids := make([]pipeline.Identity, 0, len(batch.GetFlows())+1)
	if batch.GetAgentId() != "" {
		ids = append(ids, pipeline.Identity{Tenant: batch.GetTenantId(), Agent: batch.GetAgentId(), Version: batch.GetAgentVersion()})
	}
	for _, f := range batch.GetFlows() {
		ids = append(ids, pipeline.Identity{Tenant: f.GetTenantId(), Agent: f.GetAgentId(), Version: batch.GetAgentVersion()})
	}
	if tc.rejectBatch(ctx, "ebpf", laneTenant, ids) {
		return nil
	}
	// TENANT-006: a batch of edges that names no agent has a tenant claim nobody
	// can verify — a credential holder could forge a foreign tenant on edges
	// alone (the residual pooled-lane injection vector). With registry
	// verification active (production) it FAILS CLOSED. Only an agent older than
	// DPR-1104 sends one, when a flush holds no flows. (Unit tests run with no
	// binding and keep the prior in-RAM behavior.)
	if tc.binding != nil && len(ids) == 0 && len(batch.GetEdges()) > 0 {
		tc.rejectTenant("ebpf")
		claimed := batch.GetEdges()[0].GetTenantId()
		tc.rejections.Log(tc.log, "REJECTED batch: service edges name no agent to verify, upgrade the eBPF agent that sent them (TENANT-006, fail closed)",
			[]string{"topology", "ebpf", "edges-only", claimed},
			"view", "topology", "plane", "ebpf", "edges", len(batch.GetEdges()), "claimed_tenant", claimed)
		return nil
	}
	if len(ids) > 0 {
		for _, e := range batch.GetEdges() {
			if e.GetTenantId() != "" && e.GetTenantId() != ids[0].Tenant {
				tc.rejectTenant("ebpf")
				tc.log.Error("REJECTED batch: edge tenant differs from the batch's verified tenant (TENANT-101, fail closed)",
					"view", "topology", "batch_tenant", ids[0].Tenant, "edge_tenant", e.GetTenantId())
				return nil
			}
		}
	}
	receivedAt := tc.receivedAt()
	// Edges carry no agent of their own: the batch names the one agent that
	// observed them (rejectBatch refused a mixed batch above). A batch that
	// names none, accepted only without a registry, leaves it empty.
	observer := ""
	if len(ids) > 0 {
		observer = ids[0].Agent
	}
	var durable []ebpfstore.Edge
	graphs := map[string]topology.TenantStore{}
	pending := map[string][]func(topology.TenantStore){}
	for _, e := range batch.GetEdges() {
		if e.GetTenantId() == "" {
			tc.ledger.addUnscoped("ebpf", 1)
			continue
		}
		firstSeen, lastSeen := serviceEdgeTimes(e, receivedAt)
		if _, err := tc.graphFor(graphs, e.GetTenantId()); err != nil {
			tc.ledger.addUnscoped("ebpf", 1)
			tc.log.Error("topology: rejecting ebpf edge with invalid tenant scope", "tenant_id", e.GetTenantId(), "error", err.Error())
			continue
		}
		edge := topology.FromServiceEdge(e)
		pending[e.GetTenantId()] = append(pending[e.GetTenantId()], func(g topology.TenantStore) {
			g.ObserveServiceEdge(edge, firstSeen)
			if !lastSeen.Equal(firstSeen) {
				g.ObserveServiceEdge(edge, lastSeen)
			}
		})
		if tc.ebpf != nil {
			durable = append(durable, ebpfstore.Edge{
				TenantID: e.GetTenantId(), AgentID: observer,
				WindowStart: firstSeen.Truncate(time.Minute),
				SrcWorkload: e.GetSource(), DstWorkload: e.GetDestination(),
				DstPort: uint16(e.GetDestinationPort()), L7Protocol: e.GetL7Protocol(),
				Bytes: e.GetBytes(), Packets: e.GetPackets(), Connections: e.GetConnections(),
			})
		}
		tc.ledger.addStored("ebpf", 1)
	}
	// DPR-106: one write fence per tenant per batch. A flush carries the
	// cumulative service map (hundreds of edges); fencing each edge in its own
	// provider transaction cost seconds per record and the consumer never
	// caught up with the bus.
	tc.applyPending(graphs, pending)
	// SPINE-001: persist the aggregates before acknowledging the bus message.
	// The in-RAM graph update above is idempotent enough for redelivery; a
	// durable-store failure must return an error so Kafka/NATS/direct mode does
	// not commit an original batch that only exists in a volatile view.
	if tc.ebpf != nil && len(durable) > 0 {
		if err := tc.ebpf.Insert(ctx, durable); err != nil {
			tc.ledger.addPersistFailed("ebpf", uint64(len(durable)))
			tc.log.Error("ebpf aggregate persist failed; refusing ack so the bus can redeliver", "error", err.Error())
			return fmt.Errorf("topology: persist ebpf aggregates: %w", err)
		}
	}
	return nil
}

func (tc *TopologyConsumer) handleBGP(ctx context.Context, msg bus.Message) error {
	return tc.handleBGPLane(ctx, msg, "")
}

func (tc *TopologyConsumer) handleBGPLane(_ context.Context, msg bus.Message, laneTenant string) error {
	tc.ledger.addReceived("bgp", 1)
	var ev bgpv1.BGPEvent
	if err := proto.Unmarshal(msg.Value, &ev); err != nil {
		tc.ledger.addMalformed("bgp", 1)
		tc.log.Warn("topology: skipping malformed bgp event", "error", err)
		return nil
	}
	if _, err := bindBGPEventAuthenticatedTenant(&ev, msg, laneTenant, tc.strictLane); err != nil {
		if errors.Is(err, errBGPMissingTenantEnvelope) {
			tc.ledger.addUnscoped("bgp", 1)
		} else {
			tc.rejectTenant("bgp")
		}
		tc.log.Error("topology: rejecting bgp event tenant envelope (RED-005/AUTHZ-11, fail closed)",
			"key_tenant", string(msg.Key), "lane_tenant", laneTenant, "payload_tenant", ev.GetTenantId(), "error", err.Error())
		return nil
	}
	if ev.GetTenantId() == "" {
		tc.ledger.addUnscoped("bgp", 1)
		return nil
	}
	graph, err := tc.store.ForTenant(ev.GetTenantId())
	if err != nil {
		tc.ledger.addUnscoped("bgp", 1)
		tc.log.Error("topology: rejecting bgp event with invalid tenant scope", "tenant_id", ev.GetTenantId(), "error", err.Error())
		return nil
	}
	at := pipeline.NormalizeEventTimeUnixNano(ev.GetDetectedAtUnixNano(), tc.receivedAt())
	graph.ObserveRouting(topology.FromBGPEvent(&ev), at)
	tc.ledger.addStored("bgp", 1)
	return nil
}

func (tc *TopologyConsumer) handleDevice(ctx context.Context, msg bus.Message) error {
	return tc.handleDeviceLane(ctx, msg, "")
}

func (tc *TopologyConsumer) handleDeviceLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	tc.ledger.addReceived("device", 1)
	var batch devicev1.DeviceMetricBatch
	if err := proto.Unmarshal(msg.Value, &batch); err != nil {
		tc.ledger.addMalformed("device", 1)
		tc.log.Warn("topology: skipping malformed device batch", "error", err)
		return nil
	}
	stampDeviceBatchLaneTenant(&batch, laneTenant)
	ids := make([]pipeline.Identity, 0, len(batch.GetMetrics()))
	devGraphs := map[string]topology.TenantStore{}
	devPending := map[string][]func(topology.TenantStore){}
	for _, m := range batch.GetMetrics() {
		ids = append(ids, pipeline.Identity{Tenant: m.GetTenantId(), Agent: m.GetAgentId()})
	}
	if tc.rejectBatch(ctx, "device", laneTenant, ids) {
		return nil
	}
	receivedAt := tc.receivedAt()
	for _, m := range batch.GetMetrics() {
		if m.GetTenantId() == "" {
			tc.ledger.addUnscoped("device", 1)
			continue
		}
		if m.GetDeviceAddress() == "" {
			tc.ledger.addMalformed("device", 1)
			continue
		}
		if _, err := tc.graphFor(devGraphs, m.GetTenantId()); err != nil {
			tc.ledger.addUnscoped("device", 1)
			tc.log.Error("topology: rejecting device metric with invalid tenant scope", "tenant_id", m.GetTenantId(), "error", err.Error())
			continue
		}
		// Interface addresses are additive replayable identity metadata. Older
		// producers omit them and still yield device nodes without device→hop
		// links; the what-if API reports that coverage gap explicitly.
		input := topology.DeviceInput{
			Address: m.GetDeviceAddress(),
			Name:    m.GetDeviceName(),
			Source:  m.GetSource(),
			AgentID: m.GetAgentId(),
			IfIndex: m.GetIfIndex(),
			IfName:  m.GetIfName(),
			InterfaceIPs: append(
				[]string(nil),
				m.GetInterfaceAddresses()...,
			),
		}
		at := pipeline.NormalizeEventTimeUnixNano(m.GetTimeUnixNano(), receivedAt)
		devPending[m.GetTenantId()] = append(devPending[m.GetTenantId()], func(g topology.TenantStore) { g.ObserveDevice(input, at) })
		tc.ledger.addStored("device", 1)
	}
	tc.applyPending(devGraphs, devPending) // DPR-106: one fence per tenant per batch
	return nil
}

// graphFor resolves a tenant's graph once per batch.
func (tc *TopologyConsumer) graphFor(graphs map[string]topology.TenantStore, tenant string) (topology.TenantStore, error) {
	if g, ok := graphs[tenant]; ok {
		return g, nil
	}
	g, err := tc.store.ForTenant(tenant)
	if err != nil {
		return nil, err
	}
	graphs[tenant] = g
	return g, nil
}

// applyPending applies every collected observation of a tenant under one
// write fence (DPR-106); unfenced stores run the observations directly.
func (tc *TopologyConsumer) applyPending(graphs map[string]topology.TenantStore, pending map[string][]func(topology.TenantStore)) {
	for tenant, writes := range pending {
		g, ok := graphs[tenant]
		if !ok || len(writes) == 0 {
			continue
		}
		topology.ObserveBatched(g, func(store topology.TenantStore) {
			for _, w := range writes {
				w(store)
			}
		})
	}
}

func (tc *TopologyConsumer) handleDeviceNeighbors(ctx context.Context, msg bus.Message) error {
	return tc.handleDeviceNeighborLane(ctx, msg, "")
}

func (tc *TopologyConsumer) handleDeviceCollectionOutcomes(ctx context.Context, msg bus.Message) error {
	return tc.handleDeviceCollectionOutcomeLane(ctx, msg, "")
}

func (tc *TopologyConsumer) handleDeviceCollectionOutcomeLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	tc.ledger.addReceived("device", 1)
	var batch devicev1.DeviceCollectionOutcomeBatch
	if err := proto.Unmarshal(msg.Value, &batch); err != nil {
		tc.ledger.addMalformed("device", 1)
		tc.log.Warn("topology: skipping malformed device collection outcome batch", "error", err)
		return nil
	}
	stampDeviceCollectionOutcomeBatchLaneTenant(&batch, laneTenant)
	if len(batch.GetOutcomes()) == 0 || len(batch.GetOutcomes()) > device.MaxCollectionOutcomesPerTenant {
		tc.ledger.addMalformed("device", 1)
		return nil
	}
	first := batch.GetOutcomes()[0]
	if first.GetTenantId() == "" || first.GetAgentId() == "" {
		tc.ledger.addUnscoped("device", 1)
		return nil
	}
	ids := make([]pipeline.Identity, 0, len(batch.GetOutcomes()))
	for _, raw := range batch.GetOutcomes() {
		if raw.GetTenantId() != first.GetTenantId() || raw.GetAgentId() != first.GetAgentId() {
			tc.rejectTenant("device")
			tc.log.Error("REJECTED device collection outcome batch: mixed tenant or agent identities",
				"tenant_id", first.GetTenantId(), "agent_id", first.GetAgentId())
			return nil
		}
		ids = append(ids, pipeline.Identity{Tenant: raw.GetTenantId(), Agent: raw.GetAgentId()})
	}
	if tc.rejectBatch(ctx, "device", laneTenant, ids) {
		return nil
	}

	receivedAt := tc.receivedAt()
	validated := make([]device.CollectionOutcome, 0, len(batch.GetOutcomes()))
	for _, raw := range batch.GetOutcomes() {
		outcome := device.CollectionOutcomeFromProto(raw)
		if raw.GetLastAttemptAtUnixNano() != 0 {
			at := pipeline.NormalizeEventTimeUnixNano(raw.GetLastAttemptAtUnixNano(), receivedAt)
			outcome.LastAttemptAt = &at
		}
		if raw.GetLastSuccessAtUnixNano() != 0 {
			at := pipeline.NormalizeEventTimeUnixNano(raw.GetLastSuccessAtUnixNano(), receivedAt)
			outcome.LastSuccessAt = &at
		}
		valid, err := device.ValidateCollectionOutcome(outcome)
		if err != nil {
			tc.ledger.addMalformed("device", 1)
			tc.log.Warn("topology: rejecting invalid device collection outcome", "error", err)
			return nil
		}
		validated = append(validated, valid)
	}
	if tc.collectionOutcomes == nil {
		return nil
	}
	for _, valid := range validated {
		if err := tc.collectionOutcomes.UpsertCollectionOutcome(ctx, valid.TenantID, valid); err != nil {
			if tenancy.IsProspectCollectionEnded(err) {
				tc.rejectTenant("device")
				return nil
			}
			tc.ledger.addPersistFailed("device", 1)
			tc.log.Error("device collection outcome persist failed; refusing ack so the bus can redeliver",
				"tenant_id", valid.TenantID, "agent_id", valid.AgentID,
				"protocol", valid.Protocol, "error", err.Error())
			return fmt.Errorf("topology: persist device collection outcome: %w", err)
		}
		tc.ledger.addStored("device", 1)
	}
	return nil
}

func (tc *TopologyConsumer) handleDeviceNeighborLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	tc.ledger.addReceived("device", 1)
	var batch devicev1.DeviceNeighborSnapshot
	if err := proto.Unmarshal(msg.Value, &batch); err != nil {
		tc.ledger.addMalformed("device", 1)
		tc.log.Warn("topology: skipping malformed device neighbor snapshot", "error", err)
		return nil
	}
	if laneTenant != "" {
		batch.TenantId = laneTenant
		for _, n := range batch.GetNeighbors() {
			n.TenantId = laneTenant
		}
	}
	if batch.GetTenantId() == "" || batch.GetAgentId() == "" || batch.GetDeviceAddress() == "" {
		tc.ledger.addUnscoped("device", 1)
		return nil
	}
	ids := []pipeline.Identity{{Tenant: batch.GetTenantId(), Agent: batch.GetAgentId()}}
	for _, n := range batch.GetNeighbors() {
		if n.GetAgentId() != "" && n.GetAgentId() != batch.GetAgentId() {
			tc.rejectTenant("device")
			tc.log.Error("REJECTED device neighbor snapshot: mixed agent identities", "agent_id", batch.GetAgentId())
			return nil
		}
		ids = append(ids, pipeline.Identity{Tenant: firstNonEmptyString(n.GetTenantId(), batch.GetTenantId()), Agent: batch.GetAgentId()})
	}
	if tc.rejectBatch(ctx, "device", laneTenant, ids) {
		return nil
	}
	receivedAt := tc.receivedAt()
	observedAt := pipeline.NormalizeEventTimeUnixNano(batch.GetObservedAtUnixNano(), receivedAt)
	snapshot := device.NeighborSnapshot{
		TenantID: batch.GetTenantId(), AgentID: batch.GetAgentId(),
		DeviceAddress: batch.GetDeviceAddress(), DeviceName: batch.GetDeviceName(),
		ObservedAt: observedAt, Neighbors: make([]device.NeighborEvidence, 0, len(batch.GetNeighbors())),
	}
	for _, raw := range batch.GetNeighbors() {
		n := device.NeighborEvidenceFromProto(raw)
		n.TenantID, n.AgentID = snapshot.TenantID, snapshot.AgentID
		n.LocalDeviceAddress, n.LocalDeviceName = snapshot.DeviceAddress, snapshot.DeviceName
		n.ObservedAt = observedAt
		if raw.GetFreshUntilUnixNano() > raw.GetObservedAtUnixNano() {
			n.FreshUntil = observedAt.Add(time.Duration(raw.GetFreshUntilUnixNano() - raw.GetObservedAtUnixNano()))
		}
		snapshot.Neighbors = append(snapshot.Neighbors, n)
	}
	valid, err := device.ValidateNeighborSnapshot(snapshot)
	if err != nil {
		tc.ledger.addMalformed("device", 1)
		tc.log.Warn("topology: rejecting invalid device neighbor snapshot", "error", err)
		return nil
	}
	if tc.neighbors != nil {
		if err := tc.neighbors.ReplaceSnapshot(ctx, valid.TenantID, valid); err != nil {
			if tenancy.IsProspectCollectionEnded(err) {
				tc.rejectTenant("device")
				return nil
			}
			tc.ledger.addPersistFailed("device", 1)
			tc.log.Error("device neighbor persist failed; refusing ack so the bus can redeliver",
				"tenant_id", valid.TenantID, "device", valid.DeviceAddress, "error", err.Error())
			return fmt.Errorf("topology: persist device neighbors: %w", err)
		}
	}
	graph, err := tc.store.ForTenant(valid.TenantID)
	if err != nil {
		tc.ledger.addUnscoped("device", 1)
		return nil
	}
	adjacencies := make([]topology.PhysicalAdjacencyInput, 0, len(valid.Neighbors))
	for _, n := range valid.Neighbors {
		adjacencies = append(adjacencies, topology.PhysicalAdjacencyInput{
			LocalAddress: n.LocalDeviceAddress, LocalName: n.LocalDeviceName, LocalPort: n.LocalPortID,
			RemoteAddress: n.RemoteManagementAddress, RemoteIdentity: n.RemoteChassisID,
			RemoteName: n.RemoteDeviceName, RemotePort: n.RemotePortID,
			Protocol: n.Protocol, Confidence: fmt.Sprintf("%.2f", n.Confidence),
			SourceAgent: n.AgentID, FreshUntil: n.FreshUntil,
		})
		tc.ledger.addStored("device", 1)
	}
	graph.ReplacePhysicalAdjacencies(topology.PhysicalAdjacencySnapshot{
		SourceAgent: valid.AgentID, LocalAddress: valid.DeviceAddress, Adjacencies: adjacencies,
	}, valid.ObservedAt)
	return nil
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func serviceEdgeTimes(e *ebpfv1.ServiceEdge, receivedAt time.Time) (time.Time, time.Time) {
	firstUnixNano := e.GetFirstSeenUnixNano()
	lastUnixNano := e.GetLastSeenUnixNano()
	switch {
	case firstUnixNano == 0 && lastUnixNano != 0:
		firstUnixNano = lastUnixNano
	case lastUnixNano == 0 && firstUnixNano != 0:
		lastUnixNano = firstUnixNano
	}
	firstSeen := pipeline.NormalizeEventTimeUnixNano(firstUnixNano, receivedAt)
	lastSeen := pipeline.NormalizeEventTimeUnixNano(lastUnixNano, receivedAt)
	if lastSeen.Before(firstSeen) {
		firstSeen, lastSeen = lastSeen, firstSeen
	}
	return firstSeen, lastSeen
}

// whatIfBudget resolves the configured simulation budget, falling back to the
// package defaults when the server has no config (unit tests).
func (s *Server) whatIfBudget() topology.Budget {
	if s.cfg == nil {
		return topology.DefaultBudget()
	}
	return topology.Budget{
		MaxAgents: s.cfg.TopologyWhatIfMaxAgents,
		MaxVisits: s.cfg.TopologyWhatIfMaxVisits,
		Deadline:  s.cfg.TopologyWhatIfTimeout,
	}
}
