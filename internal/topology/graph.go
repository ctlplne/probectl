// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package topology

import (
	"maps"
	"sort"
	"sync"
	"time"
)

// Graph is a tenant-scoped, temporal, in-memory topology graph. Nodes and edges
// carry validity intervals [FirstSeen, LastSeen] that re-observation extends, so
// the graph can be queried as it was at any past time (an incident time). The
// versioning is designed in, not bolted on (S30 watch-out).
type Graph struct {
	tenant string
	mu     sync.RWMutex
	nodes  map[string]*Node
	edges  map[string]*Edge
	// identityClaims is a bounded, tenant-owned derived index of source
	// assertions. It records disagreement before label upserts can hide it.
	identityClaims          map[string]*identityClaimSet
	identityClaimsTruncated bool

	// recent collects edge upserts since the last drainRecentEdges call — the
	// O(touched) feed for the S43 indexed engine's adjacency indexes.
	recent []Edge

	// Physical adjacency is replaced by successful source snapshots, while the
	// edge records themselves remain for historical SnapshotAt queries.
	physicalSources map[physicalSource]physicalSourceState
	physicalOwners  map[string]map[physicalSource]struct{}
	// routes are the edges of the last ReplaceRoutes.
	routes map[string]struct{}
	// retired says when the source of an edge left it out.
	retired map[string]time.Time
	// physicalRemoteOnly marks nodes whose only evidence is being the remote
	// end of an authoritative LLDP/CDP snapshot. Latest() shows such a node
	// only while a current edge still names it, so a neighbor the device
	// stopped reporting leaves the live graph together with its adjacency
	// (DPR-300); SnapshotAt keeps it at its historical times. Any other
	// observation of the node (a managed device, a snapshot's local end)
	// clears the mark.
	physicalRemoteOnly map[string]struct{}

	// ways holds, by agent and target node, what the newest traces walked.
	ways map[step]*way

	// Bounds (SCALE-004 / CORRECT-014). maxNodes/maxEdges cap per-tenant memory:
	// when an upsert of a NEW element would exceed the cap, the least-recently-
	// seen element is evicted (a runaway agent minting churn identities can't
	// grow the graph without bound). staleness, when > 0, is the horizon Latest()
	// applies: elements not re-observed within it are treated as gone, so the
	// "current" graph reflects what is actually live instead of accreting every
	// node/edge ever seen (a decommissioned element ages out of the live view).
	// A default deployment ships DefaultBounds (all three non-zero, AI-08); the
	// stores expose WithBounds constructors to override them. Zero values keep
	// the previous unbounded / no-horizon behavior (set explicitly in tests).
	maxNodes  int
	maxEdges  int
	staleness time.Duration
	now       func() time.Time // injectable clock (tests); Latest() fallback reference
}

// Default per-tenant topology bounds (SCALE-004 / CORRECT-014). They are the
// shipped values a default deployment reports: non-zero caps so per-tenant
// memory can't grow without bound, and a non-zero staleness horizon so
// decommissioned elements age out of Latest() instead of persisting forever.
// The caps sit well above the largest supported single-tenant graph (the S43
// XL fabric: ~31k nodes / ~46k edges), so they bound churn without clipping a
// legitimate topology.
const (
	DefaultMaxNodesPerTenant = 100_000
	DefaultMaxEdgesPerTenant = 300_000
	DefaultStalenessHorizon  = 24 * time.Hour
)

// Bounds is a graph's per-tenant node/edge caps and Latest() staleness horizon.
// A zero field disables that bound (unbounded count / no horizon).
type Bounds struct {
	MaxNodes  int
	MaxEdges  int
	Staleness time.Duration
}

// DefaultBounds returns the shipped, non-zero per-tenant bounds (AI-08).
func DefaultBounds() Bounds {
	return Bounds{
		MaxNodes:  DefaultMaxNodesPerTenant,
		MaxEdges:  DefaultMaxEdgesPerTenant,
		Staleness: DefaultStalenessHorizon,
	}
}

// Bounds reports the graph's configured per-tenant caps and staleness horizon
// (AI-08: a default deployment reports non-zero caps and a horizon).
func (g *Graph) Bounds() Bounds {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return Bounds{MaxNodes: g.maxNodes, MaxEdges: g.maxEdges, Staleness: g.staleness}
}

// NewGraph returns an empty graph for a tenant under the shipped DefaultBounds
// (non-zero caps + staleness horizon). Use NewGraphWithBounds to override.
func NewGraph(tenant string) *Graph {
	return NewGraphWithBounds(tenant, DefaultBounds())
}

// NewGraphWithBounds returns an empty graph for a tenant under explicit bounds.
func NewGraphWithBounds(tenant string, b Bounds) *Graph {
	return &Graph{
		tenant: tenant, nodes: map[string]*Node{}, edges: map[string]*Edge{},
		identityClaims:     map[string]*identityClaimSet{},
		physicalSources:    map[physicalSource]physicalSourceState{},
		physicalOwners:     map[string]map[physicalSource]struct{}{},
		retired:            map[string]time.Time{},
		physicalRemoteOnly: map[string]struct{}{},
		ways:               map[step]*way{},
		now:                time.Now,
		maxNodes:           b.MaxNodes,
		maxEdges:           b.MaxEdges,
		staleness:          b.Staleness,
	}
}

type physicalSource struct {
	agent        string
	localAddress string
}

type physicalSourceState struct {
	edgeIDs map[string]struct{}
}

// setBounds configures per-tenant node/edge caps and the Latest() staleness
// horizon (SCALE-004 / CORRECT-014). A non-positive value leaves that bound
// unset (unbounded / no horizon). Safe to call at construction.
func (g *Graph) setBounds(maxNodes, maxEdges int, staleness time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maxNodes, g.maxEdges, g.staleness = maxNodes, maxEdges, staleness
}

// evictOldestNodeLocked drops the least-recently-seen node when at the cap.
// Caller holds g.mu.
func (g *Graph) evictOldestNodeLocked() {
	var oldestID string
	var oldest time.Time
	for id, n := range g.nodes {
		if oldestID == "" || n.LastSeen.Before(oldest) {
			oldestID, oldest = id, n.LastSeen
		}
	}
	if oldestID != "" {
		delete(g.nodes, oldestID)
		delete(g.physicalRemoteOnly, oldestID)
	}
}

// evictOldestEdgeLocked drops the least-recently-seen edge when at the cap.
func (g *Graph) evictOldestEdgeLocked() {
	var oldestID string
	var oldest time.Time
	for id, e := range g.edges {
		if oldestID == "" || e.LastSeen.Before(oldest) {
			oldestID, oldest = id, e.LastSeen
		}
	}
	if oldestID != "" {
		g.deleteEdgeLocked(oldestID)
	}
}

// UpsertNode records a node observation at time `at`, extending its validity
// interval and merging non-empty attributes.
func (g *Graph) UpsertNode(n Node, at time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.upsertNodeLocked(n, at)
	delete(g.physicalRemoteOnly, n.ID)
}

func (g *Graph) upsertNodeLocked(n Node, at time.Time) {
	cur, ok := g.nodes[n.ID]
	if !ok {
		n.FirstSeen, n.LastSeen = at, at
		if n.Attributes == nil {
			n.Attributes = map[string]string{}
		}
		if g.maxNodes > 0 && len(g.nodes) >= g.maxNodes {
			g.evictOldestNodeLocked() // SCALE-004: bound per-tenant node count
		}
		g.nodes[n.ID] = &n
		return
	}
	if at.Before(cur.FirstSeen) {
		cur.FirstSeen = at
	}
	if at.After(cur.LastSeen) {
		cur.LastSeen = at
	}
	// Some sources know a device by its address alone. That is no reason to forget its name.
	if n.Label != "" && (cur.Label == "" || n.Kind != NodeDevice || n.Label != n.Attributes[deviceAddressAttr]) {
		cur.Label = n.Label
	}
	if n.Kind != "" {
		cur.Kind = n.Kind
	}
	for k, v := range n.Attributes {
		cur.Attributes[k] = v
	}
}

// UpsertEdge records a directed edge observation at time `at`.
func (g *Graph) UpsertEdge(e Edge, at time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.upsertEdgeLocked(e, at)
}

func (g *Graph) upsertEdgeLocked(e Edge, at time.Time) {
	if e.ID == "" {
		e.ID = EdgeID(e.From, e.Kind, e.To)
	}
	cur, ok := g.edges[e.ID]
	if !ok {
		e.FirstSeen, e.LastSeen = at, at
		if e.Attributes == nil {
			e.Attributes = map[string]string{}
		}
		if g.maxEdges > 0 && len(g.edges) >= g.maxEdges {
			g.evictOldestEdgeLocked() // SCALE-004: bound per-tenant edge count
		}
		g.edges[e.ID] = &e
		g.recent = append(g.recent, Edge{ID: e.ID, From: e.From, To: e.To, Kind: e.Kind})
		delete(g.retired, e.ID)
		return
	}
	if at.Before(cur.FirstSeen) {
		cur.FirstSeen = at
	}
	if at.After(cur.LastSeen) {
		cur.LastSeen = at
	}
	if e.Label != "" {
		cur.Label = e.Label
	}
	for k, v := range e.Attributes {
		cur.Attributes[k] = v
	}
	if retiredAt, retired := g.retired[e.ID]; retired && !at.Before(retiredAt) {
		delete(g.retired, e.ID)
	}
}

// SnapshotAt returns the nodes and edges valid at time `at` (FirstSeen ≤ at ≤
// LastSeen) — the graph as it was at that moment.
func (g *Graph) SnapshotAt(at time.Time) Snapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := Snapshot{Tenant: g.tenant, At: at}
	for _, n := range g.nodes {
		if validAt(n.FirstSeen, n.LastSeen, at) {
			s.Nodes = append(s.Nodes, *n)
		}
	}
	for _, e := range g.edges {
		if validAt(e.FirstSeen, e.LastSeen, at) {
			s.Edges = append(s.Edges, *e)
		}
	}
	s.ways = g.waysLocked(false, func(w *way) bool { return validAt(w.first, w.last, at) })
	sortSnapshot(&s)
	return s
}

// Latest returns the current graph, timestamped with the most recent
// observation. Historical edges retired by authoritative source
// snapshots remain in SnapshotAt but are excluded here.
func (g *Graph) Latest() Snapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := Snapshot{Tenant: g.tenant}
	// CORRECT-014: when a staleness horizon is set, "latest" means "still live"
	// — elements not re-observed within the horizon are excluded, so the graph
	// reflects current reality instead of every node/edge ever seen.
	cutoff := g.stalenessCutoffLocked()
	fresh := func(lastSeen time.Time) bool { return cutoff.IsZero() || !lastSeen.Before(cutoff) }
	named := map[string]bool{}
	for id, e := range g.edges {
		if _, retired := g.retired[id]; retired {
			continue
		}
		if !fresh(e.LastSeen) {
			continue
		}
		s.Edges = append(s.Edges, *e)
		named[e.From], named[e.To] = true, true
	}
	for id, n := range g.nodes {
		if !fresh(n.LastSeen) {
			continue
		}
		if _, remoteOnly := g.physicalRemoteOnly[id]; remoteOnly && !named[id] {
			continue // DPR-300: no current adjacency evidences this neighbor any more
		}
		if (n.Kind == NodeAS || n.Kind == NodePrefix) && !named[id] {
			continue // nobody has a route to it any more
		}
		s.Nodes = append(s.Nodes, *n)
		if n.LastSeen.After(s.At) {
			s.At = n.LastSeen
		}
	}
	s.ways = g.waysLocked(true, func(w *way) bool { return fresh(w.last) })
	sortSnapshot(&s)
	return s
}

// stalenessCutoffLocked returns the time before which an element is stale for
// Latest(), or the zero time when no horizon is configured. The reference is
// the graph's own leading edge — its newest observation — not the wall clock,
// so an event-time graph (backfilled/replayed history, clock skew, or a frozen
// test clock) ages relative to the data it actually holds and is never erased
// wholesale just because the wall clock ran ahead of ingestion. In production,
// where live elements are re-observed continuously, the newest observation
// tracks "now", so a decommissioned element still ages out once the live graph
// advances a full horizon past its last sighting. The injectable clock is the
// fallback reference only when the graph holds no observation to anchor on.
// Caller holds g.mu (at least read).
func (g *Graph) stalenessCutoffLocked() time.Time {
	if g.staleness <= 0 {
		return time.Time{}
	}
	ref := g.leadingEdgeLocked()
	if ref.IsZero() {
		clock := g.now
		if clock == nil {
			clock = time.Now
		}
		ref = clock()
	}
	return ref.Add(-g.staleness)
}

// leadingEdgeLocked returns the newest LastSeen across all nodes and edges —
// the graph's observation leading edge — or the zero time when empty.
func (g *Graph) leadingEdgeLocked() time.Time {
	var newest time.Time
	for _, n := range g.nodes {
		if n.LastSeen.After(newest) {
			newest = n.LastSeen
		}
	}
	for _, e := range g.edges {
		if e.LastSeen.After(newest) {
			newest = e.LastSeen
		}
	}
	return newest
}

// Neighbors returns the ids adjacent to nodeID (either direction) over edges
// valid at time `at`.
func (g *Graph) Neighbors(nodeID string, at time.Time) []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	seen := map[string]bool{}
	for _, e := range g.edges {
		if !validAt(e.FirstSeen, e.LastSeen, at) {
			continue
		}
		switch nodeID {
		case e.From:
			seen[e.To] = true
		case e.To:
			seen[e.From] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Traverse returns the shortest directed path (node ids) from `from` to `to`
// over edges valid at time `at`, or nil if unreachable. RCA traverses this.
func (g *Graph) Traverse(from, to string, at time.Time) []string {
	if from == to {
		return []string{from}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()

	adj := map[string][]string{}
	for _, e := range g.edges {
		if validAt(e.FirstSeen, e.LastSeen, at) {
			adj[e.From] = append(adj[e.From], e.To)
		}
	}

	prev := map[string]string{}
	visited := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		nbrs := append([]string(nil), adj[cur]...)
		sort.Strings(nbrs)
		for _, n := range nbrs {
			if visited[n] {
				continue
			}
			visited[n] = true
			prev[n] = cur
			if n == to {
				return reconstruct(prev, from, to)
			}
			queue = append(queue, n)
		}
	}
	return nil
}

// nodeCount and edgeCount report the full (all-time) graph size.
func (g *Graph) nodeCount() int { g.mu.RLock(); defer g.mu.RUnlock(); return len(g.nodes) }
func (g *Graph) edgeCount() int { g.mu.RLock(); defer g.mu.RUnlock(); return len(g.edges) }

// PruneBefore removes graph elements whose last observation is older than the
// cutoff. It is the store-owned age-retention clock for derived topology
// identity labels: after pruning, stale nodes/edges are gone from Latest,
// SnapshotAt, Neighbors, and Traverse rather than merely hidden by a handler.
func (g *Graph) PruneBefore(cutoff time.Time) (nodesDeleted, edgesDeleted int) {
	if cutoff.IsZero() {
		return 0, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// Identity evidence has the same derived-identity retention boundary as
	// graph labels. Its count is folded into nodesDeleted so tenant-lifecycle
	// receipts include every locally erased identity record.
	nodesDeleted += g.pruneIdentityClaimsBeforeLocked(cutoff)
	for id, e := range g.edges {
		if e.LastSeen.Before(cutoff) {
			g.deleteEdgeLocked(id)
			edgesDeleted++
		}
	}
	for id, n := range g.nodes {
		if n.LastSeen.Before(cutoff) {
			delete(g.nodes, id)
			delete(g.physicalRemoteOnly, id)
			nodesDeleted++
		}
	}
	for id, e := range g.edges {
		if _, ok := g.nodes[e.From]; !ok {
			g.deleteEdgeLocked(id)
			edgesDeleted++
			continue
		}
		if _, ok := g.nodes[e.To]; !ok {
			g.deleteEdgeLocked(id)
			edgesDeleted++
		}
	}
	maps.DeleteFunc(g.ways, func(_ step, w *way) bool { return w.last.Before(cutoff) })
	if len(g.recent) > 0 {
		kept := g.recent[:0]
		for _, e := range g.recent {
			if _, ok := g.edges[e.ID]; ok {
				kept = append(kept, e)
			}
		}
		g.recent = kept
	}
	return nodesDeleted, edgesDeleted
}

func (g *Graph) deleteEdgeLocked(id string) {
	delete(g.edges, id)
	delete(g.retired, id)
	delete(g.routes, id)
	delete(g.physicalOwners, id)
	for source, state := range g.physicalSources {
		delete(state.edgeIDs, id)
		g.physicalSources[source] = state
	}
}

func validAt(first, last, at time.Time) bool {
	return !at.Before(first) && !at.After(last)
}

func reconstruct(prev map[string]string, from, to string) []string {
	path := []string{to}
	for cur := to; cur != from; {
		p := prev[cur]
		path = append(path, p)
		cur = p
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

func sortSnapshot(s *Snapshot) {
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].ID < s.Nodes[j].ID })
	sort.Slice(s.Edges, func(i, j int) bool { return s.Edges[i].ID < s.Edges[j].ID })
}

// drainRecentEdges returns (and clears) the edges upserted since the last
// call — consumed by the S43 indexed engine to keep adjacency indexes in
// step without rescanning the edge set.
func (g *Graph) drainRecentEdges() []Edge {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := g.recent
	g.recent = nil
	return out
}

func (g *Graph) allEdges() []Edge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Edge, 0, len(g.edges))
	for _, e := range g.edges {
		out = append(out, *e)
	}
	return out
}

// edgeValidAt reports whether the edge with id exists and is valid at time at.
func (g *Graph) edgeValidAt(id string, at time.Time) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	e, ok := g.edges[id]
	return ok && validAt(e.FirstSeen, e.LastSeen, at)
}
