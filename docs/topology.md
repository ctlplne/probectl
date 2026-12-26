# Topology graph

> - **Kind:** Reference
> - **What it is:** The live, versioned model of how a [tenant](glossary.md#tenant)'s paths, services, routes and devices connect, the [API](glossary.md#api) that reads it, and the what-if simulation that predicts what breaks when one element fails.
> - **Why it exists:** Each [telemetry plane](glossary.md#telemetry-plane) sees one slice of the network. One shared graph lets a single failure be followed across planes, so an [incident](glossary.md#incident) explanation can say which hop failed, which paths it broke and which services and service-level objectives depend on them.
> - **Use it when:** You need the node and edge kinds, the routes and their permissions, the rules of the what-if simulation, or the reasons a graph looks incomplete.
> - **Read before:** [Topology and change](features/topology-and-change.md), the overview that says what the feature is for.
> - **Read after:** [Cloud inventory](cloud-inventory.md), to add cloud accounts to the graph, and [Change intelligence](change-intel.md), to join changes to what the graph shows.

## What the graph is

A network has a shape. Agents reach targets through a chain of router hops, services call other services, autonomous systems originate prefixes, and devices carry interfaces. An **autonomous system** is one independently operated network, such as an Internet service provider. A **prefix** is the block of [IP](glossary.md#ip) (Internet Protocol) addresses that network announces to the world.

`internal/topology` holds that shape as a graph: nodes are the things, and edges say which things touch each other. The graph is **tenant-scoped** and **versioned**: you can read it as it is now or as it was at a past moment. Six sources feed it.

| Source | What it adds | Stream or entry point |
| --- | --- | --- |
| Path discovery (traceroute, which lists each router a packet crosses) | vantage, hop, hop and host adjacency | when a trace of the [control plane](glossary.md#control-plane) or of an agent has been stored ([`paths.go`](../internal/control/paths.go), `mapPath`) |
| [eBPF](glossary.md#ebpf) service map | service-to-service call edges | `probectl.ebpf.flows` |
| [BGP](glossary.md#bgp) routing events | autonomous system to prefix origin edges | `probectl.bgp.events` |
| [Your own BGP routers](bgp-own-routers.md) | the same edges, for the networks that your routers know now | each replica reads them from the database every 30 seconds ([`router_map.go`](../internal/control/router_map.go)). Of more than 1,000 networks it takes the ones you watch, with their parts |
| Device telemetry | device nodes, and device-to-hop links when interface addresses are known | `probectl.device.metrics` |
| [LLDP](glossary.md#lldp-and-cdp)/CDP neighbor snapshots (Link Layer Discovery Protocol, Cisco Discovery Protocol) | direct device and port `physical` edges | `probectl.device.neighbors` |

The control plane and every agent that traces paths is a node of its own, under the name that people know it by. The control plane is `agent:control`. An agent's trace goes on the map of the tenant that its certificate names, dated by the control plane's clock when it arrived. The sources with a stream reach every control-plane replica over the bus. A trace is on the map of the replica that stored it, and is back there with the agent's next round after a restart.

Two consumers sit on top of the graph. The AI query and root-cause analysis ([RCA](glossary.md#rca)) layer traverses it to explain why an incident happened. The **Topology** page in the web UI draws it.

## Model

A node and an edge each have a **kind** and a **stable id**. The id derives from the identity itself, like a passport number rather than a visitor badge, so the same router or service seen by two planes lands on one vertex ([`builder.go:87-93`](../internal/topology/builder.go)).

| Node kind | Meaning | Id format |
| --- | --- | --- |
| `agent` | a probing vantage | `agent:<id>` |
| `hop` | a traceroute responder, a layer 3 (network layer) router hop | `hop:<ip>` |
| `host` | a path target | `host:<ip>` |
| `service` | an eBPF workload | `service:<workload>` |
| `prefix` | a BGP prefix | `prefix:<cidr>` |
| `as` | an autonomous system | `as:<asn>` |
| `device` | a managed network device | `device:<address>` |

The seven kinds are the `NodeKind` constants in [`model.go:15-21`](../internal/topology/model.go). Cloud inventory adds four more node kinds, `cloud_network`, `cloud_subnet`, `cloud_gateway` and `cloud_peering` ([`cloud_inventory.go:32-35`](../internal/topology/cloud_inventory.go)); [Cloud inventory](cloud-inventory.md) covers them.

| Edge kind | Meaning |
| --- | --- |
| `path` | hop to hop adjacency |
| `flow` | service to service |
| `routing` | autonomous system to prefix |
| `device` | device to the hop it carries, through an interface address |
| `physical` | a directly observed LLDP/CDP local-port to remote-port adjacency |

The five kinds are the `EdgeKind` constants in [`model.go:28-32`](../internal/topology/model.go). An edge id is `from|kind|to` ([`model.go:68-70`](../internal/topology/model.go)). A `flow` edge carries OpenTelemetry-style attributes where they exist: `destination.port`, `network.transport` and `network.protocol.name` ([`builder.go:149-155`](../internal/topology/builder.go)).

## Cloud inventory

Moved to [Cloud inventory](cloud-inventory.md#cloud-inventory).

## Versioning / temporal (designed in, not bolted on)

Every node and edge carries a **validity interval**, `[FirstSeen, LastSeen]`. Seeing an element again extends its interval and merges its attributes. The graph is a ledger of sightings, not a photo that gets repainted. You can replay the ledger to any moment with `SnapshotAt` or `?at=`. A signed incident evidence export uses the topology as of its last signal; a general AI question with no `at` uses the latest graph ([`incidentevidence.go`](../internal/control/incidentevidence.go), [`query.go`](../internal/ai/query.go), [`planner.go`](../internal/ai/planner.go)).

- `ForTenant(tenant).SnapshotAt(t)` returns the graph as it was at time `t`.
- `ForTenant(tenant).Latest()` returns the full current graph.
- The [control plane](glossary.md#control-plane) prunes by age. `PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS` removes stale topology nodes and edges from `Latest()`, from historical `SnapshotAt`, from `Neighbors` and from `Traverse`, and records `lifecycle.retention_sweep` receipts when labels are deleted. A tighter tenant `flow_retention_days` shortens that window. The key and its default live in [Configuration](configuration.md).

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  P["path plane"] --> B
  F["eBPF service map"] --> B
  R["BGP routing"] --> B
  D["device telemetry"] --> B
  N["LLDP/CDP snapshots"] --> B
  B["Observe{Path,ServiceEdge,Routing,Device,PhysicalAdjacency}"] --> G["temporal graph<br/>nodes + edges with [first,last] seen"]
  G --> Q["query API: Snapshot/Latest · Neighbors · Traverse"]
  Q --> AI["AI semantic-query / RCA layer<br/>tenant-then-RBAC"]
  Q --> UI["Topology view + what-if"]
```

## Query API (the contract everything else consumes)

The `Store` interface ([`store.go:26-28`](../internal/topology/store.go)) is tenant-bound. A caller first asks for `ForTenant(tenant)` and receives a `TenantStore` ([`store.go:33-49`](../internal/topology/store.go)). That handle takes no tenant argument on any method, so a later read or write cannot swap in a different tenant.

Tenant isolation is probectl's outermost boundary ([Tenant isolation](security/tenant-isolation.md)). For the topology graph the enforcement sits in the store, below the API, AI and role-based access control ([RBAC](glossary.md#rbac-and-abac)) layers:

- `ForTenant` rejects an empty tenant (`ErrNoTenant`) and an id that has surrounding whitespace, a NUL, `/` or `\`, or is `.` or `..` ([`store.go:77-85`](../internal/topology/store.go)). Invalid or empty tenant scopes fail closed: the caller gets an error and no graph.
- Each tenant has its own `Graph`, held in a map keyed by tenant ([`store.go:156`](../internal/topology/store.go), [`store.go:204-213`](../internal/topology/store.go)). The graph is in memory, so this map, not a database policy, is the boundary. The default `IndexedStore` uses the same per-tenant map ([`indexed.go:26`](../internal/topology/indexed.go), [`indexed.go:75-83`](../internal/topology/indexed.go)). The control plane wraps the store in `WithTenantWriteFence` ([`serve_runtime.go:274`](../cmd/probectl-control/serve_runtime.go), [`write_fence.go:63-73`](../internal/topology/write_fence.go)).
- Reading a tenant that has never been seen returns an empty snapshot and does not create a graph ([`store.go:334-348`](../internal/topology/store.go)).
- [`TestMemoryStoreTenantIsolation`](../internal/topology/store_test.go) and `TestTenantStoreBoundary` in the same file test the boundary. The tests cover the ids `""`, `" "`, `"../tenant-b"`, `"tenant/b"` and `"tenant\x00b"`. The rules for `.`, `..`, a backslash and a padded id come from the code alone.

| Method | What it does |
| --- | --- |
| `SnapshotAt(t)` / `Latest()` | the bound tenant's graph, at `t` or now |
| `Neighbors(nodeID, t)` | the nodes touching one node at `t` |
| `Traverse(from, to, t)` | the shortest directed path between two nodes, which RCA walks |
| `Observe{Path,ServiceEdge,Routing,Device,PhysicalAdjacency}(…, at)` | folds one plane's telemetry into the bound tenant's graph |
| `ReplaceRoutes(routes, at)` | puts what the tenant's own routers know now in the place of what they knew before. A route that is gone leaves `Latest()` and stays in `SnapshotAt` |
| `IdentityConflicts()` | the bound tenant's bounded cross-source disagreement records |

`MemoryStore` is the simple in-memory implementation. The `From{Path,ServiceEdge,BGPEvent}` adapters ([`adapters.go`](../internal/topology/adapters.go)) map real signal types into the builder inputs. The indexed engine below implements the same tenant-bound interface, so callers do not change.

### Kubernetes context

In the Topology page, select **Show [Kubernetes](glossary.md#kubernetes) inventory**. Over the API, add `include_kubernetes=true&context_id=<uuid>` to `GET /v1/topology`. The handler answers `400` if `include_kubernetes` is not `true` or `false`, or if it is `true` without `context_id` ([`topologyapi.go:93-99`](../internal/control/topologyapi.go)). Use `at` for a historical instant, or omit it for the latest completed observation of each authorized source. Node details report the namespace, the original object UID and the observation time. Controller and Service backend edges show relationships seen in Kubernetes inventory.

## All planes feed the live graph

`TopologyConsumer` ([`topologyapi.go`](../internal/control/topologyapi.go)) folds the streams the control plane already receives into the graph. It subscribes to `probectl.ebpf.flows`, `probectl.bgp.events`, `probectl.device.metrics`, `probectl.device.neighbors` and `probectl.device.collection-outcomes` ([`topologyapi.go:487-501`](../internal/control/topologyapi.go)). Traced paths fold in when they are saved, on the replica that saved them. The graph is a view held in memory, with one consumer group per replica, so each replica builds the same graph from the streams ([`topologyapi.go:482-485`](../internal/control/topologyapi.go)).

The serving consumer refuses to subscribe without a tenant registry binding;
the serve runtime supplies one. Agent-published batches then verify claimed
tenant and agent against that registry before graph mutation. Direct-handler
unit tests may omit the binding, but cannot start the bus consumer that way
([`topologyapi.go`](../internal/control/topologyapi.go),
[`topology_ingest_isolation_test.go`](../internal/control/topology_ingest_isolation_test.go)).
Unverifiable batches are rejected, and records without a tenant are counted as
unscoped. An eBPF record names the agent that sent it, so a record that holds
only service edges is verified like any other. One that names no agent, or an
agent registered to another tenant, is refused
(`TestEdgesOnlyBatchIsVerifiedByTheAgentItNames`). An eBPF agent older than
v0.7.11 names itself only on its flows, so upgrade it: until then the control
plane logs `service edges name no agent to verify` and drops those edges. This
is guardrail 1 in [Guardrails](guardrails.md).

### LLDP and CDP neighbor snapshots

Bounded LLDP/CDP snapshots arrive on `probectl.device.neighbors`. The consumer verifies the tenant-namespaced lane, the agent registry and every normalized row. It saves the current snapshot before it acknowledges the message. It then replaces only the `physical` edges that the emitting agent and local device observed, in the tenant-bound graph.

- A successful empty or partial snapshot removes the edges it omits from the live graph. It touches no other source and no other tenant. `SnapshotAt` still shows the earlier observation. An edge that two sources share stays current until its last owner removes it ([`physical_snapshot.go:17-20`](../internal/topology/physical_snapshot.go)).
- An incomplete poll emits no replacement snapshot. The previous evidence stays visible until it ages stale, so a failed poll never looks like an empty network.
- A name or management address alone never creates a physical edge. LLDP/CDP port evidence is required.
- A neighbor known only from LLDP/CDP leaves the live graph with its last adjacency. When a device stops reporting it, `Latest()` drops the edge and the neighbor's node, while `SnapshotAt` still shows both ([`physical_snapshot_test.go:156-167`](../internal/topology/physical_snapshot_test.go)). A node with other evidence, such as a managed device or the local end of another snapshot, stays.

### Device to hop links

A device node links to the hops it carries only when its telemetry exposes interface addresses. [SNMP](glossary.md#snmp) (Simple Network Management Protocol) collection reads them from the IP-MIB `ipAddressIfIndex` table (RFC 4293), which covers IPv4 and IPv6 and zone-scoped addresses. It falls back to the legacy IPv4 `ipAddrTable` when the device lacks that table ([`snmp.go:296-321`](../internal/device/snmp.go), [`snmp_interface_addresses.go:24-26`](../internal/device/snmp_interface_addresses.go), [`snmp_interface_addresses.go:193-212`](../internal/device/snmp_interface_addresses.go)). Every non-empty address becomes a `hop:<ip>` linked to the device ([`builder.go:199-201`](../internal/topology/builder.go)). Telemetry without interface addresses, such as [gNMI](glossary.md#gnmi) telemetry, still creates the device node but no links. The consumer says so in its code ([`topologyapi.go:692-694`](../internal/control/topologyapi.go)), and the what-if result reports the gap as a coverage note. The graph never treats a device without links as complete.

### Identity conflicts

Before a device observation changes a node's visible label, the graph keeps the normalized source claim. When management-address, device-name, interface-address, interface-name or interface-index values disagree, the graph keeps a read-only conflict record. Last-writer-wins would hide it. The records are a replayable derived view, not a system of record. Replay from the bus rebuilds them after a restart. The graph caps their memory ([`identity.go:19-22`](../internal/topology/identity.go)), the retention sweep prunes their evidence, and tenant erasure drops them with the graph. They never pick a winner and never change the topology.

## What-if / impact simulation

`Simulate` answers one question: if node or link X fails, what breaks? It is a fire drill run on the floor plan, never the building. It takes a snapshot of the versioned graph (a zero time means the live graph), removes the failed element and recomputes reachability ([`whatif.go:182-216`](../internal/topology/whatif.go)). You can fail any node (`hop:…`, `service:…`, `as:…`, `prefix:…`, `device:…`, `agent:…`) or any edge (`from|kind|to`). The result lists:

| Result field | Meaning |
| --- | --- |
| `broken_paths` | agent-to-target routes with no surviving alternative |
| `rerouted_paths` | routes with a surviving alternative, returned beside the original |
| `impacted_tests` | the path tests behind those routes, by agent and target |
| `impacted_services` | the transitive callers of a failed service or host: walk the call arrows backward and collect everyone that depends on it, directly or through intermediaries (reverse reachability over `flow` edges) |
| `impacted_prefixes` | prefixes a failed autonomous system originated; a failed prefix is its own impact |
| `disconnected` | nodes reachable from some agent before and from none after |
| `impacted_slos` | [SLOs](glossary.md#slo) affected, through the `SLOSource` seam when the [SLO](glossary.md#slo) engine is wired |
| `coverage` | what the graph held when the simulation ran |
| `confidence` | how many of five evidence sources have data: path, flow, routing, device or physical edges, and a wired SLO source. Each source adds 20 points ([`whatif.go:339-364`](../internal/topology/whatif.go)) |

**What goes through an element** is read from the traces themselves, not put together from the map. For each agent and target the graph keeps the steps of the newest three traces ([`ways.go`](../internal/topology/ways.go)), because one trace can miss a router that did not answer, or show one branch of several. A path that no agent ever traced is never listed, even where two traces share a router. After a route has moved, the old way carries nothing, and it is the alternative that a failure of the new way finds. A simulation of a past moment uses the edges of that time.

A device takes the interface addresses that it carries with it. So "what if this router fails?" finds the paths over each of its addresses.

The fields are the `Impact` struct in [`whatif.go:93-109`](../internal/topology/whatif.go).

Four rules keep the result honest.

1. **An unknown target is an error.** It is never an empty "no impact", so a typo cannot look like a clean result. The API answers `404` ([`whatif.go:213`](../internal/topology/whatif.go), [`topologyapi.go:350-352`](../internal/control/topologyapi.go)).
2. **Every result carries a coverage block.** It holds per-plane edge counts, physical edges included, and notes for missing planes. One note reads "no flow-plane (eBPF) edges — service impact may be incomplete". When no SLO source is configured, the result says "SLO impact unavailable: no SLO source is configured — paths/services only" ([`whatif.go:316-319`](../internal/topology/whatif.go)). Read the block like the station count on a weather forecast: trust the prediction in proportion to how many stations reported.
3. **The simulation is bounded.** The served routes run under an explicit budget. When the budget runs out, the traversal stops and the result is marked partial, with a note that the impact is a lower bound ([`whatif.go:189-190`](../internal/topology/whatif.go), [`whatif.go:302-308`](../internal/topology/whatif.go), [`topologyapi.go:346-350`](../internal/control/topologyapi.go), [`topologyapi.go:939-948`](../internal/control/topologyapi.go)).
4. **The simulation is observe-only and read-only.** It runs on a copy and never changes the graph. Acting on a prediction is a separate, human-gated capability ([Remediation](remediation.md)). probectl predicts and a person decides.

## Visualization

`ToViz(snapshot)` projects a snapshot to a layout-agnostic `Viz` shape: nodes (`id`, `kind`, `label`) and edges (`from`, `to`, `kind`, `label`) ([`viz.go:14-53`](../internal/topology/viz.go)). The UI computes positions in the browser, so the server stays layout-agnostic.

## Engine: in-memory vs indexed

`IndexedStore` implements the same `Store` contract as `MemoryStore` but adds forward and reverse adjacency indexes. `Neighbors` and `Traverse` then cost in proportion to a node's degree (how many edges touch it), not to the whole edge set, which is the behavior large graphs need. `PROBECTL_TOPOLOGY_ENGINE` selects the engine; the control plane uses `memory` only when the key is exactly `memory` ([`serve_runtime.go:267`](../cmd/probectl-control/serve_runtime.go)). The key, its values and its default live in [Configuration](configuration.md). The switch is invisible behind the query API. A scale test builds a graph of at least 30,000 nodes and 30,000 edges ([`indexed_test.go:117`](../internal/topology/indexed_test.go)). A dedicated graph engine is not built; [`doc.go:17`](../internal/topology/doc.go) only mentions one as a possible future migration.

## API + surface

All routes need the permission shown. Every route is tenant-scoped: the tenant comes from the authenticated principal ([`auth.go:619-625`](../internal/control/auth.go)), never from the request. An invalid tenant scope returns `403` on `GET /v1/topology` ([`topologyapi.go:80-83`](../internal/control/topologyapi.go)). The what-if handler maps any simulation error, an invalid scope included, to `404` ([`topologyapi.go:346-352`](../internal/control/topologyapi.go)). The device inventory read returns `200` with `topology_running:false` instead ([`deviceapi.go:147-153`](../internal/control/deviceapi.go)).

| Route | Permission | What it returns |
| --- | --- | --- |
| `GET /v1/topology[?at=RFC3339]` | `topology.read` | the caller's tenant graph, live or as it was at `at`, in the layout-agnostic shape, plus the coverage block. When the graph is off on a deployment it returns `topology_running: false` with empty node and edge lists ([`topologyapi.go:67-72`](../internal/control/topologyapi.go)). |
| `POST /v1/topology/whatif {target, at?}` | `topology.read` | the simulated impact of failing one node or edge. The response names affected path tests by agent and target, and lists broken and rerouted routes, services, prefixes, disconnected nodes, known SLO impact, coverage gaps and a coverage-derived confidence score. The score counts how many of five evidence sources have data. It is not a probability. |
| `GET /v1/topology/whatif/export?target=…&at=…` | `topology.read` | reruns the same tenant-scoped, read-only calculation and downloads its JSON. The route is recorded as an export in the tenant audit trail ([`audit_policy.go:570`](../internal/control/audit_policy.go)). |
| `GET /v1/device/identity-conflicts` | `topology.read` | bounded conflict and provenance rows with exact affected-correlation pivots. Every successful read is tenant-audited. The same review-only card is in the Topology and Device workflows. `topology_running:false`, truncation, and clean or filtered-empty states are distinct. |
| `GET /v1/device/neighbors` | `topology.read` | bounded current and stale LLDP/CDP rows with direct device and port provenance, freshness and confidence. Reads are tenant-audited. The data also appears in **Planes → Device** and in `probectl device neighbors`. |
| `GET /v1/device/collection-outcomes` | `topology.read` | the bounded current receipt per configured target and protocol: rows, successful empty, unsupported, failed or never observed. Reads are tenant-audited. The receipt is stored independently, so a failed attempt never clears the last-known-good physical edges. The same contract appears in Device, Admin, the generated SDKs and `probectl device outcomes`. |

The routes are registered in [`v1.go:160`](../internal/control/v1.go), [`v1.go:201-201`](../internal/control/v1.go) and [`v1.go:316-332`](../internal/control/v1.go). The audit facet of each is in [`audit_policy.go`](../internal/control/audit_policy.go) (lines 392-394, 493 and 569-570). The CLI commands are `probectl topology show` and `probectl topology whatif` ([`surfaces.go:675-678`](../internal/cli/surfaces.go)).

### Canonical entity annotation

`GET /v1/topology?context_id=<routing-context-uuid>` adds a **current** annotation from the [entity registry](entity-registry.md) to valid device, hop and host address nodes. Stable graph ids and historical `at` snapshots stay unchanged. Each checked node reports `resolved`, `conflict` or `unresolved`, and only a unique match carries a canonical entity id. The response gives the lookup time and marks truncation after 640 distinct addresses ([`topologyapi.go:187`](../internal/control/topologyapi.go)), so an unchecked tail is never read as unresolved identity. This opt-in read also needs `entities.read` and the read permission of every source plane it returns. A denied source refuses the whole projection. The Topology page has an explicit [routing context](glossary.md#routing-context) selector. How the registry retains LLDP/CDP links for audit is covered in [Entity registry](entity-registry.md).

### The Topology page

The page renders the layered graph, with columns by kind, capped for legibility on dense graphs and honest about it ("showing N of M"). It offers node drill-down, one version clock, and an explicit added, removed and changed diff of nodes and edges. The version-clock input uses UTC (Coordinated Universal Time), whatever the browser timezone. Scrubbing the clock keeps the selected entity. Incident evidence can pivot into the selected entity and open the what-if overlay in two interactions, keeping the incident, evidence, time range, filters and return path. The overlay is labeled **observe-only dry-run**. It shows affected tests, services, the authorized linked incident, routes, known SLOs, confidence and gaps before it offers the audited JSON export.

## Traffic-aware failure preview

The traffic preview adds load to the graph simulation: how much traffic moves, and whether the surviving links can carry it.

In **Topology → Traffic what-if**, select a physical link or a device. Choose its owned routing context and an ended observation window. The simulation compares offered load before and after the hypothetical failure for each direction of each observed interface. It uses the original flow intervals and sampling, verified SNMP counter intervals and link speeds, and currently witnessed BGP routes. Parallel physical links require the exact failed interface. The query needs `topology.read`, `flow.read`, `entities.read`, `metrics.read` and `events.read` in the selected context ([`topology_failure_sources.go:185`](../internal/control/topology_failure_sources.go)).

For a reroute projection, enable the router's [BMP](glossary.md#bmp) (BGP Monitoring Protocol) post-policy inbound unicast view (the routes a peer sent, after the router applied its inbound policy) alongside its selected Loc-RIB (the router's local table of best routes). The collector needs complete current observations of the global peers in that router's owned base context. A router whose current binding or neighbor observations do not identify those views reports the affected traffic as unresolved.

`POST /v1/topology/whatif` accepts these fields ([`whatif.go:80-90`](../internal/topology/whatif.go)):

| Field | Meaning |
| --- | --- |
| `target` | the node or edge to fail |
| `at` | a historical instant; omit for the live graph |
| `context_id` | the routing context |
| `traffic_from`, `traffic_to` | the observation window, as RFC 3339 timestamps (the Internet date-time format; for example `2026-12-06T10:00:00Z`) |
| `maximum_poll_gap` | a positive duration such as `90s` |
| `failure_interface_id` | selects one parallel link |
| `runout_until` | a future forecast horizon |

Use the live graph for a traffic projection. For a historical `at`, the graph stays available and the traffic result reports missing historical route eligibility. A target-only request keeps the graph simulation. Save the request as `simulation.json` and run it from the CLI:

```sh
probectl topology whatif --body-file simulation.json
```

The Topology panel offers an audited JSON download through `GET /v1/topology/whatif/export` with the same fields as query parameters. Both generated SDKs (software development kits) expose the export parameters and the traffic response schema.

Reading the result:

- Rerouted, unrouted and unresolved bytes are exact estimates from the retained flow population. The model applies route transfers to concurrent directional counter measurements before it calculates the peak.
- Covered flow rates must be within five percent of the independent egress counter rate on a failed link to support a complete projection. The code checks `|measured − removed| × 20 ≤ measured` on each failed outgoing port ([`failure_traffic.go:171-176`](../internal/flow/failure_traffic.go)).
- Rates and utilization are exact decimal integers or fractions. Offered load can exceed the link speed.
- Missing, conflicting or unverified observations can leave a load or peak unavailable.
- A runout forecast needs stable capacity and two complete weeks of five-minute projected samples ([`capacity_forecast.go:18`](../internal/flow/capacity_forecast.go) and the comment at line 53).
- The calculation is read-only.

## Real-stack receipt

`TestTopologyGraphRealStack` ([`realstack_integration_test.go`](../internal/topology/realstack_integration_test.go), the F40 receipt in the integration lane of CI) builds two tenants' graphs on the shipped control plane. Every input sits on 127.0.0.1, so a lost tenant scope shows. Each tenant has:

- a shipped device agent that polls its own net-snmp device, giving a device node, `device` edges to its loopback and eth0 hops, and a `physical` LLDP edge to its neighbor;
- a trace of 127.0.0.1 from the control plane (`agent:control → hop → host`);
- a shipped BGP analyzer sidecar that publishes its own origin event (`as → prefix`).

The test requires each graph to hold exactly that tenant's nodes and directed edges on `GET /v1/topology`, `probectl topology show` and the rendered Topology page. It requires what-if on the shared hop and on the origin autonomous system to list only that tenant's downstream nodes and path test; the other tenant's elements answer `404`. It requires the BGP incident's prefix and origin to be nodes of the tenant's graph, and RCA to walk from the address to the tenant's device, neighbor and originating AS. It requires a moved LLDP neighbor to update the live graph while `?at=` keeps the earlier adjacency.

eBPF service edges are not an input of this receipt (inbound flow direction is reversed). [NetFlow](glossary.md#netflow) and IPFIX records are not a topology input.

## Out of scope (by design)

- Acting on what-if predictions, or preventing the simulated failure. Those are separate, human-gated remediation capabilities.
- Dependency mapping beyond the signals the planes emit. probectl links what it observes and reports the gaps where it cannot.
- Tenant-then-RBAC query scoping for AI. That layer sits on top of this graph; the topology store is the tenant-scoped foundation.
