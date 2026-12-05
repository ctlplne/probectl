# Topology and change intelligence

> - **Kind:** Concept
> - **What it is:** The overview of three features that describe the shape of your network and what changed in it: path visualization, the live topology graph with what-if simulation, and change intelligence.
> - **Why it exists:** When something breaks, the evidence sits on several screens, and the cause is usually a change someone made. These features join the evidence into one tenant-scoped graph and rank the few changes that could explain an outage.
> - **Use it when:** You want to know what these features do, how they connect, what each one cannot see, and which page holds the detail.
> - **Read before:** [Glossary](../glossary.md), for any term below you do not know.
> - **Read after:** [Topology graph](../topology.md) for the graph and what-if, [Change intelligence](../change-intel.md) for webhooks and correlation, and [Path discovery](../path-discovery.md) for the path view.

## The three capabilities

A network has a *shape*. Probes reach targets through a chain of router hops. Services call other services. Networks announce blocks of addresses. Devices carry interfaces. probectl keeps a model of that shape and a record of changes made to it.

| Capability | The question it answers | Status | Code | Detail |
| --- | --- | --- | --- | --- |
| Path visualization (F3, the capability id in the [product contract](../contract/product-contract.json)) | "Which hops does a test traverse to reach its target?" | delivered | [`internal/path`](../../internal/path) | [Path discovery](../path-discovery.md) |
| Live topology graph (F40) | "How do paths, services, routes and devices connect, and what breaks if one fails?" | delivered | [`internal/topology`](../../internal/topology) | [Topology graph](../topology.md) |
| Change intelligence (F39) | "What changed near this [incident](../glossary.md#incident)?" | delivered | [`internal/change`](../../internal/change) | [Change intelligence](../change-intel.md) |

"Delivered" is the status the product contract gives F3, F39 and F40. The contract marks parts of each as preview. This page labels every preview it mentions.

These pages feed or extend the graph:

| Page | What it adds | Status |
| --- | --- | --- |
| [Cloud inventory](../cloud-inventory.md) | Optional Amazon Web Services (AWS), Azure and Google Cloud configuration inventory, added to the graph with `include_cloud=true`. | preview, per the F40 contract entry |
| [Canonical entity registry](../entity-registry.md) | One tenant-owned id for a device, interface, address, prefix, service or site, with the original source identifiers kept beside it. | delivered as part of F40 |
| [Incumbent NMS import](../nms-import.md) | Devices and groups from another network management system (NMS), imported into the same registry. | Orion and PRTG inputs are preview, per the F40 contract entry |
| [Active testing](active-testing.md) and [Digital experience](digital-experience.md) | The probes and last-mile signals that produce the paths and incidents. | see each page |

## How the pieces connect

```text
path rounds ─────────┐
eBPF service map ────┤
BGP routing events ──┼─► tenant-scoped, versioned graph ─► Topology page
device telemetry ────┤            │                    └─► what-if simulation
LLDP/CDP neighbors ──┘            │
                                  ▼
change webhooks ─► change timeline ─┬─► scored ranking ─► GET /v1/incidents/{id}/changes
                                     └─► subject match ──► RCA
```

The graph and the change timeline are separate stores. They meet at the incident. You can read the graph at a past instant with `?at=`, but the incident root-cause analysis ([RCA](../glossary.md#rca)) reads the current graph (it sets no `at`: [`incidentevidence.go`](../../internal/control/incidentevidence.go) line 75, [`ai/query.go`](../../internal/ai/query.go) line 24).

### The graph

Each node and edge has a kind and an id derived from the thing's identity, so the same router seen by two planes becomes one vertex. Every node and edge also records when it was first and last seen. You can read the graph as it is now or as it was at a past time. [Topology graph](../topology.md#model) lists the node kinds, edge kinds and ids, and [versioning](../topology.md#versioning--temporal-designed-in-not-bolted-on) explains the validity intervals.

Five sources feed the graph (paths, the [eBPF](../glossary.md#ebpf) service map, [BGP](../glossary.md#bgp) routing, device telemetry and Link Layer Discovery Protocol and Cisco Discovery Protocol (LLDP/CDP) neighbor snapshots), and [Topology graph](../topology.md#all-planes-feed-the-live-graph) names the stream behind each. The graph links only what the planes emit. It reports the gaps instead of hiding them.

### What-if

What-if answers "if this node or link fails, what breaks?" on a copy of the graph, and changes nothing. An unknown target returns `404`, every result carries a coverage block, and the confidence value is not a probability. [Topology graph](../topology.md#what-if--impact-simulation) holds the rules and result fields.

The web interface shows what-if on the **Topology** page as an observe-only dry-run overlay. Acting on a prediction is a separate, human-gated capability: see [Remediation](../remediation.md).

### Change intelligence

A webhook is an [HTTP](../glossary.md#http) request that another system sends when something happens. A change event is one such request: a deploy, a configuration edit, a route change or an infrastructure-as-code apply. probectl treats every delivery as untrusted. The sender proves itself with a keyed signature (generic and GitHub) or a shared token header that probectl compares in constant time (GitLab, [`gitlab.go`](../../internal/change/gitlab.go) line 22). The [tenant](../glossary.md#tenant) comes from the credential that matched, never from the body. An unsigned or forged delivery gets `401` and is not stored. [Change intelligence](../change-intel.md#security-model-the-webhook-is-an-inbound-attack-surface) explains each check.

Two readers use the timeline. `GET /v1/incidents/{id}/changes` returns a scored ranking of recent changes by topology proximity and recency (`CandidatesForIdentity`, [`change.go`](../../internal/control/change.go) line 199). The RCA's changes source instead keeps the changes that match the incident subject, a yes/no test (`change.Relevant`, line 425). A change is context. It never raises an [alert](../glossary.md#alert) and never triggers remediation.

## Routes and keys

| What you do | Route or key | Home |
| --- | --- | --- |
| Read the live graph, or the graph at a past time | `GET /v1/topology` and `GET /v1/topology?at=<time>` | [Topology graph](../topology.md#api--surface) |
| Simulate a failure | `POST /v1/topology/whatif` | [Topology graph](../topology.md#api--surface) |
| Download a what-if result as an audited receipt | `GET /v1/topology/whatif/export` | [Topology graph](../topology.md#api--surface) |
| Send a change event | `POST /ingest/changes/{provider}/{id}` | [Change intelligence](../change-intel.md#providers--signatures) |
| List the change timeline | `GET /v1/changes` | [Change intelligence](../change-intel.md) |
| Rank candidate causes for an incident | `GET /v1/incidents/{id}/changes` | [Change intelligence](../change-intel.md#correlation-avoid-drowning-in-changes) |
| Configure webhook credentials and the correlation window | `PROBECTL_CHANGE_WEBHOOKS`, `PROBECTL_CHANGE_CORRELATION_WINDOW` | [Configuration: change intelligence](../configuration.md#change-intelligence) |

When topology is not wired on a deployment, `GET /v1/topology` returns `topology_running: false` with empty lists, not an error ([`docs/topology.md`](../topology.md#api--surface)).

For the signed-delivery example with its headers, read [Sending a generic change](../change-intel.md#sending-a-generic-change). For the what-if request and response, read [Topology graph](../topology.md#what-if--impact-simulation).

## Before and after a change (preview)

The change timeline can also hold original routing observations from authenticated [BGP](../glossary.md#bgp) monitoring sessions. [Change intelligence](../change-intel.md#owned-routing-observations-preview) describes how they are stored. The before/after reader compares the retained measurements on either side of one exact change:

- Representational State Transfer (REST) route (times are RFC 3339 timestamps, for example `2026-06-22T14:00:00Z`): `GET /v1/changes/{id}/effects` ([`internal/cli/cli.go`](../../internal/cli/cli.go) line 205).
- Command-line interface (CLI): `probectl oncall change-effects <id> --query from=<time> --query to=<time>`. Both bounds are required ([`internal/cli/surfaces.go`](../../internal/cli/surfaces.go) line 512).
- Native tool: `change_effects` over the Model Context Protocol ([MCP](../glossary.md#mcp)) ([`internal/ai/mcp/change_effects.go`](../../internal/ai/mcp/change_effects.go) line 34). `changes_list` pages the timeline ([`change_timeline.go`](../../internal/ai/mcp/change_timeline.go) line 32).
- Software development kit (SDK): the generated Go client has `GetChangeEffects` ([`pkg/sdk/sdk.gen.go`](../../pkg/sdk/sdk.gen.go) line 7125).
- Web: in Incidents → Change timeline, select an original change, then compare the selected window ([`ChangeTimelinePage.tsx`](../../web/src/routes/ChangeTimelinePage.tsx), [`ChangeEffects.tsx`](../../web/src/routes/ChangeEffects.tsx) line 15).

The reader treats a missing observation or a missing original round-trip time as unknown, not as zero. It states that current topology membership is not historical topology and that an observed difference does not establish causation ([`change_effects_service.go`](../../internal/control/change_effects_service.go) line 273). The product contract marks the original owned-router updates and readers as preview "pending full real-router/effect qualification" (F39 entry, [`product-contract.json`](../contract/product-contract.json) line 308).

Original round-trip nanoseconds and the execution duration stay exact decimal strings ([`change_effects_measurements.go`](../../internal/control/change_effects_measurements.go) lines 180 and 242-244).

Current Internet Control Message Protocol ([ICMP](../glossary.md#icmp)) agents keep one original monotonic round-trip time per validated reply, plus the execution duration, in version 3 evidence. A complete execution with no replies reports an empty sample set, not zero latency ([`agent.proto`](../../proto/probectl/agent/v1/agent.proto) lines 372-382, `IcmpRoundTrips`). On older receipt versions an absent round-trip time is unknown latency, and ordinary bus metrics never fill it in ([`icmp_measurement.go`](../../internal/entity/icmp_measurement.go) lines 45-46).

## Limits

- **The graph shows what the planes emit.** Read the coverage block before you read "no impact" ([Topology graph](../topology.md#all-planes-feed-the-live-graph)).
- **A rejected webhook stores nothing.** The endpoint fails closed on a missing or bad signature. If changes do not appear, check the signature and the webhook credential first. [Change intelligence](../change-intel.md) explains the anchor rule for correlation.
- **What-if predicts and does not guarantee.** It is a calculation on a model, not a statement about the live network.
- **Everything is tenant-scoped.** [Tenant isolation](../isolation.md) explains how that is enforced.

**Covers:** F3, F39, F40
