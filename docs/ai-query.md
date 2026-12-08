# The unified semantic query layer

> - **Kind:** Reference
> - **What it is:** The reference for `ai.Engine` in `internal/ai`, the single typed read path that the [RCA](glossary.md#rca) analyzer and the [MCP](glossary.md#mcp) server use to read [tenant](glossary.md#tenant) data: the `Query` type, the order of the access checks, the row and time caps, the result envelope and the four store sources.
> - **Why it exists:** probectl keeps each kind of telemetry in a different store. One engine puts the tenant boundary and the permission checks in one place, below any AI model and below handler code, so a feature that reads telemetry cannot forget them.
> - **Use it when:** You review how AI reads stay inside one tenant, you add a store source, or you need the exact errors, caps and result fields of the engine.
> - **Read before:** [AI assistant](features/ai-assistant.md), for what the AI features are and how a question flows through them.
> - **Read after:** [AI root-cause analysis](ai-rca.md), for the analyzer that calls this engine, and [MCP server](mcp.md), for the tools that reach data through it.

## What the engine does

A **semantic query** names what the data means, such as "events about this host
in the last hour", and not a database's own language such as PromQL (the
[Prometheus](glossary.md#prometheus) query language) or SQL (Structured Query Language). `ai.Engine`
accepts semantic queries and answers them from four stores
([`engine.go:35-38`](../internal/ai/engine.go)):

- **metrics**: timestamped numbers such as latency and loss, in a time-series
  database ([TSDB](glossary.md#tsdb)) such as Prometheus or VictoriaMetrics;
- **events**: event rows. The change timeline is in [Postgres](glossary.md#postgres), and flow top
  talkers come from the flow store, which is
  [ClickHouse](glossary.md#clickhouse)
  ([`clickhouse.go:784`](../internal/store/flowstore/clickhouse.go));
- **entities**: durable records that survive restarts, such as [incidents](glossary.md#incident), in
  [Postgres](glossary.md#postgres);
- **topology**: the live network map, a graph.

The engine holds no database driver. It calls four small interfaces, called
**seams** because one implementation can be unplugged and another plugged in,
and the [control plane](glossary.md#control-plane) plugs in the real stores
([Sources](#sources-the-four-seams-to-the-stores)). The engine is also the
tenant boundary for AI and MCP reads: it decides "which tenant is asking and
what may it read" before any store is touched.

Two production code paths call `Engine.Query`: the analyzer, once for each
query its planner produces, until the evidence cap is reached
([`rca.go:211-216`](../internal/ai/rca.go)), and the MCP events tool
([`mcp.go:599`](../internal/control/mcp.go)).

## The core idea: the query has no tenant field

A `Query` is this struct ([`query.go:34`](../internal/ai/query.go)):

| Field | Type | Meaning |
| --- | --- | --- |
| `Domain` | `Domain` | Which store to read: `metrics`, `events`, `entities` or `topology`. |
| `Selector` | `map[string]string` | Filters, such as a metric name, an event type or a node ID. |
| `Range` | `TimeRange` | `Start` and `End` bound the read. `At` is the topology snapshot instant; zero means the latest snapshot. |
| `Limit` | `int` | The most rows the caller wants. The engine lowers it to its cap ([Row and time caps](#row-and-time-caps)). |
| `From`, `To` | `string` | Topology only: a path from one node to another. |
| `NodeID` | `string` | Topology only: the neighbors of one node. |

The struct has no tenant field, so a caller cannot write
`Query{Tenant: "acme"}`. The engine takes the tenant from the authenticated
caller instead. Every request carries an `auth.Principal`, the identity (user,
token or agent) that authentication already verified, including the tenant it
belongs to. A request built by a language model, or assembled from
attacker-controlled text, cannot name another tenant, because the type has
nowhere to put one.

This is the difference between "we check a tenant parameter", which a change can
forget, and "no tenant parameter exists". The isolation guarantee rests on it.
[`TestQueryLayerCrossTenantIsolation`](../internal/ai/isolation_test.go) proves
that a query run as one tenant returns none of another tenant's topology rows
and cannot traverse into another tenant's nodes.

## Two-level scoping: tenant first, then RBAC

Every read passes the checks below, in this order. The first failure ends the
read before any store is called, and every check fails closed: a missing tenant,
an unknown domain, a missing permission or an unreadable policy returns an error
and never a partial answer. The order follows the platform rule: tenant
isolation is the outermost boundary, [RBAC](glossary.md#rbac-and-abac) (role-based
access control) sits inside it, and [ABAC](glossary.md#rbac-and-abac) (attribute-based
access control) can still deny what RBAC allowed.

| Step | Check | On failure | Code |
| --- | --- | --- | --- |
| 1. Tenant | The principal exists and `TenantID` is not empty. | `ErrNoTenant` | [`engine.go:97-99`](../internal/ai/engine.go) |
| 2. Domain | The query's domain maps to a permission. | `ErrUnknownDomain` | [`engine.go:100-103`](../internal/ai/engine.go) |
| 3. RBAC | The principal holds the domain's permission tenant-wide (`Principal.Has`). | `ErrForbidden` | [`engine.go:174-176`](../internal/ai/engine.go) |
| 4. ABAC | If the deployment set a policy authorizer, it must also allow the permission. | `ErrForbidden`, or a wrapped policy error if the policies cannot be loaded | [`engine.go:178-181`](../internal/ai/engine.go) |
| 5. Caps | The limit and the deadline are applied ([below](#row-and-time-caps)). | n/a | [`engine.go:112-113`](../internal/ai/engine.go) |
| 6. Dispatch | The engine calls the domain's source with `p.TenantID`. | `ErrNoSource` if no source is registered | [`engine.go:184-209`](../internal/ai/engine.go) |

The control plane adds the ABAC authorizer only when it has a policy loader
([`ai.go:73-84`](../internal/control/ai.go)). The authorizer loads the tenant's
policies and calls `auth.Authorize`. The [API](glossary.md#api) server's loader is nil when the
server has no ABAC store ([`ai.go:116-121`](../internal/control/ai.go)), and
that store exists only when there is a database pool
([`server.go:598`](../internal/control/server.go)). Without a database there
is no ABAC policy to apply, so the API path enforces RBAC only. The MCP server
always sets a loader. Without a pool its loader refuses every read with "MCP
ABAC policy store is unavailable" ([`mcp.go:89-97`](../internal/control/mcp.go)).
With a loader, a deny rule overrides an RBAC grant, and a policy store that
cannot be read refuses the read. The tests are
`TestQuerySecondaryPermissionABAC` and `TestQueryRBACDeniesFailClosed`
([`engine_test.go`](../internal/ai/engine_test.go)); a refused query never
reaches the source.

Each domain needs one read permission
([`permissions.go`](../internal/ai/permissions.go)):

| Domain | Permission | Production backing |
| --- | --- | --- |
| `metrics` | `metrics.read` | The time-series writer, plus path-health reads |
| `events` | `events.read` | The Postgres change timeline and device-configuration changes, plus flow top talkers from the flow store |
| `entities` | `entities.read` | The Postgres incident store |
| `topology` | `topology.read` | The topology graph store |

The tenant that reaches the store is `p.TenantID` from the principal. The stores
add their own fence, so a bug in the query layer does not become a leak (defense
in depth). The topology adapter binds a tenant-keyed graph with
`ForTenant(tenant)` ([`source.go:49`](../internal/ai/source.go)). The
Postgres-backed sources run inside `tenancy.InTenant`, which opens a
transaction for that tenant so [RLS](glossary.md#rls) filters every row in the
database itself ([`ai.go:283`](../internal/control/ai.go),
[`change.go:246`](../internal/control/change.go)). The metrics source forces the
tenant label into every time-series selector with `promapi.ForceTenant`
([`ai_sources.go:110`](../internal/control/ai_sources.go)). Path-health reads
(`path_test_id`) return before that step. They require the actor's tenant to
equal the engine's tenant and otherwise return `ErrForbidden`
([`ai_sources.go:33-35`](../internal/control/ai_sources.go),
[`path_health_rca.go:117-121`](../internal/control/path_health_rca.go)).

The [HTTP](glossary.md#http) layer maps `ErrNoTenant` to a 401 "authentication required" response
([`ai.go:434`](../internal/control/ai.go)). The analyzer treats `ErrForbidden`
as a blocked read and `ErrNoSource` or `ErrUnknownDomain` as a skipped read, so
the answer uses only what the caller may see
([`rca.go:217-227`](../internal/ai/rca.go)). The
[AI assistant overview](features/ai-assistant.md#silent-planes) explains how a
skipped plane shows up in a verdict.

### `correlate` has no production caller

`Engine` has a cross-domain method, `correlate`, that fans one subject across
the domains in a fixed order ([`query.go:22`](../internal/ai/query.go)). It is
unexported and only tests call it
([`engine.go:133`](../internal/ai/engine.go),
[`correlate_test.go`](../internal/ai/correlate_test.go)). No production code
path uses it. The analyzer does its own fan-out with `Engine.Query`. What the
method does:

- It skips, without error, every domain the caller cannot read
  ([`engine.go:148-150`](../internal/ai/engine.go)), and every domain with no
  source ([`engine.go:153-155`](../internal/ai/engine.go)).
- It reduces each row to the domain's allow-listed keys with `SanitizeRow` and
  tags it with `_domain` ([`engine.go:158-164`](../internal/ai/engine.go)).
- It lists in `Domains` only the domains that returned rows
  ([`engine.go:166-168`](../internal/ai/engine.go)).

## Row and time caps

Two engine-level guards bound every `Query`. They matter because a language
model, or a careless caller, can ask for a lot.

| Guard | What it does | Where the value comes from |
| --- | --- | --- |
| Row cap | `capLimit` replaces a `Limit` that is zero, negative or above the cap with the cap ([`engine.go:211-216`](../internal/ai/engine.go)). | The control plane calls `ai.WithMaxRows(cfg.AIMaxEvidence)` ([`ai.go:72`](../internal/control/ai.go)), so the key is [`PROBECTL_AI_MAX_EVIDENCE`](configuration.md#ai-assistant). |
| Deadline | `context.WithTimeout` wraps the dispatch, so one slow store call is cancelled instead of hanging the request ([`engine.go:113`](../internal/ai/engine.go)). | A fixed 30-second engine default ([`engine.go:86`](../internal/ai/engine.go)). The only option that sets it, `withTimeout`, is unexported, so no config key changes it. |

`WithMaxRows` ignores a value of zero or less
([`engine.go:68-74`](../internal/ai/engine.go)). The engine's own cap of 1000
rows applies only when no positive cap is set
([`engine.go:86`](../internal/ai/engine.go)), for example in tests and tools
that build an engine without the control plane. The control plane always sets
the cap.

The analyzer adds its own limit on top: it stops gathering after a set number of
evidence items, and the control plane takes that number from the same key
([`ai.go:162`](../internal/control/ai.go),
[`rca.go:212`](../internal/ai/rca.go)). The
[AI assistant overview](features/ai-assistant.md#limits-on-one-answer) owns that
story and the concurrency cap. The per-tenant query budget is in
[Fairness](fairness.md).

### Truncation

`Query` passes the capped limit to the source. If the source returns more rows
than the limit, the engine cuts the list to the limit and sets
`Result.Truncated` to `true` ([`engine.go:121-124`](../internal/ai/engine.go)).
A source that stops exactly at the limit never sets the flag, so `Truncated`
means "the source ignored the limit", not "more rows exist". The tests use a
source that ignores the limit to prove the clip
([`engine_test.go:203`](../internal/ai/engine_test.go)). Treat a full page as
possibly clipped.

## What comes back: the result envelope

`Query` returns one `Result` ([`result.go:15`](../internal/ai/result.go)):

| Field | Meaning |
| --- | --- |
| `Tenant` | The principal's tenant: the scope the answer was built under. |
| `Domains` | The domains that contributed. For `Query` this holds the one domain asked. |
| `Rows` | The rows. A `Row` is `map[string]any`, because four stores feed one shape. The layers above pick the keys they need. |
| `Truncated` | A row cap clipped the result. |
| `Elapsed` | How long the read took. |

`Query` returns the source's rows as they are. The control plane's MCP events
tool therefore applies its own allow-list of row keys before the rows leave the
process ([`mcp.go:615-617`](../internal/control/mcp.go)).

## Sources: the four seams to the stores

The engine calls four interfaces ([`source.go:22-37`](../internal/ai/source.go)).
A seam is a thin interface where one implementation can replace another.

| Interface | Method | Production implementation |
| --- | --- | --- |
| `MetricsSource` | `QueryMetrics(ctx, tenant, sel, range, limit)` | `metricsEvidenceSource` ([`ai_sources.go:22`](../internal/control/ai_sources.go)): reads the time-series writer; returns no rows for a selector with no anchor key such as `metric`, `target` or `service`, so it never scans every series. |
| `EventsSource` | `QueryEvents(ctx, tenant, sel, range, limit)` | `changeEventsSource` ([`change.go`](../internal/control/change.go)): change-timeline rows, with routing events labeled plane `bgp`, plus flow top-talker summaries when a flow store is attached. With no start, the change window begins 24 hours before `Range.End`. A trusted incident export can set a change-only lookback without widening the flow, metrics, entity or topology window. Stored change pages use a stable tenant snapshot and a 10,000-row scan budget; an incomplete scan fails the read. |
| `EntitiesSource` | `QueryEntities(ctx, tenant, sel, limit)` | `incidentEntitiesSource` ([`ai.go:279`](../internal/control/ai.go)): each incident, followed by its cross-plane signals. |
| `TopologySource` | `QueryTopology(ctx, tenant, query)` | `NewTopologySource` ([`source.go:42`](../internal/ai/source.go)): a path from `From` to `To`, the neighbors of `NodeID`, or every node. |

Every method receives the tenant the engine chose from the principal, never a
tenant the caller supplied. A source must scope its read to that tenant.

The control plane registers a source only when its backing exists: metrics when
a time-series writer or the path-health reader is attached, topology when a
topology store exists, entities and events when the Postgres pool exists (events
also when a flow store or device operations store exists)
([`ai.go:85-100`](../internal/control/ai.go)). An unregistered domain returns
`ErrNoSource`, so a small deployment answers from fewer planes and does not
fail.

A topology query with `NodeID` set anchors the read on graph nodes
(`topologyAnchors`, [`source.go:64-79`](../internal/ai/source.go)): the node
itself, then `service:`, `host:`, `hop:` and `device:` nodes for
`Selector["target"]`, and `prefix:<cidr>` for `Selector["prefix"]`. The search
for containing prefixes runs only when `target` parses as an [IP](glossary.md#ip) address. It
keeps up to four of the most specific prefixes that hold the address
([`source.go:115-175`](../internal/ai/source.go)). Path queries (`From` and
`To`) and all-nodes queries never anchor.

## Running example: the tenant check, run as a test

The engine tests run without a database, because the seams accept in-memory
sources. This command runs the four tests that cover the boundary: no tenant,
no permission, the row cap, and cross-tenant topology.

```sh
go test ./internal/ai -run 'TestQueryNoTenantFailsClosed|TestQueryRBACDeniesFailClosed|TestQueryCostGuardTruncates|TestQueryLayerCrossTenantIsolation' -v
```

Output at this commit:

```text
=== RUN   TestQueryRBACDeniesFailClosed
--- PASS: TestQueryRBACDeniesFailClosed (0.00s)
=== RUN   TestQueryNoTenantFailsClosed
--- PASS: TestQueryNoTenantFailsClosed (0.00s)
=== RUN   TestQueryCostGuardTruncates
--- PASS: TestQueryCostGuardTruncates (0.00s)
=== RUN   TestQueryLayerCrossTenantIsolation
--- PASS: TestQueryLayerCrossTenantIsolation (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/ai	0.301s
```

What each test shows:

- `TestQueryNoTenantFailsClosed` sends a nil principal and a principal with an
  empty tenant. Both get `ErrNoTenant`, and the source is never called
  ([`engine_test.go:188`](../internal/ai/engine_test.go)).
- `TestQueryRBACDeniesFailClosed` sends a principal without `metrics.read`. It
  gets `ErrForbidden`, and the source is never called
  ([`engine_test.go:84`](../internal/ai/engine_test.go)).
- `TestQueryCostGuardTruncates` gives a source five rows and an engine capped at
  two. The result has two rows and `Truncated` is `true`
  ([`engine_test.go:203`](../internal/ai/engine_test.go)).
- `TestQueryLayerCrossTenantIsolation` queries two tenants' topology and checks
  that neither sees the other's nodes
  ([`isolation_test.go:22`](../internal/ai/isolation_test.go)).

## Errors the engine and analyzer return

| Error | Raised when | Caller behavior |
| --- | --- | --- |
| `ErrNoTenant` | The principal is nil or has no tenant. | The AI endpoint returns 401 ([`ai.go:434`](../internal/control/ai.go)). |
| `ErrUnknownDomain` | The domain is not one of the four. | The analyzer skips the read. |
| `ErrForbidden` | RBAC or an ABAC deny refused the permission. | The analyzer marks the read blocked. |
| `ErrBusy` | The analyzer's process-wide concurrency cap is full. `Engine.Query` never returns it. | The AI endpoint returns HTTP 429 with `Retry-After: 1` ([`ai.go:441-443`](../internal/control/ai.go)); the cap is in the [AI assistant overview](features/ai-assistant.md#limits-on-one-answer). |
| `ErrNoSource` | No source is registered for the domain. | The analyzer skips the read; the MCP events tool answers that the events store is not configured ([`mcp.go:601-603`](../internal/control/mcp.go)). |
| Wrapped `ai: authorize <permission>` | The ABAC policies could not be loaded. | The read is refused. |

The errors are declared in [`engine.go:18-27`](../internal/ai/engine.go); `ErrBusy` is at line 23.

## What the engine is not

- **Not the brain.** It calls no model, writes no data and ranks no evidence.
  In the analyzer, a **query planner** written as probectl code, not the
  model, decides which typed queries a question needs. The model writes prose
  over rows the engine already scoped, and has no tool to issue its own query
  ([`rca.go:196`](../internal/ai/rca.go),
  [`model.go:38`](../internal/ai/model.go),
  [`model.go:83`](../internal/ai/model.go)).
- **Not a replacement for store-level isolation.** The stores keep their own
  tenant fences. [Tenant isolation at the storage layer](security/tenant-isolation.md)
  covers them.

## See also

- [AI assistant](features/ai-assistant.md): the overview of the AI features and the limits on one answer.
- [AI quickstart](ai-quickstart.md): ask a first question.
- [AI root-cause analysis](ai-rca.md): the analyzer built on this engine.
- [MCP server](mcp.md): the tools that read through this engine.
- [Fairness](fairness.md): the per-tenant query-cost budget.
- [Configuration](configuration.md#ai-assistant): every `PROBECTL_AI_*` key and default.
