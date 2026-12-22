# Tenant isolation models

> - **Kind:** Concept
> - **What it is:** How probectl keeps one [tenant](glossary.md#tenant)'s data apart from another's, store by store: the three isolation models (pooled, siloed, hybrid), how you choose one, how each store enforces it, and the tests that prove it.
> - **Why it exists:** A tenant boundary that only handler code enforces breaks the day a query forgets its filter. This page shows where the storage layer enforces the boundary instead, and which of those guards work in which mode and profile.
> - **Use it when:** You are picking an isolation model for a tenant, reviewing how the boundary is built, or tracing why a read returned nothing.
> - **Read before:** [Tenancy overview](features/tenancy.md), for what a tenant is and how the pieces of multi-tenancy fit.
> - **Read after:** [Tenant isolation at the storage layer](security/tenant-isolation.md), for the threat view: what each privileged account can still do.

## The idea

A **tenant** is one customer or organization sharing a deployment. The
isolation model answers one question: how physically separate is a tenant's
data? There are three answers. You pick one for each tenant, so one
deployment can run most tenants pooled and a few siloed.

Three words the rest of the page uses. A **silo** is the set of stores that
belong to one tenant alone. A **namespace** is the `t-<slug>` segment that
gives a tenant its own topics on the [message bus](glossary.md#message-bus).
**Residency** is a pin that places a tenant's [ClickHouse](glossary.md#clickhouse) database on a named
server (a data plane) you chose.

| Model | [Postgres](glossary.md#postgres) | [ClickHouse](glossary.md#clickhouse) | Bus lane | Object store |
| --- | --- | --- | --- | --- |
| **Pooled** (default) | shared tables, one [RLS](glossary.md#rls) policy per table | shared tables, `tenant_id` first in the partition key | shared topics, record keyed by tenant | shared backend, `tenant/<id>/` prefix |
| **Hybrid** | shared tables (pooled) | one database per tenant | per-tenant topic namespace | `silo/<id>` prefix |
| **Siloed** | one schema per tenant | one database per tenant | per-tenant topic namespace | `silo/<id>` prefix |

Source for the table: [`isolation.go`](../internal/tenancy/isolation.go) (the
model comment from line 19 and `Targets` at line 58) and
[`router.go`](../ee/silo/router.go) (`TargetsFor`, lines 245-266). Pooled is
the only model that needs no extra code: `PooledRouter` routes every tenant to
the shared stores ([`isolation.go:95-99`](../internal/tenancy/isolation.go)).

Physical separation is added on top of pooled scoping, never instead of it. In
a silo schema both policies on each table carry the same combined test: the
row's `tenant_id` must equal the tenant UUID (universally unique identifier)
encoded in the schema name **and** the tenant bound for the transaction.
`tenant_isolation` is recreated with that test, and a second policy,
`tenant_schema_isolation`, is `RESTRICTIVE` with the same test, so an extra
permissive policy cannot open the table
([`planner.go:583-612`](../ee/silo/planner.go);
[`silo_test.go:474-506`](../ee/silo/silo_test.go)). If routing ever sent a
query to the wrong silo, the query would match no row.

A housing picture: pooled is an apartment block with a hard lock on every
unit. Siloed is a street of detached houses. Hybrid is the apartment block
with a private garage for the bulky data (the telemetry).

### Which editions open siloed and hybrid

Pooled works in every edition. Siloed and hybrid need the `siloed_isolation`
license feature. `tierFeatures` grants it to **both** the Enterprise and the
[MSP](glossary.md#msp) (managed service provider) tier
([`license.go:112-123`](../internal/license/license.go): Enterprise at line
116, MSP at line 120). The Core tier has none. Without it, a siloed or hybrid
request fails with `siloed/hybrid isolation requires the siloed_isolation
license feature` ([`service.go:586-589`](../ee/provider/service.go)).

Both tiers create these tenants through the same provisioning code
([`service.go`](../ee/provider/service.go) `Provision`, writing
`isolation_model` in [`pgstore.go`](../ee/provider/pgstore.go)); the core
tenant insert sets only a slug and a name, so it defaults to pooled
([`tenants.go:41`](../internal/store/tenants.go)). On MSP it is reached through
the [provider plane](glossary.md#provider-plane). On Enterprise, which has no
`provider_plane`, the same console and routes are mounted as the isolation
admin, reduced to operators and the tenant lifecycle
([`isolation_admin.go`](../ee/provider/isolation_admin.go)).

## How you choose a model

**Per tenant, fixed at creation.** The model is a column on the tenant record,
`tenants.isolation_model`, one of `pooled`, `siloed` or `hybrid`, default
`pooled` ([`0025_tenant_isolation.sql`](../migrations/0025_tenant_isolation.sql)).
You set it when you create the tenant: `POST /provider/v1/tenants` takes
`isolation_model` and `residency`
([`handler.go:591-604`](../ee/provider/handler.go)). The call builds the
isolated stores before it returns, so a siloed tenant never exists without its
silo ([`service.go:569-571`](../ee/provider/service.go)). The model never
changes afterwards: `PATCH /provider/v1/tenants/{id}`, which the
command-line interface (CLI) calls `isolation set-tenant`, renames the tenant
and nothing else ([`service.go:825-842`](../ee/provider/service.go)).

**Per deployment.** Two settings shape the whole deployment. Their values and
defaults live in [Configuration](configuration.md):

- `PROBECTL_DEPLOYMENT_PROFILE` picks the posture. The production-like
  profiles (`multi-tenant`, `regulated`) turn on database-level ClickHouse
  scoping and strict tenant lanes by default
  ([`config.go:1139-1140`](../internal/config/config.go)).
- `PROBECTL_DATAPLANES` names the residency planes a siloed or hybrid tenant
  can be pinned to ([`config.go:1527`](../internal/config/config.go)).

The CLI lists the isolation commands:

```text
$ probectl isolation
isolation — tenant and provider isolation model operations

Subcommands:
  governance <id>    GET /provider/v1/tenants/{id}/governance
  set-fairness <id>  PUT /provider/v1/tenants/{id}/fairness
  set-tenant <id>    PATCH /provider/v1/tenants/{id}
  status             GET /v1/isolation/status
  tenants            GET /provider/v1/tenants

Flags: --query k=v (repeatable), --body JSON, global --json
exit status 2
```

`probectl isolation status` calls `GET /v1/isolation/status`. The handler
returns only the caller's tenant: its effective and registry model, whether
the [RLS](glossary.md#rls) posture check passes, the bus lane, and the routed
schema, database and object prefix
([`isolationapi.go:59-125`](../internal/control/isolationapi.go): handler at
59-72, `buildIsolationStatus` at 74-125).

## How a request gets its tenant

The tenant is never read from a request body. It comes from a credential the
[control plane](glossary.md#control-plane) already verified.

| Caller | Where the tenant comes from | Code |
| --- | --- | --- |
| Agent ([gRPC](glossary.md#grpc), a remote procedure call protocol) | The [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework for Everyone) URI in the client certificate, `spiffe://<domain>/tenant/<id>/<plane>/<agent>`. The channel is [mTLS](glossary.md#mtls) (mutual Transport Layer Security), the trust domain is pinned, and every call re-checks expiry and the revocation list. | [`spiffe.go:61-134`](../internal/crypto/spiffe.go), [`peer.go:44-117`](../internal/agenttransport/peer.go) |
| Human or token on the [API](glossary.md#api) (application programming interface) | The authenticated `Principal.TenantID`; a handler asks `principalTenant`, and the tenant boundary is enforced before permissions. | [`auth.go:103-104`](../internal/auth/auth.go), [`control/auth.go:618-630`](../internal/control/auth.go) |
| Bus record | The record key, set by the control plane from the certificate. On a tenant lane the lane itself names the tenant and overwrites a payload that disagrees. | [`tenantverify.go:379-423`](../internal/pipeline/tenantverify.go) |

An agent's own payload fields are untrusted: the agent service comments say
the tenant "comes from the cert, never the payload"
([`service.go:62-63`](../internal/agenttransport/service.go)).

## How each store enforces isolation

### Postgres

**Pooled.** Every tenant-owned table has a non-null `tenant_id uuid` column.
Its migration runs `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`,
then creates a `tenant_isolation` policy that compares `tenant_id` to
`current_setting('probectl.tenant_id')`
([`0002_tenancy_core.sql:86-107`](../migrations/0002_tenancy_core.sql)). An
unset setting matches no row. The application role cannot bypass the policy
([`0007_app_role.sql`](../migrations/0007_app_role.sql)); the argument for why
`FORCE` and that role matter is in
[Tenant isolation at the storage layer](security/tenant-isolation.md).

**The door: `tenancy.InTenant`.** Every tenant-scoped repository call goes
through it ([`tenancy.go:120`](../internal/tenancy/tenancy.go)). The steps run
in this order ([`tenancy.go:143-209`](../internal/tenancy/tenancy.go)):

1. Before the transaction begins, refuse a quarantined tenant (line 151).
2. Before the transaction begins, resolve the tenant's schema from the router.
   A routing error fails the call (line 157).
3. Begin the transaction (line 162), then `SET LOCAL ROLE probectl_app` (line 170).
4. For a siloed tenant, check that the silo schema exists and has every
   required table (line 181), take the silo table locks (line 184), and `SET
   LOCAL search_path TO <schema>, public` (lines 187-189). The lock is
   conditional: `lockSiloTables` returns at once unless the context carries
   `WithSiloTableLock` ([`tenancy.go:373-376`](../internal/tenancy/tenancy.go)).
   Only the long multi-statement transactions set it: export, erasure and
   maintenance. The request path does not take it, because it runs one
   statement per transaction ([`tenancy.go:345-360`](../internal/tenancy/tenancy.go)).
5. `set_config('probectl.tenant_id', <tenant>, true)` (line 192).
6. Run the repository code.

**Siloed.** The schema is named `t_<uuid without dashes>`
([`silo.go:35`](../ee/silo/silo.go)). The provisioner derives the table set
from the live catalog (public tables with `tenant_id`, minus the
provider-owned ones), creates each with `CREATE TABLE ... (LIKE
public.<table> INCLUDING ALL)`, then re-applies the boundary: `ENABLE` and
`FORCE` the policy mechanism, and recreate both policies described above
([`planner.go:92-118, 466-475, 597-612`](../ee/silo/planner.go)). `LIKE` does
not copy policies, which is why the plan rebuilds them.

**Startup check.** Before the server accepts traffic, the control plane runs
two checks ([`builders.go:181-184`](../cmd/probectl-control/builders.go)).
`AssertLoginRolePosture` refuses a Postgres login that is a superuser or has
`BYPASSRLS`, unless `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true`, a
non-production override that makes the check return without refusing
([`posture.go:59-82`](../internal/tenancy/posture.go); the key is in
[Configuration](configuration.md)). `AssertIsolationPosture` then scans every
non-system schema, public and silo alike, and refuses to start if a table with
`tenant_id` lacks `FORCE` or a silo table lacks its guard
([`posture.go:35, 113-282`](../internal/tenancy/posture.go)). The full list of
checks is in [Tenant isolation at the storage layer](security/tenant-isolation.md).

### ClickHouse database-level tenancy

Every plane's tables put `tenant_id` first in the partition key, for example
flow ([`flowstore/clickhouse.go:45`](../internal/store/flowstore/clickhouse.go)),
path ([`pathstore/clickhouse.go:54`](../internal/store/pathstore/clickhouse.go)),
[OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) protocol) traces and logs ([`otelstore/clickhouse.go:95`](../internal/store/otelstore/clickhouse.go)),
[eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) ([`ebpfstore/clickhouse.go:195`](../internal/store/ebpfstore/clickhouse.go)) and
endpoint events ([`endpointstore/clickhouse.go:59`](../internal/store/endpointstore/clickhouse.go)).

**Values are server-bound.** Every value in a tenant query travels as a
ClickHouse query parameter, so a tenant id cannot become SQL syntax. The SQL
(Structured Query Language) text holds a placeholder, for example
`WHERE tenant_id={tenant:String}`
([`flowstore/clickhouse.go:777`](../internal/store/flowstore/clickhouse.go)),
and the client sends `param_tenant` with the request
([`flowstore/clickhouse.go:1395-1407`](../internal/store/flowstore/clickhouse.go)).
The eBPF and OTLP stores use the same placeholder
([`ebpfstore/clickhouse.go:314`](../internal/store/ebpfstore/clickhouse.go),
[`otelstore/clickhouse.go:639`](../internal/store/otelstore/clickhouse.go)). The
rationale is in [Tenant isolation at the storage layer](security/tenant-isolation.md).

**Two row-policy mechanisms exist. Only one runs in the control plane.**

| Mechanism | Policy | Keyed on | Planes that define it | Who installs it |
| --- | --- | --- | --- | --- |
| Reader scope | `probectl_reader_scope` | the per-request setting `SQL_probectl_tenant`, bound to the reader login | flow, path, OTLP, eBPF, endpoint: each has `EnsureReaderRowPolicy` | the control plane at every start, when that plane's `*_TENANT_SCOPING` is on: `installCHReaderPolicy` calls `EnsureReaderRowPolicy` ([`builders.go:324, 360, 411, 436, 646-672`](../cmd/probectl-control/builders.go); also [`mcp_flow_sources.go:38`](../cmd/probectl-control/mcp_flow_sources.go) and [`mcp.go:142`](../cmd/probectl-control/mcp.go)) |
| Per-tenant credential | `probectl_tenant_isolation` | `tenant_id = currentUser()`, for a ClickHouse user named exactly the tenant id | flow ([`flowstore/clickhouse.go:655-664`](../internal/store/flowstore/clickhouse.go)), path ([`pathstore/clickhouse.go:542-551`](../internal/store/pathstore/clickhouse.go)), OTLP ([`otelstore/clickhouse.go:1077-1086`](../internal/store/otelstore/clickhouse.go)); not eBPF or endpoint | nothing in production. `ensureRowPolicies` is unexported and its only callers are test files ([`pathstore/clickhouse_fake_test.go:244`](../internal/store/pathstore/clickhouse_fake_test.go), [`flowstore/query_scoping_isolation_test.go:89`](../internal/store/flowstore/query_scoping_isolation_test.go), [`flowstore/isolation_clickhouse_test.go:340`](../internal/store/flowstore/isolation_clickhouse_test.go), [`otelstore/query_scoping_isolation_test.go:96`](../internal/store/otelstore/query_scoping_isolation_test.go)) |

In a running control plane, the reader-scope policy is the one that scopes
reads. With scoping on, each read carries the `SQL_probectl_tenant` setting
and runs as a SELECT-only reader login, so a read that loses its `WHERE`
returns only the caller's rows
([`rowpolicy.go:31-37`](../internal/store/chclient/rowpolicy.go)). The scoping
keys default on under `multi-tenant` and `regulated` and off under `single`
([`config.go:1140, 1331-1341`](../internal/config/config.go)). With them off,
the application `WHERE tenant_id = ...` is the only filter.
`chclient.RouteRead` picks the lane and refuses a scoped read with no tenant,
no reader, or a routed (siloed) target on a pooled call
([`reader.go:119-138`](../internal/store/chclient/reader.go)). The
`currentUser()` policy would protect an operator who connects with a
per-tenant credential; this code defines it but does not install it. The boot
proof of the reader, the order of the DDL (data definition language) and what the write
account can still read are in
[Tenant isolation at the storage layer](security/tenant-isolation.md).

**Siloed and hybrid.** The database is named `probectl_t_<uuid without
dashes>` ([`silo.go:40-42`](../ee/silo/silo.go)) and holds the flow, path,
eBPF, OTLP and endpoint tables. The silo provisioner puts the same
setting-scoped policy on every table and only then grants the reader `SELECT`
on it, so a read the router sent to the wrong database finds nothing
([`siloscope.go`](../internal/store/chclient/siloscope.go)). The control login
needs `SELECT ON *.* WITH GRANT OPTION` for this
([`siloscope.go:221`](../internal/store/chclient/siloscope.go)).

### Metrics store

The metrics store ([Prometheus](glossary.md#prometheus) or VictoriaMetrics, or the in-memory store) has
no row policy. Isolation is a label. `Writer.Write` rejects a batch unless
every series carries `tenant_id`
([`tsdb.go:94-102`](../internal/store/tsdb/tsdb.go)). A separate path,
`GlobalWriter.WriteGlobal`, carries non-tenant health and build gauges and
rejects any series that has a `tenant_id`
([`tsdb.go:84-125`](../internal/store/tsdb/tsdb.go); callers
[`cluster/metrics.go:60`](../internal/cluster/metrics.go) and
[`support/metrics.go:85`](../internal/support/metrics.go)). The [remote-write](glossary.md#remote-write)
endpoint drops any `tenant_id` the sender supplies and forces the
authenticated tenant
([`remotewrite.go:85-96`](../internal/promapi/remotewrite.go)). A query
selector has every caller `tenant_id` matcher removed and one equality matcher
injected ([`selector.go:203-214`](../internal/promapi/selector.go)). The guard
lives in the query builder, not in the database. A siloed tenant shares this
store with everyone, and it is not pinned to a residency plane.

### Object store

The adapter, not the caller, owns the namespace. A bound handle takes relative
paths such as `browser/shot.png` and prepends the root
([`objectstore.go:84-120`](../internal/objectstore/objectstore.go)). Pooled
tenants get `tenant/<id>/`
([`objectstore.go:285-288`](../internal/objectstore/objectstore.go)). Siloed
and hybrid tenants get `silo/<id>`
([`isolation.go:159-162`](../internal/tenancy/isolation.go)). This is a key
namespace on the same backend, not a separate storage system.

Agents write the artifacts, and an agent takes no configuration from the
control plane ([config push decision](adr/config-push.md)). A siloed or hybrid
tenant's agent therefore declares its model locally with
`artifact_store.isolation` (`pooled`, `hybrid` or `siloed`;
[`config.go:286`](../internal/agent/config.go)), and the agent installs
`tenancy.DeclaredRouter` ([`main.go:168`](../cmd/probectl-agent/main.go)). An
agent that declares nothing writes `tenant/<id>/`
([`isolation_test.go:62-77`](../internal/tenancy/isolation_test.go)).

### The message bus

A pooled tenant's records ride shared topics such as
`probectl.network.results`. A tenant with its own lane uses
`probectl.<namespace>.<rest>`, where the namespace is `t-<slug>`.
`bus.TopicFor` builds the name and returns an error, not the shared topic, if
the namespace is malformed ([`bus.go:296-318`](../internal/bus/bus.go)). The
per-tenant topics are the list in `TenantLaneTopics`
([`bus.go:170-181`](../internal/bus/bus.go)).

The control plane resolves the lane per result. If the router cannot answer,
or the namespace is invalid, it drops that result with an error instead of
publishing it on the shared lane. The agent's store-and-forward buffer
retries, so a routing blip delays data
([`service.go:585-602`](../internal/agenttransport/service.go)).

**Strict tenant lanes.** `PROBECTL_INGEST_STRICT_TENANT_LANES` refuses
agent-published collector planes on the shared lane: flow, eBPF, device and
endpoint ([`config.go:654-657`](../internal/config/config.go)), and
[BGP](glossary.md#bgp) (Border Gateway Protocol) from the analyzer bridge
([`bridge.go:104`](../internal/bgp/bridge.go)) and the
[BMP](glossary.md#bmp) (BGP Monitoring Protocol) listener
([`bmp.go:246`](../internal/bgp/bmp.go)). A batch from such a plane on the
shared lane is rejected before the agent registry is consulted
([`tenantverify.go:407-412`](../internal/pipeline/tenantverify.go)). The key
is on by default in the `multi-tenant` and `regulated` profiles, and startup
fails if you turn it off there; in `single` it is off by default
([`config.go:1140, 1341, 1688-1689`](../internal/config/config.go)). Its
description is in [Configuration](configuration.md). To make strict mode
possible, every active tenant owns a lane `probectl.t-<slug>.<plane>`, even a
pooled one ([`isolation.go:116-124`](../internal/tenancy/isolation.go)). A
pooled tenant still publishes its network results on the shared lane, but its
endpoint results use its own lane
([`service.go:618-626`](../internal/agenttransport/service.go)).

**Shared-lane refusal.** A consumer drops a record whose payload tenant
disagrees with its key. Every consumer also refuses a record on the shared
lane whose tenant the router sends to its own lane (a siloed or hybrid tenant):
a producer would have used the tenant lane, so the record came from a
misrouting control plane, a stale producer or a forger. Records already in
flight on the shared lane when a tenant moves to its own lane are refused and
counted in `probectl_pipeline_tenant_rejected_total`, never rehomed
([`misrouted.go:20-100`](../internal/pipeline/misrouted.go);
[`tenantverify.go:66`](../internal/pipeline/tenantverify.go)).

**New lanes without a restart.** The control plane's lane supervisors reload
the set of tenant namespaces and create the topics, so a tenant siloed after
boot gets its lanes without a process restart
([`bus_topics.go:105-122`](../cmd/probectl-control/bus_topics.go);
[`consumer.go:196-204`](../internal/pipeline/consumer.go)). The shared lanes
stay subscribed, so pooled tenants keep flowing.

## Routing fails closed

`tenancy.Router` resolves a tenant's targets and, by contract, must return an
error rather than quietly fall back to the pooled stores
([`isolation.go:77-92`](../internal/tenancy/isolation.go)). The silo router
returns `ErrUnknownTenant` for a tenant with no registry row
([`router.go:240-244`](../ee/silo/router.go)). A siloed tenant therefore never
falls through to the pooled `public` tables, and a pooled call never reaches a
silo. `InTenant` also refuses a siloed tenant whose schema, or any required
table, is missing, because Postgres would otherwise accept the missing schema
on `search_path` and resolve the table to `public`
([`tenancy.go:178-190`](../internal/tenancy/tenancy.go)).

## Residency

Residency pins a siloed or hybrid tenant to a named data plane from
`PROBECTL_DATAPLANES`, and every store that holds its data must stay in that
plane's region ([`residency.go`](../ee/silo/residency.go)). A plane accounts for
each store in one of two ways:

| Store | Pinned to the plane | Declared in-region |
| --- | --- | --- |
| ClickHouse | always: the plane's own ClickHouse (`PROBECTL_DATAPLANES`) | not applicable |
| Objects | the plane's own directory (`PROBECTL_DATAPLANE_OBJECTSTORE_DIRS`) | `objects` in `PROBECTL_DATAPLANE_IN_REGION` |
| Postgres | not yet | `postgres` in `PROBECTL_DATAPLANE_IN_REGION` |
| Bus | the plane's own brokers (`PROBECTL_DATAPLANE_BUS_BROKERS`) | `bus` in `PROBECTL_DATAPLANE_IN_REGION` |
| Metrics | the plane's own Prometheus-compatible [TSDB](glossary.md#tsdb) (`PROBECTL_DATAPLANE_TSDB_URLS`) | `metrics` in `PROBECTL_DATAPLANE_IN_REGION` |

A declaration is the operator stating that the deployment's shared service runs
in the plane's region. That is how a single-region deployment keeps its pinned
tenants: it declares its shared services for its one plane. A multi-region
deployment whose shared Postgres runs elsewhere cannot make that declaration
honestly, and its pinned tenants are refused until per-plane Postgres exists.

Residency is enforced store by store, and shown in one view:

- **Quarantine.** A pinned tenant whose plane leaves any store unaccounted is
  quarantined with the reason `residency_store_unaccounted`, and the detail
  names the stores. Every read and write for it is refused until the plane
  accounts for them and the control plane restarts.
- **Objects.** The tenant object store routes each tenant's keys to its plane
  ([`routed.go`](../internal/objectstore/routed.go)). A pinned tenant's
  artifacts are written to, read from and erased from its plane's store. A
  plane that cannot hold objects refuses the write, and nothing falls back to
  the default store. Erasing a pinned tenant also clears copies written to the
  default store before it was pinned.
- **Bus.** The control plane's bus routes each pinned tenant's lanes,
  `probectl.t-<slug>.*` with their dead-letter lanes, to its plane's brokers
  ([`routed.go`](../internal/bus/routed.go)). The lanes are created there, the
  agent transport publishes there, the lane consumers read there, and
  `replay-deadletter` replays there. Shared topics and pooled tenants' lanes
  stay on the default brokers. A plane that cannot carry the lanes refuses the
  publish, and nothing falls back to the default brokers. The bus health check
  names a plane whose brokers are unreachable.
- **Metrics.** The control plane's TSDB writer routes each pinned tenant's
  series to its plane's TSDB, and every read of them goes there too: PromQL
  selectors, raw PromQL ([alerts](glossary.md#alert), device and AI reads), raw samples for [SLOs](glossary.md#slo)
  and baselines ([`routed.go`](../internal/store/tsdb/routed.go)). A raw query
  must pin one `tenant_id`; one that could span tenants is refused. Global
  self-metrics and pooled tenants stay on the default TSDB. In a shared ingest
  batch, a plane whose TSDB is down fails only the tenants it holds. Erasing a
  tenant deletes its series from every TSDB, its plane's and the default one,
  and each verifies none remain. The TSDB health check names a plane whose
  TSDB does not answer.
- **Collectors.** The eBPF, flow, device and endpoint agents and the BGP
  analyzer publish to the bus themselves, so each must be given its tenant's
  plane brokers. For a pinned tenant, `register-collector` prints them with the
  collector's setting (for example `PROBECTL_FLOW_BUS_BROKERS`). Brokers outside
  the plane would hold the tenant's records outside its region.
- **Visibility.** `GET /v1/isolation/status` shows the tenant, store by store,
  whether its data sits on its plane (`pinned`), on a shared service declared
  in-region (`in_region`), or nowhere accounted for (`unaccounted`), under
  `silo_routing.store_placement`.

The proof runs against the Postgres tenant registry, real directories and two
[Kafka](glossary.md#kafka) clusters ([`residency_integration_test.go`](../ee/silo/residency_integration_test.go)).
An `eu` plane pins its objects, its bus and its metrics and declares Postgres;
a `us` plane accounts for nothing. The test checks five things:

- The eu tenant's artifact lands only in eu's directory.
- The eu tenant's lane and series land only on eu's brokers and TSDB.
- A pooled tenant's artifact, lane and series stay on the defaults.
- The us tenant is quarantined, and its object write, lane publish and series
  are refused.
- Erasing the eu tenant empties eu's directory.

A second proof drives the shipped wiring
([`plane_bus_integration_test.go`](../cmd/probectl-control/plane_bus_integration_test.go)):
the configuration, the silo attach every command runs, and the result bus that
`serve` opens. It runs against two real Kafka clusters and two real
[NATS](glossary.md#nats) servers, and CI boots the second of each. It checks
that:

- The eu tenant's lanes are created, published and consumed only on eu's
  brokers.
- A pooled tenant's lanes stay on the default brokers.
- The us tenant's publish is refused.
- `register-collector` names eu's brokers.
- The bus health check names a plane whose brokers are down.

A third proof drives the shipped metrics wiring
([`plane_tsdb_integration_test.go`](../cmd/probectl-control/plane_tsdb_integration_test.go))
against two real Prometheus servers, through the batching ingest writer and
the Postgres lifecycle fence, and CI boots the second one. It checks that:

- The eu tenant's series are written to, read from and erased from eu's TSDB
  only.
- A pooled tenant's series stay on the default TSDB.
- With another plane's TSDB down, only that plane's tenant fails in a shared
  ingest batch.
- The us tenant's series are refused.
- The TSDB health check names the plane that is down.

In the [Helm](glossary.md#helm) chart, set `PROBECTL_DATAPLANE_OBJECTSTORE_DIRS`,
`PROBECTL_DATAPLANE_BUS_BROKERS`, `PROBECTL_DATAPLANE_TSDB_URLS`,
`PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES` and `PROBECTL_DATAPLANE_IN_REGION`
through `control.extraEnv`, as for `PROBECTL_DATAPLANES`. Mount each plane's
object directory and TSDB credential file with `control.extraVolumes` and
`control.extraVolumeMounts`, from storage in that plane's region. A plane's
brokers run the deployment's bus mode and accept its bus credentials: the
control plane reaches them with `PROBECTL_BUS_TLS_CA_FILE` and the
`PROBECTL_BUS_SASL_*` settings. A plane's TSDB has its own credential file;
the default TSDB's credential is never sent to it.

Multi-region control-plane mechanics are in [Multi-region](multi-region.md);
per-tenant keys are in [BYOK](byok.md).

## Quarantine: one tenant fails, the rest run

At startup the control plane proves every siloed and hybrid tenant's targets:
its residency plane exists, its schema is current, and its reader scope is
installed. `PROBECTL_SILO_FAILURE_MODE` chooses `stop` (refuse to start) or
`quarantine` (isolate only the failing tenant)
([`config.go:1530, 3314-3325`](../internal/config/config.go)); the default,
the timers and the reasons are in [Configuration](configuration.md) and the
[ProbectlTenantQuarantined runbook](runbooks/probectl-self-alerts.md#probectltenantquarantined).

Each per-tenant check runs on its own budget, `PROBECTL_SILO_QUARANTINE_CHECK_TIMEOUT`. A check that runs out of that budget quarantines only its own tenant. It never marks the plane unreachable for the other tenants. Only a refused connection (a dial error that is not a timeout, or a host name that does not resolve) or an open circuit breaker does
([`quarantine.go:344-362, 487-505`](../ee/silo/quarantine.go)).

A quarantined tenant is refused by the router, not by handlers: `InTenant`
checks the registry first ([`tenancy.go:151`](../internal/tenancy/tenancy.go),
[`quarantine.go:187`](../internal/tenancy/quarantine.go)), so every path fails
closed for that tenant alone. The API answers `503` with code
`tenant_quarantined` ([`errors.go:138`](../internal/control/errors.go)). The
[alert](glossary.md#alert) `ProbectlTenantQuarantined` fires on the gauge
`probectl_tenant_quarantined{reason}`
([`prometheusrule.yaml:165`](../deploy/helm/probectl/templates/prometheusrule.yaml)),
and `GET /provider/v1/tenants/quarantine` lists each one
([`openapi.json:730`](../ee/provider/openapi.json)). Quarantine is per
replica: each replica proves the tenant for itself.

**Browser sign-in.** A browser that sends `GET /auth/login` with
`Accept: text/html` for a quarantined tenant gets a `503` HTML page with the
`tenant_quarantined` code and two links, Retry sign-in and Return to console.
Only a valid tenant UUID hint is kept in those links. The page runs no script
(its content security policy is `default-src 'none'`) and shows no operator
detail. API and `/v1` calls keep the JSON `503`
([`login_quarantine.go:50-53, 89-125`](../internal/control/login_quarantine.go)).

**Shared-lane records.** A quarantined tenant's record that reaches a shared
lane is acknowledged unprocessed and counted in
`probectl_pipeline_quarantine_dropped_total`
([`misrouted.go:35-47`](../internal/pipeline/misrouted.go);
[`builders.go:1530`](../cmd/probectl-control/builders.go)). On the tenant's own
lane, a record in flight after a runtime quarantine is left unacknowledged
(`ErrLaneQuarantined`), so it is read again after release
([`misrouted.go:64-100`](../internal/pipeline/misrouted.go)). The metrics store
has no storage-level quarantine check. The [Kafka](glossary.md#kafka) offset window that bounds how
long a quarantine can last is broker behaviour: the code only sets the reset
offset ([`kafka.go:442-456`](../internal/bus/kafka.go)). The recovery window is
in the [runbook](runbooks/probectl-self-alerts.md#probectltenantquarantined).

**Audit mechanics.** The trail records transitions, not restarts
([`quarantine.go:38-61`](../ee/silo/quarantine.go)):

- Each control-plane process keeps one row per tenant in `tenant_quarantine`
  ([`0130_tenant_quarantine.sql:27`](../migrations/0130_tenant_quarantine.sql)),
  under an identity of host name plus a per-process nonce
  ([`quarantine.go:193, 240-244`](../ee/silo/quarantine.go)). A process takes
  over a same-host predecessor's rows only after the predecessor has gone one
  recheck interval without refreshing them, and never takes over a live
  sibling's rows
  ([`quarantine.go:109-113, 659-663`](../ee/silo/quarantine.go)).
- `tenant.quarantine_entered` is written when the first live process holds the
  tenant, and `tenant.quarantine_released` when the last one lets go.
- The tenant's own chain gets the reason, plane and start time, with no host
  or pod name ([`quarantine.go:764-778`](../ee/silo/quarantine.go)).
- A receipt that cannot land on the tenant chain is written to the provider
  stream only, as `tenant.quarantine_notice_provider_only`. It gives up after
  20 attempts and counts in `probectl_tenant_quarantine_notices_dropped_total`
  ([`quarantine.go:74-77, 733-738`](../ee/silo/quarantine.go);
  [`builders.go:1730`](../cmd/probectl-control/builders.go)).
- A change of cause is written to the provider stream as
  `tenant.quarantine_cause_changed`.

## Lifecycle

Provisioning is idempotent, so a failed call can be repeated. A siloed
tenant's schema is migration-class DDL, so it runs as the migration login,
`PROBECTL_MIGRATE_DATABASE_URL`; without it the call is refused with that
instruction ([`isolation.go:153-157`](../internal/tenancy/isolation.go)).
Offboarding is status-only for every model.

**Catch-up.** Migrations are written against `public`, so each silo must catch
up. `CatchUpPlan` creates missing tables and columns
([`planner.go:641`](../ee/silo/planner.go)), and `DiffDrift` reports how far a
silo lags ([`planner.go:717-728`](../ee/silo/planner.go)). Catch-up runs at
startup before the router is published, and it also covers offboarding
silos, schema only, with no row changed
([`ee_attach.go:488, 652-680`](../cmd/probectl-control/ee_attach.go)). After
catch-up the control plane checks that every silo has every required table
([`ee_attach.go:507-520`](../cmd/probectl-control/ee_attach.go)). The
quarantine supervisor never recreates a missing table itself: restore it from
backup, or restart the control plane so its catch-up recreates the table empty
([`quarantine.go:476`](../ee/silo/quarantine.go)). Catch-up only covers
expand-style changes; the contract phases (drops and renames) are run by the
operator across silos
([`planner.go:635-640`](../ee/silo/planner.go); [Lifecycle](lifecycle.md)).

**One-shot commands.** `bootstrap-admin`, the token commands and the other
database commands install the same tenancy router the serving process uses,
so a siloed tenant's first administrator, tokens and registrations land in its
schema
([`builders.go:814-820`](../cmd/probectl-control/builders.go);
[`ee_attach.go:851`](../cmd/probectl-control/ee_attach.go)).

## Example: a tenant named `acme`

These are real runs of unit tests, with no database. The first set shows the
tenancy router rules, in the order the tests run.

```sh
go test -count=1 -v -run 'TestIsolationModelValidation|TestRouterDefaultIsPooled|TestPGSchemaFailClosed|TestPooledRouterListsEveryActiveTenantLane' ./internal/tenancy
```

```text
=== RUN   TestIsolationModelValidation
--- PASS: TestIsolationModelValidation (0.00s)
=== RUN   TestRouterDefaultIsPooled
--- PASS: TestRouterDefaultIsPooled (0.00s)
=== RUN   TestPGSchemaFailClosed
--- PASS: TestPGSchemaFailClosed (0.00s)
=== RUN   TestPooledRouterListsEveryActiveTenantLane
--- PASS: TestPooledRouterListsEveryActiveTenantLane (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/tenancy	0.101s
```

`TestPGSchemaFailClosed` shows a routing error failing the call
([`isolation_test.go:81`](../internal/tenancy/isolation_test.go)).
`TestPooledRouterListsEveryActiveTenantLane` shows the lanes `t-acme` and
`t-globex` for pooled tenants (line 108). Next, the names a siloed `acme`
tenant gets, and the restrictive policy:

```sh
go test -count=1 -v -run 'TestNaming|TestSiloTenantPolicyBindsCallerAndSchemaTenantRestrictively' ./ee/silo
```

```text
=== RUN   TestNaming
--- PASS: TestNaming (0.00s)
=== RUN   TestSiloTenantPolicyBindsCallerAndSchemaTenantRestrictively
--- PASS: TestSiloTenantPolicyBindsCallerAndSchemaTenantRestrictively (0.00s)
PASS
ok  	github.com/ctlplne/probectl/ee/silo	0.215s
```

[`TestNaming`](../ee/silo/silo_test.go) asserts the schema, database, bus
namespace (`t-acme`) and object prefix forms. The policy test asserts the
`AS RESTRICTIVE` guard and that a malformed schema name yields `USING (false)`
(line 474). The lane name comes from `TestTopicFor`
([`topicfor_test.go`](../internal/bus/topicfor_test.go)), which asserts
`probectl.t-acme.network.results` and rejects `Bad.Namespace`:

```sh
go test -count=1 -v -run 'TestTopicFor' ./internal/bus
```

```text
=== RUN   TestTopicFor
--- PASS: TestTopicFor (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/bus	0.151s
```

Last, strict lanes ([`tenantverify_test.go:172, 226`](../internal/pipeline/tenantverify_test.go)):

```sh
go test -count=1 -v -run 'TestFlowConsumerCrossTenantInjection|TestFlowConsumerStrictLaneClosesSharedLaneForgery' ./internal/pipeline
```

```text
=== RUN   TestFlowConsumerCrossTenantInjection
--- PASS: TestFlowConsumerCrossTenantInjection (0.00s)
=== RUN   TestFlowConsumerStrictLaneClosesSharedLaneForgery
--- PASS: TestFlowConsumerStrictLaneClosesSharedLaneForgery (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/pipeline	0.285s
```

The second test sends a registry-valid pair on the shared lane in strict mode
and sees it refused; the same record on the tenant lane is stored.

## The isolation test suite

`make test-isolation` runs `go test -tags=isolation -race -count=1 -timeout
60m ./...` ([`Makefile:178-179`](../Makefile)). Continuous integration (CI)
runs it in the job `cross-tenant-isolation`
([`ci.yml:1363`](../.github/workflows/ci.yml)), step "Cross-tenant isolation
tests", with `PROBECTL_TEST_REQUIRE_SERVICES=1` so a missing Postgres or
ClickHouse fails the job instead of skipping
([`ci.yml:1472-1477`](../.github/workflows/ci.yml)). These tests need a real
stack. The `-tags=isolation` run compiles only tests tagged `isolation`
(directly or as one side of an `||`). Tests tagged only `integration` run in
the separate integration lane.

| Test | What it proves | Build tag, needs |
| --- | --- | --- |
| `TestCrossTenantIsolation` ([`isolation_gate_test.go:68`](../internal/tenancy/isolation_gate_test.go)) | a predicate-free read returns only the caller's rows | `isolation`; Postgres |
| `TestAssertIsolationPostureCatchesUnforcedRLS` ([`posture_isolation_test.go:59`](../internal/tenancy/posture_isolation_test.go)) | the startup check can fail: an unforced table is rejected | `isolation`; Postgres |
| `TestAssertIsolationPostureCoversSiloedSchema` (line 97) and `...RejectsSiloSchemaGuardDrift` (line 141) | the check inspects silo schemas and the restrictive guard | `isolation`; Postgres |
| `TestPathSiloReadOfAnotherTenantsDatabaseFindsNothing` ([`reader_lane_isolation_test.go:110`](../internal/store/pathstore/reader_lane_isolation_test.go)) | a misrouted path read finds nothing | `isolation`; ClickHouse |
| `TestReaderRowPolicyReapplyNeverOpensTheTable` ([`rowpolicy_race_isolation_test.go:37`](../internal/store/chclient/rowpolicy_race_isolation_test.go)) | re-applying the reader policy never exposes rows | `isolation`; ClickHouse |
| `TestSiloReaderLaneEnforcesTenantIsolationAtTheDB` ([`reader_scope_integration_test.go:65`](../ee/silo/reader_scope_integration_test.go)) | a read as the reader against another tenant's database counts zero rows | `integration \|\| isolation`: it compiles in both lanes; Postgres and ClickHouse |
| `TestSiloedPhysicalSeparation` ([`silo_integration_test.go:113`](../ee/silo/silo_integration_test.go)) | a siloed tenant's rows exist only in its schema; catch-up works | `integration` only: integration lane, not `make test-isolation`; Postgres |
| `TestPreTenantCredentialsRouteIntoSilos` ([`silo_integration_test.go:329`](../ee/silo/silo_integration_test.go)) | sessions, tokens and enrollment resolve into the right silo | `integration` only: integration lane; Postgres |
| `TestHybridIsolationRealStack` ([`hybrid_realstack_integration_test.go:76`](../ee/silo/hybrid_realstack_integration_test.go)) | the hybrid model on a real stack | `integration` only: integration lane; real stack |
| `TestTwoTenantMultiStoreIsolationSurvivesSubstitution` ([`tenant_isolation_multistore_integration_test.go:46`](../internal/control/tenant_isolation_multistore_integration_test.go)) | two tenants stay apart across the stores | `integration` only: integration lane; real stack |

## What breaks, and what you see

| Situation | What happens | Where |
| --- | --- | --- |
| Postgres login is a superuser or has `BYPASSRLS` | startup refuses, unless `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true` | [`posture.go:59-82`](../internal/tenancy/posture.go) |
| A tenant table lacks `FORCE` | startup refuses, naming the table | [`posture.go:228-230`](../internal/tenancy/posture.go) |
| Router cannot resolve a tenant | the call fails; no pooled fallback | [`tenancy.go:157`](../internal/tenancy/tenancy.go) |
| Silo schema or a table is missing | the transaction is refused | [`tenancy.go:178-190`](../internal/tenancy/tenancy.go) |
| Lane or namespace unresolved on publish | the result is dropped with an error; the agent retries | [`service.go:585-602`](../internal/agenttransport/service.go) |
| Shared-lane batch in strict mode | rejected and counted | [`tenantverify.go:410-412`](../internal/pipeline/tenantverify.go) |
| Scoped ClickHouse read with no reader credential | the read fails; no fallback to the control login | [`reader.go:119-138`](../internal/store/chclient/reader.go) |
| Siloed request without the license | refused with a license error | [`service.go:586-589`](../ee/provider/service.go) |
| No migration login for a siloed tenant | provisioning refused | [`isolation.go:157`](../internal/tenancy/isolation.go) |
