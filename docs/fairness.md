# Tenant fairness: noisy-neighbor limits

> - **Kind:** Concept
> - **What it is:** The per-tenant limits that keep one [tenant](glossary.md#tenant) from slowing down the others on a shared deployment: token buckets on telemetry ingest, guards on query load, and per-tenant accounting of everything the limits turn away.
> - **Why it exists:** In a pooled deployment every tenant shares one pipeline, one set of stores and one query engine. Without a limit, one tenant that floods results or hammers the query application programming interface ([API](glossary.md#api)) degrades all the others.
> - **Use it when:** You run a shared deployment and need to know what a tenant is allowed, why a tenant got a HyperText Transfer Protocol ([HTTP](glossary.md#http)) 429 or lost ingest, how to raise or lower one tenant's limits, or how a tenant checks its own budget.
> - **Read before:** [Tenancy overview](features/tenancy.md) and [Isolation models](isolation.md), which explain the pooled and siloed modes that fairness protects.
> - **Read after:** [Editions](editions.md), for what the license opens, and [Provider plane](provider-plane.md), for the operator surface that tunes a tenant's limits.

## What it does

A tenant is one customer's isolated slice of probectl. In a pooled
deployment many tenants share the same ingest pipeline and the same query engine. The
risk is the **noisy neighbor**: one tenant sends a flood of results or runs query after
query, and every other tenant pays for it.

Fairness gives each tenant its own budget. A tenant that stays at or under its sustained rate is not shed. It can still meet the
in-flight query cap, and it runs on the deployment defaults while the policy store is
unreachable. A tenant over its budget loses only its own excess work, and the platform counts that loss.
Three mechanisms do this:

| Mechanism | What it bounds | What the tenant sees when over the limit |
|---|---|---|
| [Ingest token buckets](#ingest-token-buckets) | Telemetry units per second, per meter | The over-rate message is dropped (shed) and counted. Routes of a router wait instead. |
| [Query guards](#query-guards) | Queries in flight at once and queries per minute | HTTP `429` with `rate_limited` and a `Retry-After: 1` header. |
| [Accounting](#accounting) | Nothing: it records admitted, shed and rejected work | Nothing is hidden: the tenant reads its own counters. |

## Fairness is core, not gated

Fairness is core code in every edition. The single feature-to-tier table lists no fairness
feature, and a comment on that table says why: per-tenant export and deletion, fairness
enforcement and support-bundle generation are "deliberately core (free)" and "never appear
here because they are not gated"
([`internal/license/license.go:109`](../internal/license/license.go)). The package comment
repeats it: enforcement lives in core "by ratified decision" because it protects the pooled
platform
([`internal/fairness/fairness.go:7`](../internal/fairness/fairness.go)).

What does sit behind the commercial [provider plane](glossary.md#provider-plane) is only
the operator tooling: the cross-tenant fairness view and the call that sets one tenant's
override (see [Surfaces](#surfaces)). The provider handler mounts only when the license has
the `provider_plane` feature
([`cmd/probectl-control/ee_attach.go:271`](../cmd/probectl-control/ee_attach.go)).
The gate, the `GET /v1/fairness` self-view and the stored overrides all work without it.

## How it works

One `Gate` serves the whole control-plane process, so every consumer and every query handler
charges the same per-tenant accounting
([`internal/fairness/fairness.go:297`](../internal/fairness/fairness.go)). The [control plane](glossary.md#control-plane)
builds it once from the `PROBECTL_FAIRNESS_*` keys and a [Postgres](glossary.md#postgres)-backed override store
([`cmd/probectl-control/fairness_gate.go:17`](../cmd/probectl-control/fairness_gate.go)).
The gate keeps its state in memory, one entry per tenant. Each control-plane process has
its own gate and its own buckets.

### Ingest token buckets

A **token bucket** is a bucket under a steadily dripping tap. The drip is the permitted
rate. The bucket size is the burst allowance: the rate multiplied by `burst_seconds`. Each
admitted unit takes one token out. An empty bucket means the unit is **shed**: the pipeline
turns it away before it spends any work on it
([`fairness.go:490`](../internal/fairness/fairness.go),
[`fairness.go:528`](../internal/fairness/fairness.go)).

There is one bucket per tenant and meter. The meters, and the policy field that sets each
rate ([`fairness.go:171`](../internal/fairness/fairness.go)):

| Meter | Charged for | Rate field |
|---|---|---|
| `results_ingested` | Result messages the pipeline admits | `results_per_sec` |
| `ingest_bytes` | Result payload bytes, charged before decode. Also charged for [OpenTelemetry](glossary.md#opentelemetry) Protocol ([OTLP](glossary.md#otlp)) bus messages ([`otlp.go:147`](../internal/pipeline/otlp.go)) and the Prometheus-compatible write body ([`prometheus.go:500`](../internal/control/prometheus.go)) | `ingest_bytes_per_sec` |
| `route_bytes` | What the tenant's own routers say about their [routes](bgp-own-routers.md), in a separate bucket. Nothing of it is dropped: the control plane reads the router more slowly, and the router waits | `ingest_bytes_per_sec` |
| `entity_evidence` | Identity-evidence records, in a separate bucket | `results_per_sec` |
| `entity_evidence_bytes` | Identity-evidence bytes, in a separate bucket | `ingest_bytes_per_sec` |
| `flow_events` | Flow records written to the flow store | `flow_events_per_sec` |
| `ndr_flow_events` | Flow records the secondary detection consumer reads | `flow_events_per_sec` |
| `device_metrics` | Device samples from Simple Network Management Protocol ([SNMP](glossary.md#snmp)) and [gRPC](glossary.md#grpc) Network Management Interface ([gNMI](glossary.md#gnmi)). Bounded here, not a billing meter | `device_metrics_per_sec` |
| `otlp_series` | Series, spans and log records received over OTLP. Also charged for Prometheus-compatible write series ([`prometheus.go:514`](../internal/control/prometheus.go)) | `otlp_series_per_sec` |
| `instant_test_agents` | One unit per agent in an on-demand test run | `instant_test_agents_per_sec` |

Where the charge happens matters, because it decides what a flood can cost:

- **Bytes are charged before decode.** The consumer charges `ingest_bytes` on the cheapest
  identity it has, the lane tenant or else the [message bus](glossary.md#message-bus) key,
  before it unmarshals the message. A flooding tenant therefore cannot buy decode work from
  the other tenants on its way to being refused. A message with neither a lane nor a key
  carries no identity to charge, so it falls through to the later check
  ([`internal/pipeline/consumer.go:682`](../internal/pipeline/consumer.go)).
- **Record counts are charged after decode,** against the tenant the pipeline has verified.
  The pipeline admits `results_ingested` only after it has checked the record's tenant, so
  the charge lands on the tenant that really owns the record
  ([`consumer.go:591`](../internal/pipeline/consumer.go)). The device, flow and OTLP
  consumers charge their meters the same way
  ([`internal/pipeline/flow.go:349`](../internal/pipeline/flow.go),
  [`device.go:240`](../internal/pipeline/device.go),
  [`otlp.go:179`](../internal/pipeline/otlp.go)).
- **The gate wraps the consumer, not the bus.** It behaves the same under
  [Kafka](glossary.md#kafka), the durable lightweight mode ([NATS](glossary.md#nats) with
  JetStream, its on-disk message store) and the volatile in-process bus
  ([`fairness.go:32`](../internal/fairness/fairness.go)).
- **Shed results and flows are not billed.** The shed return comes before the usage call
  for `results_ingested` and `ingest_bytes`
  ([`consumer.go:591`](../internal/pipeline/consumer.go),
  [`consumer.go:660`](../internal/pipeline/consumer.go)) and for `flow_events`
  ([`flow.go:349`](../internal/pipeline/flow.go),
  [`flow.go:382`](../internal/pipeline/flow.go)). Fairness records the shed separately.
  `device_metrics` and `otlp_series` are bounded here but are not in the billing meter
  list ([`internal/usage/usage.go:38`](../internal/usage/usage.go)).
- **A message with no tenant is not charged.** The gate admits it and leaves it to the
  pipeline to handle
  ([`fairness.go:529`](../internal/fairness/fairness.go)).

`flow_events` and `ndr_flow_events` use the same configured rate but separate buckets. The
second consumer's read of a bus record does not spend the storage consumer's tokens again
([`fairness.go:76`](../internal/fairness/fairness.go),
[`internal/control/openapi.json:18468`](../internal/control/openapi.json)).
`ndr_flow_events` is processing accounting, not a usage meter that is billed.

A bucket that is short of tokens still admits one batch larger than its capacity, as long
as the bucket holds any tokens at all. The balance goes negative and refill pays it back.
No batch size is starved for good, and the long-run rate stays at the limit
([`fairness.go:490`](../internal/fairness/fairness.go),
test `TestBatchLargerThanBurstIsNotStarved`).

### Query guards

Two limits apply to each tenant's queries. `query_concurrency` caps the queries it has in
flight at once. `queries_per_min` caps how many it may start per minute. The bucket for the
minute budget holds one full minute of queries, so a tenant can spend its whole allowance
back to back and then refills at `queries_per_min / 60` per second
([`fairness.go:559`](../internal/fairness/fairness.go)). A query needs one whole token: half
a token of refill does not admit it (test
`TestQueryBudgetRequiresWholeTokenAfterFractionalRefill`).

The guards add a per-tenant dimension on top of the deployment-wide row and timeout guards
([`fairnessapi.go:51`](../internal/control/fairnessapi.go)); the
`PROBECTL_AI_MAX_CONCURRENT` cap is described as a backstop beneath this gate
([configuration](configuration.md)). The guards sit in front of the expensive tenant query surfaces. These include `/v1/ai/ask`
([`internal/control/ai.go:444`](../internal/control/ai.go)), the Grafana-compatible
[Prometheus](glossary.md#prometheus) Query Language (PromQL) proxy ([`prometheus.go:130`](../internal/control/prometheus.go)),
the flow explorer ([`explorer.go:172`](../internal/control/explorer.go)) and the
Model Context Protocol ([MCP](glossary.md#mcp)) tools ([`mcp.go:384`](../internal/control/mcp.go)). The list in the
code is longer than this page can keep current: search for `beginQuery(` and
`fairnessGate.BeginQuery(` under `internal/control` for the full set.

The [Grafana](glossary.md#grafana) data source asks for every panel of a dashboard at once, so
its queries wait up to 20 seconds for a free place. A rejected HTTP request gets `429` with the `rate_limited` code and `Retry-After: 1`. The
message says whether the concurrency cap or the minute budget fired
([`internal/control/fairnessapi.go:53`](../internal/control/fairnessapi.go)). A query that
finishes releases its in-flight slot. A concurrency rejection does not spend budget: the
check runs before the bucket is charged
([`fairness.go:559`](../internal/fairness/fairness.go)).

### Accounting

The gate counts, per tenant and meter, admitted and shed calls and units, and per tenant the
queries allowed, rejected by each guard, and in flight
([`fairness.go:209`](../internal/fairness/fairness.go)). Every shed unit and every rejected
query lands in these counters, so no limit acts silently. The counters live in memory
and start from zero when the process restarts. A tenant with no gate activity for the idle
time-to-live is dropped from memory with its counters, and its
next message builds fresh state with the deployment defaults
([`fairness.go:385`](../internal/fairness/fairness.go); the key and its default are in
[configuration](configuration.md#tenant-fairness-core)).

`GET /v1/fairness` exists so a tenant can check its own accounting without relying on the
provider's word ([`fairnessapi.go:18`](../internal/control/fairnessapi.go)). The provider
console has a Fairness section
([`web/src/i18n/messages.ts:3061`](../web/src/i18n/messages.ts),
[`web/src/test/provider-console.test.tsx:474`](../web/src/test/provider-console.test.tsx)).

The same counters surface three ways: `GET /v1/fairness`, the provider console's fairness
view, and time-series metrics ([Metrics](#metrics)).

## Policies and overrides

A **policy** is the set of bounds in this table. The deployment defaults come from the
`PROBECTL_FAIRNESS_*` keys. Their values and the rules for `0` and negative numbers are in
[Configuration: Tenant fairness](configuration.md#tenant-fairness-core), not here.

| Field | Meaning | Source |
|---|---|---|
| `results_per_sec` | Result messages admitted per second | [`fairness.go:109`](../internal/fairness/fairness.go) |
| `flow_events_per_sec` | Flow records admitted per second | `fairness.go:110` |
| `ingest_bytes_per_sec` | Result payload bytes admitted per second | `fairness.go:111` |
| `device_metrics_per_sec` | Device samples admitted per second | `fairness.go:113` |
| `otlp_series_per_sec` | OTLP series admitted per second | `fairness.go:117` |
| `instant_test_agents_per_sec` | Agents an on-demand test run may use per second | `fairness.go:119` |
| `burst_seconds` | Bucket capacity is the rate times this value | `fairness.go:122` |
| `query_concurrency` | Maximum queries in flight | `fairness.go:125` |
| `queries_per_min` | Per-minute query budget | `fairness.go:126` |
| `weight` | Recorded for operators. Nothing gates on it. | `fairness.go:129` |

### How a tenant's effective policy is resolved

1. The gate starts from the deployment defaults.
2. If the tenant has a stored override, the gate overlays it field by field. A field the
   override leaves unset, or sets to `0`, inherits the deployment default. When merged, an override
   changes only the bounds it names
   ([`fairness.go:133`](../internal/fairness/fairness.go)).
3. A positive value is the only way to change a bound for one tenant. The table rejects
   any stored value that is not positive
   ([`migrations/0031_fairness.sql:26`](../migrations/0031_fairness.sql)), and a field that
   is unset or `0` inherits the default instead of meaning "unlimited". An override
   therefore cannot make one tenant unlimited when the deployment default is a positive
   bound. A positive override on a deployment whose default is `0` does set a bound for
   that tenant ([`fairness.go:133`](../internal/fairness/fairness.go)).

### How the gate reads an override without slowing ingest

The admission path never waits on Postgres. The first time the gate sees a tenant it
enforces the deployment defaults at once, then fetches the stored override on a separate
goroutine and caches it for one minute
([`fairness.go:413`](../internal/fairness/fairness.go),
[`fairness.go:433`](../internal/fairness/fairness.go)). If the store errors, the fetch
installs the deployment defaults, and a slow or down database never stalls ingest.

When a provider changes an override, the handler calls `Invalidate` on the tenant. The next
admission keeps its last known policy and starts an asynchronous fetch, so the
new override applies only after that fetch lands. During that short window the
old policy is still enforced, so a newly tightened limit is not active until
the fetch finishes
([`fairness.go:413`](../internal/fairness/fairness.go),
[`fairness.go:468`](../internal/fairness/fairness.go)). A fetch already in flight when the write lands is
discarded rather than cached as a fresh policy; the previous known limit stays
in force until the next fetch
([`fairness.go:468`](../internal/fairness/fairness.go), test
`TestInvalidationDiscardsPolicyFetchAlreadyInFlight`).

A store outage preserves a fetched tenant override and retries after five
seconds, avoiding a silent widening to deployment defaults. On a tenant's first
request, before any successful policy fetch, the deployment defaults still
apply, even if the store is unavailable. This first-fetch window remains a
separate limit of the asynchronous policy design ([`fairness.go`](../internal/fairness/fairness.go),
test `TestPolicyLifecycle`).

### Where overrides are stored

Overrides live in the `tenant_fairness` table, one row per tenant, keyed by `tenant_id`
([`migrations/0031_fairness.sql:15`](../migrations/0031_fairness.sql)). Migration `0031`
created it with the ingest, query and weight columns. Migration `0053` added the
`device_metrics_per_sec` and `otlp_series_per_sec` override columns
([`migrations/0053_fairness_device_otlp_overrides.sql`](../migrations/0053_fairness_device_otlp_overrides.sql)),
and migration `0301` added `instant_test_agents_per_sec`.
A null column means "inherit the deployment default". The store writes `0` as null
([`store.go`](../internal/fairness/store.go)).

A provider operator with the admin role sets an override with
`PUT /provider/v1/tenants/{id}/fairness`. Send only the bounds you want to change: a
field you leave out keeps its value, and `0` goes back to inheriting the default
([`provider/fairness.go`](../ee/provider/fairness.go)). The handler rejects negative values and refuses the
write when the license is read-only. It commits the row and its
`provider.fairness_set` audit record in one Postgres transaction, then
invalidates the tenant's cached policy. A failed audit rolls the policy back
([`provider/fairness.go`](../ee/provider/fairness.go),
[`internal/fairness/store.go`](../internal/fairness/store.go)).

## Tenant isolation of the budget

No other tenant can spend or see a tenant's budget. The provider plane is the exception on
visibility: a provider operator sees every tenant through `SnapshotAll` and
`GET /provider/v1/fairness`
([`fairness.go:666`](../internal/fairness/fairness.go),
[`ee/provider/fairness.go:36`](../ee/provider/fairness.go)). The evidence, layer by layer:

- **Memory.** The gate keys every bucket, counter and cached policy by tenant ID. A tenant
  always maps to one of 32 shards by a hash of its ID. Tenants share a shard lock, but each
  tenant's maps, buckets and counters are separate entries, so one tenant cannot draw
  down another's tokens. The stripes cut lock contention. They do not give each tenant its
  own lock. The idle sweep runs under the shard lock on an admission and keeps tenants that
  are mid-fetch or have queries in flight
  ([`fairness.go:272`](../internal/fairness/fairness.go),
  [`fairness.go:339`](../internal/fairness/fairness.go),
  [`fairness.go:369`](../internal/fairness/fairness.go),
  [`fairness.go:385`](../internal/fairness/fairness.go)).
- **Where the tenant ID comes from.** On HTTP it comes from the authenticated principal, not
  the request body ([`internal/control/auth.go:634`](../internal/control/auth.go)). On the bus
  the byte charge uses the lane tenant or the bus key, and the record charge uses the tenant
  the pipeline verified. On a pooled lane the pipeline rejects a record whose payload tenant
  disagrees with the bus key
  ([`consumer.go:566`](../internal/pipeline/consumer.go)).
- **Storage.** `tenant_fairness` is protected by [RLS](glossary.md#rls) with `FORCE` and a
  `tenant_isolation` policy on `tenant_id`. The application role may only `SELECT`. Only the
  provider role may write, through its own policy
  ([`migrations/0031_fairness.sql:38`](../migrations/0031_fairness.sql)). The gate reads
  every tenant's override through the provider role, always with `WHERE tenant_id = $1`
  ([`store.go:49`](../internal/fairness/store.go)). The table is on the silo deny list, so it
  is never copied into a tenant's own schema
  ([`internal/tenancy/tables.go:27`](../internal/tenancy/tables.go)).
- **The self-view.** `GET /v1/fairness` snapshots only the caller's own tenant
  ([`fairnessapi.go:32`](../internal/control/fairnessapi.go)).
- **Metrics.** Every series carries the `tenant_id` label and is written through the
  tenant-fenced time-series writer, which refuses an erasing or erased tenant
  ([`metrics.go:34`](../internal/fairness/metrics.go), fence comment
  [`metrics.go:23`](../internal/fairness/metrics.go), `WritePerTenant` at
  [`metrics.go:53`](../internal/fairness/metrics.go) and
  [`internal/store/tsdb/write_fence.go:85`](../internal/store/tsdb/write_fence.go)).

Tests prove the memory and storage layers. `TestBackpressureIsolation` shows tenant A shed at
its own bound while tenant B, arriving in the same instants through the same gate, is
admitted in full. `TestPolicyStorePG` (integration lane) reads `tenant_fairness` as tenant B
and sees none of tenant A's rows
([`internal/fairness/integration_test.go:56`](../internal/fairness/integration_test.go)).

## Fairness does not penalize a tenant within budget

A tenant at or under its sustained rate is not rejected by the rate limits while the policy
store is reachable. It can still hit `query_concurrency`, which caps queries in flight. The limits cap the rate, not the
lifetime volume, and there is no penalty box. An over-budget tenant recovers at its configured
rate as the bucket refills. Tests assert both:

- `TestQueryCostGuard` runs a tenant at exactly its budget rate for 300 simulated seconds and
  requires zero rejections, then shows a rejected tenant admitted again after the clock moves.
- `TestBackpressureIsolation` shows tenant A recovering its full rate one second after a burst.

## A worked example

The scenario: tenant `tnA` has an override of 100 results per second with a one-second burst.
It sends 1,000 results in one instant. Tenant `tnB` has no override and sends 50 results in the
same instants. The test builds its gate with an empty default policy, so `tnB` is unbounded
in the test. The shipped defaults are not zero
([`fairness_test.go:74`](../internal/fairness/fairness_test.go),
[`fairness.go:96`](../internal/fairness/fairness.go)), so the test proves isolation between
tenants, not the default limits. The test `TestBackpressureIsolation` runs exactly this against the real gate
with a fake clock. Run it at this commit:

```sh
go test -count=1 -v -run 'TestBackpressureIsolation|TestQueryCostGuard|TestBatchLargerThanBurstIsNotStarved|TestDeviceAndOTLPOverridesGateServedMeters' ./internal/fairness/
```

Real output:

```text
=== RUN   TestBackpressureIsolation
--- PASS: TestBackpressureIsolation (0.01s)
=== RUN   TestQueryCostGuard
--- PASS: TestQueryCostGuard (0.01s)
=== RUN   TestBatchLargerThanBurstIsNotStarved
--- PASS: TestBatchLargerThanBurstIsNotStarved (0.01s)
=== RUN   TestDeviceAndOTLPOverridesGateServedMeters
--- PASS: TestDeviceAndOTLPOverridesGateServedMeters (0.01s)
PASS
ok  	github.com/ctlplne/probectl/internal/fairness	0.374s
```

Each passing test checks one claim above:

| Test | What a pass proves |
|---|---|
| `TestBackpressureIsolation` | Tenant A admits at most 101 of 1,000 and the rest are shed and counted. Tenant B admits all 50. A recovers about 100 units a second later. |
| `TestQueryCostGuard` | The third in-flight query is rejected while another tenant queries freely. A tenant at its sustained budget is never rejected. |
| `TestBatchLargerThanBurstIsNotStarved` | A batch larger than the burst admits once, then the deficit must refill. |
| `TestDeviceAndOTLPOverridesGateServedMeters` | A per-tenant device-metric and OTLP override sheds the over-rate unit and counts it. |

A tenant checks its own budget with the command-line interface (CLI). The command prints the real usage line:

```sh
go run ./cmd/probectl fairness status -h
```

```text
usage: GET /v1/fairness [--query k=v] [--body JSON | --body-file <0600-file|->]
```

## Surfaces

| Surface | Edition | Who | What it returns or does |
|---|---|---|---|
| `GET /v1/fairness`, CLI `probectl fairness status` | Core | A caller with `fairness.read` | The caller's effective policy, ingest counters per meter and query counters |
| `GET /provider/v1/fairness`, CLI `probectl provider fairness` | Provider plane | Provider operator | `items`: live accounting and effective policy for every tenant the gate has seen. `overrides`: every stored override row. |
| `PUT /provider/v1/tenants/{id}/fairness`, CLI `probectl provider set-fairness` | Provider plane | Provider operator, admin role | Replaces one tenant's override row. Applies once the tenant's next policy fetch lands (see [How the gate reads an override](#how-the-gate-reads-an-override-without-slowing-ingest)). |

Sources: [`internal/control/v1.go:195`](../internal/control/v1.go),
[`internal/cli/surfaces.go:416`](../internal/cli/surfaces.go),
[`internal/cli/surfaces.go:605`](../internal/cli/surfaces.go),
[`ee/provider/fairness.go:31`](../ee/provider/fairness.go), the
[core API spec](../internal/control/openapi.json) and the
[provider API spec](../ee/provider/openapi.json). The `provider` subcommand names are in
`internal/cli/surfaces.go`; run `go run ./cmd/probectl provider -h` for the live list.

`fairness.read` reaches the admin role two ways: migration 0031 seeds the default tenant's
admin role ([`migrations/0031_fairness.sql:57`](../migrations/0031_fairness.sql)), and the
role seeding for every other tenant gives its admin every permission except the
separation-of-duty keys ([`internal/store/rbac.go:466`](../internal/store/rbac.go)). The viewer and editor
system roles are excluded from it
([`internal/store/rbac.go:501`](../internal/store/rbac.go)).

### The `{"enforcing": false}` state

When the control plane runs with no gate wired, `GET /v1/fairness` returns a JSON body with
`enforcing` set to `false` and the query guards let everything through
([`fairnessapi.go:32`](../internal/control/fairnessapi.go),
[`fairnessapi.go:55`](../internal/control/fairnessapi.go)). A normal `serve` start wires the gate
([`cmd/probectl-control/serve_runtime.go:527`](../cmd/probectl-control/serve_runtime.go)), so a
production tenant sees `"enforcing": true` with `policy`, `ingest` and `queries`.

## Metrics

The control plane writes fairness series to the time-series database ([TSDB](glossary.md#tsdb)) every 30 seconds
([`serve_runtime.go:464`](../cmd/probectl-control/serve_runtime.go),
[`metrics.go:57`](../internal/fairness/metrics.go)). The values are cumulative since the process
started.

| Series | Labels | Meaning |
|---|---|---|
| `probectl_fairness_admitted_units_total` | `tenant_id`, `meter` | Units admitted |
| `probectl_fairness_shed_units_total` | `tenant_id`, `meter` | Units shed |
| `probectl_fairness_queries_allowed_total` | `tenant_id` | Queries admitted |
| `probectl_fairness_queries_rejected_total` | `tenant_id` | Queries rejected by either guard, summed |
| `probectl_fairness_queries_in_flight` | `tenant_id` | Queries running now |

Source: [`internal/fairness/metrics.go:41`](../internal/fairness/metrics.go), test
`TestWriteSeries`.

## Failure modes

| Situation | What happens | Evidence |
|---|---|---|
| Policy store is slow or down | Admission is not delayed. Deployment defaults apply, including over a stricter stored override. | [`fairness.go:433`](../internal/fairness/fairness.go) |
| Tenant exceeds its ingest rate | Excess units are shed and counted. Results and flows are not billed (see above). | [`consumer.go:591`](../internal/pipeline/consumer.go) |
| Tenant exceeds its in-flight query cap or minute budget | HTTP 429, `Retry-After: 1`, counter incremented | [`fairnessapi.go:53`](../internal/control/fairnessapi.go) |
| A batch is larger than the burst | Admitted once while tokens remain, then the deficit must refill | [`fairness.go:490`](../internal/fairness/fairness.go) |
| A tenant goes idle for the idle time-to-live | Its in-memory state and counters are dropped and rebuilt on the next message | [`fairness.go:285`](../internal/fairness/fairness.go) |
| Control-plane process restarts | Counters and buckets start empty | [`metrics.go:17`](../internal/fairness/metrics.go) |
| Several control-plane processes run | Each keeps its own buckets and counters | [`fairness.go:297`](../internal/fairness/fairness.go) |
| A provider write while the license is read-only | The write is refused | [`ee/provider/fairness.go:57`](../ee/provider/fairness.go) |
| A bound is set to a negative number in a stored override | The handler rejects the request | [`ee/provider/fairness.go:69`](../ee/provider/fairness.go) |

## Where the code lives

| Piece | Path |
|---|---|
| Gate, buckets, policy merge, query guards | [`internal/fairness/fairness.go`](../internal/fairness/fairness.go) |
| Postgres override store | [`internal/fairness/store.go`](../internal/fairness/store.go) |
| Metric writer | [`internal/fairness/metrics.go`](../internal/fairness/metrics.go) |
| Gate construction | [`cmd/probectl-control/fairness_gate.go`](../cmd/probectl-control/fairness_gate.go) |
| Self-view handler and HTTP query guard | [`internal/control/fairnessapi.go`](../internal/control/fairnessapi.go) |
| Ingest callers | [`internal/pipeline/`](../internal/pipeline/) (`consumer.go`, `flow.go`, `device.go`, `otlp.go`) |
| Provider view and tuning (commercial) | [`ee/provider/fairness.go`](../ee/provider/fairness.go) |

## Relationship to neighbors

- **Metering and quotas** answer different questions. Metering counts what a tenant used.
  Quotas gate the creation of resources such as agents and tests, and never drop telemetry.
  Fairness bounds the rate on the shared pipeline. See [Metering](metering.md).
- **Siloed mode** is the hard-isolation answer, with separate schemas or databases per tenant.
  Fairness is what keeps pooled mode safe. See [Isolation models](isolation.md).
- **The load gate** reuses the noisy-neighbor idea: its test checks that a heavy tenant does not
  breach a modest tenant's latency. See [Scale gate](scale-gate.md).
