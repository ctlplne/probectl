# Capacity model

> - **Kind:** Reference
> - **What it is:** The planning worksheet for sizing a probectl deployment: the per-tier budgets for [tenants](glossary.md#tenant), agents and events, the bytes to reserve per stored row, the memory the series limiter can use, the disk that retention consumes, and the signals that say "add capacity".
> - **Why it exists:** Operators must buy disks, brokers and database nodes before the data arrives. This page turns your tenant count, agent count, event rate and retention window into a first estimate, and it says which numbers the repository proves and which are estimates only.
> - **Use it when:** You are sizing a new deployment, reserving disk for a retention window, setting scale-out [alerts](glossary.md#alert), or deciding whether to split a shard.
> - **Read before:** [Data plane: sizing and day-2 operation](ops/data-plane.md), for the starter stack that each tier maps to.
> - **Read after:** [The L/XL/XXL scale gate](scale-gate.md), for how the tier shapes are tested and which receipts are recorded, and [Operating cost](operating-cost.md), to turn these sizes into money.

## What this page is, and is not

This page has no engine. No code reads it and no command computes it. It is a
worksheet: tables, constants and formulas you apply by hand. Where the
repository can prove a number, the page names the file. Where it cannot, the
number is marked *(unverified)*: it is a planning estimate that the repository
does not measure.

**A sizing tier is not a license tier.** The letters S, M, L, XL and XXL on
this page name the load shapes that the performance harness drives; the shapes and their floors are in
[The scale gate](scale-gate.md#the-load-shapes-and-the-numeric-slos). The license tiers are
`core`, `enterprise` and `msp`
([`internal/license/license.go`](../internal/license/license.go)).
The feature table in that file lists features only. It holds no tenant, agent or
event limit, so a license never caps a sizing tier. See [Editions](editions.md)
for the license tiers.

Think of a water tank. Agents and collectors are faucets. The
[message bus](glossary.md#message-bus) ([Kafka](glossary.md#kafka) by default)
is the pipe. The stores ([ClickHouse](glossary.md#clickhouse),
[Postgres](glossary.md#postgres) and the time-series database, or [TSDB](glossary.md#tsdb)) are
tanks. Retention is the drain. If the faucets add water faster than the pipe or
the drain can move it, the tank rises. Scale-out keeps the level under the line.

## Capacity by tier

Each row is one **sizing tier**. "Agents" means tenant-bound enrolled agents or
collectors. "CI" means continuous integration, the automated build that runs on every change. "p95" is the 95th-percentile latency: 95 of every 100 requests finish at or under it. "CPU" is the central processing unit. The event budget in the table is meant to cover the high-volume planes, flow and [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) host telemetry *(unverified: the repository defines no event budget)*.

| Tier | Max tenants at [SLO](glossary.md#slo) (service-level objective) | Max hosts / agents at SLO | Result ingest floor | All-plane event budget | Full-stack receipt state |
| --- | ---: | ---: | ---: | ---: | --- |
| S | 1 | 25 | 1,500 results/s | 2,000 events/s *(unverified)* | CI/dev smoke only; not a platform promise |
| M | 8 | 320 | 3,000 results/s | 20,000 events/s *(unverified)* | Nightly M guard at 5% scale, in-process and against real Kafka, [Prometheus](glossary.md#prometheus) and ClickHouse; not an L/XL/XXL promise |
| L | 32 | 3,200 | 10,000 results/s | 200,000 events/s *(unverified)* | Pending `make scale-fullstack TIER=L` receipt |
| XL | 64 | 19,200 | 25,000 results/s | 1,000,000 events/s *(unverified)* | Pending `make scale-fullstack TIER=XL` receipt |
| XXL | 100 | 100,000 | 100,000 results/s | 5,000,000 events/s *(unverified)* | Pending `make scale-fullstack TIER=XXL` receipt |

Do not sell or capacity-plan L/XL/XXL from the provisional numbers alone. The
`scale-fullstack` receipt is the proof that the real Kafka, Prometheus and
ClickHouse path held the target percentiles on reference hardware. Until those
rows are committed in [`scale-gate.md`](scale-gate.md), treat the table as a
sizing target, not a guarantee.

### Where each column comes from

| Column | What the repository establishes | Evidence |
| --- | --- | --- |
| Max tenants | The profile for each tier drives this many tenants: 1, 8, 32, 64 and 100. | [`scale.go`](../internal/perf/scale.go) lines 100, 109, 118, 127 and 136 |
| Max agents | Tenants times agents per tenant: 1 x 25, 8 x 40, 32 x 100, 64 x 300 and 100 x 1,000. | the same lines; asserted by [`capacity_test.go`](capacity_test.go) |
| Result ingest floor | The minimum end-to-end results per second the gate arms at full scale. These are engineering estimates, not measured results. | [`scale.go`](../internal/perf/scale.go) lines 103, 112, 121, 130 and 139; [Scale gate: load shapes and SLOs](scale-gate.md#the-load-shapes-and-the-numeric-slos) |
| All-plane event budget | **Not established.** No harness, test or recorded run in the repository measures an all-plane event rate. The one event-rate floor in the repository is per agent, not per tier: the eBPF agent's userspace pipeline must sustain 20,000 events/s ([`bench_test.go`](../internal/ebpf/bench_test.go) lines 62-64; see [`agent-overhead.md`](agent-overhead.md)). The nearest evidence is that the flow-plane test sends four times the tier's result count as flow records ([`flowplane.go`](../internal/perf/flowplane.go) `flowRecordsPerResult`). That is a test volume, not a budget. The data-plane page carries the same event numbers ([Sizing by tier](ops/data-plane.md#sizing-by-tier)). | read |
| Full-stack receipt state | The L, XL and XXL receipt rows in the scale-gate page are all `_pending_`. | [Scale gate: receipts](scale-gate.md#receipts) |

Three things follow.

- The first three numeric columns come from the load shapes the harness drives,
  and the recorded runs are all at CI scale (5%). The M tier runs at 5% scale
  in CI ([`scale_test.go`](../internal/perf/scale_test.go) line 24) and nightly
  in-process (`make scale-gate-m`, [`nightly.yml`](../.github/workflows/nightly.yml)
  line 164). The same nightly job then runs the M-tier full-stack gates against
  real Kafka, Prometheus and ClickHouse (`nightly.yml` lines 165-184). It does
  not set `PROBECTL_SCALE=1`, so those gates also run at the 5% CI scale
  ([`fullstack_integration_test.go`](../internal/perf/fullstack_integration_test.go)
  lines 24-31). CI-scale numbers prove the gate's mechanics, not platform
  capability.
- The event budget is a planning estimate. Treat it as a starting point and
  replace it with your own measured event rate.
- The data-plane page keys its starter stacks to the same tier letters, but its
  agent column reads "up to 250", "up to 2.5k" and "10k+" for M, L and XL
  ([Sizing by tier](ops/data-plane.md#sizing-by-tier)). The table above is the
  one tied to the gate profiles.

For the percentile ceilings, the noisy-neighbor scenario and the receipt tables,
read [`scale-gate.md`](scale-gate.md). For illustrative smoke numbers, read
[`perf-baseline.md`](perf-baseline.md). For configuration keys, read
[`configuration.md`](configuration.md).

### What the Helm profiles request

The control-plane chart ships three reference value files. Their names are
`small`, `medium` and `large`. The repository does not map these names to the
tiers S to XXL, so do not read them as the same scale.

| Profile | Replicas | CPU and memory requests (per replica) | Evidence |
| --- | ---: | --- | --- |
| `values-small.yaml` | 1 | 100m CPU, 128Mi | [`values-small.yaml`](../deploy/helm/probectl/values-small.yaml) |
| `values-medium.yaml` | 3 | 500m CPU, 512Mi | [`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml) |
| `values-large.yaml` | 4 to 12 by autoscaling, at 65% target CPU | 1 CPU, 1Gi | [`values-large.yaml`](../deploy/helm/probectl/values-large.yaml) |

These are control-plane pod requests only. The data stores are sized on the
[data-plane page](ops/data-plane.md). The large profile sets a 65% target for
the horizontal pod autoscaler (HPA), which adds or removes replicas by CPU use.
The base chart's default HPA target is 70%, and the HPA is off by default
([`values.yaml`](../deploy/helm/probectl/values.yaml) lines 456-460).
The control-plane row in [Scale-Out Triggers](#scale-out-triggers) uses the
chart's 70% default as its CPU figure.

## Planning constants

These constants are bytes to reserve before you buy disks. They are not wire
schema limits. The repository does not measure them: no test or recorded run
reports stored bytes per row. Treat each as a conservative estimate *(unverified)*
and re-measure from your own retained data after the stack has run for a week.

| Stored class | Planning bytes per stored row | Verified? | Primary store | Notes |
| --- | ---: | --- | --- | --- |
| Synthetic result | 1,536 B/result | No: estimate | TSDB plus result views | One result produces three TSDB series in the perf harness: success, duration and one custom metric ([`ingest.go`](../internal/perf/ingest.go) line 29; verified). |
| Flow/eBPF record | 512 B/row | No: estimate | ClickHouse | Covers tenant, endpoints, counters, protocol, interface, sampling and enrichment headroom. |
| Control/event row | 2,048 B/event | No: estimate | Postgres or ClickHouse | Incidents, topology, change, threat and cost events with bounded JSON context. |
| Audit row | 4,096 B/event | No: estimate | Postgres plus a write-once-read-many ([WORM](glossary.md#worm)) export | Hash-chain fields, actor, action, target, JSON data, indexes and export headroom. |

If a tenant emits unusually wide labels, many custom metrics or long event
metadata, multiply the relevant constant by 2 until you have a measured
compression report. The factor of 2 is also an estimate *(unverified)*.

## Cardinality Memory Worksheet

**Cardinality** is the number of distinct metric series. The limiter is an
in-memory list of active series identities. It stops one agent or one tenant
from minting unlimited new series. A new identity past a cap is dropped and
counted. Known identities keep flowing
([`cardinality.go`](../internal/pipeline/cardinality.go) lines 22-27).

The limiter is per control-plane replica. A replica is one running copy of the
[control plane](glossary.md#control-plane). The code deliberately shares no counter across replicas, so the
ingest hot path takes no cross-replica dependency. The documented trade-off is
that the worst case is replicas x cap ([`cardinality.go`](../internal/pipeline/cardinality.go)
lines 38-40).

The defaults are code constants in the same file (lines 33, 34 and 41). Both caps can be overridden by configuration; the keys and
their defaults live in [`configuration.md`](configuration.md) (search for
`PROBECTL_INGEST_MAX_SERIES_PER_AGENT` and
`PROBECTL_INGEST_MAX_SERIES_PER_TENANT`).

| Constant | Planning value | Meaning |
| --- | ---: | --- |
| `DefaultMaxSeriesPerAgent` | 16,384 active series | Default per-agent admission on one replica. Size the configured value for the complete intended interface, component and channel population. |
| `DefaultMaxSeriesPerTenant` | 50,000 active series per replica | One tenant cannot create more active identities than this on one replica. |
| `DefaultSeriesIdleTTL` | 1h | An identity not seen for this long is swept out and frees its slot. |

Evidence: [`cardinality.go`](../internal/pipeline/cardinality.go) lines 33, 34
and 41 (read; asserted by [`capacity_test.go`](capacity_test.go)).

Use this worksheet for control-plane heap, not for disk retention:

```text
worst_case_active_series = replicas x active_tenants x per_tenant_cap
memory_budget = worst_case_active_series x bytes_per_identity
```

Plan with 512 B/identity until a heap profile says otherwise. That figure is an
estimate *(unverified)*: the repository records no heap profile of the limiter.
It is separate from the 1,536 B/result retention row, because this memory sits
in every control-plane process before data reaches the TSDB.

| Replicas | Active tenants | Per-tenant cap | Worst-case active series | Memory at 512 B/identity |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 8 | 50,000 | 400,000 | 195 MiB |
| 3 | 32 | 50,000 | 4,800,000 | 2.3 GiB |
| 6 | 64 | 50,000 | 19,200,000 | 9.2 GiB |
| 10 | 100 | 50,000 | 50,000,000 | 23.8 GiB |

The arithmetic is exact. For the first row, 1 x 8 x 50,000 = 400,000 series, and
400,000 x 512 B = 204,800,000 B, which is 195.3 MiB. The tenant counts are the
M, L, XL and XXL tenant counts from the tier table. The replica counts are
illustrative.

Keep cardinality-index memory below 10% of control-plane resident set size
(RSS, the physical memory the process holds) in steady state. Scale when cardinality-index memory exceeds 10% of control-plane RSS for 15 minutes or two load waves; page when it exceeds 20%, when drops rise for quiet tenants, or when
RSS keeps climbing after the idle [TTL](glossary.md#ttl) sweep window. These thresholds are
planning rules *(unverified)*: no shipped alert rule or metric in the
repository encodes them. Adding replicas raises the replicas x cap worst case.
So split high-cardinality tenants, move noisy tenants to a silo, lower
per-tenant caps, or shorten the idle TTL. Shorten the TTL only after you check
that normal churn will not be counted as abuse.

## Retention growth

Use this formula for each stored class:

```text
GiB = rows_per_second * 86,400 * retention_days * bytes_per_row * replicas / 1,073,741,824
```

The constant 86,400 is the seconds in a day. The constant 1,073,741,824 is
bytes in a gibibyte (GiB, 2^30 bytes). With one replica:

| Input rate | Stored class | 1 day | 30 days | 90 days |
| ---: | --- | ---: | ---: | ---: |
| 1,000 rows/s | Synthetic result at 1,536 B | 123.6 GiB | 3.6 TiB | 10.9 TiB |
| 1,000 rows/s | Flow/eBPF at 512 B | 41.2 GiB | 1.2 TiB | 3.6 TiB |
| 100 rows/s | Control/event at 2,048 B | 16.5 GiB | 494.4 GiB | 1.4 TiB |
| 10 rows/s | Audit at 4,096 B | 3.3 GiB | 98.9 GiB | 296.6 GiB |

The input rates are example rates, not tier budgets. The values follow from the
formula and the planning constants above (recomputed for this page).
For replicated stores, multiply by the replica count. For object-store or backup
copies, add each copy separately. Retention is the strongest cost lever: cutting
flow retention from 90 days to 30 days cuts the high-volume ClickHouse
footprint by two thirds.

### Worked example: an 8-tenant, 320-agent deployment

The running example sizes a deployment at tier M. Every input comes from a cited
row above.

1. **Tenants and agents.** The M row gives 8 tenants and 320 agents. That is
   8 x 40 ([`scale.go`](../internal/perf/scale.go) line 109).
2. **Worst-case ingest.** The gate's result floor is 3,000 results/s. If ingest
   ran at that floor all day, one day holds 3,000 x 86,400 = 259,200,000
   results.
3. **Disk for 30 days, one replica.** The synthetic result constant is
   1,536 B. So 259,200,000 x 30 x 1,536 B = 11,943,936,000,000 B. Divide by
   1,073,741,824 to get 11,123.7 GiB, or about 10.9 TiB.
4. **Limiter memory, one replica.** The worksheet gives 195 MiB for 8 tenants at
   the 50,000 cap.

Step 3 is a ceiling, not a forecast. The floor is the lowest rate the gate
demands, and your real rate may differ. Re-run steps 2 and 3 with your measured
results per second.

## Scale-Out Triggers

Scale when a trigger is sustained for 15 minutes or appears in two consecutive
load waves. A single spike is a page candidate, not an immediate reshard. The
15-minute window and the two-wave rule are planning rules *(unverified)*: the
repository does not encode them as alerts.

The table marks which thresholds the repository does define.

| Plane | Trigger | Add capacity when |
| --- | --- | --- |
| Kafka | Producer p95 or consumer lag | Publish p95 exceeds the tier ceiling, lag rises for two waves, or disk is above 70% *(70% is unverified)*. Add partitions or brokers before increasing buffers. The tier ceilings are in [Scale gate: load shapes and SLOs](scale-gate.md#the-load-shapes-and-the-numeric-slos). |
| ClickHouse flow/eBPF | Part pressure or query tail | `active_parts` grows wave over wave, insert p95 or flow query p95 exceeds 2s, or disk is above 70% *(unverified)*. Add shards before raising retention. The 2s ceilings are set in [`fullstack_flow.go`](../internal/perf/fullstack_flow.go) lines 35-36. |
| TSDB | Remote-write or query tail | Remote-write rejects rise, query p95 exceeds the hot-path target, or cardinality-index memory exceeds 10% of control-plane RSS *(unverified)*. Add storage and select shards, and check the cardinality worksheet before adding replicas. |
| Postgres | Row-filter ([RLS](glossary.md#rls)) query tail | Pooled tenant query p95 exceeds 250ms in `perf-smoke` (ceiling set in [`baseline.go`](../internal/perf/baseline.go) line 37), lock waits rise, or CPU stays above 70% *(unverified)*. Check query plans and writer capacity first. |
| Control plane | CPU, RSS, goroutines | CPU stays above 70% (the chart's default HPA target, [`values.yaml`](../deploy/helm/probectl/values.yaml) line 460), RSS climbs like a staircase during a soak, or goroutines and open file descriptors do not return to baseline. Add stateless replicas and check backpressure first. |

Postgres here is the pooled mode, where every tenant shares tables and the
database's per-tenant row filter ([RLS](glossary.md#rls)) scopes each query.

The rule of thumb: if queues grow, scale the slow consumer. If disks grow,
shorten retention or add storage. If tenant query tails grow, add shards or
isolate the noisy tenant.

## Shard-Split Rules

Split by tenant before splitting by time. Tenant-first splits keep the outer
security boundary, where tenant scope is checked before [RBAC](glossary.md#rbac-and-abac) (role-based access control), and keep deletion and export math simple.

| Store | Split key | Rule |
| --- | --- | --- |
| Kafka | Tenant bucket and topic namespace | Keep enough partitions that large tenants do not serialize onto one partition. For L, XL and XXL, pre-create tenant-bucketed topics and keep replication factor 3 with `min.insync.replicas=2`. The data-plane page recommends the same setting ([Kafka partitions](ops/data-plane.md#kafka-partitions)), where it is marked as a recommendation the repository does not test. |
| ClickHouse pooled | `tenant_id`, then month or day partition | Move the largest tenants to their own shard or database when one tenant accounts for more than 25% of write volume or query cost *(25% is unverified)*. Keep `tenant_id` leading the order key. |
| ClickHouse siloed or hybrid | Tenant database or data-plane residency | Assign regulated or noisy tenants to their own database or cluster. Their circuit breaker and row policies stay independent from the pooled plane. |
| TSDB | Tenant label and series hash | Put high-cardinality tenants into their own tenant-label shard before raising global series limits. Do not add replicas blindly: replicas multiply the limiter worst case. |
| Postgres | Pooled table, then tenant silo | Stay on the pooled tables until the p95 and lock triggers hold under realistic load. Move large tenants to a siloed schema or instance only through the tenant residency planner. |
| Object store | Tenant prefix or bucket | Use per-tenant prefixes by default. Use per-tenant buckets when legal hold, [BYOK](glossary.md#byok) (bring your own key) or deletion evidence needs a physical boundary. |

Every split keeps the same rule: tenant scope first, then RBAC. A shard split that makes cross-tenant reads
easier is not a capacity fix; it is a security regression. For the isolation
rules themselves, read [`isolation.md`](isolation.md).

## Receipt discipline

Capacity rows become verified only when the emitted `RESULT ROW` lines are
copied into [`scale-gate.md`](scale-gate.md). Each target runs three steps: the
in-process scale gate, the full-stack result gate through real Kafka and
Prometheus, and the full-stack flow gate through real Kafka and ClickHouse
([`Makefile`](../Makefile) lines 395-413). It needs reference hardware, so
it is not run in CI.

```sh
make scale-fullstack TIER=L
make scale-fullstack TIER=XL
make scale-fullstack TIER=XXL
```

Until those rows exist, use this page to size an initial deployment, reserve
disk and set alerts, but keep public claims tied to the current receipt state.

## Failure modes

| Mistake | What happens | What to do |
| --- | --- | --- |
| Plan L, XL or XXL from the table alone | You size to a target that no recorded run has met. | Treat the numbers as targets. Wait for, or produce, a `scale-fullstack` receipt. |
| Read CI or smoke numbers as capacity | The 5% CI run does not arm the absolute floors. | Quote only recorded full-scale rows ([Scale gate: receipts](scale-gate.md#receipts)). |
| Add control-plane replicas to fix cardinality | Each replica holds its own limiter, so the worst case grows. | Lower per-tenant caps, split the tenant, or silo it first. |
| Use the 512 B/row flow constant for wide records | Disk runs out early. | Measure after a week and multiply by 2 in the meantime. |
