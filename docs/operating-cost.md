# Operating cost model

> - **Kind:** Reference
> - **What it is:** A planning worksheet with formulas that turn the sizes in the [capacity model](capacity.md) into a monthly bill for running probectl: compute, storage, query load and optional remote-model calls. It has no engine, and it holds no prices.
> - **Why it exists:** Operators and [MSP](glossary.md#msp) (managed service provider) hosts must budget before data arrives. Cloud prices, discounts and hardware leases differ by site, so the page gives the arithmetic and you supply your own rates.
> - **Use it when:** You are budgeting a new deployment, pricing a retention change, or deciding whether to add query capacity or turn on a remote AI model.
> - **Read before:** [Capacity model](capacity.md), the one home of the sizing-tier table, the bytes to reserve per row and the retention-growth formula.
> - **Read after:** [Offline self-hosted TCO calculator](pricing/tco-calculator.md), the executable version that adds labor, support and migration, and [Scale gate](scale-gate.md), for which tier rows have a recorded run.

This page is the cost of running probectl itself. It is not the [tenant](glossary.md#tenant)
[FinOps](glossary.md#finops) feature in [`finops.md`](finops.md), which prices a
customer's network egress.

## How this page relates to the TCO calculator

Two pages answer "what does it cost me to run this?". They split the work.

| Page | Owns | Form |
| --- | --- | --- |
| This page | The by-hand formulas for the cost lines (compute, storage, retention, query load and remote model calls), and where each input comes from in the repository | Formulas you apply with your own rates |
| [TCO calculator](pricing/tco-calculator.md) | The runnable worksheet: a versioned JSON input, 10, 100 and 1,000 tenant scenarios, lean, baseline and high sensitivity cases, operator labor, support, migration and plan caps, with provenance on every input and an `UNKNOWN` total where an input is unknown ([License-fee inputs are unknown on purpose](pricing/tco-calculator.md#license-fee-inputs-are-unknown-on-purpose), [Sensitivity and honest unknowns](pricing/tco-calculator.md#sensitivity-and-honest-unknowns)) | A command, `go run ./ee/cmd/probectl-tco` |

Use this page to understand and check one cost line. Use the calculator for a
full total. The calculator's formulas are close to the ones here but not
identical: it works in decimal terabytes, applies sampling and compression
factors, and adds labor ([Formula map](pricing/tco-calculator.md#formula-map)). So a number from this page and a number from the calculator will not
match to the dollar.

This repository publishes no price list or pricing model for probectl itself
([Plan boundary](pricing.md#plan-boundary)). The page has no license fee line. Every
rate below is a symbol that you replace with your own.

## How the worksheet works

Think of a utility bill. You read the meter (how much compute, disk and query
work the deployment uses), then multiply by your rate (what your provider
charges per unit). The repository can tell you the meter reading. It cannot tell
you your rate.

Every input to a formula is one of two kinds:

- **A repository fact.** It carries a link: a [Helm](glossary.md#helm) resource request, a
  retention default in [`configuration.md`](configuration.md), or a figure from
  [`capacity.md`](capacity.md).
- **A symbol you fill in.** Prices are always symbols.

### The prices you supply

| Symbol | Unit | Fill in with |
| --- | --- | --- |
| `vcpu_month` | currency per virtual CPU (vCPU) per month | your node's amortized CPU price |
| `ram_gib_month` | currency per gibibyte (GiB, 2^30 bytes) of memory per month | your node's memory price |
| `storage_gib_month` | currency per GiB per month | your hot block-storage price, for example NVMe (Non-Volatile Memory Express) disks |
| `object_gib_month` | currency per GiB per month | your backup or object-lock (write-once-read-many, [WORM](glossary.md#worm)) storage price |
| `input_price` | currency per 1,000,000 input tokens | your model provider's input rate |
| `output_price` | currency per 1,000,000 output tokens | your model provider's output rate |

### The formulas

```text
compute_month = vcpu * vcpu_month + ram_gib * ram_gib_month
hot_storage_month = retained_hot_gib * storage_gib_month * replicas
object_storage_month = retained_object_gib * object_gib_month * replicas
monthly_infra = compute_month + hot_storage_month + object_storage_month
host_month = monthly_infra / monitored_hosts
retention_day_delta = rows_per_second * 86,400 * bytes_per_row * replicas * storage_gib_month / 1,073,741,824
query_vcpu = query_per_second * cpu_seconds_per_query / target_cpu_utilization
rca_remote_usd = calls * ((input_tokens / 1,000,000) * input_price + (output_tokens / 1,000,000) * output_price)
```

Here `86,400` is the seconds in a day and `1,073,741,824` is the bytes in a
GiB. `replicas` is the number of stored copies. `monitored_hosts` is the agent
count from the capacity table. `rca_remote_usd` is named for US dollars, but
`input_price` and `output_price` can be in any currency, so long as you stay in
one.

## Compute and tier inputs

[`capacity.md`](capacity.md) is the one home of the sizing-tier table: tenants,
agents, ingest floors, event budgets and the Helm profiles. This page does not
copy it. It needs one column from it as the divisor in `host_month`, plus the
receipt state, because a cost figure is only as strong as the run behind its
tier.

| Tier | Monitored hosts | Receipt state, from [`capacity.md`](capacity.md) |
| --- | ---: | --- |
| S | 25 | CI/dev smoke only |
| M | 320 | Nightly M guard at 5% scale |
| L | 3,200 | Pending `make scale-fullstack TIER=L` receipt |
| XL | 19,200 | Pending `make scale-fullstack TIER=XL` receipt |
| XXL | 100,000 | Pending `make scale-fullstack TIER=XXL` receipt |

Do not treat an L, XL or XXL cost as a verified throughput cost until the
matching `scale-fullstack` result rows are recorded in
[`scale-gate.md`](scale-gate.md). The worksheet is tied to those rows so the
cost claim moves with the performance claim.

### Where `vcpu` and `ram_gib` come from

Add up the requests of every component you run. The repository gives three
sources:

- **Control plane.** The [Helm](glossary.md#helm) chart ships three profiles.
  Per replica, the requests are 100m CPU and 128Mi (`values-small.yaml`), 500m
  CPU and 512Mi (`values-medium.yaml`), and 1 CPU and 1Gi (`values-large.yaml`);
  the replicas are 1, 3, and 4 to 12 by autoscaling
  ([`values-small.yaml`](../deploy/helm/probectl/values-small.yaml) lines 14-19,
  [`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml) lines 33-38,
  [`values-large.yaml`](../deploy/helm/probectl/values-large.yaml) lines 12-26).
  The repository does not map these names to the tiers S to XXL
  ([`capacity.md`](capacity.md) lines 87-91).
- **Data stores.** The node sizes for each tier are on the
  [data-plane page](ops/data-plane.md#sizing-by-tier), which marks them unverified: the
  [ClickHouse](glossary.md#clickhouse) nodes, the
  [Postgres](glossary.md#postgres) host and the time-series database ([TSDB](glossary.md#tsdb)).
- **The bus.** The data-plane page gives broker counts but no broker CPU or
  memory, so the repository cannot size it. Add your own figure.

Requests are not limits. The medium profile, for instance, requests 500m CPU
but limits it to 2 CPU ([`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml)
lines 36-41). Cost the requests, because that is what the scheduler reserves.

### Worked example: compute for a tier M deployment

This example sums the parts of the M row that the repository sizes. It leaves
out the bus and the Postgres replica, whose sizes the data-plane page does not
give.

The two sources do not agree on what "M" means. The 320 monitored hosts come
from [`capacity.md`](capacity.md), which follows the scale-gate profile (8
tenants, 40 agents each). The hardware comes from the data-plane page, which
sizes M for up to 250 agents ([Sizing by tier](ops/data-plane.md#sizing-by-tier)).
The example pairs data-plane hardware with the scale-gate host count, so
`host_month` here is a planning figure, not the cost of a tested 320-host
deployment.

| Component | vCPU | RAM (GiB) | Source |
| --- | ---: | ---: | --- |
| Control plane, 3 replicas at 500m and 512Mi | 3 x 0.5 = 1.5 | 3 x 0.5 = 1.5 | [`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml) lines 33-38 |
| ClickHouse, 3 nodes at 8 vCPU / 32 GiB | 3 x 8 = 24 | 3 x 32 = 96 | [Sizing by tier](ops/data-plane.md#sizing-by-tier) |
| Postgres primary, 4 vCPU / 16 GiB | 4 | 16 | same line |
| TSDB, 1 node at 8 vCPU / 32 GiB | 8 | 32 | same line |
| **Total** | 1.5 + 24 + 4 + 8 = **37.5** | 1.5 + 96 + 16 + 32 = **145.5** | |

Then:

```text
compute_month = 37.5 * vcpu_month + 145.5 * ram_gib_month
```

The ClickHouse nodes also carry 1 TiB of NVMe each, so 3 x 1,024 GiB = 3,072
GiB of provisioned hot disk (same data-plane table):

```text
hot_storage_month = 3,072 * storage_gib_month * replicas
```

If you set `replicas` to 1 here, you cost one copy of the provisioned disk; use
the replica count of your own ClickHouse layout. Then add the two lines to your
object-storage line and divide by 320 hosts to get `host_month`.

## Retention cost

Retention is usually the largest variable cost, because flow and [eBPF](glossary.md#ebpf)
(extended Berkeley Packet Filter) rows dominate volume. The
bytes per stored row are planning estimates that
[`capacity.md`](capacity.md) owns (lines 114-119); the repository does not
measure them. Take them from there, and re-measure from your own data.

Adding one day of retention stores one more day of rows. The extra gibibytes
per day, from the `retention_day_delta` formula without the price, are:

| Rows per second | Stored class | Bytes per row | Arithmetic | Extra GiB per added day |
| ---: | --- | ---: | --- | ---: |
| 1,000 | Synthetic result | 1,536 | 1,000 x 86,400 x 1,536 / 1,073,741,824 | 123.6 |
| 1,000 | Flow/eBPF record | 512 | 1,000 x 86,400 x 512 / 1,073,741,824 | 41.2 |
| 100 | Control/event row | 2,048 | 100 x 86,400 x 2,048 / 1,073,741,824 | 16.5 |
| 10 | Audit row | 4,096 | 10 x 86,400 x 4,096 / 1,073,741,824 | 3.3 |

These match the one-day column of the retention table in
[`capacity.md`](capacity.md) (lines 197-202). The monthly cost of one added day
is the table value times `storage_gib_month` times `replicas`. For the audit row,
add the same GiB times `object_gib_month` for its WORM export copy.

### Worked example: 30 to 90 days of flow

The default raw flow retention is 90 days
(`PROBECTL_FLOW_RETENTION_DAYS`, [`configuration.md`](configuration.md) line
2330) and the eBPF default is 30 days (line 2331). A tenant's own flow retention
can be tighter ([`configuration.md`](configuration.md) line 172). Suppose a
tenant sends 10,000 flow rows per second and you raise its retention from 30 to
90 days.

1. One day at 10,000 rows/s is 10 x 41.2 = 412.0 GiB (the 1,000 rows/s figure
   scaled by 10).
2. Sixty added days is 60 x 412.0 = 24,720 GiB held in steady state.
3. The monthly cost is `24,720 * storage_gib_month * replicas`.

The 41.2 figure is rounded, so the exact product differs in the last digit. The
size of the line is why retention belongs in the tenant governance discussion,
not only in a storage alarm.

### Cost per retained terabyte

For a comparison between deployments, the calculator reports
`infrastructure_per_logical_retained_tb = infrastructure / logical_retained`.
One logical retained terabyte is the compressed, sampled data volume before
replicas. Hot and backup copies are costed separately, so replication cannot
disappear from the denominator
([Formula map](pricing/tco-calculator.md#formula-map)). The
calculator marks ingest volume and compression as engineering assumptions until
the L, XL and XXL receipts replace them
([Sensitivity and honest unknowns](pricing/tco-calculator.md#sensitivity-and-honest-unknowns)).

## Query load cost

Query load becomes money when it forces more CPU or more shards. Measure
`cpu_seconds_per_query` for each route class: take the CPU seconds the process
used and divide by the successful queries in the same window. The repository
holds no measured value for your deployment, so measure your own. Then:

```text
query_vcpu = query_per_second * cpu_seconds_per_query / target_cpu_utilization
query_month = query_vcpu * vcpu_month
```

The starting values below are engineering assumptions. The repository does not
measure them *(unverified: no profile or benchmark in the repo)*. Replace them
with your own measurement.

| Query class | Starting CPU-seconds per query |
| --- | ---: |
| Simple tenant list or status | 0.002 |
| Flow, topology or capacity query | 0.020 |
| Wide [RCA](glossary.md#rca) (root-cause analysis) evidence gather | 0.200 |

The recorded calculator run used 0.02 for flow and topology (see the last
section).

`target_cpu_utilization` is the fraction of a CPU you are willing to run hot, so
bursts and compaction have room. A starting value from the repository is 0.65,
the autoscaler target in the large profile
([`values-large.yaml`](../deploy/helm/probectl/values-large.yaml) line 26). The
chart's base default is 0.70 ([`values.yaml`](../deploy/helm/probectl/values.yaml)
line 449). With 0.65, the formula becomes
`query_vcpu = query_per_second * cpu_seconds_per_query * 1.54`, because
1 / 0.65 = 1.538.

When the measured p95 (95th-percentile) latency of a route class rises, add
capacity to the layer that is slow: [API](glossary.md#api) replicas for simple tenant lists,
ClickHouse or TSDB shards for flow and topology queries, and a query budget or
cache for wide root-cause evidence gathers *(unverified: the repository sets no
per-class trigger)*.

The per-tenant query-cost guards in [`fairness.md`](fairness.md) (line 43) keep
one tenant from turning query CPU into a platform-wide bill. They cap
concurrent and per-minute queries on the AI ask route, the [Prometheus](glossary.md#prometheus) Query Language (PromQL) proxy and the
[MCP](glossary.md#mcp) events tool, and answer with `429 rate_limited`.

## RCA and model-call bursts

The default AI model is `builtin`, so remote model cost is zero and no tenant
data leaves the operator network (`PROBECTL_AI_MODEL_PROVIDER`,
[`configuration.md`](configuration.md) line 2917). Remote models are opt-in and
consent-gated; what is sent and which gates apply are on
[`ai-egress.md`](ai-egress.md).

When a remote model is on, budget for [incident](glossary.md#incident) storms with `rca_remote_usd`:

```text
rca_remote_usd = calls * ((input_tokens / 1,000,000) * input_price + (output_tokens / 1,000,000) * output_price)
```

Each term has a unit. `input_tokens` and `output_tokens` are tokens per call;
dividing by 1,000,000 converts them to millions of tokens, which is the unit of
the two prices. For `calls` calls, the cost of the input side is
`calls * input_tokens / 1,000,000 * input_price`.

The repository does not record how many tokens an [RCA](glossary.md#rca) call uses, so read
`input_tokens` and `output_tokens` from your provider's usage report after a
trial period. A tenant's incident count sets `calls`: a storm of N incidents
with A answers each is `calls = N * A`.

The real limiter is often not money but privacy and audit posture: a remote RCA
call must pass the egress gate, tenant consent, redaction and the audit record
described on [`ai-egress.md`](ai-egress.md).

## Example inputs used by the recorded 2026-08-09 calculator run

The recorded calculator input file
[`tco-inputs-2026-08-09.json`](pricing/tco-inputs-2026-08-09.json) names this
page as the source of six values. They are planning
hypotheses and engineering assumptions, not measured prices, and not a fact
about any cloud provider's rates. The formulas above use symbols you fill in;
this section exists only so the recorded file's provenance can be traced. The
file's source notes for the four price values (lines 7-10) end with
"operator must replace". The notes for the query CPU value and the utilization
target read "flow/topology starting value" and "headroom target".

| Input | Value as recorded | Provenance label in the file | Lines |
| --- | --- | --- | --- |
| `vcpu_month` | 25 USD/vCPU-month | `planning_hypothesis` | 7 |
| `ram_gib_month` | 4 USD/GiB-month | `planning_hypothesis` | 8 |
| `hot_storage_tb_month` | 100 USD/TB-month (the record's note: "0.10 USD/GiB-month rounded to decimal TB") | `planning_hypothesis` | 9 |
| `backup_tb_month` | 23 USD/TB-month (the record's note: "0.023 USD/GiB-month rounded to decimal TB") | `planning_hypothesis` | 10 |
| `cpu_seconds_per_query` | 0.02 CPU-seconds/query (note: "flow/topology starting value") | `engineering_assumption` | 69, 93, 117 |
| `target_cpu_utilization` | 0.65 (note: "headroom target") | `engineering_assumption` | 70, 94, 118 |

Only the 0.65 has a source in the repository itself: the autoscaler target in
[`values-large.yaml`](../deploy/helm/probectl/values-large.yaml) line 26. Replace
every other value with your own measurement or rate before you use a total.

## Budget review loop

Run this loop whenever scale rows, retention or tenant mix change:

1. Copy the latest verified capacity row from `docs/scale-gate.md`.
2. Replace every symbol above with your current infrastructure and model rates.
3. Compute hot storage from your actual row rates and retention, using
   `docs/capacity.md`.
4. Compute query CPU from measured CPU seconds per query, not from request count
   alone.
5. Divide by monitored hosts and tenants, then compare against your target gross
   margin or your sovereign-operator budget.

If a budget does not work, the safest knobs are retention, tenant sharding and
query budgets. Do not solve cost by weakening tenant isolation, [TLS](glossary.md#tls), audit or
redaction.
