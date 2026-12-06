# probectl performance baseline

> - **Kind:** Reference
> - **What it is:** The checked-in performance smoke for probectl: two small load drivers in `internal/perf`, the three thresholds they enforce, and the commands that run them.
> - **Why it exists:** A slowdown is cheapest to fix the commit it lands. The baseline is a smoke detector, not a full scale validation: it trips on an order-of-magnitude regression in CI and stays quiet through ordinary timing noise.
> - **Use it when:** A `perf-smoke` or `test-performance` run fails, you want to run the smoke locally, or you need to know what the thresholds protect.
> - **Read before:** [Hot-path performance SLOs](perf-hotpaths.md), for the per-path latency targets that sit above this smoke.
> - **Read after:** [Scale gate](scale-gate.md), for the full L/XL/XXL runs, the soak rows and the recorded scale receipts, and [Agent overhead](agent-overhead.md), for the agent's CPU and memory figures.

## What this is

The baseline is probectl's **checked-in performance baseline**. It is a cheap, repeatable early-warning check that runs in CI. It is a **smoke detector, not a fire drill**: it is not a full scale validation. The full L/XL/XXL runs and the noisy-neighbor gate (a test that one [tenant](glossary.md#tenant)'s heavy load must not slow another's) live in [Scale gate](scale-gate.md).

A *smoke* is a short run that proves the system basically works. A *soak* is a run of hours that hunts slow leaks. This page covers a smoke only.

The thresholds leave wide headroom on purpose. They are meant to trip on an order-of-magnitude regression, for example a pooled-tenancy cardinality blow-up or a cost problem in [Postgres](glossary.md#postgres) row-level security ([RLS](glossary.md#rls): the database-enforced per-tenant row filter that every pooled query pays for). They are not meant to trip on a noisy CI runner. When one goes red, something is much slower, or a [tenant](glossary.md#tenant) saw another tenant's rows.

The harness is the Go package [`internal/perf`](../internal/perf/doc.go). The [Scale gate](scale-gate.md) and the per-tenant fairness tests (which check that one busy tenant does not slow the others; see the noisy-neighbor scenario in [Scale gate](scale-gate.md#the-noisy-neighbor-scenario)) reuse its drivers.

## How it works

Two drivers exercise the path **agents → bus → stores → query**.

| Driver | Needs | What it does | What it asserts |
| --- | --- | --- | --- |
| Ingest baseline (`DriveIngest`) | nothing | Publishes synthetic probe results on an in-memory [message bus](glossary.md#message-bus), through the pipeline consumer, into an in-memory time-series store. Measures end-to-end throughput and publish latency. | Every result is stored. The test counts each [tenant](glossary.md#tenant)'s `probectl_probe_success` series under its own `tenant_id` and expects exactly 500 per tenant (5 agents × 5 tests × 20 results), plus the 6,000-series total. Throughput stays above the floor (skipped under `-race`; see [Running it](#running-it)). |
| Pooled multi-tenant smoke (`DrivePooled`) | [Postgres](glossary.md#postgres) | Many tenants share the pooled stores. Every tenant-scoped query runs concurrently, with tenants mixed. | Each query returns exactly its own tenant's row count. A cross-tenant leak inflates a count and a scoping bug deflates it. The p95 stays under the ceiling. |

The pooled smoke is where a row-level-security cost problem shows first. Both tests live in [`perf_test.go`](../internal/perf/perf_test.go) and [`pooled_integration_test.go`](../internal/perf/pooled_integration_test.go).

### Scenario sizes

| Scenario | Shape | Volume |
| --- | --- | --- |
| Ingest baseline | 4 tenants × 5 agents × 5 tests × 20 results | 2,000 results → 6,000 series |
| Pooled multi-tenant | 20 tenants × 100 rows, 10 query repetitions, 16 concurrent | 2,000 rows, 200 tenant-scoped queries |

Each result produces three series: probe success, probe duration and one custom metric. That is why 2,000 results become 6,000 series. The sizes stay small so each run takes seconds.

### Thresholds

The guard is `m6Baseline()` in [`baseline.go`](../internal/perf/baseline.go). The tests assert it. Change the code and this table together when the numbers move.

| Metric | Threshold | Why |
| --- | --- | --- |
| Ingest throughput | **≥ 3,000 results/s** (floor) | The in-memory lightweight path. |
| Pooled query p95 | **≤ 250 ms** (ceiling) | A tenant-scoped query under mixed load. A row-level-security cost blow-up shows here. |
| Pooled isolation | **0 mismatches** (hard) | A wrong row count is a correctness failure. The test never tolerates one. |

The p95 is the 95th percentile: the latency that the slowest one in twenty queries sees. The guard uses percentiles because an average hides the slow tail that a user feels.

## Illustrative numbers

The figures below are **illustrative, not guarantees**. They are one short run each on the host named in the table. No test asserts them: only the floor and ceilings above are asserted. Your hardware will differ, and CI runners are slower.

Run on 2026-12-06, `go test ./internal/perf -run '^TestIngestBaseline$' -count=1 -v`, Go 1.26.11, Apple M1 Max (arm64), macOS, in-process. One session, one run each, so figures vary between runs: compare the shape, not the digits. Four runs without `-race` are shown first. The block is abridged: `...` stands for text cut from the line, and `tenants=4 agents/t=5 tests/a=5 results/test=20 →` is repeated only on the first line. Each line begins `ingest:`, as `IngestReport.String` prints it in [`ingest.go`](../internal/perf/ingest.go).

```text
ingest: tenants=4 agents/t=5 tests/a=5 results/test=20 → 2000 results in 24.83ms = 80534 results/s; publish[n=2000 min=0s p50=1µs p95=110µs p99=312µs max=1.02ms mean=31µs]
ingest: ... 2000 results in 22.66ms = 88269 results/s; publish[... p50=1µs p95=131µs p99=396µs ...]
ingest: ... 2000 results in 21.27ms = 94026 results/s; publish[... p50=0s p95=59µs p99=252µs ...]
ingest: ... 2000 results in 25.76ms = 77629 results/s; publish[... p50=0s p95=80µs p99=653µs ...]
ingest: ... 2000 results in 104.32ms = 19172 results/s; publish[... p50=61µs p95=432µs p99=759µs ...]
```

The last line, with the same run-to-run caveat, is one run with `-race`. A second `-race` run on the same machine, the same day, gave 9,959 results/s, about 2x below the first. Treat any `-race` figure as order-of-magnitude only.

| Metric | Observed | Threshold |
| --- | --- | --- |
| Ingest throughput, no `-race` | 77,629 to 94,026 results/s over four runs | ≥ 3,000 |
| Ingest throughput, `-race` | 19,172 and 9,959 results/s (two runs, 2x apart) | not asserted under `-race` |
| Ingest publish p95, no `-race` | 59 µs to 131 µs | none |
| Pooled query p50, p95, p99 and throughput | *(unverified)* not run: no Postgres was reachable | p95 ≤ 250 ms |
| Pooled isolation | *(unverified)* not run | 0 mismatches |

The lightweight single-consumer path is the only one measured here. The [Kafka](glossary.md#kafka) and multi-consumer profile, and real [remote-write](glossary.md#remote-write) numbers, belong to the full-stack gate in [Scale gate](scale-gate.md). To refresh the pooled rows, run `make perf-smoke` against a Postgres and paste its `-v` output.

## Running it

```bash
make test-performance    # service-free wall-clock budgets, isolated and without -race
make perf-smoke          # ingest baseline (no services) + pooled (needs PROBECTL_DATABASE_URL)
```

`make perf-smoke` runs `TestIngestBaseline`, then `TestPooledMultiTenant` with `-tags=integration` ([`Makefile`](../Makefile)). It runs without `-race`, because race instrumentation distorts timing.

The pooled smoke reads `PROBECTL_DATABASE_URL` and skips when no database answers. If `PROBECTL_TEST_REQUIRE_SERVICES=1` is set, a missing database fails the test instead ([`services.go`](../internal/testsupport/services.go)). The `perf-smoke` job in [`ci.yml`](../.github/workflows/ci.yml) starts a [TLS](glossary.md#tls) Postgres with `scripts/ci_pg_tls.sh`, then runs `make perf-smoke`.

### Why `make test-performance` exists

`make test` runs every package with `-race`. That keeps the completeness, tenant-isolation and identity-binding assertions. Race instrumentation changes the cost of every memory access, and packages tested at the same time compete for the host. So under `-race` four timing tests check correctness only and log that the timing target is not asserted: `TestIngestBaseline`, `TestAgentResultPushLatency`, `TestProbeResultToIncidentLatency` and `TestTopologyRebuildTargets`.

When the race sweep finishes, `make test` runs `make test-performance` once. That target runs `./internal/perf`, then `TestAgentOverheadReport` (`internal/ebpf`), `TestHighVolumeDecode` (`internal/flow`) and `TestIndexedStoreXLScaleWhatIf` (`internal/topology`), all without `-race` and without package contention. The floors and ceilings stay the same. `TestBaselineChecks` ([`metrics_test.go`](../internal/perf/metrics_test.go)) plants a slow ingest rate, a broken isolation result and a slow pooled p95, and proves the checks reject each. It covers the ingest floor and the pooled checks only.

## Scope

- The harness is a library in the main module, not in the black-box `test/` module. Every other integration test in this repository follows the same rule: in-module, `integration`-tagged, reaching Postgres through `PROBECTL_DATABASE_URL`.
- The smoke does not capture CPU and memory of the [control plane](glossary.md#control-plane) or the stores under sustained load. That needs real services and a long run: see the soak in [Scale gate](scale-gate.md#the-72h-soak-leak-and-compaction-drift-guard). For the agent's own overhead, see [Agent overhead](agent-overhead.md).

## Where the scale and soak rows come from

The L/XL/XXL burst rows, the 24-hour and 72-hour soak rows and the disaster-recovery (DR) sign-off are **executed measurements on reference hardware**. The repository holds no recorded rows for them yet, and this page does not estimate any. The runbook, the commands and the pending row tables are in [Scale gate](scale-gate.md#reference-hardware-full-run--72h-soak). The rows are committed there, not here.

Three helpers produce the inputs:

- `scripts/soak.sh` samples process memory, bus and store counters, consumer lag and query p95 on an interval into a CSV. Its header lists the columns ([`soak.sh`](../scripts/soak.sh)). Run it as `DURATION=24h ./scripts/soak.sh` against a running stack.
- `make load-test TIER=L` (then `XL`, `XXL`) runs the full-stack load gate.
- `scripts/export-receipts.sh` exports the branch-protection ruleset, the latest green `verify-all` summary and the coverage report into a dated bundle. It needs an authenticated `gh` ([`export-receipts.sh`](../scripts/export-receipts.sh)).

The DR recovery point and recovery time (recovery point objective, [RPO](glossary.md#rpo-and-rto), and recovery time objective, RTO) are described in [Disaster recovery](ops/dr.md) and [Multi-region](multi-region.md).
