# The L/XL/XXL scale gate

> - **Kind:** Operations
> - **What it is:** The load test in `internal/perf` that drives probectl's five reference sizes (S, M, L, XL and XXL) against numeric service-level objectives ([SLOs](glossary.md#slo)), including a noisy-neighbor scenario, and the tables where the results of each full-scale run are recorded.
> - **Why it exists:** Unit tests show that the code works. They do not show that a deployment with 32 or 100 tenants holds its latency, loses no result and keeps one busy [tenant](glossary.md#tenant) from slowing a quiet one. The gate is the repeatable way to ask those questions, and the receipt tables are where the answers go.
> - **Use it when:** You need to know what the scale checks prove today, run a gate locally or on reference hardware, record a receipt, or judge whether someone's capacity claim has a receipt behind it.
> - **Read before:** [Capacity planning](capacity.md#capacity-by-tier), for the tier sizing table, and [Data plane: sizing by tier](ops/data-plane.md#sizing-by-tier), for the starter stack of each tier.
> - **Read after:** [Operating cost](operating-cost.md), to turn a verified tier into money, and [Hot-path targets](perf-hotpaths.md), for the per-path latency catalog under this gate.

## What the gate is

The scale gate is a set of Go tests that push synthetic load through probectl's
ingest path and check the outcome against numbers. It has two harnesses that
use the same tier profiles and the same SLOs:

| Harness | What it drives | Real services | Runs |
| --- | --- | --- | --- |
| In-process | Producers, an in-memory bus, the production consumer and an in-memory store | None | On every test run, at 5% scale |
| Full-stack | The same load through real [Kafka](glossary.md#kafka), the production consumer and real [Prometheus](glossary.md#prometheus) (results), or [ClickHouse](glossary.md#clickhouse) (flows) | Kafka, Prometheus, ClickHouse | At 5% scale in CI, and at full scale by a person on reference hardware |

Both harnesses run inside the `go test` process. The gate does not start the
[control plane](glossary.md#control-plane) binary.

A run at 5% scale proves the **gate's mechanics**: the profiles drive, the
SLOs evaluate, isolation holds. It does not prove the platform. Only a full
run on reference hardware, recorded in the [receipt tables](#receipts), can do
that, and none is recorded yet. Never quote a CI-scale number as platform
capability.

## Reference target split

The project names **`PERF-REF-M1MAX`** as the official single-host performance
reference target: an Apple M1 Max MacBook Pro with 64 GB RAM on macOS. This
page is the home of the label. Use that target for control-plane hot paths, S-tier and M-tier
local full-stack synthetic load, short stability windows, and release-claim
checks that fit on one local reference host. It proves that the measuring stick
is stable and comparable for local evidence.

L/XL/XXL provider-capacity claims use the same software harness, but they do
**not** use `PERF-REF-M1MAX` as the official platform-capacity target. Their
hardware floor is the cluster-shaped reference in
[Reference-hardware full run + 72h soak](#reference-hardware-full-run--72h-soak),
recorded as `PERF-REF-CLUSTER-L`, `PERF-REF-CLUSTER-XL`, or
`PERF-REF-CLUSTER-XXL` in the result tables. An M1 Max run can exercise the
mechanics and catch regressions; it cannot promote L/XL/XXL SLOs or 100k-agent
provider fan-out claims.

## The load shapes and the numeric SLOs

`Profiles` in [`internal/perf/scale.go`](../internal/perf/scale.go) defines one
load shape and one SLO per tier. Tenants, agents and floors are the values the
tests read, so the table below and the code must change together. For what each
tier means as a deployment, and the tier sizing numbers, read
[Capacity planning](capacity.md#capacity-by-tier) and
[Sizing by tier](ops/data-plane.md#sizing-by-tier).

| Tier | Shape (full scale) | Ingest floor | Flow floor | Publish p95 ceiling | Tenant query p95 ceiling | Noisy-neighbor inflation ceiling |
|---|---|---|---|---|---|---|
| S  | 1 tenant × 25 agents | 1,500 results/s | 6,000 records/s | 50 ms | 1 s | n/a (single-tenant) |
| M  | 8 tenants × 40 agents | 3,000 results/s | 12,000 records/s | 50 ms | 1 s | ≤ 2× |
| L  | 32 tenants × 100 agents | 10,000 results/s | 40,000 records/s | 100 ms | 2 s | ≤ 2× |
| XL | 64 tenants × 300 agents | 25,000 results/s | 100,000 records/s | 200 ms | 2 s | ≤ 2× |
| XXL | 100 tenants × 1000 agents | 100,000 results/s | 400,000 records/s | 250 ms | 2 s | ≤ 2× |

Read the columns this way:

- **Ingest floor** is results published divided by the time until the store
  holds them all, in results per second.
- **Flow floor** is flow records stored divided by the same kind of time, in the
  full-stack flow gate. It is four times the ingest floor, because the flow drive
  carries four records for each result.
- **Tenant query p95 ceiling** is the 95th-percentile time of one tenant's query
  against the real store in the full-stack result gate.
- **Publish p95 ceiling** is the 95th-percentile time for a producer's publish
  call to return. **p95** means 95 of every 100 calls finish at or under it. It
  is the producer-side latency, not the time to reach the store.
- **Inflation ceiling** is the quiet tenant's p95 under a flooding neighbor
  divided by its p95 alone. The next sections explain when it is enforced.

### The numeric SLOs are provisional — not yet validated at full scale

**SLO status: UNVERIFIED.** The numbers in the table are engineering
estimates, recorded so the gate runs end to end. They become validated
capability numbers only when a full L/XL/XXL run on reference hardware is
recorded in the [receipt tables](#receipts). Until then, treat them as targets,
not promises. [Limitations](limitations.md) lists the same status. Change a
number in `internal/perf/scale.go` and in this table together, and only to
match a recorded run: do not edit an SLO to make a gate pass.

### What each check does, and where it runs

`evaluate` in `scale.go` applies the SLO to one report. Each check runs under
different conditions:

| Check | Runs at CI scale (5%) | Runs at full scale | Notes |
| --- | --- | --- | --- |
| Ingest throughput floor | No | Yes | The floors do not scale down for CI. The check is skipped. |
| Publish p95 ceiling | No | Yes | Skipped at CI scale for the same reason. |
| Quiet-tenant correctness | Yes | Yes | No floor and no scale exemption: every quiet result must land complete and tenant-scoped, whatever the neighbor does. |
| Fairness gate sheds the flood | Yes | Yes | Runs whenever a fairness gate is installed. Independent of timing. |
| p95 inflation ratio | Only with no fairness gate | Only with no fairness gate | Also needs the quiet tenant's p95 under noise to reach the 5 ms materiality floor. |

Two details make these checks honest:

- **The inflation ratio counts only above a 5 ms floor.** If a quiet tenant's
  latency goes from 50 microseconds to 5 milliseconds, that is a large ratio
  of scheduler noise, and the experience is still excellent. Below the floor
  the ratio is ignored. The floor is the same 5 ms at CI scale and at full
  scale: CI has no loosened value
  (`noisyMaterialityFloor` in [`scale.go`](../internal/perf/scale.go)).
- **Correctness has no floor.** Throughput floors can be skipped for a CI run,
  but a wrong or missing quiet-tenant result always fails the gate. This is
  [tenant](glossary.md#tenant) isolation, asserted under load.

The ratio check is a negative-control path today. `runScaleGate` installs a
fairness gate for every tier with more than one tenant, and `evaluate` skips
the ratio when a gate is installed. So the 2× column describes the SLO that
applies to a report with no gate, which the tests exercise
(`TestScaleSLOEvaluation`). The in-process gate does not enforce it on a real
run. Shedding is what the gate enforces.

## The noisy-neighbor scenario

A **noisy neighbor** is one tenant whose load slows another tenant's
experience, like one person sprinting on a treadmill and every other
treadmill in the gym dragging. The scenario proves that one tenant hammering
the system does not degrade a quiet tenant's experience: no cross-tenant
performance bleed.

`DriveNoisyNeighbor` in [`internal/perf/noisy.go`](../internal/perf/noisy.go)
measures **(solo, noisy) pairs**:

1. **Solo phase.** On a fresh in-memory bus, store and consumer, the quiet
   tenant publishes its workload alone. The harness records the p95 of the
   quiet tenant's publish calls.
2. **Noisy phase.** On another fresh bus, store and consumer, the same quiet
   workload runs while a second tenant publishes 10 times as many results
   with twice as many producers.
3. **Verdict for the pair.** The inflation ratio is the noisy-phase p95
   divided by the solo p95. Correctness is true only if every quiet result
   landed under the quiet tenant's label in both phases.

It runs **three pairs** and reports the **median** pair. This makes it stable
in CI. If the shared runner is slow host-wide, the slowness hits both halves
of a pair, so the ratio cancels it, like weighing yourself before and after
lunch on the same miscalibrated scale. A one-off stall poisons at most one
pair, and the median absorbs it. Only sustained contention inflates every
pair. Correctness is AND-ed across every phase of every pair, so one wrong
result fails the run whatever the timing.

### The fairness gate is the primary isolation signal

The in-process bus has microsecond latency. The inflation ratio therefore
sits far below the 5 ms floor, and on its own it cannot prove isolation. The
in-process gate instead **installs the per-tenant
[`fairness.Gate`](fairness.md)** that the platform ships, with a budget sized
so every quiet phase fits and the neighbor's flood does not, and a frozen
clock so no tokens refill during the run. It asserts two things:

- The neighbor's admitted fraction of its flood is at most 0.95
  (`maxNoisyAdmitFrac`). A fraction near 1 means the gate is not installed, and
  the gate fails with `fairness gate did NOT shed the flooding neighbor`.
- The quiet tenant's results all land correctly.

Neither assertion depends on timing, so they run on every pass. A **negative
control** keeps the assertion honest: with the gate not installed, the flood is
admitted in full and the gate trips, so a change that silently stops wiring
the gate fails the build.

### Gate integrity

The machinery is not a rubber stamp. A deliberately regressed report must trip
the matching violation, and a healthy one must trip none. These tests prove it
in CI with no services:

- `TestScaleGateCatchesInjectedRegression`: the throughput floor, the publish
  p95 ceiling, noisy-neighbor correctness and fairness shedding each trip on
  a regressed report.
- `TestScaleSLOEvaluation`: the evaluator trips every armed check, ignores
  sub-materiality inflation, and still trips ungated timing inflation.
- `TestNoisyHarnessInstallsFairnessGate`: the harness installs the gate, and
  the negative control reports no gate.
- `TestNoisyPairMedianAbsorbsTransientJitterOnly`: a one-pair stall does not
  trip the gate, sustained inflation does, and one incorrect phase does.

What these tests cannot prove is the absolute numbers. Those need the
reference-hardware half: the measured L/XL/XXL rows and the 72-hour soak below.

## Running it

### In-process gate

Four tests share the `^TestScaleGate` prefix: three load tests and the
integrity test. One invocation runs all four:

| Test | What it drives |
| --- | --- |
| `TestScaleGateCI` | The ingest profile, then the noisy-neighbor scenario for multi-tenant tiers |
| `TestScaleGateFlowPlaneCI` | The flow plane (see below) |
| `TestScaleGateFleetEnvelopeCI` | The fleet-envelope counting model (see below) |
| `TestScaleGateCatchesInjectedRegression` | No load: four injected-regression reports, each of which must trip its check (see Gate integrity) |

Run the M tier at CI scale, the same command the nightly job runs:

```sh
make scale-gate-m
```

The target sets `PROBECTL_SCALE_TIER=M` and runs
`go test -run '^TestScaleGate' ./internal/perf/`. Without
`PROBECTL_SCALE=1` the load shape is 5% of full scale: tenants stay at 8, and
agents per tenant and results per test shrink. The run below is the complete
output of that `go test -v` command on a developer machine on 2026-12-06 (the
final `PASS` and `ok` lines are omitted). Timings and the noisy-neighbor
figures vary from run to run. It is
not a receipt, because it is neither full scale nor reference hardware:

```text
=== RUN   TestScaleGateCatchesInjectedRegression
=== RUN   TestScaleGateCatchesInjectedRegression/throughput_floor_(reference_scale)
=== RUN   TestScaleGateCatchesInjectedRegression/publish_p95_ceiling_(reference_scale)
=== RUN   TestScaleGateCatchesInjectedRegression/noisy-neighbor_correctness_(CI_scale,_always_armed)
=== RUN   TestScaleGateCatchesInjectedRegression/fairness_gate_not_shedding_(CI_scale,_SCALE-004)
--- PASS: TestScaleGateCatchesInjectedRegression (0.00s)
    --- PASS: TestScaleGateCatchesInjectedRegression/throughput_floor_(reference_scale) (0.00s)
    --- PASS: TestScaleGateCatchesInjectedRegression/publish_p95_ceiling_(reference_scale) (0.00s)
    --- PASS: TestScaleGateCatchesInjectedRegression/noisy-neighbor_correctness_(CI_scale,_always_armed) (0.00s)
    --- PASS: TestScaleGateCatchesInjectedRegression/fairness_gate_not_shedding_(CI_scale,_SCALE-004) (0.00s)
=== RUN   TestScaleGateCI
    scale_test.go:38: tier=M ci=true ingest: tenants=8 agents/t=2 tests/a=4 results/test=2 → 128 results in 3.45ms = 37049 results/s; publish[n=128 min=0s p50=0s p95=2µs p99=10µs max=285µs mean=3µs]
    scale_test.go:40: noisy-neighbor: solo p95 17µs → under-noise p95 148µs = 8.57x inflation (median of 3 pairs); quiet correct=true
--- PASS: TestScaleGateCI (0.06s)
=== RUN   TestScaleGateFleetEnvelopeCI
    scale_test.go:71: RESULT ROW (docs/scale-gate.md): fleet-envelope M (ci=true): tenants=8 agents/t=2 registered=16 heartbeats=16 reconnect_agents=16 drained=64 in 1 batches queried=8 mismatches=0 PASS
--- PASS: TestScaleGateFleetEnvelopeCI (0.00s)
=== RUN   TestScaleGateFlowPlaneCI
    scale_test.go:423: flow-plane M (ci=true): 512 records → 512 stored, 0 rejected, 18133 records/s
--- PASS: TestScaleGateFlowPlaneCI (0.08s)
```

Read the noisy-neighbor line closely. An "8.57x inflation" passes because the
p95 under noise (148 microseconds) is below the 5 ms floor, and because the
fairness gate is installed, which is why the gate checks shedding and not the
ratio. A ratio of microseconds is scheduler noise, so the ratio alone is blind
on this stack.

How each piece runs:

- **Every test run.** `TestScaleGateCI` and its two load siblings in
  `scale_test.go` carry no build tag (as do the integrity tests), so `go test ./internal/perf` runs them at the M tier and 5% scale. The
  `test-performance` Make target runs that package, and `make test` ends with
  it. Set `PROBECTL_SCALE_TIER` to choose another tier.
- **Nightly.** The `scale-gate-m` job in
  [`nightly.yml`](../.github/workflows/nightly.yml) runs `make scale-gate-m`,
  then runs the M-tier full-stack gates against real Kafka, Prometheus and
  ClickHouse as a second step. The second step declares the stack present
  with `PROBECTL_RUN_FULLSTACK_LOAD=1` and fails the job if either gate
  skipped or left no `RESULT ROW`. A regression that breaks an SLO, loses a
  record or leaks a tenant fails the night's build. It is the standing guard
  until a full L/XL/XXL reference run is recorded. The second step does not
  set `PROBECTL_SCALE=1`, so it also runs at 5% scale.
- **Full scale.** `make scale-gate TIER=L` (or `XL` or `XXL`) sets
  `PROBECTL_SCALE=1` and runs the same tests at the real shape with the
  absolute SLOs armed. Its `go test` timeout is 120 minutes, while the XXL
  test's own deadline is 150 minutes, so `make scale-fullstack`, whose
  in-process step allows 180 minutes, is the safer command for XXL.

The in-process gate logs `tier=… ci=…` lines for the result plane and a
`RESULT ROW` line for the fleet envelope. Copy what a full-scale run prints
into the receipt tables.

### The flow plane

The drive set also includes the high-volume flow plane. `driveFlowPlane` in
[`flowplane.go`](../internal/perf/flowplane.go) publishes four times the
tier's result count as [NetFlow](glossary.md#netflow) records (at least 200)
through the production `FlowConsumer` into an in-memory flow store.
`TestScaleGateFlowPlaneCI` fails on any rejected batch, and the driver
returns an error on incomplete storage.

The harness builds the consumer with no enricher, no fairness gate and no
tenant binding. The consumer code is the production code, but the verification,
fairness and enrichment seams stay unset in this drive. Other tests
cover those seams.

### The fleet envelope

`driveFleetEnvelope` in
[`fleet_envelope.go`](../internal/perf/fleet_envelope.go) is a **counting
model**. For every tenant and agent it increments a registration, a
heartbeat and a reconnect counter, groups the offline results it drains into
batches of 500, and then checks that the counters equal what the loops added.
It calls no control-plane code, no agent and no store. It proves that the tier
shape fans out across every tenant without a counting error, and the 100,000
agents of the XXL shape in particular (`TestFleetEnvelopeXXLCovers100kFanout`).
It does not measure the control plane's behavior under a fleet reconnect.
Read its receipt row with that in mind.

## The full-stack load gate

The in-process gate is fast but skips the real transports. The full-stack
harness ([`fullstack.go`](../internal/perf/fullstack.go),
[`fullstack_flow.go`](../internal/perf/fullstack_flow.go)) closes that gap
with the same tier profiles and SLOs, end to end.

**Result gate** (`TestFullStackLoadGate`):

1. Synthetic agents publish through real Kafka with the async producer.
2. The production consumer, with retry, a **dead-letter queue** ([DLQ](glossary.md#dlq), the
   place a message that keeps failing is parked instead of dropped) and
   cardinality caps, pushes the samples into a real Prometheus with
   [remote-write](glossary.md#remote-write) (Prometheus's push protocol).
3. The harness confirms the run back out of the store with tenant-scoped
   PromQL (Prometheus's query language): the count of distinct series must
   reach the expected number within the settle window, and each tenant must
   see exactly its own agents × tests success series.
4. It records the query p95 across tenants.

The gate fails on any SLO violation, on incomplete ingest, and on a tenant
that sees the wrong number of series. The query p95 is recorded in the row
and has no ceiling in this gate.

**Flow gate** (`TestFullStackFlowGate`):

1. The harness publishes a run-namespaced variant of `probectl.flow.events`
   (`bus.TopicFor(ns, bus.FlowEventsTopic)`) through the same Kafka stack.
2. The production `FlowConsumer` drains them into ClickHouse through
   `PROBECTL_FLOWSTORE_URL`.
3. The harness confirms every tenant through `TopTalkers`, the flow store's
   top-traffic-sources query (`flowstore.Store.TopTalkers`).
4. It asserts that Kafka acknowledged every batch, that the producer and
   consumer loss counters are zero, that insert p95 and query p95 are each at
   most 2 seconds, and that ClickHouse active parts did not grow by more than
   the allowed number, so MergeTree (ClickHouse's table engine, which merges small data parts
   in the background) compaction pressure is visible. The
   allowed growth is the larger of 256 and the batch count plus four per
   tenant.

The 2-second ceilings are one fixed value for every tier, not per-tier SLOs,
and the flow gate has no throughput floor: flows per second is recorded, not
checked. The same ceilings are mirrored in the hot-path catalog as
`hp-flow-clickhouse-insert` and `hp-flow-clickhouse-query`, so an operator sees
the storage-path target beside the served `/v1/flows/*` response target
([Hot-path targets](perf-hotpaths.md)).

Each run namespaces its tenants, so a persistent store cannot leak series
between runs. Run against a fresh stack (`make compose-down && make
compose-up`): the consumer reads its topics from the start, and persistent
stores keep prior runs' data. The namespace isolates correctness, not disk.

### When it runs

| Target | Tier and scale | Where |
| --- | --- | --- |
| `make load-test-smoke` | S tier at 5% scale against the dev compose stack | The `load-smoke` job in `ci.yml`, on every full-scope CI run |
| nightly step | M tier at 5% scale | The `scale-gate-m` job, as above |
| `make load-test TIER=L` (then `XL`, `XXL`) | Full scale, both full-stack gates | Reference hardware, scheduled by a person |
| `make scale-fullstack TIER=L` | Full scale: the in-process gate, then both full-stack gates | Reference hardware, scheduled by a person; not run in CI |

The dedicated Make targets set `PROBECTL_RUN_FULLSTACK_LOAD=1`. Merely having
Kafka, Prometheus and ClickHouse URLs in the environment does not arm a load
run. Only the Make targets above and the nightly step set it
(`Makefile` lines 378, 387, 400 and 406). `make test-integration` and the
`cover-gate` target do not, so their runs of these tests skip and do not repeat
load traffic against a persistent developer stack. With the variable set,
a missing endpoint **fails** the gate, and an unreachable Kafka fails it within
15 seconds, instead of skipping, so a step that brought the stack up cannot pass
vacuously. With the variable unset, a local `go test` skips and logs a
`RESULT ROW: SKIP` line (`runFullStackGateHarness` in
[`fullstack_gate.go`](../internal/perf/fullstack_gate.go)).

Readiness is an end-to-end handshake, not a container-health sleep. The result
leg publishes a run-scoped probe repeatedly, within a fixed 60-second setup
budget, until the Kafka consumer, the remote-write path and the tenant-scoped
Prometheus query can see it. This covers a cold single-node Kafka (KRaft mode, Kafka's built-in metadata quorum that replaces ZooKeeper)
consumer group whose assignment completes right after the first probe, and it
keeps broker startup out of the measured load.

The pooled-[Postgres](glossary.md#postgres) side of isolation under load (the
cost of the per-tenant database row filter, [RLS](glossary.md#rls), and
per-tenant query p95) stays covered by the `perf-smoke` job, which runs `TestPooledMultiTenant`; see
[Load/perf harness](development.md#loadperf-harness). The `hp-agent-result-push`
row in [Hot-path targets](perf-hotpaths.md) covers native
[gRPC](glossary.md#grpc) over [mTLS](glossary.md#mtls) (mutual Transport Layer
Security) agent result push at CI
scale.

**Honesty notes.** The in-process scale harness measures only the bus →
pipeline → store path. Real Kafka, Prometheus and ClickHouse are covered by the
full-stack gates above, and the 72-hour soak below covers endurance. CI-scale
numbers prove the gate's mechanics only: never quote them as platform
capability.

## Receipts

A **receipt** is one row from a real run, added to a table below. Every cell is
`_pending_` today: no L, XL or XXL run is recorded. Add a row only from a run
on the reference hardware below, name that hardware in the `Hardware` cell, and
copy the numbers the run printed. Do not estimate, round up or edit a floor to
make a row pass.

Which command emits which row:

| Table | Emitted by |
| --- | --- |
| Throughput, publish p95, inflation | The `tier=… ci=…` and `noisy-neighbor:` lines of `TestScaleGateCI` |
| Fleet envelope | The `RESULT ROW` line of `TestScaleGateFleetEnvelopeCI` |
| Result gate and flow gate | The `RESULT ROW` lines of `TestFullStackLoadGate` and `TestFullStackFlowGate` |
| Soak | `soak/verdict.md` of `make soak` ([The soak](#the-soak-leak-and-compaction-drift-guard)) |

| Date | Tier | Hardware | Throughput | Publish p95 | Inflation | Verdict |
|---|---|---|---|---|---|---|
| _pending_ | L | _to be recorded_ | — | — | — | — |
| _pending_ | XL | _to be recorded_ | — | — | — | — |
| _pending_ | XXL | _to be recorded_ | — | — | — | — |

The same `^TestScaleGate` invocation also logs the fleet-envelope row. This is
the counting model described above: every tier registers agents, heartbeats
them, reconnects the fleet, drains bounded offline result batches, and queries
every tenant's counts.

| Date | Tier | Hardware | Registered agents | Heartbeats | Reconnect agents | Drained results | Tenants queried | Verdict |
|---|---|---|---:|---:|---:|---:|---:|---|
| _pending_ | L | _to be recorded_ | — | — | — | — | — | — |
| _pending_ | XL | _to be recorded_ | — | — | — | — | — | — |
| _pending_ | XXL | _to be recorded_ | — | — | — | — | — | — |

The full-stack result gate:

| Date | Tier | Hardware | Throughput (results/s) | Publish p95 | Query p95 | Series confirmed | Verdict |
|---|---|---|---|---|---|---|---|
| _pending_ | L | _to be recorded_ | — | — | — | — | — |
| _pending_ | XL | _to be recorded_ | — | — | — | — | — |
| _pending_ | XXL | _to be recorded_ | — | — | — | — | — |

The full-stack flow gate:

| Date | Tier | Hardware | Throughput (flows/s) | Insert p95 | Query p95 | Rows confirmed | Active parts | Verdict |
|---|---|---|---|---|---|---|---|---|
| _pending_ | L | _to be recorded_ | — | — | — | — | — | — |
| _pending_ | XL | _to be recorded_ | — | — | — | — | — | — |
| _pending_ | XXL | _to be recorded_ | — | — | — | — | — | — |

## Reference-hardware full run + 72h soak

`make scale-fullstack` is the single command that can promote the provisional
SLOs to committed numbers. It runs both harnesses at full scale, back to back,
with the absolute SLOs armed (`PROBECTL_SCALE=1`):

1. The in-process scale gate: result and flow planes, the fleet-envelope pass,
   and the noisy-neighbor fairness assertion (the flood's admitted fraction
   must stay at or below 0.95; the 5 ms floor applies only to the ungated
   ratio).
2. The full-stack result load gate, end to end through real Kafka and
   Prometheus.
3. The full-stack flow load gate, end to end through real Kafka and
   ClickHouse.

It is **not run in CI**, and the L/XL/XXL promotion run is **not runnable on a
single M1 Max/laptop**. The absolute throughput and latency SLOs only mean
anything on the sizing a real deployment uses.

> **Until rows are recorded in the receipt tables above, the SLOs remain
> UNVERIFIED / PROVISIONAL.** A passing `make scale-fullstack` on reference
> hardware, with its result rows committed here, is what flips them to
> committed. Ratchet a number only from a recorded run.

### Required L/XL/XXL cluster reference hardware

Record the `Hardware` cell as `PERF-REF-CLUSTER-L`, `PERF-REF-CLUSTER-XL`, or
`PERF-REF-CLUSTER-XXL`, plus the concrete CPU, RAM, disk and datastore
versions used for that run. For each tier's data-plane sizing, use
[Sizing by tier](ops/data-plane.md#sizing-by-tier).

The project's stated minimum for an L/XL/XXL run is below. No code or test
reads these figures *(unverified: they are the project's stated minimum, and
the repository does not enforce them)*:

- **Driver host:** 16 vCPU (virtual CPUs) and 32 GiB, backed by NVMe
  (non-volatile memory express solid-state storage), on a low-latency LAN
  (local area network) to the data stores. A shared CI runner does not qualify: CI numbers are
  mechanics-only.
- **Kafka:** a 3-broker cluster, or one broker provisioned for the tier's
  results-per-second floor in the table above, with [TLS](glossary.md#tls) (Transport Layer Security) in transit.
- **Postgres** (pooled) and **ClickHouse** (flow and [eBPF](glossary.md#ebpf), extended Berkeley Packet Filter) sized for the tier,
  plus a persistent **Prometheus** with the remote-write receiver enabled.
- **XXL floor:** the XXL run is the committed 100k-agent provider fan-out
  envelope (100 tenants × 1000 agents). It needs a horizontally scaled
  cluster sized for that floor. A laptop or one shared CI runner can prove
  only the harness mechanics, never the XXL platform claim.

### The command

```sh
# one-time, on the reference host:
make compose-down && make compose-up        # fresh stack (consumer reads from start)

# the full run, per tier. Record each RESULT ROW in the tables above:
make scale-fullstack TIER=L
make scale-fullstack TIER=XL
make scale-fullstack TIER=XXL
```

The target echoes each step, runs three `go test` commands with 180, 240 and
240-minute timeouts, and ends with `scale-fullstack TIER=… PASSED` when all
three pass. It defaults to tier L.

Point it at a real cluster by exporting the brokers and store URLs instead of
the compose defaults (`localhost:9092`, `http://localhost:9090` and a local
ClickHouse URL):

```sh
PROBECTL_TEST_KAFKA=broker1:9093,broker2:9093,broker3:9093 \
PROBECTL_PROM_URL=https://prom.internal:9090 \
PROBECTL_FLOWSTORE_URL=https://clickhouse.internal:8123 \
  make scale-fullstack TIER=XXL
```

### The soak (leak and compaction-drift guard)

The scale gate is a *burst* test. The soak is the *endurance* test: it looks
for slow leaks (memory, goroutines, open files), a Kafka backlog that never
clears, [ClickHouse](glossary.md#clickhouse) parts that pile up and questions
that take longer each hour. A short run hides all of these.

One command starts the load, records it and judges it:

```sh
make soak                 # two hours
make soak DURATION=10m    # a rehearsal
make soak DURATION=72h    # the endurance run on reference hardware
```

It needs the services of the
[integration tests](development.md) and a built console
(`npm --prefix web run build`, copied to `internal/webui/dist`), and a machine
that does nothing else. It starts one shipped
[control plane](glossary.md#control-plane) as its own process, with a database of its
own on those services, and keeps it for the whole run
([`soak_integration_test.go`](../internal/flow/soak_integration_test.go)). Three
[tenants](glossary.md#tenant) use it, on purpose with the same addresses:

| Load | Each of two busy tenants | The quiet tenant |
| --- | --- | --- |
| Flows, sent as NetFlow to the tenant's own collector | 300 a second, 3,000 during a burst | 5 a second |
| Web tests, run by the tenant's own agent | 8, every 5 seconds | 1, every 5 seconds |
| Questions to the [API](glossary.md#api) about the last five minutes | 1 every 2 seconds | 1 every 2 seconds |
| Console pages opened in a browser | 1 every 20 minutes | none |

In two hours there are six bursts of two minutes, one every 20 minutes. After a warm-up,
[`soak.sh`](../scripts/soak.sh) samples the control plane once a minute into
`soak/soak.csv`: memory, goroutines, threads, open files, bus counters, the Kafka
backlog, ClickHouse parts and the load of the machine. A cell stays empty when
its signal could not be read. The run ends with `soak/verdict.md` and fails
unless every check passes:

| Check | Passes when |
| --- | --- |
| Memory, goroutines, open files | The lowest value after each burst does not climb: a sawtooth, not a staircase. Up to a tenth is noise, and a quarter is a leak |
| Kafka backlog | It falls to 100 records or fewer after every burst |
| ClickHouse parts | The last eighth of the run holds at most a quarter more than the first |
| Slowest 5% of questions | In the last eighth of the run (15 minutes of two hours) within a quarter of the first |
| Sent and stored | Every flow and every test result that a tenant sent is stored once, for that tenant |
| Isolation | No flow is stored under another tenant. The size of a flow tells whose it was |
| Stability | The control plane is the same process at the end, every question was answered, and nothing logged an error |

[`soak_judge_test.go`](../internal/flow/soak_judge_test.go) holds these rules to
known shapes, so a leak fails and a healthy run passes. With no `PROBECTL_SOAK`
set, the integration tests run the load for a minute and judge only what a
minute can show: delivery, isolation and stability.

`soak.sh` also records a stack that something else loads:

```sh
DURATION=72h INTERVAL=300 TARGET=https://localhost:8443 \
  METRICS_TOKEN_FILE=scrape-token METRICS_CA_FILE=ca.crt \
  CONTROL_PID=<pid> CLICKHOUSE_URL=<url> ./scripts/soak.sh
```

The token is `PROBECTL_METRICS_SCRAPE_TOKEN`. Without it the control plane
refuses the scrape, and the recorder stops at once instead of writing zeros.

Record each soak here:

| Date | Length | Hardware | Memory, goroutines, open files | Kafka backlog | ClickHouse parts | Slowest 5% | Sent = stored | Verdict |
|---|---|---|---|---|---|---|---|---|
| _pending_ | 2h | _to be recorded_ | — | — | — | — | — | — |
| _pending_ | 72h | _to be recorded_ | — | — | — | — | — | — |

A two-hour run proves the software, and the 72-hour run on the hardware above
proves the platform. **Neither has been done yet, so no release so far, v0.7.12
included, has a soak behind it.** Every CI run holds the same load for a minute.
The two-hour run waits for a machine that can be left alone for that long, the
72-hour run for one of that size.
