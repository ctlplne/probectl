# Network chaos / fault injection

> - **Kind:** Concept
> - **What it is:** The chaos harness in `internal/chaos`: a local [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) proxy that injects a known network fault so you can check that probectl's [SLO](glossary.md#slo) [alerts](glossary.md#alert) catch it, plus a table and a drill that show what happens when probectl's own dependencies fail.
> - **Why it exists:** A monitoring platform that has never seen a real failure is an untested alarm. The harness breaks a path on purpose, in a place that cannot touch anyone else's traffic, and then asserts that probectl noticed.
> - **Use it when:** You want to know what the chaos tests prove, run the drill before a release, point a probe at a faulty path, or check what chaos does not do.
> - **Read before:** [Cost, SLO and chaos](features/cost-slo-and-chaos.md), the overview of the engines this page belongs to, and [SLOs](slo.md), for the alert the self-test watches.
> - **Read after:** [Limitations](limitations.md#built-not-yet-served-edges), for why no [API](glossary.md#api) (application programming interface) reaches the injector, and [Production operations journey](journeys/production-operations.md), where the drill is one step.

## What chaos testing is

**Fault injection** (chaos testing) means breaking something on purpose, in a
controlled place, to prove that your detection works. It is like testing a
smoke alarm with a match under a test rig instead of setting the corridor on
fire.

The harness answers one question about probectl itself: if the network
breaks, does this platform catch it? It has two halves:

| Half | What it breaks | What it proves | Where it lives |
| --- | --- | --- | --- |
| The UDP proxy | A network path between a probe and its target | A known fault shows up in probe metrics and fires the SLO burn-rate alert, and the alert clears after the fault heals | [`internal/chaos/chaos.go`](../internal/chaos/chaos.go), [`selftest_integration_test.go`](../internal/chaos/selftest_integration_test.go) |
| The dependency matrix and drill | probectl's own dependencies: bus, stores, agent disk buffer, memory, replicas | A failing dependency stays inside its own blast radius and recovers | [`dependency_matrix.go`](../internal/chaos/dependency_matrix.go), [`dependency_drill.go`](../internal/chaos/dependency_drill.go) |

Neither half is a service. Nothing in the [control plane](glossary.md#control-plane) starts them, and no
[tenant](glossary.md#tenant) REST (representational state transfer) route, `probectl` CLI command or
screen reaches them. The only entry points are the
`cmd/probectl-chaos-dependency-drill` binary (run by `make
chaos-dependency-drill`) and the integration self-test.

## Blast radius by construction

The **blast radius** is everything a fault could touch. The safest blast
radius is one the design makes impossible to widen, instead of one an operator
must remember to keep small.

`internal/chaos.UDPProxy` is an in-process **datagram proxy**: a relay for
[UDP](glossary.md#tcp-and-udp) packets that sits between a test and its
target. These facts keep its radius small:

- It listens on one ephemeral port on `127.0.0.1`
  ([`chaos.go`](../internal/chaos/chaos.go), `NewUDPProxy`). It perturbs only
  datagrams sent to that port.
- It intercepts nothing. It touches no kernel, queueing-discipline or
  firewall state, and it does not affect agent or [tenant](glossary.md#tenant)
  traffic unless you point a test target at the proxy address.
- Only the drill command and the integration self-test import the package.
  The [control plane](glossary.md#control-plane) does not, so no API can
  reach it ([`limitations.md`](limitations.md#built-not-yet-served-edges)
  records this).

Actions against the network are human-gated by design in probectl (a project
[non-negotiable](../CONTRIBUTING.md#non-negotiables)). The injector goes
further: it is not reachable at all.

## How the proxy works

The proxy runs two pumps in one `Run` call:

1. **Downstream to upstream.** It reads a datagram from its listener,
   remembers the sender as the one client, and forwards the datagram to the
   target.
2. **Upstream to downstream.** It reads the target's reply and forwards it to
   the last remembered client.

Each datagram, in each direction, is rolled against the active fault. The roll
has three outcomes ([`chaos.go`](../internal/chaos/chaos.go), `roll`):

1. If `Partition` is set, drop the datagram.
2. Otherwise draw a random number. If it is below `LossPct`, drop the datagram.
3. Otherwise delay it by `LatencyMs` plus or minus a uniform random amount up
   to `JitterMs`, never below zero. A delayed datagram waits in its own
   goroutine, so one slow packet never blocks the pump.

The proxy tracks one client. It is built for probe traffic, one flow or a few,
and a second sender replaces the first as the reply address.

## The fault config (the contract)

```go
chaos.Fault{
    LatencyMs: 200,  // per direction
    JitterMs:  50,   // ± uniform
    LossPct:   30,   // drop probability per datagram
    Partition: false // true = full blackhole
}
```

In words: **latency** delays each datagram, [jitter](glossary.md#jitter) is
the wobble on that delay, **loss** rolls a die per datagram, and a
**partition** is the cable pulled out entirely. Latency and loss apply per
direction, so 50% loss gives about 75% loss on a round trip, and 80 ms of
latency adds at least 160 ms to a round trip when `JitterMs` is 0. Jitter
moves each delay by up to `JitterMs` either way, so with jitter the round-trip
add is a range, not a floor.

Every fault passes `Validate` before it takes effect:

| Field | Accepted range | Test |
| --- | --- | --- |
| `LatencyMs` | 0 to 60,000 | `TestFaultValidation` |
| `JitterMs` | 0 to `LatencyMs` + 100 | `TestFaultValidation` |
| `LossPct` | 0 to 100 | `TestFaultValidation` |

An out-of-range fault fails closed: `NewUDPProxy` refuses to start with it,
and `SetFault` returns an error and keeps the previous fault
(`TestSetFaultRejectsInvalidKeepsPrevious`). Nothing is half-applied. You can
swap the fault while the proxy runs with `SetFault`, which is how a chaos run
flows: healthy baseline, inject, observe, heal, observe. The baseline comes
first because an alert that was already firing before the fault proves
nothing.

## The efficacy self-test

An **efficacy** test asks whether a control does its job, not only whether it
exists. The self-test runs under the `integration` build tag:

```sh
go test -tags=integration ./internal/chaos/ -run Chaos
```

The pattern `Chaos` also matches the three `TestDependencyChaosMatrix…` unit
tests, so five tests run. Two are the self-test:

1. **`TestChaosRunDetectedBySLO`.** Real UDP [canary](glossary.md#canary)
   probes (three datagrams each, 250 ms timeout) flow through the proxy to a
   real echo server on loopback. An [OpenSLO](slo.md#openslo-conformance--conform-do-not-diverge) availability SLO (99% target,
   rolling 7 days; see [slo.md](slo.md)) watches the proxy address. The test
   feeds results into the SLO engine on a compressed clock, one simulated
   minute per probe:
   - **Healthy baseline, 60 probes.** Nothing fires, and attainment is at
     least 0.99.
   - **Partition, 40 probes.** Probes fail for real. An SLO signal (kind
     `slo.burn_rate`, or any signal on the `slo` plane) fires and attainment
     drops below 0.99. This is the multi-window
     [burn-rate](glossary.md#burn-rate) alert: it fires only when a long and
     a short window are both spending the error budget too fast.
   - **Heal, 30 probes.** Attainment recovers above its low point.

   A failure here means the platform did not detect a fault it was shown.
2. **`TestChaosLatencyVisibleInProbeMetrics`.** A 100 ms latency fault, not an
   outage, must still let probes succeed and must raise the average round-trip
   time (`rtt.avg.ms`) by at least 150 ms over the baseline.

The test sets `allow_private_targets` on the probe because the proxy is on
loopback and the canary's private-target guard refuses loopback by default
([`ssrf.go`](../internal/canary/ssrf.go)).

Unit tests (no build tag) pin the injector itself: validation, healthy
pass-through, latency added per direction, partition blackhole and heal, loss
dice rolling, and rejection of an invalid `SetFault`
([`chaos_test.go`](../internal/chaos/chaos_test.go)).

Both self-tests passed at this working tree on 2026-12-06 (10.87 s and
0.22 s). `make test-integration` runs `go test -tags=integration ./...` in each
Go module, which includes this package.

## Dependency-chaos matrix

The UDP proxy proves that probectl detects a known network fault. The
dependency matrix covers the other half: when one of probectl's own
dependencies fails, what stays inside its blast radius, what counter shows it,
and how it recovers.

The matrix is a Go table, `dependencyChaosMatrix`, in
[`dependency_matrix.go`](../internal/chaos/dependency_matrix.go). Each row
names the dependency, the fault, the blast radius, the expected counters or
health signals, the retry and **dead-letter queue** ([DLQ](glossary.md#dlq), the place a message
that keeps failing is parked instead of dropped) behaviour, a recovery
assertion, and the tests that prove the row. Three unit tests check the table:
`TestDependencyChaosMatrixCoversRequiredFaults` (all nine rows exist and carry
their key terms), `TestDependencyChaosMatrixHasRunnableEvidence` (every row
has a package from a fixed list and test patterns that start with `Test`), and
`TestDependencyChaosMatrixReturnsCopy`.

Those tests check the table's shape, and
`TestDependencyChaosMatrixCitesTestsThatExist` checks that every test a row
cites is declared in the cited package: each alternative of its `-run` pattern
must match a `Test` function there. They do not run the cited tests; run them
with `go test <package> -run <test>` when you need the proof.

| Dependency | Faults | Required behaviour | Cited tests |
| --- | --- | --- | --- |
| [Kafka](glossary.md#kafka) producer | Broker unreachable, produce latency spike | Only the publish path is affected. A bounded async buffer returns a counted shed (`bus.ErrPublishShed`) instead of blocking agents or API handlers. A record that never reaches the broker goes back to the caller as an error, so the upstream acknowledgement can retry. A slow broker still completes produces when it answers, and a dead broker cannot deadlock `Close`. | `TestAsyncPublishShedsOnUnreachableBroker`, `TestAsyncPublishLatencyIsolatedFromSlowBroker` |
| In-memory bus | Handler errors, subscriber buffer full | Only the failing subscriber lane retries or sheds. Handler errors redeliver up to a bounded budget, then count as lost. With the opt-in drop policy, overflow returns `ErrMemoryDropped` to the publisher. The default block policy loses nothing when a subscriber can drain. | `TestMemoryRedeliversOnHandlerError`, `TestMemoryDropOverflowDoesNotBlock`, `TestMemoryBlockPolicyLosesNothing`, `TestMemoryDropPolicyReportsLossToPublisher` |
| Time-series database ([TSDB](glossary.md#tsdb)) writer | Transient error, persistent outage, batch flush failure | Writes retry. An exhausted write publishes the original bytes to the DLQ, and a double failure (store and DLQ) returns an error so the bus redelivers. DLQ payloads keep the tenant key, and replay re-ingests them after recovery. | `TestStoreWriteRetriesTransientFailure`, `TestStoreWriteExhaustionDeadLetters`, `TestDLQPublishFailureIsCountedLoss`, `TestDecoupledTrueLossDoesNotCommit`, `TestDeadLetterReplayReingests`, `TestBatchingWriterPropagatesError` |
| Flow, device and [OTLP](glossary.md#otlp) stores | Store failure, exporter failure, tenant registry outage | Each signal path retries or redelivers inside its own tenant-scoped stream. Tenant verification fails closed before any cross-tenant write. Export failures return an error to keep at-least-once redelivery. | `TestFlowWriteRetryDLQParity`, `TestDeviceWriteRetryDLQOnTransientFailure`, `TestOTLPMetricsDeadLettersOnStoreFailure`, `TestOTLPMetricsDropWhenDLQAlsoFails`, `TestOTLPExportConsumer`, `TestOTLPTraceLogExportConsumers`, `TestVerifyBatchTenant` |
| [ClickHouse](glossary.md#clickhouse) | [HTTP](glossary.md#http) (Hypertext Transfer Protocol) 5xx or 429 storm, oversized response, failed migration statement | The shared client opens a circuit breaker and bounds response size, so a telemetry fault cannot become an all-tenant memory or availability failure. A failed migration stops before it records the failed version, and a retry resumes from the last recorded version. | `TestDo_5xxTripsBreaker`, `TestDo_429TripsBreaker`, `TestReadResponseBodyBounded`, `TestStatementFailureStopsAndDoesNotRecord` |
| [Postgres](glossary.md#postgres) metadata writer | Writer failover, writer unavailable | Mutating requests fail closed with `503 writer_unavailable` and a `Retry-After` header, with no partial mutation. Reads keep working, and `/readyz` stays `200` and reports `writes_usable=false`. | `TestWriteFenceDuringFailover` |
| Agent disk buffer | Control-plane outage, partial reconnect, byte cap, corrupt frame tail | Records stay tenant-bound, capped and in first-in-first-out (FIFO) order. An enqueue past the record or byte cap returns `ErrBufferFull` and counts a drop. A corrupt length or an oversized frame reads as a torn tail and is rejected, not replayed. | `TestBufferDrainAfterDisconnect`, `TestBufferPartialDrainKeepsRemainder`, `TestBufferByteBoundRejectsAndCounts`, `TestReadFrame_CorruptLengthIsTornTail`, `TestReadFrame_JustOverCapRejected`, plus the drill |
| Memory pressure | Cardinality flood, oversized label set, oversized ClickHouse response | The owning limiter drops noisy identities and counts them. Quiet tenants and known series keep flowing. Rejected identities and oversized responses are counted, not retried indefinitely. | `TestCardinalityLabelCaps`, `TestCardinalityCapFloodIsolatesTenants`, `TestReadResponseBodyBounded`, plus the drill |
| Control-plane replica | One replica restarts or dies during result-derived view updates | Shared side effects stay single-consumer. Each replica rebuilds its read views from its own consumer group, so losing a pod cannot split the shared fan-out. | `TestResultFanUsesPerReplicaViewGroup`, `TestResultFanDefaultGroupStaysShared`, plus the drill |

The Postgres row's lifecycle cell follows the code: when a tenant's status
lookup fails and the replica has no cached status for it, the `/v1` gate
answers `503 unavailable` (it fails closed), and a replica with a cached status
serves the last known one ([`tenantstatus.go`](../internal/control/tenantstatus.go);
`TestTenantLifecycleFailsClosedOnStatusError`). The replica row cites
`TestMediumHAReferenceRequiresDurableBackends` for the medium reference
topology, which ships three replicas and a pod disruption budget
([`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml)).

## Executable dependency drill

`make chaos-dependency-drill` is the local, non-production harness for the
matrix rows that need a real injection, not only a unit proof. The target runs
`go run ./cmd/probectl-chaos-dependency-drill`. The command:

1. **Disk full.** Opens a real agent buffer capped at 1,000 records and 220
   bytes, then enqueues three 100-byte records. The third does not fit, so the
   buffer rejects it with `ErrBufferFull` and counts it. The drill then drains
   the buffer and checks that every accepted record comes back out.
2. **Memory pressure.** Builds a cardinality limiter with a cap of two series
   per agent. It sends five distinct series from a noisy tenant, which admits
   two and drops three. It then sends one series from a quiet tenant and checks
   that it is admitted.
3. **Pod kill.** Starts a disposable worker process (the same binary with
   `-worker`), sends it one message that it acknowledges, sends a second
   message and kills the worker with `SIGKILL` (the Unix signal that ends a process at once and cannot be caught) before it acknowledges, starts a
   fresh worker, and resends the in-flight message by hand. Both the resent
   message and a new one must be acknowledged.
4. **Dependency outage.** Starts a loopback TCP listener, probes it, closes it,
   checks that the probe now fails, restarts it on the same address, and checks
   that the probe succeeds.

It then requires four recovery assertions to hold, one per leg, and prints one
stable evidence row. If any assertion fails, the command exits non-zero with an
error and prints no row. The run below is real: it is the command's output on
2026-12-06, and it matches the row this page carried before the rewrite.

```sh
go run ./cmd/probectl-chaos-dependency-drill
```

```text
CHAOS_DEPENDENCY_RESULT disk_full_enqueued=2 disk_full_rejected=1 disk_full_dropped=1 disk_full_bytes=208 disk_full_recovery_drained=2 memory_pressure_admitted=2 memory_pressure_dropped=3 memory_pressure_quiet_admitted=1 pod_kill_killed=1 pod_kill_restarts=1 pod_kill_requeued=1 pod_kill_recovered_acks=2 dependency_healthy=1 dependency_outage_failed=1 dependency_recovered=1 recovery_assertions=4
```

| Counter | Meaning |
| --- | --- |
| `disk_full_enqueued`, `disk_full_rejected`, `disk_full_dropped` | Records the buffer accepted, refused at the cap, and counted as dropped |
| `disk_full_bytes` | Bytes on disk after the cap was hit: two 100-byte records plus their frame headers |
| `disk_full_recovery_drained` | Records drained afterwards. It equals `disk_full_enqueued` when recovery is complete. |
| `memory_pressure_admitted`, `memory_pressure_dropped` | Series from the noisy tenant that passed and that the limiter dropped |
| `memory_pressure_quiet_admitted` | Series from the quiet tenant that passed during the flood |
| `pod_kill_killed`, `pod_kill_restarts` | Workers killed and workers started again |
| `pod_kill_requeued` | Set to 1 by the driver after the kill. It is not read from a queue (see the note below). |
| `pod_kill_recovered_acks` | Acknowledgements from the new worker: the resent message and a new one |
| `dependency_healthy`, `dependency_outage_failed`, `dependency_recovered` | Probe results before, during and after the outage |
| `recovery_assertions` | Legs that passed. It must be 4. |

The `chaos-dependency-drill` job in
[`ci.yml`](../.github/workflows/ci.yml) runs `make chaos-dependency-drill` in
a full-scope CI run, and `verify-all` lists it among the jobs it needs.

The job passes or fails on the command's exit status. That status depends on
the four assertions and on every leg completing. Two of them check exact
counts, because the drill injects exactly one pod kill and one dependency
outage: one kill, one restart, one requeue, one failed and one recovered
dependency call. A wrong number fails the job, not only a missing one.

`TestDependencyDrillPrintsCounters` runs the same drill under `go test`. It
asserts the counter relationships and that each key is present in the row.

The drill is local by design: it uses disposable processes, loopback services
and test data. That makes the real-stack proof for this feature
(`real_stack_proof` on F47 in [`capabilities.yaml`](../capabilities.yaml))
`none_by_design`. The
[limitations page](limitations.md#built-not-yet-served-edges) describes the
served-surface boundary.

Note on `pod_kill_requeued`: the drill does not run a queue. The parent
process sets the counter after it kills the worker, then resends the message
itself. The counter records that the drill did this, not that a broker
redelivered the message.

A real broker's requeue is proven separately, against the [Kafka](glossary.md#kafka)
broker of the integration stack
([`requeue_integration_test.go`](../internal/chaos/requeue_integration_test.go)).
A worker process in a consumer group receives a record and is killed with
`SIGKILL` inside its handler, more than one 5-second commit interval later.
A new worker process in the same group then receives the same broker record
(the same delivery ID) and acknowledges it. The consumer commits only what a
handler has finished, so the dead worker's record was never committed. The
test fails if a record is marked done before its handler runs.

## Stream faults (TCP and HTTP)

Datagram dice do not describe how a TCP or HTTP path fails, because there the
unit is the connection. `TCPProxy`
([`stream.go`](../internal/chaos/stream.go)) forwards each connection pointed
at its loopback listener, applying the fault current when that connection
arrived:

| Field | Effect |
| --- | --- |
| `reset_pct` | Resets this share of new connections (0 to 100) as soon as they are accepted, before any byte passes. An `http` test fails. A connect-only `tcp` test usually still succeeds, because the TCP handshake has completed; on a busy host the reset can overtake it. |
| `latency_ms` | Delays each forwarded chunk, in both directions, by 0 to 60,000 milliseconds. |
| `cut_after_bytes` | Resets a connection once this many reply bytes have reached the client: a stream that dies mid-response. `0` never cuts. |

`Stats` counts accepted, reset and cut connections. A cleared fault restores
the path for the next connection. The proxy follows the same blast-radius
rules as the UDP one.

`TestStreamFaultsAreSeenByTheCanaries`
([`stream_test.go`](../internal/chaos/stream_test.go)) runs the product's own
`tcp` and `http` probes through it:

- A reset fails the `http` probe.
- A reply cut after 4 KiB of a 64 KiB body fails the `http` probe with
  `response body ended early`.
- 200 ms of latency shows as at least 400 ms of `http.total.ms`.
- A cleared fault passes both probes.

The cut case found a defect, fixed with this work. The `http` probe drained
the body but ignored its read error, so a reply cut partway counted as a
success with fewer bytes.

## Using it against your own stack

Point any echo-path test at a proxy you start in your own harness. The
proxy listens on `127.0.0.1`, so the probe must run on the same host.

```go
proxy, _ := chaos.NewUDPProxy("your-echo-target:9999", chaos.Fault{})
go proxy.Run(ctx)
// create a probectl udp test with target = proxy.Addr()
proxy.SetFault(chaos.Fault{LossPct: 50, LatencyMs: 200}) // chaos on
```

A probectl test aimed at a loopback proxy needs the per-test
`allow_private_targets` override; see
[Configuration](configuration.md) for when to set it. Check the errors that
the snippet ignores (`NewUDPProxy`, `SetFault`, `Run`) in real code.

## Out of scope by design

- Cluster-level chaos orchestration, such as killing pods or nodes. probectl
  validates the dependency failure contract above and leaves orchestration to
  a dedicated tool.
- Any always-on or API-reachable injection.
