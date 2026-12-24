# Runbook: probectl self-alerts

> - **Kind:** Operations
> - **What it is:** The first-response procedure for each [alert](../glossary.md#alert) that probectl ships to watch itself: the [control plane](../glossary.md#control-plane) pack and the one alert in the [eBPF](../glossary.md#ebpf) agent chart.
> - **Why it exists:** An alert tells you that a number crossed a line. It does not tell you what the number measures, how long it must stay across the line, or what to check first. This page gives all three for every alert, taken from the rule files themselves.
> - **Use it when:** One of these alerts fires, a `runbook_url` annotation sends you here, or you want to know what an alert reads before you turn the rule pack on.
> - **Read before:** [Supportability](../supportability.md#alerts-that-ship) — which series probectl exposes and what the repository proves about the rule pack.
> - **Read after:** [Dead-letter replay](../ops/dead-letter-replay.md) — the procedure `ProbectlDLQGrowth` sends you to, and [Region failover](region-failover.md) for `ProbectlWritesPaused`.

## How the alerts work

An **alert rule** is a [Prometheus](../glossary.md#prometheus) expression plus a `for:` duration. Prometheus is the monitoring system that scrapes and stores probectl's `/metrics`. It evaluates the expression on a schedule. When the expression is true, the alert is pending. When it has stayed true for the whole `for:` time, the alert fires and Prometheus sends it to Alertmanager, the Prometheus component that routes alerts to people. probectl ships its rules as a `PrometheusRule` object, a resource of the Prometheus Operator (a [Kubernetes](../glossary.md#kubernetes) add-on that manages Prometheus), in two [Helm](../glossary.md#helm) charts: the control-plane chart ([`prometheusrule.yaml`](../../deploy/helm/probectl/templates/prometheusrule.yaml)) and the agent chart ([`prometheusrule.yaml`](../../deploy/helm/probectl-agent/templates/prometheusrule.yaml)). The switches, which profile turns them on, and what the repository tests are in [Supportability](../supportability.md#alerts-that-ship).

Each rule has the same four parts:

- **Labels.** `severity` (`critical` or `warning`) and `probectl_component` (the part of probectl the alert is about). Route on these in Alertmanager.
- **Thresholds.** Every number and duration in an expression comes from `metrics.prometheusRule.thresholds` in the chart values, so you change a threshold with a Helm value and not by editing the template. The table below names each key.
- **Series.** The rules read series that the [control plane](../glossary.md#control-plane) registers on `GET /metrics`. `TestRunOpsPrometheusRuleMetricsAreRegistered` ([`prometheusrule_contract_test.go`](../../cmd/probectl-control/prometheusrule_contract_test.go)) fails when one of the eight run-operations alerts names a series that no code registers. The two process series, `probectl_build_info` and the `probectl_self_*` pair, are written by [`metrics.go`](../../internal/metrics/metrics.go) lines 163-186.
- **Runbook link.** The `runbook_url` annotation is `metrics.prometheusRule.runbookBaseURL` plus the lower-case alert name as an anchor, so every section heading below is the exact alert name. Do not rename a heading without changing the template.

The series carry no [tenant](../glossary.md#tenant) label ([`metrics.go`](../../internal/metrics/metrics.go) lines 10-13). `probectl_tenant_quarantined` carries a `reason` label and never a tenant. The rules only raise alerts in your Prometheus. Nothing in either chart acts on an alert.

The bus counters are in [The bus counters](../ops/data-plane.md#the-bus-counters). Keys outside the chart values are in [Configuration](../configuration.md).

## First checks

Run these before any alert-specific step. They separate "probectl is unhealthy" from "Prometheus cannot see probectl".

1. Confirm the control plane answers. `-f` makes `curl` exit non-zero on an [HTTP](../glossary.md#http) (Hypertext Transfer Protocol) error status.

   ```sh
   curl -fsS https://<probectl-host>/healthz
   curl -fsS https://<probectl-host>/readyz
   ```

   `/readyz` returns `503` when the database does not answer a ping within 3 seconds, or while the process drains ([`handlers.go`](../../internal/control/handlers.go) lines 33-70). It stays `200` when only writes are fenced.

2. Confirm Prometheus can scrape `/metrics`. An anonymous scrape gets `401` unless the request carries `PROBECTL_METRICS_SCRAPE_TOKEN` as a bearer token (a secret sent in an `Authorization: Bearer` header) ([`handlers.go`](../../internal/control/handlers.go) lines 107-141; [Configuration](../configuration.md)). When the chart's `ServiceMonitor` is enabled, create a random token in the Secret named by `metrics.serviceMonitor.authorizationSecret.name` under the configured key. The chart references that same Secret from both the control container and the Prometheus Operator's scrape `authorization.credentials` ([`servicemonitor.yaml`](../../deploy/helm/probectl/templates/servicemonitor.yaml)); the Operator must be able to read it in the ServiceMonitor namespace. Check that the `NetworkPolicy` (the Kubernetes object that limits which pods may connect) admits Prometheus's namespace; the strict profile adds a `monitoring` namespace selector ([`values-strict.yaml`](../../deploy/helm/probectl/values-strict.yaml) lines 73-82).

3. Check recent deploys, configuration changes and dependency outages before you raise a tenant-facing [incident](../glossary.md#incident).

## The alerts

The numbers in parentheses are the default values of the named Helm keys, from [`values.yaml`](../../deploy/helm/probectl/values.yaml) lines 568-596 (agent chart: [`values.yaml`](../../deploy/helm/probectl-agent/values.yaml) lines 374-375). Keys ending in `For` set the `for:` duration.

| Alert | Severity | Component | Fires when | Thresholds (default) |
| --- | --- | --- | --- | --- |
| [`ProbectlSelfMetricsMissing`](#probectlselfmetricsmissing) | critical | `control-plane` | no `probectl_build_info` sample for the window | `noSelfMetricsFor` (`5m`) is both the window and `for:` |
| [`ProbectlHighGoroutines`](#probectlhighgoroutines) | warning | `control-plane` | `max(probectl_self_goroutines)` above the limit | `highGoroutines` (`5000`), `highGoroutinesFor` (`10m`) |
| [`ProbectlHighMemory`](#probectlhighmemory) | warning | `control-plane` | `max(probectl_self_mem_sys_bytes)` above the limit | `highMemoryBytes` (`4294967296`, 4 GiB), `highMemoryFor` (`10m`) |
| [`ProbectlWritesPaused`](#probectlwritespaused) | critical | `cluster` | `min(probectl_cluster_writes_usable)` below 1 | `writesPausedFor` (`2m`) |
| [`ProbectlReplicaLagHigh`](#probectlreplicalaghigh) | warning | `cluster` | `max(probectl_cluster_replica_lag_seconds)` above the limit | `replicaLagSeconds` (`30`), `replicaLagFor` (`5m`) |
| [`ProbectlDLQGrowth`](#probectldlqgrowth) | critical | `ingest` | dead-letter counters grew by more than the limit in the window | `dlqGrowthWindow` (`5m`), `dlqGrowthEvents` (`0`), `dlqGrowthFor` (`2m`) |
| [`ProbectlBusShedOrHandlerErrors`](#probectlbusshedorhandlererrors) | critical | `bus` | bus shed, handler-error or in-memory loss counters grew by more than the limit | `busErrorWindow` (`5m`), `busErrorEvents` (`0`), `busErrorFor` (`2m`) |
| [`ProbectlBusConsumerLag`](#probectlbusconsumerlag) | critical | `bus` | a consumer's backlog stays above the limit, or the broker does not say how large it is | `busConsumerLagRecords` (`50000`), `busConsumerLagFor` (`15m`) |
| [`ProbectlClickHouseWriteOrBreakerFailures`](#probectlclickhousewriteorbreakerfailures) | critical | `clickhouse` | span or log insert errors or breaker trips grew, or a breaker is open | `clickhouseFailureWindow` (`5m`), `clickhouseFailureEvents` (`0`), `clickhouseFailureFor` (`2m`) |
| [`ProbectlAgentDarkFleet`](#probectlagentdarkfleet) | warning | `agents` | registered agents exist and the stale-heartbeat fraction is above the limit | `agentDarkFleetFraction` (`0.25`), `agentDarkFleetFor` (`10m`) |
| [`ProbectlFairnessShedOrRejected`](#probectlfairnessshedorrejected) | warning | `fairness` | shed units or rejected queries grew by more than the limit | `fairnessWindow` (`5m`), `fairnessEvents` (`0`), `fairnessFor` (`5m`) |
| [`ProbectlWORMExportGap`](#probectlwormexportgap) | critical | `audit` | seconds since the last successful audit export above the limit | `wormExportGapSeconds` (`7200`), `wormExportGapFor` (`10m`) |
| [`ProbectlWORMExportFailures`](#probectlwormexportfailures) | warning | `audit` | an audit export cycle failed inside the window | `wormExportFailureWindow` (`2h`), `wormExportFailures` (`0`), `wormExportFailureFor` (`2m`) |
| [`ProbectlWORMSignatureFailures`](#probectlwormsignaturefailures) | critical | `audit` | verification failures grew by more than the limit | `wormVerifyFailureWindow` (`5m`), `wormVerifyFailures` (`0`), `wormVerifyFailureFor` (`2m`) |
| [`ProbectlTenantQuarantined`](#probectltenantquarantined) | critical | `isolation` | any tenant is quarantined on any replica | `tenantQuarantinedFor` (`1m`) |
| [`ProbectlEBPFChannelCertExpiring`](#probectlebpfchannelcertexpiring) | warning | `ebpf-agent` | an agent's channel certificate has less than the limit left | `channelCertExpirySeconds` (`21600`), `channelCertExpiryFor` (`10m`), in the agent chart |

A threshold of `0` events means "any increase". `increase(x[5m]) > 0` is true when a counter rose at all inside the window, so a single dead letter fires `ProbectlDLQGrowth` after its `for:` time. Raise an `...Events` key only after you know the baseline noise of your deployment.

Where a rule uses `or vector(0)`, a series that does not exist counts as zero. That is how a deployment on the [Kafka](../glossary.md#kafka) bus does not fire on the `probectl_bus_memory_*` series, which exist only on the in-process bus.

### ProbectlSelfMetricsMissing

**What it means.** Prometheus has no sample of `probectl_build_info` for the window. The expression is `absent_over_time(probectl_build_info[5m])` with `for: 5m`, so the alert fires about ten minutes after the last sample, not five.

**What happens inside.** The control plane always writes `probectl_build_info{version,commit} 1` at the top of its `/metrics` answer ([`metrics.go`](../../internal/metrics/metrics.go) lines 163-165). The series vanishes when the process is down, when the scrape fails, or when the scrape returns `401`.

**What to check.**

1. Is the pod running? Run the [First checks](#first-checks).
2. Does the scrape reach the pod? Check the `ServiceMonitor` selector labels against `metrics.serviceMonitor.labels`, the scrape `scheme` and `tlsConfig`, and the `NetworkPolicy`.
3. Does the scrape carry the bearer token? A `401` also removes the series.

Until this alert clears, every other probectl alert is blind: they read the same scrape.

### ProbectlHighGoroutines

**What it means.** The control plane has more live goroutines (Go's lightweight threads) than `highGoroutines` for `highGoroutinesFor`. The rule reads `max(probectl_self_goroutines)`, so it fires if any one replica is over the line.

**What happens inside.** `probectl_self_goroutines` is `runtime.NumGoroutine()`, the same value as `go_goroutines`, published twice so the rule has a probectl-named series ([`metrics.go`](../../internal/metrics/metrics.go) lines 180-186).

**What to check.** The control plane has no profiling endpoint, so work from the series it exports: `go_goroutines` (the same value), `go_threads` and `go_memstats_heap_alloc_bytes` on `/metrics` ([`metrics.go`](../../internal/metrics/metrics.go) lines 175-178). Find the replica that reports the high value, then compare the rise with ingest and query load, outbound integrations that are failing, and the `probectl_bus_*` and `*_dead_lettered_total` series.

### ProbectlHighMemory

**What it means.** The control-plane process has obtained more than `highMemoryBytes` from the operating system for `highMemoryFor`.

**What happens inside.** `probectl_self_mem_sys_bytes` is Go's `MemStats.Sys`: bytes obtained from the operating system, not the live heap and not the container's resident set ([`metrics.go`](../../internal/metrics/metrics.go) line 186).

**What to check.** Compare `go_memstats_heap_alloc_bytes` (the live heap) with `go_memstats_sys_bytes`. Look for large query bursts, unbounded backlog growth, and recent changes that raised label cardinality.

### ProbectlWritesPaused

**What it means.** Cluster fencing reports that writes are not usable on at least one replica. The rule is `min(probectl_cluster_writes_usable) < 1` for `writesPausedFor`.

**What happens inside.** The gauge is `1` when the cluster manager reports `WritesUsable`, and `0` when writes are fenced. A deployment with no cluster manager reports `1` forever, so this alert never fires in single-region mode ([`selfobservability_metrics.go`](../../internal/control/selfobservability_metrics.go) lines 31-42). Reads keep working: `/readyz` stays `200` while writes are fenced ([`handlers.go`](../../internal/control/handlers.go) lines 75-80).

**What to check.** Mutable workflows must stay paused until the writer endpoint and promotion epoch are healthy. Verify the writer endpoint, the promotion epoch and database reachability. If you are failing over, continue in [Region failover](region-failover.md); its [step 5](region-failover.md#5-verify-that-writes-resumed) shows how to confirm writes resumed. Background: [Multi-region](../multi-region.md).

### ProbectlReplicaLagHigh

**What it means.** The observed [Postgres](../glossary.md#postgres) replica replay lag (how far behind the primary the replica is in replaying changes, in seconds) is above `replicaLagSeconds` for `replicaLagFor`.

**What happens inside.** `probectl_cluster_replica_lag_seconds` is the reader's `LagSeconds` from the cluster manager. It reports `0` when the replica has no reader to measure, including single-region deployments ([`selfobservability_metrics.go`](../../internal/control/selfobservability_metrics.go) lines 42-55).

**What to check.** Check replication health before you fail over. With asynchronous replication the lag becomes the data you can lose, so do not promote until you know it. [Region failover, step 1](region-failover.md#1-check-how-far-behind-the-standby-is) shows how to read the standby's position.

### ProbectlDLQGrowth

**What it means.** A pipeline could not store a payload and parked it on a [dead-letter topic](../ops/dead-letter-replay.md#what-a-dead-letter-is). The rule sums `increase()` over every series matching `probectl_(pipeline|otlp)_.+_dead_lettered_total` for `dlqGrowthWindow` and compares the sum with `dlqGrowthEvents`.

**What happens inside.** Each ingest pipeline registers `probectl_pipeline_<signal>_dead_lettered_total` ([`integrity_ledger.go`](../../internal/pipeline/integrity_ledger.go) line 78). Each [OTLP](../glossary.md#otlp) pipeline registers `probectl_otlp_<signal>_dead_lettered_total` ([`otlpdlq.go`](../../internal/pipeline/otlpdlq.go) line 69). A counter rises after the store write exhausted its retries and the record reached the dead-letter topic.

**What to check.** Stop the source error first: the usual cause is a store that is down or rejecting writes. Then replay, deliberately and tenant by tenant, with [Dead-letter replay](../ops/dead-letter-replay.md). Never bulk-replay across tenants, and check the original tenant scope first.

**What it does not cover.** The `*_dropped_total` counters, which count payloads lost when the store write and the dead-letter publish both failed, have no rule in the pack ([`prometheusrule.yaml`](../../deploy/helm/probectl/templates/prometheusrule.yaml) lines 67-77). Add your own rule if you need one.

### ProbectlBusShedOrHandlerErrors

**What it means.** The result bus shed records, lost in-memory records, or handlers returned errors. The rule adds the `increase()` of five series over `busErrorWindow`: `probectl_bus_shed`, `probectl_bus_handler_errors`, `probectl_bus_memory_dropped`, `probectl_bus_memory_handler_lost` and `probectl_bus_memory_handler_errors`.

**What happens inside.** The `probectl_bus_*` series other than `probectl_bus_memory_*` are registered when the bus transport reports counters. The `probectl_bus_memory_*` series exist only on the in-process `memory` bus ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1575-1634). Cumulative counts are exposed as Prometheus counters for `increase()`; current buffer depth remains a gauge.

**What to check.** Meanings of each counter, and what to do when each rises, are in [The bus counters](../ops/data-plane.md#the-bus-counters) and [What to do when a counter rises](../ops/data-plane.md#what-to-do-when-a-counter-rises). Treat the alert as delivery pressure until producers retry cleanly: confirm producers retry, consumers run, and no broker or backpressure setting discards data. The series `probectl_bus_consumer_lag_max` exists, but no rule in the pack reads it; add your own rule if you need one ([The bus counters](../ops/data-plane.md#the-bus-counters)).

### ProbectlBusConsumerLag

**What it means.** Records wait on the bus because a consumer in the control plane is too slow or has stopped, or the broker did not answer how many wait. The rule is true when `probectl_bus_consumer_lag_max` is above `busConsumerLagRecords`, or `probectl_bus_consumer_lag_unavailable` is `1`, for `busConsumerLagFor`.

**What happens inside.** Every 30 seconds each consumer asks its broker for its own backlog: [Kafka](../glossary.md#kafka)'s committed offset against the end of each partition, or JetStream's pending and unacknowledged counts ([`lag.go`](../../internal/bus/lag.go)). The question does not depend on the consumer receiving anything, so one that hangs shows. The gauge is the largest backlog of any consumer in the process.

**What to check.** The console shows older data than it seems until the backlog drains. Look for store errors first ([`ProbectlClickHouseWriteOrBreakerFailures`](#probectlclickhousewriteorbreakerfailures)), then for a handler that keeps failing (`probectl_bus_handler_errors`), then for a control plane that is short of CPU. On Kafka, a record whose handler failed also holds back the committed offset behind it. Restarting a hung replica makes the broker hand its records to another. Records older than the broker's retention are deleted whether or not they were read.

### ProbectlClickHouseWriteOrBreakerFailures

**What it means.** [ClickHouse](../glossary.md#clickhouse) writes failed, or a ClickHouse circuit breaker (a guard that stops calls to a failing service for a while) tripped or is open. The rule is true when either part holds:

- over `clickhouseFailureWindow`, the summed `increase()` of every `probectl_.*store_.*_insert_errors_total` series and every `probectl_clickhouse_.*_breaker_(trips|short_circuits)_total` series is above `clickhouseFailureEvents`; or
- any `probectl_clickhouse_.*_breaker_open` gauge is above `0`.

**What happens inside.** Only the [OpenTelemetry](../glossary.md#opentelemetry) stores for spans and logs register insert-error counters, `probectl_otelstore_spans_insert_errors_total` and `probectl_otelstore_logs_insert_errors_total` ([`clickhouse.go`](../../internal/store/otelstore/clickhouse.go) lines 273 and 307-309). Breaker trip and short-circuit counts are Prometheus counters; the current open state is a gauge. They cover the `path` and `flow` planes ([`serve_runtime.go`](../../cmd/probectl-control/serve_runtime.go) line 457; [`builders.go`](../../cmd/probectl-control/builders.go) lines 1720-1752), and each series covers every ClickHouse endpoint that plane uses: the pooled one and each data plane a siloed or hybrid tenant is routed to ([`chclient.go`](../../internal/store/chclient/chclient.go), `Stats`). The series do not name the endpoint. A `breaker_open` value of `1` means that some endpoint's breaker is open, or the pooled one is half-open.

**What to check.** High-cardinality telemetry may be missing even when the [API](../glossary.md#api) (application programming interface) answers. Check ClickHouse reachability, disk and parts pressure, schema migration state, per-silo routing, and whether the breaker is still open. Do not call telemetry complete until the breaker is closed and the error counters stop rising. Replay, if needed, is in [Dead-letter replay](../ops/dead-letter-replay.md).

### ProbectlAgentDarkFleet

**What it means.** More than `agentDarkFleetFraction` of the registered agents have a stale heartbeat, and at least one agent is registered. The rule is `(probectl_agent_registry_expected > 0) and (probectl_agent_registry_dark_fraction > X)` for `agentDarkFleetFor`, where `X` is `agentDarkFleetFraction` (default `0.25`).

**What happens inside.** Every ten seconds at most, the control plane reads the aggregate view `provider_agent_fleet_counts` as the provider role. It sums `agents_total` and `agents_online`, where online means a heartbeat inside a five-minute window. It publishes `expected`, `heartbeat_fresh` and `dark_fraction = (expected - fresh) / expected`. The gauges carry no tenant labels or host names ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1642-1718). On a read error the gauges keep the last good values, so a database outage can leave them flat instead of moving.

**What to check.** Treat it as a coverage outage. Check that agents can still reach the control plane's [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls)) listener, that the last rollout did not strand a cohort, and that heartbeats are arriving. [Staged fleet rollout](../ops/fleet-rollout.md#when-a-wave-halts) lists the halt reasons, including `no heartbeat for ... dark after upgrade?`.

### ProbectlFairnessShedOrRejected

**What it means.** The fairness gate shed ingest units or rejected queries. The rule adds the `increase()` of `probectl_fairness_shed_units_total` and `probectl_fairness_queries_rejected_total` over `fairnessWindow`.

**What happens inside.** `/metrics` carries the sums across all tenants and meters, without tenant labels ([`selfobservability_metrics.go`](../../internal/control/selfobservability_metrics.go) lines 57-84). Per-tenant series go to the time-series database ([Fairness](../fairness.md#metrics)).

**What to check.** Shedding is a pressure valve, not a fault by itself. Confirm whether one tenant or workload is noisy, and verify that quiet tenants still receive their capacity. Tune limits only after you have shown that the gate protected the shared platform and the current limits are too low for the deployment size. The limits and how to change them are in [Fairness](../fairness.md#policies-and-overrides).

### ProbectlWORMExportGap

**What it means.** The provider audit exporter has not finished a successful export-and-verify cycle for longer than `wormExportGapSeconds`. The rule compares `time()` with the freshest `probectl_audit_worm_last_success_unix_seconds` across replicas of the same service for `wormExportGapFor`; it retains `namespace`, `service` and other deployment labels so one healthy installation cannot hide another's gap. An idle replica reports zero until it wins the export lease and must not page while another replica is exporting. `wormExportGapSeconds` defaults to `7200` and should stay above the `PROBECTL_AUDIT_WORM_INTERVAL` export cadence. [WORM](../glossary.md#worm) means write once, read many: the provider audit chain is exported as signed segments to a write-once volume ([Audit log](../audit.md#the-signed-copy-of-the-provider-stream)).

**What happens inside.** Each cycle exports up to eight pages of events, then runs a read-only probe for more. A cycle that drains everything and verifies the chain sets the timestamp. A cycle that stops at the page limit with events left sets `probectl_audit_worm_lagging=1`, adds one to `probectl_audit_worm_lagged_cycles_total`, and leaves the timestamp where it was ([`worm.go`](../../internal/audit/worm.go) lines 316-343 and 408-418; [Configuration](../configuration.md)). A partial catch-up is therefore not a fully current off-database trail: when the gap passes `wormExportGapSeconds` and `wormExportGapFor` elapses, the alert fires at critical severity.

The exporter exists only when `PROBECTL_AUDIT_WORM_DIR` is set ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1429-1436). If it is unset, the series is absent and `ProbectlWORMExportGap` can never fire. When it is set, the exporter runs only on the replica that holds the singleton lease, the cluster-wide lock that lets one replica run each background job ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1436-1442; [High availability](../ha.md#leased-singleton-background-loops)). Every replica of that deployment registers the gauge, and a replica that has never exported reports `0` ([`worm.go`](../../internal/audit/worm.go) lines 244-246). The expression then evaluates to the current Unix time, which is above the threshold. In a multi-replica deployment, check which replica is firing before you investigate: the exporting replica is the one where `probectl_cluster_singleton_lease_holder` is `1`.

**What to check.** Check object-store or volume reachability and free space, the volume's retention and object-lock posture, `PROBECTL_AUDIT_WORM_INTERVAL`, and access to the persisted signing key. A signing public key that does not match the configured one also stops the export: the exporter refuses to start a cycle, which raises `probectl_audit_worm_export_failures_total` and [`ProbectlWORMExportFailures`](#probectlwormexportfailures) first ([`worm.go`](../../internal/audit/worm.go) lines 485 and 573-580). Do not prune any audit rows from the database until the export is current. How the export works and what a full volume does: [Audit log](../audit.md#when-the-worm-volume-cannot-be-written).

### ProbectlWORMExportFailures

**What it means.** An export cycle of the provider audit trail ended in an error inside `wormExportFailureWindow`. The window covers two default cycles, so the alert stays on until one succeeds. If none does, [`ProbectlWORMExportGap`](#probectlwormexportgap) follows.

**What happens inside.** A cycle that cannot read the source, write a segment or start with the configured key raises `probectl_audit_worm_export_failures_total` and leaves the cursor where it was, so the next cycle exports the same events ([`worm.go`](../../internal/audit/worm.go)). Nothing is lost while the rows stay in the database.

**What to check.** The control-plane log names the error. The usual causes are a full or read-only volume, storage that refuses the write, and a signing key that does not match the archive. Do not prune audit rows until a cycle succeeds.

### ProbectlWORMSignatureFailures

**What it means.** Verification of the signed WORM segments or of the provider SQL chain failed. The rule takes the `increase()` of `probectl_audit_worm_chain_failures_total`, which counts every failed verification once, over `wormVerifyFailureWindow`.

**What happens inside.** Each cycle verifies the signed segments, then re-verifies the retained SQL chain ([`worm.go`](../../internal/audit/worm.go) lines 316-372). Either failure calls `recordVerifyFailure`, which always raises `chain_failures_total`, and also raises `signature_failures_total` when the error text contains "signature" ([`worm.go`](../../internal/audit/worm.go) lines 429-437). So the signature counter tells you which of the failures were bad signatures. The counters are registered at [`worm.go`](../../internal/audit/worm.go) lines 236-239.

**What to check.** Treat it as possible tampering, a missing object or a rewritten SQL row until you explain it. Preserve the object-store contents before you change anything, verify with the persisted public key, and treat missing or corrupt segments as audit-integrity incidents. Restarting does not clear a chain failure. Follow [Incident response: preserve evidence](../security/incident-response.md#preserve-evidence-before-you-remediate).

### ProbectlTenantQuarantined

**What it means.** At least one replica holds a siloed or hybrid tenant in quarantine. The rule is `sum by (reason) (probectl_tenant_quarantined) > 0` for `tenantQuarantinedFor`, so one alert fires per `reason`.

**What happens inside.** With `PROBECTL_SILO_FAILURE_MODE=quarantine` (the default is in [Configuration](../configuration.md)), a replica that cannot prove a tenant's isolation targets at startup quarantines that tenant instead of refusing to start. The routing layer then refuses every read and write of that tenant; its users get HTTP `503` with code `tenant_quarantined`; its bus lanes wait unconsumed; its erasure is refused; every other tenant runs normally. Quarantine is per replica. [Isolation: quarantine](../isolation.md#quarantine-one-tenant-fails-the-rest-run) explains the mechanism, and [Configuration](../configuration.md) holds the setting. The gauge `probectl_tenant_quarantined{reason}` counts tenants by reason, never by tenant ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1755-1764).

The `reason` label names the failed precondition. The cause and fix come from the supervisor ([`quarantine.go`](../../ee/silo/quarantine.go) lines 520-540 and 471-478):

| `reason` | Cause | Fix |
| --- | --- | --- |
| `residency_plane_missing` | The tenant's residency plane is not in `PROBECTL_DATAPLANES`. | Add the plane back, with its entries in `PROBECTL_DATAPLANE_BASIC_AUTH_FILES` and `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES`, and roll the control plane. |
| `residency_plane_unreachable` | The plane's ClickHouse could not be reached to prove the reader scope. | Restore connectivity (Domain Name System ([DNS](../glossary.md#dns)), TLS trust, firewall, server health). The supervisor releases the tenant without a restart. |
| `reader_credential_missing` | The reader login has no credential for the plane. | Add the plane to `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` and roll the control plane. |
| `reader_scope_unproven` | The plane answered, but the reader row policy and grants could not be installed or proven. | Grant the control login `SELECT ON *.* WITH GRANT OPTION`, and keep the reader login SQL-created and `SELECT`-only. The supervisor releases the tenant without a restart. |
| `silo_schema_catchup_failed` | The siloed tenant's Postgres schema could not be brought to the current shape. | Fix the precondition the catch-up statement names (usually the migration login, `PROBECTL_MIGRATE_DATABASE_URL`). The supervisor retries and releases the tenant without a restart. |
| `silo_schema_incomplete` | A tenant-owned table every silo must carry is missing from the tenant's schema, for example dropped after it was proven. Without the guard the table would resolve to the pooled `public` table. | Restore the table, for example from backup, or roll the control plane: its startup catch-up recreates missing tables empty. The supervisor never recreates them itself. It releases the tenant once the schema is complete. |
| `residency_store_unaccounted` | The tenant's residency plane neither pins nor declares in-region one of the stores that hold its data (Postgres, objects, bus or metrics). Serving it would keep that data outside its residency. The detail names the stores. | Pin the object store to the plane (`PROBECTL_DATAPLANE_OBJECTSTORE_DIRS`) or, when the deployment's shared service runs in the plane's region, declare it in `PROBECTL_DATAPLANE_IN_REGION`. Then roll the control plane: this is configuration, cleared only by a restart. |

**What to check.** Open the provider console's quarantined-tenants list, or call `GET /provider/v1/tenants/quarantine`. It shows each tenant, replica, cause and fix. Apply the fix. A cause that is configuration, `residency_plane_missing`, `residency_store_unaccounted` and `reader_credential_missing`, clears only when each replica restarts with the corrected configuration, because there is no live reload. For the other reasons the supervisor re-checks every `PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL` and releases the tenant itself.

**What you should see.** Entering and leaving quarantine is audited on the tenant's own chain and on the provider stream as `tenant.quarantine_entered` and `tenant.quarantine_released` ([Isolation](../isolation.md#quarantine-one-tenant-fails-the-rest-run) lists the audit details). The gauge for that `reason` falls to `0` on every replica when the last tenant is released.

**Deadline.** While a tenant's lanes wait, Kafka keeps their committed offsets for the broker's `offsets.retention.minutes`, which is 7 days by default *(unverified here: this is broker behaviour, and no file in this repository sets or tests it; [Configuration](../configuration.md) records the same figure)*. Fix a quarantine well inside that window. After it, the lanes resume from `auto.offset.reset`. [Upgrade notes](../upgrade-notes.md) tell you to raise the retention before you rely on quarantine.

### ProbectlEBPFChannelCertExpiring

This alert comes from the agent chart, not the control-plane chart, and it reads only the eBPF agent's own metrics. Its switches are in [Supportability](../supportability.md#alerts-that-ship).

**What it means.** An [eBPF](../glossary.md#ebpf) agent's policy-channel certificate has less than `channelCertExpirySeconds` left for `channelCertExpiryFor`. The limit is `channelCertExpirySeconds`, default `21600` (6 hours). The rule is `(probectl_ebpf_control_plane_cert_not_after_unix_seconds > 0) - time() < channelCertExpirySeconds`. The `> 0` filter drops agents with no channel, which report `0`.

**What happens inside.** The enrollment service issues a leaf certificate with a 24-hour lifetime ([`enroll.go`](../../internal/enroll/enroll.go) line 49). The agent checks every minute and renews at two thirds of the lifetime, 16 hours for a 24-hour certificate ([`rotate.go`](../../internal/ebpf/rotate.go) lines 46-48 and 91-98). With 6 hours left, renewal has been failing for about two hours of retries. Each failure adds one to `probectl_ebpf_control_plane_cert_rotation_failures_total` and logs `ebpf control-plane certificate rotation FAILED` ([`rotate.go`](../../internal/ebpf/rotate.go) line 263).

**What to check.** Read the agent log for the failure text. Typical causes are a control-plane API (`controlPlane.apiURL`) that the agent cannot reach or whose certificate does not chain to `server-ca.pem`, a revoked identity, and an identity directory the agent cannot write *(the last two are unverified here: no test or code comment names them as causes)* ([`values.yaml`](../../deploy/helm/probectl-agent/values.yaml) lines 160-180).

**After expiry.** A new mTLS handshake may fail; an existing connection can continue until it reconnects. When the policy channel fails, a capture that starts afterward cannot record its posture, so consented layer 7 ([L7](../glossary.md#l4-and-l7)) capture is refused and `probectl_ebpf_l7_capture_channel_refused` is `1` ([`runtime.go`](../../internal/ebpf/runtime.go) lines 390-435). A running headers or full capture detaches after three consecutive failed policy checks, while metadata or length capture may continue ([`l7floor.go`](../../internal/ebpf/l7floor.go) lines 257-299). Layer 4 flows continue. If renewal cannot recover after expiry, re-register the collector with `POST /v1/collectors/register` and `plane=ebpf`, then update the identity Secret. [eBPF L7 capture](../ebpf-l7-capture.md) describes the channel.

## Tuning

Change a threshold with the Helm key named in [The alerts](#the-alerts). Keep thresholds conservative until baseline dashboards show the normal process shape for your tenant count, ingest rate and retention settings. Because `...Events` defaults to `0`, the first tuning change most deployments need is a higher event count or a longer `...For` on the alert that fires in normal operation.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| No alert ever fires, though a fault is real | The rule pack renders only when you switch it on. | See [Supportability](../supportability.md#alerts-that-ship) for the switches and the Operator's custom resource definitions. |
| `ProbectlSelfMetricsMissing` fires on a healthy pod | The scrape gets `401`, or the `NetworkPolicy` blocks Prometheus. | Follow [First checks](#first-checks), step 2. |
| An alert you expect never fires | A rule reads only some series. For example, insert errors are counted for OTLP spans and logs only, and `*_dropped_total` has no rule. | Read the alert's **What happens inside** paragraph, then add your own rule for the gap. |
| A rule differs from its tested behavior | Two `promtool` fixtures ([control plane](../../deploy/helm/probectl/tests/prometheusrule-runops.promtool.yaml), [agent](../../deploy/helm/probectl-agent/tests/prometheusrule.promtool.yaml)) describe firing and clear cases for `promtool`, Prometheus's rule-testing command. The Helm CI job runs both through [`check_prometheus_rules.sh`](../../scripts/check_prometheus_rules.sh). | Run the script locally against the rendered rules and update the fixture only when the intended behavior changes. |
