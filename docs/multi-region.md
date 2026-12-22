# Multi-region and active-active HA

> - **Kind:** Concept
> - **What it is:** The model for running probectl in more than one region: interchangeable [control plane](glossary.md#control-plane) replicas in every region, one [Postgres](glossary.md#postgres) writer, a write fence that stops split-brain, and a plain list of what is and is not copied between regions.
> - **Why it exists:** "Active-active" is easy to misread as "every store survives a region loss". It does not. This page says which data crosses regions, which data does not, what the fence protects, and which numbers are targets rather than measurements.
> - **Use it when:** You plan a deployment across regions, you set the recovery targets for a disaster-recovery plan, or you need to know why a write returned `503 writer_unavailable`.
> - **Read before:** [High availability](ha.md), for how replicas and leases work inside one region.
> - **Read after:** [Region failover runbook](runbooks/region-failover.md), for the steps of a real failover, and [Disaster recovery](ops/dr.md), for the recovery objectives and the timed drill.

## What the repository claims

probectl claims no high availability and no capacity tier yet
([Disaster recovery](ops/dr.md), [Operations features](features/operations.md)).
This page describes the shipped design. The claim waits for a measured reference
deployment, and the two-region receipt that would measure it is still unfilled
([Limitations](limitations.md), [two-region receipt](ops/two-region-receipt.md)).

Everything below is **inert unless `PROBECTL_REGION` is set**. A single-region
deployment never builds the cluster manager, the write fence is off, and
`/readyz` has no `cluster` block
([`builders.go`](../cmd/probectl-control/builders.go),
[Configuration](configuration.md#multi-region--active-active-ha-core)).

## How it works

**High availability** ([HA](glossary.md#ha)) means the service survives a machine, or here a whole
region, dying. **Active-active** means every region serves real traffic all the
time, not a standby region that idles. probectl is active-active in one tier
only:

- **The control-plane tier is active everywhere.** Every region runs
  interchangeable control-plane and ingest replicas. Their request and ingest
  paths are stateless: a replica holds no durable [tenant](glossary.md#tenant)
  data of its own, so any replica serves any request. Timer-driven jobs are a
  separate case: one replica holds a Postgres lease and the rest are hot
  standbys ([High availability](ha.md#leased-singleton-background-loops)).
- **The database is single-writer with read replicas.** Durable state is one
  Postgres primary (the **writer**), with **streaming replicas** in the other
  regions. A streaming replica receives the primary's write-ahead log
  (WAL) continuously and replays it.

At any instant exactly one database accepts writes. That is the conflict-free
design for Postgres. A multi-writer global database is out of scope (see
[Out of scope](#out-of-scope)). On failover an operator promotes a standby and
re-points the writer endpoint, and the control plane **fences** writes during the
change so two databases never both accept them.

Telemetry lives in [ClickHouse](glossary.md#clickhouse), which does not follow
this path ([below](#metadata-vs-telemetry-the-rpo-asymmetry)).

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    agentsA["agents"] --> CA
    agentsB["agents"] --> CB

    subgraph RA["us-east: writer"]
        CA["control / ingest replicas"]
        PGA[("Postgres PRIMARY")]
        CA -->|writer pool| PGA
        CA -.->|readiness and replica probes| RLA[("local replica (optional)")]
    end

    subgraph RB["eu-west: standby"]
        CB["control / ingest replicas"]
        RLB[("Postgres REPLICA")]
        CB -.->|readiness and replica probes| RLB
    end

    CB -->|"authenticated API to the writer endpoint (DNS / proxy)"| PGA
    PGA ==>|streaming replication| RLB
    PGA -. "on failover: endpoint re-points; the eu-west REPLICA is promoted to PRIMARY" .-> RLB
```

Two endpoints matter:

- **Writer endpoint.** One [DNS](glossary.md#dns) name or proxy that always
  resolves to the current primary, for example a managed-database failover
  endpoint, Patroni with a virtual [IP](glossary.md#ip), or PgBouncer or HAProxy tracking the
  leader. `PROBECTL_DATABASE_URL` points here. Session and token validation,
  permission checks and tenant [API](glossary.md#api) queries such as `GET /v1/tests` all use it.
- **Replica endpoint (optional).** `PROBECTL_DATABASE_READ_URL` names the
  region's local replica. It feeds the readiness check and the cluster's replica
  probe, and nothing else. A healthy replica can keep `/readyz` at `200` while
  authenticated requests fail because the writer endpoint is unreachable.

How agents choose a region is up to your DNS or their configured endpoint. The
repository contains no geo-DNS setup and no multi-endpoint agent failover
*(unverified: searched, none found)*.

## Worked example: two regions, us-east and eu-west

The chart ships a profile for this,
[`values-multiregion.yaml`](../deploy/helm/probectl/values-multiregion.yaml).
You install the chart once per region. Its own header gives the command for
`us-east`:

Create a separate operator-managed runtime Secret in each region. It holds
`PROBECTL_DATABASE_URL` for the shared writer and
`PROBECTL_DATABASE_READ_URL` for that region's local replica, both with
`sslmode=verify-full` and a trusted `sslrootcert` path. It also holds the
envelope/session keys and any [OIDC](glossary.md#sso)/signing secrets listed in the
[Helm credential setup](../deploy/helm/README.md#install-single-tenant--sovereign).
Use protected files or a secret manager controller; keep the DSNs out of
`--set`, values files, and `control.extraEnv` because the latter is a plaintext
ConfigMap. The chart refuses `control.extraEnv.PROBECTL_DATABASE_READ_URL`.

```sh
helm install probectl-us-east deploy/helm/probectl \
  -f deploy/helm/probectl/values-multiregion.yaml \
  --set ingress.host=us-east.probectl.example \
  --set ingress.tlsSecretName=probectl-us-east-tls \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=us-east.probectl.example \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set control.tls.existingSecret=probectl-us-east-tls \
  --set-string image.digest='sha256:<release-digest>' \
  --set database.migrationExistingSecret=probectl-migrations \
  --set secrets.existingSecret=probectl-us-east-runtime \
  --set control.extraEnv.PROBECTL_REGION=us-east
```

Install `eu-west` the same way. Change the release name, ingress host, [TLS](glossary.md#tls)
secret, `PROBECTL_REGION` and the replica URL inside the regional runtime
Secret, and keep the writer URL pointed at the same global writer endpoint.
The profile sets `PROBECTL_REGIONS`
to `us-east,eu-west`, `PROBECTL_REPLICATION_MODE` to `sync`, the targets
`PROBECTL_RPO_SECONDS` to `0` and `PROBECTL_RTO_SECONDS` to `60`,
`replicaCount` to 3 and `podDisruptionBudget.minAvailable` to 2. A chart with
more than one replica also needs shared backends
([High availability](ha.md#shared-backends-are-a-precondition)). For a full
two-cluster build, see
[`deploy/terraform/examples/two-region`](../deploy/terraform/examples/two-region).
That example requires separate operator-owned `egress_values_file` overlays
for each region so its NetworkPolicy names the actual regional peers.

Every key and default is in [Configuration](configuration.md#multi-region--active-active-ha-core).
Read the result from a replica with an authenticated call:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://us-east.probectl.example/readyz
```

An anonymous call returns only `{"status":"ready"}` or `{"status":"not_ready"}`.
A draining replica answers `503` with an `unavailable` error envelope
(`draining`) before it exits.
An authenticated call adds a `cluster` object
([`handlers.go`](../internal/control/handlers.go)). The fields come from
`cluster.Status` ([`cluster.go`](../internal/cluster/cluster.go)):

| Field under `cluster` | Meaning |
| --- | --- |
| `topology.region`, `topology.regions` | this replica's region, and every region |
| `topology.replication_mode`, `topology.rpo_seconds`, `topology.rto_seconds` | the declared mode and targets, copied from configuration. `rpo_seconds` is absent with asynchronous replication until you state one |
| `writer.role` | `writer`, `reader` (a standby), `stale` or `unknown` |
| `writer.epoch`, `writer.writer_region` | what the writer endpoint's `cluster_state` row says |
| `reader.lag_seconds`, `reader.in_recovery` | the local replica, present only when `PROBECTL_DATABASE_READ_URL` points at a different database |
| `highest_epoch` | the highest promotion epoch this process has seen |
| `writes_usable`, `writes_reason` | whether the fence lets writes through, and why not |
| `pool_fenced` | the writer pool is read-only because the endpoint is a stale ex-primary |

No output is shown here because it needs two live regions. The integration test
[`shipped_failover_integration_test.go`](../internal/cluster/shipped_failover_integration_test.go)
builds that pair (a Postgres primary and replica, two control planes, two
tenants) and asserts these fields at each stage. The rest of this page follows
this deployment, and the [runbook](runbooks/region-failover.md) follows the same
`us-east` loss.

## Replication model

**[RPO](glossary.md#rpo-and-rto)** (recovery point objective) is how much recently committed data a failover
can lose, measured in time. An RPO of five seconds means the last five seconds of
writes may vanish.

The Postgres replication mode sets the achievable metadata RPO. You configure
Postgres yourself. `PROBECTL_REPLICATION_MODE` only records the mode, and the
control plane behaves the same either way
([`cluster.go`](../internal/cluster/cluster.go)).

| Mode (`PROBECTL_REPLICATION_MODE`) | Metadata RPO | Trade-off |
| --- | --- | --- |
| `async` (the default) | about the replication lag at the moment of failure | lower write latency, a small bounded loss window |
| `sync` | `0`: no committed data lost on failover | higher write latency, because a commit waits for a standby |

For RPO 0, run `sync` with at least one synchronous standby. The numbers in this
section describe the metadata database only. The telemetry store has a different
RPO ([below](#metadata-vs-telemetry-the-rpo-asymmetry)).

Replica lag is visible as `cluster.reader.lag_seconds` on `/readyz` and as the
metric `probectl_cluster_replica_lag_seconds{region=…}`. It is `0` while the
replica is connected to the primary and has replayed everything it received, so a
quiet primary does not look like a lagging replica. Otherwise it is the age of the
last transaction the replica replayed
([`pgprober.go`](../internal/cluster/pgprober.go)).

## Split-brain fencing (the safety core)

**Split-brain** is two nodes that both believe they are the primary and both
accept writes, so their data silently diverges. probectl's defense is an
application-layer **fence**: refuse to write unless the target is provably the
current primary. The fence fails closed: when it cannot prove the target, it refuses.

How the fence decides:

1. **Probe.** The cluster manager probes the writer endpoint (and the replica
   endpoint, when set) every 5 seconds. Each probe is bounded by
   `PROBECTL_CLUSTER_PROBE_TIMEOUT`, so a primary that vanishes without closing
   its connections is detected within one cycle instead of after the kernel's
   [TCP](glossary.md#tcp-and-udp) give-up ([`cluster.go`](../internal/cluster/cluster.go)).
2. **Classify.** Each probe reads `pg_is_in_recovery()`, the promotion epoch and
   region from the `cluster_state` table, and the WAL timeline from
   `cluster_timeline()` ([`pgprober.go`](../internal/cluster/pgprober.go)).
   A node is `reader` if it is in recovery, `stale` if its epoch is below the highest seen, or if both timelines are known
   (above 0) and its timeline is below the highest seen, `unknown` if the probe failed, and `writer`
   otherwise.
3. **Refuse.** A mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) to a node
   that is not `writer` returns `503` with code `writer_unavailable` and
   `Retry-After: 2`. Authentication paths under `/auth/` and `/v1/auth/logout`
   are exempt, so operators can sign in during a failover
   ([`clusterapi.go`](../internal/control/clusterapi.go)).

The mutating request does not trust the periodic verdict. It **re-probes
synchronously at write time**. A node that stopped being the primary between two
probes therefore fences the very next write, instead of acknowledging up to one
probe interval of writes that the promoted primary never sees.

### The three things that mark a node stale or read-only

1. **A read-only standby.** The writer endpoint points at a standby: a
   half-finished failover. `pg_is_in_recovery()` is true.
2. **A stale epoch.** The endpoint points at an old primary that was partitioned
   away but still thinks it is primary. Each promotion runs
   `cluster_promote(region, actor)`, which adds one to the `cluster_state` epoch
   ([`0032_cluster_state.sql`](../migrations/0032_cluster_state.sql)). The new
   epoch replicates to the standbys. A replica that follows the new primary
   carries the higher epoch, so a writer endpoint still on the old primary shows a
   lower epoch and is fenced. Think of a reign number: each coronation raises it,
   and a decree with an old number is void.
3. **A stale timeline.** A Postgres failover advances the WAL timeline with no
   `cluster_promote()` call. A primary on a lower timeline than the highest seen
   is also fenced ([`timeline_fence_test.go`](../internal/cluster/timeline_fence_test.go)).
   The runbook still stamps the epoch, because the epoch is the explicit fence.

The highest epoch and timeline are kept in each control-plane process's memory
and only ever rise. A lower value can never reclaim the writer role in a running
process. A restarted replica starts from zero and relearns them from its probes,
which is one reason to set `PROBECTL_DATABASE_READ_URL` to a replica that follows
the new primary.

### Two layers

The fence works at two layers. The request layer returns the `503` above.
Everything else the control plane writes on its own (agent heartbeats, [incident](glossary.md#incident)
signals, [alert](glossary.md#alert) state, once-only export gates, audit) goes through the same writer
pool. While the endpoint resolves to a **stale ex-primary**, that pool switches
to read-only sessions (`default_transaction_read_only = on`) and recycles its
existing connections, so those writers are refused exactly as on a standby.
`/readyz` shows `cluster.pool_fenced: true`, and the log line is `writer pool
fenced read-only`. The pool fence lifts on a periodic probe once the endpoint
resolves to the current primary. A node in recovery or an unreachable one is not
pool-fenced; the request layer alone covers those
([`fence_test.go`](../internal/cluster/fence_test.go)).

### Audited reads during a failover

A sensitive read (`access.read.*`) normally writes its audit event first. When
the writer is fenced but readable, the read is served and its audit event waits
in a bounded in-memory queue on that replica: 10,000 events, flushed every 5
seconds once writes work again. The replayed event records `deferred_at` and the
reason. `probectl_audit_deferred_total` counts deferrals,
`probectl_audit_deferred_flushed_total` counts replays and
`probectl_audit_deferred_dropped_total` counts reads refused because the queue was
full. Exports, operational actions and mutations whose audit event cannot be
written return `503 writer_unavailable` with `Retry-After`
([`auditdefer.go`](../internal/control/auditdefer.go)).

With `PROBECTL_AUDIT_SPOOL_DIR` set, the queue is durable. The production
compose file and the [Helm](glossary.md#helm) chart set it; the evaluation stack runs without an
envelope key, so it keeps the queue in memory, where a restart loses waiting
events. With the spool, each deferred event is sealed under its tenant's key
and appended to a file on that replica, with an fsync, before the read is
served ([`auditspool.go`](../internal/control/auditspool.go)). If the append
fails, the read gets the same `503 writer_unavailable` as a full queue. A
restarted control plane checks the files it finds and appends the events not
yet written to each reading tenant's own chain. Each event keeps the
`deferral_id` it got when deferred and gains
`deferral_recovered_after_restart`. Files are removed once their events are
appended.

The spool is tamper-evident. Each record's sealed data binds the file's random
ID, the record's position and the digest of the record before it. A changed,
reordered, re-attributed or forged record fails to open, so only the records
before it replay. That file is kept as `.rejected` and
`probectl_audit_spool_rejected_total` counts it. A record cut short at the very
end is a crash during its append. That read was never served, so the record is
skipped. Two limits remain:

- Records removed from the end of a file cannot be detected without an outside
  record of how long the file was. Anyone able to do that could equally stop
  the process.
- A crash after an event is appended, but before the spool notes it, appends
  that event once more on restart, with the same `deferral_id`.

`probectl_audit_spool_recovered_total` counts recovered events and
`probectl_audit_spool_write_failed_total` counts reads refused because the
spool could not be written. In the chart (`audit.spool.*`) the spool defaults
to an `emptyDir`, which survives a container restart but not the pod's
deletion; set `audit.spool.existingClaim` to keep events across rescheduling.

## The RPO/RTO targets: locally rehearsed, regional proof still required

**RTO** (recovery time objective) is how long until writes flow again. Here it
adds up: your failover controller's detection time, the promotion time, the
writer-endpoint re-point, and probectl's re-probe (at most one 5-second cycle
for status and the pool fence; a mutating request re-probes at once). The
dominant terms are your failover controller's. probectl resumes writes by itself
when the endpoint resolves to the promoted primary, with no restart.
Authentication and tenant API queries recover when their writer connections reach
a readable database. Until then a valid session or token gets a retryable `503`
with code `unavailable`, not a `401`.

`PROBECTL_RPO_SECONDS` and `PROBECTL_RTO_SECONDS` are declared targets for humans
to sign off. The control plane copies them to `/readyz` and compares nothing
against them. The repository gives no guarantee of a regional RPO or RTO. The
objectives table is in [Disaster recovery](ops/dr.md), and measured restore times
are in [Backup and restore](ops/backup-restore.md#how-long-a-restore-takes).

What the repository has measured:

- **A single-host rehearsal.** The `failover-drill` continuous-integration (CI) job runs a real streaming
  replica, `remote_apply` synchronous replication, a hard primary kill and a
  promotion, and checks that no client-acknowledged row was lost. It runs on one
  CI host with two database containers
  ([`failover_drill.sh`](../scripts/failover_drill.sh),
  [Disaster recovery](ops/dr.md#the-drill-executed-not-aspirational)). It never
  starts the control plane.
- **A shipped-stack integration test.** The test named above kills a primary,
  promotes the replica, stamps the epoch, re-points a writer endpoint and flaps it
  back to the old primary, with the control plane running in two regions. It also
  runs on one host.

Neither is a regional proof. A regional claim needs a two-region receipt that
also measures the wide-area network, DNS or proxy re-pointing, fence release and
a run by someone other than the author. The unfilled contract is
[Two-region upgrade and disaster-recovery receipt](ops/two-region-receipt.md).

## Metadata vs telemetry: the RPO asymmetry

probectl has two durable stores with two different regional stories. The gap
matters more than a tidy claim.

| Store | What it holds | Crosses regions by default |
| --- | --- | --- |
| Postgres (metadata) | [tenants](glossary.md#tenant), tests, [RBAC](glossary.md#rbac-and-abac), audit, [SLOs](glossary.md#slo), [incidents](glossary.md#incident), cluster state | yes, by streaming replication once you set it up |
| ClickHouse (telemetry) | path hops and links, flow, [eBPF](glossary.md#ebpf) edges, [OpenTelemetry](glossary.md#opentelemetry) logs and spans, and endpoint events | no: single-node `MergeTree` (ClickHouse's basic table engine, one copy of the data) |
| Object store | tenant artifacts such as browser-test artifacts, flow snapshots and endpoint install packages | only with your bucket replication |
| Bus and metrics store | in-flight messages, metric series | none documented *(unverified)* |

Signed audit segments sit on their own [WORM](glossary.md#worm) volume, not in the object store
([Disaster recovery](ops/dr.md) has the full objectives table).

Metadata RPO is `0` with `sync` and about the replica lag with `async`. Telemetry
RPO is ≤ 24 h with the shipped nightly off-region backup profile, plus copy lag;
tighten it with a shorter backup schedule, ClickHouse incrementals or ClickHouse
replication. The per-store objectives are in [Disaster recovery](ops/dr.md).

So a region loss recovers the control plane and its metadata in seconds, but the
**telemetry written since the last off-region backup is lost**. That window is
your telemetry RPO, set by the backup cadence. The metadata RPO does not extend
to telemetry. This is a deliberate trade: replicating high-cardinality
[ClickHouse](glossary.md#clickhouse) data globally is expensive and often
restricted by residency rules. The [Terraform](glossary.md#terraform) example gives each region its own
in-cluster bus, metrics store and ClickHouse endpoints and wires no replication
between them
([`main.tf`](../deploy/terraform/examples/two-region/main.tf)). Record the
chosen telemetry RPO next to the metadata RPO in your disaster-recovery plan.

### Telemetry-store regional DR (ClickHouse)

Two paths, in order of cost:

1. **Off-region backup (the default).** The shipped topology is a single-node
   `MergeTree` plus the profile in
   [Backup and restore](ops/backup-restore.md#telemetry-regional-dr-profile-off-region-clickhouse-backups).
   The chart's `backup.clickhouse.schedule` defaults to `"30 2 * * *"`, so the
   regional telemetry RPO is one backup interval plus the time your backup controller takes to
   copy the sealed backup out of the region
   ([`values.yaml`](../deploy/helm/probectl/values.yaml)). Shorten it by running
   the job more often, or use ClickHouse incremental backups
   (`BACKUP ... SETTINGS base_backup = ...`) into the same off-region vault. On a
   region loss, stand up ClickHouse in a surviving region, restore the latest
   off-region backup and re-point the control plane's ClickHouse host. The
   `backup-drill` CI job restores tenant-scoped ClickHouse marker rows from the
   off-box artifact to prove this path.
2. **Operator-run ClickHouse replication.** Convert the telemetry tables to
   `ReplicatedMergeTree` (the engine that copies data between servers) on a ClickHouse Keeper or ZooKeeper quorum that spans
   regions. probectl does not ship this topology, and it does not create such
   tables: its schema code creates plain `MergeTree`-family tables
   ([`pathstore/clickhouse.go`](../internal/store/pathstore/clickhouse.go)). The
   repository has no test of probectl on converted tables, so whether its
   migrations and queries work there is *(unverified)*. This is an infrastructure
   decision (quorum placement, residency, cost) that you own.

## Per-region data residency

**Residency** is a rule about where a tenant's data may live.
`PROBECTL_RESIDENCY` records the deployment's default residency region. It is
copied to `topology.residency` on `/readyz` and to the configuration summary
([`cluster.go`](../internal/cluster/cluster.go), [`config.go`](../internal/config/config.go));
it does not move or block data.

What actually pins data is a siloed or hybrid tenant's residency plane. The
plane pins the tenant's ClickHouse database. With
`PROBECTL_DATAPLANE_OBJECTSTORE_DIRS` it pins the tenant's objects, with
`PROBECTL_DATAPLANE_BUS_BROKERS` the tenant's bus lanes, and with
`PROBECTL_DATAPLANE_TSDB_URLS` the tenant's series, each on the plane's own
service. Postgres stays on the deployment's shared service. The plane must
declare it in-region (`PROBECTL_DATAPLANE_IN_REGION`), or its pinned tenants
are quarantined rather than served from a region their residency does not
allow ([Isolation](isolation.md#residency)).

The consequence for a strict tenant is that the Postgres replica in another
region receives the writer database, and the repository documents no mechanism
that leaves one tenant out of that replication *(unverified: no per-tenant
replication filter found)*. Do not assume that siloed isolation keeps a tenant's
metadata inside one region. Decide residency for the whole Postgres writer and
its replicas, and use a residency plane for the tenant's telemetry.

## Operating it

- **Health.** `/readyz` carries the cluster view to authenticated callers. A node
  stays ready (`200`) for reads during a failover, and `writes_usable: false`
  tells operators and automation that writes paused. With no replica endpoint, a
  lost writer also makes `/readyz` answer `503` with `status: not_ready`; with a
  healthy local replica it keeps answering `200`.
- **Metrics.** Labelled by `region`: `probectl_cluster_writes_usable`,
  `probectl_cluster_pool_fenced`, `probectl_cluster_writer_role` (writer `1`,
  reader `0`, stale `-1`, unknown `-2`; alert on a value below 1),
  `probectl_cluster_epoch`, and `probectl_cluster_replica_lag_seconds` (only when
  a replica endpoint is set). The control plane writes them every 30 seconds
  ([`metrics.go`](../internal/cluster/metrics.go)). Lease metrics are in
  [High availability](ha.md#signals).
- **Failover.** [Region failover runbook](runbooks/region-failover.md).
- **Configuration.** [Configuration](configuration.md#multi-region--active-active-ha-core).
- **Edition.** The mechanics and these docs are core. `ha_support` is a support
  entitlement that no code path checks
  ([Editions](editions.md)).

## Out of scope

A multi-writer global database (CockroachDB or Yugabyte style), a
probectl-operated hosted service and FedRAMP authorization are out of scope.
Scaling out a region means adding control-plane replicas. One replica holds the
Postgres advisory lock for the background loops.

**Cross-region telemetry replication is not shipped.** The default ClickHouse
topology is single-node `MergeTree`. Its regional RPO is the off-region backup
cadence, not the metadata's
seconds-scale RPO ([the asymmetry section](#metadata-vs-telemetry-the-rpo-asymmetry)).
Running `ReplicatedMergeTree` across regions is an operator decision, not a
built-in.
