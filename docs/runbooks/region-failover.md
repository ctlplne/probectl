# Runbook: region failover

> - **Kind:** Operations
> - **What it is:** The steps to promote a standby [Postgres](../glossary.md#postgres) in another region, stamp the promotion epoch that fences the old writer, re-point the writer endpoint and check that probectl accepts writes again.
> - **Why it exists:** During a region loss two databases can both believe they are the writer. These steps make exactly one of them the writer, in a fixed order, and give you a check after each step.
> - **Use it when:** The region that holds the Postgres writer is down or cut off, and you decided to fail over to a standby region. Also use it when `/readyz` or an [alert](../glossary.md#alert) reports that writes are paused.
> - **Read before:** [Multi-region and active-active HA](../multi-region.md), for the writer endpoint, the promotion epoch and the fence. Read [Disaster recovery](../ops/dr.md) for the recovery objectives.
> - **Read after:** [Backup and restore](../ops/backup-restore.md), because a failover is not a backup, and [Disaster recovery](../ops/dr.md), to record the result.

## The example

Two regions, `us-east` and `eu-west`, run the
[multi-region profile](../multi-region.md#worked-example-two-regions-us-east-and-eu-west).
`us-east` holds the Postgres writer. `eu-west` holds a streaming replica, and its
[control plane](../glossary.md#control-plane) reads that replica through `PROBECTL_DATABASE_READ_URL`. All names
below follow that example: the control plane answers at
`eu-west.probectl.example`, the global writer endpoint is
`pg-writer.global.example`, and the replica is `pg-replica.eu-west.example`.
The operator is `alice@example.com`. `us-east` is lost, and you fail over to
`eu-west`.

Who runs each step is your call; the steps below are in the order to run them.

**Before it starts**, these must already be true:

- Streaming replication to the standby is healthy.
- Every control-plane replica has `PROBECTL_REGION` set. Without it the fence is
  off and `/readyz` has no `cluster` block ([Configuration](../configuration.md#multi-region--active-active-ha-core)).
- You can re-point the writer endpoint (a [DNS](../glossary.md#dns) name or a proxy).
- The `cluster_state` table exists. Migration
  [`0032_cluster_state.sql`](../../migrations/0032_cluster_state.sql) creates it
  with the `cluster_promote` function.
- You hold a database role that may run `cluster_promote`. The migration grants
  `EXECUTE` to `probectl_provider` only ([`0032_cluster_state.sql`](../../migrations/0032_cluster_state.sql)).

## How the pieces fit

This is the whole mechanism, in the order it acts:

1. **The fence closes.** The control plane probes the writer endpoint every 5
   seconds, and re-probes on each mutating request. When the endpoint is
   unreachable, in recovery or on a stale epoch, a mutating request returns `503`
   with code `writer_unavailable` and `Retry-After: 2`.
2. **You promote and stamp.** Promotion makes a standby writable on a new
   timeline. `cluster_promote` adds one to `cluster_state.writer_epoch`. The old
   primary keeps the lower number.
3. **The fence opens by itself.** Once the writer endpoint resolves to the
   promoted node, the next probe sees a writer on the highest epoch and writes
   resume. No control-plane restart is needed
   ([`cluster.go`](../../internal/cluster/cluster.go)).

The mechanism and its limits are in
[Split-brain fencing](../multi-region.md#split-brain-fencing-the-safety-core).

## 0. Decide that a failover is warranted

A failover is for a **primary-region loss**, where the primary is down or
network-isolated. Replication lag alone is not a reason. Check `/readyz` in each
region (send a [tenant](../glossary.md#tenant) token, because the `cluster` block appears only for
authenticated callers) and the metric `probectl_cluster_replica_lag_seconds`.

```sh
curl --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://eu-west.probectl.example/readyz
```

If the primary is already unreachable, expect these, and no more:

- Mutating [API](../glossary.md#api) requests return `503` with code `writer_unavailable`. Paths under
  `/auth/` and `/v1/auth/logout` are exempt, so you can still sign in.
- Authentication and tenant reads use the writer endpoint too. A valid session or
  token gets a retryable `503` with code `unavailable`, not a `401`. Retry after
  the failover. Do not sign in again.
- `/readyz` in `eu-west` stays `200` while its local replica is healthy. A region
  with no local replica answers `503` with `"status":"not_ready"`.
- Telemetry ingest does not cross the write fence, so measure ingest availability
  separately for each lane you run.

## 1. Check how far behind the standby is

On the standby, find how much it has replayed. This sets your **[RPO](../glossary.md#rpo-and-rto)** (recovery
point objective, the recent data you may lose):

```sh
psql "postgres://…@pg-replica.eu-west.example:5432/postgres?sslmode=require" \
  -c "SELECT pg_last_xact_replay_timestamp(), pg_last_wal_replay_lsn()"
```

The first value is the commit time of the last transaction the standby replayed.
The second is the **LSN** (log sequence number), the standby's position in the
**WAL** (write-ahead log, the stream of changes the primary ships). Write both
down. With several standbys, promote the one with the highest LSN. What those
numbers mean for data loss under synchronous and asynchronous replication is in
[Disaster recovery](../ops/dr.md#recovery-objectives).

`PROBECTL_REPLICATION_MODE` only records the mode you configured. It does not
change what Postgres does ([Multi-region](../multi-region.md#replication-model)).

## 2. Promote the standby

Use your Postgres failover tooling: a managed-database failover action, your [HA](../glossary.md#ha)
manager, or `pg_promote`. The shipped drill and the integration test both run

```sh
psql "postgres://…@pg-replica.eu-west.example:5432/postgres?sslmode=require" \
  -c "SELECT pg_promote(true, 60)"
```

The integration test expects `t`
([`shipped_failover_integration_test.go`](../../internal/cluster/shipped_failover_integration_test.go));
the drill discards the output ([`failover_drill.sh`](../../scripts/failover_drill.sh)).
The new primary is writable and on a **new timeline**, Postgres's
history fork counter. Anything the old primary still writes lands on the
abandoned branch.

## 3. Stamp the promotion epoch (do not skip)

On the **newly promoted primary**, in the `probectl` database:

```sh
psql "postgres://…@pg-replica.eu-west.example:5432/probectl?sslmode=require" \
  -c "SELECT cluster_promote('eu-west', 'alice@example.com')"
```

This adds one to `cluster_state.writer_epoch` and records the writer region, the
actor and the time. The function returns the new epoch. The epoch replicates to
the other standbys. The old primary keeps the lower epoch, so probectl refuses to
write to it even if the endpoint points back at it.

A Postgres failover also advances the WAL timeline, and probectl fences a primary
on a lower timeline without `cluster_promote`
([`timeline_fence_test.go`](../../internal/cluster/timeline_fence_test.go)).
Stamp the epoch anyway: it is the explicit, recorded fence, and skipping it
leaves the stale-node check dependent on the timeline alone.

## 4. Re-point the writer endpoint

Move the name in `PROBECTL_DATABASE_URL` (the `database.url` value in the [Helm](../glossary.md#helm)
profile) to the promoted primary:

- **Managed database or HA manager:** the endpoint usually follows the new leader.
- **Manual DNS:** change the record and wait out its time to live ([TTL](../glossary.md#ttl)).

Keep `PROBECTL_DATABASE_READ_URL` on each region's intended local database. It
drives the readiness check and the replica probe. Tenant API requests follow the
writer endpoint.

## 5. Verify that writes resumed

The control plane re-probes every 5 seconds and resumes writes without a restart.
Mutating requests re-probe at once. Check from a surviving region:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://eu-west.probectl.example/readyz
```

In the JSON, under `cluster`, you should see:

| Field | Expected |
| --- | --- |
| `writes_usable` | `true` |
| `writer.role` | `writer` |
| `writer.writer_region` | `eu-west` |
| `highest_epoch` and `writer.epoch` | the value `cluster_promote` returned |
| `pool_fenced` | absent or `false` |

The field names come from `cluster.Status`
([`cluster.go`](../../internal/cluster/cluster.go)). The same integration test
asserts exactly these after a promotion
([`shipped_failover_integration_test.go`](../../internal/cluster/shipped_failover_integration_test.go)).
Its output is not reproduced here because it needs Docker and two control planes.

Then prove the three things a green `/readyz` does not prove:

1. An existing tenant session can read: `GET /v1/tests` returns that tenant's
   tests.
2. A mutating request succeeds, for example saving a configuration.
3. A sibling tenant cannot read those tests.

Record the time from the loss to `writes_usable: true`, and to the first
successful authenticated read. The recovery time objective (RTO) target is
`PROBECTL_RTO_SECONDS` ([Configuration](../configuration.md#multi-region--active-active-ha-core)). The control plane only reports it in `cluster.topology.rto_seconds` and
compares nothing against it, so make the comparison yourself.

If writes do not resume, `writes_reason` says why. These strings come from the
code ([`cluster.go`](../../internal/cluster/cluster.go)):

| `writes_reason` | Meaning | What to do |
| --- | --- | --- |
| `writer endpoint points at a read-only standby (failover in progress)` | The endpoint reaches a node that is still in recovery. | Finish step 2, or fix step 4. |
| `writer endpoint points at a stale ex-primary (epoch …) — fenced to prevent split-brain` | The endpoint reaches a primary on a lower epoch or timeline. | Fix step 4. Do not write to that node. |
| `writer endpoint unreachable: …` | The probe could not connect. | Check the endpoint and the network. |
| `initial cluster probe has not completed` | The replica started a moment ago. | Wait one probe cycle. |

## 6. Rebuild the old region as a standby

Bring the former primary back as a **standby** of the new primary. Re-clone it, as
the integration test does, or rejoin it with your failover tooling (whether
`pg_rewind` works here is not tested in this repository *(unverified)*). Until it
rejoins on the current epoch, probectl treats it as stale or in recovery and
refuses to write to it.

## 7. Restore telemetry and objects

The standby carries the metadata database only. If the lost region held your
[ClickHouse](../glossary.md#clickhouse) telemetry or object store, restore them in the surviving region from
your off-region backups, and re-point the control plane's ClickHouse host. The
steps are in [Backup and restore](../ops/backup-restore.md#restoring). The isolated drill
(`make backup-restore-drill-isolated`) walks them against empty stores, as the surviving
region has them.

## 8. Verify the audit chain

Before audit pruning resumes, verify the audit log: `GET /v1/audit/verify`, or
`probectl audit verify`
(route in [`v1.go`](../../internal/control/v1.go)). How to read the verdict is in
[Read and verify the log](../audit.md#read-and-verify-the-log). The integration test does it
for each tenant in both regions, after the old region has rejoined.

## Watch-outs

- **Never promote two standbys of the same cluster.** There is one primary. The
  highest epoch wins, and a second promotion that does not also win the endpoint
  is fenced anyway.
- **The endpoint can flap back to the old primary before step 6.** probectl fences
  it at both layers. API writes answer `503`, and its own background writers
  (heartbeats, [incident](../glossary.md#incident) signals, alert state, audit) run on read-only sessions.
  `/readyz` shows `writes_reason` with `stale ex-primary` and
  `cluster.pool_fenced: true`, and the log line is `writer pool fenced read-only`.
  When the endpoint returns to the new primary, the log line is `writer pool fence
  released`. The test asserts that the stale node receives no row. Rebuild it
  before pointing anything at it.
- **Check the console too.** While writes are fenced, the diagnostics check
  `cluster` reports `degraded` with the finding "Control-plane writes are
  temporarily fenced" ([`diagnostics.go`](../../internal/control/diagnostics.go)).
- **A control plane that restarts mid-failover** starts with no memory of the
  highest epoch and relearns it from its probes. Keep the replica endpoint set so
  that it can learn the new epoch from the replica
  ([Split-brain fencing](../multi-region.md#the-three-things-that-mark-a-node-stale-or-read-only)).
- **Residency.** Do not fail a residency-restricted tenant's data into a region its
  policy forbids. The Postgres replica holds the whole writer database. A plane
  pins a tenant's [ClickHouse](../glossary.md#clickhouse) data and, optionally,
  its objects; Postgres, the bus and metrics are only declared in-region
  ([Residency](../isolation.md#residency)). After a failover to another region,
  remove those declarations for planes the new region does not serve, so their
  pinned tenants are quarantined rather than served from the wrong region
  ([Multi-region](../multi-region.md#per-region-data-residency)).
- **Telemetry is not covered by this runbook.** ClickHouse does not replicate
  across regions by default. Its recovery is a restore from your off-region
  backup ([Backup and restore](../ops/backup-restore.md)).
- **A failover is not a backup.** Keep your backup and point-in-time recovery
  policy.

## Where this has been exercised

The steps match the integration test above, which runs on one host with stock
Postgres containers. The timed drill `make failover-drill-isolated` measures the
database promotion alone, on one CI host
([Disaster recovery](../ops/dr.md#the-drill-executed-not-aspirational)). Neither
proves a regional recovery. The unfilled receipt that would is
[Two-region receipt](../ops/two-region-receipt.md).
