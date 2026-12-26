# Disaster recovery: objectives and the failover drill

> - **Kind:** Operations
> - **What it is:** The recovery objectives for losing a whole region, and the timed failover drill that measures the database part of them on one machine.
> - **Why it exists:** A region loss is rare and urgent, so the numbers you will be held to must exist before it happens. This page states each objective, shows what the drill measures to check it, and says what the drill leaves out.
> - **Use it when:** You plan disaster recovery, read a recorded drill result, run the drill, or need to know what the continuous integration (CI) drills do and do not prove.
> - **Read before:** [Multi-region and active-active HA](../multi-region.md), for the replication model, the write fence and the split-brain rules this page times.
> - **Read after:** [Region failover runbook](../runbooks/region-failover.md), for the steps a person follows during a real failover, and [Backup and restore](backup-restore.md), for recovering telemetry and objects.

## What disaster recovery covers

A **disaster** here is the loss of a whole region, not one pod. The
[multi-region model](../multi-region.md) runs stateless
[control plane](../glossary.md#control-plane) replicas in every region against
**one [Postgres](../glossary.md#postgres) writer**. A **streaming replica** in
another region is a copy of that writer that is updated continuously. A
**failover** promotes a replica to be the new writer and re-points the writer
address at it. A **fence** makes the old writer refuse writes. The fence exists
to prevent **split-brain**: two databases that each believe they are the
writer, which is the worst failure a database can have.
[Split-brain fencing](../multi-region.md#split-brain-fencing-the-safety-core)
describes the fence.

This page does not claim [high availability](../ha.md). That page states that
probectl claims no high availability and no capacity tier yet, and the objectives
below are targets that local rehearsals support. They do not describe a measured
regional deployment.

## Recovery objectives

Two numbers describe a recovery:

- **[RPO](../glossary.md#rpo-and-rto)** (recovery point objective) is how much recently written data a
  recovery may lose, measured in time.
- **RTO** (recovery time objective) is how long it takes until the system works
  again.

probectl has two durable data stores with different objectives. The metadata
database replicates between regions. The telemetry store does not.

| Store | What it holds | RPO | RTO |
| --- | --- | --- | --- |
| Postgres (metadata) | [tenants](../glossary.md#tenant), tests, role-based access control ([RBAC](../glossary.md#rbac-and-abac)), audit, service level objectives ([SLOs](../glossary.md#slo)), [incidents](../glossary.md#incident), cluster state | `0` with synchronous replication. About the replica lag with asynchronous replication, with a target of 5 s or less | 60 s or less, provisional |
| [ClickHouse](../glossary.md#clickhouse) (telemetry) | path hops and links, flow, extended Berkeley Packet Filter ([eBPF](../glossary.md#ebpf)) edges, [OpenTelemetry](../glossary.md#opentelemetry) logs and spans, and endpoint events (the `clickhouse.go` schema in each of `internal/store/pathstore`, `flowstore`, `ebpfstore`, `otelstore` and `endpointstore`) | ≤ 24 h with the shipped nightly off-region backup profile, plus the time to copy the backup out. ClickHouse does **not** replicate across regions by default | no target is stated. The restore time depends on the artifact size: [Backup and restore](backup-restore.md#how-long-a-restore-takes) lists measured times |
| Object store | tenant artifacts such as browser-test artifacts, flow snapshots and endpoint install packages; signed audit segments sit on their own [WORM](../hardening.md#0b-audit-worm-export) (write once, read many) volume instead ([`configmap.yaml`](../../deploy/helm/probectl/templates/configmap.yaml) line 104) | depends on the operator's bucket replication | no target is stated |

The sources are
[the RPO and RTO targets](../multi-region.md#the-rporto-targets-locally-rehearsed-regional-proof-still-required)
and
[the metadata and telemetry asymmetry](../multi-region.md#metadata-vs-telemetry-the-rpo-asymmetry)
in the multi-region page. The two Postgres numbers are the configuration keys
`PROBECTL_RPO_SECONDS` and `PROBECTL_RTO_SECONDS`. Their defaults and their
meaning are in [Configuration](../configuration.md#multi-region--active-active-ha-core),
where the table calls them provisional targets that need human sign-off.

The telemetry RPO is the backup cadence, not a replication lag. A region loss
therefore recovers the control plane and its metadata in seconds, and loses the
telemetry written since the last backup that left the region. Record the
telemetry RPO next to the metadata RPO in your own plan so whoever is on call
sees the difference.

## The drill (executed, not aspirational)

A **drill** is a rehearsal that runs the real mechanism. The failover drill
builds a real streaming replica, kills the primary, promotes the replica and
times the recovery. It runs on one machine with Docker Compose.

```sh
make failover-drill-isolated
```

Use the `-isolated` target. It runs the drill in a Compose project of its own,
named `probectl-drill-failover-<pid>`, with its own volumes and network, and
removes them at the end ([`run_isolated_drill.sh`](../../scripts/run_isolated_drill.sh)).
It also sets `POSTGRES_PASSWORD` to a fixed development value if you did not set
one. `make failover-drill` runs the same
[`failover_drill.sh`](../../scripts/failover_drill.sh) against the shared
development stack and runs `down -v` on it at the end, which deletes that
stack's volumes. That target needs `POSTGRES_PASSWORD` in your `.env`, because
the replica service in [`dr-drill.yml`](../../deploy/compose/dr-drill.yml)
refuses to start without it and has no embedded default.

### What happens inside

| Step | What the script does | Source |
| --- | --- | --- |
| 1. Boot | Starts the development Postgres as the "writer region". | `failover_drill.sh:54` |
| 2. Replica | Allows replication in `pg_hba.conf`, starts a second Postgres that takes a base backup with `pg_basebackup -R -X stream`, and checks that it reports `pg_is_in_recovery() = t`. | `failover_drill.sh:57-64`, `dr-drill.yml:19` |
| 3. Replication mode | In the default `sync` mode, sets `synchronous_standby_names = '*'` and `synchronous_commit = 'remote_apply'`, then waits up to 10 s for the replica to report `sync`. With `remote_apply` the primary acknowledges a write only after the replica has replayed it. | `failover_drill.sh:65-83` |
| 4. Baseline | A background loop inserts one numbered row at a time and records the last row Postgres acknowledged. After 5 s the script prints the acknowledged count and the rate. | `failover_drill.sh:85-100` |
| 5. Region loss | Starts the RTO clock, then sends `SIGKILL` to the primary. There is no clean shutdown, so the old writer cannot accept a write afterwards. | `failover_drill.sh:102-108` |
| 6. Promote | Runs `pg_promote(true, 60)` on the replica, then retries an insert every 0.2 s. The RTO clock stops at the first insert that succeeds. | `failover_drill.sh:109-116` |
| 7. Measure RPO | Reads the highest acknowledged row that reached the replica. The difference from the last acknowledged row is the RPO in rows, and dividing by the write rate gives seconds. | `failover_drill.sh:118-126` |
| 8. Result | Prints a `PASS` line and a `FAILOVER_RESULT` line, and appends a row to the file named by `PROBECTL_FAILOVER_RESULT_FILE` if you set it. | `failover_drill.sh:128-139` |

A write is **client-acknowledged** when the database confirmed the commit to the
caller. These are the writes a caller was told succeeded, so they are the fair
measure of loss: losing a row nobody was promised is noise, and losing an
acknowledged row breaks a promise. In `sync` mode any acknowledged-row loss
fails the drill with exit code 1 and the message `synchronous RPO contract
failed` (`failover_drill.sh:123-126`).

Each insert attempt in steps 4 and 6 is a `docker compose exec psql`, so the RTO
includes that start-up cost and up to 0.2 s of retry sleep. Treat it as an upper
bound for the database promotion alone.

### What you should see

The repository keeps one archived run:
[`failover-representative-20260701.log`](drill-logs/failover-representative-20260701.log).
This excerpt is the tail of that log file, unedited:

```text
== failover drill: continuous acked writes against the primary ==
writer: 34 acked writes in 5s (~6.8/s)

== failover drill: REGION LOSS: kill -9 the primary ==
 Container probectl-dev-postgres-1 Killing 
 Container probectl-dev-postgres-1 Killed 
last client-ACKED write: seq 35

== failover drill: promote the replica ==

== failover drill: measure RPO on the promoted node ==

failover drill: PASS — RTO 673ms (kill → promoted+writable); RPO 0 acked rows (~0.00s at 6.8 writes/s)
FAILOVER_RESULT run_at=2026-07-01T06:44:55Z git_sha=b68568478d68 profile=representative-compose write_rate_per_s=6.8 rto_ms=673 rpo_acked_rows=0 rpo_seconds=0.00
record this row in docs/ops/dr.md
```

That run came from an earlier revision of the script. The current script
differs in four places, taken from its source:

- It prints `replication: synchronous remote_apply confirmed` after step 3
  (line 80), or `replication: explicit async test mode` in `async` mode (line 82).
- The `PASS` line starts `failover drill: PASS — mode sync;` and then gives the
  RTO and RPO (line 137).
- The `FAILOVER_RESULT` line adds `replication_mode=` (line 138).
- The default profile name is `ci-dev-compose-sync` (line 34), where the archived
  run used `representative-compose`.

The archived log does not record whether that run used synchronous replication.
This page cites it for the RTO and RPO it measured and for nothing about the
replication mode.

### Settings and failures

These are variables of the script, not control plane configuration keys, so they
are not in [Configuration](../configuration.md).

| Variable | Default | Effect |
| --- | --- | --- |
| `PROBECTL_FAILOVER_REPLICATION_MODE` | `sync` | `sync`, or `async` to measure the lower-latency alternative. Any other value exits with code 64. In `async` mode a non-zero loss is reported and does not fail the drill. |
| `PROBECTL_FAILOVER_PROFILE` | `ci-dev-compose-<mode>` | The profile name written to the result row. |
| `PROBECTL_FAILOVER_RESULT_FILE` | unset | A comma-separated values (CSV) file to append the result row to. The script writes the header when the file is empty. |
| `PROBECTL_COMPOSE_DEV_FILE`, `PROBECTL_COMPOSE_DRILL_FILE`, `PROBECTL_COMPOSE_OVERRIDE_FILE` | `deploy/compose/dev.yml`, `deploy/compose/dr-drill.yml`, unset | The Compose files the script layers. |

| You see | Meaning |
| --- | --- |
| `drill: replica is not in recovery — not a standby?` | The second Postgres did not start as a replica (`failover_drill.sh:62-64`). |
| `drill: standby did not enter synchronous state` | The replica did not reach `sync` within the wait (`failover_drill.sh:77-79`). |
| `failover drill: synchronous RPO contract failed — <n> client-acked rows were lost` | Exit code 1. In `sync` mode the drill treats any loss as a failure. |
| Compose error `POSTGRES_PASSWORD must be set in .env` | You ran `make failover-drill` without the variable (`dr-drill.yml:13`). |

## What the CI drills prove, and what they do not

Two jobs in [`ci.yml`](../../.github/workflows/ci.yml) run the drills. Both run
only when the change scope is `full` (lines 2604 and 2652), on a
GitHub-hosted `ubuntu-latest` runner, with a 30-minute limit.

| Job | Runs | After the run | What it proves |
| --- | --- | --- | --- |
| `failover-drill` | `make failover-drill` with `POSTGRES_PASSWORD` set to the development value | `check_drill_evidence.sh` requires a result row that names this commit, a positive RTO and a non-negative RPO. The job uploads the `failover-results` artifact. | Replication set-up, promotion and write-readiness still work, and in `sync` mode no acknowledged row is lost. |
| `backup-drill` | `make backup-restore-drill` | The same script checks the result row, then checks the committed historical large row (this job only). The job uploads the `backup-restore-results` artifact. | Backup, wipe and restore of the three stores still work. [Backup and restore](backup-restore.md#the-drill-executed-not-aspirational) describes it. |

The limits are as important as the proof:

- **One machine.** Both drills run every container on one CI host. The failover
  replica streams over the Compose network, not a wide-area link.
- **The backup drill is not off-box and not multi-host.** It restores from
  host-side copies of the artifacts on the same CI host that ran the stores. The
  script's own comment calls them the off-box copies
  ([`backup_restore_drill.sh:10`](../../scripts/backup_restore_drill.sh)), but
  they are files in a temporary directory on that machine. No network and no
  second host is involved.
- **No fence, no routing.** The failover drill does not run the control plane. It
  does not exercise the write fence, the promotion epoch, the writer-address
  change, Domain Name System ([DNS](../glossary.md#dns)) or proxy re-pointing.
  Those lengthen the RTO in a real failover. The
  [runbook](../runbooks/region-failover.md) covers them.
- **No wide-area lag.** Replicas separated by real distance run further behind,
  which widens the RPO.
- **A throwaway key.** The backup drill generates a fresh random key for each run
  (`backup_restore_drill.sh:70`). It does not test that you can find and use
  your real key.
- **Telemetry and objects have no replication.** The backup drill shows that
  ClickHouse and the object tree come back from sealed artifacts. It does not
  replicate them across regions.

Recovering the whole of a region needs every item above to be measured in your
own deployment. [The two-region receipt](two-region-receipt.md) is the record
that holds those measurements. It states that it is not yet a regional receipt,
and that until one exists the words "local rehearsal" stay.

## Measured results

| Date | Environment | Write rate | RTO (kill to writable) | RPO (acknowledged rows lost) | Evidence |
| --- | --- | --- | --- | --- | --- |
| each CI run | CI drill, single-host Compose | in the job log | in the job log | in the job log | the `failover-results` artifact |
| 2026-07-01 | `representative-compose`, a single-host Compose streaming replica, with wide-area network (WAN), DNS and proxy left out | 6.8 writes/s | 673 ms | 0 rows (about 0.00 s) | [archived log](drill-logs/failover-representative-20260701.log), [CSV row](failover-results.csv) |

**Sign-off boundary.** The local promotion mechanism is measured. WAN timing,
DNS or proxy re-pointing, control plane fence release, a [Kubernetes](../glossary.md#kubernetes) region
failure, the ClickHouse restore and the object restore are separate fields of
the [two-region receipt](two-region-receipt.md). None of them inherits the
673 ms Postgres-only timing.

### Served API recovery rehearsal

On 20 November 2026 a rehearsal measured recovery through the served application programming interface ([API](../glossary.md#api)) instead
of through `psql`. The
[archived log](drill-logs/failover-api-20261120.log) records the following:

- The setup was a disposable Transport Layer Security ([TLS](../glossary.md#tls)) Postgres primary and standby with synchronous
  `remote_apply`, from product commit `e059e31`.
- The timer includes the test's own repoint and promotion.
- The first fenced Hypertext Transfer Protocol ([HTTP](../glossary.md#http)) write returned after 204.04 ms. The log does not give the status code; [Multi-region](../multi-region.md) says a fenced write returns `503 writer_unavailable`.
- The first write the promoted writer accepted returned after 8.674 s.
- `writes_usable` went from true to false and back to true. The promoted node
  reported writer epoch 1.
- The acknowledged record from before the loss survived, and a sibling tenant
  stayed denied.

The log names the test `TestQualifiedAPIFailoverUsesPromotedWriter` in
`qualified_api_failover_integration_test.go`. That test is not in this checkout,
so this page cannot reproduce the run *(unverified: the code behind the
measurement is outside the repository)*. Read the numbers as a dated record of
one rehearsal.

## Real-event quick reference

Moved to the [Region failover runbook](../runbooks/region-failover.md), which
holds the steps for confirming the loss, promoting, stamping the epoch,
re-pointing the writer and verifying. Restore ClickHouse and the object store
from their latest verified off-region artifacts with
[Backup and restore](backup-restore.md#restoring).
