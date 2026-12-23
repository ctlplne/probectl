# Zero-downtime lifecycle

> - **Kind:** Operations
> - **What it is:** The procedure and the rules for upgrading the [control plane](glossary.md#control-plane) and the agent fleet one piece at a time, and for rolling either one back.
> - **Why it exists:** During an upgrade two releases run at the same time. If the database schema, the agent protocol and the replica shutdown all tolerate that overlap, you upgrade without an outage and a rollback is a binary swap.
> - **Use it when:** You plan an upgrade, review a database migration, decide how far behind an agent may fall, or roll back.
> - **Read before:** [High availability](ha.md), for the shared stores and leased background loops this procedure relies on, and [Backup and restore](ops/backup-restore.md), because you back up before you upgrade.
> - **Read after:** [Upgrade notes by release](upgrade-notes.md), for the releases that need an operator step, and [Staged fleet rollout](ops/fleet-rollout.md), for moving enrolled agents wave by wave.

## The rule behind every step

During a **rolling upgrade** you replace control-plane replicas one at a time while the rest keep serving. For a while release N (the old one) and release N+1 (the new one) run side by side. Everything they share must work for both at once: the database schema and the agent protocol.

Think of resurfacing a bridge one lane at a time. Traffic flows in the old lane and the new lane, so every intermediate state must carry both. Each rule below follows from that.

| Part | What keeps both releases working | Where it is enforced |
| --- | --- | --- |
| Control-plane replicas | A replica stops accepting new work, finishes what it has, then exits | [`server.go`](../internal/control/server.go) |
| Database schema | Migrations only add. They never remove or rewrite what N still reads | [`compat.go`](../internal/store/migrate/compat.go), CI job `migration-gate` |
| Agents | The control plane accepts an agent within a window of minor versions, in both directions | [`version.go`](../internal/lifecycle/version.go) |
| Rollback | The previous binary runs on the newer schema | [`migrations/README.md`](../migrations/README.md) |

The control plane's request path keeps no durable state, so any replica answers any request. A deployment configured with in-memory stores loses that history on restart. [High availability](ha.md#shared-backends-are-a-precondition) owns that split.

## Before you start

1. **Back up.** A destructive schema change cannot be undone by a rollback, only by a restore from a backup ([`migrations/README.md`](../migrations/README.md), "Manual rollback procedure"). Follow [Take a backup](ops/backup-restore.md#take-a-backup).
2. **Read the notes.** Read [Upgrade notes by release](upgrade-notes.md) for every release between the one you run and the one you install. A release listed there needs a step before its pods can start.
3. **Run two or more replicas.** The chart's default is one replica and no PodDisruptionBudget (a [Kubernetes](glossary.md#kubernetes) object that limits how many replicas a voluntary disruption may remove) ([`values.yaml`](../deploy/helm/probectl/values.yaml) `replicaCount`, `podDisruptionBudget`). The medium reference profile sets three replicas and `minAvailable: 2` ([`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml)).

## Rolling control-plane upgrade

A **replica** is one running copy of `probectl-control`. A rolling upgrade replaces replicas. It never restarts one in place.

### 1. Migrations apply first

A **migration** is a numbered SQL file in [`migrations/`](../migrations/README.md) that moves the [Postgres](glossary.md#postgres) schema forward. The binary embeds them, so a binary always carries the schema it expects.

What applies them depends on how you deploy:

| Deployment | What runs `probectl-control migrate` |
| --- | --- |
| [Helm](glossary.md#helm) chart | An init container named `migrate` in every control-plane pod, when `migrateOnBoot` is `true` (the chart default) ([`deployment.yaml`](../deploy/helm/probectl/templates/deployment.yaml), [`values.yaml`](../deploy/helm/probectl/values.yaml)) |
| Anything else | You run `probectl-control migrate`, or you set `PROBECTL_MIGRATE_ON_BOOT` so `serve` migrates before it listens ([`builders.go`](../cmd/probectl-control/builders.go)) |

Inside, the runner takes a Postgres advisory lock (a named, application-level lock) so that one process applies migrations at a time. A process that does not get the lock polls with `pg_try_advisory_lock`, starting at 50 ms and doubling up to 1 s, then finds nothing left to apply ([`migrate.go`](../internal/store/migrate/migrate.go)). Each migration runs in its own transaction. The exception is a migration that carries the reviewed `-- probectl:no-tx:` directive, which runs outside a transaction because PostgreSQL refuses `CREATE INDEX CONCURRENTLY` inside one.

If `PROBECTL_MIGRATE_DATABASE_URL` is set, `migrate` uses that privileged login instead of the serving login. The key is in [Configuration](configuration.md).

You should see one of these log lines ([`main.go`](../cmd/probectl-control/main.go)):

- `migrations applied`, with `count` and `versions`;
- `database schema already up to date`.

A failed migration stops the process with `apply migrations: ...`. In the chart the new pod stays in its init phase and never becomes ready. Because migrations only add, N works against the new schema (see [the next section](#migrations-expandcontract-the-rollback-contract)).

### 2. Replicas drain and exit

When a replica receives `SIGTERM` or `SIGINT` (the operating-system signals that ask a process to shut down), it:

1. flips `/readyz` to `503` with the message `draining`, so the load balancer (the component that spreads requests across replicas) stops sending it new requests ([`handlers.go`](../internal/control/handlers.go));
2. keeps its listener open for `PROBECTL_DRAIN_GRACE`, logging `draining: readiness reports 503 while the listener stays open`, so a probe can observe the `503`. The grace is capped at half of `PROBECTL_SHUTDOWN_TIMEOUT`, so raise both keys together;
3. logs `draining and shutting down` and finishes in-flight requests within `PROBECTL_SHUTDOWN_TIMEOUT` ([`server.go`](../internal/control/server.go)).

`/healthz` stays `200` the whole time. The process is alive but no longer accepting work, so the two probes mean different things on purpose ([`drain_test.go`](../internal/control/drain_test.go)). The defaults for both keys are in [Configuration](configuration.md).

`make e2e-kubernetes` checks this on a real cluster. It restarts the shipped chart with two replicas while a client keeps asking through the Service, and fails if one request fails ([`rolling_restart_test.go`](../test/e2e/rolling_restart_test.go)).

### 3. The replacement becomes ready

A new replica answers `/readyz` with `200` once its database answers a ping within three seconds. An anonymous caller sees `{"status":"ready"}` or `{"status":"not_ready"}`. An authenticated caller also sees cluster, audit-retention and alerting health, and `volatile_stores` when the deployment keeps memory-backed telemetry ([`handlers.go`](../internal/control/handlers.go)). The chart probes `/readyz` every 10 seconds after an initial 5 ([`deployment.yaml`](../deploy/helm/probectl/templates/deployment.yaml)).

The chart sets no Deployment `strategy`, so Kubernetes applies its own default rolling update *(unverified here: the default belongs to Kubernetes, not to this repository)*.

### Leased background loops during the roll

Some jobs run on one replica at a time, under a Postgres lease. When the holder shuts down cleanly it releases the lock, and another replica normally takes over within one interval. [High availability](ha.md#how-the-lease-moves) owns the mechanism and `PROBECTL_SINGLETON_LEASE_INTERVAL`.

## Migrations: expand/contract (the rollback contract)

A safe upgrade and a safe rollback need one property: **release N's schema works with N's code and with N−1's code.** You get it by never making a destructive change in one step. You split the change across releases:

- **Expand** (release N): add the new column, table or index, nullable or with a default. Write both shapes.
- **Contract** (a later release, once nothing reads the old shape): remove the old shape.

Migrations are **forward-only**. The directory holds no `.down.sql` file by design ([`migrations/README.md`](../migrations/README.md)). Rollback means running the previous binary on the newer schema, not running a down-migration.

### What the migration gate rejects

The migration gate checks every embedded `*.sql` file. `make migration-gate` runs it, and so does the CI job `migration-gate` ([`Makefile`](../Makefile), [`ci.yml`](../.github/workflows/ci.yml)). It runs three sets of tests: the PostgreSQL checker in [`internal/store/migrate`](../internal/store/migrate/compat.go), the [ClickHouse](glossary.md#clickhouse) checker in [`internal/store/chmigrate`](../internal/store/chmigrate/gate.go), and `TestClickHouseMigrationGate` in [`internal/store`](../internal/store/chgate_test.go).

| Rejected in PostgreSQL | Why | Do instead |
| --- | --- | --- |
| `DROP TABLE`, `DROP COLUMN` | destructive, expand/contract across releases | Drop in a later release |
| `ALTER COLUMN … TYPE` | rewrites and locks | Add a new column and switch to it |
| `RENAME` (any) | breaks N−1 code | Add the new name, backfill, drop the old one later |
| `ALTER COLUMN … SET NOT NULL` | locks or fails | Add a `NOT VALID` check, then `VALIDATE` in a later release |
| `ADD COLUMN … NOT NULL` without `DEFAULT` | fails on existing rows | Add it nullable, or give it a `DEFAULT` |
| `TRUNCATE` | destroys data | Nothing: not allowed |
| `CREATE INDEX` without `CONCURRENTLY` on a table that existed before the migration | locks the table under ingest | `CREATE INDEX CONCURRENTLY`, with the `-- probectl:no-tx:` directive |
| `ADD CONSTRAINT … CHECK` or `FOREIGN KEY` without `NOT VALID` on an existing table | scans and locks the table | `NOT VALID`, then `VALIDATE` later |
| `CREATE POLICY` without a guard (the statement behind [RLS](glossary.md#rls), the per-tenant row filter) | not idempotent | Precede it with `DROP POLICY IF EXISTS`, or branch on `pg_policies` |

A `-- lock-ok: <reason>` comment waives only the two locking rules: `CREATE INDEX` without `CONCURRENTLY`, and `ADD CONSTRAINT` without `NOT VALID`. The gate also accepts the form `lock-ok(<rule>): <reason>`, but it does not compare the rule name. A `lock-ok` without a reason does not count. It waives none of the other rows above. An index or constraint on a table created in the same migration needs no `lock-ok`, because that table is empty ([`compat.go`](../internal/store/migrate/compat.go)). The rules and the exact strings are in [`compat.go`](../internal/store/migrate/compat.go), and the conventions are in [`migrations/README.md`](../migrations/README.md).

The gate lets these through: `CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS` with a default or nullable, `DROP POLICY`, `DROP INDEX`, and `DROP NOT NULL` or `DROP DEFAULT` (comment at [`compat.go`](../internal/store/migrate/compat.go)).

For [ClickHouse](glossary.md#clickhouse), the gate rejects `DROP TABLE` and `RENAME TABLE` on a telemetry store unless the migration sets `Destructive: true` and a non-empty `Justification` ([`gate.go`](../internal/store/chmigrate/gate.go)).

Two limits apply. First, no shipped migration contains `DROP TABLE` or `DROP COLUMN`, and the PostgreSQL checker has no annotation that would allow one. A contract step therefore needs a change to the gate first. Second, the gate reads statements. It does not guarantee that a migration is fast on a large table.

If you build probectl from source, run the gate on your checkout. Operators who install a published release do not need this step:

```sh
go test -count=1 -run 'TestMigrationsExpandContractCompat|TestCheckSQL' ./internal/store/migrate/
```

```text
ok  	github.com/ctlplne/probectl/internal/store/migrate	3.608s
```

The time varies per run. On a violation the test fails with `shipped migrations break the expand/contract policy:` followed by one `<file>: <rule> — <statement>` line per violation ([`compat_test.go`](../internal/store/migrate/compat_test.go), [`compat.go`](../internal/store/migrate/compat.go)).

### Executed v0.5.0 rollback boundary

`make upgrade-rollback-drill-isolated` rehearses the contract against a real database. It runs [`scripts/upgrade_rollback_drill.sh`](../scripts/upgrade_rollback_drill.sh) inside a disposable Compose project ([`run_isolated_integration.sh`](../scripts/run_isolated_integration.sh)). It needs Docker and `git`. [`nightly.yml`](../.github/workflows/nightly.yml) runs it every night, once from `v0.5.0` and once from the last release.

The script builds the source release from `git archive` of `PROBECTL_UPGRADE_SOURCE_REF` (default `v0.5.0`) and the current checkout, then:

1. applies the source release's migrations, plants two [tenants](glossary.md#tenant) with sentinel data, and starts the source binary over [HTTPS](glossary.md#tls);
2. runs `migrate` with the current binary against an unreachable database, which must fail and leave the data unchanged;
3. runs the current `migrate`, makes the login without superuser rights that the shipped stacks use ([`provision-app-login.sql`](../deploy/compose/provision-app-login.sql)), and starts the current binary over HTTPS as that login. Releases that ship this file refuse to serve as a superuser, so the source binary gets the same login when its release has the file;
4. runs the source binary's `migrate` and starts it on the current schema (the rollback);
5. runs the current binary again (the roll-forward).

After every step it verifies the same fixture digest. A pass prints `upgrade/rollback drill: PASS` and a line starting `UPGRADE_RESULT` that records the commits and `rollback=pass` ([`upgrade_rollback_drill.sh`](../scripts/upgrade_rollback_drill.sh)).

The script exits with code 66 on a dirty working tree and the message `working tree is dirty; commit the target or set PROBECTL_UPGRADE_ALLOW_DIRTY=1 for a non-release rehearsal`. Backup and restore stay a separate mechanism with their own drill, so a successful binary rollback is never evidence of disaster recovery ([`backup-restore.md`](ops/backup-restore.md)).

The drill proves binary and schema compatibility on real Postgres. It does not prove [Kubernetes](glossary.md#kubernetes) scheduling, wide-area timing, or that someone other than the author can follow a runbook. The [two-region receipt](ops/two-region-receipt.md) is where that evidence goes.

## Agent version skew

**Skew** is the version distance between two sides that must interoperate. Here those sides are the control plane and an agent, which differ during any fleet rollout.

The control plane decides compatibility when an agent registers. It compares the agent's version with its own ([`version.go`](../internal/lifecycle/version.go), [`service.go`](../internal/agenttransport/service.go)). The checks run in this order:

1. If either side is a development build (`0.0.0`, a `dev` pre-release, an empty or `unknown` version), it skips the check. If only the control-plane version is unparseable, it also skips the check. An unparseable agent version is rejected.
2. If `PROBECTL_AGENT_MIN_VERSION` is set and the agent is older, it rejects: `agent X is older than the required minimum Y`.
3. If the major versions differ, it rejects: `major version mismatch: control X vs agent Y`.
4. If the minor-version distance exceeds `PROBECTL_AGENT_SKEW_WINDOW`, it rejects: `minor-version skew N (control X vs agent Y) exceeds the supported window of W`.

Otherwise the agent registers. The window is symmetric, so an N agent works with an N+1 control plane and an N+1 agent works with an N control plane. With the default window (see [Configuration](configuration.md#agent-transport)), a control plane at 0.7.7 accepts agents at minor 0.6, 0.7 and 0.8 and rejects minor 0.5 (a distance of 2) by rule 4. The window counts minors, not patches.

A rejected registration returns [gRPC](glossary.md#grpc) `FailedPrecondition`: `agent version "X" incompatible with control plane "Y": <reason>`. The control plane logs `rejecting incompatible agent` with both versions. [`TestRegisterEnforcesVersionSkew`](../internal/agenttransport/skew_integration_test.go) proves the accept and reject sets against a real database.

The agent does not treat this error specially. Its connection loop logs `control-plane session ended; will reconnect` with the `register:` error, waits a jittered backoff that doubles from 1 s to 30 s, and tries again. Probing continues and results buffer meanwhile ([`agent.go`](../internal/agent/agent.go)). Look for the control-plane log line, or the agent log line, to find a stuck agent.

The keys `PROBECTL_AGENT_SKEW_WINDOW` and `PROBECTL_AGENT_MIN_VERSION` are in [Configuration](configuration.md#agent-transport). A window of 0 or below is treated as 1 ([`version.go`](../internal/lifecycle/version.go)).

## Agent fleet rollout

The control plane never changes an agent. It plans waves from the agent registry and verifies each wave back from the registry, and your own tool (Helm, [Ansible](glossary.md#ansible) or a device manager) applies each wave. Nothing in an agent fetches or runs new code ([`rollout.go`](../internal/agent/rollout.go)).

- **Waves.** The control plane splits the fleet into three cohorts, with a default split that you can override per rollout ([Waves and cohorts](ops/fleet-rollout.md#waves-and-cohorts); [`fleet.go`](../internal/lifecycle/fleet.go), [`rolloutapi.go`](../internal/control/rolloutapi.go)). Cohorts come from a stable hash of the agent ID.
- **Skew gate.** A plan refuses a target outside the skew window of the running control plane: `agent: rollout target X would break the version-skew gate: <reason>` ([`rollout.go`](../internal/agent/rollout.go)). So you can run a mixed fleet throughout.
- **Proof.** A wave completes on the running executable's measured digest, and only for a target that carries the expected executable digests (`executables`). A version label alone never completes a wave. A target without expected digests has nothing to compare, so its waves cannot complete ([`rollout.go`](../internal/agent/rollout.go), comment at the top).
- **Halt.** A straggler past the verify window halts the whole rollout until you resume it.

The procedure, the commands and the halt reasons are in [Staged fleet rollout](ops/fleet-rollout.md#run-a-rollout). This page does not repeat them.

## Roll back

| What | How | Limit |
| --- | --- | --- |
| Control plane | Redeploy the previous release's image with the same `helm upgrade` you used to upgrade, or start the previous binary. It runs on the newer schema. | Proven by the [drill](#executed-v050-rollback-boundary) for `v0.5.0` to the current schema only |
| An additive migration you want undone | Rarely needed: the older binary already runs on it. If you must undo it, author a forward `NNNN_revert_*.sql`, reviewed like any migration | Never edit an applied migration. The gate lets only `DROP INDEX`, `DROP POLICY` and `DROP NOT NULL`/`DROP DEFAULT` through. A revert that drops a table or a column cannot pass the gate today, so the route for that is a restore from a backup |
| A destructive change, or a revert that must drop a table or column | Restore from a backup, per [Backup and restore](ops/backup-restore.md) | Only a restore recovers dropped data |
| Agents | Plan a new rollout to the previous version, already verified ([Roll back](ops/fleet-rollout.md#roll-back)) | The target must sit inside the skew window |

The migration rows come from [`migrations/README.md`](../migrations/README.md), "Manual rollback procedure".

## Worked example: three replicas move to v0.7.7

This example upgrades the medium reference profile, three replicas with a PodDisruptionBudget, to v0.7.7. Both v0.7.6 and v0.7.7 are published releases ([Verifying release artifacts](ops/verify-artifacts.md)). The chart requires an image digest, not a tag ([`values.yaml`](../deploy/helm/probectl/values.yaml)). Set `NEW_DIGEST` to the image digest of the release you verified, as that page describes.

1. Take a backup. See [Take a backup](ops/backup-restore.md#take-a-backup).
2. Read every entry in [Upgrade notes by release](upgrade-notes.md) between your release and v0.7.7.
3. Upgrade the release. The `--reuse-values` form is the one the chart README uses for changes to a running release, and `--set-string` is how it passes a digest ([`deploy/helm/README.md`](../deploy/helm/README.md)):

   ```sh
   helm upgrade probectl deploy/helm/probectl --reuse-values \
     --set-string image.digest="$NEW_DIGEST"
   ```

   If your release still carries the older `image.tag` value, do not use `--reuse-values`. It would carry the obsolete key into schema validation. Use `--reset-values` instead, reapply your complete reviewed values and Secret references, and set the digest as above ([`deploy/helm/README.md`](../deploy/helm/README.md)).

4. Watch the first new pod. Its `migrate` init container logs `migrations applied` or `database schema already up to date` (the first pod applies, and later pods find nothing left).
5. Confirm each replica serves: `/readyz` answers `200` with `{"status":"ready"}`.
6. Move the agents with [Staged fleet rollout](ops/fleet-rollout.md#run-a-rollout). A v0.7.7 control plane accepts agents on minor 0.6, 0.7 and 0.8.

To roll back, run the `helm upgrade` again with the previous release's image digest. The schema stays at v0.7.7's shape. The gate keeps every migration additive, so the older binary should run on it. The only executed proof is the [drill](#executed-v050-rollback-boundary), from v0.5.0 to the current schema, so rehearse your own rollback before you rely on it.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| New pod stuck in its `migrate` init container | A migration failed, or the privileged login lacks rights | Read the init container's log for `apply migrations:`. Fix the cause, then re-run |
| New pods fail configuration validation at start and never become ready | The release needs an operator step | See [Upgrade notes by release](upgrade-notes.md) |
| Requests fail for a moment while a pod stops | Kubernetes removes a stopping pod from the Service at once, but an ingress or an outside load balancer may take longer than `PROBECTL_DRAIN_GRACE` to notice | Raise `PROBECTL_DRAIN_GRACE` above that delay, and `PROBECTL_SHUTDOWN_TIMEOUT` with it, because the grace is capped at half the timeout. Keep the chart's `control.terminationGracePeriodSeconds` above the two added together |
| Agents on an old version stop registering | Their minor is outside the window, or below `PROBECTL_AGENT_MIN_VERSION` | Upgrade them, or widen the window |
| `make upgrade-rollback-drill-isolated` exits 66 | Dirty working tree | Commit, or set `PROBECTL_UPGRADE_ALLOW_DIRTY=1` for a rehearsal that is not release evidence |

## Release upgrade notes

Moved to [Release upgrade notes](upgrade-notes.md#release-upgrade-notes).

## Prospect engagement consent

Moved to [Prospect engagement consent](provider-console.md#prospect-engagement-consent).

## Configuration

[Configuration](configuration.md) documents `PROBECTL_AGENT_SKEW_WINDOW` and `PROBECTL_AGENT_MIN_VERSION` (agent transport), `PROBECTL_SHUTDOWN_TIMEOUT` and `PROBECTL_DRAIN_GRACE` (the drain window), and `PROBECTL_MIGRATE_ON_BOOT` and `PROBECTL_MIGRATE_DATABASE_URL`. [Releasing](releasing.md) explains how releases are numbered and published.

## Out of scope

This page covers rolling upgrades within one region. [Multi-region](multi-region.md) covers active-active high availability and disaster-recovery failover. Per-tenant backup, restore and verifiable deletion are a separate capability.

## Retained entity evidence and erasure

Retained entity evidence takes part in subject portability and erasure through the same explicit field policy. This includes observed [SNMP](glossary.md#snmp) system names and descriptions. It also includes exact members of an agent address snapshot.

Address subjects use normalized [IP](glossary.md#ip) equality. A neighboring address that merely shares text is not a match. Other identity aliases do not acquire IP authority.

Every query uses the tenant storage scope and FORCE-RLS. Derived report invalidation and source-generation fences still apply.

The retained-evidence lifecycle CI proof checks paired tenants, equivalent IPv6 (Internet Protocol version 6) spellings, neighboring addresses and physical deletion. It runs with export, erasure and matching omission controls.
