# High availability: replicas and leased singletons

> - **Kind:** Concept
> - **What it is:** How the [control plane](glossary.md#control-plane) runs as several identical replicas inside one region, which work runs on every replica, which work runs on one replica at a time, and what happens when a replica stops.
> - **Why it exists:** Running three replicas is only safe if every replica answers the same question the same way and no timer-driven job runs three times. This page names the rules that make both true, and the settings the [Helm](glossary.md#helm) chart enforces to keep you inside them.
> - **Use it when:** You plan more than one control-plane replica, you read the lease signals on a dashboard, or you need to know what a replica restart does.
> - **Read before:** [Architecture](architecture.md), for the control plane, the [message bus](glossary.md#message-bus) and the stores this page refers to.
> - **Read after:** [Multi-region and active-active HA](multi-region.md), for what changes when the database writer is in another region, and [Region failover runbook](runbooks/region-failover.md), for the steps of a real failover.

## What the repository claims

probectl claims no high availability and no capacity tier yet. This page describes
the shipped design and the tests that check it. The claim waits for a measured
reference deployment ([Disaster recovery](ops/dr.md),
[Operations features](features/operations.md)).

The repository establishes four things, and this page covers each in turn:

1. Request and ingest handling is stateless, so a replica can stop at any time.
2. In-memory read views are rebuilt by every replica from the whole message
   stream, so every replica answers alike.
3. Timer-driven jobs run only on the one replica that holds a
   [Postgres](glossary.md#postgres) lease. Every other replica is a hot
   standby.
4. The chart refuses to render more than one replica unless the bus, the
   metrics store and every telemetry store are shared and durable.

The repository does not establish how fast [Kubernetes](glossary.md#kubernetes) or your load balancer (the component that spreads requests across replicas)
notices a dead pod, how fast the lease moves after a crash (as opposed to a
clean shutdown), or any availability percentage.

## How it works

Think of three clerks answering one public counter. Anyone may walk up to any
clerk, so each clerk must give the same answer. One duty, such as mailing the
monthly statements, must be done once, so the clerks agree on who does it.

| Work | Runs on | What keeps it correct | When a replica stops |
| --- | --- | --- | --- |
| [API](glossary.md#api) requests and agent ingest | every replica | Writes go straight to shared stores. | The load balancer sends traffic elsewhere. |
| Read views held in memory (topology, latest results, [TLS](glossary.md#tls) posture, endpoint views, and the compliance, cost and carbon views) | every replica | Each replica reads the whole bus stream into its own copy. | Other replicas already hold a full copy. A new replica rebuilds from the start of the stream. |
| Consumers with side effects ([incident](glossary.md#incident) raising, [SIEM](glossary.md#siem) export) | every replica, sharing one consumer group | The bus gives each message to one replica, so a signal is emitted once. | The bus reassigns the share. |
| Timer-driven jobs | the lease holder only | One Postgres advisory lock (a lock a database session holds, released when the session ends) plus a fencing epoch. | A standby takes the lease. |

A **consumer group** is the bus's way of dividing one stream among readers: each
message goes to one member of the group. A group per replica gives every
replica every message. A shared group gives each message to one replica.

The chart deploys only the control plane and two optional helpers (the [BGP](glossary.md#bgp)
analyzer and the browser agent). It does not deploy Postgres, the bus, the
metrics store or [ClickHouse](glossary.md#clickhouse), so the availability of
those stores is whatever you build
([`deploy/helm/probectl/templates`](../deploy/helm/probectl/templates)). The
Compose files in [`deploy/compose`](../deploy/compose) set no replica count.

## Shared backends are a precondition

Replicas are coherent only when they share their backends. With the in-process
`memory` bus, each replica has its own private queue and sees only its own slice
of the stream. With an in-memory metrics or telemetry store, each pod answers
from what it ingested itself, and it loses that on restart. The same query then
returns different answers depending on which pod the load balancer picks.

The chart enforces this. When `replicaCount` is above 1, or autoscaling can go
above 1, `helm template` and `helm install` stop unless all of these are set
([`templates/configmap.yaml`](../deploy/helm/probectl/templates/configmap.yaml)):

| Requirement | Settings under `control.extraEnv` |
| --- | --- |
| A real bus | `PROBECTL_BUS_MODE` is `nats` or `kafka`, and `PROBECTL_BUS_BROKERS` is set |
| A shared metrics store | `PROBECTL_TSDB_MODE=prometheus`, and `PROBECTL_TSDB_URL` is set |
| A shared store for each of five planes | `PROBECTL_PATHSTORE`, `PROBECTL_FLOWSTORE`, `PROBECTL_OTELSTORE`, `PROBECTL_EBPFSTORE` and `PROBECTL_ENDPOINTSTORE`, each with `_MODE=clickhouse` and a `_URL` |

The defaults and the full key list are in [Configuration](configuration.md).
The test `TestMediumHAReferenceRequiresDurableBackends`
([`ha_reference_coherence_test.go`](../cmd/probectl-control/ha_reference_coherence_test.go))
renders the chart both ways and checks the refusal and the success. An
authenticated `/readyz` call lists any plane still on memory under `volatile_stores`
([`handlers.go`](../internal/control/handlers.go)).

## Worked example: three replicas of the medium profile

The medium reference profile, [`values-medium.yaml`](../deploy/helm/probectl/values-medium.yaml),
sets `replicaCount: 3`. Render its config map with nothing else changed
(the `--set` lines satisfy unrelated chart checks and are the same ones the test
uses):

```sh
helm template probectl deploy/helm/probectl \
  -f deploy/helm/probectl/values-medium.yaml \
  --show-only templates/configmap.yaml \
  --set ingress.host=h.example.com \
  --set ingress.tlsSecretName=probectl-tls \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=probectl-control.probectl.svc \
  --set control.tls.existingSecret=probectl-tls \
  --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set secrets.existingSecret=probectl-secrets
```

The chart refuses. This is the real output at this commit:

```text
Error: execution error at (probectl/templates/deployment.yaml:23:28): multi-replica HA (replicaCount=3) requires a SHARED durable bus: set control.extraEnv.PROBECTL_BUS_MODE to nats or kafka with PROBECTL_BUS_BROKERS. An in-process memory bus gives each replica only its own slice of the stream, so /v1/results/latest, topology, TLS and endpoint views diverge pod-to-pod (PLAT-02; ARCH-003 per-replica fan-in needs a real broker).

Use --debug flag to render out invalid YAML
```

Add the shared backends (the same fourteen `--set-string` settings (seven mode and
URL pairs) that the test supplies, with the example endpoints `kafka.probectl.svc:9093`,
`https://prometheus.probectl.svc:9090` and
`https://clickhouse.probectl.svc:8443`) and ask for the disruption budget:

```sh
helm template probectl deploy/helm/probectl \
  -f deploy/helm/probectl/values-medium.yaml \
  --show-only templates/pdb.yaml \
  --set ingress.host=h.example.com \
  --set ingress.tlsSecretName=probectl-tls \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=probectl-control.probectl.svc \
  --set control.tls.existingSecret=probectl-tls \
  --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set secrets.existingSecret=probectl-secrets \
  --set-string control.extraEnv.PROBECTL_BUS_MODE=kafka \
  --set-string control.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093 \
  --set-string control.extraEnv.PROBECTL_TSDB_MODE=prometheus \
  --set-string control.extraEnv.PROBECTL_TSDB_URL=https://prometheus.probectl.svc:9090 \
  --set-string control.extraEnv.PROBECTL_PATHSTORE_MODE=clickhouse \
  --set-string control.extraEnv.PROBECTL_PATHSTORE_URL=https://clickhouse.probectl.svc:8443
  # repeat the _MODE=clickhouse and _URL pair for FLOWSTORE, OTELSTORE,
  # EBPFSTORE and ENDPOINTSTORE
```

With all five planes set, the render succeeds and the budget reads:

```yaml
spec:
  minAvailable: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: probectl
      app.kubernetes.io/instance: probectl
      app.kubernetes.io/component: control
```

Rendering `templates/deployment.yaml` with the same settings gives `replicas: 3`
and a topology spread constraint with `maxSkew: 1` and
`whenUnsatisfiable: ScheduleAnyway`. Three replicas with `minAvailable: 2` let
Kubernetes drain one node at a time during an upgrade. `ScheduleAnyway` is a
preference: if the cluster cannot spread the pods, they still schedule.

The rest of this page follows these three replicas.

## Read views: every replica holds a full copy

Some features answer from a structure the control plane builds in memory by
reading the bus: the topology graph (`/v1/topology`), the latest-result view
(`/v1/results/latest`), TLS posture (`/v1/tls/posture`), the endpoint views, and
the compliance, cost and carbon views. If three replicas shared one consumer
group, the bus would split the stream between them and each replica would hold a
third of the picture.

Instead, each replica names its group after itself. At startup the control plane
appends its host name to the group name
([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go),
[`viewgroup.go`](../internal/control/viewgroup.go)). Every replica then reads the
whole stream and builds the whole view, and any replica answers alike. These
views are pure read models with no side effect, so reading the stream three
times is harmless.

Consumers that do create side effects, such as incident correlation and SIEM
export, keep a shared group. Each message reaches one replica, so an incident or
an export is not repeated once per replica
([`viewgroup.go`](../internal/control/viewgroup.go)).

**Threat detections** (`/v1/threat/detections`) do not use a memory view when
Postgres is available. The consumers write each detection into the tenant-scoped
`incident_signals` table, and the handler reads it inside the caller's
[tenant](glossary.md#tenant) scope, so any replica returns the same detections
and the same incident id ([`tlsposture.go`](../internal/control/tlsposture.go)).
Each detection's id is the id of its stored signal, so every replica names a
detection the same way, and two detections on one incident stay apart
([`incidents.go`](../internal/store/incidents.go)).

### Abandoned groups are swept

A per-replica group is named after its process, so each restart and each rolling
upgrade leaves a full set of groups behind (one per view lane per tenant), each
holding its last offsets. On [Kafka](glossary.md#kafka) they stay until the broker's offset retention
expires. Because their offsets never move, consumer-lag dashboards read them as
permanent backlogs.

On the `PROBECTL_VIEW_GROUP_SWEEP` interval ([Configuration](configuration.md#control-plane-probectl-control) holds the key, its default and how to disable it), each instance asks the bus
for groups with no members and deletes those that sit under a view name, carry an
instance suffix and are not its own. It never touches a shared group, because
deleting a shared group's offsets would replay its side effects. The sweep works
on Kafka and [NATS](glossary.md#nats), skips a bus that
cannot list groups, and logs a refusal if the broker denies group administration
([`viewgroupsweep.go`](../internal/control/viewgroupsweep.go)). The counter
`probectl_view_groups_swept_total` rises by the number deleted.

## Leased singleton background loops

A timer-driven job has no bus message to partition it. If three replicas each ran
it, they would send the same [alert](glossary.md#alert) or export the same audit row three times. The
control plane therefore uses one cluster-wide, session-scoped Postgres advisory
lock named `probectl:singleton:control-background`
([`pglease.go`](../internal/cluster/pglease/pglease.go)).

### What the lock holder runs

The holder runs every job registered with the coordinator. Which ones exist
depends on configuration and edition:

| Job | Registered when |
| --- | --- |
| `tenant-retention`, `audit-retention`, `flow-snapshot-expiry` | always |
| `alert-evaluator` | a query backend is wired |
| `dashboard-report-scheduler` | the report supervisor builds |
| `siem-audit-poller` | SIEM export is on |
| `audit-worm-export` | `PROBECTL_AUDIT_WORM_DIR` is set |
| `bgp-public-prefix-visibility` | BGP visibility is configured |
| `psa-billing-sync` | metering is attached and a Halo or Autotask billing config is set (`ee/`) |
| `provider-provision-reaper` | the `ee/` [provider plane](glossary.md#provider-plane) is attached |

The sources are the `Register` calls in
[`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go),
[`builders.go`](../cmd/probectl-control/builders.go) and
[`ee_attach.go`](../cmd/probectl-control/ee_attach.go). The bus-backed SIEM
forwarder is not in this list: it is a shared-group consumer.

### How the lease moves

[`singleton.go`](../internal/cluster/singleton.go) runs this loop on every
replica:

1. **Try.** The replica calls `pg_try_advisory_lock` without blocking, with a
   timeout of one interval.
2. **Standby.** If another session holds the lock, or the call fails, the replica
   logs once (`cluster singleton standby`, or a warning that the lease is
   unavailable), waits one interval and tries again. A standby keeps serving
   requests and ingest.
3. **Win.** The winner increments a persistent **epoch** in the
   `cluster_singleton_leases` table, logs `cluster singleton lease acquired` with
   the epoch, and starts every job.
4. **Renew.** Each interval the holder renews its row. The renewal must match
   its holder id and its epoch.
5. **Lose.** If a renewal fails, or any job returns while the lease is live, the
   holder cancels all jobs, releases the lock, returns to standby and retries the
   whole set after one interval. It never runs a partial set of jobs.

`PROBECTL_SINGLETON_LEASE_INTERVAL` sets the interval, with a minimum of 250 ms.
The default is in [Configuration](configuration.md).

On a clean holder shutdown the lock is released and the next replica normally
wins within one interval (the constant is documented as the bound on normal
failover in `singleton.go`). If the holder's database connection dies,
Postgres releases a session advisory lock. The repository sets no figure for how
long the dead connection takes to be noticed, so the crash takeover time is
unmeasured.

### Why the epoch exists

The advisory lock is the mutual-exclusion authority. The epoch is a fence for the
gap between "this replica lost the lease" and "this replica noticed". Six jobs
carry the epoch in their database context: `flow-snapshot-expiry`,
`dashboard-report-scheduler`, `tenant-retention`, `audit-worm-export`,
`audit-retention` and `psa-billing-sync` (each wraps its context with
`cluster.LeaseGuard(token)` in its `Register` call in `serve_runtime.go`,
`builders.go` or `ee_attach.go`). Four jobs ignore the lease token and have no
transactional guard: `alert-evaluator`, `siem-audit-poller`,
`bgp-public-prefix-visibility` and `provider-provision-reaper`. Every
transaction a guarded job opens checks `cluster_singleton_leases` (a `FOR SHARE` read of the
matching holder, epoch and unreleased row) before it commits. A demoted holder
therefore fails closed: it cannot commit a write under an old epoch, even in the interval before
its next renewal
([`pglease.go`](../internal/cluster/pglease/pglease.go),
[`singleton.go`](../internal/cluster/singleton.go)). The test
`TestSingletonCoordinatorTwoReplicasFailoverNoDuplication`
([`singleton_test.go`](../internal/cluster/singleton_test.go)) exercises two
coordinators; the `*_integration_test.go` files in the same package run against
real Postgres.

The `cluster_singleton_leases` table comes from migration
`0054_cluster_singleton_leases.sql`. It is not a tenant table: it holds only
lease names, epochs, holder ids and timestamps. A replica whose database lacks
that migration cannot take the lease, because the epoch update errors, so it
stays on standby. Run migrations before an [HA](glossary.md#ha) rollout.

The lease holds one dedicated connection from the writer pool for its whole term.
That is why `PROBECTL_DATABASE_MAX_CONNS` has a minimum of 2: one connection for
the lease and at least one for real work
([`config.go`](../internal/config/config.go)).

### Audit export needs shared files and one key

The lease makes the signed audit export ([WORM](glossary.md#worm), write once read many) a
single-writer job, but after a handover the new holder must see the same files and
sign with the same key. The chart therefore refuses a multi-replica render when
`audit.worm.enabled` is set unless:

- `audit.worm.existingClaim` names a claim (the chart rejects an empty value, so
  an `emptyDir` is never used);
- `audit.worm.mountPath` is an absolute, canonical path;
- `secrets.existingSecret` supplies one shared `PROBECTL_WORM_SIGNING_KEY`, and
  `PROBECTL_WORM_SIGNING_KEY_FILE` is not used.

The check applies when `replicaCount` is above 1 or autoscaling can exceed 1
([`templates/configmap.yaml`](../deploy/helm/probectl/templates/configmap.yaml)).
[`values-multitenant.yaml`](../deploy/helm/probectl/values-multitenant.yaml) points
`existingClaim` at a WORM or object-lock volume; the chart itself checks only the
claim name, not the storage class.

### Signals

| Metric | Meaning |
| --- | --- |
| `probectl_cluster_singleton_lease_holder` | `1` on the holder, `0` on a standby |
| `probectl_cluster_singleton_lease_epoch` | the holder's epoch, `0` on a standby |
| `probectl_cluster_singleton_lease_acquisitions_total` | terms this process has won |
| `probectl_cluster_singleton_lease_renew_errors_total` | failed renewals this process saw |

The names come from [`singleton.go`](../internal/cluster/singleton.go). The logs
record standby entry, acquisition with its epoch, the end of a term, and a failed
release. The chart ships no alert on these. A useful one fires when no replica
reports holder `1` for longer than two intervals, and any rise in renewal errors
deserves a look.

## What to do today

| Goal | Safe replica count | Condition |
| --- | --- | --- |
| API and ingest capacity | any | shared backends |
| Consistent topology, endpoint, latest-result and TLS posture views | any | shared backends and a real bus |
| Consistent threat detections | any | Postgres reachable |
| Timer-driven jobs run once | any | one lease holder, the rest standby |

Scale the control plane for API and consumer availability. Scale Kafka,
ClickHouse and the metrics store for telemetry volume.

The reference values show the intended shape. `values-medium.yaml` sets
`replicaCount: 3`, `podDisruptionBudget.minAvailable: 2` and a host-level spread
constraint. [`values-multiregion.yaml`](../deploy/helm/probectl/values-multiregion.yaml)
sets the same count and budget, with a preferred zone-level anti-affinity rule.
The base [`values.yaml`](../deploy/helm/probectl/values.yaml) ships one replica and
the budget off.

## Failure modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `helm template` stops with `multi-replica HA ... requires a SHARED ...` | A bus, metrics store or telemetry store is still on `memory`. | Set the missing mode and URL from the table above. |
| The same query returns different answers on different pods | A plane is on `memory`. | Read `volatile_stores` in `/readyz` and move that plane to a shared store. |
| No replica reports `probectl_cluster_singleton_lease_holder` `1` | The database is unreachable, or migration 0054 has not run. | Check the `cluster singleton lease unavailable; replica standing by` warning and run migrations. |
| `renew_errors_total` keeps rising | The holder's lease connection is unhealthy. | Check Postgres reachability and the holder's logs. A term ends and another replica takes over. |
| The consumer-lag dashboard shows old view groups with large lag | Restarts left per-replica groups behind. | Wait for the sweep, or check that `PROBECTL_VIEW_GROUP_SWEEP` is not `0` and the broker allows group deletion. |

When the database itself moves to another region, the control plane's write
fence takes over from the lease: see
[Multi-region and active-active HA](multi-region.md#split-brain-fencing-the-safety-core).
The lease lives in the same Postgres as the data, so it follows the writer. The
repository does not document how the advisory lock behaves across a database
promotion *(unverified)*.
