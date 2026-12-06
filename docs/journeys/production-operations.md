# Operate in production

> - **Kind:** How-to
> - **What it is:** Journey J6: the route an operator follows to rehearse a rolling upgrade, run a failover drill, read the [FIPS](../glossary.md#fips) self-test result, produce a support bundle and archive the `CHAOS_DEPENDENCY_RESULT` row, with the page that owns each step.
> - **Why it exists:** Upgrade, failover, hardened crypto, supportability and chaos each have an owning page and a different command. This page puts them in one order, says what you should see after each, and says which parts are built and which are not.
> - **Use it when:** You run probectl for others, you must show an upgrade, a failover and a diagnostics path before go-live, and you need to know where the evidence stops.
> - **Read before:** [Stand up and isolate a tenant](tenant-setup.md), which creates the [tenant](../glossary.md#tenant) whose data this journey keeps alive, and [Limitations](../limitations.md), for the edges that are not served.
> - **Read after:** [Zero-downtime lifecycle](../lifecycle.md), which owns the upgrade rules, and [Supportability](../supportability.md), which owns the bundle contents.

## Who this is for

A site-reliability engineer or operator who runs the [control plane](../glossary.md#control-plane) for production. You own upgrades, failover and the on-call runbook. You need an admin credential with the `diagnostics.read` permission for steps 4 and 5. Step 1 needs a deployment with at least two control-plane replicas, and step 2 needs real regional infrastructure that probectl does not ship.

## How it works

probectl keeps its own state in [Postgres](../glossary.md#postgres), [ClickHouse](../glossary.md#clickhouse) and a metrics store. The control plane's request path is stateless, so any replica can answer any request. Background loops run only on the holder of a Postgres lease, and a deployment on in-memory stores lists them under `volatile_stores` in `/readyz` and loses that history on restart ([High availability](../ha.md#leased-singleton-background-loops)). Because of this split, so you replace replicas one at a time ([Zero-downtime lifecycle](../lifecycle.md#rolling-control-plane-upgrade)).

The journey has five steps. Each step ends in something you can check.

| Step | You do | You should see | Owned by |
| --- | --- | --- | --- |
| 1. Upgrade | Migrate, drain and replace replicas. | `/healthz` `200` and `/readyz` `503` on a draining replica. | [Zero-downtime lifecycle](../lifecycle.md) |
| 2. Failover | Lose the database writer and promote a standby. | `writes_usable` `false`, then `true`. | [Disaster recovery](../ops/dr.md), [Multi-region](../multi-region.md) |
| 3. FIPS | Read the posture of the running build. | A `fips` block with `self_test_passed`. | [Hardening](../hardening.md#power-on-self-test-post) |
| 4. Bundle | Download a secret-stripped bundle. | A `.tar.gz` of JSON files. | [Supportability](../supportability.md#support-bundle) |
| 5. Chaos | Run the local dependency drill. | One `CHAOS_DEPENDENCY_RESULT` line. | [Network chaos](../chaos.md#executable-dependency-drill) |

### What is built and what is not

The [product contract](../contract/product-contract.json) marks F33 (multi-region and high availability, [HA](../glossary.md#ha)) **partial**, and [High availability](../ha.md) says the beta claims no high availability.

The contract also marks F47 (network chaos) **partial**, and [Limitations](../limitations.md#built-not-yet-served-edges) lists what is not served.

| Built | Not built or not proven |
| --- | --- |
| Stateless request path, a fenced Postgres lease for background loops, a write fence, the readiness cluster view, and a failover drill ([High availability](../ha.md)). | A measured regional recovery time. The documented local rehearsals exclude wide-area network (WAN) timing ([Disaster recovery](../ops/dr.md#measured-results)). |
| A rolling-upgrade rule set, a migration gate and a binary rollback drill ([Zero-downtime lifecycle](../lifecycle.md#executed-v050-rollback-boundary)). | A probectl tool that measures client-visible errors during your rollout. You measure them. |
| A local chaos harness and its counter row ([Network chaos](../chaos.md)). | A chaos action through the REST (representational state transfer) interface, the CLI, the web interface, the [MCP](../glossary.md#mcp) server or an agent ([Limitations](../limitations.md#built-not-yet-served-edges)). |

The default ports, timeouts and keys behind these steps live in [Configuration](../configuration.md). This page names a key only where a step depends on it.

The running example uses the control plane at `https://control.example`, with its certificate authority ([CA](../glossary.md#ca)) file `ca.crt`. Export an [API](../glossary.md#api) token from a tenant administrator in `PROBECTL_API_TOKEN` and the tenant ID in `PROBECTL_TENANT`. Read both from your secret store. Do not type them inline.

## Step 1: rehearse a rolling upgrade

**What it does.** You apply the new release's migrations, then replace replicas one at a time while the others serve.

**What happens inside.**

1. Migrations run first. They are additive, so the still-running release keeps working. The migration gate rejects a destructive change (`make migration-gate`, [Zero-downtime lifecycle](../lifecycle.md#migrations-expandcontract-the-rollback-contract)). `probectl-control migrate` applies them and exits ([`main.go`](../../cmd/probectl-control/main.go)).
2. On `SIGTERM` or `SIGINT` (the signals that ask a process to shut down cleanly) the replica sets a draining flag. `/readyz` then answers `503 draining` while `/healthz` stays `200`, so the load balancer stops routing new requests before the replica exits ([`handlers.go`](../../internal/control/handlers.go) lines 28 to 45, [`server.go`](../../internal/control/server.go) lines 405 to 406). The unit test `TestReadyzDrains` checks both answers ([`drain_test.go`](../../internal/control/drain_test.go)).
3. The shipped [Helm](../glossary.md#helm) chart points the readiness probe at `/readyz` and the liveness probe at `/healthz` ([`deployment.yaml`](../../deploy/helm/probectl/templates/deployment.yaml) lines 191 to 203). Its pod disruption budget is off by default ([`values.yaml`](../../deploy/helm/probectl/values.yaml) lines 435 to 440).
4. The drain window is `PROBECTL_SHUTDOWN_TIMEOUT`, and `PROBECTL_DRAIN_GRACE` keeps the listener open while readiness reports `503` ([Configuration](../configuration.md)).

Probe the two endpoints on the replica you are draining:

```sh
curl --cacert ca.crt https://control.example/healthz
curl --cacert ca.crt https://control.example/readyz
```

**What you should see.** During the drain, `/healthz` returns `200` and `/readyz` returns `503`. The replacement serves only after `/readyz` returns `200`.

**Rehearse compatibility with the executable drill.** `make upgrade-rollback-drill-isolated` builds the `v0.5.0` tag, upgrades a disposable real Postgres to the current schema, rolls the old binary back onto it and rolls forward again. It checks tenant data, wrapped keys and audit-chain continuity at each boundary ([Zero-downtime lifecycle](../lifecycle.md#executed-v050-rollback-boundary)). It proves binary and schema compatibility. It does not prove [Kubernetes](../glossary.md#kubernetes) scheduling or client-visible error rates.

**Measure the client-visible error rate yourself.** The repository has no check that counts errors seen by clients during a rollout. Run your own load generator against the load balancer while you replace replicas, and record the error count. Without that count you have shown a sequence, not zero downtime.

**Roll agents.** Promote a new agent version one cohort at a time: [canary](../glossary.md#canary), then early, then main. The control plane plans the waves and verifies each one from the agent registry. [Staged fleet rollout](../ops/fleet-rollout.md) owns the commands, and [Install probectl: start here](../ops/install-front-door.md) owns the site-by-site installer.

## Step 2: run a failover drill

**What it does.** You remove the database writer, promote a standby, and watch writes stop and resume.

**What happens inside.** The control plane keeps a cluster view. A write fence refuses a mutating request unless the writer endpoint reaches the current primary, and it reports the state in `/readyz` ([`clusterapi.go`](../../internal/control/clusterapi.go), [Multi-region](../multi-region.md#split-brain-fencing-the-safety-core)). The cluster block appears only for an authenticated caller. An anonymous probe sees status only ([`handlers.go`](../../internal/control/handlers.go) lines 33 to 41 and 83 to 86).

Read the view with the tenant token while you trigger the failover:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://control.example/readyz
```

**What you should see.** While the fence blocks writes, the response is `200` with `"writes_usable": false` under `cluster`, because reads still work. Writes resume once the writer endpoint reaches the promoted primary and the fence verifies it. The fields come from `cluster.Status` ([`cluster.go`](../../internal/cluster/cluster.go) lines 108 to 119). Check an authenticated tenant read and your telemetry ingest separately, because readiness covers neither.

**Run the shipped drills.** `make failover-drill-isolated` kills a Postgres primary on a single-host Docker Compose stack, promotes the streaming replica and measures the time to the first write and the acknowledged rows lost ([`failover_drill.sh`](../../scripts/failover_drill.sh), [Disaster recovery](../ops/dr.md#the-drill-executed-not-aspirational)). The recorded single-host rehearsal is not a regional recovery time ([Disaster recovery](../ops/dr.md#served-api-recovery-rehearsal)). Measure WAN, writer-endpoint repointing and fence release in your own deployment.

**Know the telemetry recovery point.** The ClickHouse telemetry store does not replicate across regions by default. Its recovery point is your off-region backup cadence unless you set up telemetry-store replication ([Multi-region](../multi-region.md#metadata-vs-telemetry-the-rpo-asymmetry)). Record both numbers.

## Step 3: read the FIPS self-test result

**What it does.** It shows whether the running binary is the hardened build and whether its power-on self-test passed.

**What happens inside.** Every shipped command runs `crypto.RunPowerOnSelfTest` before it touches key material, and the self-test fails closed: an error stops the process rather than serving ([`main.go`](../../cmd/probectl-control/main.go) lines 72 to 81, [`selftest.go`](../../internal/crypto/selftest.go) lines 66 to 76). The self-test runs known-answer tests and, in a `probectl_fips` build, asserts that the validated Go module is active ([Hardening](../hardening.md#power-on-self-test-post)). `GET /v1/editions` returns the posture under `fips` ([`editionsapi.go`](../../internal/control/editionsapi.go) lines 71 to 90):

```sh
curl --fail --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://control.example/v1/editions
```

**What you should see.** The `fips` block has `build_tag`, `module_active`, `enforced`, `module_version` (only when the module is active) and `self_test_passed` ([`selftest.go`](../../internal/crypto/selftest.go) lines 36 to 50). Read the fields together. `self_test_passed: true` also appears on a normal build, because the self-test runs everywhere. The hardened build is live only when `build_tag` and `module_active` are both `true`. `enforced` is `true` when the Go FIPS module runs in enforced mode ([Hardening](../hardening.md#activating-the-module)).

**Prove the build before you ship it.** `make fips-gate` builds nothing for you to run. It runs the self-test, the transparent-swap test and the status test with the validated module active ([Makefile](../../Makefile) lines 106 to 111). [FIPS evidence](../compliance/fips-evidence.md) records which module certificate applies. probectl has no certificate of its own: check the module's status with the validating body yourself.

## Step 4: produce a support bundle

**What it does.** It writes one archive of JSON files that a diagnostician can read without any secret in it.

**What happens inside.** `GET /v1/diagnostics/bundle` needs `diagnostics.read` and resolves the caller's tenant first ([`diagnostics.go`](../../internal/control/diagnostics.go) lines 291 to 314). The bundle uses an allowlist of known-non-secret configuration keys, counts-only topology for that tenant, and a final scrub of this deployment's own secret values ([Supportability](../supportability.md#how-it-stays-secret-free-defense-in-depth)). The tenant endpoint drops the deployment-wide infrastructure keys, for example `database_url` and `region` ([`config.go`](../../internal/config/config.go) lines 2526 to 2555).

```sh
curl --fail --cacert ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  https://control.example/v1/diagnostics/bundle -o probectl-support.tar.gz
tar -tzf probectl-support.tar.gz
```

**What you should see.** A gzipped archive that lists these files, which the completeness test pins ([`completeness_test.go`](../../internal/support/completeness_test.go)):

```text
version.json  config-redacted.json  health.json  self-metrics.json
topology-summary.json  device-collection.json  flow-ingest-quality.json
l7-capture.json  runtime.json  manifest.json
```

**Offline alternative.** On the control host, `probectl-control support-bundle -o file` builds a bundle without a running server. It loads the full configuration, so it needs the same environment as `serve`: a database URL, a session key (`PROBECTL_SESSION_HMAC_KEY`, 64 hex characters) or dev auth, and an envelope key. `envelope_key_configured` is `true` when `PROBECTL_ENVELOPE_KEY` or `PROBECTL_ENVELOPE_KEY_FILE` is set ([Configuration](../configuration.md)). The database URL keeps its user with the password replaced.

```sh
PROBECTL_DATABASE_URL='postgres://probectl:<password>@127.0.0.1:1/probectl' \
PROBECTL_SESSION_HMAC_KEY=<64 hex characters> \
PROBECTL_ENVELOPE_KEY=<base64 32-byte key> \
probectl-control support-bundle -o probectl-support.tar.gz
```

With an unreachable database, a dummy password and a placeholder envelope key, this wrote ten files. `config-redacted.json` held `"database_url": "postgres://probectl:xxxxx@127.0.0.1:1/probectl"` and `"envelope_key_configured": true`, and a search of the whole archive for the dummy password found nothing ([`support.go`](../../cmd/probectl-control/support.go)). The secret scrub is tested by `TestBundleHasNoSecrets` ([`support_test.go`](../../internal/support/support_test.go)). Read the archive before you send it. The test proves the known values, not every future value.

## Step 5: run the chaos dependency drill

**What it does.** It injects four local faults and prints one counter row: a full agent buffer, memory pressure on a limiter, a killed worker process, and a dropped loopback dependency.

**What happens inside.** `make chaos-dependency-drill` runs `go run ./cmd/probectl-chaos-dependency-drill` ([Makefile](../../Makefile) lines 679 to 681). The drill uses a temporary directory, a throwaway worker process and a loopback [TCP](../glossary.md#tcp-and-udp) listener. It exits non-zero unless all four recovery assertions pass ([`dependency_drill.go`](../../internal/chaos/dependency_drill.go) lines 67 to 130).

This is a local evidence drill. It is not a served production workflow, not a remote chaos API, and not an automated remediation surface. It does not call the control-plane API, is not exposed through REST/UI/MCP/agent control, and never mutates a live cluster. The served-surface absence is tracked in [Limitations](../limitations.md#built-not-yet-served-edges).

Run it from a repository checkout and archive the row:

```sh
make chaos-dependency-drill | tee /tmp/probectl-chaos-dependency.txt
grep '^CHAOS_DEPENDENCY_RESULT ' /tmp/probectl-chaos-dependency.txt
```

**What you should see.** One line. The drill printed this at this commit:

```text
CHAOS_DEPENDENCY_RESULT disk_full_enqueued=2 disk_full_rejected=1 disk_full_dropped=1 disk_full_bytes=208 disk_full_recovery_drained=2 memory_pressure_admitted=2 memory_pressure_dropped=3 memory_pressure_quiet_admitted=1 pod_kill_killed=1 pod_kill_restarts=1 pod_kill_requeued=1 pod_kill_recovered_acks=2 dependency_healthy=1 dependency_outage_failed=1 dependency_recovered=1 recovery_assertions=4
```

The row matches the one in [Network chaos](../chaos.md#executable-dependency-drill). `recovery_assertions=4` is the pass condition.

**The UDP efficacy self-test.** A separate integration test (`go test -tags=integration ./internal/chaos/ -run Chaos`) sends real UDP probes through an in-process proxy, injects a partition, and expects the multi-window burn-rate [alert](../glossary.md#alert) to fire and then clear after the heal ([Network chaos](../chaos.md#the-efficacy-self-test)). It needs the integration build and is not part of the drill row.

The product contract marks F47 **partial** for its local drill scope. Remotely callable chaos through REST, the tenant CLI, or the UI remains `none-by-design` until a separately approved, human-gated, audited operator workflow exists.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `/readyz` stays `503` after the replacement starts | The database ping failed, or the replica is still draining. | Check the database from the replica, then the deep health report in `GET /v1/diagnostics` ([Supportability](../supportability.md#deep-health-checks)). |
| `/readyz` answers `200` with no `cluster` block | The caller is anonymous, or the deployment is single-region. | Send the bearer token, and check that multi-region is configured ([Multi-region](../multi-region.md#operating-it)). |
| Mutating requests answer `503` during failover | The write fence is closed. | Repoint the writer endpoint at the promoted primary, then watch `writes_usable` ([Disaster recovery](../ops/dr.md#real-event-quick-reference)). |
| The process exits at start with `crypto power-on self-test: ...` | The power-on self-test failed, so the process refuses to serve. A running control plane never reports `self_test_passed: false`. | Do not run that binary. Read the error text and the self-test steps in [Hardening](../hardening.md#power-on-self-test-post). |
| `403` on the bundle or diagnostics | The credential lacks `diagnostics.read`. | Use an admin token ([Supportability](../supportability.md#getting-a-bundle)). |
| The chaos drill exits non-zero | A recovery assertion did not hold. | Treat it as a failed drill and read the error line on standard error ([`main.go`](../../cmd/probectl-chaos-dependency-drill/main.go)). |

## You are done when

- A rollout showed `/readyz` `503` on each draining replica and `200` on its replacement, and your own load generator recorded the client-visible error count.
- A failover rehearsal showed `writes_usable` `false` and then `true`, and you recorded your own recovery time and the telemetry-store recovery point.
- `GET /v1/editions` shows the `fips` posture you expect, with `build_tag` and `module_active` read together with `self_test_passed`.
- A support bundle lists the ten files above, and you read it before sharing it.
- You archived a `CHAOS_DEPENDENCY_RESULT` row with `recovery_assertions=4`.

## Next

Return to the start of the chain in [Stand up and isolate a tenant](tenant-setup.md), which creates the tenants this journey keeps running.

**Journey:** J6 · **Visits:** F28 (Zero-downtime lifecycle), F32 (FIPS-mode crypto), F33 (Multi-region / HA), F35 (Supportability), F47 (Network chaos)
