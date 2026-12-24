# Running probectl in production

> - **Kind:** Index
> - **What it is:** The map of the five capabilities that keep a probectl deployment running after install: zero-downtime upgrades and fleet rollout, the [FIPS](../glossary.md#fips) (Federal Information Processing Standards) build, multi-region high availability, data governance, and supportability. Each row says what the capability is, its delivery status in the product contract, and which page owns it.
> - **Why it exists:** An observability tool must stay up when the network is in trouble. These capabilities are spread over many pages, and a reader who wants to upgrade, fail over, delete data or send a diagnostic file needs the right page first.
> - **Use it when:** You operate a probectl deployment and need the page for an upgrade, a rollout, a hardened build, a regional failure, a retention or erasure rule, or a support ticket.
> - **Read before:** [Architecture](../architecture.md), for the [control plane](../glossary.md#control-plane), the stores and the [tenant](../glossary.md#tenant) boundary that these procedures act on.
> - **Read after:** [Zero-downtime lifecycle](../lifecycle.md), the page you need first for any upgrade.

The feature statuses on this page come from the `features` list in
[`product-contract.json`](../contract/product-contract.json). The contract wins
over any other page, and [`featureCatalog.ts`](../../web/src/featureCatalog.ts)
mirrors it for the web interface.

## The five capabilities

| Contract row | Status | What it is | Owner pages |
| --- | --- | --- | --- |
| **F28**, Zero-downtime lifecycle + fleet rollout | delivered | You upgrade control-plane [replicas](../ha.md) (identical copies) one at a time while the others serve, and you move enrolled agents to a new version wave by wave. | [Zero-downtime lifecycle](../lifecycle.md), [Staged fleet rollout](../ops/fleet-rollout.md), [Upgrade notes](../upgrade-notes.md) |
| **F32**, FIPS-mode crypto | delivered | A separate build that sends every cryptographic primitive through `internal/crypto` and operates the FIPS 140-3 validated Go Cryptographic Module. It is a build, not a runtime switch. | [Hardening, FIPS 140-3 mode](../hardening.md#1-fips-140-3-mode), [FIPS 140-3 evidence](../compliance/fips-evidence.md) |
| **F33**, Multi-region and high availability ([HA](../glossary.md#ha)) | **partial** | Several identical control-plane replicas per region, one database writer, and a [write fence](../multi-region.md#split-brain-fencing-the-safety-core) that stops two nodes from both accepting writes. | [High availability](../ha.md), [Multi-region](../multi-region.md), [Region failover runbook](../runbooks/region-failover.md), [Disaster recovery](../ops/dr.md) |
| **F34**, Advanced governance | **partial** | One per-tenant view of how data is classified, masked, retained, erased and keyed. | [Advanced data governance](../governance.md), [Data retention](../data-retention.md), [Per-tenant keys and BYOK](../byok.md) |
| **F35**, Supportability | delivered | A support bundle that carries no secrets, deep health checks, and metrics that probectl publishes about itself. | [Supportability](../supportability.md) |

probectl claims no high availability and no capacity tier yet. The multi-region
design and its tests ship, and the claim waits for a measured reference
deployment. [Disaster recovery](../ops/dr.md#what-disaster-recovery-covers)
states that claim and why. Its recovery point and recovery time objectives ([RPO](../glossary.md#rpo-and-rto)
and RTO) are provisional targets until your own failover drills back them
([Recovery objectives](../ops/dr.md#recovery-objectives)), and the live
cross-region drill is yours to run
([The drill](../ops/dr.md#the-drill-executed-not-aspirational)).

## What each capability is

- **Lifecycle and rollout.** Old and new releases run side by side, so
  schema and agent protocol must serve both. The skew window and
  `PROBECTL_AGENT_MIN_VERSION` are in [Configuration](../configuration.md#agent-transport)
  and [Agent version skew](../lifecycle.md#agent-version-skew). Cohorts are in
  [Staged fleet rollout](../ops/fleet-rollout.md#waves-and-cohorts).
- **FIPS.** A build, `GOFIPS140=v1.0.0` with `-tags probectl_fips`. probectl
  has no separate certificate from the Cryptographic Module Validation Program
  (CMVP); the validated module does ([FIPS 140-3 evidence](../compliance/fips-evidence.md#what-probectl-claims)).
  The control plane and each agent binary run a power-on self-test, and it
  fails closed ([Power-on self-test](../hardening.md#power-on-self-test-post)).
- **Multi-region and high availability (HA).** Inert unless `PROBECTL_REGION`
  is set ([Multi-region](../multi-region.md#what-the-repository-claims)). The write
  fence stops two nodes accepting writes.
  The telemetry store does not replicate across regions by default
  ([Metadata vs telemetry](../multi-region.md#metadata-vs-telemetry-the-rpo-asymmetry)).
- **Governance.** Classification, masking, retention, erasure, residency and
  keys; see [Data retention](../data-retention.md) and [Editions](../editions.md)
  for the `governance` and `byok` license features.
- **Supportability.** A secret-free support bundle, from the [API](../glossary.md#api) or offline
  from the binary ([Supportability](../supportability.md#support-bundle)).

## Where each capability is delivered

The surfaces below are the entries that [`capabilities.yaml`](../../capabilities.yaml)
records for each row. "None" means the catalog declares the surface
none-by-design, with its reason.

| Row | REST (representational state transfer) route | CLI | Web |
| --- | --- | --- | --- |
| F28 | `GET /v1/rollouts`, `POST /v1/rollouts/{id}/advance` | `probectl rollout list`, `probectl rollout advance` | Admin ([`RolloutCard.tsx`](../../web/src/routes/admin/RolloutCard.tsx)) |
| F32 | `GET /v1/editions` | `probectl editions status` | Admin |
| F33 | None: posture rides `GET /readyz` | None: failover is an operator runbook | Federated |
| F34 | `GET /v1/lifecycle/retention`, `GET /provider/v1/tenants/{id}/governance` | `probectl lifecycle retention`, `probectl governance tenant` | Admin, Provider console |
| F35 | `GET /v1/diagnostics`, `GET /v1/diagnostics/bundle` | `probectl diagnostics status`, `probectl diagnostics bundle`, and the offline `probectl-control support-bundle` | Admin |

The health probes `GET /healthz` and `GET /readyz` are described in
[Control plane](control-plane.md#health-probes).

## Example: first look at a running deployment

These commands read state, except the last, which writes one file. They need
`PROBECTL_API_URL`, `PROBECTL_API_TOKEN` and `PROBECTL_TENANT` set. The tenant
is a UUID, the same one the token belongs to; a different one gets `401`
([`cli.go:92`](../../internal/cli/cli.go),
[`auth.go:507`](../../internal/control/auth.go)). The first two need the
`diagnostics.read` permission ([`v1.go:174-199`](../../internal/control/v1.go)).

```sh
export PROBECTL_TENANT=<tenant-uuid>
probectl diagnostics status   # deep health: one status per component
probectl editions status      # license state
probectl rollout list         # staged agent rollouts, if any
probectl-control support-bundle -o ./probectl-support.tar.gz   # writes a file; run on the control-plane host
```

This page shows no output. [Control plane](control-plane.md) shows how to set
the environment, and the recorded results live in
[Supportability](../supportability.md#getting-a-bundle) and
[Staged fleet rollout](../ops/fleet-rollout.md#run-a-rollout).

## Failure modes

| Symptom | Cause | Where to go |
| --- | --- | --- |
| A new replica receives no traffic | It has not reported ready yet. | [Zero-downtime lifecycle](../lifecycle.md#3-the-replacement-becomes-ready) |
| A write returns `503 writer_unavailable` | The write fence cannot prove the target is the primary. | [Multi-region](../multi-region.md#split-brain-fencing-the-safety-core) |
| A binary refuses to start in the FIPS build | The power-on self-test failed. | [Hardening](../hardening.md#power-on-self-test-post) |
| An agent is rejected as too old | It is outside the version window. | [Agent version skew](../lifecycle.md#agent-version-skew) |
| An erase leaves data in a backup | Backups keep their own clock. | [Data retention](../data-retention.md#copies-outside-the-live-stores) |

**Covers:** F28, F32, F33, F34, F35
