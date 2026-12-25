# Per-tenant metering, usage & billing export

> - **Kind:** Reference
> - **What it is:** The MSP-tier feature that counts what each [tenant](glossary.md#tenant) uses, serves the counts over the provider [API](glossary.md#api) (application programming interface), signs a comma-separated values (CSV) or JSON Lines export of them, and caps how many agents and tests a tenant may create.
> - **Why it exists:** An [MSP](glossary.md#msp) (managed service provider) that hosts many tenants must answer "how much did each tenant use this month?" for showback, capacity planning and its own customer invoices. probectl counts and exports. It does not invoice.
> - **Use it when:** You run an MSP deployment and need the meter definitions, the usage and export routes, the export signature, the quota rules or the [PSA](glossary.md#psa) (professional services automation) sync boundary.
> - **Read before:** [Editions and licensing](editions.md) — which license tier unlocks `metering`.
> - **Read after:** [Tenant fairness](fairness.md) — the core layer that throttles ingest, which quotas never do.

## What metering is

**Metering** is per-tenant counting. A **tenant** is one customer of the deployment. probectl keeps one number per tenant, meter and hour, and the MSP reads those numbers through the provider API. Three words matter:

- **Showback** shows a tenant what it consumed. probectl does the counting and does no charging.
- A **quota** is a cap on how many of a resource a tenant may create.
- A **billing export** is a file the MSP loads into its own PSA or billing system.

The meters are the probectl-to-MSP consumption basis, and the MSP may use them for its own customer pricing. This page does not state a price. No price list or pricing model is published, and commercial terms are set per agreement ([Plans and metering](pricing.md)).

Metering is an MSP-tier feature. The license feature `metering` belongs to the MSP tier only ([`license.go:112-123`](../internal/license/license.go)); [Editions and licensing](editions.md) owns the tier table. The code lives in `ee/billing`. Core ships only the inert seam in [`internal/usage`](../internal/usage/usage.go): its recorder is a no-op and its quota gate allows everything. Without the license:

- `attachMetering` returns nil, so nothing records and no counter reaches [Postgres](glossary.md#postgres) ([`ee_attach.go:70-73`](../cmd/probectl-control/ee_attach.go)).
- `attachQuotaChecker` returns nil, so no quota is enforced ([`ee_attach.go:884-887`](../cmd/probectl-control/ee_attach.go)).
- The four provider routes answer `404`, not `403`, so the feature does not advertise itself ([`metering.go:82`](../ee/provider/metering.go), test `TestMeteringHiddenWhenUnattached`).

## How it works

```text
verified result / flow / AI ──usage.RecordEvent──▶ usage_event_journal + usage_records
                                                 (one PostgreSQL transaction)
Collector (every 15 min) ─gauges────────────────▶ usage_records ◀── GET /provider/v1/usage
                                                                  GET /provider/v1/usage/export (signed)
tenant_quotas ◀── PUT …/quotas
      │
      └──▶ QuotaChecker ◀── usage.AllowCreate in test and agent creation paths
```

### The meters

A **counter** only rises, so a period's value is the sum. A **gauge** is a level at a moment, so a period's value is the peak. The list comes from `Meters()` ([`usage.go:21-46`](../internal/usage/usage.go)); the unit comes from `MeterUnit` ([`billing.go:35-40`](../ee/billing/billing.go)).

| Meter | Kind | Unit | Recorded when |
| --- | --- | --- | --- |
| `agents` | gauge | count | The collector counts the agents table of each tenant. |
| `tests` | gauge | count | The collector counts the tests table of each tenant. |
| `results_ingested` | counter | count | A result's series lands in the store ([`consumer.go:655-662`](../internal/pipeline/consumer.go)). Cardinality-dropped and dead-lettered results do not count. |
| `ingest_bytes` | counter | bytes | The payload bytes of that same result. |
| `flow_events` | counter | count | A flow batch lands in the flow store, by the number of flows in it. A dead-lettered batch does not count ([`flow.go:370-382`](../internal/pipeline/flow.go)). |
| `ai_calls` | counter | count | An AI answer passes validation, analysis, and its required audit append, immediately before the successful response is written ([`ai.go`](../internal/control/ai.go)). Rejected questions and failed analysis do not count, and a repeat with the same [`Idempotency-Key`](ai-rca.md#audit-limits-and-persistence) counts once. |

Fairness uses some of the same names (`results_ingested`, `ingest_bytes`, `flow_events`) for its admission buckets. It also bounds `device_metrics` and `ndr_flow_events`, which are processing meters and not billing meters ([`fairness.go:65-84`](../internal/fairness/fairness.go)). Fairness owns throttling: see [Tenant fairness](fairness.md).

There is no second metering pipeline. The counters ride on the tenant-tagged streams that already flow, and the call sites call `usage.RecordEvent` with a stable source identity.

### Crash durability and replay

When a result or flow batch lands in its telemetry store, its consumer passes the verified tenant, the broker delivery identity and the meter increments to the recorder. [Kafka](glossary.md#kafka) uses topic, partition and offset; [NATS](glossary.md#nats) uses stream and sequence. The in-process development bus mints an identity when it publishes. An answered AI question uses the answer ID. A missing source identity makes licensed metering fail closed ([`bus.go`](../internal/bus/bus.go), [`recorder.go`](../ee/billing/recorder.go)).

The recorder claims a hash of that identity in `usage_event_journal` and increments all of its hourly counters in **one PostgreSQL transaction** ([`store.go`](../ee/billing/store.go), migration [`0284`](../migrations/0284_usage_event_journal.sql)). It returns only after commit; the process holds no unflushed counter buffer. A restarted replica or an uncertain commit acknowledgement can retry the same event: the existing claim makes the retry a no-op, including across an hour boundary. The journal carries the tenant ID, the identity digest and the event's place in its broker lane, not the source payload.

**The replay window.** Markers go after seven days, so the journal holds one row for each event of the last week and no more. Size the provider PostgreSQL store for that volume. The collector prunes it on every round and leaves one checkpoint per tenant and lane in `usage_event_checkpoints` (migration [`0307`](../migrations/0307_usage_event_checkpoints.sql)). A broker numbers its records in order, so a replay at or below the checkpoint is known to have been counted, however late it comes. A topic that was deleted and made anew numbers its records from zero again; those are told apart by the time the broker took them, and are counted ([`replay.go`](../ee/billing/replay.go), `TestUsageJournalForgetsOldEventsButNotThatTheyCounted`). One limit: a record that stays uncounted for more than a week while later records of its lane are counted is taken for a replay, and is never billed. Direct backfill batches still have their separate `usage_flush_batches` idempotency table ([`0119`](../migrations/0119_usage_flush_batch_idempotency.sql)).

Each live event waits for its own provider transaction. This makes PostgreSQL write capacity part of licensed ingest capacity. Benchmark the licensed path against the intended tier before sizing or claiming its ingest floor; the [L/XL/XXL scale gate](scale-gate.md) does not yet record a licensed metering receipt. If the provider database cannot keep up, ingest backpressures rather than silently dropping usage.

If the journal transaction fails after a result or flow store write, the consumer leaves its source message unacknowledged and retries it; NATS treats this as infrastructure failure rather than exhausting its ordinary poison-message limit. This can pause counted ingest until PostgreSQL recovers. An AI answer returns `503` without its answer body if metering fails after the required audit append. The source store and billing database are separate systems: the retry may repeat a telemetry write, and an AI answer can be counted after its audit append but before the [HTTP](glossary.md#http) client receives it. Those delivery windows remain outside one atomic transaction.

A tenant under erasure is fenced at the recorder and database trigger, so an old source cannot recreate usage after deletion. The provider erasure finalization removes and verifies the tenant's journal markers and checkpoints along with its billing rows (tests `TestDurableEventDropsAnErasedTenantsUsage` and `TestPGDurableUsageEventSurvivesRestartAndKeepsTenantScope`).

### Why the gauges are exact

The collector snapshots once at startup and then every 15 minutes, for every active or suspended tenant ([`collector.go:59-108`](../ee/billing/collector.go)). It counts `agents` and `tests` with `count(*)` inside each tenant's own scope (`tenancy.InTenant`). A pooled tenant reads through its tenant isolation policy ([RLS](glossary.md#rls), the Postgres filter that limits each query to one tenant's rows) and a siloed tenant reads its own schema. The collector has no cross-tenant read path, so the counts are the stored truth and a siloed tenant is counted once. The snapshot of the current hour is overwritten by the next one, so an hourly gauge row holds the last snapshot of that hour. The peak is taken when records are rolled up to a day.

A failing tenant is logged and skipped, so one tenant's trouble does not blank the others.

### Where the data lives

`usage_records` and `tenant_quotas` come from migration [`0026_metering.sql`](../migrations/0026_metering.sql); the event journal comes from migration [`0284`](../migrations/0284_usage_event_journal.sql) and its checkpoints from [`0307`](../migrations/0307_usage_event_checkpoints.sql). All four carry `tenant_id` and FORCE RLS. The provider role may write and read usage and quota rows across tenants for showback. Journal identities and checkpoints are narrower: the provider role reaches them one tenant at a time, after binding that tenant, and the app role has no grant on them. They stay pooled and are never copied into silo schemas. The app role can read its own usage and quota rows under RLS, but no tenant-facing route serves usage today.

## The provider routes

These routes belong to the [provider plane](glossary.md#provider-plane) and need an operator session ([`handler.go:218-221`](../ee/provider/handler.go)). Any operator may read. Quota writes need the admin role.

| Route | What it does |
| --- | --- |
| `GET /provider/v1/usage` | Usage records and the meter list. |
| `GET /provider/v1/usage/export` | The same records as a signed CSV or JSON Lines file. |
| `GET /provider/v1/tenants/{id}/quotas` | The tenant's quota. |
| `PUT /provider/v1/tenants/{id}/quotas` | Replace the tenant's quota. Admin only. |

Both usage routes take the same query parameters ([`metering.go:57-99`](../ee/provider/metering.go)):

| Parameter | Default | Meaning |
| --- | --- | --- |
| `from`, `to` | Start of the current UTC month, end of the current hour | RFC 3339 times. A row is in the window when its period start is in `[from, to)`. |
| `tenant_id` | all tenants | Restrict to one tenant. |
| `rollup` | `day` | `day` sums counters and takes the peak of gauges. `hour` returns the stored rows. Any other value is a `400`. |
| `format` | `csv` | Export only: `csv` or `jsonl`. Any other value is a `400`. |

The usage response is `{"items": [...], "meters": [...]}`. The `agents` and `tests` rows also carry `quota` and `over_quota` when the tenant has a cap, so an operator reads "3 of 2" on one page. A failed quota lookup leaves the row unannotated.

Every usage read and export is recorded in the provider audit stream as
`provider.usage_read` or `provider.usage_exported` before it is served. If that
record cannot be written, the response is refused (`auditedRead`,
[`handler.go`](../ee/provider/handler.go), tests
`TestProviderUsageReadIsAuditedAndFailsClosed` and
`TestProviderUsageExportIsAudited`).

### The export format

The columns are a stable contract, and only additive changes are allowed ([`export.go:17-30`](../ee/billing/export.go)):

```text
tenant_id,tenant_slug,meter,kind,period_start,period_end,value,unit
```

Times are RFC 3339 in UTC. JSON Lines carries the same field names, one object per line; `quota` and `over_quota` may appear there when set. Test `TestUsageExportFormats` pins the CSV byte for byte ([`billing_test.go:165-198`](../ee/billing/billing_test.go)). This is the golden text it asserts, for tenants `acme` and `globex`:

```text
tenant_id,tenant_slug,meter,kind,period_start,period_end,value,unit
11111111-1111-1111-1111-111111111111,acme,results_ingested,counter,2026-06-05T14:00:00Z,2026-06-05T15:00:00Z,105,count
22222222-2222-2222-2222-222222222222,globex,ingest_bytes,counter,2026-06-05T14:00:00Z,2026-06-05T15:00:00Z,51200,bytes
22222222-2222-2222-2222-222222222222,globex,agents,gauge,2026-06-05T14:00:00Z,2026-06-05T15:00:00Z,3,count
```

### The export is signed

The handler renders the body into a buffer, signs the exact bytes with Ed25519 (a public-key signature scheme) through `internal/crypto`, and sets four headers before it writes the body ([`metering.go:148-190`](../ee/provider/metering.go)):

| Header | Value |
| --- | --- |
| `X-Probectl-Usage-Signature-Alg` | `ed25519` |
| `X-Probectl-Usage-Signature` | Base64 detached signature over the body |
| `X-Probectl-Usage-Signing-Key` | Base64 of the public key PEM |
| `X-Probectl-Usage-Signing-Key-Fingerprint` | `sha256:` and the hex hash of that PEM |

The signing key is the deployment's incident-evidence key, `PROBECTL_EVIDENCE_SIGNING_KEY` or `PROBECTL_EVIDENCE_SIGNING_KEY_FILE`; [Configuration](configuration.md) owns both keys ([`ee_attach.go:92-122`](../cmd/probectl-control/ee_attach.go)). With neither set, the [control plane](glossary.md#control-plane) mints an ephemeral key at boot and logs a warning. The exports still verify against the public key in their own headers, but the key changes on every restart, so pin a stable key. An export that cannot be signed fails closed: the handler returns an error and no body (test `TestUsageExportFailsClosedWithoutSigningKey`).

`probectl billing export` verifies before it writes ([`cli.go`](../internal/cli/cli.go)). It refuses the export, writes nothing and exits non-zero when the attachment is missing, the algorithm is not `ed25519`, the signature or key is missing, the key does not match the fingerprint header, or the signature does not verify over the body. Test `TestBillingExportDeliversTheSignedFeed` covers signed, tampered, unsigned, mismatched-fingerprint and missing-attachment cases.

Without a pin, the key and fingerprint arrive in the same response, so verification proves integrity but not which deployment signed it. Obtain the signer fingerprint from the deployment operator through a separate trusted channel, then pin it on every export:

```sh
probectl billing export --expected-fingerprint 'sha256:<operator-published-64-hex>' --query format=csv --query tenant_id=<tenant-uuid>
```

The CLI rejects a malformed pin before sending a request and rejects a self-consistent export signed by another key without writing its body. An omitted pin retains the prior integrity-only behavior for existing scripts; do not treat that as origin authentication.

The CLI subcommands, as built from this tree:

```text
$ probectl billing
billing — provider usage, billing export, and quotas

Subcommands:
  export             GET /provider/v1/usage/export
  quotas <id>        GET /provider/v1/tenants/{id}/quotas
  set-quotas <id>    PUT /provider/v1/tenants/{id}/quotas
  usage              GET /provider/v1/usage

Flags: --query k=v (repeatable), --body JSON, global --json
```

A monthly export for one tenant is `probectl billing export --query format=csv --query tenant_id=<tenant-uuid>`. The default window is the month to date, so you need no `from` or `to` for that.

## Quotas

The `tenant_quotas` table holds one row per tenant with `max_agents` and `max_tests`. `null` means unlimited, and a negative value is a `400`. An admin sets them with `PUT /provider/v1/tenants/{id}/quotas` or in the [provider console](provider-console.md#the-cards). Each change is recorded as `provider.quota_set`. The quota write and provider audit append share one Postgres transaction; a failed audit rolls the quota back and leaves the quota cache intact ([`store.go`](../ee/billing/store.go), [`service.go`](../ee/provider/service.go)). When the license has lapsed into read-only, a quota write returns `403 license_read_only` and usage reads keep working (test `TestQuotaWriteReadOnlyDegrade`).

### What a quota gates

A quota gates creation of control-plane resources and nothing else. `AllowCreate` denies when the live count is at or above the limit ([`quota.go:77-107`](../ee/billing/quota.go)).

| Creation path | Refusal |
| --- | --- |
| Create a test, `POST /v1/tests` ([`v1.go:599-605`](../internal/control/v1.go)) | `403` with code `quota_exceeded` |
| Register a new agent over [gRPC](glossary.md#grpc) ([`service.go:249-258`](../internal/agenttransport/service.go)) | gRPC `ResourceExhausted` |
| Register a bus collector, `POST /v1/collectors/register` ([`enroll.go:677-829`](../internal/enroll/enroll.go), [`enrollapi.go`](../internal/control/enrollapi.go) `handleRegisterCollector`) | `403` with code `quota_exceeded` |

The gRPC path checks only an agent the registry does not know, so a running agent that re-registers after a restart is never refused. The collector path also exempts a pinned ID only when the same tenant's registry row already exists ([`enroll.go`](../internal/enroll/enroll.go)). A new or foreign-tenant ID still passes the quota gate; an existing collector can renew at the cap.

A quota is a billing control and not a security boundary:

- **Telemetry is never quota-dropped.** Throttling pooled ingest is the job of [Tenant fairness](fairness.md).
- **A lookup or count failure allows the create.** `AllowCreate` returns nil when the quota or the counts cannot be read ([`quota.go:80-96`](../ee/billing/quota.go)), so a database fault does not stop provisioning. The metering counters still record what happened.
- **The count is live and exact.** It runs inside the tenant's own scope. Only the quota lookup is cached, for 30 seconds ([`ee_attach.go:888`](../cmd/probectl-control/ee_attach.go)), and a quota write drops the cached entry at once.

## PSA billing sync

The usage export is pull-only: an operator requests it. Separately, an MSP may configure a background sync to its own PSA, which is another path. Setting `PROBECTL_HALO_PSA_BILLING_CONFIG` or `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` starts a worker under the `metering` license ([`ee_attach.go:157-193`](../cmd/probectl-control/ee_attach.go)). Both keys, the route format and the failure modes are in [Configuration](configuration.md) and [HaloPSA usage billing](oncall-itsm.md#halopsa-usage-billing-msp). In short, the code does this:

- Every 15 minutes, for each tenant the MSP mapped, it counts monitored devices and registered agents ([`psa_sync.go:59, :310-344`](../ee/billing/psa_sync.go)).
- It writes only those two counts to the MSP's own Halo or Autotask instance. It does not send the six meters, and `ee/billing` imports no [HTTP](glossary.md#http) client of its own.
- Before a write it records `billing.psa.sync.requested` in the tenant audit stream, and afterwards `billing.psa.sync.result`.
- It stops writing when the license turns read-only.
- The contract marks native PSA sync as a preview ([`product-contract.json:418-420`](contract/product-contract.json), feature F53).

Nothing in `ee/billing` or `internal/usage` sends meter values to probectl. The only path for usage data to reach probectl is an export the operator runs and sends; nothing is sent automatically ([Provider plane](provider-plane.md)).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| Every metering route answers `404` | The license lacks `metering`, or the deployment is core-only | Check Admin → Editions ([Editions and licensing](editions.md)). |
| Export returns `500` and no body | The export could not be signed | Read the control plane log, which carries the real reason. |
| `probectl billing export` prints "refused" | Missing or invalid signature, or key and fingerprint disagree | Do not use the file. Fetch it again and compare the fingerprint header with the published one. |
| Counted result or flow ingest stalls, or AI ask returns `503` | The durable usage transaction failed | Restore the provider PostgreSQL connection and storage capacity; the source message stays pending and retries with its original identity. |
| A tenant is over its quota | The cap was set below the tenant's current count | Raise the cap, or remove resources. A quota gates creation and deletes nothing. |
| Quota write returns `license_read_only` | The license is past its grace period | Renew the license. |
| Creation is allowed past a quota | The quota or count lookup failed, so the gate allowed it | Fix the database fault. The gate degrades open by design. |

## Configuration

Metering has no configuration keys of its own. Counter events commit before acknowledgement; the gauge snapshot interval (15 minutes) and quota cache (30 seconds) are fixed in code. The only related keys are the evidence signing key and the two PSA keys, and [Configuration](configuration.md#per-tenant-metering--quotas-ee) lists them.
