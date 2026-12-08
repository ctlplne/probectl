# Data retention

> - **Kind:** Reference
> - **What it is:** The map of every data set probectl keeps for a [tenant](glossary.md#tenant): where it lives, which clock deletes it, and what a tenant erase or a subject erase removes.
> - **Why it exists:** Retention is not one setting. Each store owns its own clock, and some data has no clock at all. A privacy or security reviewer needs one page that says which clock applies to which data and where no clock exists.
> - **Use it when:** You answer "how long does probectl keep this?", set a tenant's retention policy, plan an offboarding, or answer a data-subject request.
> - **Read before:** [Tenant isolation models](isolation.md), for how each store keeps tenants apart.
> - **Read after:** [Tenant offboarding runbook](runbooks/tenant-offboarding.md), for the export, erase and attest steps, and [Audit log](audit.md), for how audit rows are pruned.

## The idea

Think of each data set as a labelled box on a shelf. The label says what is
inside, which shelf it sits on, and which timer removes it. probectl has no
single retention engine that walks every shelf. Each store owns its own timer,
and a small number of lifecycle jobs add tenant-specific timers on top.

The machine-checked data inventory has 15 entries. This page names each one by
its identifier: `probe-results`, `flow-telemetry`, `ebpf-telemetry`,
`path-topology`, `otlp-traces-logs`, `device-counter-history`,
`device-endpoint-state`, `capacity-agreements`, `identity-rbac-scim`,
`audit-evidence`, `ai-artifacts`, `object-artifacts`, `shared-open-data`,
`siem-cursors` and `backups-snapshots`
([`internal/govern/inventory.go`](../internal/govern/inventory.go)). The inventory is an
unexported list in `internal/govern`. Its only exported accessor is
`RequiredDataInventoryIDs()`, and a privacy-gate test refuses an entry that
lacks an owner, data classes, retention, processors, export behavior, tenant
deletion semantics or subject deletion semantics
(`TestDataInventoryPrivacyGate`).

## The five clocks

Five mechanisms delete data. A data set can sit under more than one.

| Clock | What starts it | What deletes the data | Examples |
| --- | --- | --- | --- |
| Store [TTL](glossary.md#ttl) | The [control plane](glossary.md#control-plane) runs `ALTER TABLE ... MODIFY TTL ... DELETE` on each [ClickHouse](glossary.md#clickhouse) raw table at boot, when the configured days are above zero | ClickHouse, in the background | Flow rows, [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) rows, [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) protocol) spans and logs, path rows, endpoint events |
| Write-time prune | A write to the same table | The code that wrote the new row | AI answers, [incident](glossary.md#incident) share snapshots, incident journal entries, [LLDP](glossary.md#lldp-and-cdp) and CDP (Link Layer Discovery Protocol and Cisco Discovery Protocol: the messages a switch sends to announce itself to the devices it is cabled to) neighbors, [SNMP](glossary.md#snmp) (Simple Network Management Protocol) traps, the in-memory metric buffer |
| Daily lifecycle sweep | A pass when a cluster leader takes the lease, then every 24 hours while it holds the lease | The lifecycle engine | Per-tenant flow, OTLP, eBPF, path and AI-answer tightening, derived identity-cache pruning, session detail, device counters |
| Hourly audit runner | A one-hour timer on one cluster leader | The audit retention runner | Exported audit rows. [Audit log](audit.md) owns the mechanics |
| Erase | An operator or tenant admin request | The lifecycle engine | A whole tenant, or the rows that name one subject |

A TTL (time to live) is a per-table rule that tells the database to delete a row once it is older than a set age.

Evidence: the TTL statements are in
[`flowstore/clickhouse.go`](../internal/store/flowstore/clickhouse.go) (lines
475-480), [`ebpfstore/clickhouse.go`](../internal/store/ebpfstore/clickhouse.go)
(lines 247-251), [`otelstore/clickhouse.go`](../internal/store/otelstore/clickhouse.go)
(lines 360-368, 405-410), [`pathstore/clickhouse.go`](../internal/store/pathstore/clickhouse.go)
(lines 415-422) and [`endpointstore/clickhouse.go`](../internal/store/endpointstore/clickhouse.go)
(lines 233-243). The timers are registered in
[`builders.go`](../cmd/probectl-control/builders.go) (lines 1386-1391 for the
daily sweep and 1415-1432 for the audit runner). The
audit-retention runner wakes hourly in every deployment profile: the same code
registers it whatever the profile.

Raw ClickHouse tables are partitioned by `tenant_id` and day, for example
`PARTITION BY (tenant_id, toYYYYMMDD(ts))` for flows
([`flowstore/clickhouse.go`](../internal/store/flowstore/clickhouse.go) line
45). A configured value of zero days makes the boot step skip the `ALTER TABLE`: it applies no TTL, and it does not remove a TTL already on the table. Rows then stay until an erase, except where the tenant sweep deletes them (for flows, a tenant `flow_retention_days`). The one removal is the flow rollup's column TTLs, which zero days drops ([`explorer_rollup.go`](../internal/store/flowstore/explorer_rollup.go) lines 206-218).

`/v1/lifecycle/retention` lets a tenant set stricter per-plane clocks than the
deployment's, with one exception and several stores that cannot enforce the
tighter value. [Tenant retention policy](#tenant-retention-policy) lists both.

## How the daily sweep works

The sweep is `SweepRetention` in
[`tenantlife.go`](../internal/tenantlife/tenantlife.go) (line 1590).

1. **Pick the tenants.** The engine reads every tenant's policy row as the
   provider role. It takes only tenants with status `active` or `suspended`
   whose audit write fence is not set, so a tenant that is offboarding is not
   swept (lines 1599-1606).
2. **Run each store's prune.** For one tenant the engine runs, in order:
   session detail, the flow query result cache, raw flows, device counters,
   OTLP, eBPF, path, AI answers, `a2a_mesh_results` rows, instant-test runs, the
   `objects` receipt, and the derived identity caches (lines 1636-1649).
3. **Write an intent receipt first.** For every prune that deletes through
   the engine, the engine appends a `lifecycle.retention_sweep` event with
   status `intent` and a random `attempt_id` to the provider audit stream.
   If that append fails, the prune does not run (`runRetentionPrune`, lines
   1920-1959; test `TestRetentionAuditIntentFailurePreventsEveryPrune`).
4. **Prune, then write the terminal receipt.** The terminal event carries the
   same `attempt_id` and status `enforced` with a deleted count, or `failed`
   with `deleted_count_known: false`. A failed terminal append is returned as
   an error (test `TestRetentionAuditFailureAfterEverySuccessfulPruneIsReturned`).
5. **Carry on.** The sweep joins the per-tenant errors, logs a warning, and
   still tries the remaining tenants (lines 1634-1655, 2031-2033; test
   `TestRetentionAuditIntentFailureIsolatesLaterTenantPrunes`).

Every receipt carries the actor `probectl-retention` and the fields `store`,
`cutoff`, `source` and `status`. It adds `retention_days` when a day count
applies, and `deleted` when a count is known. `enforced` carries the real
count, and `delegated`, `not_deployed` and `not_capable` carry `deleted: 0`
(lines 1961-1971, 1990-1994). Terminal
receipts use a context that survives cancellation and a five-second append
budget (lines 73, 2005-2012).

The statuses you can see on a `lifecycle.retention_sweep` event:

| Status | Meaning |
| --- | --- |
| `intent` | The engine committed to a prune and has not finished. Pairs with a terminal receipt by `attempt_id`. |
| `enforced` | The prune ran. `deleted` holds the count. |
| `failed` | The store returned an error. The sweep also returns it. |
| `delegated` | The clock belongs to another system. The engine records the policy and deletes nothing. Only the tenant `objects` clock does this (`receiptDelegatedRetention`, lines 1855-1862). |
| `not_deployed` | The plane does not exist in this deployment. |
| `not_capable` | The plane is deployed, but its store has no per-tenant delete hook. The sweep writes an honest delegated/not-capable receipt instead of claiming a prune. |

A `delegated`, `not_deployed` or `not_capable` receipt has no `attempt_id` and
no `intent` event, because the engine did not invoke a delete
(`recordRetentionAttempt`, line 1961; test
`TestRetentionDelegatedObjectReceiptDoesNotClaimInProcessPruneIntent`).

The leader sweeps on lease acquisition and then every 24 hours. A changed
tenant policy takes effect at the next sweep, not at the moment of the change.
Raw-row TTLs set by the deployment keep running independently.

## Tenant retention policy

A tenant admin reads and sets the policy with `GET` and `PUT`
`/v1/lifecycle/retention`. Both need the `lifecycle.erase` permission
([`v1.go`](../internal/control/v1.go) lines 184-185). The command-line interface has the same two
calls:

```sh
probectl lifecycle retention
probectl lifecycle set-retention --body '{"flow_retention_days":14,"otel_retention_days":7,"ebpf_retention_days":7}'
```

The CLI maps each subcommand to one route. `-h` on a subcommand prints its
real usage line and exits 0:

```text
$ probectl lifecycle retention -h
usage: GET /v1/lifecycle/retention [--query k=v] [--body JSON | --body-file <0600-file|->]
$ probectl lifecycle set-retention -h
usage: PUT /v1/lifecycle/retention [--query k=v] [--body JSON | --body-file <0600-file|->]
```

The body above is the request that
`TestLifecycleRetentionGetAndPutReturnLifecycleStatus` sends. That test asserts
that the response holds the new `flow_retention_days` and `otel_retention_days`
and an `isolation_model` of `pooled`, and that the audit event is
`lifecycle.retention_set`.

### The eight clocks

| Field | Clock it sets | Enforced by | On a ClickHouse deployment |
| --- | --- | --- | --- |
| `flow_retention_days` | Raw flows and device counter history. Also caps the derived identity-cache clock | The daily sweep (`DeleteTenantBefore`, `DeleteCountersBefore`) | Enforced |
| `otel_retention_days` | OTLP spans and logs | The daily sweep, where the store has a per-tenant prune hook | `not_capable` receipt. The store TTL still applies |
| `ebpf_retention_days` | eBPF aggregates | The same | `not_capable` receipt. The store TTL still applies |
| `path_retention_days` | Raw path rows | No path store has the hook | `not_capable` receipt for every path store. The store TTL still applies |
| `audit_retention_days` | Local audit rows | The hourly audit runner | Enforced after export. See [Audit retention](#audit-entries-and-the-erase-boundary) |
| `ai_answer_retention_days` | Persisted AI answers | The daily sweep | Enforced |
| `object_retention_days` | Object store content | The object store's own lifecycle | `delegated` receipt. Also shortens the expiry of new incident share snapshots and journal entries |
| `derived_identity_retention_days` | Topology, cloud topology, [Kubernetes](glossary.md#kubernetes) inventory and endpoint caches, and endpoint events | The daily sweep | Enforced |

The in-memory OTLP and eBPF stores implement the per-tenant prune hook. The
ClickHouse stores do not: `PruneTenantBefore` exists on the OTLP and eBPF
memory stores and on the endpoint stores, and on no ClickHouse OTLP, eBPF or
path store
([`otelstore/memory.go`](../internal/store/otelstore/memory.go) line 278,
[`ebpfstore/subject.go`](../internal/store/ebpfstore/subject.go) line 69,
[`tenantlife.go`](../internal/tenantlife/tenantlife.go) lines 1770-1830). In a
ClickHouse deployment the [API](glossary.md#api) (application programming interface) accepts a tenant `otel_retention_days`,
`ebpf_retention_days` or `path_retention_days`, audits it, and then records
`not_capable` on every sweep. Only the deployment-wide TTL deletes that data.

### Rules the API enforces

- Every day count must be at least 1
  ([`lifecycleapi.go`](../internal/control/lifecycleapi.go) lines 271-288).
- A field you omit, or send as `null`, keeps its stored value. The API cannot
  reset a clock to the deployment default (lines 212-224; test
  `TestLifecycleRetentionPutMergesOmittedFields`).
- A tenant `audit_retention_days` below 30 is refused in the `multi-tenant`
  and `regulated` profiles, whatever the configured floor (lines 196-202,
  255-266; test `TestLifecycleRetentionPutRejectsBelowAuditFloor`). A value
  below `PROBECTL_AUDIT_RETENTION_MIN` is refused with a 400 (lines 205-209).
- An `audit_retention_days` above a positive `PROBECTL_AUDIT_RETENTION`
  maximum is refused with a 422 before the policy or its audit event is
  written (lines 242-244; test
  `TestTenantAuditRetentionBoundReturnsClientValidationError`).
- The policy write and its `lifecycle.retention_set` audit event commit in
  the same tenant-scoped [Postgres](glossary.md#postgres) transaction. If the
  audit append fails, the policy is not stored
  ([`tenantlife.go`](../internal/tenantlife/tenantlife.go) lines 1422-1478;
  test `TestLifecycleRetentionPolicyAuditFailureReturnsStableError`).

The tenant value tightens the deployment value for every field except
`derived_identity_retention_days`. For that field the engine takes the tenant
value in place of the deployment value, then applies the smaller of that and
`flow_retention_days` (`derivedIdentityDays`, lines 1710-1722). A tenant can
therefore set a derived-cache window longer than the deployment clock.

## Where each data set lives

The tables below give, for each data set, its home, its clock, and what a
tenant erase and a subject erase do. Configuration keys are named here and
documented, with their defaults, in [Configuration](configuration.md). The
keys are listed in [Configuration keys](#configuration-keys).

### Telemetry

| Data set | Home | Clock | Tenant erase and subject erase |
| --- | --- | --- | --- |
| `probe-results`: synthetic probe results, including **[DNS](glossary.md#dns) answers** (DNS is the Domain Name System) | A time-series database ([TSDB](glossary.md#tsdb)), which stores metric series: in memory in lightweight mode, or a remote Prometheus-compatible store ([Prometheus](glossary.md#prometheus) is an open-source metrics database with its own [HTTP](glossary.md#http) API) | In memory: `PROBECTL_TSDB_MEMORY_RETENTION`, counted from arrival time. A zero or unset value falls back to a built-in window ([`memory.go`](../internal/store/tsdb/memory.go) lines 22-26, 63-72). A remote store keeps its own retention. DNS answers live in the result attributes (`probectl.dns.answer`, [`dns.go`](../internal/canary/dns.go) line 190), so they follow the same clock | Tenant erase deletes in-memory series, or calls the Prometheus admin delete when its admin API is enabled. When it is disabled, the attestation records a `MANUAL STEP REQUIRED` note (`tenantlife.go` lines 576-594). Subject export and erase match metric names and labels in memory (`tsdb_metrics`). A remote store reports `not_capable` (`subject.go` lines 884, 1137) |
| `flow-telemetry`: [NetFlow](glossary.md#netflow) and similar flow rows | ClickHouse `probectl_flows` and hourly `probectl_flow_rollups_hour`, or an in-memory store | `PROBECTL_FLOW_RETENTION_DAYS` is a TTL on the raw `ts` column ([`flowstore/clickhouse.go`](../internal/store/flowstore/clickhouse.go) lines 475-480). Flow query result-cache snapshots and their objects are separate: the daily sweep expires them, up to 1,000 per tenant per pass (`sweepFlowSnapshotRetention`, [`tenantlife.go`](../internal/tenantlife/tenantlife.go) lines 1749-1766). The rollup table has no table TTL. The exact retained input columns on the rollup carry a column TTL of the same days, counted from `bucket`, and the hourly subset stays ([`explorer_rollup.go`](../internal/store/flowstore/explorer_rollup.go) lines 200-233) | The daily sweep with a tenant `flow_retention_days` deletes raw rows older than the cutoff and clears the retained input columns on older rollup rows (lines 235-253 of the same file; [`clickhouse.go`](../internal/store/flowstore/clickhouse.go) lines 1249-1269). Rollups carry a `subject_keys` column (migration step 5, `clickhouse.go` lines 419-430), so subject erase reaches rollup rows after the raw rows age out. That migration replaces only the rollup rows whose raw source still exists and keeps history that has already aged out (migration 5, lines 419-427). The retained input columns include the published service labels and their per-flow evidence, so they leave the rollup on the same clock ([`routing_capture.go`](../internal/store/flowstore/routing_capture.go) lines 53-59). Tenant erase removes raw rows, rollups and any retained `_pre_dedup` copy, and drops a siloed tenant's database (lines 1119-1167) |
| `ebpf-telemetry`: eBPF host and [L7](glossary.md#l4-and-l7) (application-layer) edges | ClickHouse `probectl_ebpf_edges`, or an in-memory store | `PROBECTL_EBPF_RETENTION_DAYS`, a TTL on `window_start` ([`ebpfstore/clickhouse.go`](../internal/store/ebpfstore/clickhouse.go) lines 247-251). Zero applies no TTL | Tenant erase deletes the tenant's rows and counts what remains (`tenantlife.go` lines 638-655). Subject lifecycle filters workload labels where the backend can and otherwise reports `not_capable` (`subject.go` lines 942, 1174) |
| `path-topology`: path and traceroute evidence, **Topology labels** | ClickHouse `probectl_path_hops2` and `probectl_path_links2` with hourly rollup tables, plus in-memory topology graphs | `PROBECTL_PATH_RETENTION_DAYS`, a TTL on `ts` for the two raw tables. The hourly rollup tables have no TTL ([`pathstore/clickhouse.go`](../internal/store/pathstore/clickhouse.go) lines 66-95, 410-422). Topology nodes and edges are a derived cache: `PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS` drives derived identity-cache pruning, and a tenant `flow_retention_days` can shorten it ([`topology/store.go`](../internal/topology/store.go) lines 183-194) | Tenant erase drops the tenant's whole topology graph and deletes path rows and rollups, or drops a siloed tenant's database (`pathstore/clickhouse.go` lines 696-725). Subject erase removes matching topology labels and connected edges where the store supports it, and reports `not_capable` for a topology backend without the hook (`subject.go` lines 915, 1157) |
| `otlp-traces-logs`: OTLP spans and logs | ClickHouse OTLP tables, or an in-memory store | `PROBECTL_OTEL_RETENTION_DAYS`, a TTL on `start` for spans and `ts` for logs ([`otelstore/clickhouse.go`](../internal/store/otelstore/clickhouse.go) lines 360-368, 405-410) | Tenant erase and subject erase are the deletion paths for matching data. Both count what remains (`tenantlife.go` lines 621-636) |
| `device-counter-history`: exact device counter polls | ClickHouse `probectl_device_counters` and `probectl_device_counter_polls`, or a tenant-bound memory store, with FORCE-RLS ([RLS](glossary.md#rls)) Postgres capture witnesses | No ClickHouse TTL. The daily sweep deletes polls older than the cutoff, and the cutoff uses the tenant's `flow_retention_days` or, without one, the deployment flow days. Zero days deletes nothing ([`device_counters.go`](../internal/tenantlife/device_counters.go) lines 62-100). The sweep also deletes the older `device_counter_capture_sources` rows. The hash-only `device_counter_captures` rows stay, so a late poll cannot rebind old bytes ([`0189_device_counter_captures.sql`](../migrations/0189_device_counter_captures.sql) lines 30-37) | Tenant erase and subject erase delete polls and completion markers and verify the count (`device_counters.go` lines 28-60, 106-125) |
| `device-endpoint-state`: device telemetry, LLDP/CDP neighbors, SNMP traps, endpoint and [DEM](glossary.md#dem) (digital experience monitoring) history | Metric series, FORCE-RLS Postgres `device_neighbor_evidence` and `device_traps`, endpoint ClickHouse or memory stores | Neighbors: each snapshot replaces its rows, evidence older than 24 hours is pruned on write, storage is capped at 256 rows per device and 16,384 per tenant, and one read returns at most 500 ([`neighbors.go`](../internal/device/neighbors.go) lines 29-34; [`deviceneighbors.go`](../internal/store/deviceneighbors.go) lines 90-110). Traps: pruned on write after 30 days and beyond 10,000 per tenant, newest kept; a trap stores at most 64 varbinds of 512 bytes; a trap whose tenant, agent and fingerprint are already stored is a redelivery and inserts nothing; one read returns at most 500 ([`trapstore.go`(../internal/device/trapstore.go) lines 29-45; [`devicetraps.go`](../internal/store/devicetraps.go) lines 44-76, 98-117). Raw endpoint events: `PROBECTL_ENDPOINT_RETENTION_DAYS`, a TTL on `observed_at` ([`endpointstore/clickhouse.go`](../internal/store/endpointstore/clickhouse.go) line 240). Endpoint latest-view labels: the derived identity clock. The device agent's own correlation cache: `PROBECTL_DEVICE_CORRELATION_RETENTION`, where zero turns pruning off ([`runtime.go`](../internal/device/runtime.go) lines 440-444) | Tenant erase cascades the Postgres rows and deletes endpoint events (`tenantlife.go` lines 519-533). Subject erase deletes trap rows whose sender, device or varbind values match, and removes matching endpoint labels where the backend can; otherwise it reports `not_capable` (`subject.go` lines 964, 1185) |

Flow retention checks the tenant's routed raw and retained-input tables through its policy-bound reader before invalidating flow query snapshots. If neither has data eligible for removal, the sweep records a no-op and leaves unexpired snapshots intact. If data is eligible, it invalidates that tenant's snapshots before deleting raw rows or clearing older retained inputs. A failed eligibility read stops the prune.

Device-counter retention checks the tenant's counter points and completed poll markers through the same policy-bound reader, then checks its capture-source rows under Postgres RLS. If none is old enough to delete, the sweep leaves flow query snapshots intact. Eligible deletion invalidates that tenant's snapshots first; a failed check stops the prune.

### Tenant records in Postgres

These are Postgres tables keyed by `tenant_id`
([Tenant isolation models](isolation.md) has the isolation mechanics). Tenant erase deletes every tenant-owned table, so each row below also
falls to a tenant erase (`tenantOwnedTables`, `tenantlife.go` lines 403-428).
The one exception is encrypted incident-response evidence: those tables stay,
and destroying the evidence key makes them unreadable (`tenantlife.go` lines
1014-1017, 1120-1122; [runbook](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable)).

| Data set | Clock | Subject erase |
| --- | --- | --- |
| `identity-rbac-scim`: **User directory attributes**, roles, [SCIM](glossary.md#scim) (System for Cross-domain Identity Management), sessions, membership | No age clock for directory rows. The daily sweep deletes expired session detail at once and replaced-session detail after the replay horizon, which is `PROBECTL_SESSION_TTL` ([`sessions.go`](../internal/store/sessions.go) lines 265-310). The hash-only `credential_locators` rows stay until a tenant erase: they are provider-owned rows that the erase deletes at the end ([`tables.go`](../internal/tenancy/tables.go) line 62) | Deletes user rows whose id, email, user name or external id matches (`subject.go` lines 573-576) |
| `capacity-agreements`: recorded circuit terms and revisions, in FORCE-RLS tables ([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) line 96) | None. Rows stay until the agreement, the subject or the tenant is deleted. Retiring an inventory item deletes only the normalized references ([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) lines 74-88). The application role holds no `UPDATE` grant on revision rows, and `probectl_provider` has no grant on these tables ([`0191`](../migrations/0191_capacity_agreements.sql) lines 105-109; the one `UPDATE` grant, on line 109, is for the agreement header table, not the revisions) | Erases matching revision text. Erasing the current matching revision removes its agreement; erasing an older one keeps unrelated current terms ([`internal/govern/inventory.go`](../internal/govern/inventory.go) lines 35-46) |
| `ai-artifacts`: **AI prompts and answers** | `PROBECTL_AI_PERSIST_ANSWERS` decides whether answers are stored at all. When it is on, the stored answer is redacted by the AI redaction policy first, then saved, and the same transaction deletes this tenant's answers older than `PROBECTL_AI_ANSWER_RETENTION` ([`control/ai.go`](../internal/control/ai.go) lines 489-515). A tenant `ai_answer_retention_days` adds a daily sweep. **Feedback rows in `ai_feedback` have no age clock**: the prune touches only `ai_answers` ([`aianswers.go`](../internal/store/aianswers.go) lines 63-80) | Deletes answers whose question, root cause or payload matches, and feedback whose user, question or comment matches (`subject.go` lines 193-200). Remote model retention is outside probectl |
| Incident share snapshots | Seven days, or the tenant's `object_retention_days` when that is shorter. A tenant incident writer can revoke a live share immediately with `DELETE /v1/incident-shares/{id}`. The expiry is fixed when the snapshot is written. Expired and revoked rows are pruned when the next snapshot is created ([`incidentshare.go`](../internal/control/incidentshare.go); [`incidentshares.go`](../internal/store/incidentshares.go)). If the policy cannot be read, creation fails closed | Deletes rows whose `created_by` or payload matches (`subject.go` lines 502-506) |
| Incident investigation journal | 90 days, or the tenant's `object_retention_days` when shorter, fixed at append. Pruned on the next append ([`incidentjournal.go`](../internal/control/incidentjournal.go) lines 28, 151, 266-282; [`incidentjournals.go`](../internal/store/incidentjournals.go) lines 103-113). [Incident evidence](incident-evidence.md) describes the records | Deletes rows whose `created_by` or body matches (`subject.go` lines 497-501) |
| Incident correlation overrides | None. The table has no age prune in the lifecycle engine | Deletes rows whose creator, reverser, target, prefix or reason text matches (`subject.go` lines 491-496) |
| Dashboards, report schedules and report artifacts | None. The routes only list, create, update and download: no route deletes a dashboard, schedule or artifact, and nothing prunes them by age ([`v1.go`](../internal/control/v1.go) lines 262-276). The tenant `object_retention_days` clock does not apply. Operators who need an age limit must apply their own Postgres policy | Deletes rows whose owner, generator or dashboard definition matches (`subject.go` lines 265-280) |
| Kubernetes inventory evidence | The derived identity clock deletes whole generations whose validity window ended before the cutoff, and uploads that were never finished ([`kubernetes_inventory_retention.go`](../internal/store/kubernetes_inventory_retention.go) lines 18-51) | Matches original identities and addresses |

### Audit entries and the erase boundary

`audit-evidence` covers the tenant audit stream, the provider audit stream,
[break-glass](glossary.md#break-glass) records and signed [WORM](glossary.md#worm) segments (WORM is write once, read many: a store that refuses changes after a write).
[Audit log](audit.md) owns how rows are chained, exported and pruned. This
section covers only the retention clock, the least-privilege grants and what an
erase does.

- **The clock.** The hourly runner prunes a prefix of exported rows older than
  the effective window. `PROBECTL_AUDIT_RETENTION` is the deployment window,
  and a tenant `audit_retention_days` can tighten it. A positive deployment
  window is a hard maximum, and a longer tenant value is refused. The runner
  raises a tenant window that is shorter than `PROBECTL_AUDIT_RETENTION_MIN`
  up to it (`retention.go` lines 297-306), and a `NULL` tenant value inherits
  the deployment window
  ([`builders.go`](../cmd/probectl-control/builders.go) lines 1415-1432;
  [`tenantlife.go`](../internal/tenantlife/tenantlife.go) lines 1386-1420).
  An actual prune appends an `audit.retention_prune` receipt
  ([`retention.go`](../internal/audit/retention.go) lines 54, 400).
- **Provider rows use a verified watermark.** The runner prunes the provider
  stream only up to the signed WORM watermark. When encrypted incident-response
  attribution is attached, the watermark is the lower of the WORM sequence and
  the independently signed companion-coverage sequence, and a coverage
  sequence above the WORM sequence is an error
  ([`worm.go`](../internal/audit/worm.go) lines 701-736). Once the coverage
  schema is installed, the prune is refused without a verified coverage proof
  and refused when the watermark exceeds the coverage head
  ([`retention.go`](../internal/audit/retention.go) lines 484-556).
- **Production profiles fail closed.** The `multi-tenant` and `regulated`
  profiles refuse to start without a finite audit retention, an audit WORM
  directory, a WORM signing key and a [SIEM](glossary.md#siem) (security
  information and event management) endpoint
  ([`config.go`](../internal/config/config.go) lines 1832-1848). A `single`
  deployment starts without them.
- **What you can watch.** `/readyz` carries an `audit_retention` field
  ([`handlers.go`](../internal/control/handlers.go) line 82), and the control
  plane exports `probectl_audit_retention_window_seconds` and
  `probectl_audit_retention_raw_rows_aging_out`
  ([`audit_retention_health.go`](../internal/control/audit_retention_health.go)
  lines 59-67).
- **No direct provider grant.** `probectl_provider` holds no `SELECT` or
  `DELETE` on a tenant `audit_events` table, so retention and erasure go
  through `SECURITY DEFINER` functions
  ([`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) lines
  372 and 394). [Provider plane](provider-plane.md#the-database-role-holds-no-grant-on-telemetry)
  and [Audit log](audit.md#retention-and-the-chain) own the grant state and the
  function mechanics.
- **Limit: the prune function trusts its caller.**
  `probectl_prune_tenant_audit_prefix` bounds its delete only by the watermark
  and cutoff it is handed (`seq <= p_watermark AND created_at < p_cutoff`). The
  proof that those rows were exported rests on the Go retention runner, not on
  the function. The function does not compare `p_tenant` with the session's
  tenant, and `EXECUTE` is granted to both `probectl_app` and
  `probectl_provider`
  ([`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) lines
  158-262). It also only deletes rows: the runner moves the prune anchor and
  writes the receipt in separate calls. [Audit log](audit.md#retention-and-the-chain)
  states the same limit.
- **A subject erase never rewrites audit rows.** It appends a
  `privacy.subject_erase` marker and records its tenant-scoped hash in
  `audit_subject_erasures`
  ([`0077_audit_subject_erasures.sql`](../migrations/0077_audit_subject_erasures.sql)).
  The hash is captured before an exported marker can leave the pruned prefix,
  so later reads and exports still project the subject as erased. The
  markers for every stable alias of the subject (each identifier the tenant
  directory resolves the subject to) are appended inside the same tenant
  transaction as the classified Postgres deletions, so a failed marker rolls
  that whole transaction back
  ([`subject.go`](../internal/tenantlife/subject.go) lines 1390-1405). The
  [offboarding runbook](runbooks/tenant-offboarding.md#1a-subject-export--erasure-data-subject-request)
  describes the projection.
- **A tenant erase deletes the tenant's whole audit stream.**
  `probectl_erase_tenant_audit` removes `audit_events` and
  `audit_subject_erasures` for the tenant, whether or not the rows were
  exported (`tenantlife.go` lines 1103-1115). Export the audit stream to your
  SIEM before you erase. What stays is the provider audit stream, which holds
  the attestation and its [SHA-256](glossary.md#sha-256) digest, and provider-global integrity
  metadata that carries no audit payload: the audit stream head and the
  incident-response key-shred records
  ([`tables.go`](../internal/tenancy/tables.go) lines 44-57;
  [runbook](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable)).

### Copies outside the live stores

| Data set | Clock |
| --- | --- |
| `object-artifacts`: **Object artifacts**: support bundles, lifecycle exports, browser artifacts, backup and WORM files | No object-store age TTL is enforced by FSStore. None of the filesystem, S3 or memory object stores in `internal/objectstore` has an expiry. Content stays until a tenant erase deletes the tenant prefix (`DeletePrefix`, [`objectstore.go`](../internal/objectstore/objectstore.go) lines 65-80, 242-247), an explicit prefix delete, or the operator's bucket lifecycle policy. A tenant `object_retention_days` records a `delegated` receipt and deletes nothing |
| `shared-open-data`: open-data and threat-intel feeds | These shared caches are ingested once, read-only, and scoped when joined to tenant data. They are not tenant telemetry. Their cache lifetime is source-specific. A tenant erase keeps the shared cache and deletes the tenant's derived rows ([`internal/govern/inventory.go`](../internal/govern/inventory.go) lines 258-272) |
| `siem-cursors`: **SIEM-exported copies** and delivery cursors | SIEM retention is owned by the destination SIEM. probectl keeps the per-tenant delivery cursor it needs to resume. Audit rows are pruned locally only below that cursor (tenant) or below the signed WORM watermark, lowered to the encrypted-IR coverage watermark where that is attached (provider), as [Audit log](audit.md) explains |
| `backups-snapshots`: database and object-store backups | Live-store erasure does not purge historical backups. `PROBECTL_BACKUP_RETENTION_DAYS` records a backup-erasure deadline in the erase attestation (`backup_erasure_deadline` is `finished_at` plus `backup_retention_days`; both are fields of the attestation), and `PROBECTL_BACKUP_RETENTION_NOTE` records the operator's own policy statement (`finishAttestation`, [`tenantlife.go`](../internal/tenantlife/tenantlife.go) lines 444-460, 1279-1297). probectl cannot say that a destination deleted its own copy |

Bus records are a transport buffer, not a store. A tenant erase does not
rewrite them, and they age out with the broker's own retention. The
[offboarding runbook](runbooks/tenant-offboarding.md#5-after) covers it.

## What a tenant erase removes

`POST /v1/lifecycle/erase` runs `Erase` ([`lifecycleapi.go`](../internal/control/lifecycleapi.go)
lines 293-326; permission `lifecycle.erase`). The request body must carry the
tenant's slug in `confirm`; the match ignores case (line 314). The runbook has
the full procedure: [Erase](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable).

The engine's step order (quarantine refusal, fence, store-by-store clear and verify, key destruction, one final transaction) is in [Tenant offboarding: what happens inside](runbooks/tenant-offboarding.md#what-happens-inside).

The provider-owned rows deleted in the final transaction are `break_glass_grants`,
`usage_records`, `tenant_quotas`, `tenant_branding`, `tenant_retention`,
`tenant_keys`, `tenant_fairness`, `tenant_governance`, `credential_locators`
and `agent_identity_revocations`
([`tables.go`](../internal/tenancy/tables.go) lines 27-38, 62-63;
`eraseProviderRowsTx`, `tenantlife.go` line 1238). A completed erase therefore
removes `tenant_keys`, `usage_records` and the tenant's retention policy
along with the telemetry. Break-glass grants are deleted too.

The attestation fields, the `complete` flag and the re-run rule after a failed store are in [Tenant offboarding: the attestation](runbooks/tenant-offboarding.md#4-the-attestation) and [When an erase fails](runbooks/tenant-offboarding.md#when-an-erase-fails).

## What a subject erase reports

A subject erase removes or projects the rows that name one person or
identifier inside one tenant. The report lists every plane with its status.

| Status | Meaning |
| --- | --- |
| `deleted` | Rows were removed and the remaining count is zero |
| `covered_by_parent` | Another plane's result covers this one. [RUM](glossary.md#rum) (real user monitoring) host and path labels sit in `tsdb_metrics` |
| `retained_encrypted_evidence` | Encrypted incident-response evidence that ordinary subject lifecycle cannot read, decrypt or delete |
| `projected` | An append-only plane, the audit stream, that keeps its rows and projects the subject as erased |
| `not_deployed` | The plane does not exist in this deployment |
| `not_capable` | The plane is deployed but cannot delete one subject locally: a remote metric store, and an eBPF, topology or endpoint backend without the hook. The note names the age-out or delete-series basis |
| `failed` | The delete returned an error, or the flow or OTLP store is deployed without a subject-delete hook ([`subject.go`](../internal/tenantlife/subject.go) lines 1081-1115) |

The report is `complete: true` only when every plane is `deleted`,
`covered_by_parent`, `retained_encrypted_evidence`, `projected` or
`not_deployed`, with no remaining rows (`subjectErasurePlanesComplete`,
[`subject.go`](../internal/tenantlife/subject.go) lines 1208-1230). A deployed
`not_capable` plane keeps it `complete: false`. The engine still hashes the
report and appends it to the provider audit stream as
`privacy.subject_erase` (lines 1194-1204). The
[runbook](runbooks/tenant-offboarding.md#1a-subject-export--erasure-data-subject-request)
has the request and the CLI.

Remote metric stores and other aggregate backends are the usual `not_capable`
planes. For those, the answer to an auditor is the backend's own retention or
delete-series step, recorded in the report notes.

## Export and download failures

Tenant and subject exports set their download headers only when the first
archive byte is written. An error before any output returns an ordinary API
error. An error after output starts aborts the handler with
`http.ErrAbortHandler`, so the client sees a broken transfer
([`lifecycle_export_http.go`](../internal/control/lifecycle_export_http.go)
lines 19-47). The audit event for an export is appended after the archive is
complete (`subject.go` lines 637-653, `export.go` lines 290-295), so a failed
audit append also breaks a download whose gzip stream decodes. The handler aborts with `http.ErrAbortHandler`; Go's HTTP server then closes the connection on HTTP/1 and resets the stream on HTTP/2 *(upstream Go behaviour, not tested in this repo)*. Discard an
interrupted download and retry once the cause is fixed. The export has no history-size cap: the audit part reads page after page until the stream is empty (`export.go` lines 405-440), so a large tenant produces a large archive.

An unreadable tenant governance policy has two outcomes. A tenant export
falls back to the default personal-data redaction and forces it on
(`export.go` lines 107-117). A subject export refuses and writes nothing
(`subject.go` lines 588-591; test
`TestSubjectExportGovernanceFailureNeverEmitsData`).

## Configuration keys

The keys below are the clocks. Each is documented, with its default, in
[Configuration](configuration.md): the control-plane keys in the
[control plane](configuration.md#control-plane-probectl-control) tables, the
rest in the section named in the last column.

| Key | Clocks | Section |
| --- | --- | --- |
| `PROBECTL_TSDB_MEMORY_RETENTION` | The in-memory metric buffer, by arrival time | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_TSDB_MEMORY_MAX_BYTES` | A size wall on the same buffer: past it, the oldest samples go first | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_FLOW_RETENTION_DAYS` | Raw flows, and the retained rollup input columns | [Flow collector](configuration.md#flow-collector-probectl-flow-agent) |
| `PROBECTL_EBPF_RETENTION_DAYS` | eBPF edges | [Flow collector](configuration.md#flow-collector-probectl-flow-agent) |
| `PROBECTL_ENDPOINT_RETENTION_DAYS` | Raw endpoint events | [Flow collector](configuration.md#flow-collector-probectl-flow-agent) |
| `PROBECTL_PATH_RETENTION_DAYS` | Raw path rows | [Path discovery](configuration.md#path-discovery) |
| `PROBECTL_OTEL_RETENTION_DAYS` | OTLP spans and logs | [OTLP receiver](configuration.md#otlp-receiver) |
| `PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS` | Topology and endpoint identity caches, Kubernetes inventory | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_DEVICE_CORRELATION_RETENTION` | The device agent's correlation cache | [Device telemetry agent](configuration.md#device-telemetry-agent-probectl-device-agent) |
| `PROBECTL_SESSION_TTL` | Session lifetime and the replay horizon for session detail | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_AUDIT_RETENTION` | The deployment audit window | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_AUDIT_RETENTION_MIN` | The floor for a tenant audit window | [Control plane](configuration.md#control-plane-probectl-control) |
| `PROBECTL_AI_PERSIST_ANSWERS` | Whether AI answers are stored | [AI assistant](configuration.md#ai-assistant) |
| `PROBECTL_AI_ANSWER_RETENTION` | Age of stored AI answers | [AI assistant](configuration.md#ai-assistant) |
| `PROBECTL_BACKUP_RETENTION_DAYS` | The backup-erasure deadline in an attestation | [Tenant lifecycle](configuration.md#tenant-lifecycle-export-retention-erasure-core) |
| `PROBECTL_BACKUP_RETENTION_NOTE` | The backup policy statement in an attestation | [Tenant lifecycle](configuration.md#tenant-lifecycle-export-retention-erasure-core) |

The ranges, 0 to 3650 days for the day-count keys, are in
[`config.go`](../internal/config/config.go) lines 1296-1307, 1539-1540.

## Failure modes and limits

| What you see | Why | What to do |
| --- | --- | --- |
| A tenant sets `path_retention_days`, `otel_retention_days` or `ebpf_retention_days` and rows older than that stay | The ClickHouse stores have no per-tenant prune hook. The sweep records `not_capable` | Lower the deployment TTL key, or accept the deployment clock |
| `PUT /v1/lifecycle/retention` returns 422 on `audit_retention_days` | The value is above the positive deployment maximum, or below the 30-day profile floor | Pick a value between the floor and the maximum |
| `lifecycle.retention_sweep` `failed` events repeat for one store | The store prune returned an error. The sweep retries the next day | Read the error in the control-plane log, then fix the store |
| The attestation says `complete: false` with a metrics note | The Prometheus admin API is disabled, or the TSDB mode cannot delete series in place | Delete the series by hand or wait for the store's retention, then run the erase again |
| Flow rows older than the TTL are still in ClickHouse | The flow dedup migration renames the earlier table to `probectl_flows_pre_dedup` and keeps it ([`clickhouse.go`](../internal/store/flowstore/clickhouse.go) lines 396-407). The boot TTL and the tenant sweep name only `probectl_flows`. Whether a TTL carried over on the rename is not established in the repository *(unverified)*. Tenant erase deletes the copy (lines 1141-1148) | Check the table in ClickHouse. Erase removes it with the tenant |
| Dashboards, report artifacts and `ai_feedback` rows never age out | No age clock exists for them | Apply a Postgres policy, or erase |
| Memory-backed planes lose history on restart | The in-memory stores are volatile. `/readyz` lists them in `volatile_stores` ([`handlers.go`](../internal/control/handlers.go) lines 91-95), and [Volatile stores](adr/volatile-stores.md) explains the design | Use the durable stores for history you must keep |
