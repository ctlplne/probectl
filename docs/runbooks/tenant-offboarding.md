# Runbook: tenant offboarding (export → erase → attest)

> - **Kind:** Operations
> - **What it is:** The procedure to hand a [tenant](../glossary.md#tenant) its data as one archive, irreversibly delete that tenant from every store, and keep a hashed deletion report (the attestation) as proof.
> - **Why it exists:** Erasure cannot be undone, and it removes data that no other copy holds: the tenant's whole audit stream, the object-store files, and the metric series. A fixed order and a checklist of what the export does not carry keep an operator from losing data the customer still needs.
> - **Use it when:** A customer leaves, a contract ends, or a tenant admin asks to erase the tenant. It also covers the smaller data-subject request (one person inside a tenant).
> - **Read before:** [Provider plane](../provider-plane.md#tenant-lifecycle), for the tenant states and the operator roles this runbook uses, and [Data retention](../data-retention.md#audit-entries-and-the-erase-boundary), for what the erase removes and keeps.
> - **Read after:** [Backup and restore](../ops/backup-restore.md#backups-and-tenant-erasure), for the backups the erase does not touch, and [BYOK](../byok.md#cryptographic-offboarding), for what key destruction reaches.

## What this does

Offboarding has three jobs, in this order:

1. **Export.** The tenant downloads a `tar.gz` archive of its data.
2. **Erase.** One engine (`internal/tenantlife`) deletes the tenant from every store and
   re-reads most stores to confirm they are empty. The topology graph and an
   in-memory metric store report their own deletion result. Fenced database
   functions delete and count the sensitive `tenant_keys` rows. The
   provider-authorized offboarding fence atomically erases and verifies
   insert-only signed syslog replay claims without granting the request role
   raw DELETE access ([`0274`](../../migrations/0274_sensitive_provider_function_boundary.sql),
   [`0278`](../../migrations/0278_fenced_syslog_replay_trigger.sql)).
3. **Attest.** The engine returns a deletion report, the **attestation**, and appends its
   [SHA-256](../glossary.md#sha-256) digest to the tamper-evident provider audit chain.
   The digest is the proof that the report was not edited later.

Export and verifiable deletion are core features, available in every edition
([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 22-27). An [MSP](../glossary.md#msp) (managed
service provider) operator has no route that exports a tenant's data bundle:
the provider console routes are in
[`handler.go`](../../ee/provider/handler.go) lines 99-144. The export is a tenant
action. An operator reads tenant telemetry only through
[break-glass](../provider-plane.md#break-glass-the-only-path-to-tenant-telemetry).

The running example uses one placeholder tenant, slug `example-co`, ID (identifier)
`22222222-2222-4222-8222-222222222222`. Replace both. The commands use the
`probectl` command-line interface (CLI) and read `PROBECTL_API_URL` and `PROBECTL_API_TOKEN` from the
environment ([`cli.go`](../../internal/cli/cli.go), lines 66-70).

```sh
export PROBECTL_API_URL=https://control.example.com:8443
printf 'Paste the API token, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN; printf '\n'; export PROBECTL_API_TOKEN
```

## 0. Before you start

Work through this checklist. Each item names what goes wrong if you skip it.

1. **Confirm who asked.** A tenant admin or the contract owner. The erase is
   irreversible, and nothing in the engine checks who the requester is beyond
   the permission and the typed slug.
2. **Hold the right permission.** Export needs `lifecycle.export` and erase needs
   `lifecycle.erase` ([`v1.go`](../../internal/control/v1.go), lines 179 and 184). The
   system role `admin` holds every catalog permission except the separation-of-duty
   keys ([`rbac.go`](../../internal/store/rbac.go), `EnsureSystemRoles`). The provider
   erase route needs a provider operator with the `admin` role
   ([`handler.go`](../../ee/provider/handler.go), line 225).
3. **Export before you suspend or offboard.** Once the tenant is `suspended` or
   `offboarding`, every permission-gated tenant route answers `403` with `tenant_suspended` or
   `tenant_offboarded`, including the export
   ([`tenantstatus.go`](../../internal/control/tenantstatus.go);
   [`auth.go`](../../internal/control/auth.go), lines 662-672). The [provider plane](../glossary.md#provider-plane)
   offers no export, so the export has to come first.
4. **Export the audit stream before you erase.** The erase deletes the tenant's whole
   audit stream, including rows that were never exported to a
   [SIEM](../glossary.md#siem) (security information and event management system)
   (`probectl_erase_tenant_audit`,
   [`0109`](../../migrations/0109_audit_retention_definer_least_priv.sql), lines 264-335).
   Retention prunes only rows already covered by an export position; the erase does
   not. Confirm your SIEM cursor has caught up, as
   [Audit: retention and the chain](../audit.md#retention-and-the-chain) describes. The
   bundle also carries the retained rows as `postgres/audit_events.jsonl`
   ([`export.go`](../../internal/tenantlife/export.go), lines 159-165).
5. **Know what the bundle leaves out.** Metric series, the contents of object-store
   files, and the incident-response (IR) attribution evidence are not in it. See
   [What the bundle holds](#what-the-bundle-holds). The erase deletes the first two. Fetch
   what the customer needs before you erase.
6. **State your backup window.** Set `PROBECTL_BACKUP_RETENTION_DAYS` so the
   attestation records `backup_erasure_deadline`, and `PROBECTL_BACKUP_RETENTION_NOTE`
   for your own policy sentence
   ([`config.go`](../../internal/config/config.go), lines 1597-1598; both keys are in
   [Configuration](../configuration.md)). [Backups and tenant erasure](../ops/backup-restore.md#backups-and-tenant-erasure)
   explains the window.
7. **Stop the tenant's [sensors](../glossary.md#sensor).** The [control plane](../glossary.md#control-plane) blocks writes that pass through it,
   but a browser agent writes screenshots straight to the object store, and the
   collectors run on the tenant's hosts. Decommission the agents, or revoke their
   object-store credentials, before the erase. See [Erase](#3-erase-irreversible-verifiable).
8. **[Prometheus](../glossary.md#prometheus) only: enable the admin [API](../glossary.md#api) (application programming interface).** With a Prometheus series store the engine
   deletes series through the admin API. If that API is off, you remove the series by hand
   and run the erase again (see [below](#prometheus-with-its-admin-api-off)).
   Start Prometheus with `--web.enable-admin-api`
   ([`prometheus.go`](../../internal/store/tsdb/prometheus.go), lines 108-141).
9. **Provider plane only: mount the IR key directory.** With the provider plane
   composed, the erase first signs a plan to destroy the tenant's IR attribution key. A
   missing key capability fails the erase before anything is deleted
   ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 744-782). The
   directory settings are `PROBECTL_IR_PRIVATE_KEY_DIR` and the three that it requires
   (public key directory, unlock key ID and unlock key;
   [`config.go`](../../internal/config/config.go), lines 1921-1926). The set is in
   [Configuration](../configuration.md).

## 1. Export (portability)

Export answers one question: what does the tenant take with it? The tenant admin runs
**Admin → Data lifecycle → Export my data (tar.gz)**
([`LifecycleCards.tsx`](../../web/src/routes/admin/LifecycleCards.tsx), lines 149-152), or
calls `GET /v1/lifecycle/export` (permission `lifecycle.export`).

```sh
probectl lifecycle export --redact > example-co-export.tar.gz
```

`--redact` adds `?redact=true`, which masks personal-data values according to the
tenant's governance policy ([`commands.go`](../../internal/cli/commands.go), lines
582-602). The page's **Redacted export** link does the same. A policy can also force
redaction on, and an unreadable policy forces it on too
([`export.go`](../../internal/tenantlife/export.go), lines 107-117). The rules are in
[Governance: redacted export](../governance.md#redacted-export).

### What happens inside

1. The handler extends the write deadline to 15 minutes, resolves the caller's tenant,
   and starts streaming ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go),
   lines 75-91; [`server.go`](../../internal/control/server.go), line 684).
2. The engine reads each tenant-owned [Postgres](../glossary.md#postgres) table inside the tenant's own scope, so it
   cannot see another tenant's rows. Each table is buffered in memory, then written to the
   archive ([`export.go`](../../internal/tenantlife/export.go), lines 142-194). For the
   audit table it first verifies the tenant's audit chain, then writes the projected rows
   (lines 405-415).
3. It writes the raw flows, also buffered in memory (lines 196-210). It then stages the
   flow rollups, device counters, endpoint events, [OTLP](../glossary.md#otlp) (the
   [OpenTelemetry](../glossary.md#opentelemetry) protocol), [eBPF](../glossary.md#ebpf)
   (extended Berkeley Packet Filter), path and topology planes through a temporary file
   each, so those planes do not sit whole in memory (lines 213-253, 369-372,
   `streamPlaneToTar` at 468-515).
4. It lists the tenant's object-store keys and sizes into the manifest, without the file
   content (lines 254-273).
5. It writes `manifest.json` last, closes the archive, and then appends a
   `lifecycle.export` audit event (lines 275-297).

### What the bundle holds

| Member | Content |
| --- | --- |
| `manifest.json` | Row counts, object inventory and notes; `format_version` is `1` |
| `postgres/<table>.jsonl` | One tenant-owned table per file, one JSON (JavaScript Object Notation) object per line |
| `flows.jsonl`, `flow_rollups.jsonl` | Raw flow records, written only when a flow store is wired (line 197), and retained rollup inputs when the store supports them |
| `device_counters.jsonl` | Device counter history, when a history store is wired |
| `endpoint_events.jsonl` | Endpoint and [DEM](../glossary.md#dem) (digital experience monitoring) events |
| `otel_spans.jsonl`, `otel_logs.jsonl` | OTLP traces and logs |
| `ebpf_edges.jsonl` | eBPF workload aggregates |
| `path_hops.jsonl`, `path_links.jsonl` | Path discovery rows |
| `topology.jsonl` | Topology nodes and edges |

Source: [`export.go`](../../internal/tenantlife/export.go), lines 27-49, 196-253.

The bundle does not carry these, and the manifest `notes` say so
([`export.go`](../../internal/tenantlife/export.go), lines 123-131):

- **Metric series.** Export them through the Prometheus-compatible API.
- **Object-store files.** The manifest lists each key and size under `objects`; fetch the
  files through their API surfaces.
- **Hourly flow and path rollups.** They are derived; the raw rows they summarize are
  in the bundle for as long as those rows are retained.
- **Explorer result snapshots and staged [Kubernetes](../glossary.md#kubernetes) uploads.**
- **Signed syslog replay nonces.** These short-lived deduplication claims are not
  telemetry and the request role cannot read them. Full-tenant erasure still
  deletes and count-verifies them in the database transaction that sets the
  offboarding write fence; the request role has no replay DELETE privilege.
- **IR attribution.** Ordinary exports never read, unseal or count the provider-only
  encrypted incident-response attribution. Every manifest carries the same fixed
  policy sentence whether or not such evidence exists, so the bundle reveals neither
  its contents nor its presence ([`export.go`](../../internal/tenantlife/export.go),
  lines 43-51 and 128). Access to that evidence is through the audited
  `ir-investigator` path described in [Audit](../audit.md#encrypted-incident-response-attribution).

### Check the export

The archive is complete when it lists and ends with `manifest.json`:

```sh
tar -tzf example-co-export.tar.gz | tail -n 1
tar -xzOf example-co-export.tar.gz manifest.json
```

The manifest carries `format_version`, `tenant_id`, `exported_at`, `tables`, `flows`, `retained_flows`, `device_counters`,
`endpoint_events`, `otel_spans`, `otel_logs`, `ebpf_edges`, `path_hops`, `path_links`,
`topology`, `objects`, `notes` and `redacted`
([`export.go`](../../internal/tenantlife/export.go), lines 60-77). Read `notes` before
you erase. If a deployed store cannot export, the bundle does not fail. It names the
store instead: `These deployed stores cannot export, so their rows are not in this bundle:
…` (line 377). Treat that sentence as a blocker, because the erase still deletes those
rows.

### When an export fails

An export is one synchronous request. The server keeps no job, state or partial file;
a failed export is retried from the start. The only artifacts are temporary files, removed
when each plane finishes ([`export.go`](../../internal/tenantlife/export.go), lines 473-476).

| What went wrong | What you see | Evidence |
| --- | --- | --- |
| The tenant is suspended or offboarding | `403`, code `tenant_suspended` or `tenant_offboarded`; nothing streams | [`tenantstatus.go`](../../internal/control/tenantstatus.go) |
| The deployment has no lifecycle engine (a test server without a database) | `503`, code `unavailable` (tenant routes); `503`, code `not_configured` on the provider erase route ([`erase.go`](../../ee/provider/erase.go), lines 56-58) | [`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 48-53 |
| A store or table read fails before any byte is sent | `500`, code `internal`, message `internal error`; the cause is in the server log as `tenant export failed`. If it fails after output starts, the stream aborts (next rows) | [`errors.go`](../../internal/control/errors.go), lines 140-142; [`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 88-92 |
| The audit chain does not verify | The export stops with `verify audit stream for portability export`, and no `postgres/audit_events.jsonl` member is written. The caller sees a `500` before any byte is sent, or an aborted stream after output has started | [`export.go`](../../internal/tenantlife/export.go), lines 409-413; [`lifecycle_export_http.go`](../../internal/control/lifecycle_export_http.go), lines 37-47 |
| A read fails after the first archive byte | The server aborts the connection. You get a truncated gzip stream with no `manifest.json`; the CLI exits `1` and the redirect leaves a partial file, which you delete | [`lifecycle_export_http.go`](../../internal/control/lifecycle_export_http.go), lines 19-45; [`commands.go`](../../internal/cli/commands.go), lines 595-602 |
| The final `lifecycle.export` audit append fails | The archive is already complete, but the server still aborts the transfer, so a download whose gzip decodes can still end in an error. Discard it and retry | [`export.go`](../../internal/tenantlife/export.go), lines 290-297 |
| The engine produced no bytes | `500`, `export produced no bundle` | [`lifecycle_export_http.go`](../../internal/control/lifecycle_export_http.go), line 45 |

**Limit:** an export has a 15-minute write budget, and the CLI download timeout defaults to the same 15 minutes
([`server.go`](../../internal/control/server.go), line 684; [`cli.go`](../../internal/cli/cli.go), line 186).
Size the transfer for that.

[Data retention: export and download failures](../data-retention.md#export-and-download-failures)
holds the download semantics. Retry only after you fix the cause.

## 1a. Subject export / erasure (data-subject request)

A subject request is the smaller privacy workflow: return or remove the rows that
mention one person or identifier **inside one tenant**, without deleting the tenant.
The tenant is chosen first, from the caller's principal, and the subject filter applies
inside it.

Export uses `POST /v1/lifecycle/subjects/export` (permission `lifecycle.export`). The
body is `{"subject":"alice@example.com","redact":true}`. The route is a `POST` so the
identifier stays out of URLs (uniform resource locators), and the reply is `probectl-subject-export.tar.gz`
([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 103-125).

```sh
probectl lifecycle subject-export --subject alice@example.com --redact > subject-export.tar.gz
```

Erasure uses `POST /v1/lifecycle/subjects/erase` (permission `lifecycle.erase`) with
`{"subject":"alice@example.com","confirm":"alice@example.com","reason":"dsar"}`. The
`confirm` value must equal `subject` after trimming spaces, and an empty subject is
rejected with `422` ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines
344-374).

```sh
probectl lifecycle subject-erase --subject alice@example.com --confirm alice@example.com --reason dsar
```

The subject bundle holds `manifest.json`, which carries only a tenant-scoped subject
hash, plus matching JSONL members when those planes hold rows: `postgres/users.jsonl`
and other tables, `flows.jsonl`, `otel_spans.jsonl`, `otel_logs.jsonl`,
`tsdb_metrics.jsonl`, `topology_subject.jsonl`, `ebpf_edges.jsonl` and
`endpoint_subject.jsonl` ([`subject.go`](../../internal/tenantlife/subject.go), lines 866,
898-901, 931, 962, 987, 1009). The raw subject appears in the exported rows, because this
is the tenant's own portability bundle. It is not in the manifest, which stores the hash
(lines 630-634).

What a subject can be depends on the deployment. With a directory deployed, the
engine resolves the subject through it. With no directory deployed, it accepts
only an unambiguous email address, UUID, [IP](../glossary.md#ip) address or URI. Anything else leaves
the request unmutated, and the report shows a failed `subject_validation` plane
([`subject.go`](../../internal/tenantlife/subject.go), lines 1066-1073).

Audit rows are append-only, so the engine does not rewrite them. It records a
`privacy.subject_erase` event with the subject's hash, and later audit reads and exports
show the matching values as `[erased-subject]`
([`subject.go`](../../internal/tenantlife/subject.go), lines 1231-1241;
[`privacy.go`](../../internal/audit/privacy.go), line 25). The reply is a report with
`planes`, `complete` and `report_sha256` (`SubjectErasureReport`, lines 72-83). It is
`complete: true` only when every plane has no remaining rows and an allowed status
([`subject.go`](../../internal/tenantlife/subject.go), lines 1245-1267). The statuses and
the full rule are in
[Data retention: what a subject erase reports](../data-retention.md#what-a-subject-erase-reports).
The planes the erase reaches, and the `audit_subject_erasures` hash that backs the
`[erased-subject]` projection, are described in
[Data retention: audit entries and the erase boundary](../data-retention.md#audit-entries-and-the-erase-boundary).

## 2. Suspend, then offboard (provider console)

This step is optional. The erase moves the tenant to `offboarding` by itself
([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 862-922). Use suspend and
offboard when you want users locked out before you erase, or you want the tenant's
licensed slot freed while you wait.

- `probectl tenant suspend <id>`: `active` to `suspended`.
- `probectl tenant resume <id>`: `suspended` to `active`.
- `probectl tenant offboard <id>`: `active` or `suspended` to `offboarding`; the licensed slot frees.

Source: [`service.go`](../../ee/provider/service.go), lines 873-892;
[`surfaces.go`](../../internal/cli/surfaces.go), lines 688-696. The provider console has
**Suspend**, **Resume** and **Offboard…** buttons, and no erase button
([`TenantsCard.tsx`](../../ee/web/provider/TenantsCard.tsx), line 44). A disallowed move
answers `409 conflict`. The state machine, the 15-second status cache and what users see in
each state are in [Provider plane: tenant lifecycle](../provider-plane.md#tenant-lifecycle). Each call
returns the tenant record: `id`, `slug`, `name`, `status`, `isolation_model`, optional
`residency`, and `created_at` ([`store.go`](../../ee/provider/store.go), lines 60-68).

```sh
probectl tenant offboard 22222222-2222-4222-8222-222222222222
```

Offboard changes status only. It does not delete data or reclaim a siloed tenant's
container, so the encrypted IR sidecar and its signed chain stay available to the erase
plan ([`service.go`](../../ee/provider/service.go), lines 883-889). Never drop a siloed
tenant's schema by hand: that would erase the retained IR evidence along with the plan
that proves its key was shredded. The provider CLI needs a
provider operator token; see
[Provider plane: the command line](../provider-plane.md#the-command-line).

## 3. Erase (irreversible, verifiable)

Erase is the step that cannot be undone. Two routes run the same engine:

- **Tenant admin:** **Admin → Data lifecycle → Erase tenant data**, or
  `POST /v1/lifecycle/erase` (permission `lifecycle.erase`). The body is
  `{"confirm":"example-co"}`.
- **Provider operator (admin):** `POST /provider/v1/tenants/{id}/erase` with the same body.

```sh
probectl lifecycle erase --body '{"confirm":"example-co"}'
probectl tenant erase 22222222-2222-4222-8222-222222222222 --body '{"confirm":"example-co"}'
```

The slug is compared after trimming spaces and ignoring case
([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), line 322;
[`erase.go`](../../ee/provider/erase.go), line 89). A wrong value answers `422` with code
`validation` on the tenant route and `400` with code `bad_request` on the provider route.
The provider route also answers `404 not_found` for an unknown tenant and `409 conflict`
for a tenant still `provisioning`
([`erase.go`](../../ee/provider/erase.go), lines 70-90).

Use the provider route to **retry**. The first attempt moves the tenant to `offboarding`,
and from then on every tenant route is refused. The tenant's own admin cannot run the
second attempt.

The CLI waits up to 15 minutes for an erase, the same budget as the server
([`cli.go`](../../internal/cli/cli.go), lines 183-196).

### What happens inside

The engine runs these steps in order
([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 490-742).

1. **Refuse a quarantined tenant** before touching anything (line 504).
2. **Prepare** (lines 744-802). With the provider plane it signs the IR attribution
   crypto-shred plan; without it, the engine refuses only if the tenant still holds
   retained IR evidence. Then it sets the fence below. A failure here leaves the tenant
   usable and the erase safe to retry.
3. **Clear the stores** one at a time, in the order of the table below (lines 518-693).
   [Data retention: what a tenant erase removes](../data-retention.md#what-a-tenant-erase-removes)
   lists the provider-owned rows the erase also removes.
4. **Destroy the tenant's keys** (line 676, `DestroyKeys`).
5. **Finish the IR attribution crypto-shred** (`finalizeIRAttribution`, line 686), when
   the provider plane is composed.
6. **Finalize** in one transaction, only if every store reported success (line 698).

**The fence.** Before the first delete, the engine sets the tenant's status to
`offboarding` and stamps `audit_write_fenced_at`, recording `lifecycle.erase_fence` on the
provider audit stream (lines 840-900). The database refuses to clear the stamp or reopen
the tenant ([`0083`](../../migrations/0083_tenant_audit_write_fence.sql), lines 21-56).
It rejects every later `INSERT` or `UPDATE` on a tenant-owned table. The audit tables use
the 0083 trigger. Every other public table with a `tenant_id` gets a generic trigger,
attached by discovery with an exclusion list
([`0086`](../../migrations/0086_tenant_postgres_write_fence.sql), lines 71-113), and
later backfills cover tables created afterwards
([`0102`](../../migrations/0102_tenant_write_fence_backfill.sql),
[`0113`](../../migrations/0113_tenant_write_fence_web26_backfill.sql),
[`0117`](../../migrations/0117_alert_notifications_write_fence.sql),
[`0170`](../../migrations/0170_report_artifact_chunks_write_fence.sql) and later
`*_write_fence` migrations). The API turns the refusal into `403 tenant_offboarded`
([`errors.go`](../../internal/control/errors.go), lines 129-139). The same lease guards the
flow, endpoint, eBPF, OTLP, path and metric writers and the topology store
([`serve_runtime.go`](../../cmd/probectl-control/serve_runtime.go), lines 187-273). The
blob of a browser artifact is written by the agent straight to the object store, which the
control plane cannot fence; that is why checklist step 7 says to stop the agents first.
The fence is enforced at the storage layer, not in the handler. [Tenant isolation
models](../isolation.md) explains the model.

| Store | How it is deleted | How it is verified |
| --- | --- | --- |
| Flows | Pooled: a synchronous delete (`mutations_sync=2`). Siloed: the tenant's database is dropped | A count after the delete ([`clickhouse.go`](../../internal/store/flowstore/clickhouse.go), lines 1193-1244) |
| Device counters | The counter store's own tenant delete | `remaining=` in the notes ([`device_counters.go`](../../internal/tenantlife/device_counters.go), lines 30-38) |
| Endpoint events | Pooled: a synchronous tenant-filtered delete. Siloed: the tenant's database is dropped | `remaining=` in the notes ([`clickhouse.go`](../../internal/store/endpointstore/clickhouse.go), lines 229 and 441) |
| Object store | `DeletePrefix` on the tenant's namespace and its `silo/<tenant id>` namespace | The same prefixes are listed again and must be empty ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 553-592) |
| Metric series | In-memory: delete in place ([`memory.go`](../../internal/store/tsdb/memory.go), line 305). Prometheus: the admin API `delete_series` | In-memory: recorded from the delete's own result ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), line 602). Prometheus: a query over the whole history, `count(last_over_time({tenant_id="<id>"}[36500d]))` ([`prometheus.go`](../../internal/store/tsdb/prometheus.go), `tenantSeriesRemain`) |
| Paths | Pooled: a synchronous tenant-filtered delete. Siloed: the tenant's database is dropped | `remaining=` in the notes ([`clickhouse.go`](../../internal/store/pathstore/clickhouse.go), lines 275 and 700) |
| Topology graph | The graph store's tenant delete | Not re-read: `verified_zero: true` comes from the delete's own result ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 630-639) |
| OTLP spans and logs | The store's own tenant erase | `remaining=` in the notes ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 646-660) |
| eBPF edges | Pooled: a synchronous tenant-filtered delete. Siloed: the tenant's database is dropped | `remaining=` in the notes ([`clickhouse.go`](../../internal/store/ebpfstore/clickhouse.go), lines 182 and 384) |
| Postgres | `DELETE` on each tenant-owned table, in the tenant's own scope, repeated up to 6 passes for foreign-key order | `count(*) = 0` per table ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 1030-1082) |
| Audit stream (same step) | `probectl_erase_tenant_audit` deletes `audit_events` and `audit_subject_erasures` for the tenant, whether or not exported; it runs only while the fence is set | The same function counts both tables and raises if any row remains ([`0109`](../../migrations/0109_audit_retention_definer_least_priv.sql), lines 264-335) |
| Tenant keys | `DestroyKeys` (below) | Not re-read: versions destroyed, recorded on the attestation (line 679) |
| IR attribution key | Provider plane only: a signed plan, then removal of that tenant's local key artifacts, then a signed tombstone | Receipts survive; the encrypted evidence stays as unreadable proof ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 924-972) |
| Provider rows and registry | One transaction: delete provider-owned rows, set `status=deleted`, append the attestation | Counts the audit tables first; refuses to tombstone if any row remains ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 1148-1257) |

The Postgres step verifies the ordinary tables before it deletes the audit stream. A
retryable table failure therefore never erases the audit trail
([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 1055-1084). The audit
stream is gone from the moment that step succeeds, even if a later step fails. The list
of provider rows is in [Data retention: what a tenant erase removes](../data-retention.md#what-a-tenant-erase-removes).

**Key destruction.** `tenantcrypto.DestroyKeys` (`tenantlife.go`, line 698) calls the
keyring's `DestroyKeys` ([`tenantkeys.go`](../../ee/tenantkeys/tenantkeys.go), lines
666-676). It wipes every key version's material and marks the chain destroyed. A
deployment without a per-tenant keyring records
`no per-tenant keyring installed (byok feature not licensed)` (`tenantlife.go`, lines
698-706). Backups differ by who owns the key: under [BYOK](../glossary.md#byok) (bring your own key) probectl
never held it, so destroying it in your secret manager makes backup ciphertext unreadable.
Under managed keys the deployment master survives offboarding, so a pre-offboard backup
restored beside the live deployment master still decrypts, and the cover is verifiable
deletion plus your backup window. [BYOK](../byok.md#cryptographic-offboarding) is the home
for the mechanics.

**What the erase does not certify.**

- The `tenant_keys` receipt attests destruction of live key versions only. `complete: true`
  does not certify destruction of operator backups or external BYOK keys
  ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 701-703; test
  `TestEraseKeyReceiptScopesBackupClaims`).
- IR key removal overwrites and unlinks only the local artifacts in the mounted directory
  ([`ir_open_keys.go`](../../internal/audit/ir_open_keys.go), line 136). Destroy backups,
  snapshots, escrow copies and external KMS (key management service) handles yourself. The
  signed tombstone refuses a restored local artifact, but it proves nothing about storage
  outside the mount ([Configuration](../configuration.md)).
- A siloed tenant's schema stays after the erase, holding the encrypted IR evidence.
  Reclaiming it is a separate, tombstone-aware maintenance procedure, and a raw schema drop
  would destroy that evidence ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go),
  lines 486-489; [`service.go`](../../ee/provider/service.go), lines 883-889).

### What you see

A finished erase answers `200` with the attestation. The route sets no other body.
In the example the provider route returns it, and the provider audit stream gets a
`lifecycle.erase` event with the same digest
([`erase.go`](../../ee/provider/erase.go), lines 92-99).

```sh
probectl provider audit --query action=lifecycle.erase --query target=22222222-2222-4222-8222-222222222222
```

The filters are `actor`, `action` and `target`
([`handler.go`](../../ee/provider/handler.go), `handleListAudit`; the `audit` operation is
in [`surfaces.go`](../../internal/cli/surfaces.go), line 601).

### When an erase fails

The erase is idempotent: it re-checks every store, so after you fix the cause you run it
again. An erase that fails before the fence leaves the tenant `active` or `suspended`.
An erase that fails after the fence leaves it `offboarding`, with the fence permanent.

| Failure | What you see | Tenant state | What to do |
| --- | --- | --- | --- |
| Tenant quarantined | Provider route: `409 tenant_quarantined`. Nothing was touched | Unchanged | Fix the quarantine cause, then retry ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), line 504; [`handler.go`](../../ee/provider/handler.go), lines 937-940) |
| IR plan cannot be made (key directory unmounted, coverage incomplete), or retained IR evidence without a lifecycle | `500`, code `internal`. The cause is in the server log | Unchanged | Mount `PROBECTL_IR_PRIVATE_KEY_DIR` and retry ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 744-782) |
| The fence cannot be set | `500`; the status change and its audit event are one transaction | Unchanged | Retry ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 842-920) |
| A store call fails | `200`, `complete: false`. The store's entry has `deleted: -1` and a note such as `delete failed: …`; `provider_rows` and `tenant_registry` read `not attempted` | `offboarding` | Fix the cause, then run the provider route again ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 513-516, 735-736). [`TestPrometheusAdminDisabledRecordsManualStep`](../../internal/tenantlife/offboard_test.go) shows this shape |
| A store re-read is non-zero | `200`, `complete: false`. The entry keeps its `deleted` count, has `verified_zero: false` and a note `remaining=N` | `offboarding` | Run the provider route again ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 524-528) |
| Postgres verification fails | The `postgres` entry has `verified_zero: false` and notes like `table:count`; the audit stream is still intact | `offboarding` | Retry; the engine repeats up to 6 delete passes per run |
| Key destruction fails | `tenant_keys` entry `key destruction failed: …`, `complete: false` | `offboarding` | Retry |
| The IR key shred fails | `500`; the attestation is not returned. The `ir_attribution_keys` entry reads `crypto-shred failed`, and a failure receipt is written | `offboarding` | Retry ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 924-972) |
| The final transaction fails | `500`; the attestation is not returned. Provider rows, tombstone and attestation roll back together | `offboarding` | Retry ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 722-734) |
| Erase again after success | Provider route: the engine refuses with `tenant is deleted and not eligible for erasure`, and the API reports `500` with the cause only in the server log ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), line 876; [`erase.go`](../../ee/provider/erase.go), lines 92-95). Tenant route: the lifecycle gate refuses first with `403 tenant_offboarded` ([`tenantstatus.go`](../../internal/control/tenantstatus.go), lines 168-172) | `deleted` | None needed |
| No lifecycle engine on the deployment | Tenant route: `503 unavailable`. Provider route: `503 not_configured` | Unchanged | Run the erase on a deployment with a database ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 48-53; [`erase.go`](../../ee/provider/erase.go), lines 56-58) |
| License degraded to read-only (provider route) | `403`, code `license_read_only` | Unchanged | Restore the license ([`erase.go`](../../ee/provider/erase.go), line 59; [`handler.go`](../../ee/provider/handler.go), lines 929-930) |

When the engine returns an error, both routes discard the report they built: the tenant
route answers `apierror.Internal("erasure failed")` and the provider route answers
`internal`. The report's digest is on the provider audit stream with `complete: false`
([`lifecycleapi.go`](../../internal/control/lifecycleapi.go), lines 330-335;
[`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 738-741).

#### Prometheus with its admin API off

If Prometheus rejects the admin call (`404`, `405`, `401` or `403`), the engine looks for
the tenant's samples over the store's whole history. None left counts as deleted. While
some remain, it marks the `tsdb` store `MANUAL STEP REQUIRED` and `complete` stays false
([`prometheus.go`](../../internal/store/tsdb/prometheus.go), `DeleteTenant`). Remove the
series, by turning the admin API on for one delete or by waiting for the store's retention,
then run the erase again: it finds nothing left and finishes. A [TSDB](../glossary.md#tsdb)
mode with no delete capability records the same manual step and does not check.

## 4. The attestation

The attestation is the `200` response of the erase (`Attestation`,
[`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 460-478). The shapes below
are the struct's JSON tags, not recorded output.

| Field | Meaning |
| --- | --- |
| `format_version`, `tenant_id`, `tenant_slug`, `actor` | Identity of the report and who ran it; the provider route sets `actor` to `operator:<email>` ([`erase.go`](../../ee/provider/erase.go), line 92) |
| `started_at`, `finished_at` | Start and finish times |
| `stores[]` | One entry per store: `store`, `deleted`, `verified_zero`, `notes` |
| `backup_policy` | The text of `PROBECTL_BACKUP_RETENTION_NOTE`, or a generic sentence when it is unset ([Configuration](../configuration.md)) |
| `backup_retention_days`, `backup_erasure_deadline` | Present only when `PROBECTL_BACKUP_RETENTION_DAYS` is above zero. The deadline is `finished_at` plus that many days |
| `complete` | `true` only when every store succeeded. On a database deployment the response is final only after the registry tombstone commits |
| `report_sha256` | SHA-256 over the report with this field empty, made through `internal/crypto` ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 991-997) |

**Backups hold the data until `backup_erasure_deadline`.** The erase deletes the live
stores only. Do not restore an erased tenant's backup except under legal hold.
[Backups and tenant erasure](../ops/backup-restore.md#backups-and-tenant-erasure) covers
the window.

The engine appends `lifecycle.erase` to the tamper-evident provider audit chain with the
slug, `complete`, `report_sha256` and the store count, not the report itself
([`tenantlife.go`](../../internal/tenantlife/tenantlife.go), lines 1317-1324, 1233-1250).
**Keep the receipt.** For a full-tenant erase the chain holds only the digest, so the full
JSON exists nowhere else. Hand the JSON to the customer; the digest on the provider chain proves it was not
edited. A tenant admin who erases from **Admin → Data lifecycle** is signed out by the
erase, because it removes the tenant's users and sessions. The dialog keeps the receipt
on screen with **Download receipt (JSON)**, and **Done** goes to the login page
([`LifecycleCards.tsx`](../../web/src/routes/admin/LifecycleCards.tsx), lines 270-294).

The provider route appends `provider.tenant_erase_requested` before calling the engine.
If that audit write fails, the engine does not run. On success, the engine commits
`lifecycle.erase` with the tenant tombstone, and the route returns the attestation
without another audit write. If the engine returns an error after assembling a
report, the tenant and provider APIs return [HTTP](../glossary.md#http) 500 with `report` and
`report_verified:false`. The CLI prints that JSON envelope to stdout and exits
nonzero; the web dialog offers **Download unverified report (JSON)**. Keep this
diagnostic report, but do not hand it to the customer as a verified receipt.
Inspect tenant state and the provider audit chain before retrying. An early
refusal with no report digest returns the ordinary error envelope.

## 5. After

- **Backups:** the attested deletion covers the live stores. Your snapshots expire on
  your own schedule, by `backup_erasure_deadline`.
- **Bus records:** the [bus](../glossary.md#message-bus) is a transport buffer, not a store, and the erase does not
  rewrite it. Records the tenant's agents and collectors published stay on their [Kafka](../glossary.md#kafka)
  topics or [NATS](../glossary.md#nats) streams until the broker's retention drops them
  (`PROBECTL_BUS_STREAM_MAX_AGE` for NATS; see
  [Configuration](../configuration.md)). They cannot refill a store, because every
  writer behind the bus checks the fence first.
- **Custom-domain [TLS](../glossary.md#tls) (Transport Layer Security):** if the tenant had a custom domain, remove its ingress
  certificate and [DNS](../glossary.md#dns) (Domain Name System).
- **Agents:** decommission the tenant's agent hosts. The erase deletes the tenant's
  registry rows in the database, but it cannot reach software running on those hosts.
- **What remains by design:** the tenant registry row, tombstoned as `status=deleted`;
  the audit stream head (`audit_stream_heads`: sequence numbers and hashes, no audit
  payload); the IR attribution heads, key-shred records and post-shred attempt records
  (`ir_attribution_heads`, `ir_key_shred_*`, `ir_post_shred_attempt_*`); `cluster_state`;
  and the provider audit chain with the attestation's digest
  ([`tables.go`](../../internal/tenancy/tables.go), lines 45-65). A siloed tenant's
  schema and its encrypted IR evidence also remain (see
  [What the erase does not certify](#3-erase-irreversible-verifiable)).
