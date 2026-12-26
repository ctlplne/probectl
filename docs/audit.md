# Audit log

> - **Kind:** Concept
> - **What it is:** The record of who did what in probectl. Each [tenant](glossary.md#tenant) has its own stream of entries, and provider and [break-glass](glossary.md#break-glass) actions go to a separate stream. Every entry commits to the one before it with a hash, so an edited or missing entry shows up when you verify the chain.
> - **Why it exists:** After an [incident](glossary.md#incident), or when an auditor asks a year later, "what changed, and who changed it?" needs an answer you can check instead of one you must trust. A log that an administrator can edit without trace answers nothing.
> - **Use it when:** You read or verify the audit trail, install the keys for encrypted break-glass attribution, check that the signed copy of the provider stream is current, or explain to an auditor what the chain proves and what it does not.
> - **Read before:** [Tenant isolation](isolation.md), for why one tenant can never read another tenant's stream.
> - **Read after:** The reference tables are at the end of this page, under [Reference](#reference). Then [SIEM integration](siem.md), to forward the tenant stream to your security tooling, and [Data retention](data-retention.md), to set how long entries stay in the database.

## What the audit log is

The audit log is an append-only list of entries. An entry says that an
**actor** (a person, an agent or the system) performed an **action** on a
**target** at a time, and carries a free-form `data` object with details such
as the client address and the outcome.

Think of a visitor book where every line repeats a fingerprint of the line
above it. You can add a line at the end. You cannot change a line in the middle
without every fingerprint after it stopping to match. That fingerprint is a
[SHA-256](glossary.md#sha-256) hash, and a list of entries linked this way is a
**hash chain**.

probectl keeps two chains:

| | Tenant stream | Provider stream |
| --- | --- | --- |
| Holds | Actions inside one tenant: configuration changes, sensitive reads, exports, logins | Actions by [MSP](glossary.md#msp) (managed service provider) operators, break-glass access, retention receipts, and enrollment rejections that no tenant could be named for |
| Table | `audit_events` | `provider_audit_events` |
| Chains per deployment | One per tenant | One |
| Hash is bound to | The tenant ID | The fixed word `provider` |
| Read through | `GET /v1/audit` with the `audit.read` permission | `GET /provider/v1/audit`, for a provider admin |
| Forwarded to a [SIEM](glossary.md#siem) (security information and event management) system | Yes ([SIEM integration](siem.md)) | No ([SIEM integration](siem.md#what-is-forwarded)) |
| Signed copy outside the database | None. The signed head is a column of `audit_stream_heads` inside [Postgres](glossary.md#postgres); only the signing key sits outside it | Signed segments in the [WORM](glossary.md#worm) directory |

Source: the hash binding is `chainEventHash` and `providerStream` in
[`audit.go`](../internal/audit/audit.go); the provider read route is in
[`ee/provider/handler.go`](../ee/provider/handler.go) line 210.

The provider stream is a separate privilege domain. How operators sign in, what
the provider database role may touch and how a break-glass grant works are in
[Provider plane](provider-plane.md#break-glass-the-only-path-to-tenant-telemetry).
A tenant never sees the provider stream, and reading it never appends to it.
Provider and break-glass operations are separately audited from tenant
activity, so privileged actions can be reviewed on their own.

## How it works

### One entry, one hash

When probectl appends an entry, it builds a header from seven fields, adds the
exact bytes of the entry's `data` object, and hashes the result:

```text
<stream key> \n <seq> \n <actor> \n <action> \n <target> \n <created_at in microseconds> \n <previous hash> \n <data bytes>
```

- The **stream key** is the tenant ID, or `provider`. A record moved to another
  chain no longer verifies.
- **`seq`** counts entries in that chain from 1.
- **`created_at`** is stamped by the [control plane](glossary.md#control-plane) and is part of the hash, so
  back-dating a stored row breaks the chain.
- The **previous hash** is empty for the first entry.
- The `data` bytes are stored once, in the `data_canonical` column, and those
  exact bytes are hashed again when you verify. A newline or backslash inside
  a field is escaped, so two different field tuples can never produce the same
  header.

Hashing goes through [`internal/crypto`](../internal/crypto/crypto.go), the only place probectl calls cryptographic primitives, which
computes SHA-256 in the default build. The append runs inside the transaction
of the action it records, under a per-tenant lock, so the entry and the action
commit together or not at all, and two writers cannot both claim the same
`seq`.

Here is a two-entry chain computed by the same function the control plane
uses (`CanonicalEventHash`), then recomputed with the `shasum` tool. Only the
first 16 hex digits of each hash are shown.

```sh
T=11111111-1111-4111-8111-111111111111
h1=$(printf '%s\n%d\n%s\n%s\n%s\n%d\n%s\n%s' "$T" 1 alice@example.com test.create t-1 \
  1700000000000000 "" '{"outcome":"success"}' | shasum -a 256 | cut -d' ' -f1)
h2=$(printf '%s\n%d\n%s\n%s\n%s\n%d\n%s\n%s' "$T" 2 bob@example.com test.delete t-1 \
  1700000060000000 "$h1" '{"outcome":"success"}' | shasum -a 256 | cut -d' ' -f1)
echo "seq 1  $(echo "$h1" | cut -c1-16)"
echo "seq 2  $(echo "$h2" | cut -c1-16)"
```

```text
seq 1  1ef44e50a2befe9f
seq 2  dd114a065ea50c14
```

The control plane's own function returned the same two hashes for these
inputs. When the actor of entry 2 is changed to `mallory@example.com`, its hash
becomes `325024873e0ca939`, so entry 2 no longer matches the hash that
entry 3 would have stored as its previous hash. That mismatch is what
verification reports.

### What verification checks

`GET /v1/audit/verify` walks the chain from its start, which is the first row
after the **prune anchor** (the `seq` and hash of the last row that retention
removed; see
[Retention and the chain](#retention-and-the-chain)), and stops at the first problem. It checks, in order:

1. `seq` has no gap.
2. Each entry's stored previous hash equals the stored hash of the entry
   before it.
3. Each entry's hash equals the hash recomputed from its fields and data bytes.
4. The last entry is the **durable head**: the highest `seq` and hash the
   database recorded as appended. A deleted tail fails here, because the walk
   ends before that head.
5. When head anchoring is on, the head carries a valid signature (next
   section).

The result is [HTTP](glossary.md#http) (Hypertext Transfer Protocol) 200 with a body that names the first broken link. A broken
chain is data about the log, not a failed request:

| Field | Meaning |
| --- | --- |
| `ok` | `true` when every check passed |
| `detail` | Present when `ok` is `false`: `audit chain broken at seq N: ...` with `sequence gap`, `prev_hash mismatch (record inserted, deleted, or reordered)` or `hash mismatch (record tampered)`, or a message that the chain ended before the durable head |

Verification does not append an entry, so a console that polls it does not
grow the chain it checks.

A tenant chain is verified when someone calls the verify endpoint, when a
full-tenant export is built, when a compliance control report collects its
audit-chain evidence, when an auditor bundle is built, and before every
retention prune. The retention runner is scheduled (hourly), so with retention
on, the chain is verified on a timer as a side effect of pruning; the schedule
and the retention clock are in
[Data retention](data-retention.md#tenant-retention-policy). With retention
off, nothing else verifies on a timer. The provider chain is re-verified every
cycle by the signed-copy job in
[The signed copy of the provider stream](#the-signed-copy-of-the-provider-stream).

### Head anchoring: what a database writer cannot forge

A hash is not a secret. Anyone who can write to the database tables could
rewrite an entry, recompute every later hash, and update the stored head to
match. The chain check alone would then pass.

To close that gap, the control plane signs the head of each tenant chain, the
tuple (tenant ID, head `seq`, head hash), with the same **Ed25519** key (a public-key signature scheme; the control plane holds the private half) that signs
the WORM segments. The private key stays in the control plane. The database
function that advances the head (a `SECURITY DEFINER` function: it runs with its owner's rights, not the caller's) stores signature bytes the control plane
computed, and it cannot produce one. A writer who rewrites rows and the head
cannot forge the signature, so verification fails and names the head position.

Two limits apply:

- **It is on only when `PROBECTL_AUDIT_WORM_DIR` is set.** The key and the
  anchor are configured in the same step that builds the WORM exporter. Without
  that directory, verification is hash-only, and the forgery above passes. The
  `multi-tenant` and `regulated` deployment profiles refuse to start without
  the directory ([`config.go`](../internal/config/config.go) lines 1897-1913; the key check is 1840-1842 and the SIEM check 1843-1845).
- **A signature proves a head was issued, not that it is the newest.** The
  signed tuple includes `seq`, but `seq` is a counter that the signature cannot
  compare with anything newer. An attacker with database access who restores an
  older signed head together with its matching rows would verify clean. A
  [SIEM](glossary.md#siem) cursor that is above the restored head catches this:
  both appends and verification refuse a cursor that is above the **durable
  head** (the highest `seq` and hash the database has recorded as appended).
  Forward the tenant stream if you need that cover.

When anchoring is on and a head has no signature, verification fails and says
so. The cause is either tampering or a head written before the signature
column existed, which the next append re-signs.

### The signed copy of the provider stream

The provider stream has no database cursor for an outside party to compare
against, so it is anchored by signed segments in object storage. When
`PROBECTL_AUDIT_WORM_DIR` is set, a background job exports the stream in pages
of up to 1,000 events, signs each segment with Ed25519, and re-verifies the
whole signed chain and the retained database rows every cycle. The interval is
`PROBECTL_AUDIT_WORM_INTERVAL`; both keys are in
[Configuration](configuration.md). Each cycle moves at most eight pages, so a
long backlog drains over several cycles.

**WORM** (write once, read many) storage accepts a record once and refuses to
overwrite or delete it until a retention period ends. probectl writes ordinary
files into the directory. The directory is WORM only if you mount a volume or
bucket with object lock there. Without that lock, a user who owns the directory
can still delete segments, and the next verification cycle reports the gap
instead of preventing it.

Every exported event is **minimized**. The copy keeps the sequence number,
action, timestamp, previous hash and hash, and replaces the actor, and the target when it is not empty,
with `[worm-redacted]` and the data with a marker. Operator identities and
break-glass details therefore never sit in the signed files. The hashes still
link the events, so a segment can be checked against the database chain.

Only the provider stream is exported this way. The tenant streams are not
written to the WORM directory.

### When the WORM volume cannot be written

The audit entry reaches the database as the action happens. The WORM export is
a separate, asynchronous copy that runs once at startup and then on its
interval. A full or read-only volume therefore does not stop the product:
requests keep being served, audited actions keep succeeding, and the database
chain stays complete. The signed copy falls behind, and you need to know when.

`GET /v1/diagnostics` (the `diagnostics.read` permission) carries an
`audit_worm` check whenever the WORM directory is set. The support bundle
includes the same check in its `health.json`:

| State | Meaning |
| --- | --- |
| `ok` | The last export cycle succeeded; the detail names when. |
| `ok`, "catching up" | Events exist beyond the exported position and the export is writing. This is not a fault. |
| `degraded`, export failing | A cycle could not write a segment. Free space and permissions on that volume are the usual cause. |
| `degraded`, verification failing | The exported segments no longer verify against the chain. A purge or tampering looks like this. Preserve the volume instead of restarting. |

The check is deliberately not part of `/readyz`. A stalled export costs no
served request, so failing readiness would take a healthy replica out of a load
balancer for a problem to schedule, not to page on
(the readiness rules in [the verdicts page](verdict-coverage.md) draw the same line).

At startup, with the directory set, the control plane reads the whole signed
chain before it serves anything. It fails closed and exits, naming the segment
or position, when a segment is unreadable or its signature is invalid, when
the signed head is behind the database's prune anchor or above its head, or
when the hash at the signed head differs from the database's. An empty volume
behind a pruned database is refused too. If you move the WORM volume after the
database has pruned any rows, seed the new volume from the old one first.

## What gets recorded

### Entry fields

| Field | Meaning |
| --- | --- |
| `seq` | Position in the chain, from 1 |
| `actor` | The email, then the user ID, of the signed-in principal; `unknown` when the principal has neither; `system` when there is no principal; an `agent:<id>` or `system:<name>` identity for automated writers |
| `action` | A dotted name such as `test.create`, `auth.login` or `access.read.explorer.query` |
| `target` | The affected object's ID, or the route for route-level events |
| `data` | Details. Events written for requests carry `ip` (trusted-proxy aware), `user_agent` (a SHA-256 digest, never the raw header), `request_id` and `outcome` |
| `prev_hash`, `hash` | The chain links |
| `created_at` | The control plane's timestamp |

There is no separate `result` field. The outcome is `data.outcome`. Entries
written after a successful action carry `success`. Entries written before the
handler runs carry `authorized`, which means the caller passed authentication
and permission checks and the action was allowed to proceed.

### Which actions are recorded

Every tenant [API](glossary.md#api) (application programming interface) route is classified when the server is built, and a test
refuses a route that has no audit path
(`TestAuditPolicyMatrixCoversRequiredRoutes`). The classes are:

| Class | Example | Action name when probectl writes the route-level event |
| --- | --- | --- |
| Mutation | any state-changing route that has no event of its own | `access.mutate.<route>` |
| Sensitive read | `POST /v1/ai/ask`, `POST /v1/explorer/query` | `access.read.<route>` |
| Export | `GET /v1/lifecycle/export`, `GET /v1/compliance/evidence` | `access.export.<route>` |
| Operational action | remediation and rollout routes | `access.operate.<route>` |

A page that is open asks for the same things again and again, twice a minute for as long as it is open. The first of these reads is recorded before it is answered, as every sensitive read is. When the same person, or the same token, asks for the same route from the same place with the same browser again within ten minutes, the read is counted instead. The count is in the next record as `reads_since_last_record`, or in a record of its own as soon as the ten minutes are over, with `last_read_at`. So the trail misses no read, and does not say one thing a thousand times. For a [screen on a wall](dashboard-reporting.md#custom-dashboards) it is an hour, and its records have `screen: true`. The record of the first read has `repeats_counted_until`. If the control plane dies without a chance to write the count, it still says that there may have been more reads until then. While the database takes no writes, nothing is counted: each read waits by itself for its record (see the first of the [four limits](#which-actions-are-recorded)). Changes, exports and everything that acts are recorded every time ([`audit_reads.go`](../internal/control/audit_reads.go)).

Many handlers write their own named event instead, such as `test.create` or
`rbac.bind`, in the same transaction as the change. Three routes are exempt:
`GET /v1/audit`, `GET /v1/audit/verify` and `GET /v1/me`, so reading the log
does not grow it. A deliberate download is the exception. A request with
`export=true` appends one `audit.export` entry that holds the count and the
filters.

If the audit write fails, the request fails with it. The route-level event is
written before the handler runs, so an action whose audit cannot be recorded
does not happen. An `audit.export` that cannot be recorded returns no data.

Four limits matter to an auditor:

- **A sensitive read can be recorded late.** If the database is a read-only
  standby during a failover, a sensitive read is served after its entry joins a
  queue of up to 10,000 events held in the memory of that replica. The queue
  drains every five seconds once writes work again, and each replayed entry
  carries `deferred_at`. A full queue refuses the read. Mutations, exports and
  operational actions always wait for a writable database and answer
  `503 writer_unavailable`. A replica that stops with a non-empty queue loses
  those entries.
- **Some entries are best effort.** `auth.login_failed` and
  `security.enrollment_rejected` record something that has already been refused.
  If their append fails, probectl logs a warning and carries on.
  `auth.login_failed` is also skipped when no tenant can be resolved for the
  attempt. An identity is the opposite: `agent.enrolled`,
  `agent.identity.rotated`, `agent.revoked` and `collector.registered` are saved
  in the transaction that makes the change, so if the entry cannot be written,
  nothing is issued or revoked and the caller gets `503`.
- **An entry says a request was authorized, not that it finished.** The
  route-level event is written before the handler runs and carries
  `outcome: authorized`. An action that then fails still has its entry.
- **The log records, it does not prevent.** Stopping a bad action is the job of
  access control ([SCIM and ABAC](scim-abac.md)), not the audit trail.

### Rejected enrollments

A rejected agent or collector enrollment writes `security.enrollment_rejected`
with a bounded `failure_class`, a `surface` and `outcome: denied`. It never
holds the token, [CSR](glossary.md#csr) (certificate signing request), certificate or proof. The
class is one of `invalid_token`, `invalid_csr`, `invalid_collector_plane`,
`invalid_rotation_identity`, `invalid_rotation_proof`, `revoked_identity` or
`unknown`.

If the control plane resolved a tenant from an authenticated caller, a consumed
tenant-bound token or a deployment-verified certificate, the entry goes to that
tenant's chain. Otherwise it goes to the provider chain. probectl never infers a
tenant from an unverified token, CSR or certificate. An unauthenticated caller
can therefore add entries to the provider chain. The agent enrollment and
rotation routes count failed attempts against a per-address limiter, which
answers `429` to a repeating caller, but each rejected request that gets past
the limiter still appends one entry.

The same classes are counted as `probectl_enrollment_failures_<class>_total`
at `/metrics`. The counters have no labels, so no credential or tenant appears
in a metric name or value.

### Erased subjects

Erasing a person for privacy does not edit old entries. It appends a
`privacy.subject_erase` entry, and every read, export and SIEM page then
replaces that person's identifiers with `[erased-subject]`. Because
`seq`, `prev_hash` and `hash` are not changed, the chain still verifies. How
subject erasure is requested is in
[Tenant offboarding](runbooks/tenant-offboarding.md); where it sits in the
retention rules is in [Data retention](data-retention.md).

Retention never lets a marker block pruning. Before it deletes an exported
prefix, the retention function captures every `privacy.subject_erase` marker in
that prefix, including one appended by an older replica during a rolling
upgrade, into the append-only projection table. A marker therefore never becomes
a permanent retention barrier, and the redaction outlives the entry
([`privacy.go`](../internal/audit/privacy.go) lines 47-48, 68-72;
[`retention.go`](../internal/audit/retention.go) lines 804-811;
[`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) lines
216-231).

## Who can read and change the audit rows

| Question | Answer | Evidence |
| --- | --- | --- |
| Who can read a tenant's stream through the API? | A principal with `audit.read`, one of the [RBAC](glossary.md#rbac-and-abac) permissions. The system roles `viewer` and `editor` hold it, because they hold every permission ending in `.read` except `diagnostics.read`, `fairness.read` and `flow.agreements.read`. `admin` holds it too. | [`rbac.go`](../internal/store/rbac.go) lines 475-490 (viewer and editor seeds), 500-503; [`0094`](../migrations/0094_system_roles_every_tenant.sql) |
| Who can reveal break-glass attribution? | Only a principal with `ir.investigate` and a multi-factor session. Migration 0081 grants it to the system role `ir-investigator` in every existing tenant; migration 0103 removed it from `admin`, `editor` and `viewer`, so `ir-investigator` is the only system role that holds it. | [Reveal](#reveal-an-attribution) |
| Can the application role change or delete an entry? | No. It holds `SELECT` and `INSERT` on `audit_events`. Row policies `audit_select` and `audit_insert` allow reads and inserts for the current tenant only, and no `UPDATE` or `DELETE` policy exists. | [`0007`](../migrations/0007_app_role.sql) line 30; [`0005`](../migrations/0005_audit.sql) lines 40-47 |
| What else gates an insert? | A restrictive insert policy, `tenant_audit_write_eligibility`, and a trigger, `tenant_audit_write_fence`, that fires even where triggers are disabled for a session (`ENABLE ALWAYS`). | [`0083`](../migrations/0083_tenant_audit_write_fence.sql) lines 146-174; [`0075`](../migrations/0075_audit_stream_heads.sql) lines 89-92; [`0045`](../migrations/0045_audit_provider_least_privilege.sql) lines 34-35 |
| Can the provider database role read or change a tenant's entries? | No. It holds no grant on `audit_events`, in the shared schema or in any silo schema (the separate schema a siloed tenant gets in place of the shared one). It holds `SELECT` on `audit_stream_heads` and nothing else there. Two older provider policies, `provider_audit_erase` (`FOR DELETE`) and `provider_audit_verify` (`SELECT`), still exist but do nothing, because those migrations revoked the grants they relied on. | [`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) lines 372-374, 394 |
| How do retention and erasure delete rows, then? | Through `SECURITY DEFINER` functions owned by the migration role and granted `EXECUTE` to the application and provider roles. | [`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) lines 158-333 |
| Can the provider role change its own stream? | It holds `SELECT`, `INSERT` and `DELETE` on `provider_audit_events`, with no row policy or trigger on it. The signed WORM copy is the safeguard. | [`0024`](../migrations/0024_provider_plane.sql) line 68; [`0124`](../migrations/0124_provider_audit_prune_grant.sql) line 13 |

The general provider grant model is in
[Provider plane](provider-plane.md#the-database-role-holds-no-grant-on-telemetry);
this table keeps only the audit tables. The grants above are the state after
the last migration that touches these tables. Older migration comments and the
header of `0014` say otherwise.

The `audit.read` permission lets a reader see every actor email and client
address in the tenant. Account for that when you assign the `viewer` and
`editor` roles.

## Read and verify the log

### With the API

Read a tenant's trail. Entries come oldest first, in pages, with a `next`
cursor:

```sh
curl --cacert ./ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  "https://probectl.example.com/v1/audit?limit=100"
```

| Query parameter | Meaning |
| --- | --- |
| `after` | Return entries with `seq` greater than this cursor. Pass the previous page's `next`. |
| `order=desc` | Newest entries first |
| `before` | With `order=desc`: return entries with `seq` lower than this cursor. Pass the previous page's `next`. |
| `limit` | Page size, 100 by default and 1,000 at most |
| `actor`, `action`, `target` | Case-insensitive "contains" filters, 256 characters at most |
| `reads=false` | Leaves out the records of somebody only looking at data (`access.read.*`), so that changes stand out |
| `export=true` | Records one `audit.export` entry for this download |

The cursor is the `seq` of an entry. `next` is the `seq` of the last entry in the page, or `0` when the page is empty, so pass it back as `after` (as `before` with `order=desc`) and stop when `items` comes back empty ([`audit.go`](../internal/control/audit.go) lines 124-146; page sizes in [`export.go`](../internal/audit/export.go) lines 31-34):

```sh
curl --cacert ./ca.crt -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  "https://probectl.example.com/v1/audit?after=<next>&limit=100"
```

The response is `{"items": [...], "next": <seq>}`. Each item has `seq`,
`actor`, `action`, `target`, `data`, `prev_hash`, `hash` and `created_at`
([OpenAPI schema `AuditEvent`](../internal/control/openapi.json)). Verify the
chain with `GET /v1/audit/verify`, which answers `{"ok": true}` or
`{"ok": false, "detail": "..."}`.

### In the console

**Audit** shows the newest entries first and filters by who, action and target.
It leaves out the `access.read.*` entries, which say only that somebody looked
at something and are nine in ten on a busy console. Tick **Also show who only
looked at something** to see them. **Details** opens an entry in full, with
everything it says and the hashes that tie it to the one before. **Check for
tampering** verifies the chain. **Export JSON** downloads the entries that the
page shows and sends `export=true`, so each download is audited.

For the exact actions `test.create`, `test.update`, `test.delete` and
`incident.resolve`, the Target cell also offers an **Open** link: the first
three go to the Targets inventory filtered to that test, and `incident.resolve`
goes to the incident room. Every other target stays plain text. That covers
unknown actions, lookalike action names, erased (`[erased-subject]`) and
minimized (`[worm-redacted]`) targets, empty or space-padded targets, and
authentication, security and provider-stream targets, so the page never guesses a
route from an arbitrary string. The link is an in-page route change, so the
page does not prefetch the destination, and the destination page runs its own
tenant and permission checks.

### With the command line

```text
$ probectl audit help
audit — audit log and verification

Subcommands:
  list               GET /v1/audit
  reveal <event_ref> POST /v1/audit/ir/{event_ref}/reveal
  verify             GET /v1/audit/verify

Flags: --query k=v (repeatable), --body JSON, global --json
  ir-keygen <tenant-id>         mint a tenant's IR wrapping-key pair offline (public half for the break-glass keyring)
  seal-private-key <tenant-id>  create one offline encrypted IR private-key artifact
```

`probectl audit list --query export=true` requests the same audited page as the
download link. The provider stream has its own read surface for provider
admins: `probectl provider audit` and the console's Activity card, described in
[Provider plane](provider-plane.md#api).

## Retention and the chain

Retention removes old rows without breaking verification. The pieces that
matter to the chain are these. Keys and defaults are in [Configuration](configuration.md); the retention
clock, `audit_retention_days` and the inventory of what is kept where are in
[Data retention](data-retention.md).

- A small row per chain, `audit_stream_heads` for tenants and
  `provider_audit_stream_head` for the provider, keeps the highest `seq` and
  hash ever appended and the last pruned `seq` and hash. Retention does not
  delete it.
- Pruning deletes only a contiguous prefix of rows that are both older than the
  window and already covered by a durable export position: the tenant's SIEM
  cursor, or for the provider stream the verified WORM watermark.
- The Go retention runner verifies the export position before pruning. The
  database function accepts a caller-supplied tenant, watermark and cutoff,
  so migration [`0272`](../migrations/0272_audit_retention_maintenance_role.sql)
  removes execute permission from the request-serving app/provider roles.
  Only the separate maintenance login can assume its prune role. The same
  migration removes the provider role's direct `DELETE` on its audit stream.
- That prune role is all the login has
  ([`0303`](../migrations/0303_audit_maintenance_role_reach.sql)). It reads and
  appends audit records under the same row policies as the app role, reads the
  list of tenants and how long each keeps its records, and can reach no
  telemetry, user, token or setting. It works for siloed tenants too, whose
  records are in their own schema
  (`TestAuditRetentionWorkerNeedsOnlyItsOwnRole` in
  [`audit_retention_worker_integration_test.go`](../cmd/probectl-control/audit_retention_worker_integration_test.go)).
- The prefix delete, the prune-anchor move and an append-only
  `audit.retention_prune` receipt (counts and cursors, no deleted payload)
  commit in one database transaction. The tenant chain is verified before the
  delete.
- The verifier then starts at the prune anchor and checks the kept rows as
  usual. A deletion beyond the anchor still shows as a gap or a missing tail.
- `/readyz` returns an `audit_retention` object to an authenticated caller, and
  the `probectl_audit_retention_*` gauges report whether rows are aging out.
  The status includes the worker heartbeat and export configuration: `armed`
  when the worker is healthy and both SIEM and WORM watermarks are configured,
  `partial` when only one export is configured, `blocked` when the worker is
  stale or neither export is configured, and `disabled` when retention is off.
  A stale or missing worker makes `/readyz` return `503`.
- The SIEM and WORM exporters refuse to run if their cursor is behind the
  prune anchor or above the durable head, instead of exporting a gap.

Retention never prunes rows that are not yet exported. A **tenant erase** is
different: it deletes the whole tenant audit stream, exported or not, through
`probectl_erase_tenant_audit` ([`0109`](../migrations/0109_audit_retention_definer_least_priv.sql)
lines 264-335). Export what you need before you erase; the erase mechanics are
in [Data retention](data-retention.md#audit-entries-and-the-erase-boundary).

The `single` deployment profile keeps audit rows indefinitely by default. The
`multi-tenant` and `regulated` profiles use a finite window and refuse to
start unless the WORM directory, the signing key and a SIEM endpoint are set
([`config.go`](../internal/config/config.go) lines 1897-1913; the key check is 1840-1842 and the SIEM check 1843-1845). WORM retention
cannot be shortened after the fact, so size it deliberately.

### Upgrade recovery for a provider stream pruned before migration 0075

Migration 0075 added the durable head rows. A tenant suffix that an older
binary pruned can be reconstructed exactly, because each retained row carries
its predecessor's hash. If an older binary removed an entire tenant suffix, the
surviving SIEM cursor makes the loss detectable, and new appends refuse to
proceed until the anchor is restored.

The provider stream has no database cursor, so a full provider prune before
0075 cannot be rebuilt from SQL alone. With WORM configured, startup verifies
the whole signed chain first. If the database table is completely empty, it
restores the signed chain's last sequence and hash as the prune anchor and
appends one `audit.retention_anchor_recovered` receipt. If retained database
rows disagree with the WORM chain, or the WORM chain moved backward, startup
fails without changing the database. Without the original WORM files, restore
the audit tables from backup, or restore `provider_audit_stream_head` under
your audited maintenance procedure. The `envelope-rewrap` command runs the same
check before it changes ciphertext. Never invent a genesis row or rewind the
WORM cursor.

## Encrypted incident-response attribution

Break-glass access is the one case where a provider operator reads tenant
telemetry, with the tenant's consent. The provider stream records it, but the
signed WORM copy of that stream is minimized, so it holds no operator
identity. An investigator still needs to know who did what. The **incident
response (IR) sidecar** solves this: a second, encrypted record of the
attribution that only an authorized investigator can open.

The design trades minimization for accountability inside your own boundary.
Privileged identity is private because it is encrypted, not because it was
discarded.

### What the sidecar holds and how it is sealed

For each protected break-glass event (an action that begins with
`provider.breakglass_`), the break-glass transaction also writes one sidecar
record. The record holds the operator, tenant, grant, surface, consent, outcome
and reason. It is:

- **Sealed** with [envelope encryption](glossary.md#envelope-encryption) under
  the tenant's RSA-3072 public wrapping key. The keyring is the local directory
  `PROBECTL_IR_PUBLIC_KEY_DIR`, one `<tenant-uuid>.pem` per tenant.
- **Hash-chained and signed** with the WORM Ed25519 key, in a per-tenant
  chain, with a signed head that makes removal visible.
- **Written in the same transaction** as the mutation and the provider entry.
  If sealing or the sidecar insert fails, all three roll back.
- **Unopenable by the running control plane.** It holds only the public key.
  The private half is never loaded in routine operation.

The provider append path refuses a `provider.breakglass_*` action that has no
attribution, so a protected event cannot reach the chain without its sidecar.
No part of the keyring, the sealing or the reveal path has a phone-home step.
Each reads or writes local files and the database, and the key directory is
operator-owned local storage, so the scheme works with no outside network.

If a tenant has no public key in the keyring, a break-glass request answers
`409 ir_key_unavailable`. Tenant provisioning does not create the key, because
the control plane must never hold the private half.

### Install the keys

Do these steps on an operator machine, not on the control plane. They need the
tenant's UUID and an owner-only directory for the private half.

1. **Mint the pair offline.** `ir-keygen` writes the public key, in **PEM** (a text
   encoding of a key), as `<tenant-uuid>.pem` (a **UUID** is the tenant's
   128-bit identifier) in `--public-key-dir` and the private key to
   `--private-key-file` with mode `0600`. It refuses to overwrite either file.
   Neither path may be a symlink, and the directory of the private file must be
   absolute and owner-only.

   ```sh
   probectl audit ir-keygen "$TENANT_ID" \
     --public-key-dir /operator/ir/public \
     --private-key-file /operator/escrow/tenant-ir-private.pem
   ```

   ```text
   public=/operator/ir/public/<tenant-uuid>.pem private=/operator/escrow/tenant-ir-private.pem key_id=rsa-oaep-sha256:<digest>
   next: install the public key on the control plane with `probectl-control ir-key-install <tenant-uuid> < /operator/ir/public/<tenant-uuid>.pem`, then seal the private key offline with `probectl audit seal-private-key <tenant-uuid> --private-key-file /operator/escrow/tenant-ir-private.pem ...` (docs/audit.md)
   ```

   The `next:` line goes to standard error, so redirecting standard output
   leaves it on the terminal. The public key file is written with mode `0644`,
   because it is public. The output above is the real shape of the command's two lines, with the
   paths, tenant ID and key digest abbreviated. The public key it wrote is
   **RSA** (a public-key encryption scheme) with a 3072-bit modulus.

2. **Install the public half in the control plane's keyring.** The image has no
   shell, so the PEM travels over standard input:

   ```sh
   # Helm
   kubectl -n probectl exec -i deploy/probectl -- /usr/local/bin/app ir-key-install "$TENANT_ID" \
     < "/operator/ir/public/$TENANT_ID.pem"
   # Compose
   docker compose exec -T control /usr/local/bin/app ir-key-install "$TENANT_ID" \
     < "/operator/ir/public/$TENANT_ID.pem"
   ```

   `deploy/probectl` and the `probectl` namespace are the defaults for a [Helm](glossary.md#helm)
   release named `probectl` in the `probectl` namespace; use your release name
   and namespace otherwise.

   `ir-key-install` validates the PEM as the runtime sealer would, writes it
   atomically into the keyring every replica shares, and refuses to replace an
   existing key unless you pass `-replace` for a rotation. It prints
   `path=... key_id=... tenant=...`. Keep the old private artifact after a
   rotation so earlier records stay revealable.

3. **Seal the private half for storage.** This step needs no network and no
   control plane. Both input files must be real files with mode `0600`, and the
   output directory must be absolute and owner-only.

   ```sh
   probectl audit seal-private-key "$TENANT_ID" \
     --private-key-file /operator/escrow/tenant-ir-private.pem \
     --unlock-key-file /operator/escrow/ir-artifact-kek.b64 \
     --unlock-key-id operator-ir-unlock-v1 \
     --output-dir /operator/ir/private
   ```

   The unlock file holds a base64-encoded 32-byte key (a
   [KEK](glossary.md#envelope-encryption)) that you generate and keep
   separately. The command writes `<tenant-uuid>.<sha256-of-key-id>.pem.enc`,
   refuses to overwrite an existing version, and prints
   `path=... key_id=...`. Mount that directory on the control plane only for an
   authorized investigation. The configuration keys that point at it
   (`PROBECTL_IR_PRIVATE_KEY_DIR`, `PROBECTL_IR_UNLOCK_KEY_ID`,
   `PROBECTL_IR_UNLOCK_KEY`) are in [Configuration](configuration.md).

Delete the plaintext private key file once the sealed artifact is stored, and
store the unlock key somewhere other than the artifact directory.

### Reveal an attribution

Reveal is a separation-of-duty path: `POST /v1/audit/ir/{event_ref}/reveal`.
`event_ref` is the 64-character lowercase hex hash of the protected provider
event. The body is `{"reason": "..."}`, from 1 to 512 bytes. Checks run in this
order. A refusal at steps 1 to 4 is itself recorded in the provider stream,
with a fixed reason class and no request body:

1. The tenant is resolved from the signed-in principal, never from the request.
   An offboarded tenant takes the [post-shred path](#after-the-key-is-destroyed).
2. The session must carry **multi-factor authentication ([MFA](glossary.md#mfa))**. An ordinary API
   token cannot, and is rejected.
3. The principal needs the `ir.investigate` permission. Migration 0081 creates
   it and a dedicated `ir-investigator` role for existing tenants. A role with
   that exact slug gets the permission when it is later created, for example by
   a [SCIM](glossary.md#scim) group of that name, and your identity provider
   adds the members. Migration 0103 removed an over-grant, so after the last
   migration no `admin`, `editor` or `viewer` system role holds it.
4. The tenant's [ABAC](glossary.md#rbac-and-abac) policies must allow it.
5. A per-tenant rate limit applies (three attempts a minute). Over the limit,
   the answer is `429` with a `Retry-After` of 20 seconds, and that refusal is
   **not** recorded. A second limiter caps repeated denials from one actor at
   steps 1 to 4 the same way: once it trips, further denials answer `429` and are
   not recorded.

A missing event and another tenant's event give the same `404`, so the route is
no oracle for which events exist. Before the key is touched, an `intent`
receipt commits to the provider stream. A failed open commits an `open_failed`
receipt. A successful open commits its receipt **before** any decrypted byte is
returned, and the response carries `Cache-Control: no-store`. If a receipt
cannot be written, the call answers `503` and reveals nothing. `503` also
means the private key is unavailable or could not open the record. `404` also
means no investigator is wired into this control plane.

From the command line, the reveal needs an MFA-bearing session cookie in an
owner-only file, because a bearer token cannot carry MFA:

```sh
printf '%s\n' 'investigate privileged abuse case IR-42' |
  probectl --tenant "$TENANT_ID" audit reveal "$EVENT_REF" \
    --session-cookie-file /operator/private/probectl-session.cookie
```

Store the `probectl_session` cookie value in a mode-`0600` file, or point
`PROBECTL_SESSION_COOKIE_FILE` at it. When a session cookie is set, the CLI
sends it and does not send any configured bearer token. For a non-interactive run, pass
`--reason-file /operator/private/case-reason.txt`. The CLI accepts only a real
`0600` file there and has no flag that takes the reason as a value, so the
reason never appears in process arguments.

The response is the decrypted record: `operator`, `tenant_id`, `grant`,
`surface`, `consent`, `outcome`, `reason`, `event_ref` and `ts`. Reveal is
unavailable while `PROBECTL_IR_PRIVATE_KEY_DIR` is not mounted.

Ordinary full-tenant and subject exports cannot read or export the sidecar.
They carry one fixed note that says ordinary exports never include encrypted
attribution, and they omit the sidecar table.

When probectl opens a private key, it zeroes the plaintext PEM buffer after
parsing. Go gives no way to erase every copy of a parsed key from the heap, so
treat zeroing as defense in depth, not a guarantee of erasure.

### Binding the sidecar to the signed WORM copy

Migration 0079 creates the sidecar at append time. Migration 0080 binds it to
the signed WORM segments, so provider retention cannot discard evidence the
sidecar still needs:

1. After a WORM segment is written, read back and verified, each protected
   stage is sealed again (an outer envelope) with associated data that holds
   the tenant, the provider sequence and the hash of that exact segment.
2. The resulting companion object is stored beside the segment. It leaves out
   the tenant ID, so repeated break-glass events cannot be linked by tenant
   from the global files. It holds the event sequence, randomized envelope
   material and signed commitments.
3. A separately signed companion manifest and a continuous coverage head record
   how far the companions reach.
4. Retention may prune provider rows only up to the lower of the WORM watermark
   and the sidecar coverage. A missing stage, companion, coverage row,
   signature or chain link blocks it, and the runtime does not recreate
   history it never recorded.
5. The encrypted stages and companions are not pruned with the plaintext
   provider rows, so a legitimate prune does not remove the ability to
   reconstruct attribution.

### Destroying the key when a tenant is deleted

Migration 0082 adds a separate signed ledger for key destruction during
verifiable tenant deletion. In order:

1. Before any tenant store is deleted, the lifecycle engine verifies the full
   sidecar chain and the WORM coverage, lists every historical IR key artifact,
   and in one transaction records a provider intent event and a signed plan.
   The plan immediately freezes new sidecar writes and reveals for that tenant.
2. Only after every ordinary store is deleted does the mounted destruction
   capability remove that tenant's public key and encrypted private artifacts,
   verify they are gone, and append a completion event and a signed tombstone
   in one transaction.
3. A failure is recorded in the provider stream with a bounded class. Another
   tenant's key and ledger stay usable.
4. The encrypted sidecar and the WORM proof remain, as unreadable
   accountability evidence. A key file restored from a backup is still rejected
   by the tombstone.

Local overwrite and unlink are best effort. They do not zero flash media,
snapshots, external escrow or operator backups. You must destroy those copies,
or the matching external **KMS** (key management service) handle, under your own policy. The tombstone
prevents probectl from using a restored artifact, not your copies from existing.

### After the key is destroyed

After the signed tombstone exists, a reveal for that tenant is denied without
touching the sidecar or resolving any key. probectl appends one
`provider.breakglass_ir_reveal_denied_post_shred` event and a separately signed
provider-wide tombstone in one transaction. The tombstone keeps only the
provider operator, the attempt time, the deleted tenant, the fixed surface
`audit.ir.reveal` and the outcome `denied-post-shred`. It keeps no requested
event, grant, consent, reason, sidecar bytes, wrapped key or key location. That
records who tried, without reopening the destroyed key. At startup, probectl
verifies both new ledgers and refuses to start if a record was altered or
removed.

## Reference

### Routes

| Route | Permission | Purpose |
| --- | --- | --- |
| `GET /v1/audit` | `audit.read` | Page through the tenant stream |
| `GET /v1/audit/verify` | `audit.read` | Verify the tenant chain |
| `POST /v1/audit/ir/{event_ref}/reveal` | `ir.investigate`, MFA, ABAC | Open one encrypted attribution |
| `GET /provider/v1/audit` | provider admin | Page through the provider stream |
| `GET /v1/diagnostics` | `diagnostics.read` | Includes the `audit_worm` check |

### Command line

| Command | Where it runs | Purpose |
| --- | --- | --- |
| `probectl audit list`, `verify`, `reveal` | Any machine that reaches the API | Read, verify and reveal |
| `probectl audit ir-keygen`, `seal-private-key` | An operator machine; no network | Mint and seal the IR keys |
| `probectl-control ir-key-install` | Inside the control plane image | Install the public key |
| `probectl provider audit` | Any machine that reaches the provider API | Read the provider stream |

### Configuration keys

Positive retention runs in a separate `probectl-control audit-retention`
process with the `probectl_audit_maintenance` database login. The API login
cannot invoke the tenant prefix-delete function or delete provider audit rows.
The worker writes a database heartbeat only after a fully successful tick;
missing, stale or configuration-mismatched heartbeats make the API refuse
startup and mark readiness unhealthy. Compose wires the separate password and
shared signing key automatically. Helm uses `audit.maintenance.*` values and
a dedicated password Secret; the worker receives a single WORM-key Secret key,
not the control process's full runtime Secret.

Defaults and full descriptions are in [Configuration](configuration.md). The
keys this page uses are `PROBECTL_AUDIT_WORM_DIR`, `PROBECTL_AUDIT_WORM_INTERVAL`,
`PROBECTL_AUDIT_RETENTION`, `PROBECTL_AUDIT_RETENTION_MIN`,
`PROBECTL_WORM_SIGNING_KEY`, `PROBECTL_WORM_SIGNING_KEY_FILE`,
`PROBECTL_IR_PUBLIC_KEY_DIR`, `PROBECTL_IR_PRIVATE_KEY_DIR`,
`PROBECTL_IR_UNLOCK_KEY_ID`, `PROBECTL_IR_UNLOCK_KEY` and
`PROBECTL_SESSION_COOKIE_FILE`. The retention window and clock are in
[Data retention](data-retention.md).

### Actions this page names

| Action | Written when |
| --- | --- |
| `audit.export` | A download sent `export=true` |
| `audit.retention_prune` | Retention removed a prefix |
| `audit.retention_anchor_recovered` | Startup restored a provider anchor from the signed chain |
| `privacy.subject_erase` | A subject was erased |
| `auth.login`, `auth.logout`, `auth.login_failed` | Sign-in, sign-out and a rejected sign-in |
| `security.enrollment_rejected` | An enrollment was refused |
| `agent.enrolled`, `agent.identity.rotated` | An agent received or renewed its identity |
| `lifecycle.ir_key_destroy_intent`, `_completed`, `_failed` | Key destruction steps |
| `provider.breakglass_ir_reveal_denied_post_shred` | A reveal was tried after key destruction |

### When the audit log misleads or fails

| Symptom | Cause | What to do |
| --- | --- | --- |
| `GET /v1/audit/verify` returns `ok: false` with `hash mismatch` | A row's fields or data changed after it was written | Preserve the database and the WORM volume. Compare the row at that `seq` with your SIEM copy. |
| `ok: false` with `chain ended at seq N before durable head` | Rows at the tail were deleted | Same. A deleted tail is caught only by the durable head, so do not reset it. |
| `ok: false` with `head anchor missing` or `head anchor invalid` | The head was rewritten, stripped of its signature, or written before signing existed | Treat as tampering until you have ruled out a legacy head. One further append re-signs a legacy head. |
| Verification passes after a database restore | The restore replaced the rows and a matching older signed head | Compare the head `seq` with your SIEM's latest `audit.seq`. A signed head does not prove it is the newest. |
| `audit_worm` is `degraded`, export failing | WORM volume full, read-only or unreachable | Free space or fix permissions. Requests keep working. |
| `audit_worm` is `degraded`, verification failing | Exported segments no longer match the chain | Preserve the volume. Do not restart to clear it. |
| The control plane exits at startup naming a WORM segment | The signed chain cannot be read or does not match the database | Restore the volume from the old one. Do not delete segments to get past it. |
| A break-glass request answers `409 ir_key_unavailable` | No public key for that tenant in the keyring | Install it with `ir-key-install`. |
| Reveal answers `403` | Not an MFA session, no `ir.investigate`, or an ABAC policy denies it | Sign in through the identity provider and check the investigator group. |
| Reveal answers `503` | A receipt could not be written, or the private key is unavailable or failed to open the record | Check the provider stream, the database and `PROBECTL_IR_PRIVATE_KEY_DIR`. Nothing was revealed. |
| `/audit` lists fewer rows than before | Retention pruned old rows after export | Check `/readyz` `audit_retention` and your SIEM for the older rows. |

## See also

[SIEM integration](siem.md) · [Provider plane](provider-plane.md) ·
[SCIM and ABAC](scim-abac.md) · [Data retention](data-retention.md) ·
[Advanced governance](governance.md) · [Glossary](glossary.md)

**Covers:** F23
