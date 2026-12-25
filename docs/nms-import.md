# Incumbent NMS import

> - **Kind:** How-to
> - **What it is:** The reviewed workflow that turns inventory from a network management system (NMS) you already run (LibreNMS, Zabbix, Orion, PRTG, Arbor Sightline, DefenseFlow) into probectl devices, sites, groups and prefixes.
> - **Why it exists:** Switching tools usually means retyping an inventory. The importer reads the old inventory into an inert, redacted plan. A person reviews it, and only then does probectl write anything.
> - **Use it when:** You migrate from another NMS, or you review a customer site's device list before you enroll it.
> - **Read before:** [Entity registry](entity-registry.md), the [tenant](glossary.md#tenant) and [routing context](glossary.md#routing-context) identity store that an apply writes into.
> - **Read after:** [Topology](topology.md) and [Topology and change](features/topology-and-change.md), where the imported devices and groups appear.

## The idea in plain words

An import never edits probectl directly. It moves through five states, and a
human decision sits between the first two and the last one:

1. **Capture.** probectl reads the source (a live LibreNMS server, or pages you
   saved from another product) and stores a **plan**: redacted rows plus a
   `snapshot_hash` that fingerprints them.
2. **Review.** You choose an action for every row: create, update, remove,
   `unmapped` or `skip`. `finalize-review` freezes your choices under a
   `review_hash`.
3. **Dry run.** You page a comparison of what an apply would change. It writes
   nothing.
4. **Verify.** For a live source, probectl re-reads the source and confirms it
   has not changed since you reviewed it.
5. **Apply.** probectl writes at most 100 reviewed rows per call, in one
   [tenant](glossary.md#tenant) transaction with its audit event.

A source row cannot enable an [alert](glossary.md#alert), write agent
evidence or install a credential. Anything the importer cannot map safely
stays in the plan as an `unmapped` row with a fixed reason code.

The six products, in plain words: LibreNMS and Zabbix are network monitoring
systems; Orion and PRTG are network monitoring products
whose inventory is read live or exported as JSON; Sightline and DefenseFlow
are DDoS protection products whose protected-network lists you export
as a file. The importer reads only the inventory fields named below from each.

Which source supports which path today:

| Source | How it reaches probectl | Status |
| --- | --- | --- |
| LibreNMS | Live read over [HTTPS](glossary.md#tls) (Hypertext Transfer Protocol Secure) from a configured source | Live |
| PRTG | Live read of the documented [API](glossary.md#api) (application programming interface) v2 device, group and probe lists from a configured source ([Run a PRTG live import](#run-a-prtg-live-import)), or JSON (JavaScript Object Notation) pages you saved and upload | Preview: the live read is proven against a stand-in of the documented API, and a live Windows trial must still prove real PRTG responses |
| Orion | Live read of its nodes, groups and alert rules through the documented SolarWinds Information Service query API from a configured source ([Run an Orion live import](#run-an-orion-live-import)), or JSON pages you saved and upload | Preview: the live read is proven against a stand-in of the documented API, and a live Windows trial must still prove real Orion responses |
| Sightline, DefenseFlow | An export file you upload with a field mapping | Preview of protected-network prefixes |
| Zabbix | A host configuration export (JSON) you upload as pages of an export preview, through the API, CLI (command-line interface) or [MCP](glossary.md#mcp) (Model Context Protocol) tool that starts the other export previews; the resource is `hosts`. No connection to Zabbix is made. | Host groups, hosts, memberships, poll items with their cadence and triggers, for review, [polling proposals](#zabbix-polling-proposals) and config export |
| An [RMM](glossary.md#rmm) tool (NinjaOne, Datto RMM) | A configured site read, started with `source_kind` set to `rmm` | See [Deploy sensors from an RMM tool](ops/rmm-deployment.md#read-a-sites-devices-for-review) |

`StartExportPreviewPlan` accepts Orion, PRTG, Zabbix, Sightline and DefenseFlow
([`capture.go`](../internal/nmsimport/capture.go)). A two-tenant test drives a
Zabbix host export through the shipped routes and checks that no macro value,
trigger expression or hook URL reaches the rows
([`nmsimport_zabbix_export_integration_test.go`](../internal/control/nmsimport_zabbix_export_integration_test.go)).

## How a live import protects the tenant, the secret and the network

The LibreNMS, PRTG and Orion live paths are the only import paths that open a
connection to an NMS, so their safeguards are spelled out here. Each one links
to the code that enforces it. All send every request through one function,
`openSourceRequest`
([`librenms_source.go`](../internal/nmsimport/librenms_source.go) lines 135-177),
so the credential, header and response rules below hold for each.

### Who the request belongs to

- **The tenant comes from authentication, never from the request.**
  `nmsImportContext` reads the tenant from the signed-in principal, builds the
  tenant scope, loads the [routing context](glossary.md#routing-context) that
  the request names, and only then checks the `nms.import.read` or
  `nms.import.write` permission
  ([`nmsimportapi.go`](../internal/control/nmsimportapi.go) lines 35-54).
- **Stored rows are confined by the database.** All ten `nms_import_*` tables
  carry a non-null `tenant_id`, with
  FORCE [RLS](glossary.md#rls) (row-level security that applies even to the table owner) and a
  `tenant_isolation` policy that compares `tenant_id` to the session's tenant
  ([`0141_nms_import_plans.sql`](../migrations/0141_nms_import_plans.sql)
  lines 144-157 for `nms_import_sources`, `nms_import_plans`,
  `nms_import_pages`, `nms_import_rows` and `nms_import_provenance`;
  [`0149`](../migrations/0149_nms_import_groups.sql) lines 61-70 for the groups
  and group members; [`0146`](../migrations/0146_nms_import_capture_steps.sql)
  lines 34-36 for capture steps; [`0153`](../migrations/0153_nms_import_poll_proposals.sql)
  lines 44-46 for poll proposals; and [`0154`](../migrations/0154_nms_import_alert_bindings.sql)
  lines 59-61 for alert bindings). Every store call runs inside `tenancy.InTenant`
  ([`source_config.go`](../internal/nmsimport/source_config.go) line 48).
- **A foreign context looks like a missing one.** Configuring a source
  first checks that the routing context exists for the caller's tenant, and
  returns `404` when it does not
  ([`source_config.go`](../internal/nmsimport/source_config.go) lines 51-56,
  [`nmsimportapi.go`](../internal/control/nmsimportapi.go) line 107).

### Where the credential comes from

- **A reference is stored, never the secret.** The source row holds
  `credential_ref`, a secret reference such as
  `vault:probectl/nms/<tenant-id>/librenms-prod#token` (an illustrative value).
  The API answers a configure call with only the new `source_id`
  ([`nmsimportapi.go`](../internal/control/nmsimportapi.go) line 113).
- **The reference must sit in the tenant's own namespace.** The deployment sets
  a prefix with one `{tenant}` token (`PROBECTL_NMS_IMPORT_REF_PREFIX`; its shape
  and allowed schemes are in [Configuration](configuration.md)). The
  [control plane](glossary.md#control-plane) substitutes the authenticated
  tenant ID and refuses any reference that does not start with the result. It
  also refuses `env:` references, literal values, `..` and empty path segments,
  `?`, `%` and `\`
  ([`librenms_source.go`](../internal/nmsimport/librenms_source.go) lines 68-92).
- **The secret is read at the moment of each request.** The importer calls
  `ResolveBytesUncached`, which skips the secret cache, so a revoked secret
  stops working at once
  ([`secrets.go`](../internal/secrets/secrets.go) lines 201-208). For LibreNMS
  and PRTG it accepts a token of 1 to 8,192 printable ASCII bytes and sends it
  only as an `Authorization: Bearer` header. For Orion it accepts
  `user:password` without control characters and sends it only as [HTTP](glossary.md#http) Basic,
  which is how that API signs in. It deletes the header after the call and
  releases the plaintext bytes
  ([`librenms_source.go`](../internal/nmsimport/librenms_source.go)
  lines 153-168). The reference never appears in the URL.
- **No secret is copied onward.** The importer discards source-only
  credentials, communities, tokens and macro values. The NMS API credential is
  never written into a device-agent configuration (see
  [Zabbix polling proposals](#zabbix-polling-proposals)).

### What the importer sends out

A configured LibreNMS, PRTG or Orion source is the only outbound connection to an
NMS in this feature. Nothing calls one by default
([`librenms_source.go`](../internal/nmsimport/librenms_source.go) line 42,
[`paged_live.go`](../internal/nmsimport/paged_live.go) line 50).

- **Off until the deployment opts in.** With no approved CIDRs (classless
  address ranges) or no reference prefix, the source, live-plan, advance and
  verify routes answer `503` and make no request
  ([`nmsimportapi.go`](../internal/control/nmsimportapi.go) lines 99, 168, 232
  and 279). [Configuration](configuration.md) lists the keys.
- **One fixed GET per call.** The importer asks the origin for one of five
  fixed paths: `/api/v0/devices`, `/api/v0/resources/locations`,
  `/api/v0/devicegroups`, `/api/v0/rules`, or one group's membership at
  `/api/v0/devicegroups/<name>`, where the name comes from a group row it
  already stored. There is no query string, no request body and no
  caller-supplied URL
  ([`librenms_source.go`](../internal/nmsimport/librenms_source.go) lines 97-120).
  A PRTG source asks for one of three fixed paths,
  `/api/v2/experimental/devices`, `/api/v2/experimental/groups` or
  `/api/v2/experimental/probes`, with one query string the importer builds
  from integers: `limit=3000&offset=N`, where `N` comes from the plan's stored
  cursor ([`prtg.go`](../internal/nmsimport/prtg.go)).
  An Orion source asks one path,
  `/SolarWinds/InformationService/v3/Json/Query`, for one of three fixed query
  statements over `Orion.Nodes`, `Orion.Container` or
  `Orion.AlertConfigurations`, ending in a range of rows from the same cursor
  ([`orion.go`](../internal/nmsimport/orion.go)). That endpoint answers queries
  and changes nothing.
  The request code refuses any URL whose path or query differs from the one
  it was given.
  The data sent out is the path, that query, the `Accept` header and the
  credential.
  probectl sends no inventory and no telemetry to the source.
- **The destination is pinned.** The origin must be an HTTPS authority with no
  user info, path, query or fragment. The client ignores proxy settings. Before
  each dial it resolves the host name, and it refuses the connection if any
  answer lies outside the approved CIDRs. It then dials the address it checked
  ([`pinned_http.go`](../internal/crypto/pinned_http.go) lines 28-68 and
  113-141).
- **TLS is validated and cannot be turned off.** The client uses the shared
  hardened outbound TLS settings: minimum version TLS 1.2, certificate
  verification always on ([`tls.go`](../internal/crypto/tls.go) lines 40-42 and
  149-155). `PROBECTL_NMS_IMPORT_CA_FILE` adds a private certificate authority
  bundle and never disables verification. An unreadable bundle stops startup
  ([`config.go`](../internal/config/config.go) lines 1790-1792).
- **Redirects are not followed**, because a redirect would change the fixed
  endpoint and could forward the credential
  ([`pinned_http.go`](../internal/crypto/pinned_http.go) lines 64-66).
- **The response is untrusted.** A non-`200` reply is closed without reading
  its body. Errors to the caller hide the origin, the reference and transport
  detail
  ([`librenms_source.go`](../internal/nmsimport/librenms_source.go) lines 28-30
  and 172-175). A bounded streaming decoder
  ([`librenms_stream.go`](../internal/nmsimport/librenms_stream.go) line 160)
  normalizes the body into redacted rows.
- **Every attempt is audited.** The control plane writes a
  `nms_import.source_fetch_attempted` audit row in the tenant transaction
  before the request, and an audit failure stops the request before any network
  I/O. The request runs inside that same transaction closure, so the transaction
  commits after the fetch, even when the fetch fails
  ([`source_read.go`](../internal/nmsimport/source_read.go) lines 158-169).

The keys that set the policy are `PROBECTL_NMS_IMPORT_APPROVED_CIDRS`,
`PROBECTL_NMS_IMPORT_REF_PREFIX`, `PROBECTL_NMS_IMPORT_CA_FILE` and
`PROBECTL_NMS_IMPORT_TIMEOUT`. [Configuration](configuration.md) is their home
and lists their defaults.

## Run a LibreNMS import

All commands run as the `probectl nms-import` family. This is the real command
list from the binary built at this commit:

```text
$ probectl nms-import
nms-import — tenant-scoped incumbent NMS import

Subcommands:
  advance <id>       POST /v1/nms-imports/{id}/advance
  alert-target-apply POST /v1/nms-imports/alert-target-apply
  alert-target-preview POST /v1/nms-imports/alert-target-preview
  apply <id>         POST /v1/nms-imports/{id}/apply
  configure-source   POST /v1/nms-imports/sources
  disable-source <instance> POST /v1/nms-imports/sources/{instance}/disable
  dry-run <id>       GET /v1/nms-imports/{id}/dry-run
  export-page <id>   POST /v1/nms-imports/{id}/export-pages
  export-seal <id>   POST /v1/nms-imports/{id}/export-seal
  export-start       POST /v1/nms-imports/export-plans
  finalize-review <id> POST /v1/nms-imports/{id}/finalize-review
  poll-proposals     GET /v1/nms-imports/poll-proposals
  poll-target-preview POST /v1/nms-imports/poll-target-preview
  review-choices <id> POST /v1/nms-imports/{id}/review-choices
  rows <id>          GET /v1/nms-imports/{id}/rows
  start-live         POST /v1/nms-imports/live-plans
  verify-before-apply <id> POST /v1/nms-imports/{id}/verify-before-apply

Flags: --query k=v (repeatable), --body JSON, global --json
Credential-bearing operations require --body-file <0600-file|->; inline --body is refused. Stdin is preserved on this secure path.
  config-export  write one reviewed, exact agent-target YAML with a separate owner-only credential-name file
```

The Admin page has an import card with the same steps. The MCP tools
`nms_import_rows` and `nms_import_dry_run` page the plan read-only (see
[MCP tools](#mcp-tools)). The steps below name the HTTP API route first and the CLI
command second.

### 1. Configure a source

`POST /v1/nms-imports/sources` takes `context_id`, `instance_ref`,
`https_origin` and `credential_ref`. The CLI form is
`probectl nms-import configure-source --body-file <owner-only-file>`, and the
file must have mode 0600.

What happens inside:

1. The control plane resolves the tenant and checks `nms.import.write`.
2. It confirms the routing context exists for that tenant.
3. It checks the reference against the tenant namespace and builds the pinned
   client once, to prove the origin is acceptable. It does not resolve the
   credential and sends no request.
4. It upserts the source row, increases its `config_version` and records a
   `nms_import.source_configured` audit event
   ([`source_config.go`](../internal/nmsimport/source_config.go) lines 64-80).
   A later read refuses a plan whose recorded source version differs from the
   source's current version
   ([`source_read.go`](../internal/nmsimport/source_read.go) line 127).

You see `201` with `{"source_id": "..."}`. A source the deployment policy
refuses gives `400 source refused by deployment policy`.

`probectl nms-import disable-source <instance>` with `context_id` in the body
stops new requests and also advances the version. It works even after the
deployment removes the outbound policy
([`nmsimportapi.go`](../internal/control/nmsimportapi.go) line 119).

### 2. Capture the inventory

Start a plan with `POST /v1/nms-imports/live-plans` (`context_id`,
`instance_ref`). Then call `POST /v1/nms-imports/{id}/advance` with the same
`context_id` until the final response reports a `snapshot_hash`.

Each `advance` call reads at most one server-selected endpoint, with a
source-fetch budget of at most 10 seconds (`PROBECTL_NMS_IMPORT_TIMEOUT`, in
[Configuration](configuration.md), sets the smaller value). The cap leaves time
for the tenant page and audit writes inside the listener's deadline
([`nmsimportapi.go`](../internal/control/nmsimportapi.go) lines 239-241).
A plan expires 24 hours after it starts
([`capture.go`](../internal/nmsimport/capture.go) line 180).

LibreNMS gives no single generation token across its inventory endpoints. The
importer therefore adds a `verify_` stage after each capture stage. The verify
stage re-reads the endpoint and compares its normalized page hashes with the
first pass
([`live_advance.go`](../internal/nmsimport/live_advance.go) lines 58-59,
[`live_verify.go`](../internal/nmsimport/live_verify.go) lines 27-29). A
failed or changed response returns `409` and leaves the plan inert. You can retry an interrupted read from the same stage: a retry that finds changed content leaves every written page inert ([`live_advance.go`](../internal/nmsimport/live_advance.go) line 34). Capture assigns no action, writes no destination entity and enables no imported alert. An
unreachable source returns `503`.

LibreNMS v0 device lists have no documented page token. A source that cannot
finish one list inside the 10-second budget cannot complete a live plan by
repeated requests. The importer must prove a larger real inventory before this
page can claim bulk readiness.

### 3. Page the redacted rows

`GET /v1/nms-imports/{id}/rows` takes `context_id`, `limit` (1 to 100) and the
returned cursor
([`rows.go`](../internal/nmsimport/rows.go) line 64). Each row lists the fields
that survived normalization and fixed unmapped reason codes. Raw rule
expressions, notification destinations, communities, tokens and macro values
have no plan column.

### 4. Review every row

Submit choices to `POST /v1/nms-imports/{id}/review-choices`, at most 100 per
call ([`review.go`](../internal/nmsimport/review.go) lines 38-51). Each entry is
`{row_number, action, target_entity_id?}` and the body carries `context_id` and
the exact `snapshot_hash`.

| Row | Allowed choices | Rule |
| --- | --- | --- |
| Device or site | create, update | Create needs an unambiguous candidate. Update needs an exact entity ID in the same tenant and routing context. A source address or label never selects the target. |
| Static group, captured membership | create | A member can bind only an explicitly imported device from the same source and routing context. A group's dynamic predicate stays listed as unmapped and probectl never runs it. |
| Changed group label or predicate marker | update, with no target ID | Applies to that exact source-keyed group. The group's content and revision are frozen in the review hash, and a changed target conflicts before the write. |
| `member_removal_candidate` | remove | Appears only after a complete live capture and replay shows an imported member missing from a captured group. A file or partial capture cannot propose removals, and absence alone never prunes a group. The review freezes the old member and the group revision, and a change to either refuses the write ([`review.go`](../internal/nmsimport/review.go) lines 139, 250 and 393; [`member_removal_review.go`](../internal/nmsimport/member_removal_review.go)). |
| Row with unsupported fields | `unmapped` or `skip` | `unmapped` keeps the row visible with its reason codes. |

A later reviewed plan may repeat an identical source-keyed group and member
without duplicating them. The review hash also fingerprints the selected
target's identity fields and revision, so a destination write refuses a target
that changed after you selected it. Retrying identical choices is inert.

Then call `POST /v1/nms-imports/{id}/finalize-review`. It freezes a
`review_hash` only after every row has a choice, and the plan enters `preview`.

### 5. Read the dry run

`GET /v1/nms-imports/{id}/dry-run` takes `context_id`, the exact `review_hash`,
a `limit` of at most 100 and the cursor. It shows:

- for an entity create or update, the proposed label, and for an update the
  current exact target label;
- for a group, its current and proposed label, the changed fields and the
  retained predicate warning;
- for a membership create, the source group and device pair, and for a removal,
  `membership_removed` for that exact pair;
- the unmapped codes of unsupported rows.

A deleted or changed exact target returns a conflict, not a stale comparison.
The dry run writes no entities, groups, polling settings, alerts or agent
evidence. After a partial apply, the same URL lists only the pending choices,
so you can resume an interrupted import with its plan ID and review hash.

### 6. Verify the source has not changed

For a configured live source, call `POST /v1/nms-imports/{id}/verify-before-apply`
(`probectl nms-import verify-before-apply`) with `context_id`, the exact
`snapshot_hash` and `review_hash`, until `ready` is true.

Each call re-reads only the next server-selected endpoint and compares its
normalized page receipts. A changed response marks the plan stale (`409`). A
complete pass gives a proof that lasts 60 seconds and covers one destination
chunk
([`apply_verify.go`](../internal/nmsimport/apply_verify.go) lines 25-27 and
197). That chunk consumes the proof, so the next chunk needs a new complete
pass. Because LibreNMS has no source-wide generation token, the source can
still change between the final re-read and the destination transaction. The
verify route never writes a destination.

### 7. Apply

Call `POST /v1/nms-imports/{id}/apply` (`probectl nms-import apply`) with the
same `context_id`, `snapshot_hash` and `review_hash`.

Each call commits at most 100 reviewed rows in one tenant transaction with its
audit event, and returns `remaining`
([`apply.go`](../internal/nmsimport/apply.go) lines 49 and 120). Repeat it,
with a fresh verification pass before each chunk for a live source, until
`state` is `applied`. Repeating a completed plan changes nothing. An
unsupported row stays skipped with its reason.

Two failures to expect: a stale review, destination or proof returns `409
import review, destination or source proof is stale`, and a malformed request
returns `400`
([`nmsimportapi.go`](../internal/control/nmsimportapi.go) line 335).

### What Admin shows

The Admin import card shows the source ID and each row's apply state and
source-keyed binding, and it refreshes after each chunk. Its review menu offers
the exact source-group update and candidate member removal without asking for
an entity ID. Device and site updates still need an exact canonical target ID.
The destination comparison lists the changed fields before apply
([`NMSImportCard.tsx`](../web/src/routes/admin/NMSImportCard.tsx)).

The card starts by listing the tenant's routing contexts, which needs
`entities.read` as well as the import permissions. The built-in admin, editor
and viewer roles all hold `entities.read` and `nms.import.read`; only admin
also holds `nms.import.write`. A custom role with only `nms.import.read` and
`nms.import.write` sees "choosing one needs the entities.read permission" and
cannot start a plan from the card; the API and CLI still accept a known
`context_id` with the import permissions alone.

## Run a PRTG live import

A PRTG source uses the same routes, permissions, review and apply steps as
[a LibreNMS import](#run-a-librenms-import), with `source_kind` set to `prtg`
on `configure-source`, `start-live` and `disable-source`. Its credential
reference names a PRTG API v2 API key, which goes out only as the bearer
header. The Admin import card offers the same choice as **Live source**.

```text
probectl nms-import configure-source --body-file prtg-source.json
probectl nms-import start-live --body '{"context_id":"CONTEXT_ID","instance_ref":"prtg-west","source_kind":"prtg"}'
probectl nms-import advance PLAN_ID --body '{"context_id":"CONTEXT_ID"}'
```

`prtg-source.json` (mode 0600) holds `context_id`, `instance_ref`,
`https_origin`, `credential_ref` and `"source_kind":"prtg"`.

Each `advance` call reads one page of one list, in this order: devices,
groups, probes. A page of 3,000 objects means the list may continue, so the
next call asks for the same list at the next offset; a shorter page ends that
list ([`paged_live.go`](../internal/nmsimport/paged_live.go)).
After the probes, a second pass reads every captured page again at the same
offset and must find the same normalized content, or the call returns `409`
and the plan stays inert until the lists read the same. The plan seals only
when every page has been read twice, all three lists were captured, and the
page and row totals match the cursor. Devices become `device`
rows with their PRTG host as the address; groups become `group` rows, and
probes become `site` rows, each with its parent's PRTG ID. Before apply,
`verify-before-apply` reads every reviewed page once more; a changed page marks
the plan stale.

A two-tenant test drives this through the shipped routes against a stand-in
PRTG API v2 server that serves the documented lists, offsets and bearer keys
([`nmsimport_live_sources_integration_test.go`](../internal/control/nmsimport_live_sources_integration_test.go)).
One tenant has 3,001 devices, two pages of its device list. The test checks
that each tenant's requests carry only its own key, that a list changed
between the two reads is refused until it reads the same, that no device
password reaches the rows, and that the other tenant cannot advance the plan.
Real PRTG still needs a live Windows trial before this path leaves preview.

## Run an Orion live import

A SolarWinds Orion source works the same way, with `source_kind` set to `orion`.

1. In Orion, make an account for this purpose without management rights. Orion
   applies that account's own node limits to every answer, so an account that
   sees one site imports one site.
2. Store `user:password` under the tenant's own secret prefix, and approve the
   Orion server's address range and its certificate authority
   ([Configuration](configuration.md): `PROBECTL_NMS_IMPORT_*`). Orion's own
   certificate is self-signed, so add it to the bundle.
3. Configure the source and start the plan. The API listens on port 17774 from
   Orion Platform 2023.1, and on 17778 before that.

```text
probectl nms-import configure-source --body-file orion-source.json
probectl nms-import start-live --body '{"context_id":"CONTEXT_ID","instance_ref":"orion-hq","source_kind":"orion"}'
probectl nms-import advance PLAN_ID --body '{"context_id":"CONTEXT_ID"}'
```

`orion-source.json` (mode 0600) holds `context_id`, `instance_ref`,
`https_origin` such as `https://orion.example.com:17774`, `credential_ref` and
`"source_kind":"orion"`.

Each `advance` call reads up to 1,000 rows of nodes, then groups, then alert
rules, ordered by their ID. The second pass, the seal, the review and the last
read before apply are those of a PRTG import. Nodes become `device` rows with
their address, location label and poll interval; the importer never asks for a
community, a credential or a rule's trigger. Group membership, sites and alert
conditions stay unmapped.

A two-tenant test drives this through the shipped routes against a stand-in of
the documented query API, with 1,001 nodes for one tenant. Real Orion still needs
a live Windows trial before this path leaves preview.

## MCP tools

Two read tools page a
plan; both need `nms.import.read`, an explicit routing context and a plan ID,
and the principal supplies the tenant.

| Tool | Returns |
| --- | --- |
| `nms_import_rows` | The page's `source_id` and the redacted source rows with each row's pending, applied or skipped state and applied time. For imported devices and sites, the source-keyed bound entity and the plan that established the binding. |
| `nms_import_dry_run` | The frozen destination comparison. It also needs the exact review hash. |

Neither tool can finalize, verify or apply an import. A binding from a previous
plan stays visible when a later reviewed update changes that entity, so the
binding plan and the row's applied time mean different things.

The other tools are listed where they belong: `nms_import_export_start`,
`nms_import_export_page` and `nms_import_export_seal` (see
[Orion and PRTG](#orion-and-prtg-documented-export-preview)),
`nms_import_poll_proposals` and `nms_import_poll_target` (see
[Zabbix polling proposals](#zabbix-polling-proposals)),
`nms_import_alert_target` and `nms_import_alert_apply` (see
[Disabled port-down alerts](#disabled-port-down-alerts)), and
`nms_import_inventory_sync` (see
[Reading an RMM site](#reading-an-rmm-site))
([`nms_import_tools.go`](../internal/ai/mcp/nms_import_tools.go)).

## What apply writes

The destination schema reserves a set of source-keyed groups per
tenant, routing context and source, and a membership table. A membership can
reference only a device with exact applied import provenance in that same scope.
A group name or member address cannot select a routing context or a canonical
device. The [entity registry](entity-registry.md) is the home for how those
entities, contexts and provenance records behave after the write.

## Zabbix polling proposals

A Zabbix export carries host groups, host memberships and [SNMP](glossary.md#snmp) (Simple Network Management Protocol) poll items. This
section describes the parser and review rules. A Zabbix host export uploaded as
an export preview (see the status table above) reaches them.

- A Zabbix host group and each host membership are separate review choices keyed
  by the exact group UUID (universally unique identifier) and host key. A missing or ambiguous source group
  creates no membership. Group names and addresses never select an existing
  destination.
- Poll items and triggers keep their documented host key as a bounded parent
  reference for a later same-source provenance mapping. A host key, address or
  label never selects a destination device alone.
- Item transport and status reduce to fixed unmapped reason codes, and the raw
  values are not returned. A missing status defaults to enabled, and an explicit
  unknown status stays unmapped.
- An enabled SNMP item's delay is eligible for a reviewed host cadence only when
  it is a literal 15 seconds to 24 hours and the item has a stable identity. The
  row then carries the `poll_proposal` code. Conflicting or unsupported delays
  among one host's enabled SNMP items mark its rows `poll_cadence_conflict` and
  leave them unmapped. Other transports and disabled items cannot nominate a
  cadence ([`snapshot.go`](../internal/nmsimport/snapshot.go) lines 453 and
  590; [`poll_proposal.go`](../internal/nmsimport/poll_proposal.go) line 81).
- Host exports may omit an item UUID. A nonempty, bounded item key then yields
  an opaque 32-digit ID derived through the crypto door from the host key and
  item key. The item key itself is never returned or logged.
  An invalid explicit UUID fails closed instead of using the fallback.
- A reviewed create or update may store an eligible item as a tenant, context and
  source-keyed polling proposal, only after its host has an exact same-source
  applied device binding. The dry run shows current and proposed seconds. A
  changed interval needs an explicit update against the current proposal
  fingerprint and revision, and reimporting an identical item leaves the
  revision unchanged.

A proposal is inert. It becomes a poll only when an operator exports and applies
a device-agent configuration with a separate device credential reference. The
NMS API credential is never copied.

**List applied proposals.** `GET /v1/nms-imports/poll-proposals?context_id=UUID&source_id=UUID&limit=50`
returns at most 100 items per page (the default is 50), and the optional
`cursor` is the last returned 32-digit item ID
([`poll_list.go`](../internal/nmsimport/poll_list.go) line 43,
[`nmsimport_poll.go`](../internal/control/nmsimport_poll.go) line 30). Each item
shows the source host key, item ID, cadence, reviewed plan, revision and apply
time, with no device credential or agent assignment. The read is live, so a
later export rechecks the revision. The CLI form is
`probectl nms-import poll-proposals --query context_id=UUID --query source_id=UUID`,
the read-only MCP tool is `nms_import_poll_proposals`, and Admin can select an
item from the list.

**Preview a target.** `POST /v1/nms-imports/poll-target-preview` takes the
routing context, source UUID, reviewed item ID, an exact agent ID and an exact
configured target address. It needs `nms.import.read` and `entities.read`, and
it returns only an applied proposal whose host maps to the same tenant's
canonical device, a current operator-assigned `device_target` anchor and an
active agent identity. The answer carries the current plan ID, revision and
seconds with no credential. A source [IP](glossary.md#ip) (Internet Protocol) address cannot select the target. The read-only
MCP tool `nms_import_poll_target` and the Admin preview apply the same check.

**Export an agent configuration.** With the current plan ID and revision, run:

```text
probectl nms-import config-export --context-id UUID --source-id UUID \
  --item-id ITEM_UUID --agent-id AGENT --target-address ADDRESS \
  --expected-plan-id UUID --expected-revision N --transport snmpv3 \
  --credential-name-file NAME_FILE --out NEW_CONFIG
```

The name file must be a real 0600 file that contains only a device-agent
credential name, such as `edge-ro`. Keep the community or SNMPv3 passphrases in
the agent's separate credential source. `snmpv2c` needs an explicit choice, and
`--port N` sets a confirmed nondefault SNMP [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) port (the default is 161).

The command refuses a changed proposal or binding, checks the generated
`probectl.io/device-agent/v1` YAML (a text configuration format) with the shipped parser, and creates a new
0600 file without overwriting an existing one
([`nms_import_export.go`](../internal/cli/nms_import_export.go) lines 52-57 and
133). It does not install or reload the agent configuration. You review the
file, add the agent's normal bus and evidence settings where needed, and install
it on the matching tenant-bound agent. Until the running agent emits a poll
receipt at the reviewed cadence, the file is a proposal and not an active poll.

## Disabled port-down alerts

Imported alert expressions and delivery targets stay unmapped. One LibreNMS case
can still become a native alert, and it is always disabled.

A disabled LibreNMS rule with one positive device selector and an exact
supported port-status condition retains that source device ID for a later
mapping. It is still an unmapped row and creates no alert. Global, inverted,
custom-query and changed expressions retain no candidate selector.

**Preview.** `POST /v1/nms-imports/alert-target-preview` takes the routing
context UUID, the LibreNMS source UUID, the reviewed rule ID, an exact agent ID
and an exact configured target address. It needs `nms.import.read` and
`entities.read`. It returns the finite `port_down` candidate only when the
disabled rule was reviewed as unmapped in an applied plan, its source device has
same-source applied canonical provenance, and the current tenant-bound agent
identity and the operator-owned `device_target` assignment anchor that device.
The response holds only source and canonical IDs, the plan hash, a safe name and
severity, the fixed rule kind and `enabled:false`. It holds no source SQL (Structured Query Language),
delivery operations or credentials. A source IP, display name or another
tenant's identical agent or target string never selects a destination. The CLI
form is `probectl nms-import alert-target-preview`.

**Apply.** Submit the exact `context_id`, `source_id`, `rule_external_id`,
`agent_id`, `target_address`, `plan_id`, `snapshot_hash` and `entity_id` from the
preview to `POST /v1/nms-imports/alert-target-apply`, or run
`probectl nms-import alert-target-apply --body-file ...`. The write needs
`nms.import.write`, `entities.read` and `alert.write`.

Inside, the control plane re-reads the fixed rules endpoint of a configured
source and checks every normalized page against the sealed receipts before the
tenant transaction. The transaction locks and rechecks the source, the applied
provenance, the current sender identity and the operator-owned target. It
creates one disabled native rule with no notification channel, matching
`probectl_device_if_oper_status == 0` for the exact `agent_id` and `device`
labels. It never imports source SQL, delivery operations or a credential.
Repeating an unchanged source rule returns the same native alert ID and leaves
its enabled state alone
([`alert_apply.go`](../internal/nmsimport/alert_apply.go) lines 95-155).

Turning the alert on or adding a channel is a separate, human-authorized alert
operation. The MCP tools `nms_import_alert_target` and `nms_import_alert_apply`
share the same context, permission, receipt and disabled-write checks, and
neither can activate an alert or add a channel.

## Orion and PRTG documented-export preview

Orion and PRTG are captured from saved JSON pages. This path needs no
server-side vendor credential and makes no outbound request. It is labelled
**preview** until a live Windows trial proves the source responses and inventory
completeness. Orion pages are SWIS query responses: a `results` array
([`orion.go`](../internal/nmsimport/orion.go) line 15). PRTG uses the JSON arrays of its
[experimental device, group and probe lists](https://www.paessler.com/support/prtg/api/v2/oas/prtg.api.yaml).

1. Start a plan with `POST /v1/nms-imports/export-plans`, or
   `probectl nms-import export-start`, with `{context_id, source_kind, instance_ref}`.
   `source_kind` is `orion` or `prtg`.
2. For each saved page, send the raw JSON body to
   `POST /v1/nms-imports/{id}/export-pages` with the query parameters
   `context_id`, `resource`, `page_number` and `first_row`. Page numbers start at
   zero, and `first_row` is the total normalized rows in all earlier pages.
3. Finish with `POST /v1/nms-imports/{id}/export-seal` and
   `{context_id, expected_pages, expected_rows}`.

| Source | `resource` values | Page limit |
| --- | --- | --- |
| Orion | `nodes`, `groups`, `rules` | no object cap in `orion.go`; each page still falls under the 10,000-row page budget ([`capture.go`](../internal/nmsimport/capture.go) lines 65-67) |
| PRTG | `devices`, `groups`, `probes` | 3,000 objects per page ([`prtg.go`](../internal/nmsimport/prtg.go) line 56) |

Do not read a partial Orion or PRTG export as proof that a source object was
removed. Removal candidates come only from a live capture
([`member_removal_capture.go`](../internal/nmsimport/member_removal_capture.go)
lines 68-99). PRTG's experimental lists page by `offset` and `limit`, at most
3,000 objects a page. A saved-page preview holds only the pages you submit, and
a complete one also needs the probes list. Submit every page yourself, or use
the [live PRTG read](#run-a-prtg-live-import), which follows the offsets itself
and reads every page twice. Each node names its parent in a `parent` object,
whose `id` the importer keeps; an older export's flat `parentid` is read too,
and a node whose two parent IDs disagree is refused
([`prtg.go`](../internal/nmsimport/prtg.go) lines 70-76).

The page receipt supports exact retries but refuses changed or out-of-order
content. The sealed snapshot is inert: inspect its redacted rows and unmapped
reasons, then use the same explicit review and dry-run flow as a live plan. A
seal verifies only the submitted pages and totals, not unseen vendor inventory.

The CLI commands are `export-start`, `export-page` and `export-seal`. Pass each
page with `--body-file` (a real 0600 JSON file, or stdin), because the source
body can contain fields the importer discards and the CLI refuses it in command
arguments:

```text
probectl nms-import export-page PLAN_ID --query context_id=CONTEXT_ID --query resource=devices --query page_number=0 --query first_row=0 --body-file prtg-devices-0.json
```

Admin offers the same start, saved-file page and seal controls. MCP clients with
`nms.import.write` can use `nms_import_export_start`, `nms_import_export_page`
and `nms_import_export_seal`. The page tool accepts a JSON object or array and
returns only a normalized page hash. All four surfaces use the same stored
tenant and context plan and the same review path.

The preview keeps source IDs, safe labels, addresses, PRTG parent IDs and
bounded Orion poll intervals for review. It discards source-only credentials,
dynamic predicates and alert delivery settings. Site and ancestry, polling and
alert translation stay unmapped until an operator can bind exact destinations.
The preview itself creates no agent, entity, poll or alert rule.

## DDoS protected-network inventory

Use an export the customer authorized for this migration. Review the file
locally and upload a scrubbed copy. The authenticated operators who own the plan
supply the source family, source instance and routing context.

| Source family | Plan `resource` | Upload body |
| --- | --- | --- |
| `sightline` | `managed_objects` | JSON with `csv` and `column_mapping` |
| `defenseflow` | `protected_objects` | JSON with `configuration_zip_base64`, `member`, `format`, `field_mapping` and optional `records_path` |

([`sightline_export.go`](../internal/nmsimport/sightline_export.go) lines
157-162, [`defenseflow_export.go`](../internal/nmsimport/defenseflow_export.go)
lines 28-34.)

**Sightline.** Supply the CSV (comma-separated values) text with its original header row. The mapping has
three keys: `external_id`, `label` and `prefix`. Set each to the exact header in
the customer's file.

**DefenseFlow.** Inspect the configuration ZIP (compressed archive) on your workstation and supply
the exact path of one regular member. Map the same three keys to exact CSV
headers or JSON field names. For JSON, `records_path` is a list of property names
leading to an array of objects, and you omit it when the array is at the root.

The importer accepts up to 10,000 rows, a 16 MiB file or archive and a 16 MiB
decompressed member, and it reads the chosen ZIP member in memory
([`capture.go`](../internal/nmsimport/capture.go) line 67,
[`sightline_export.go`](../internal/nmsimport/sightline_export.go) line 53,
[`defenseflow_export.go`](../internal/nmsimport/defenseflow_export.go) line 24).

To import:

1. Start a plan with `probectl nms-import export-start --body-file <start.json>`
   and pass its ID to `probectl nms-import export-page`.
2. Give the selected `resource`, `page_number=0` and `first_row=0` as query
   parameters. Keep the upload body in a permission-restricted local file and use
   `--body-file`, so its content stays out of shell history. Admin accepts the
   same files and exact field mapping.
3. Seal with one expected page and the returned `row_count`.
4. Review the normalized prefixes and their source-mapping digests in the sealed
   rows. MCP readers can page those approved fields and the dry-run comparison
   through the existing tools.

A create adds a canonical network prefix. An update needs an explicit canonical
entity ID in the same routing context, the same network prefix and the same
reviewed entity revision. Review the frozen destination diff and apply the plan
explicitly. The saved-source workflow never fetches from or changes an upstream
system. Only the ID, label and network of each selected row are kept. The file
preview covers no mitigation policies, credentials or attack history.

The operator supplies the mapping for each file. Verifying a vendor version's
format needs a customer-authorized sample of that version. Vendor references
(external pages, not checked against this repository):
[NETSCOUT managed objects](https://www.netscout.com/sites/default/files/2020-09/SECJTF_003_EN-2001%20-%20Arbor%20Sightline%20-%20How%20It%20Works.pdf)
and
[Radware DefenseFlow configuration backup](https://support.radware.com/app/answers/answer_view/a_id/1056138/~/backup-options-for-defenseflow-configuration-in-defenseflow-and-cybercontroller).

## Reading an RMM site

An [RMM](glossary.md#rmm) (remote monitoring and management) tool is the
software an [MSP](glossary.md#msp) (managed service provider) uses to run jobs on customer machines. `source_kind` set to
`rmm` on `POST /v1/nms-imports/live-plans` does not start one of these captures. It
calls the inventory sync that the MSP edition attaches, which reads one RMM
site's device list and publishes a sealed plan with no review choices
([`nmsimportapi.go`](../internal/control/nmsimportapi.go) lines 161-162 and
185-216, [`discovery.go`](../internal/nmsimport/discovery.go)). When the edition
does not attach the sync, the call returns `404`. The sync has a 12-second
limit. The `nms_import_inventory_sync` MCP tool runs the same sync.

The RMM site mappings, vendors (NinjaOne and Datto RMM), limits and failure
modes belong to
[Deploy sensors from an RMM tool](ops/rmm-deployment.md#read-a-sites-devices-for-review).
The sync is attached only when the MSP edition is licensed and
`PROBECTL_RMM_INVENTORY_CONFIG` is set, which names a deployment secret
reference ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go) lines 271-285;
[Configuration](configuration.md) is the key's home, and
[the RMM page](ops/rmm-deployment.md#configure-the-site-mappings) explains the
mapping). Once the plan exists, review and apply it with the steps above.

## Limits at a glance

| Limit | Value |
| --- | --- |
| Rows or choices per request | 100 |
| Rows applied per call | 100 |
| Verification proof | 60 seconds, one chunk |
| Source fetch per `advance` or `verify` call | 10 seconds |
| Plan lifetime | 24 hours |
| PRTG objects per page | 3,000 |
| Orion rows per live query | 1,000 |
| Sightline or DefenseFlow import | 10,000 rows, 16 MiB file, 16 MiB member |
| Zabbix SNMP delay | 15 seconds to 24 hours, literal |
| Poll proposals per page | 50 default, 100 maximum |

## Failure modes

| You see | Meaning | What to do |
| --- | --- | --- |
| `503 live NMS import is not configured` | The deployment has no approved CIDRs or secret prefix. | Set the keys in [Configuration](configuration.md). |
| `400 source refused by deployment policy` | The origin or reference failed the policy checks above. | Fix the origin (HTTPS authority, approved address) or put the reference under the tenant namespace. |
| `404` on a source, plan or context | The object does not exist in this tenant and routing context. A foreign object answers the same way. | Check the `context_id` and the plan ID. |
| `409 source inventory changed or is invalid; capture remains inert` | The second pass differed from the first, or a page was invalid. | Start a new plan. |
| `409 reviewed source inventory changed; plan is stale` | The source changed after review. | Start a new plan and review again. |
| `503 configured import source is unavailable` | The request, TLS check, credential read or address check failed. The detail is hidden on purpose. | Check the origin, [CA](glossary.md#ca) (certificate authority) bundle, secret and approved CIDRs. |

([`nmsimportapi.go`](../internal/control/nmsimportapi.go) lines 100, 253-255, 301-305.)
