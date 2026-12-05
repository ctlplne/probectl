# Tenant-defined tags

Use tags for tenant-owned customer, site, role, circuit and contract metadata.
Set tags in Admin, through the REST API, with the CLI, or with native MCP.
Current source and context grants protect Explorer, signed alert selection,
owned flow reports and cited-test RCA. Shipped two-tenant tests cover reviewed
stock TLS NetBox imports, traffic re-tagging, export and erasure. A local
NetBox service does not establish access to a customer's external account,
and an explicit prefix does not claim a physical route observation.

## Ownership and permissions

Tag definitions belong to the authenticated tenant. Rules and assignments also
belong to one routing context and an owned exporter, interface, prefix, device,
agent or test. An exporter uses its existing collector/exporter pair; the other
subjects use their current registered identity. An identifier supplied by the
caller does not establish ownership.

Every metadata query runs in the tenant-routed Postgres scope with storage-layer
isolation. Reads require `tags.read`, writes require `tags.write`, and resolving
subjects or importing metadata additionally requires their current source and
context permissions. Missing, foreign, revoked or unverifiable sources refuse
or remain undisclosed. Mutations and the tenant audit record commit together.

In **Admin**, use the tag definition, rule, assignment, resolution and NetBox
cards. Cards appear only with the corresponding grants. Tenant/context changes
clear scoped form state; a result from an older request cannot establish a new
context's authority. Deleting a tag is an explicit operator action.

## Rules, history and provenance

Rules match supported collected names, CIDRs and exact SNMP fields. A prefix's
explicit network and a sender-attested interface or agent address are distinct
facts; an arbitrary label is never an address or an identity alias. Unavailable
or ambiguous evidence does not produce a guessed association.

Manual and reviewed imported assignments retain their source. Effective
resolution returns the tag revision, evaluation time and winning source so the
operator can inspect the result. Metadata is joined at query time: changing a
rule changes a new query over retained history, without rewriting telemetry.
An already frozen result retains its recorded values, while every subsequent
read still checks current source/context/credential authority and retention.

Explorer exposes tags in its current tenant vocabulary as dimensions and
filters. Saved-source reports use that same current-authorized query path.
Test-backed alert metadata selection and cited-test RCA expose only currently
authorized owned metadata; tags are not instructions to remediate or to block
traffic. The original alert condition and human approval boundaries remain.

## Reviewed NetBox import

An operator first configures the existing provider-managed probectl-tenant to
NetBox-tenant mapping. A source name or private IP alone never proves tenancy.
Preview resolves the current owned destination before reading the configured
source, verifies the mapped NetBox tenant and shows the proposed role or site
value with source identity. Apply requires explicit confirmation of the
unchanged preview and repeats current destination/source checks. Changed,
missing, ambiguous or foreign source metadata refuses. Imported values retain
their provenance and cannot be silently overwritten as a manual assignment.

No automatic remote discovery, upstream reporting or new external account is
enabled by creating tags. See [canonical entity ownership](entity-registry.md)
and the existing CMDB configuration for source credentials and TLS.

## API, CLI and native MCP

`/v1/tags` manages definitions. Routing-context paths under
`/v1/entity-contexts/{context_id}/` provide `tag-rules`, `tag-assignments`,
`resolved-tags`, and the explicit NetBox preview/apply operations. Their full
request and response shapes are in the shipped OpenAPI specification.

The CLI uses the same authenticated operations:

```text
probectl tags list
probectl tags create --body-file definition.json
probectl tags rename <tag-id> --body-file definition.json
probectl tags delete <tag-id>
probectl tags rules-list <context-id> --query limit=200
probectl tags rules-create <context-id> --body-file rule.json
probectl tags rules-update <context-id> <rule-id> --body-file rule.json
probectl tags rules-delete <context-id> <rule-id>
probectl tags assignments-list <context-id> --query limit=200
probectl tags assignments-create <context-id> --body-file assignment.json
probectl tags assignments-update <context-id> <assignment-id> --body-file assignment.json
probectl tags assignments-delete <context-id> <assignment-id>
probectl tags resolve <context-id> --query target_kind=test --query target_id=<test-id>
probectl tags tests --body-file tests.json
probectl tags netbox-preview <context-id> --body-file preview.json
probectl tags netbox-apply <context-id> --body-file confirmed-preview.json
```

Follow returned continuation cursors for complete rule and assignment listings.
Native MCP exposes `tag_definition_list`, `tag_rule_list`,
`tag_assignment_list`, `tag_subject_resolve`, and the user-only
`tag_definition_write`, `tag_rule_write`, `tag_assignment_write`,
`test_tag_context`, `tag_netbox_preview` and `tag_netbox_apply` tools. They
retain current tenant/source grants. MCP transport consent and credential
ceilings still apply. A cursor or imported
preview is not a reusable authorization grant.

## Complete results and finite resource admission

Vocabulary and rule/assignment populations are admitted by the existing finite
query memory, response and operation profiles. Physical page sizes do not cap
retained history. An operation that cannot complete within its configured
budget refuses rather than returning an apparently complete truncated result.
Tune the documented `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`,
`PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` and `PROBECTL_FLOW_QUERY_TIMEOUT` for
the intended complete workload, retaining tenant fairness.

Values support up to 24,000 Unicode code points and 96,000 UTF-8 bytes, with
the corresponding escaped-input envelope. This describes the current value
representation; it is not a reason to reduce a required workload. See
[configuration](configuration.md) for positive operator resource settings and
[dashboard reports](dashboard-reporting.md) for independent complete-output
admission and stored-body verification.

## Tenant tags and routing contexts

A tenant may define up to 64 tag keys. `GET/POST /v1/tags` list and create
them; `PUT/DELETE /v1/tags/{id}` rename and remove them. Keys cannot shadow
native flow fields such as `tenant_id`, `bytes` or `exporter`. The tenant comes
from authentication. `tags.read` permits listing; `tags.write` is required for
every mutation. A tag change and its audit event commit in one tenant
transaction. Deleting a key also removes its assignments and rules.
Admin → Tenant tags lists stable IDs and keys for the authenticated tenant.
Readers with `tags.read` can inspect the list; only `tags.write` sees create,
rename and delete controls. Delete requires a confirmation that names the
rules and assignments removed. A rename warns that saved flow views using the
old field name will need review.

Rules and assignments name an operator-owned routing context in their path:
`/v1/entity-contexts/{context_id}/tag-rules` and
`/v1/entity-contexts/{context_id}/tag-assignments`. Each collection has
`GET` and `POST`; an item has `PUT` and `DELETE`. Reads page at most 100 rows
with a UUID cursor. Context ABAC runs after tenant authentication and before
forced-RLS storage. Rules can match a canonical CIDR and declared address
side, a bounded RE2 name pattern, or one of the collected SNMP fields
`sys_name`, `sys_descr`, `if_name`, `if_descr`. There is no independent tenant
count quota for definitions, rules or assignments. Writes serialize the tenant
revision and audit event. Complete snapshots, vocabulary listings and derived
fields charge the existing positive query memory profile; deadlines and fairness
admission still apply. An exhausted operation refuses the entire result rather
than truncating metadata. Increase `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES` and the
associated response/execution profiles for a larger complete workload. The same
flows are available through `probectl tags` commands.
SNMP equality values support the full retained field boundary: 1–1,024 UTF-8
bytes, with significant leading and trailing spaces. Only `sys_descr` admits
tab, carriage return and line feed. Admin's `sys_descr` editor accepts a quoted
JSON string (for example, `"Router\r\nOS\t1"`), so a browser cannot silently
normalize CRLF into LF. The API and CLI JSON bodies use the same escapes;
MCP rule projections preserve it subject to existing egress redaction. Other controls and oversized text are
refused. This input support does not make missing or expired source facts
eligible: a rule matches only when the subject resolver supplies that field.
New SNMP senders preserve raw `sysName` on the signed configured-target
observation separately from its normalized identity alias. Present empty
metadata clears the name; legacy absent metadata may use only a current alias
from the same complete poll. Raw text and an accompanying alias must agree
after identity normalization, or resolution refuses the conflicting facts.
Exact SNMP and name-pattern rules use the retained observational spaces.
Admin → Tenant tag rules selects one owned routing context, pages its rules,
and exposes the same CIDR, RE2 name pattern and collected SNMP field inputs.
Create, edit and confirmed delete require `tags.write`; readers with
`tags.read` see values and order without mutation controls. A rule change
updates fresh queries over retained history at the next tag revision.

Manual assignments refer to a canonical device/interface/prefix, a bound
agent or test, or an operator-owned flow exporter. Exporters are identified
by their registered agent and configured source reference, not by a packet's
claimed agent field. The database checks these references with tenant- and
context-qualified foreign keys. A raw-flow exporter address with multiple current
owners resolves to no tag; an explicit owned pair remains a distinct metadata reference. Manual values take precedence over rules; rules
take precedence over previously reviewed imported suggestions. Imported
assignments remain visible with provenance but cannot be changed through the
manual endpoints. Tag revisions alter current views of retained historical
flows; raw telemetry is never rewritten.
Admin → Manual tag assignments selects an owned routing context and pages
manual and imported values. Operators with `tags.write` can create, edit and
confirm deletion of manual values; imported values are read-only in this
screen. Enter the ID of an already-bound device, interface, prefix, agent or
test. For an exporter, enter its registered agent ID and owned source
reference. The server rejects any target outside the authenticated tenant
and selected context. Readers with `tags.read` see source and value without
mutation controls.

`GET /v1/entity-contexts/{context_id}/resolved-tags` reads current effective
values for one owned subject. Supply `target_kind` and `target_id`; exporters
instead supply `exporter_agent_id` and `exporter_source_ref`. Unknown or repeated
parameters, tenant selectors and caller-supplied facts are refused. The request
requires `tags.read` and the subject's read grant, both with current context ABAC:
`metrics.read` for a device/interface, `entities.read` for a prefix, `agent.read`,
`test.read`, or `flow.read` for an exporter. One FORCE-RLS repeatable-read
transaction binds ownership, tag state and source facts. Ambiguity, memory,
response and time limits fail without a partial result. The existing Explorer
cost policy and tenant query admission apply.

The response contains effective key/value/source, exact decimal-string
`tag_revision` and UTC `as_of`. Revision identifies tag metadata; source facts can
change independently, so the snapshot time is also necessary. Raw addresses,
SNMP, source lineage and encoded exporter identity are omitted. Current
sender/source authorization is required for observational facts. New empty
SNMP polls clear removed names/interfaces/addresses; an expired clearing poll
cannot revive older still-live facts. A later read uses current rules and facts.
Agent CIDR rules use complete local-address metadata attested by the existing
optional site-evidence worker. No hostname or label supplies an address. The
newest site observation fences older sets even after an empty clear, collection
failure, expiry or revocation; contradictory current sets fail closed. These
facts retain the existing evidence lease and current ordinary/evidence identity
and source/context checks. The response still omits raw addresses. Live
canonical-prefix producer and full release/four-store proof remain required;
this read does not by itself complete all flow, alert, report or RCA associations.

A prefix subject can instead have explicit operator `network_prefix` metadata
on its existing canonical entity. Create it with the field or set/clear it with
`PUT /v1/entities/{id}/network-prefix` and the owned `context_id` (an empty
string clears). Admin and `entities network-set` expose the same operation.
CIDR rules match only if they contain the entire explicit range; a misleading
label has no effect. The entity ID and manual assignments survive range edits.
This metadata does not establish a live routing observation. Flow-to-prefix
query associations use the explicit network and owned routing context as
described below. See [prefix network metadata](entity-registry.md#explicit-prefix-network-metadata-preview).

`probectl --json tags resolve CONTEXT --query target_kind=device --query
target_id=DEVICE` returns the same snapshot. Admin → Effective subject tags
resolves on explicit submit and clears results when the subject, context or
signed-in identity changes. Native MCP's user-only `tag_subject_resolve` uses
the same curated projection, subject grants, context checks and egress policy.
No read surface creates an assignment or changes an observed identity.

Flow queries also expose independent `tag.src_prefix.<key>` and
`tag.dst_prefix.<key>` text fields. Each selects the closest explicit canonical
prefix containing that packet address in the uniquely owned exporter's routing
context. A raw sender ID, BGP attribute or prefix label cannot choose that
context or supply a network. Prefix fields require `entities.read` in addition
to `ai.query`, `flow.read` and `tags.read`, with current context policy enforced.

The closest prefix supplies the whole tag set. An unannotated closest prefix
has an empty value; two current canonical IDs for the same closest network are
ambiguous even if their values agree. Neither case inherits a manual/imported
annotation from a broader prefix. A more specific valid child can supply its
own value, and a CIDR rule can cover a subject's entire explicit range. Invalid
addresses and unowned exporters stay unmatched. IPv4-mapped packet addresses
use IPv4 identity; source and destination remain separate. Traffic totals and
row multiplicity are preserved. Both complete raw and retained inputs support
these fields, nested filters, matrices, percentiles, saved identities and frozen
output, subject to the existing tenant query cost policy. This is an explicit
operator-metadata association, not a live prefix producer or routing observation.

An authorized flow query may group or filter by an exact `tag.<key>` text
field. `/v1/explorer/schema` and the native MCP schema include a tenant's tag
keys only for a caller with `tags.read`; querying a tag requires `ai.query`,
`flow.read` and `tags.read`. The returned `tag_revision` identifies the one
tenant tag-rule snapshot used for the query. Both comparison periods use that
same snapshot, and frozen result pages keep the materialized values. Results also retain `tag_tenant_id` and the immutable `tag_ids` for the normalized plan and declared coverage. Native MCP exposes the same IDs with an exact decimal-string revision. Frozen MCP pages and CSV headers use those original identities after a definition rename or deletion; they still require current tenant, owner, source and selected read permissions. Missing or inconsistent identity metadata requires a fresh query. A flow
whose exporter address has no unique, current operator-owned binding has an
empty tag value, shown as **Unmatched** in presentation. The sender's claimed
agent ID never selects a routing context. A later rule edit changes a fresh
query over retained history without changing the stored flow rows or totals.
Tag values also require current `tags.read` and `flow.read` permission on the
owned routing context. Withheld metadata uses the same **Unmatched** value;
selected flow rows and totals are retained. A private saved result binds the
effective context decisions and rechecks the current user before pages,
comparisons and CSV exports. If those decisions change, run a fresh query.
Rule edits alone preserve the saved result's original values and revision.
The receipt binds only subject kinds actually selected by the plan, including
saved predicates. An exporter-only query keeps its `ai.query`, `flow.read` and
`tags.read` minimum; unrelated device/agent grants do not invalidate it. A
selected related subject still requires its current source grant on every read.

Use `tag.device.<key>` for the exporter's operator-owned device anchor and
`tag.agent.<key>` for its registered collecting agent. These are independent
subject values: `tag.<key>` keeps its exporter meaning and does not inherit a
device or agent assignment. Device fields additionally require `metrics.read`;
agent fields require `agent.read`, both globally and on the current context.
Missing, retired or ambiguous owned subjects produce **Unmatched**, preserving
raw flow totals. The raw flow's claimed agent ID never selects these tags.
Rules and manual/import precedence apply within each subject kind. The same
key may be used in all three namespaces in one group, filter or matrix.

REST, CLI, Explorer's schema-driven builder, saved filters/views and native MCP
use these exact names. Saved views pin the immutable tag ID for each qualified
field, so a rename cannot silently retarget a saved query. Only requested
subject kinds load current private facts; all metadata uses the existing query
memory, execution and fairness limits. Current device/agent context grants are
included in saved-result authorization: a grant change requires a fresh query
before pages, comparisons or CSV. This authorization format upgrade also
requires a fresh query for older frozen tag results.

`tag.in_interface.<key>` and `tag.out_interface.<key>` select the input and
output interface index beneath the exporter's owned device. Both require
`metrics.read`. A current attested SNMP interface in the latest complete poll
must establish the index; an old entity, label or assignment alone cannot.
A newer poll that omits the interface withholds its metadata from fresh queries
over history. Zero/missing indices and multiple current canonical interfaces
at the same index are **Unmatched**, including when competing values agree.
The query retains traffic totals. Each side has its own key, so the same tag
can group input and output independently in filters, matrices and saved views.
Frozen input coverage retains both the exporter and the selected index columns;
old hourly summaries without those inputs cannot substitute for complete data. Tagged frozen results can use raw or positively verified complete retained
rollups. Their private version2 source receipt retains the actual source,
complete-input requirement and source-specific input expiry; it refuses unknown
or incomplete rollup coverage. Older private receipts require a fresh query.
These metadata associations do not imply traffic-prefix or test associations.

### Fresh NetBox tag preview

`POST /v1/entity-contexts/{context_id}/tag-imports/netbox/preview` is a preview
read requiring `tags.read`, `cmdb.read`, the subject's read grant and current
routing-context access. Choose `target_kind` and an exact owned `target_id` for
a device, interface, prefix, agent or test. Exporters use their registered
`exporter_agent_id` / `exporter_source_ref` pair; omitting `target_kind` retains
that input form. The exporter address must have exactly one current owner.
Display labels, caller tenant hints and arbitrary lookup keys never select a CI.

| Subject | Required read grant | Local correspondence |
| --- | --- | --- |
| Exporter | `flow.read` | Current unique registered address and agent/context binding |
| Device/interface | `metrics.read` | Complete current authenticated source IP facts |
| Prefix | `entities.read` | Explicit canonical `network_prefix`, covering the whole range |
| Agent | `agent.read` | Complete current sender-bound address snapshot; hostname is not IP evidence |
| Test | `test.read` | Owned configured IP or DNS host, without DNS resolution |

For example, `probectl tags netbox-preview CONTEXT --body-file preview.json`
can review an explicitly selected NetBox prefix:

```json
{
  "tag_id": "11111111-1111-4111-8111-111111111111",
  "target_kind": "prefix",
  "target_id": "22222222-2222-4222-8222-222222222222",
  "source_id": "101",
  "field": "role"
}
```

`source_id` is optional and is always a positive decimal string: a NetBox
prefix ID for prefixes, otherwise an IP-address CI ID. The server constructs
the endpoint and verifies the selected object still corresponds to a current
private fact. A test's configured DNS host can match an IP CI's `dns_name` or
an unambiguous tenant-owned device/VM name; no DNS query is made. Multiple
addresses auto-resolve only when every mapped candidate names the same
attested parent CI and field value. An unmapped address can be ignored;
ownership errors or different CIs require correction or exact source selection.

Prefixes use their own IPAM role and exact canonical range. Site is available
only from an ID-consistent `dcim.site` scope; a region, site group or location
is not guessed to be a site. Overlapping ranges or VRFs require `source_id`.
No VRF display-name mapping, first-host substitution or routing observation is
inferred. NetBox's own prefix model does not accept `/0`; local manual/rule tag
semantics are independent of that source restriction.

Configure the deployment's NetBox tenant map as described in
[configuration](configuration.md). Source and related device/VM reads freshly
attest that mapped tenant; a brief related-object name is insufficient.
Enrichment caches never authorize import. Missing bindings, outages, source
ambiguity and changed ownership refuse a candidate. Values support 24,000
Unicode code points (96,000 UTF-8 bytes), without control characters. Query
concurrency, execution, memory and response budgets apply; the operation also
has a 15-second deadline and a 4 MiB bound per source response.

The response contains the checked source CI, field, value, provenance and
owned target revision as decimal strings. Private address bags and address
hashes are omitted. The read writes no assignment or canonical identity.
The stock TLS NetBox integration and served Admin proof exercise this reviewed
operation with current tenant and source authority. A customer-managed NetBox
account still needs its own mapping and credentials.

In Admin, choose a routing context, tag and subject kind, then enter its exact
ID or registered exporter pair. Only kinds covered by the current read grants
are offered. An optional source object ID disambiguates inventory. Context
discovery requires `entities.read`; otherwise enter an authorized context ID.
Changing an input, context, tag, user, tenant or available subject grants clears
the review. A source failure never substitutes cached enrichment.

With `tags.write` as well, choose **Review NetBox import** and explicitly
confirm the exact value, provenance and tag revision. The server re-attests
the selected CI against current private facts and compares the complete
candidate, including selected field identity and prefix VRF/scope provenance.
After source I/O, it rechecks current context grants, locks the tag revision
and resolves local authority again in an audited tenant write snapshot.
Loss of the selected correspondence, changed source metadata or a changed
revision requires a fresh preview. Unrelated polls or additional unselected
addresses do not expire an unchanged selected relationship. Remote source
requests never run inside the database transaction.

A successful write upserts `source=netbox`, checked provenance and `reviewed_at`
with `tag.assignment.imported` in the same tenant transaction. Manual values
retain precedence. The preview is an operator review, not a stored plan or
signed authorization token, and cannot select a tenant.

The CLI equivalent is `probectl tags netbox-apply CONTEXT --body-file apply.json`.
Use `{"confirmed":true,"preview":PREVIEW_RESPONSE}` with the unchanged complete
preview. Apply requires the same subject read grant plus all three tag/CMDB
grants. Replaying an applied revision is refused; a fresh preview updates the
same imported annotation without duplication. Both operations use the current
source and tenant checks exercised by the stock TLS NetBox and served Admin proof.

### Tag value and page budgets

Tag values admit 24,000 Unicode code points, including supplementary characters,
with a 96,000-byte UTF-8 bound. Manual and rule writes, reviewed source imports,
query snapshots and flow predicates use the same value reach. Metadata write
bodies are bounded to 384 KiB so JSON-escaped supplementary characters fit;
this does not change the global HTTP or query grammar limits.

Rule and assignment lists return at most the requested 100 rows and also stop
before their encoded items exceed 768 KiB. A shorter page can still carry
`next_cursor`; follow it until absent. No stored rows are dropped or hidden by
that page budget. Admin can disclose the entire value without write permission;
its input counts Unicode points rather than confusing them with UTF-16 units.

Large metadata continues to consume Explorer's lookup, intermediate-group,
response and memory budgets. An oversized operation refuses with the existing
resource-budget error; it never truncates values or returns partial totals.
The schema exposes separate native predicate byte and tag value limits. The
append-only expansion migration and old-silo catch-up preserve tenant RLS,
compound subject FKs and current-rule revision semantics without rewriting data.

### Current tags on synthetic results

The latest-result detail offers **Show current test tags** when the caller has
`tags.read` and `test.read` and the displayed results carry exact
`probectl.test.id` attributes. Target/type matches on legacy results never
supply a tag identity. The view shows the current metadata revision and read
time; refreshing applies current rules, manual values and reviewed imported
suggestions to those earlier results. Probe values and stored labels are
unchanged. A failed refresh clears the earlier disclosure. Long values remain
fully available through the value disclosure control.

`POST /v1/tags/tests/resolve` exposes the same current tag read:

```json
{"test_ids":["11111111-1111-4111-8111-111111111111"]}
```

Only exact test references are accepted. Tenant and routing context come from
authentication and current owned state. Both read grants are checked globally
and against each captured routing context. Unknown, unbound, foreign and denied
IDs are omitted without distinction; matching a hostname or address grants no
access. One PostgreSQL RLS snapshot captures ownership, rules, assignments,
context attributes and one `tag_revision`/`as_of`. Repeated references return
one curated subject. The read does not verify a raw sender's test claim.

The CLI is `probectl --json tags tests --body-file tests.json`. The named native
MCP tool is `test_tag_context`, with the same `test_ids` body and the existing
user, consent and audit requirements. Responses carry exact decimal revision
strings and curated key/value/source entries; raw source facts and lineage
are omitted. Values retain the 24,000-character reach. The existing 2 MiB query
request envelope and configured operation, memory, response and fairness
budgets apply to the entire read. An overflow or source failure returns no
partial result. This remains preview pending the complete release-stack proof.

The Ask page also offers this explicit current lookup for metrics that carry an
exact `test_id` and are cited by a resolved headline or finding in the displayed
answer. The answer must belong to the active tenant. The page keeps fetched tags
in that detail only and clears them on a failed refresh or changed answer,
identity or grants. Current annotations are displayed separately from the
original evidence, citations and confidence; they are not added to the model
input or downloaded answer. API and CLI clients can perform the same second
read using the cited IDs; MCP clients use `test_tag_context`. This is the test
evidence context component, with other typed RCA selection and full source
composition still pending.
