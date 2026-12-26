# Tenant-defined tags

> - **Kind:** Concept
> - **What it is:** The tenant-owned metadata layer. A tag is a key you define, such as `customer` or `circuit`, plus values that probectl attaches to devices, interfaces, prefixes, flow exporters, agents and tests.
> - **Why it exists:** Telemetry names things by address, port and ID. Operators think in customers, sites, roles and contracts. Tags carry that meaning, so you can group and filter flows, pick [alerts](glossary.md#alert) and read root-cause evidence without rewriting any stored telemetry.
> - **Use it when:** You define tag keys, write rules or manual assignments, import a role or site from NetBox, grant someone access to tags, or need the limits and refusal behaviour.
> - **Read before:** [Canonical entity registry](entity-registry.md) — the owned devices, interfaces, prefixes and [routing contexts](glossary.md#routing-context) that tags attach to.
> - **Read after:** [Explorer](explorer.md) — group and filter native flow queries by `tag.<key>`.

Tags are tenant-owned data. A [tenant](glossary.md#tenant) defines the keys and
the values, and nothing a sender supplies can choose or widen that ownership.
You can put tags on a test where the tests are listed ([Tag a test](#tag-a-test)), and set any other in the Admin page, through the REST [API](glossary.md#api) (application programming interface), with
the `probectl tags` command, or through native [MCP](glossary.md#mcp) (Model Context Protocol) tools.

## Tag a test

In **Targets & Tests**, open the menu of a test, choose **Tags**, and enter a tag and its
value, such as `service` and `shop`. Nothing has to be prepared: a key that is new is
defined, and a tenant without any network gets a first one, `Main / default`. The tags show
under the test's name. Click one, or type `service:shop` into **Find**, to see the tests that
share it. An [alert](glossary.md#alert) rule can then pick its tests by the tag: in
**Alerts**, open the menu of a rule and choose **Only for tests with a tag**.

The command line and the API do the same in one call. It replaces the tags that people gave
the test, so name all that it should keep:

```sh
probectl tags test-set <test-id> --body '{"tags":{"service":"shop","tier":"1"}}'
```

Three things to know ([`test_tags.go`](../internal/control/test_tags.go)):

- **A tag is kept for a test within one network** (a [routing context](glossary.md#routing-context)).
  When the tenant has several, the console asks once which one the test is in, and the API
  wants `context_id`.
- **Rights.** Tagging needs `tags.write`. Putting a test into a network for the first time
  also needs `test.write`, because it changes the test. A pipeline that makes tests and tags them needs no right over agents.
- **A test keeps its tags when its target changes**, whoever changes it: the console, the
  API, the command line or [Terraform](glossary.md#terraform). Until v0.7.16 a change through the API lost them.

## How it works

Three kinds of record make up the tag system. All three live in
[Postgres](glossary.md#postgres) next to the rest of the tenant's state.

| Record | What it holds | Table |
| --- | --- | --- |
| Definition | One tag key, for example `customer`. | `tenant_tag_definitions` |
| Rule | A match that gives a value to every subject it matches, inside one [routing context](glossary.md#routing-context). | `tenant_tag_rules` |
| Assignment | One value on one named subject, inside one routing context. `source` is `manual` or `netbox`. | `tenant_tag_assignments` |

A fourth table, `tenant_tag_revisions`, holds one counter per tenant. Every
insert, update or delete on a definition, rule or assignment (and on the
exporter, agent and test routing-context bindings that shape results) bumps the
counter once per statement, in the same transaction as the change
([`0156_tenant_tags.sql`](../migrations/0156_tenant_tags.sql),
[`0161_tag_bulk_revision.sql`](../migrations/0161_tag_bulk_revision.sql)). A read that
resolves tags reports that counter as `tag_revision`, so you can tell which
version of the metadata produced a result.

Writes take turns. A definition write first creates the tenant's revision row if
it is missing, then runs `SELECT ... FOR UPDATE` on it, so two writers in one
tenant serialize on that row, and the audit event commits in the same
transaction ([`tag_definitions.go`](../internal/store/tag_definitions.go) lines
60–70).

A subject is one of six kinds: `device`, `interface`, `prefix`, `exporter`,
`agent` or `test`. The database checks that the subject belongs to the same
tenant and the same routing context as the tag, with composite foreign keys:
`(tenant_id, context_id, entity_id, entity_kind)` for a device, interface or
prefix, `(tenant_id, agent_id, context_id)` for an agent,
`(tenant_id, test_id, context_id)` for a test, and
`(tenant_id, context_id, exporter_agent_id, exporter_source_kind, exporter_source_ref)`
for an exporter
([`0156_tenant_tags.sql`](../migrations/0156_tenant_tags.sql) lines 106–114). A flow exporter is
named by its registered agent ID plus its owned source reference
(`exporter_agent_id` and `exporter_source_ref`), never by the agent ID a packet
claims.

### Resolution and precedence

The [control plane](glossary.md#control-plane) joins tags to telemetry when you query, not when the
telemetry arrives. Changing a rule changes the answer to a new query over
retained history. It does not rewrite any stored flow row or total.

For one subject and one tag key, the resolver picks one value in this order
([`snapshot.go`](../internal/tags/snapshot.go),
[`resolver.go`](../internal/tags/resolver.go)):

1. A manual assignment.
2. A rule. Among rules, the one with the longer [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) prefix
   wins, then the higher `priority` (−1000 to 1000), then the lower rule ID.
3. A reviewed NetBox import.

Rules match one of three ways: a canonical CIDR plus an address side
(`src`, `dst`, `exporter`, `interface`, `device`, `agent`, `test` or `prefix`),
an RE2 regular expression (the Go regexp syntax) over the subject's name, or one exact
[SNMP](glossary.md#snmp) (Simple Network Management Protocol) field (`sys_name`, `sys_descr`, `if_name` or
`if_descr`). A rule matches only when the resolver holds that fact for the
subject. A value that is missing, expired or ambiguous produces no tag, never a
guess.

## Who may do what

Tag access uses two permissions of its own, defined in
[`0157_tag_permissions.sql`](../migrations/0157_tag_permissions.sql):

| Permission | Allows |
| --- | --- |
| `tags.read` | Read definitions, rules, assignments and effective values with their source. |
| `tags.write` | Create, change and remove definitions, rules and assignments. |

The route table checks the permission first
([`tag_definitions.go`](../internal/control/tag_definitions.go) `tagRoutes`). Each
handler on a routing-context path then takes the tenant from the principal,
loads that context's attributes inside the tenant, and calls `authorize` again
with the permission and those attributes
([`tag_rules.go`](../internal/control/tag_rules.go) `authorizeTagContext`).
`authorize` refuses with a tenant-boundary error, a missing-permission error or
an attribute-policy denial ([`abac.go`](../internal/control/abac.go) lines
271–293). Each
store call then runs in the caller's tenant transaction, where
forced row-level security ([RLS](glossary.md#rls)) on `tenant_id` is the outer boundary and a
write fence trigger refuses a write unless the tenant row exists, has status
`active` or `suspended` and has no `audit_write_fenced_at` (the error text is
"tenant writes are fenced for lifecycle erasure")
([`0156_tenant_tags.sql`](../migrations/0156_tenant_tags.sql),
[`0086_tenant_postgres_write_fence.sql`](../migrations/0086_tenant_postgres_write_fence.sql)
lines 14–47).

Reading effective tags for a subject also needs the grant that reads the
subject's source. A `tags.read` grant alone does not turn the endpoint into a
bypass for that source
([`tag_resolution.go`](../internal/control/tag_resolution.go)
`tagSubjectReadPermission`):

| Subject | Extra read grant |
| --- | --- |
| Device, interface | `metrics.read` |
| Prefix | `entities.read` |
| Agent | `agent.read` |
| Test | `test.read` |
| Exporter | `flow.read` |

### Which roles hold the permissions

`store.Roles.EnsureSystemRoles` seeds the `admin`, `editor` and `viewer` system
roles of a new tenant ([`rbac.go`](../internal/store/rbac.go) lines 451–492). It
does not name the tag keys. It selects from the whole `permissions` catalog:

- `admin` receives every permission except `ir.investigate`, so it receives
  `tags.read` and `tags.write`.
- `viewer` receives every permission whose key ends in `.read`, except the
  operator-only reads `diagnostics.read`, `fairness.read` and
  `flow.agreements.read`. `tags.read` is not excluded, so `viewer` receives it.
- `editor` receives the same `.read` set plus `test.write`, `alert.write` and
  `incident.write`. So `editor` receives `tags.read` and does **not** receive
  `tags.write`.

The seeding works on tag keys only because migration 0157 first inserts them
into the `permissions` catalog. That migration also grants `tags.read` to the
`admin`, `editor` and `viewer` system roles, and `tags.write` to `admin`, of
tenants that already exist, have status `active` or `suspended` and have no
`audit_write_fenced_at` ([`0157_tag_permissions.sql`](../migrations/0157_tag_permissions.sql)). Its comment says it
gives no operator or [provider plane](glossary.md#provider-plane) read grant. No later migration changes the tag
permissions. Migrations 0158, 0160 and 0162 replace value and rule checks (see
[Limits](#limits-and-what-a-violation-does)), 0161 replaces the revision trigger
function, and 0191 creates `flow_capacity_agreement_refs`, whose `tag_id` foreign key to
`tenant_tag_definitions` has `ON DELETE CASCADE`
([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql)
lines 31 and 46–47).

A custom role needs `tags.write` granted by hand. The
development-mode principal holds every key
([`auth.go`](../internal/control/auth.go) `allPermissionKeys`).

## Limits and what a violation does

| Input | Limit | On a violation |
| --- | --- | --- |
| Tag key | Matches `^[a-z][a-z0-9_]{0,63}$`: 1 to 64 characters, lower case letter first. The console says so beside the field. | `400`, with the rule in the message. |
| Tag key, reserved | Must not start with `probectl_` and must not equal a native flow field such as `tenant_id`, `bytes`, `exporter`, `src_prefix` or `in_if`. The full list is `reservedKeys` in [`resolver.go`](../internal/tags/resolver.go). | `400`. The database checks the same native names across [migration 0156](../migrations/0156_tenant_tags.sql) and [migration 0281](../migrations/0281_tag_native_key_storage_check.sql); 0281 also installs the added check on existing physical silos, and [migration 0309](../migrations/0309_reserved_tag_keys_renamed.sql) renames older tags that break it. |
| Tag key, duplicate | Unique per tenant. | `409` "tag key already exists in this tenant". |
| Number of keys, rules, assignments | No per-tenant quota. The code states that persisted cardinality is not an independent product quota, and a test builds 129 keys and 50,001 rules or assignments ([`cardinality_capacity_test.go`](../internal/tags/cardinality_capacity_test.go)). | Not applicable. The query memory budget bounds what one read returns. |
| Tag value | 1 to 24,000 Unicode code points and at most 96,000 UTF-8 bytes. No control characters. | `400`. The database repeats the check ([`0158_tag_value_characters.sql`](../migrations/0158_tag_value_characters.sql)). |
| SNMP rule value | 1 to 1,024 UTF-8 bytes. Only `sys_descr` may contain tab, carriage return and line feed. | `400`. |
| Name pattern | 1 to 256 bytes and valid RE2. | `400`. |
| CIDR | Must be written in canonical form, with no host bits set and no zone. | `400`. |
| Rule `priority` | −1000 to 1000. | `400`. |
| Rule or assignment write body | 384 KiB (`MaxValueInputBytes`). | Request refused by the body decoder. |
| Tag key write body | 8 KiB. | Request refused by the body decoder. |
| List page | `limit` 1 to 100, default 50. A page also stops before its encoded items pass 768 KiB, and a short page can still carry `next_cursor`. | `400` (for example "tag rule limit must be between 1 and 100"). |
| Test-tag lookup body | 2 MiB. | Request refused. |

**Tags made before their key became a native field.** Such a key makes the
tenant's whole tag vocabulary unreadable, so migration 0309 renames it on
upgrade: `src_k8s_pod` becomes `tag_src_k8s_pod`, or `tag_src_k8s_pod_2` when
that is taken. The tag keeps its ID, so its rules and assignments follow, and
the migration log names each tenant, tag, old key and new key. A saved flow view
that used the old key now means the native field: open it and choose the renamed
tag. The migration then validates the check that 0281 added for new writes only.
A tenant being erased is not renamed, and its table is validated on the next
upgrade after the erasure.

To see beforehand what will be renamed, run the read-only
[reserved-key preflight](../scripts/check_tag_native_keys.sql) with the migration
login against the writer database:
`psql -X -v ON_ERROR_STOP=1 -f scripts/check_tag_native_keys.sql`. Supply the
connection and verified [TLS](glossary.md#tls) settings through `PGHOST`,
`PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSSLMODE=verify-full` and
`PGSSLROOTCERT` from your
secret mechanism; keep credentials out of the command line. The preflight
checks pooled and physical-silo tables, reports the affected tenant, tag ID
and key, and exits unsuccessfully while any legacy collision remains. To choose
the name yourself, someone with `tags.write` can rename the tag with
`PUT /v1/tags/{id}` before the upgrade, or again after it.

A failed write rolls back, including its audit record. Rule and assignment
errors use the same mapping: an unknown tag, context or subject returns `404`
(the response does not say which part is foreign), a duplicate rule or
assignment returns `409`, and a malformed one returns `400`
([`tag_rules.go`](../internal/control/tag_rules.go) `tagRuleAPIError`,
[`tag_assignments.go`](../internal/control/tag_assignments.go)
`tagAssignmentAPIError`).

Reads that build a whole vocabulary or snapshot charge the existing flow query
memory budget. When the budget runs out the read fails closed: it refuses the whole result with a
resource error (`429` for the vocabulary list, `422` for effective tags). It
never returns a truncated list. Tune the budget with
`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`,
`PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` and `PROBECTL_FLOW_QUERY_TIMEOUT`,
which [Configuration](configuration.md) documents.

## A worked example

This example follows one tenant, `example`, that wants to group flow by
customer. It uses the reserved documentation values `192.0.2.0/24`. The
context and tag IDs are placeholders. You get real IDs from the create
responses.

The CLI reads a request body from `--body` or from a file with `--body-file`.
The file must have mode `0600`, or be `-` for standard input
([`probectl tags create -h`](#command-help) below).

1. Define the key. The body is `{"key":"customer"}`, and the call needs
   `tags.write`:

   ```text
   probectl tags create --body '{"key":"customer"}'
   ```

   The response is the new definition with its `id`. The control plane writes
   the row and the `tag.definition.created` audit event in one tenant
   transaction ([`tag_mutations.go`](../internal/control/tag_mutations.go)
   `mutateTagDefinition`).

2. Give every exporter in `192.0.2.0/24` the value `acme`, inside one routing
   context. Save this as `rule.json` with mode `0600`:

   ```json
   {
     "tag_id": "11111111-1111-4111-8111-111111111111",
     "target_kind": "exporter",
     "match_kind": "cidr",
     "address_side": "exporter",
     "cidr": "192.0.2.0/24",
     "value": "acme",
     "priority": 0
   }
   ```

   ```text
   probectl tags rules-create <context-id> --body-file rule.json
   ```

3. Pin one exception by hand. A manual assignment outranks the rule:

   ```json
   {
     "tag_id": "11111111-1111-4111-8111-111111111111",
     "target_kind": "exporter",
     "exporter_agent_id": "<registered-agent-id>",
     "exporter_source_ref": "<owned-source-ref>",
     "value": "globex"
   }
   ```

   ```text
   probectl tags assignments-create <context-id> --body-file assignment.json
   ```

4. Read the result for one subject:

   ```text
   probectl tags resolve <context-id> --query target_kind=test --query target_id=<test-id>
   ```

   The response carries, per tag, the effective key, value and source, plus the
   decimal-string `tag_revision` and the UTC `as_of` time
   ([`resolution.go`](../internal/tags/resolution.go)). It omits raw
   addresses, SNMP text and source lineage.

This page shows no sample output for steps 1 to 4. The commands need a running
control plane, and the repository holds no recorded fixture for their
responses. The handlers above and the [OpenAPI document](../internal/control/openapi.json)
define the response shapes.

## Tenant tags and routing contexts

### Definitions

`GET /v1/tags` lists the tenant's keys, `POST /v1/tags` creates one,
`PUT /v1/tags/{id}` renames one and `DELETE /v1/tags/{id}` removes one. Listing
needs `tags.read`. The other three need `tags.write`. The tenant always comes
from authentication ([`tag_definitions.go`](../internal/control/tag_definitions.go)).
The list returns every key that fits its configured query memory admission;
it returns `429` with no partial list when that budget is exhausted. There is
no separate 64-key tenant quota.

Deleting a key also deletes its rules and assignments, because both reference
the definition with `ON DELETE CASCADE`
([`0156_tenant_tags.sql`](../migrations/0156_tenant_tags.sql)). It also deletes
any flow capacity-agreement reference that names the key as a circuit tag, by the
same cascade in `0191_capacity_agreements.sql`. Renaming keeps the
key's ID. Saved flow views pin the tag ID, so a rename does not retarget them.

### Rules and assignments

Rules and assignments sit under a routing context in the path:

| Route | Permission |
| --- | --- |
| `GET /v1/entity-contexts/{context_id}/tag-rules` | `tags.read` |
| `POST /v1/entity-contexts/{context_id}/tag-rules` | `tags.write` |
| `PUT`, `DELETE /v1/entity-contexts/{context_id}/tag-rules/{id}` | `tags.write` |
| `GET /v1/entity-contexts/{context_id}/tag-assignments` | `tags.read` |
| `POST /v1/entity-contexts/{context_id}/tag-assignments` | `tags.write` |
| `PUT`, `DELETE /v1/entity-contexts/{context_id}/tag-assignments/{id}` | `tags.write` |
| `GET /v1/entity-contexts/{context_id}/resolved-tags` | `tags.read` plus the subject's read grant |
| `PUT /v1/tests/{id}/tags` | `tags.write`, and `test.write` for a test that is in no network yet |

([`tag_definitions.go`](../internal/control/tag_definitions.go) `tagRoutes`.)
After the route check, each call authorizes again against the routing context's
attributes. Manual assignment `PUT` and `DELETE` apply only to `source='manual'`
rows ([`tag_assignments.go`](../internal/store/tag_assignments.go)), so an
imported value cannot be changed through them.

`GET .../resolved-tags` takes `target_kind` and `target_id`, or
`exporter_agent_id` and `exporter_source_ref` for an exporter. It refuses
unknown parameters, repeated parameters and empty values with `400`, and it runs
under the flow query admission gate and the Explorer cost budget
([`tag_resolution.go`](../internal/control/tag_resolution.go)). When the subject's
current facts conflict, it returns `409` rather than a partial answer.

### Explicit prefix network metadata

A prefix subject can carry an explicit `network_prefix` on its canonical entity.
Set it with the field at creation, or with
`PUT /v1/entities/{id}/network-prefix`, whose body holds `context_id` and
`network_prefix`. An empty string clears it. The CLI form is
`probectl entities network-set <id>`. This route requires `agent.write`
(checked again against the routing context), not `tags.write`
([`v1.go`](../internal/control/v1.go),
[`entityapi_admin.go`](../internal/control/entityapi_admin.go)). The value is
operator metadata and does not claim a live routing observation. See
[prefix network metadata](entity-registry.md#explicit-prefix-network-metadata-preview).

### Tags in flow queries

An authorized flow query can group or filter by a tag field. The control plane
builds seven fields per key from the tenant's vocabulary
([`query_vocabulary.go`](../internal/flow/query_vocabulary.go)):

| Field | Extra grant beyond `ai.query`, `flow.read` and `tags.read` |
| --- | --- |
| `tag.<key>` | none (the exporter's value) |
| `tag.device.<key>` | `metrics.read` |
| `tag.agent.<key>` | `agent.read` |
| `tag.in_interface.<key>`, `tag.out_interface.<key>` | `metrics.read` |
| `tag.src_prefix.<key>`, `tag.dst_prefix.<key>` | `entities.read` |

`/v1/explorer/schema` and the native MCP schema list a tenant's tag keys only for
a caller who holds `tags.read`
([`explorer_flow_tags.go`](../internal/control/explorer_flow_tags.go)).

A flow whose exporter has no unique, current, operator-owned binding has an
empty tag value, which the interface shows as **Unmatched**
([`explorer_tags.go`](../internal/store/flowstore/explorer_tags.go)). The agent ID
a sender claims never selects a routing context. Raw traffic totals do not change.
A result carries the `tag_revision` of the one tag snapshot the query used, so
both periods of a comparison use the same snapshot. The prefix fields pick the
closest explicit canonical prefix that contains the packet address. See
[Explorer](explorer.md#native-flow-explorer-preview) for the query grammar, and
[Tags in query results](#tags-in-query-results) below for what a result keeps.

## Subject evidence

A rule can match only a fact the resolver currently holds for the subject. The
facts come from sender-bound evidence, and the resolver refuses to guess.

- **SNMP names.** The raw `sysName` that a new SNMP sender signs is kept apart
  from its normalized identity alias. Inside one complete poll, the raw value
  overrides the alias even when it is empty, and an alias that disagrees with the
  raw value after trimming is refused as ambiguous
  ([`tag_subject_facts.go`](../internal/store/tag_subject_facts.go) lines 266–310).
  Significant leading and trailing spaces are kept, so a rule value of
  `  observed-router  ` is an exact match
  ([`tag_subjects_integration_test.go`](../internal/store/tag_subjects_integration_test.go)
  line 177).
- **Admin `sys_descr` editor.** It takes a quoted JSON string, so you can enter
  exact `\r`, `\n` and `\t` characters
  ([`TenantTagRulesCard.tsx`](../web/src/routes/admin/TenantTagRulesCard.tsx)
  lines 388–398).
- **Empty polls.** A new empty poll clears the removed facts. An expired
  clearing poll does not bring older, still-live facts back
  ([`tag_subjects_integration_test.go`](../internal/store/tag_subjects_integration_test.go)
  line 424).
- **Agent addresses.** An agent CIDR rule uses the complete local-address set
  that the optional site-evidence worker attests. The newest site observation
  fences older sets, even after it is empty, failed, expired or revoked, and
  contradictory current sets in one epoch are refused
  ([`tag_agent_addresses.go`](../internal/store/tag_agent_addresses.go) lines
  19–31,
  [`tag_agent_addresses_integration_test.go`](../internal/store/tag_agent_addresses_integration_test.go)).
  No hostname or label supplies an address. The worker's listener setting is
  `PROBECTL_AGENT_EVIDENCE_CONTROL_ADDR`, documented in
  [Configuration](configuration.md).
- **Interface indices.** `tag.in_interface.<key>` and `tag.out_interface.<key>`
  need a current attested SNMP interface in the latest complete poll. A zero or
  missing index, or two current interfaces at the same index, gives
  **Unmatched** even when their values agree
  ([`tag_flow_interfaces.go`](../internal/store/tag_flow_interfaces.go) lines
  20–22 and 110–124,
  [`explorer_flow_interface_tags_integration_test.go`](../internal/control/explorer_flow_interface_tags_integration_test.go)
  line 39).

## Reviewed NetBox import

The reviewed NetBox import copies a `role` or `site` value from NetBox into a
tag assignment in two steps: a preview, then an explicit apply.

A provider-managed map from probectl tenant to NetBox tenant must exist first
(`PROBECTL_CMDB_NETBOX_TENANT_MAP`, in [Configuration](configuration.md)). A source
name or private [IP](glossary.md#ip) (Internet Protocol) address alone never proves tenancy. Source credentials and
[TLS](glossary.md#tls) (Transport Layer Security) settings follow the existing [CMDB](glossary.md#cmdb) (configuration management database) configuration. See
[canonical entity ownership](entity-registry.md).

### Fresh NetBox tag preview

`POST /v1/entity-contexts/{context_id}/tag-imports/netbox/preview` is a read. It
requires `tags.read`, `cmdb.read`, the subject's read grant and access to the
routing context. You choose a `tag_id`, a `field` (`role` or `site`) and either
`target_kind` plus an exact owned `target_id`, or an exporter's
`exporter_agent_id` and `exporter_source_ref`. Omitting `target_kind` keeps the
exporter form. The route is
[`handlePreviewNetBoxTag`](../internal/control/tag_import.go).

| Subject | Required read grant | Local correspondence |
| --- | --- | --- |
| Exporter | `flow.read` | Current unique registered address and agent/context binding |
| Device/interface | `metrics.read` | Complete current authenticated source IP facts |
| Prefix | `entities.read` | Explicit canonical `network_prefix`, covering the whole range |
| Agent | `agent.read` | Complete current sender-bound address snapshot; hostname is not IP evidence |
| Test | `test.read` | Owned configured IP or [DNS](glossary.md#dns) (Domain Name System) host, without DNS resolution |

For example, `probectl tags netbox-preview <context-id> --body-file preview.json`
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

`source_id` is optional. It is a positive decimal string: a NetBox prefix ID for
prefixes, otherwise an IP-address CI (configuration item) ID. The server builds
the endpoint and checks that the selected object still matches a current private
fact. Display labels, tenant hints from the caller and arbitrary lookup keys never
select a CI. The operation has a 15-second deadline and reads at most 4 MiB per
source response ([`tag_import_query.go`](../internal/control/tag_import_query.go),
[`lookup_budget.go`](../internal/cmdb/lookup_budget.go)). A cached enrichment value
never authorizes an import, and a source failure never falls back to the cache.

The response holds the checked source CI, field, value, provenance and the owned
target's revision as decimal strings. It writes no assignment.

What the preview accepts, by the code in
[`tag_source_records.go`](../internal/cmdb/tag_source_records.go) and
[`tag_subject_import.go`](../internal/cmdb/tag_subject_import.go):

- A prefix uses its own NetBox IPAM role and its exact canonical range. The
  lookup must return exactly one prefix for the mapped NetBox tenant. Overlapping
  ranges or [VRFs](glossary.md#vrf) (virtual routing and forwarding tables) that return more than one need `source_id` to pick one.
- `site` comes only from an ID-consistent `dcim.site` scope. A region, site group
  or location gives no site value. The code does not map VRF display names and
  does not substitute a first host.
- A test's configured DNS host can match an IP CI's `dns_name` or a tenant-owned
  device or VM name by string comparison. The preview makes no DNS query.
- When a subject has several addresses, they resolve automatically only if every
  mapped candidate names the same tenant, CI, name, field and value
  (`sameNetBoxTagOwner`). Different CIs need an exact `source_id`.
- Apply compares the complete candidate again, including the VRF and scope
  recorded in its `source_ref`.

The F58 entry in [`product-contract.json`](contract/product-contract.json) marks
this feature delivered and says the stock TLS NetBox integration and the served
Admin review are exercised. A customer's own NetBox still needs its own tenant
mapping and credentials.

### Apply

`POST .../tag-imports/netbox/apply` needs `tags.write`, `tags.read`, `cmdb.read`
and the subject's read grant
([`tag_import_apply.go`](../internal/control/tag_import_apply.go)). Send
`{"confirmed":true,"preview":<the unchanged preview response>}`. The server
re-checks the selected CI against current facts, compares the whole candidate,
rechecks the context grants after the source call, locks the tag revision and
resolves local authority again inside the audited tenant write. Remote source
requests never run inside the database transaction. If the correspondence is
lost, the source metadata changed or the revision moved, the server refuses
with `409` and you request a fresh preview. If the current owned facts are
unavailable it returns `404`. If NetBox has no unambiguous candidate it returns
`404`. If the source or its tenant binding is unavailable it returns `503`
([`tag_import_apply.go`](../internal/control/tag_import_apply.go),
[`tag_assignments.go`](../internal/control/tag_assignments.go)
`tagAssignmentAPIError`, [`tag_import.go`](../internal/control/tag_import.go)
`netBoxTagPreviewError`). Replaying an applied revision returns `409`, and a
fresh preview updates the same imported assignment instead of adding a second
one ([`tag_import_integration_test.go`](../internal/control/tag_import_integration_test.go)
line 274 onward).

A successful apply upserts one assignment with `source=netbox`, its checked
`source_ref` and `reviewed_at`, and records `tag.assignment.imported` in the same
transaction. The database requires that a `netbox` assignment carries both
`source_ref` and `reviewed_at`, and a `manual` one carries neither
([`0156_tenant_tags.sql`](../migrations/0156_tenant_tags.sql)). A manual value
keeps precedence. The preview is a review step, not a stored plan or a signed
token.

## Tags in query results

[Explorer](explorer.md) runs the flow queries that use tag fields. What a result
keeps about tags:

- The result keeps `tag_revision`, `tag_tenant_id` and the immutable `tag_ids`
  for each tag field. The MCP form shows the revision as a decimal string
  ([`explorer_plan.go`](../internal/store/flowstore/explorer_plan.go) lines
  102–112, [`native_flow.go`](../internal/ai/mcp/native_flow.go) lines 138–142 and
  284–288).
- Frozen pages keep those original identities after a rename or deletion of the
  key.
- The saved-result receipt binds the context decisions only for the subject
  kinds the plan selects (device, agent, interface, prefix). A change in a
  selected grant needs a fresh query
  ([`explorer_flow_tag_policy.go`](../internal/control/explorer_flow_tag_policy.go)
  lines 25–95).
- When `tags.read` or `flow.read` is withheld on a context, the value becomes
  **Unmatched**. Rows and totals stay.
- A rule edit does not change a frozen result page. Resuming the page keeps
  the original tag revision and runs no new query. Re-running a saved view uses
  the current rules, history included
  ([`explorer_flow_tags_integration_test.go`](../internal/control/explorer_flow_tags_integration_test.go)
  lines 322-332).
- `tag.<key>` does not inherit a device or agent assignment. Those use
  `tag.device.<key>` and `tag.agent.<key>`
  ([`query_vocabulary.go`](../internal/flow/query_vocabulary.go) lines 78–82).
- A prefix field picks the closest explicit canonical prefix that holds the
  address. Two current prefixes with the same network give an empty value even
  when their values agree. The code unmaps IPv4-mapped addresses and treats the
  source and destination sides as separate fields
  ([`tag_prefix_ranges.go`](../internal/store/flowstore/tag_prefix_ranges.go)
  lines 144 and 276–294).
- A cached snapshot carries an encrypted input receipt that records the data
  source, whether complete inputs were required, and the tag lookup and tag
  subjects used
  ([`snapshot_inputs.go`](../internal/store/flowstore/snapshot_inputs.go) lines
  23–37).

## Tag value and page budgets

Tag values admit 24,000 Unicode code points and 96,000 UTF-8 bytes. Manual and
rule writes, reviewed imports, query snapshots and flow predicates all use the
same bound. Write bodies for rules and assignments are bounded to 384 KiB so
that JSON-escaped supplementary characters fit. This does not change the global
[HTTP](glossary.md#http) (Hypertext Transfer Protocol) limit ([`value.go`](../internal/tags/value.go)).

Rule and assignment lists return at most the requested 100 rows and also stop
before the encoded items exceed 768 KiB
([`tag_page.go`](../internal/store/tag_page.go)). A shorter page can still carry
`next_cursor`, so follow it until it is absent. The page budget drops no stored
rows. An oversized operation refuses with the resource-budget error. It never
truncates a value or returns partial totals.

For the independent admission of complete reports, see
[dashboard reports](dashboard-reporting.md).

## Current tags on synthetic results

The latest-result detail in the web interface offers **Show the tags of these tests**
when you hold `tags.read` and `test.read` and the displayed results carry an
exact `probectl.test.id` attribute
([`TestResultTagContext.tsx`](../web/src/routes/TestResultTagContext.tsx)). A
match on target or type alone never supplies a tag identity. The view shows the
current revision and read time, and a failed refresh clears the earlier
disclosure. Probe values and stored labels do not change.

`POST /v1/tags/tests/resolve` returns the same read. The body is
`{"test_ids":["11111111-1111-4111-8111-111111111111"]}`. Tenant and routing
context come from authentication and owned state. The call checks `tags.read`
and `test.read`, both globally and against each test's routing context. An
unknown, unbound, foreign or denied ID is left out of the response without
distinction. One Postgres snapshot captures ownership, rules, assignments and
the `tag_revision` and `as_of`
([`tag_test_context.go`](../internal/control/tag_test_context.go)). The CLI form
is `probectl --json tags tests --body-file tests.json`, and the MCP tool is
`test_tag_context`.

The Ask page can run the same lookup for metrics that carry an exact `test_id`
and are cited by a resolved headline or finding in the displayed
[RCA](glossary.md#rca) (root-cause analysis) answer. The page keeps fetched tags in that detail only
and clears them when the answer, identity or grants change
([`RCATestTagContext.tsx`](../web/src/routes/RCATestTagContext.tsx)). The tags
are not added to the model input or to the downloaded answer.

## The Admin page

Each Admin card appears only when you hold its grants
([`web/src/routes/admin/`](../web/src/routes/admin/)):

| Card | Shown with | Write controls need |
| --- | --- | --- |
| Tenant tags | `tags.read` | `tags.write` |
| Tenant tag rules | `tags.read` | `tags.write` |
| Manual tag assignments | `tags.read` | `tags.write` |
| Effective subject tags | `tags.read` | none (read only) |
| NetBox tag preview | `tags.read` and `cmdb.read` | `tags.write` (Review NetBox import) |

Deleting a key asks you to confirm, and says it removes the key's rules and
assignments. Renaming shows the warning "Saved flow views using this key will need review after a rename."

## Reference

### Command help

Each `probectl tags` subcommand maps to one route. The output below is from
`probectl tags` and `probectl tags <subcommand> -h` at this commit:

```text
tags — tenant tag keys, context rules, assignments and NetBox preview

Subcommands:
  assignments-create <context_id> POST /v1/entity-contexts/{context_id}/tag-assignments
  assignments-delete <context_id> <id> DELETE /v1/entity-contexts/{context_id}/tag-assignments/{id}
  assignments-list <context_id> GET /v1/entity-contexts/{context_id}/tag-assignments
  assignments-update <context_id> <id> PUT /v1/entity-contexts/{context_id}/tag-assignments/{id}
  create             POST /v1/tags
  delete <id>        DELETE /v1/tags/{id}
  list               GET /v1/tags
  netbox-apply <context_id> POST /v1/entity-contexts/{context_id}/tag-imports/netbox/apply
  netbox-preview <context_id> POST /v1/entity-contexts/{context_id}/tag-imports/netbox/preview
  rename <id>        PUT /v1/tags/{id}
  resolve <context_id> GET /v1/entity-contexts/{context_id}/resolved-tags
  rules-create <context_id> POST /v1/entity-contexts/{context_id}/tag-rules
  rules-delete <context_id> <id> DELETE /v1/entity-contexts/{context_id}/tag-rules/{id}
  rules-list <context_id> GET /v1/entity-contexts/{context_id}/tag-rules
  rules-update <context_id> <id> PUT /v1/entity-contexts/{context_id}/tag-rules/{id}
  test-set <id>      PUT /v1/tests/{id}/tags
  tests              POST /v1/tags/tests/resolve

Flags: --query k=v (repeatable), --body JSON, global --json
```

```text
$ probectl tags create -h
usage: POST /v1/tags [--query k=v] [--body JSON | --body-file <0600-file|->]
create a tag key; --body with key

$ probectl tags rules-list -h
usage: GET /v1/entity-contexts/{context_id}/tag-rules [--query k=v] [--body JSON | --body-file <0600-file|->]
page one owned routing context's tag rules; optional --query limit= and cursor=

$ probectl tags resolve -h
usage: GET /v1/entity-contexts/{context_id}/resolved-tags [--query k=v] [--body JSON | --body-file <0600-file|->]
resolve current effective tags; --query target_kind= and target_id=, or an exact exporter_agent_id=/exporter_source_ref= pair

$ probectl tags netbox-apply -h
usage: POST /v1/entity-contexts/{context_id}/tag-imports/netbox/apply [--query k=v] [--body JSON | --body-file <0600-file|->]
apply a reviewed subject preview; --body with confirmed:true and the unchanged preview response
```

The other subcommands print the same `usage:` line for their route, followed by
one description line. Follow `next_cursor` to read complete rule and assignment
lists. The audit events are `tag.definition.created`, `.renamed` and `.deleted`;
`tag.rule.created`, `.updated` and `.deleted`; `tag.assignment.created`,
`.updated`, `.deleted` and `.imported`; and `entity.network_prefix.updated`
([`audit_policy.go`](../internal/control/audit_policy.go)).

### Native MCP tools

Every tag tool requires a caller with a user ID, so a principal without one is
refused ([`server.go`](../internal/ai/mcp/server.go) `RequiresUser`).
Each tool applies the tenant, the routing context and the source grants again.
A cursor or an imported preview is not a reusable grant.

| Tool | Permission | Extra permissions |
| --- | --- | --- |
| `tag_definition_list` | `tags.read` | none |
| `tag_rule_list` | `tags.read` | none |
| `tag_assignment_list` | `tags.read` | none |
| `tag_subject_resolve` | `tags.read` | the subject's read grant |
| `test_tag_context` | `tags.read` | `test.read` |
| `tag_netbox_preview` | `tags.read` | `cmdb.read` and the subject's read grant |
| `tag_definition_write` | `tags.write` | none |
| `tag_rule_write` | `tags.write` | none |
| `tag_assignment_write` | `tags.write` | none |
| `tag_netbox_apply` | `tags.write` | `tags.read`, `cmdb.read` |
| `alert_tag_filter_get` | `alert.read` | `tags.read`, `test.read`, `metrics.read` |
| `alert_tag_filter_set` | `alert.write` | `tags.read`, `test.read`, `metrics.read` |
| `alert_tag_filter_clear` | `alert.write` | none |

([`internal/ai/mcp/tag_*.go`](../internal/ai/mcp/) and [`alert_tag_filter.go`](../internal/ai/mcp/alert_tag_filter.go) lines 49–77.) See [MCP](mcp.md) for the
transport, consent and egress rules.
