# Advanced data governance (Enterprise: `governance`)

> - **Kind:** Reference
> - **What it is:** The per-[tenant](glossary.md#tenant) data-governance policy: how probectl classifies a tenant's data by sensitivity, masks it before it leaves, records the tenant's remote-AI consent, and shows that policy together with the retention, residency and key settings that other parts of probectl own.
> - **Why it exists:** A privacy-strict organization must show that personal data, such as an [IP](glossary.md#ip) (Internet Protocol) address, does not leave a deployment unmasked and that a tenant, not its provider, decides whether telemetry may reach a remote AI model. One policy row and one view per tenant answer both questions.
> - **Use it when:** You set or audit a tenant's classification, redaction or remote-AI consent, you request a masked export, or you need to know who may write the policy row.
> - **Read before:** [Editions](editions.md), for which license feature unlocks the policy surface, and [Data retention](data-retention.md), for the retention and erasure rules this page only links.
> - **Read after:** [Remote AI egress](ai-egress.md), for what a remote model call sends and the other gates in front of it, and [Provider console](provider-console.md), for the operator screen that edits this policy.

## What governance controls

Think of a filing cabinet. Each folder has a sensitivity label, and the label,
not a clerk's judgment about each page, decides how the folder is handled when
it leaves the room. probectl labels every kind of value with a **class**, masks
the labelled values on the way out, and keeps the label rules per tenant.

Governance covers five concerns. Only the first two, and the consent record in
the last row, are built in this page's code. The others have their own owners.
The governance view only shows them next to each other.

| Concern | Owner in the code | Read about it |
| --- | --- | --- |
| Classification and redaction | [`internal/govern`](../internal/govern/govern.go) | this page |
| Retention and cross-store erasure | `internal/tenantlife` | [Data retention](data-retention.md) |
| Residency (a region pin) | siloed stores and the `residency` field on the tenant | [Isolation](isolation.md), [Multi-region](multi-region.md) |
| Per-tenant keys | `ee/tenantkeys` | [BYOK](byok.md) |
| Remote-AI egress consent | recorded in the governance row; enforced by the gate in `internal/ai` | [Remote AI egress](ai-egress.md) |

For which license tier unlocks each part, see [Editions](editions.md). This
page does not restate tiers.

The mechanism and the policy are two layers.

- **The mechanism** is the classification and masking code in `internal/govern`.
  It needs no license feature. A request for a masked export works on any
  deployment and uses the default policy: redact from `pii` upward with the
  `partial` strategy ([`export.go:113-119`](../internal/tenantlife/export.go)).
- **The policy** is a per-tenant row that overrides those defaults. The
  `governance` feature attaches it. Only when that feature is licensed does the
  [control plane](glossary.md#control-plane) call `govern.SetSource` with the policy store
  ([`ee_attach.go:232-234`](../cmd/probectl-control/ee_attach.go)). Without a
  source installed, every tenant gets the zero policy
  ([`govern.go:218-224`](../internal/govern/govern.go)), so a stored row is not
  consulted.

## How it works

A tenant's policy is one row in the [Postgres](glossary.md#postgres) table `tenant_governance`
([migration 0033](../migrations/0033_governance.sql)). Later migrations added
two columns, listed in the table.

| Column | Type and default | Meaning |
| --- | --- | --- |
| `tenant_id` | primary key, references `tenants` | the row's owner |
| `classifications` | JavaScript Object Notation (JSON) object, `{}` | category-to-class overrides |
| `redact_from` | text, empty | lowest class that is masked; empty means `pii` |
| `redact_export` | boolean, false | force every portability export to be masked |
| `ai_remote_egress` | boolean, false | the tenant's consent to remote-AI egress ([0037](../migrations/0037_governance_ai_egress.sql)) |
| `l7_capture_redaction` | text, empty | the [eBPF](glossary.md#ebpf) [L7](glossary.md#l4-and-l7) (layer 7) capture floor ([0128](../migrations/0128_governance_l7_capture_redaction.sql)) |
| `updated_at`, `updated_by` | timestamp, text | last writer |

`redact_from` accepts only the empty string or one of the five class names
([`0033:26`](../migrations/0033_governance.sql)).

### Who can read and write the row

The final state, after every migration, is this.

| Database role | Access to `tenant_governance` | Evidence |
| --- | --- | --- |
| `probectl_app` (the tenant request path) | `SELECT` only, confined to its own row by the `tenant_isolation` policy | [`0033:42`](../migrations/0033_governance.sql) grants `SELECT`, and the `tenant_isolation` policy is [`0033:34-37`](../migrations/0033_governance.sql); [`0111:43`](../migrations/0111_tenant_app_role_provider_write_fence.sql) revokes `INSERT`, `UPDATE` and `DELETE` |
| `probectl_provider` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on every tenant's row, through a `FOR ALL` policy | [`0033:39-43`](../migrations/0033_governance.sql); no later migration revokes it |

The database, not the handler, enforces the tenant boundary on this table: it
is set to `FORCE RLS` ([RLS](glossary.md#rls),
[`0033:32-33`](../migrations/0033_governance.sql)). [Isolation](isolation.md)
holds the mechanics.

Migration 0111 revoked the app role's write grant because migration 0007 gives
`probectl_app` write on every new table by default
([`0111:14-19`](../migrations/0111_tenant_app_role_provider_write_fence.sql)).
The control plane re-checks this at boot: `tenant_governance` is in
`appWriteFencedTables`, and `assertAppRoleWriteFence` refuses to start if the
app role holds any write privilege on it
([`posture.go:638-644`](../internal/tenancy/posture.go),
[`posture.go:655-690`](../internal/tenancy/posture.go)). The general
provider-role model is in
[Provider plane](provider-plane.md#the-database-role-holds-no-grant-on-telemetry).

The sibling `tenant_retention` table stays writable by the app role because a
tenant sets its own retention. `tenant_keys` uses the separately credentialed
`probectl_key_online` role; the request login has no raw key-table privilege
([`0276`](../migrations/0276_online_tenant_key_role.sql)).

### How a tenant edit reaches a row it cannot write

The tenant never writes the row as itself. The `PUT /v1/governance/policy`
handler calls `PolicyStore.SetTenantPolicy`, which runs one transaction
(`auditedWrite` in [`store.go`](../internal/govern/store.go)):

1. Open a maintenance transaction bound to the caller's tenant
   (`InTenantProviderMaintenance`).
2. Write the row as `probectl_provider`, with the tenant id taken from the
   authenticated principal, never the request body.
3. Switch to `probectl_app` with `SET LOCAL ROLE`, because only that role may
   append to the tenant's audit chain.
4. Append the receipt `governance.policy_set` to the tenant's
   [tamper-evident](audit.md) audit chain.

If the receipt append fails, the whole transaction rolls back, and so does the
policy change: the receipt error is returned from the transaction callback
(`auditedWrite` in [`store.go`](../internal/govern/store.go); the missing-receipt
error is `ErrAuditReceiptRequired`). Migration
0116 adds the permission `governance.write` for this route. It grants only
the right to ask. It gives the app role no write on the table
([`0116:11-17`](../migrations/0116_governance_write_permission.sql)).

### Silos and offboarding

`tenant_governance` is in the provider-owned table list, so it is never copied
into a tenant's silo schema, and the tenant erase engine deletes the row
through the provider role after the tenant-owned data is gone
([`tables.go:27-65`](../internal/tenancy/tables.go),
[`tables.go:74-86`](../internal/tenancy/tables.go)).

## Data classification

A **category** is a kind of value, such as an IP address or an email, not a
column. Each category has a **class**. The classes, from lowest to highest, are
`public`, `internal`, `confidential`, `pii` and `restricted`
([`govern.go:38-45`](../internal/govern/govern.go)). **PII** means personally
identifiable information: data that can point back to a person.

| Category | Default class | What it covers |
| --- | --- | --- |
| `ip_address` | `pii` | IPv4 and IPv6 addresses: source, destination, exporter, next hop, probe targets |
| `email` | `pii` | email addresses |
| `subject_id` | `pii` | user, account, session and external identifiers, display names |
| `free_text` | `pii` | log bodies, AI questions and answers, JSON payload text |
| `attribute_map` | `pii` | [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) resource, span and log attributes |
| `dns_name` | `pii` | [DNS](glossary.md#dns) (Domain Name System) query names and resource values |
| `url_path` | `pii` | [HTTP](glossary.md#http) (Hypertext Transfer Protocol) paths and route targets |
| `object_key` | `pii` | object-store keys for exports, support bundles and artifacts |
| `geo` | `pii` | city, region, country and coordinates |
| `mac_address` | `confidential` | device media access control (MAC) addresses |
| `workload_name` | `confidential` | source and destination workload and service names |
| `org_unit` | `confidential` | department, team and organization attributes |
| `hostname` | `internal` | device and exporter hostnames |
| `user_agent` | `internal` | [RUM](glossary.md#rum) (real-user monitoring) user agents |
| `asn` | `public` | autonomous-system numbers |
| `credential` | `restricted` | secrets, tokens, [API](glossary.md#api) keys, wrapped keys, [BYOK](glossary.md#byok) references |

The defaults come from `defaultClass` ([`govern.go:108-125`](../internal/govern/govern.go)).
The "what it covers" column comes from the category comments in
[`govern.go:88-105`](../internal/govern/govern.go) and the column-name rules in
`columnCategory` ([`redact.go:328-390`](../internal/govern/redact.go)). A
category the code does not know is `internal`
([`govern.go:162`](../internal/govern/govern.go)). The docs test
`TestGovernanceDocsListEveryCoreCategory` fails if this table misses a category
([`governance_test.go`](governance_test.go)).

IP addresses are `pii` on purpose. Under privacy law such as the EU's General
Data Protection Regulation (GDPR), an address can identify a household or a
person, so `ip_address` is masked whenever redaction is active.

An export decides a column's category by its **name**, not by its value. The
rules in `columnCategory` match substrings and suffixes, so they are
heuristic ([`redact.go:323-327`](../internal/govern/redact.go)). A column the
rules do not recognize falls through to a text scan that masks secrets, URLs
(including credential-bearing ones), emails, IP addresses and MAC addresses,
and it recurses into nested maps and arrays
([`redact.go:179-201`](../internal/govern/redact.go),
[`redact.go:419-420`](../internal/govern/redact.go),
[`redact.go:453-468`](../internal/govern/redact.go)).

A tenant policy may **re-classify** any category, for example `hostname` to
`pii` ([`govern.go:155-163`](../internal/govern/govern.go);
`TestPolicyClassificationAndStrategy` in
[`govern_test.go:63-88`](../internal/govern/govern_test.go) asserts it). Either
API route accepts any category name as a key and checks only the class value
([`governanceapi.go:130-139`](../internal/control/governanceapi.go),
[`ee/provider/governance.go:141-150`](../ee/provider/governance.go)).

## Redaction

When redaction is active, every category whose class is at or above the
policy's **redaction floor** (`redact_from`, default `pii`) is masked. Think
of the floor as a water line: everything at that sensitivity or above goes
under, and everything below stays readable
([`govern.go:165-187`](../internal/govern/govern.go)).

`StrategyFor` picks the mask for a category: below the floor, nothing; a
`restricted` category, always `drop`; otherwise the per-class strategy if one
is set, or `partial` ([`govern.go:175-187`](../internal/govern/govern.go)).

| Strategy | What it does | Example input `203.0.113.42` |
| --- | --- | --- |
| `partial` (default) | keeps a coarse, non-identifying part | `203.0.113.0/24` |
| `hash` | replaces the value with a keyed pseudonym: `hmac:` and 32 hex characters, under the tenant's own key | the same address always gives the same token in this tenant; another tenant's token for it is unrelated |
| `drop` | removes the value | an empty string on export and in `Redact`; the text `[redacted]` on the OpenTelemetry ingest path |
| `none` | leaves the value as is | `203.0.113.42` |

For OTLP ingest and remote OTLP export, a policy-source error applies a
temporary `drop` strategy to all known classes. This protects a tenant whose
stored policy is stricter than the built-in PII floor while the source is
unavailable; a missing policy row retains the normal default. The ingest and
export paths call the same `TelemetryPIIPolicy` function
([`redact.go`](../internal/govern/redact.go)).

`partial` depends on the category
([`redact.go:75-88`](../internal/govern/redact.go),
[`redact.go:91-134`](../internal/govern/redact.go),
[`redact.go:433-439`](../internal/govern/redact.go)):

| Category | `partial` result |
| --- | --- |
| IPv4 | the address with the last octet zeroed, plus `/24` |
| IPv6 | the address masked to its first 48 bits, plus `/48` |
| email | the first character of the local part, `***@`, and the domain, as `a***@example.com` |
| MAC | the first three octets (the organizationally unique identifier, or OUI: the vendor prefix) and `xx:xx:xx` |
| `free_text`, `attribute_map` | text-scanned; a value holding JSON is parsed and each value inside is masked |
| `url_path`, `object_key` | masked segment by segment: IDs, IP addresses and MAC addresses become `[redacted]`, emails are masked, credential pairs are masked |
| every other category | the first two characters, then up to six `*` |

The unit tests assert these examples
([`govern_test.go:18-61`](../internal/govern/govern_test.go)): `TestIPsAsPII`,
`TestRedactionStrategies`, `TestPolicyClassificationAndStrategy`,
`TestRedactRowAndJSONL` and `TestColumnCategory` all pass under
`go test ./internal/govern`.

Five more rules decide what you see.

- **A tenant or its provider chooses the strategy per class.** The policy's
  `strategies` field, as `{"pii": "hash"}`, sets `partial`, `hash` or `drop`
  for `public`, `internal`, `confidential` or `pii`, through
  `PUT /v1/governance/policy` or the provider's
  `PUT /provider/v1/tenants/{id}/governance` and the **How PII is masked**
  choice in the provider console. `restricted` is always dropped, and `none`
  is refused: to leave a class unmasked, raise `redact_from` above it
  ([`pseudonym.go`](../internal/govern/pseudonym.go) `ParseStrategies`). A
  provider edit that omits `strategies` keeps the tenant's; an empty object
  clears them. The tenant's audit receipt records the old and new strategies.
- **`hash` is a keyed pseudonym.** It is HMAC-SHA256, through the
  [`internal/crypto`](../internal/crypto/crypto.go) provider, under a random
  32-byte key that belongs to one tenant
  ([`pseudonym.go`](../internal/govern/pseudonym.go)). The policy write that
  first selects `hash` creates the key in the same transaction and seals it
  through `internal/tenantcrypto`, under the deployment envelope or, with BYOK,
  the tenant's own key; later edits keep it, so a value keeps its token across
  exports. A token shows only that two masked values were equal in one
  tenant's export: without the key nobody can test a guessed address, and the
  same address has unrelated tokens in two tenants. Addresses, MAC addresses
  and email addresses are written in one canonical form first, so
  `::ffff:203.0.113.42` and `203.0.113.42` share a token. The key goes when the
  tenant's row is deleted, and a destroyed BYOK key makes it unreadable; with
  no readable key, a hashed value is written as `[redacted]`, never as an
  unkeyed digest. The deployment envelope rewrap re-seals the keys
  ([Hardening](hardening.md)). A two-tenant test proves the tokens differ per
  tenant, survive an edit and a key rotation, and stay out of the other
  tenant's scope
  ([`governance_pseudonym_integration_test.go`](../internal/control/governance_pseudonym_integration_test.go)).
- **Credential shapes are masked in text, with one exception.** Secrets, URL
  passwords, payment-card numbers and numbers shaped like a US Social
  Security number are masked whatever the policy says on the ingest path, on
  an export column the name rules do not classify, and in free-text scanning
  ([`redact.go:166-202`](../internal/govern/redact.go)). The exception: on
  export, a column classified by name whose strategy resolves to `none`
  (below the floor) is returned untouched, with no secret scan
  ([`redact.go:413-418`](../internal/govern/redact.go)).
- **Ingest keeps a floor.** For untrusted OpenTelemetry data, the floor
  never rises above `pii`, and a built-in `pii` or `restricted` category stays
  masked even if a tenant override lowers it
  ([`redact.go:136-154`](../internal/govern/redact.go),
  [`redact.go:238-251`](../internal/govern/redact.go)).

A tenant can lower the class of `credential` with an override. The export path
then compares that class with the floor like any other category, so a
re-classified credential column is not dropped
([`redact.go:406-421`](../internal/govern/redact.go)). Treat an override on
`credential` as a deliberate loosening.

## Redacted export

The tenant portability export has a masked mode.

```sh
probectl lifecycle export --redact > acme-export.tar.gz
probectl lifecycle subject-export --subject user:ada@example.com --redact
```

The first command calls `GET /v1/lifecycle/export?redact=true`, and the second
calls `POST /v1/lifecycle/subjects/export` with `{"subject": ..., "redact": true}`
([`commands.go:440-488`](../internal/cli/commands.go),
[`lifecycleapi.go:86-122`](../internal/control/lifecycleapi.go)). They need a live Postgres and a
licensed control plane, so no archive is shown. The behaviour below comes from
the code.

What happens inside, for the tenant export
([`export.go:100-139`](../internal/tenantlife/export.go)):

1. Read the tenant's policy with `PolicyForStrict`, which returns store errors
   instead of hiding them.
2. If that read fails, apply the default policy and mask the export anyway.
   The export fails closed: it never ships unmasked during a store fault. A
   subject export returns an error in the same case
   ([`subject.go:588-591`](../internal/tenantlife/subject.go)).
3. Mask if the request asked for it or if the tenant's `redact_export` is true.
4. If masking is on and the tenant left `redact_from` empty, set its floor to
   `pii` while keeping tenant classification overrides and strategies.
5. Mask each row column by column, and write `"redacted": true` in the manifest.

A line that is not a JSON object is masked too. A JSON array or bare scalar is
masked value by value and stays valid JSON; a line that is not JSON at all is
scanned as free text ([`redact.go`](../internal/govern/redact.go), `redactNonObjectLine`). The column
`subject_keys`, a duplicate index of identity values, is nulled in a masked
export ([`redact.go:406-411`](../internal/govern/redact.go)).

`TestTenantAndSubjectExportsPreserveGovernanceOverrideWithDefaultThreshold`
([`subject_policy_test.go`](../internal/tenantlife/subject_policy_test.go))
proves a `restricted` IP classification drops the address in both exports even
when `redact_from` is empty, and the sibling tenant's row stays out.

Without the `governance` feature, the `?redact=true` toggle works with the
default policy, and a stored `redact_export` is not read.

Saved query, filter and [alert](glossary.md#alert) configuration is selected by person, not by
every identifier it mentions. A row belongs to a subject when its owner or
configuring-user column matches, or when its selection criteria or an
unknown or malformed value matches. A known UUID that points at a saved
filter or view, an immutable tag, a dependency context or a hierarchy scope is
structural, so it does not make unrelated configuration belong to that
person. A matching row stays whole in a subject export, which is masked when
masking is on. Erasure of the Postgres rows runs in one tenant transaction
that first locks the tenant's audit stream
([`subject.go:234-244`](../internal/tenantlife/subject.go),
[`subject.go:465-481`](../internal/tenantlife/subject.go),
[`subject.go:1232-1262`](../internal/tenantlife/subject.go)). The scope of
those rules beyond this paragraph is in the lifecycle code. [Data retention](data-retention.md) and the
[tenant offboarding runbook](runbooks/tenant-offboarding.md) describe them.

## The governance policy and composed view

Two API surfaces edit the same row. Both are unlocked only by the
`governance` feature. When it is not licensed, both return `404`: hidden, not
locked ([`governanceapi.go:47-64`](../internal/control/governanceapi.go);
[`ee/provider/governance.go:57-60`](../ee/provider/governance.go)).

### Provider surface

An operator of a managed service provider ([MSP](glossary.md#msp)) uses the
[provider plane](glossary.md#provider-plane) routes. The
[provider console](provider-console.md) shows the same data on its governance
card.

- `GET /provider/v1/tenants/{id}/governance` returns the **composed view**
  for any operator role ([`handler.go:214`](../ee/provider/handler.go)):
  the effective class of every category, `redact_from`, `redact_export`,
  `ai_remote_egress`, the tenant's `residency` and `isolation_model`, its flow
  retention in days (`retention_days`, flow only), `byok` (`managed`,
  `byok` or `none`), and `l7_capture_redaction`, the tenant's stated eBPF L7
  capture redaction (`length`, `metadata`, `headers` or `full`; `metadata` when
  the tenant stated none) ([`ee/provider/governance.go`](../ee/provider/governance.go)).
- `PUT /provider/v1/tenants/{id}/governance` needs the admin role
  ([`handler.go:215`](../ee/provider/handler.go)). It sets `classifications`,
  `redact_from` and `redact_export`. The `classifications` field is kept when
  omitted and cleared by an empty object. `redact_from` and `redact_export`
  reset to their defaults when omitted
  ([`ee/provider/governance.go:137-165`](../ee/provider/governance.go)).
  It returns `{"ok": true}`.

An operator cannot change the tenant's consent. A request whose
`ai_remote_egress` differs from the stored value returns `403` with code
`forbidden_tenant_consent`
([`ee/provider/governance.go:154-158`](../ee/provider/governance.go),
[`handler.go:898-901`](../ee/provider/handler.go)). The check runs against the
row locked inside the write transaction, so a tenant's concurrent withdrawal
survives. The write is refused with `license_read_only` once the license is
read-only ([`governance.go:119-121`](../ee/provider/governance.go),
[`handler.go:919-920`](../ee/provider/handler.go)). A successful change is
appended to the separate provider audit stream as `provider.governance_set`,
inside the same transaction as the write
([`service.go:252-262`](../ee/provider/service.go)). That stream is
[tamper-evident](audit.md). If the audit sink cannot join the transaction,
the write returns `govern.ErrAuditReceiptRequired`
([`service.go:257-260`](../ee/provider/service.go)).

### Tenant self-service management

A tenant administrator manages its own policy from the core tenant
[API](glossary.md#api), so granting consent never needs an operator or raw SQL (Structured Query Language).

- `GET /v1/governance/policy` needs permission `governance.read`. It returns
  `ai_remote_egress`, `redact_export`, `redact_from` (the effective value, `pii`
  when unset) and `classifications` (the effective class of every category)
  ([`governanceapi.go:66-106`](../internal/control/governanceapi.go),
  [`v1.go:200`](../internal/control/v1.go)).
- `PUT /v1/governance/policy` needs `governance.write`. It sets
  `classifications`, `redact_from`, `redact_export` and `ai_remote_egress`,
  and returns the same view. An invalid `redact_from` or class returns `422`
  ([`governanceapi.go:127-137`](../internal/control/governanceapi.go),
  [`errors.go:45-46`](../internal/control/errors.go);
  [`governanceapi.go:108-173`](../internal/control/governanceapi.go),
  [`v1.go:201`](../internal/control/v1.go)).

The command line has matching subcommands: `probectl governance policy` and
`probectl governance set-policy --body '<json>'`
([`surfaces.go:398-403`](../internal/cli/surfaces.go)).

The tenant `PUT` **replaces the whole policy**. Any field you omit goes to
its zero value: `classifications` is cleared, `redact_from` is empty (the
`pii` default), `redact_export` is false and `ai_remote_egress` is false
([`governanceapi.go:117-139`](../internal/control/governanceapi.go)). Read the
policy first and send every field back. The provider `PUT` keeps omitted
`classifications`, so the two routes treat that field differently.

Permissions: migration 0033 seeds `governance.read` and migration 0116 seeds
`governance.write` for the `admin` role of the default tenant
([`0033:47-56`](../migrations/0033_governance.sql),
[`0116:25-34`](../migrations/0116_governance_write_permission.sql)). When a tenant is published,
`EnsureSystemRoles` gives `admin` every catalog permission except the
separation-of-duty keys, such as `ir.investigate`, and `viewer` and
`editor` every `.read` permission except a short exclusion list, which does not
name `governance.read`
([`rbac.go:468-477`](../internal/store/rbac.go),
[`rbac.go:495-503`](../internal/store/rbac.go)). So `admin` holds both
governance permissions, and `viewer` and `editor` hold `governance.read`.

Audit: a `GET` is recorded as a sensitive read, and a `PUT` appends
`governance.policy_set` to the tenant chain, with the old and new
`ai_remote_egress` (`ai_remote_egress`, `prior_ai_remote_egress`,
`prior_policy_existed`) and the new `redact_export` and effective `redact_from`
only
([`audit_policy.go:494-495`](../internal/control/audit_policy.go),
[`governanceapi.go:152-159`](../internal/control/governanceapi.go)).

**Read-only license.** The `PUT` goes through `GatePolicyWrites`. Past the
license grace period the policy stays readable, but an edit returns
`403 license_read_only` before it reaches the store
([`ee_attach.go:244`](../cmd/probectl-control/ee_attach.go),
[`writegate.go:23-57`](../internal/govern/writegate.go),
[`governanceapi.go:164-168`](../internal/control/governanceapi.go)). One edit
always goes through: withdrawing consent (`ai_remote_egress` from true to
false) with every other field unchanged ([`writegate.go:59-80`](../internal/govern/writegate.go)).
Refusing it would keep telemetry flowing to a remote model the tenant no
longer consents to. `closesOnly` compares effective values: `redact_export`, the effective
redaction floor, and each category's effective class and strategy. A
withdrawal that omits a stored value equal to the default therefore still
passes. Only a real effective change, such as dropping a stored override or a
non-default floor, is refused. The test
`TestGatePolicyWritesDegradesClosedOnAReadOnlyLicense` covers each case
([`writegate_test.go:39`](../internal/govern/writegate_test.go)).

### One running example

The tenant `acme` wants hostnames masked like personal data, every export
masked, and remote-AI consent off.

```sh
probectl governance policy
probectl governance set-policy --body '{"classifications":{"hostname":"pii"},"redact_from":"pii","redact_export":true,"ai_remote_egress":false}'
probectl lifecycle export > acme-export.tar.gz
```

The first command shows the effective policy. The second replaces it, and
writes `governance.policy_set` to `acme`'s audit chain in the same transaction.
The third now returns a masked archive without `--redact`, because
`redact_export` is true, and its manifest says `"redacted": true`. These
commands need a licensed control plane and a live database, so no output is
pasted here. [`governance_tenant_integration_test.go`](../internal/control/governance_tenant_integration_test.go)
and [`governance_realstack_integration_test.go`](../internal/tenantlife/governance_realstack_integration_test.go)
exercise the paths against a real stack.

## Remote-AI egress consent

`ai_remote_egress` is the tenant's opt-in to send telemetry summaries to a
**remote** AI model. It defaults to false. The AI egress gate reads the column
under the tenant's own scope; no row, no database, or a read error all mean
denied, and the gate fails closed
([`ai.go:174-196`](../internal/control/ai.go)). The gate reads the table
directly, so it applies whether or not the `governance` feature is licensed.
Every edition can set it, through `PUT /v1/ai/consent` or the console
([Remote AI egress](ai-egress.md#turning-it-on)); this policy writes the same
column. What a remote call sends, and the other gates in front of it, are in
[Remote AI egress](ai-egress.md).

## L7 capture redaction floor

The column `l7_capture_redaction` holds the loosest eBPF L7 capture mode a
tenant's agents may use. A core route, `PUT /v1/ebpf/l7-capture-policy`, is its
only writer. Neither governance surface above writes it, so an operator cannot
loosen a tenant's capture redaction from the provider side
(`upsertL7CaptureRedactionTx` in [`store.go`](../internal/govern/store.go),
[`0128:12-15`](../migrations/0128_governance_l7_capture_redaction.sql)).
[eBPF L7 capture](ebpf-l7-capture.md) describes the modes.

## Retention, erasure, residency and keys

The governance view shows these settings. It does not enforce them. Each has
one home.

- **Retention and erasure:** [Data retention](data-retention.md) holds the
  per-plane retention, the data-class matrix, the backup caveat and the
  subject-lifecycle rules. The code-owned inventory is
  `internal/govern.DataInventory()` ([`inventory.go`](../internal/govern/inventory.go)).
  The procedure is the [tenant offboarding runbook](runbooks/tenant-offboarding.md).
- **Residency:** [Isolation](isolation.md) and [Multi-region](multi-region.md).
- **Keys:** [BYOK](byok.md) covers [bring-your-own-key](glossary.md#byok)
  and rotation, including [hold your own key](byok.md#hold-your-own-key-hyok), where
  the key stays in the customer's KMS.

## Limits and failure modes

| Situation | What happens | Evidence |
| --- | --- | --- |
| Masking is not anonymization | `partial` keeps a network prefix and `hash` is unsalted, so a masked value can still link records. Use erasure when a value must go. | [`redact.go:91-105`](../internal/govern/redact.go), [`redact.go:70-73`](../internal/govern/redact.go) |
| Policy store unreadable during an export | A tenant export masks at the default floor; a subject export returns an error | [`export.go:107-115`](../internal/tenantlife/export.go), [`subject.go:588-591`](../internal/tenantlife/subject.go) |
| Policy store unreadable during telemetry ingest or provider viewing | Telemetry uses a restrictive redaction fallback; the provider governance view returns an error | [`redact.go:141-153`](../internal/govern/redact.go), [`governance.go:62-65`](../ee/provider/governance.go) |
| Tenant `PUT` omits a field | The field resets; omitting `ai_remote_egress` withdraws consent | [`governanceapi.go:117-126`](../internal/control/governanceapi.go) |
| Operator sets `ai_remote_egress` | `403 forbidden_tenant_consent` | [`handler.go:898-901`](../ee/provider/handler.go) |
| License is read-only | Edits return `403 license_read_only`, except a bare consent withdrawal | [`writegate.go:46-57`](../internal/govern/writegate.go) |
| Feature not licensed | Both routes return `404`, and the stored policy is not applied to exports | [`governanceapi.go:59-64`](../internal/control/governanceapi.go), [`ee_attach.go:231-245`](../cmd/probectl-control/ee_attach.go) |
| App role regains a write grant | The control plane refuses to start | [`posture.go:686-690`](../internal/tenancy/posture.go) |
| Export column classified by name resolves to `none` | The value is returned untouched, with no secret scan | [`redact.go:413-418`](../internal/govern/redact.go) |
| Export line that is not a JSON object | Passes through unmasked, including valid JSON arrays and scalars | [`redact.go:507-511`](../internal/govern/redact.go) |
| Backups | A governed deletion clears live stores; backups expire on the operator's schedule | [Data retention](data-retention.md) |
