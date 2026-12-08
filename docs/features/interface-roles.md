# Interface role configuration

> - **Kind:** Reference
> - **What it is:** The reference for interface roles: the six roles an owned router interface can have, the per-[routing context](../glossary.md#routing-context) policy and per-interface override that choose a role, the routes, commands and tools that read and write them, and the local file that supplies Internet exchange (IX) subnets.
> - **Why it exists:** A flow record names an interface by number. Peering and capacity views need to know what that interface is for: transit, an exchange port, a customer link. probectl decides that from evidence plus rules you write, and this page is the one place that lists every rule, limit and error of that decision.
> - **Use it when:** You set provider and customer AS numbers, write description rules, pin one interface to a role, call the role routes from a script, or load a PeeringDB IX prefix file.
> - **Read before:** [Entity registry](../entity-registry.md), for how a routing context and its sources are created, and [Flow](../flow.md), for the flow records the roles label.
> - **Read after:** [Flow routing and peering](../flow-routing-and-peering.md), which turns roles and IX membership into peering estimates, and [MCP](../mcp.md#interface-role-configuration), for the assistant tools.

## What an interface role is

A **role** is one of six labels on one router interface. The [API](../glossary.md#api) (application programming interface) values are
`transit`, `ix_peering`, `private_peering`, `customer`, `backbone` and `other`
([`interface_role_policy.go:18-25`](../../internal/entity/interface_role_policy.go)).
`other` is the answer when probectl has no usable evidence.

Roles belong to a [routing context](../glossary.md#routing-context) inside a
[tenant](../glossary.md#tenant). Two tenants never see each other's policy or
overrides ([Tenant scope](#tenant-scope-and-permissions)). Create the context
and bind its sources first: see
[Set up a routing context](../entity-registry.md#set-up-a-routing-context).

Three inputs decide a role, in this order. The first one that applies wins:

| Order | Input | Reason in the answer | Roles it can give |
| --- | --- | --- | --- |
| 1 | A manual **override** you set on the interface | `operator_override` | any of the six |
| 2 | The first **description rule** whose pattern matches the interface description that the router's [SNMP](../glossary.md#snmp) (Simple Network Management Protocol) poll reports | `description_rule` | any of the six |
| 3 | Automatic evidence: the interface address lies inside a current IX subnet, or a [BMP](../glossary.md#bmp) (the [BGP](../glossary.md#bgp) Monitoring Protocol) peer on that interface has an [ASN](../glossary.md#asn) (Autonomous System Number) you declared | `current_evidence` | `ix_peering`, `transit`, `customer` |

If automatic evidence points at two different roles, the answer stays
`other` with reason `conflicting_evidence`. If there is no evidence, the
answer is `other` with reason `insufficient_evidence`
([`interface_roles.go:157-240`](../../internal/control/interface_roles.go)).

Only an override or a description rule can give `private_peering` or
`backbone`. Automatic evidence never does.

An override survives everything: a withdrawn source, an expired observation or
a changed automatic result. A description rule needs a current SNMP
observation. If the source is withdrawn or stale, no rule can match
([`interface_role_evaluation.go:47-57`](../../internal/control/interface_role_evaluation.go)).
A role describes evidence. It never says a BGP session is up
([`interface_role_peer_inputs.go:17-23`](../../internal/store/interface_role_peer_inputs.go)).

## How the answer is built

`GET .../interfaces/{id}/role` runs these steps
([`interface_role_explanation_api.go:32-89`](../../internal/control/interface_role_explanation_api.go)):

1. **Check the caller.** The route needs `entities.read`. The handler also
   needs `metrics.read` and `events.read` for the routing context, held by the
   current tenant user and by the credential itself.
2. **Read the inputs once.** One [Postgres](../glossary.md#postgres) read snapshot loads the policy, the
   override, the interface's SNMP observation (description, addresses, the
   complete IP-MIB (Internet Protocol Management Information Base) interface-prefix table) and the BMP peers.
3. **Attach peers to the interface.** This step runs only when there is no
   override and the router has a complete prefix table. A prefix row counts for
   a peer when it is on-link, has a prefix length above 0 and contains the peer
   address. Several matching rows are fine when they map to the same interface.
   Rows that map to different interfaces are ambiguous, and a row whose
   interface binding is missing or stale makes the peer unavailable. An
   ambiguous or unavailable result makes the whole peer set unusable for this
   answer, so an unresolved peer cannot hide a contradictory ASN. A link-local
   or zoned peer address is never attached
   ([`interface_role_associations.go:134-155`](../../internal/control/interface_role_associations.go),
   [`interface_role_explanation.go:45-70`](../../internal/control/interface_role_explanation.go)).
4. **Match IX subnets.** The interface's addresses are compared with the
   loaded IX prefix snapshot ([Local IX prefix input](#local-ix-prefix-input)).
5. **Decide** with the table above.
6. **Read the inputs again.** If the grants, policy, override, any source or the
   IX snapshot changed, or any clock expired, the [control plane](../glossary.md#control-plane) returns 503
   and publishes nothing. You retry.

The response has `tenant_id`, `context_id`, `interface_id`, `role`, `reason`,
`sources`, `as_of`, `snmp_current` and `prefix_current`
([OpenAPI `InterfaceRoleExplanation`](../../internal/control/openapi.json)).
`sources` lists every reference that contributed. The shapes are:
`override/<override id>/<revision>` for an override;
`policy/<policy id>/<revision>/rule/<rule id>` for a description rule, plus the
SNMP source ID; `policy/<policy id>/<revision>` for a declared ASN, plus the
peer's and the SNMP source IDs; and, for IX evidence,
`peeringdb/ixpfx/<id>/ixlan/<lan>/snapshot/<digest>`. The SNMP, peer and
prefix-table source IDs are opaque strings from the collectors
([`interface_role_evaluation.go:114-121,163`](../../internal/control/interface_role_evaluation.go),
[`interface_roles.go:170`](../../internal/control/interface_roles.go),
[`peeringdb_prefixes.go:202`](../../internal/opendata/peeringdb_prefixes.go)).
A missing or ambiguous source association gives `other`. An owned override
still wins.

## The policy

One policy exists per routing context. It has three arrays
([`interface_role_policy.go:62-70`](../../internal/entity/interface_role_policy.go)):

| Field | Type | Meaning |
| --- | --- | --- |
| `provider_asns` | array of integers | An ASN here makes a BMP peer with that ASN count as `transit`. |
| `customer_asns` | array of integers | An ASN here makes a peer count as `customer`. |
| `description_rules` | array of objects | Ordered `{id, pattern, role}`. The first match wins. |

The writer validates the complete definition and refuses all of it on the first
error ([`interface_role_policy.go:99-155`](../../internal/entity/interface_role_policy.go)):

| Rule | Detail |
| --- | --- |
| ASN range | 1 through 4294967295, the whole positive 32-bit domain. `0` is refused. The OpenAPI schema states the same bounds. |
| Sets | `provider_asns` and `customer_asns` are sets. A repeat inside one array collapses to one entry. Both arrays are stored sorted. |
| No overlap | An ASN in both arrays is refused. |
| Pattern | Must be non-empty, valid UTF-8 (Unicode text encoding) and valid in Go's regular-expression syntax (Perl flavour, RE2 engine). |
| Role | Each rule's `role` must be one of the six values. |
| Rule IDs | Leave `id` empty for a new rule: the server mints a UUID. Keep the returned `id` when you edit a rule. An `id` the saved policy does not contain is refused ([`interface_role_configuration.go:151-169`](../../internal/store/interface_role_configuration.go)). |
| Order | Rule order is kept and is the match order. |

A pattern matches anywhere in the description unless you anchor it with `^` or
`$` ([`interface_role_evaluation.go:130-167`](../../internal/control/interface_role_evaluation.go)).
Matching is bounded: before a pattern is compiled, probectl counts the program
size that repeats would expand to, the capture state and the worst-case match
work against the operation budget. A pattern that does not fit, or a
cancelled request, returns an error and no partial classification
([`interface_role_evaluation.go:169-222`](../../internal/control/interface_role_evaluation.go)).

Saving an unchanged policy keeps its revision and writes nothing
([`interface_role_configuration.go:184-186`](../../internal/store/interface_role_configuration.go)).
To clear a policy, replace it with three empty arrays. Clearing does not remove
any override.

## The override

An override pins one interface to one role until you reset it. The interface
must be an owned canonical interface of that routing context. It does not need
a reporting source
([`interface_role_configuration.go:214-216`](../../internal/store/interface_role_configuration.go)).
Setting the role it already has changes nothing and keeps the revision
([`interface_role_configuration.go:268-270`](../../internal/store/interface_role_configuration.go)).

`GET .../role-override` on an interface with no override returns an empty `id`,
revision `"0"` and an empty `role`. That empty role means "no override", not a
guessed role
([OpenAPI `InterfaceRoleOverride`](../../internal/control/openapi.json)).

Reset deletes the override. The body must carry `confirmed:true`, or the
request fails with 400 before it reaches the database
([`interface_role_api.go:207-211`](../../internal/control/interface_role_api.go)).
A reset never makes missing evidence trustworthy.

## Stale-edit protection: `id` and `revision`

Every write carries `expected_id` and `expected_revision`, copied from the last
read. The control plane compares both with the saved row while it holds a lock
on the routing context
([`interface_role_configuration.go:63-66`](../../internal/store/interface_role_configuration.go)):

- A configuration that does not exist yet reads as `id:""`, `revision:"0"`.
  Send exactly that to create it.
- `revision` is a decimal string, not a JSON (JavaScript Object Notation) number, so a value past
  2^53 survives JavaScript clients
  ([`interface_role_policy.go:72-74`](../../internal/entity/interface_role_policy.go)).
- The `id` identifies one incarnation. If someone resets and recreates a
  configuration so its revision returns to 1, a stale editor still holds the
  old `id` and gets 409.
- A mismatch, a malformed revision, a reset of an override that does not exist,
  or a revision at the 64-bit ceiling returns **409**. Reload and review the
  current configuration before you edit again
  ([`interface_role_configuration.go:41-61`](../../internal/store/interface_role_configuration.go),
  [`interface_role_api.go:248-252`](../../internal/control/interface_role_api.go)).

## Tenant scope and permissions

| Operation | Route | Permission | OK status | Command |
| --- | --- | --- | --- | --- |
| Explain the current role | `GET /v1/entity-contexts/{context_id}/interfaces/{id}/role` | `entities.read`, plus `metrics.read` and `events.read` | 200 | `interface-roles explain CONTEXT INTERFACE` |
| Read the policy | `GET /v1/entity-contexts/{context_id}/interface-role-policy` | `entities.read` | 200 | `interface-roles policy CONTEXT` |
| Replace the policy | `PUT` the same path | `agent.write` | 200 | `interface-roles set-policy CONTEXT --body-file -` |
| Read the override | `GET /v1/entity-contexts/{context_id}/interfaces/{id}/role-override` | `entities.read` | 200 | `interface-roles override CONTEXT INTERFACE` |
| Set the override | `PUT` the same path | `agent.write` | 200 | `interface-roles set-override CONTEXT INTERFACE --body-file -` |
| Reset the override | `DELETE` the same path, with a JSON body | `agent.write` | 204, no body | `interface-roles reset-override CONTEXT INTERFACE --body-file -` |

Sources: routes and permissions
([`interface_role_api.go:42-51`](../../internal/control/interface_role_api.go),
registered at [`v1.go:284`](../../internal/control/v1.go), pinned by
`TestInterfaceRoleConfigurationRoutesRequireSeparateReadAndWriteGrants` in
[`interface_role_api_test.go`](../../internal/control/interface_role_api_test.go));
the extra explain permissions
([`interface_role_explanation_api.go:122`](../../internal/control/interface_role_explanation_api.go),
[`entityapi.go:294-304`](../../internal/control/entityapi.go));
the 204 on reset
([`interface_role_api.go:179-190`](../../internal/control/interface_role_api.go));
the commands
([`surfaces.go:114-121`](../../internal/cli/surfaces.go)).

Tenant scope has four layers:

1. **The caller picks no tenant.** The handler takes the tenant from the
   authenticated principal and puts it on the request before any query
   ([`interface_role_api.go:57-96`](../../internal/control/interface_role_api.go),
   [`v1.go:400-407`](../../internal/control/v1.go)). No body or path field
   names a tenant.
2. **The routing context is authorised first.** The handler resolves the
   context under the tenant and checks the permission against that context's
   attributes before any configuration SQL runs
   ([`tag_rules.go:48-66`](../../internal/control/tag_rules.go)).
3. **The database enforces it again.** Both tables carry `tenant_id`, a
   `tenant_isolation` policy, forced by [RLS](../glossary.md#rls) (row-level security). The override's foreign key
   covers `(tenant_id, context_id, interface_id, entity_kind)`, so an override
   can only point at an interface of this tenant and context
   ([`0175_interface_role_configuration.sql`](../../migrations/0175_interface_role_configuration.sql)).
   Physical silos get the same foreign keys
   ([`interface_role_plan.go:21-24`](../../ee/silo/interface_role_plan.go)).
4. **Provider operators have no side door.** This is read from the handlers,
   not pinned by a test: they use only the principal's `p.TenantID`
   ([`interface_role_api.go:57-96`](../../internal/control/interface_role_api.go)).

Every write also passes the context's resource policy and takes the silo table
lock in the same transaction
([`interface_role_api.go:83,151`](../../internal/control/interface_role_api.go)).

When the deployment requires multi-factor authentication ([MFA](../glossary.md#mfa))
(`PROBECTL_REQUIRE_MFA`, see [Configuration](../configuration.md)), a
single-factor session gets 403 on **every** one of these routes, reads
included ([`auth.go:657-659`](../../internal/control/auth.go),
[`interface_role_api.go:64-66`](../../internal/control/interface_role_api.go)).

A mutation and its tenant audit entry commit in one transaction
([`interface_role_api.go:165-174`, `:239-241`](../../internal/control/interface_role_api.go)).
The audit actions are `interface.role.policy.updated`,
`interface.role.override.updated` and `interface.role.override.reset`
([`audit_policy.go:227-230`](../../internal/control/audit_policy.go)). The
policy entry records the context, revision and the three counts, not the
patterns or ASNs. The override entry records the interface, revision and role.

## Errors

| Status | When |
| --- | --- |
| 400 | Invalid policy or role (the rules above), invalid JSON, a `PUT` policy body with no `definition`, or a reset without `confirmed:true`. |
| 401 | No authenticated tenant identity. |
| 403 | Missing permission, context policy denies it, MFA is required but absent, or the tenant is suspended. Explain also refuses with "current tenant user is required" when the credential has no user, and "current tenant is inactive" ([`interface_role_explanation_api.go:94-103`](../../internal/control/interface_role_explanation_api.go)). |
| 404 | The context or interface does not exist in this tenant. |
| 409 | Stale `expected_id` or `expected_revision`. |
| 413 | The request body is larger than the allowed size ([Limits](#limits)). |
| 415 | The `Content-Type` is `text/plain`, `application/x-www-form-urlencoded` or `multipart/form-data`. A missing or any other type is read as JSON. The guard stops a web page from driving a cookie-authenticated JSON write across sites, because an HTML form can send those three types without a browser preflight check ([`body.go:20-41`](../../internal/httpbody/body.go), [`v1.go:834-836`](../../internal/control/v1.go)). |
| 429 | The complete policy or response does not fit the operation budget, or the tenant's query concurrency or budget is used up. |
| 503 | The store is unavailable, the operation exceeded its time budget, or the explain inputs changed or expired while computing (retry). |

Mapping: [`interface_role_api.go:246-262`](../../internal/control/interface_role_api.go),
[`errors.go:32-58`](../../internal/control/errors.go),
[`v1.go:831-843`](../../internal/control/v1.go),
[`entityapi_admin.go:216-217`](../../internal/control/entityapi_admin.go). The
OpenAPI documents 413 and 415 only for the JSON body methods (`PUT` and
`DELETE`); a `GET` has no request body admission.

## Worked example

This example uses one routing context, `$CONTEXT`, and one interface,
`$INTERFACE`, both universally unique identifiers (UUIDs) you copy from **Admin → Canonical entity registry**
or `probectl entities list`. The provider is AS64496 and the customer is
AS64497 (both reserved for documentation, [RFC 5398](https://www.rfc-editor.org/rfc/rfc5398)).

Global flags such as `--tenant` and `--json` go before the command name, as
`probectl --help` shows and
[`interface_roles_test.go:46`](../../internal/cli/interface_roles_test.go)
uses. The control plane address and token come from `PROBECTL_API_URL` and
`PROBECTL_API_TOKEN`.

The command list is real. Run at this commit:

```text
$ probectl interface-roles help
interface-roles — current interface roles, context policy and persistent overrides

Subcommands:
  explain <context_id> <id> GET /v1/entity-contexts/{context_id}/interfaces/{id}/role
  override <context_id> <id> GET /v1/entity-contexts/{context_id}/interfaces/{id}/role-override
  policy <context_id> GET /v1/entity-contexts/{context_id}/interface-role-policy
  reset-override <context_id> <id> DELETE /v1/entity-contexts/{context_id}/interfaces/{id}/role-override
  set-override <context_id> <id> PUT /v1/entity-contexts/{context_id}/interfaces/{id}/role-override
  set-policy <context_id> PUT /v1/entity-contexts/{context_id}/interface-role-policy

Flags: --query k=v (repeatable), --body JSON, global --json
```

The rest of the example needs a running control plane, so its output is not
shown. The request and response shapes are in the
[OpenAPI file](../../internal/control/openapi.json), and
[`interface_role_api_integration_test.go`](../../internal/control/interface_role_api_integration_test.go)
drives the same calls against Postgres.

**Step 1: read the empty policy.** No policy is saved yet, so the answer has
`"id": ""`, `"revision": "0"` and three empty arrays
([`interface_role_configuration.go:68-120`](../../internal/store/interface_role_configuration.go)):

```sh
probectl --json interface-roles policy "$CONTEXT"
```

**Step 2: save a policy.** Put this in `policy.json`:

```json
{
  "expected_id": "",
  "expected_revision": "0",
  "definition": {
    "provider_asns": [64496],
    "customer_asns": [64497],
    "description_rules": [
      {"pattern": "^IX-", "role": "ix_peering"},
      {"pattern": "core", "role": "backbone"}
    ]
  }
}
```

```sh
probectl --json interface-roles set-policy "$CONTEXT" --body-file - < policy.json
```

The answer has a new `id`, `revision` `"1"`, and a minted `id` on each rule.
Save the returned policy again, unedited, with its `id`, its revision `"1"`
and its rule IDs: the answer is unchanged and the revision stays `"1"`. Send
the original body again, with `"expected_revision": "0"`, and you get 409.

**Step 3: pin an interface.** Use the `id` and `revision` from a read of the
override (`"" / "0"` the first time):

```sh
probectl --json interface-roles set-override "$CONTEXT" "$INTERFACE" \
  --body '{"expected_id":"","expected_revision":"0","role":"private_peering"}'
probectl --json interface-roles explain "$CONTEXT" "$INTERFACE"
```

The explanation now has `role: "private_peering"` and
`reason: "operator_override"`, whatever the router reports.

**Step 4: reset it.** Copy the override's current `id` and `revision`:

```sh
probectl interface-roles reset-override "$CONTEXT" "$INTERFACE" \
  --body '{"expected_id":"<id>","expected_revision":"1","confirmed":true}'
```

The control plane answers 204 with no body. The next `explain` falls back to
rules and evidence.

`--body-file` accepts `-` for standard input or a file whose mode is `0600`
(the text of `probectl interface-roles set-policy -h`). The command-line interface (CLI) passes
`expected_revision` through as a string, so a value past 2^53 reaches the
server intact
([`interface_roles_test.go:20-66`](../../internal/cli/interface_roles_test.go)).

## Limits

| Limit | Value |
| --- | --- |
| Number of rules or ASNs | No count limit. Admission is by bytes and work ([`interface_role_policy.go:84-97`](../../internal/entity/interface_role_policy.go)). |
| Request body | The smaller of `PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` and one sixteenth of `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`, else 413 ([`interface_role_api.go:104-106`](../../internal/control/interface_role_api.go)). |
| Decoded request | A quarter of the memory budget is reserved for it. The stored policy, normalisation and output share the rest ([`interface_role_api.go:98-102`](../../internal/control/interface_role_api.go)). |
| Response | The encoded result must fit the smaller of the response budget and a quarter of the memory budget. It is encoded before the transaction commits. If it does not fit, the write rolls back and the status is 429 ([`interface_role_api.go:112-130`](../../internal/control/interface_role_api.go)). |
| Time | `PROBECTL_FLOW_QUERY_TIMEOUT` bounds the operation ([`interface_role_api.go:80-84`](../../internal/control/interface_role_api.go)). |
| Tenant fairness | The same per-tenant query concurrency and budget as flow queries ([`interface_role_api.go:86-93`](../../internal/control/interface_role_api.go)). |
| Zero | Every budget must be positive. The control plane refuses a zero budget ([`explorer_budget.go:145-155`](../../internal/store/flowstore/explorer_budget.go)). |
| CLI body file | `set-policy` and a raw `api PUT` of the policy path accept up to 64 MiB. The other role commands use the general 1 MiB limit ([`surfaces.go:117`](../../internal/cli/surfaces.go), [`generic.go:28`](../../internal/cli/generic.go), [`generic.go:86-89`](../../internal/cli/generic.go)). The server applies its own limit independently. |

Defaults and the exact keys are in [Configuration](../configuration.md): see
`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`, `PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES`
and `PROBECTL_FLOW_QUERY_TIMEOUT`. Raise them together for larger policies. The
CLI test saves a 4,097-rule policy of more than 1 MiB through the CLI, the raw
API command and the generated Go client
([`interface_roles_test.go:56-137`](../../internal/cli/interface_roles_test.go)).

## Admin, MCP and SDKs

**Admin.** The **Interface roles** card is in **Admin**
([`AdminPage.tsx:1126`](../../web/src/routes/admin/AdminPage.tsx)). It shows for
users with `entities.read`, and its edit controls need `agent.write`
([`InterfaceRolesCard.tsx:61-71`](../../web/src/routes/admin/InterfaceRolesCard.tsx)).
You choose a routing context, edit the ASN lists and rules (25 rules per page;
saving always sends every rule, including those on other pages), then choose an
owned interface to explain it, set an override or reset it. Reset asks for
confirmation in a dialog. The explanation panel needs `metrics.read` and
`events.read` in the browser too
([`InterfaceRolesCard.tsx:44-58`, `:177-199`, `:441-541`](../../web/src/routes/admin/InterfaceRolesCard.tsx)).

Six [MCP](../glossary.md#mcp) (Model Context Protocol) tools call the
same functions as the routes: `interface_role_explain`, `interface_role_policy`,
`interface_role_policy_set`, `interface_role_override`,
`interface_role_override_set` and `interface_role_override_reset`. Each takes
`context_id`, the override tools and `interface_role_explain` also take
`interface_id`, and the write tools take the same body fields as the routes
([`mcp_interface_roles.go:24-87`, `:111-141`](../../internal/control/mcp_interface_roles.go),
[`mcp/interface_roles.go:101-136`](../../internal/ai/mcp/interface_roles.go)).
Reads need `entities.read`; writes need `agent.write` and a real tenant user,
not only a token; the explain tool also needs `metrics.read` and `events.read`.
A reset returns `{"reset":true}`. [MCP](../mcp.md#interface-role-configuration)
covers consent, redaction and request sizes.

**SDKs.** The Go software development kit (SDK) and the web client are generated from the same OpenAPI
schemas ([`sdk.gen.go`](../../pkg/sdk/sdk.gen.go),
[`sdk.gen.ts`](../../web/src/api/sdk.gen.ts)).

## Where the evidence comes from

Automatic roles depend on two collectors. This page does not repeat how they
work.

- **SNMP interface prefixes.** With a sender-bound evidence channel configured,
  every successful SNMP poll of the configured target also reads the complete
  IP-MIB interface-prefix table over the same connection, in its own request.
  An unsupported, malformed, incomplete or over-budget table publishes none, and
  readers must not fall back to an older table. Prefix contents and availability are
  part of the identity fingerprint, so a change is sent at once, and fault
  recovery forces a new observation even when the fingerprint is unchanged
  ([`entity_evidence.go:195-205`, `:118-123`](../../internal/device/entity_evidence.go)).
  The refresh and expiry cadence is in
  [Canonical entity evidence](../entity-registry.md#canonical-entity-evidence).
  The collector's counters are
  `interface_prefix_snapshots` and `interface_prefix_unavailable`
  ([`snmp_interface_prefix_evidence.go:15-62`](../../internal/device/snmp_interface_prefix_evidence.go),
  [`runtime.go:148-149`](../../internal/device/runtime.go)). Raw device metrics
  continue when the table is unavailable. The role reader follows the **latest**
  poll: if that poll has no table, or its table expired, no older table is used,
  and a later authenticated poll fault withholds automatic facts until a new
  successful observation
  ([`interface_role_snmp_inputs.go:25-45`](../../internal/store/interface_role_snmp_inputs.go)). See
  [Device telemetry](../device-telemetry.md) and
  [Complete observed interface prefixes](../entity-registry.md#complete-observed-interface-prefixes-preview).
- **BMP peers.** A peer's ASN counts only when the BMP router source is bound
  to its owned canonical router. A device inferred from an address is a
  different identity and cannot supply that origin
  ([`interface_role_peer_inputs.go:17-23`](../../internal/store/interface_role_peer_inputs.go)).
  Each newly authenticated BMP session restates its live peers, even with the
  same certificate
  ([`bmp_entity_evidence.go:98-104`](../../internal/bgp/bmp_entity_evidence.go)).
  Changing or restoring a source binding starts a new authority interval, and
  older observations stay historical until a fresh sender-bound observation
  arrives ([Set up a routing context](../entity-registry.md#set-up-a-routing-context)),
  so reconnect the router's BMP session after you change the binding. The latest
  observation for a peer replaces its earlier ASN
  ([`interface_role_peer_inputs.go:17-18`](../../internal/store/interface_role_peer_inputs.go)).

## Flow and Explorer use

The flow query fields `in_if_role` and `out_if_role` return the role of the
input or output interface of each flow row
([`query_fields.go:137-146`](../../internal/flow/query_fields.go)). Facts that
matter for correctness:

- The control plane builds a request-local projection from current owned
  inputs. A flow row joins by exporter, protocol, full observation-domain ID
  and interface index. The row's agent ID cannot choose a routing context. An
  index with two candidate interfaces is dropped, and an unmatched row reads as
  `other`, with its traffic kept
  ([`explorer_flow_roles.go:50-200`](../../internal/control/explorer_flow_roles.go),
  [`explorer_roles.go:26-60`](../../internal/store/flowstore/explorer_roles.go),
  [`explorer_clickhouse.go:196-199`](../../internal/store/flowstore/explorer_clickhouse.go)).
- Selecting either field needs `entities.read`, `metrics.read` and `events.read`
  from the current user, checked in the same snapshot that reads the sources
  ([`explorer_flow_roles.go:84-92`](../../internal/control/explorer_flow_roles.go)).
  The projection then covers only routing contexts where that user also holds
  `flow.read` and `ai.query`, with the three permissions above, on that context;
  interfaces of any other context read as `other`
  ([`explorer_flow_roles.go:272-281`](../../internal/control/explorer_flow_roles.go)).
  A plan that uses roles with no projection is refused
  ([`explorer_plan_sql.go:143-145`](../../internal/store/flowstore/explorer_plan_sql.go)).
- After the query runs, the control plane loads the projection again and
  compares digests. A change returns 503 with "run a fresh query"
  ([`explorer_flow.go:242-247`](../../internal/control/explorer_flow.go)).
  A comparison needs both passes to carry the same role digest
  ([`explorer_flow_compare.go:127-130`](../../internal/control/explorer_flow_compare.go)).
- A frozen (saved) result rechecks the current authority and the same digest
  before it is read
  ([`explorer_flow_snapshot_source.go:225-250`](../../internal/control/explorer_flow_snapshot_source.go)).
- A report records every selected context and the permissions it needed,
  next to any user-tag requirements
  ([`dashboard_report_contexts.go:26-60`](../../internal/control/dashboard_report_contexts.go)).
- The result carries `role_sources`. The flow page shows them in an
  **Interface role sources** list that pages 20 at a time without hiding any
  source, with the observation domain ID, the context, router and interface IDs, the reason, the validity time and the versioned evidence references ([`FlowRoleSources.tsx:41-69`](../../web/src/routes/FlowRoleSources.tsx)). If the
  tenant or the user's grants change, the page hides the whole role result and
  asks for a fresh query. A failed query or page read discards the previous role
  result ([`FlowRoleSources.tsx`](../../web/src/routes/FlowRoleSources.tsx),
  [`flowRoleSourcePolicy.ts:26-67`](../../web/src/routes/flowRoleSourcePolicy.ts),
  [`NativeFlowPage.tsx:178-184`, `:353-370`](../../web/src/routes/NativeFlowPage.tsx)).

See [Flow](../flow.md) for the flow store and query model.

## Local IX prefix input

An Internet exchange (IX) is a shared network where many operators connect.
PeeringDB publishes each exchange's subnets in its `ixpfx` object. The key
`PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE` points probectl at an operator-supplied
file that holds a complete copy of that object. probectl fetches nothing,
sends no tenant addresses or context selectors, and bundles no dataset
([`enrichment.go:88-96`](../../internal/control/enrichment.go),
[`peeringdb_prefixes.go:27-31`](../../internal/opendata/peeringdb_prefixes.go)).
This input is separate from the per-ASN membership file
([Local IX membership input](../flow-routing-and-peering.md#local-ix-membership-input)):
a member's address does not establish an IX subnet. Obtain the source's
permission for your use, including provider or
[MSP](../glossary.md#msp) use. [PeeringDB terms](../opendata-aup.md) apply.

**Format.** The file must be a regular file and a complete v2 `ixpfx` snapshot,
not a page or a delta. The loader reads the whole file, rejects any unknown,
duplicate or `null` field, and refuses the entire file on any fault
([`peeringdb_prefixes.go:75-205`](../../internal/opendata/peeringdb_prefixes.go)):

| Field | Rule |
| --- | --- |
| `version` | `1` |
| `object` | `"ixpfx"` |
| `observed_at` | RFC 3339 time, set by you, not in the future |
| `complete` | `true` |
| `record_count` | Equals the length of `data`, counting inactive records |
| `data` | Array of records. An empty array with count `0` is valid and withdraws all prefixes. |

Each record needs `id` and `ixlan_id` (both positive), `protocol` (`IPv4` or
`IPv6`, Internet Protocol versions 4 and 6), `prefix` and `status` (`ok`, `pending` or `deleted`). `prefix` must be
canonical (host bits zero, text in its canonical form), must match `protocol`,
and must not be unspecified or multicast. Optional `created`, `updated` and
`in_dfz` are accepted; timestamps cannot be after `observed_at`, and `created`
cannot be after `updated`. Every `id` and every subnet is unique. Only records
with status `ok` contribute evidence
([`peeringdb_prefixes.go:207-229`](../../internal/opendata/peeringdb_prefixes.go)).

This **synthetic format example is not PeeringDB data**. It uses the
documentation block `198.51.100.0/24`:

```json
{
  "version": 1,
  "object": "ixpfx",
  "observed_at": "2026-11-05T12:00:00Z",
  "complete": true,
  "record_count": 1,
  "data": [
    {"id": 7, "ixlan_id": 11, "protocol": "IPv4", "prefix": "198.51.100.0/24", "status": "ok"}
  ]
}
```

The test
[`TestPeeringDBIXPrefixesRefusePartialAmbiguousOrMalformedSnapshot`](../../internal/opendata/peeringdb_prefixes_test.go)
plants each fault above.

**Loading and freshness.** The control plane loads the file once at startup.
To refresh or withdraw it, replace the file atomically and restart. A snapshot's
identity is its content digest, its `observed_at` clock and its object and local area network (LAN)
IDs. The key `PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE` sets the maximum age,
counted from `observed_at`, and must be positive; its default is in
[Configuration](../configuration.md). Reading the file, its modification time
and a restart never renew `observed_at`
([`config.go:1316-1320`](../../internal/config/config.go),
[`peeringdb_prefixes.go:176-179`](../../internal/opendata/peeringdb_prefixes.go)).
An expired or invalid file contributes no IX evidence and shows as unavailable
in `GET /v1/threat/intel/status`. Other evidence and manual overrides keep
working ([`enrichment.go:88-96`](../../internal/control/enrichment.go),
[`peeringdb_prefixes.go:231-245`](../../internal/opendata/peeringdb_prefixes.go)).

**Size.** The whole file, its decoded rows and the index are admitted against
`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`: the file may use at most one sixteenth
of it. There is no prefix-count limit and no partial index when admission
fails ([`peeringdb_prefixes.go:127-168`](../../internal/opendata/peeringdb_prefixes.go)).

**What matches.** Only the current, authorised, canonical SNMP interface
addresses of the interface being explained are compared with the subnets, and
each match keeps the exact snapshot, object and LAN in `sources`
([`interface_role_ix.go:20-48`](../../internal/control/interface_role_ix.go),
[`peeringdb_prefixes.go:275-305`](../../internal/opendata/peeringdb_prefixes.go)).
Freshness and the snapshot generation are checked on every role operation,
including saved results
([`peeringdb_prefixes.go:247-273`](../../internal/opendata/peeringdb_prefixes.go)).
An IX-derived flow role stops being valid no later than the source's expiry
([`explorer_flow_roles.go:243-270`](../../internal/control/explorer_flow_roles.go)).
A public prefix never establishes ownership, a routing context, the health of a
BGP session or a permission.

## Status

The repository names this capability a preview, "Interface role configuration
and current explanation preview"
([`surfaces.ts:627`](../../web/src/surfaces.ts)). One integration test,
`TestInterfaceRoleFRRSameRouterKeepsThreeRolesFlowAndOverride`, runs three
roles on one FRRouting (FRR) router with real SNMP, BMP and captured [IPFIX](../glossary.md#netflow) ([IP](../glossary.md#ip) Flow Information Export) flow,
through the served API, the browser, MCP over stdio and the flow view. It feeds
the IX file a **synthetic** `ixpfx`, and its own header says stale or down source
clocks and other lifecycle controls keep separate required proofs
([`interface_role_realstack_integration_test.go:55-60`](../../internal/bgp/interface_role_realstack_integration_test.go)).
Continuous integration (CI) runs it in the step "Same-router FRR SNMP path health and captured IPFIX
role proof" ([`ci.yml:2155-2169`](../../.github/workflows/ci.yml)). The
product contract still says that "permitted real-source, served/frozen and
complete real-router qualification remain unfinished"
([`product-contract.json:140`](../contract/product-contract.json)). This
documentation pass ran only the unit tests, not that integration test.
