# Enterprise identity: SCIM and ABAC

> - **Kind:** Reference
> - **What it is:** How probectl lets an identity provider create, change and remove users and groups over [SCIM](glossary.md#scim), and how attribute rules ([ABAC](glossary.md#rbac-and-abac)) can take permissions away from a role. The page lists every SCIM route, filter, PATCH form, error, token rule and policy field, and says what a deprovision does.
> - **Why it exists:** People leave and change jobs. If probectl learns about that only when the person next logs in, a fired employee keeps working access. SCIM pushes the change at once. ABAC adds rules such as "contractors cannot write", without a second permission system.
> - **Use it when:** You connect Okta, Microsoft Entra ID or another identity provider to a [tenant](glossary.md#tenant), you write an attribute policy, or you review how a deprovision and a cross-tenant call behave.
> - **Read before:** [Self-hosted identity provider](auth/self-hosted-idp.md), for the single sign-on login that gets a person in the door, and [Admin](admin.md#identity-roles-and-access-rbac), for roles and the people-and-roles screen.
> - **Read after:** [Tenant isolation](isolation.md), for the storage rules that confine a SCIM token to one tenant, and [Audit](audit.md), for the events that SCIM and policy changes write.

## The idea

**SCIM** (System for Cross-domain Identity Management) is the standard [API](glossary.md#api) an
identity provider uses to push users and groups into an application. An **[IdP](glossary.md#idp)** (identity provider) is the system that owns the user
directory and does the pushing: Okta, Microsoft Entra ID, Keycloak. probectl
serves SCIM 2.0 under `/scim/v2`, outside the `/v1` [API](glossary.md#api).

[RBAC](glossary.md#rbac-and-abac) (role-based access control) says what a role may do.
[ABAC](glossary.md#rbac-and-abac) (attribute-based access control) adds rules about
properties of the user or the thing they touch. In probectl an ABAC policy can
only **take away** what RBAC gave. It never grants.

Two ideas carry the feature:

1. The IdP can provision and deprovision. A deprovision deletes the user's
   sessions and revokes their Model Context Protocol ([MCP](glossary.md#mcp)) tokens in the same
   request.
2. An attribute policy narrows a role. A policy that says "allow" changes
   nothing, because RBAC already allowed the action.

Single sign-on ([SSO](glossary.md#sso)) with OpenID Connect ([OIDC](glossary.md#sso)) gets a person in the door.
SCIM assigns and removes their access. probectl does not read group claims
from the login token. Group membership arrives over SCIM. A login token is a
snapshot from sign-in time. A SCIM push is the directory speaking now.

## How a SCIM request is handled

Every SCIM route runs the same wrapper, `Server.scim`
([`scim.go`](../internal/control/scim.go) lines 118-156). It does these steps,
in order:

| Step | What happens | Failure |
| --- | --- | --- |
| 1. Read the token | Takes the `Authorization: Bearer <token>` header. | `401`, no `scimType` |
| 2. Find the tenant | Hashes the token with [SHA-256](glossary.md#sha-256) and resolves the hash to a [tenant](glossary.md#tenant) ([`scimtokens.go`](../internal/store/scimtokens.go) lines 87-126). | `401`, no `scimType` |
| 3. Rate-limit | Takes one slot from a token bucket (a counter that refills at a steady rate and refuses a request when empty) keyed by the resolved tenant. | `429`, `scimType` `tooMany`, header `Retry-After: 60` |
| 4. Check tenant lifecycle | Refuses a tenant that is quarantined, suspended, offboarding or deleted. If the tenant's state cannot be read, it refuses too. | `403` for suspended (`tenant_suspended`) and for offboarding or deleted (`tenant_offboarded`); `503` for quarantined (`tenant_quarantined`) and for "tenant lifecycle state is temporarily unavailable" |
| 5. Run the handler | Opens a transaction scoped to that tenant and does the work. | Mapped to a SCIM error (see [Errors](#errors)) |

Step 2 runs before step 3. A flood of unknown tokens gets `401` and never
fills the rate-limit map ([`scim.go`](../internal/control/scim.go) lines 126-135;
test `TestSCIMRateLimitNotResetByUnknownTokensAUTHZ08`). The bucket is per
tenant, not per token: two tokens in one tenant share it. It lives in the memory
of one [control plane](glossary.md#control-plane) replica ([`rumapi.go`](../internal/control/rumapi.go) lines
399-424; [`server.go`](../internal/control/server.go) line 592), so each replica
keeps its own count and the effective limit is the configured rate per tenant
per replica.

SCIM bodies are capped at 1 MiB (`413`, `tooLarge`) and parsed as untrusted
input. A body that is not valid JSON gets `400` with `invalidSyntax`
([`scim.go`](../internal/control/scim.go) lines 726-736). The per-tenant
caps, the paging limit and the rate are built-in constants that have no
environment key. [Configuration](configuration.md#enterprise-identity-scim--abac)
states their values. The caps count **every** row in the tenant's `users` and
`roles` tables, not only the rows SCIM created, so system roles and roles made by
hand count too ([`users.go`](../internal/store/users.go) lines 107-113;
[`rbac.go`](../internal/store/rbac.go) lines 43-49). A create over a cap gets
`409` with `tooMany` ([`scim.go`](../internal/control/scim.go) lines 764-767; test
`TestSCIMDirectoryCapsAndSQLPagination`).

### The SCIM token and tenant binding

A SCIM token is a **per-tenant bearer token**: a secret string whose
possession authenticates the request. The token selects its own tenant. The
request carries no tenant field that the server trusts.

How the binding works:

1. **Mint.** An operator with `directory.write` creates a token (see
   [Mint a token](#mint-a-token)). The server makes 32 random bytes, shows the
   hex text once, and stores only its SHA-256 hash in `scim_tokens`
   ([`scimtokensapi.go`](../internal/control/scimtokensapi.go) lines 66-133).
2. **Register.** The same transaction writes the hash, the token id and the
   tenant id into `credential_locators`, a small shared table that holds no
   user data ([`0073_silo_pretenant_credential_locators.sql`](../migrations/0073_silo_pretenant_credential_locators.sql)
   lines 7-37).
3. **Resolve.** On a request, `pretenant_resolve_credential('scim', hash)`
   returns the tenant of a live locator. It is a `SECURITY DEFINER` function
   owned by the non-login role `probectl_pretenant_auth`, and it matches the
   exact hash only ([`0073`](../migrations/0073_silo_pretenant_credential_locators.sql)
   lines 186-202 and 439-441; [`credentiallocators.go`](../internal/store/credentiallocators.go)
   lines 29-42).
4. **Re-check inside the tenant.** The server opens a transaction scoped to
   the resolved tenant and re-reads the token row with `tenant_id = $2`,
   `revoked_at IS NULL` and `expires_at` empty or in the future. A revoked or
   expired token fails here, so it gets `401`
   ([`scimtokens.go`](../internal/store/scimtokens.go) lines 96-121).
5. **Scope the work.** Every handler then runs through `tenancy.InTenant`
   with that tenant ([`scim.go`](../internal/control/scim.go) lines 185-187).
   The tenant tables carry a `tenant_isolation` policy under forced
   [RLS](glossary.md#rls) ([Postgres](glossary.md#postgres) row-level filtering), so a query cannot see
   or write another tenant's rows whatever the SQL says. Isolation is enforced at the storage layer, not in handler code. See
   [Tenant isolation](isolation.md) for the mechanism.

The table state after the last migration (read in numeric order):

| Table | Policies | Grants | Source |
| --- | --- | --- | --- |
| `scim_tokens` | `tenant_isolation` for `probectl_app` (rows whose `tenant_id` equals the session's `probectl.tenant_id`); `pretenant_auth_access` for `probectl_pretenant_auth` | `probectl_app`: select, insert, update, delete. `probectl_pretenant_auth`: select, update | [0018](../migrations/0018_scim_abac.sql) line 34, [0044](../migrations/0044_auth_provider_rls.sql), [0070](../migrations/0070_strict_pretenant_auth_rls.sql) lines 19-23 and 234-241 |
| `credential_locators` | `tenant_isolation`, `pretenant_auth_access`; the provider policy is removed | `probectl_pretenant_auth`: select, insert, update, delete. `probectl_app`: select, insert, update, delete, inherited from the default privileges in [0007](../migrations/0007_app_role.sql); the forced `tenant_isolation` policy confines it to its own tenant's rows. `probectl_provider` has no raw table grant and may only call the fenced erasure function. | [0073](../migrations/0073_silo_pretenant_credential_locators.sql), [0274](../migrations/0274_sensitive_provider_function_boundary.sql) |
| `abac_policies` | `tenant_isolation` | `probectl_app`: select, insert, update, delete | [0018](../migrations/0018_scim_abac.sql) lines 36-67 |

Migration 0274 removes the provider grant and policy on `credential_locators`;
the other two tables keep the grants and policies shown above.

An application-role query with no tenant set sees zero rows of `scim_tokens`.
The only path from a hash to a tenant is the exact-hash function above. A
`SECURITY DEFINER` function is a database function that runs with its owner's
rights instead of the caller's, which lets a narrow lookup work without giving
the caller the table.

#### What a cross-tenant attempt does

| Attempt | Result | Test |
| --- | --- | --- |
| Tenant B's token reads tenant A's user by id | `404`, SCIM error with `"status":"404"` | `TestSCIMAuthAndTenantIsolation` |
| Tenant B's token lists users | `200` with `totalResults` 0 | same |
| Tenant B's token PATCHes or PUTs tenant A's user | `404`; tenant A's user is unchanged and still active | same |
| A token that never existed, or an empty bearer header | `401` | same |
| Tenant B's token adds tenant A's user (or a missing id) to its own group | `400` `invalidValue`; the whole PATCH rolls back, including a rename in the same request | `TestSCIMGroupForeignMemberPatchRollsBack` |
| Tenant B's session lists or revokes tenant A's token through `/v1/directory/scim-tokens` | list shows nothing of A; revoke returns `404` | `TestSCIMTokenAdminLifecycleAndTenantIsolation` |
| A token of a suspended tenant | `403` | `TestSCIMSuspendedTenantForbiddenAUTHZ08` |
| An expired token | `401` | `TestSCIMExpiredTokenUnauthorizedAUTHZ08` |

All of these tests are integration tests and need a Postgres database. The `404` for
another tenant's id is deliberate. RLS hides the row, so the server cannot tell
"another tenant's" from "never existed", and an IdP reads a `404` as "gone"
instead of as a permanent schema error
([`scim.go`](../internal/control/scim.go) lines 755-763).

Because the server never trusts a tenant from the request body, a token for
tenant A can only ever write into tenant A. What it can do inside tenant A is
broad (see [Known limits](#known-limits)).

### Mint a token

You can mint a token four ways. All four store only the hash and print the
token once:

| Way | Command or route | Notes |
| --- | --- | --- |
| Console | **Admin & Settings → Identity & access → Directory sync (SCIM)** | Needs `directory.write`; the optional expiry field uses your browser's local time zone. The roles field starts at Viewer and Editor. |
| API | `POST /v1/directory/scim-tokens` with `{"name":"okta","roles":["viewer","editor"],"expires_at":"2027-01-01T00:00:00Z"}` | `roles` and `expires_at` are optional. `expires_at` must be a future RFC3339 timestamp, and `roles` must name roles that exist. Returns `id`, `name`, `token`, and the expiry when set. Writes audit event `directory.scim_token_create`. |
| Control-plane command | `probectl-control scim-token --tenant <tenant-uuid> --name okta --roles viewer,editor --expires-at 2027-01-01T00:00:00Z` | `--roles` and `--expires-at` are optional. Prints only the token to standard output; structured logs go to standard error. Default tenant is the default tenant id. The token and its tenant/provider audit receipts commit in one database transaction; any audit error rolls back the mint ([`scim.go`](../cmd/probectl-control/scim.go)). |
| CLI | `probectl scim create-token`, `probectl scim tokens`, `probectl scim revoke-token <id>` | Calls the same `/v1` routes ([`surfaces.go`](../internal/cli/surfaces.go) lines 651-655). |

`GET /v1/directory/scim-tokens` lists metadata only: `id`, `tenant_id`,
`name`, `created_at`, `last_used_at`, `revoked_at`, and optional `expires_at` and `roles`. It never returns the
token or its hash. `DELETE /v1/directory/scim-tokens/{id}` sets `revoked_at`;
the next SCIM request with that token gets `401`; expiry has the same authentication result. Revoking a token twice, or
another tenant's token, returns `404`
([`scimtokensapi.go`](../internal/control/scimtokensapi.go) lines 33-176).
Revocation and its audit row (`directory.scim_token_revoke`) share one
transaction.

**Limit the token to the roles it needs.** With `roles`, a token manages only the
groups it names. It cannot see another group, join anyone to one or create one,
and it cannot change or delete a person who holds a role outside its list, at any
scope: whoever can rewrite an administrator's address can sign in as that
administrator. Those requests get `404` for a group and `403` for a person
([`scim.go`](../internal/control/scim.go) `scimManagesRole` and
`scimManagesUser`; `TestSCIMTokenLimitedToRolesCannotReachAnAdministrator`).
Creating people and changing the ones it manages works as usual. A token without
`roles`, which every token made before v0.7.11 is, manages every role. Use one
only when the identity provider must also manage administrators or create groups.

**Capture the token.** One-shot command logs go to standard error while the
token alone goes to standard output ([`main.go`](../cmd/probectl-control/main.go),
[`scim.go`](../cmd/probectl-control/scim.go)). Check the command's exit status
before installing the token:

```sh
token="$(probectl-control scim-token --tenant "$PROBECTL_TENANT" --name okta)" || exit 1
```

The API token is 64 hex characters (32 bytes). The command-line token is 32 hex
characters (16 bytes) ([`manager.go`](../internal/auth/manager.go) lines
291-297). Both are random, and the server stores an unkeyed SHA-256 of them.

The API and control-plane command accept an optional future `expires_at` that
the server enforces ([`0120_scim_token_expiry.sql`](../migrations/0120_scim_token_expiry.sql)).
The console also accepts an optional expiry in your browser's local time zone.
A token created without an expiry lives until you revoke it.

## SCIM routes

The SCIM routes share the control plane listener with `/v1`, so the [TLS](glossary.md#tls) rule for
that listener ([G7-12](guardrails.md#g7-12--tls-everywhere-fail-closed)) covers
them. Twelve routes are mounted in
[`server.go`](../internal/control/server.go) lines 759-770. They are not in
the OpenAPI document, which covers `/v1` only. Responses use the media type
`application/scim+json`.

| Method and path | What it does | Success |
| --- | --- | --- |
| `GET /scim/v2/ServiceProviderConfig` | Capability sheet for the IdP | `200` |
| `POST /scim/v2/Users` | Provision a user | `201` |
| `GET /scim/v2/Users` | List users, with `filter`, `startIndex`, `count` | `200` |
| `GET /scim/v2/Users/{id}` | Read one user | `200` |
| `PUT /scim/v2/Users/{id}` | Replace a user | `200` |
| `PATCH /scim/v2/Users/{id}` | Change a user | `200` |
| `DELETE /scim/v2/Users/{id}` | Delete a user | `204` |
| `POST /scim/v2/Groups` | Create a group (a role) | `201` |
| `GET /scim/v2/Groups` | List groups, with `filter`, `startIndex`, `count` | `200` |
| `GET /scim/v2/Groups/{id}` | Read one group with its members | `200` |
| `PATCH /scim/v2/Groups/{id}` | Add, remove or replace members; rename | `200` |
| `DELETE /scim/v2/Groups/{id}` | Delete a group | `204` |

There is no `PUT` for groups, no `Bulk`, no `/Me`, and no `/Schemas` or
`/ResourceTypes` route. The two resource types are User and Group.
`ServiceProviderConfig` reports `patch` and `filter` as supported and `bulk`, `sort`, `etag` and `changePassword` as unsupported, with the
authentication scheme `oauthbearertoken`
([`scim.go`](../internal/control/scim.go) lines 662-674).

### Users

A user maps to the `users` table. These fields are stored:

| SCIM field | Stored as |
| --- | --- |
| `userName` | `user_name`; required (`400` `invalidValue` if blank); unique per tenant |
| `externalId` | `external_id`; unique per tenant |
| `emails` | the primary address, else the first; falls back to `userName` when absent |
| `displayName`, else `name.formatted` | `display_name` |
| `active` | `status`: `true` gives `active`, `false` gives `disabled`; a metadata-only PATCH preserves an existing local `suspended` hold |
| `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` `department` | `attributes.department` |

Other SCIM fields are ignored on create and replace
([`scim.go`](../internal/control/scim.go) lines 678-724). The unique indexes
are `(tenant_id, external_id)` and `(tenant_id, user_name)`
([`0018`](../migrations/0018_scim_abac.sql) lines 20-22).

`department` is the only attribute SCIM can set. It is the one directory
attribute that ABAC policies can use (see [Subject attributes](#subject-attributes)).

### Groups

A SCIM **group is a probectl role**. Membership is a role binding in
`role_bindings` (scope `tenant`). That mapping is the group sync.

- `GET /scim/v2/Groups` lists every role in the tenant, system roles included.
  The `displayName` is the role's name. The IdP looks a group up with
  `displayName eq "<name>"` and then adds members.
- The system roles are Administrator, Editor and Viewer
  ([`0094`](../migrations/0094_system_roles_every_tenant.sql) lines 9-17).
  Group sync gives users permissions by adding them to a role that already has
  them. A group you create over SCIM starts with no permissions. The only
  exception is a group named so that its slug is `ir-investigator`, which
  receives the `ir.investigate` permission
  ([`scim.go`](../internal/control/scim.go) lines 379-424; test
  `TestSCIMIRInvestigatorRoleIsExactAndTenantIsolated`). `AddPermission` has
  no other caller outside the store.
- A new group's slug is `displayName` lower-cased. Letters and digits stay,
  spaces, `-` and `_` become `-`, and other characters are dropped. A slug that
  already exists returns `409` `uniqueness`
  ([`scim.go`](../internal/control/scim.go) lines 875-890).
- `PATCH` accepts `add`, `remove` and `replace` on `members`, and
  `replace`/`add` on `displayName`. Rename changes the role name and keeps the
  slug, which the bindings join on. A system role cannot be renamed (the
  update matches no row and the request returns `404`). Unsupported paths and
  operations return `400 invalidPath` before any write.
- A valueless `remove` on `members` removes **every** member (RFC 7644
  section 3.5.2). `members[value eq "id" or value eq "id2"]` removes each
  named member. An explicit empty array is valid; a malformed member object
  returns `400 invalidValue` and cannot silently empty a group.
- `PATCH` is **atomic**. All writes run in one transaction. The first failure
  rolls back everything, including a rename, and returns a real error for the
  IdP to retry. It never returns `200` over half-applied state.
- Every member id must be a UUID naming a user of the current tenant. A
  malformed, foreign or missing id returns `400` `invalidValue` and rolls back
  the whole request.
- A `PATCH` that would leave the Administrator group without an **active**
  administrator returns `409` with `scimType` `mutability` and rolls back
  ([`scim.go`](../internal/control/scim.go)). An inactive member cannot satisfy
  this check. Every other
  conflict inside a group `PATCH` also maps to `mutability`
  ([`scim.go`](../internal/control/scim.go) lines 588-590).
- `DELETE` of a system group returns `409` `mutability` and writes no audit
  row. Deleting any other group removes its bindings by cascade.

### Filters and paging

| Resource | Supported filter | Anything else |
| --- | --- | --- |
| Users | `userName eq "<value>"` or `externalId eq "<value>"`; the attribute and `eq` are not case-sensitive | `400` `invalidFilter` |
| Groups | `displayName eq "<value>"` | `400` `invalidFilter` |

The value must be one nonempty double-quoted string. `or`, `and`, `co`, `sw`, other
attributes and values with an embedded quote are rejected
([`scim.go`](../internal/control/scim.go) lines 806-866; test
`TestSCIMUserFilterFailsClosedAUTHZ32`). An unsupported filter fails closed.

A person who was there before the directory, such as the first administrator or somebody
added in the console, has no user name of the directory yet and is shown under their email
address. `userName eq` finds them by it, so the directory takes them over with its first
`PUT` or `PATCH` instead of failing to create them (test
`TestDirectorySyncTakesOverAPersonWhoWasThereFirst`).
The server never widens it to a list of every resource.

Paging: `startIndex` starts at 1 (lower values become 1). `count` has a default
and a cap (see [Configuration](configuration.md#enterprise-identity-scim--abac)).
A negative `count` becomes the default. `count=0` returns an
empty page with the real `totalResults`. Results are ordered by creation time
and id, with SQL `LIMIT` and `OFFSET`
([`scim.go`](../internal/control/scim.go) lines 780-793;
[`users.go`](../internal/store/users.go) lines 239-286).

### PATCH on users

IdPs write the same change in different ways. The parser accepts these forms
([`patch.go`](../internal/scim/patch.go) lines 73-212):

| Operation | Path (case-insensitive) | Effect |
| --- | --- | --- |
| `replace` or `add` | `active` | Sets the flag. The value may be a JSON boolean or the text `"True"` or `"False"`. |
| `replace` or `add` | `userName`, `displayName`, `name.formatted` | Sets the field. |
| `replace` or `add` | `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department` | Sets the department. |
| `replace` or `add` | `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` | Needs a `department` key in the object, else `invalidValue`. |
| `replace` or `add` | `emails.value`, `emails[type eq "work"].value`, or `emails` | Sets the primary address. |
| `replace` or `add` | none (no `path`) | The value is an object. Known keys `active`, `userName`, `displayName`, the enterprise extension and `emails` apply. Unknown keys are ignored. |
| `remove` | the enterprise extension, with or without `:department` | Clears the department. |

Any other path, and any operation other than `add`, `replace` and `remove`,
returns `400` with `scimType` `invalidPath`. A recognized path with an
unusable value, such as `active` set to `"maybe"`, returns `400`
`invalidValue`. The server does not echo the offending value. An unapplied
change would be a hole: if a `department` change were dropped silently, an
ABAC policy on `department=contractor` would stay unenforced. The group
`PATCH` parser has no such strictness (see [Known limits](#known-limits)).

A metadata-only PATCH preserves a locally suspended user's `suspended` status.
An explicit `active=false`, including the no-path object form, deprovisions
that user and writes `directory.deprovision`; `active=true` follows the guarded
reactivation path. A metadata update to an already inactive user writes
`directory.update`.

### Errors

Every error is a SCIM `Error` object with the status carried **as a string**.
`scimType` is empty when the table shows a dash.

| Status | `scimType` | When |
| --- | --- | --- |
| `400` | `invalidSyntax` | The body is not valid JSON |
| `400` | `invalidValue` | A required field is blank (on `POST`; `PUT` does not enforce `userName`); a PATCH value is unusable; a group member is not in this tenant; any other store rejection |
| `400` | `invalidPath` | Unsupported user or group PATCH path or operation |
| `400` | `invalidFilter` | Unsupported filter |
| `401` | - | Missing, unknown, revoked or expired token |
| `403` | - | Tenant is suspended (`tenant_suspended`) or offboarding or deleted (`tenant_offboarded`) |
| `503` | - | Tenant is quarantined (`tenant_quarantined`), lifecycle state cannot be read, or the last-administrator check is temporarily unavailable |
| `404` | - | User or group not found in this tenant, including another tenant's id |
| `409` | `uniqueness` | Duplicate `userName`, `externalId` or group slug |
| `409` | `tooMany` | The tenant's user or role cap is reached |
| `409` | `mutability` | Removing the last active administrator through user deactivation, user delete, or Administrator group change; any other group `PATCH` conflict; deleting a system group |
| `413` | `tooLarge` | Body over 1 MiB |
| `429` | `tooMany` | Rate limit; `Retry-After: 60` |
| `500` | - | A list failed; a group `PATCH` failed (nothing applied) |

A duplicate is `409`, never `400`, because an IdP treats `400` as a permanent
schema error and stops syncing. Store error text is logged on the server and
never sent to the IdP ([`scim.go`](../internal/control/scim.go) lines 752-778).
Every provision, update, deprovision and group change writes an audit event
from actor `scim`: `directory.provision`, `directory.update`,
`directory.deprovision`, `directory.group_create`, `directory.group_update`
and `directory.group_delete`. The audit row shares the transaction with the
change, so a failed audit rolls the change back.

## Deprovision → immediate revocation

A user is deprovisioned when the IdP sets `active=false` (by `PATCH` or `PUT`)
or sends `DELETE`. Here is what happens, in order:

If that user is the tenant's last active administrator, probectl returns
`409` `mutability` before deprovisioning. Assign another active administrator
first. The check and user change share one tenant-scoped transaction, and
concurrent admin removals serialize on the tenant's Administrator role.

1. **Write.** The user's `status` becomes `disabled` (or the row is deleted)
   and the audit event `directory.deprovision` is written. Both are in one
   transaction ([`scim.go`](../internal/control/scim.go) lines 299-362).
2. **Revoke.** After that transaction commits, `revokeUserAccess` deletes
   **every session** of the user (`DELETE FROM sessions WHERE tenant_id AND
   user_id`) and marks every MCP token of the user revoked
   ([`sessions.go`](../internal/store/sessions.go) lines 349-384;
   [`mcptokens.go`](../internal/store/mcptokens.go) lines 152-185). It also
   revokes their locators, so the next lookup finds nothing. If either cleanup
   fails, the IdP gets a retryable `503` instead of a success response.
3. **Next request.** A request with the deleted session finds no session; any
   surviving session is rejected when its tenant-scoped user lookup finds an
   inactive or missing user. It gets `401`. There is no time-to-live ([TTL](glossary.md#ttl)) to wait for. The ABAC policy cache plays no
   part (`TestSCIMDeprovisionRevokesSession`).

Other doors close too, independent of step 2:

- A bearer token (API or MCP) of a user whose status is not `active` is
  rejected as unauthenticated, even if the token row is still live
  ([`auth.go`](../internal/control/auth.go) lines 521-528;
  [`mcp.go`](../internal/control/mcp.go) lines 725-731).
- An OIDC login by a user whose status is not `active` returns `401` "account
  is not active" and mints no session
  ([`auth.go`](../internal/control/auth.go) lines 969-976).
- A `DELETE` also removes the user's sessions and MCP tokens through foreign
  keys with `ON DELETE CASCADE` ([`0060`](../migrations/0060_session_idle_rotation.sql)
  lines 23-37; [`0016`](../migrations/0016_mcp_tokens.sql) line 12).

**After reactivation.** Setting `active=true` makes the status `active` again.
Before the status changes, probectl retries session and MCP-token cleanup while
the user is still inactive. If cleanup fails, reactivation returns `503` and
the user stays inactive. Deleted sessions stay deleted and revoked MCP tokens
stay revoked. The user logs in again through the IdP. Starting that login drops a
dead session cookie from the browser. A live predecessor cookie is kept, so two
concurrent callbacks still create exactly one successor
([`auth.go`](../internal/control/auth.go) lines 724-736).

**What deprovision does not touch.** SCIM tokens belong to the tenant, not to a
user, so they stay valid. User-owned credentials are sessions and MCP tokens.

**Cleanup failure.** Step 2 runs after the directory mutation commits. A failed
session or MCP-token cleanup returns `503` and is logged for retry; the stored
user status still blocks surviving sessions and bearer tokens on their next
request. A later reactivation retries cleanup while the user is inactive and
returns `503` until it succeeds.

A badge analogy: the safe design takes the badge at the desk when HR ends the
job, not at the printed expiry date.

## ABAC over RBAC

ABAC is the **third** check on a protected path. The order is fixed:

1. **Tenant boundary.** If the resource carries a `tenant` attribute that is
   not the caller's tenant, refuse.
2. **RBAC.** The caller must hold the permission.
3. **ABAC.** No matching deny policy may win.

`auth.Decide` evaluates the three in that order and reports which layer
refused ([`abac.go`](../internal/auth/abac.go) lines 139-167). `auth.Authorize`
is its yes/no form. The [control plane](glossary.md#control-plane) reaches it through `Server.decide`, which
loads the tenant's policies first
([`abac.go`](../internal/control/abac.go) lines 205-246). Route middleware, the
MCP tools, the hierarchy listing, Explorer and others all pass through that one
door. A stronger inner grant never overrides the outer boundary. A nil caller
is never authorized.

The route-edge check passes no resource
([`auth.go`](../internal/control/auth.go) lines 631-669). A policy that names a
resource attribute with a non-empty value cannot match there. It applies only
on paths where the handler supplies that attribute (see
[Resource attributes](#resource-attributes)).

The `403` message names the layer: `resource belongs to another tenant`,
`missing permission: <key>` or `denied by an attribute policy: <key>`
([`abac.go`](../internal/control/abac.go) lines 271-293).

### The policy

A policy has these fields ([`abac.go`](../internal/auth/abac.go) lines 29-38):

| Field | Meaning |
| --- | --- |
| `name` | A label. |
| `effect` | `allow` or `deny`. Anything else is `422`. |
| `permission` | A permission key such as `test.write`, or `*` for any. An empty value is stored as `*`. |
| `subject` | Attribute names and values the caller must all have. |
| `resource` | Attribute names and values the resource must all have. |
| `priority` | An integer; the default is 0. |
| `enabled` | A disabled policy is skipped. |

**How one policy is evaluated.** The server skips a disabled policy. It skips
a policy whose `permission` is neither `*` nor the exact key. It skips a policy
unless every `subject` pair equals the caller's attribute and every `resource`
pair equals the resource's attribute. A missing attribute reads as the empty
string. An empty `subject` and `resource` match everything.

**How several policies combine.** Among the policies that match, the highest
`priority` decides. On a tie, `deny` wins. If none match, ABAC is silent and
RBAC decides ([`abac.go`](../internal/auth/abac.go) lines 40-64).

Two consequences you should know:

- Only a winning `deny` blocks. A winning `allow` is a silent permit, so
  ABAC never widens access.
- A **higher-priority `allow` hides a lower-priority `deny`** that matches the
  same request. `TestEvaluatePriorityAndTies` asserts this. Use `allow`
  policies with care, or not at all.

### Subject attributes

The caller's attributes are the user's `attributes` map (today only
`department`, set over SCIM) plus a derived `mfa`. The server reloads them on
every request ([`auth.go`](../internal/control/auth.go) lines 569-607), so a
`department` change takes effect on the user's next request. The server
assigns `mfa` last, from the principal's `MFASatisfied` flag (the live
authentication state): `"true"` or `"false"`. A SCIM
value for `mfa` is overwritten. SCIM can neither forge nor downgrade it
(`composeSubjectAttributes`).

Examples of rules you can write:

- "Contractors cannot write": deny `test.write` where `department=contractor`.
- "Step-up multi-factor authentication ([MFA](glossary.md#mfa)) for [incidents](glossary.md#incident)": deny `incident.write` where `mfa=false`.
- "Delegated admin within an org": see [Admin](admin.md#identity-roles-and-access-rbac).
  A role bound at an `org`, `team` or `project` scope administers only that
  branch, and a policy on `org` can narrow it further.

### Resource attributes

Not every route supplies resource attributes. The API refuses a policy whose
resource keys no route supplies, with `422`, so a deny cannot look enforced and
be dead
([`abac.go`](../internal/control/abac.go) lines 364-402). The accepted keys:

| Resource key | Accepted for permission | Supplied by |
| --- | --- | --- |
| `tenant` | any | every resource path |
| `org`, `team`, `project` | `org.read` and `*` | the hierarchy listing and child creation |
| `org`, `team` | `org.write` | creating a team or project under an existing parent |
| `context_id`, `site_id`, `vrf_id`, `site_label`, `vrf_label` | `*`, `entities.read`, `agent.read`, `agent.write`, `tags.read`, `tags.write`, `nms.import.read`, `nms.import.write`, `metrics.read`, `flow.read`, `test.read`, `events.read` | the entity routes and other handlers that carry a [routing context](glossary.md#routing-context) (for example [`bmp_session_history.go`](../internal/control/bmp_session_history.go) line 236 and [`capacity_counter_reader.go`](../internal/control/capacity_counter_reader.go) line 71), built from the stored routing-context row |

`project` is not accepted for `org.write`, because a new project has no
existing project id to match. Hierarchy keys and entity keys cannot share one
policy, because no route supplies both.

**Hierarchy.** For `GET /v1/hierarchy` and for creating a team or project, the
server resolves the parent inside the caller's tenant first. It then checks
RBAC against that lineage, and last applies ABAC with `tenant`, `org`,
`team` and `project` set. A matching deny hides the branch or rejects the
write. A deny on an ancestor covers its descendants, because each resource map
carries the ancestor ids
([`hierarchyapi.go`](../internal/control/hierarchyapi.go) lines 85-170). The
response carries `can_create_organization`, `can_create_team` and
`can_create_project` flags. They use the same RBAC and ABAC decision as the
write, so a disabled button matches a refused request. They are a hint:
creation checks again, so a flag can be stale after a policy change.

**Entities.** The entity routes build the resource from the stored routing
context ([`entityapi.go`](../internal/control/entityapi.go) lines 242-255).
Creating a context has no id yet, so it authorizes with the normalized,
tenant-derived site and virtual routing and forwarding ([VRF](glossary.md#vrf)) values
([`entityapi_admin.go`](../internal/control/entityapi_admin.go) lines 40-46).

**Scoped grants.** `GET /v1/me` keeps `permissions` tenant-wide. A separate
`has_scoped_grants` flag says the caller holds a valid org, team or project
grant. It exposes no branch ids and widens nothing
([`auth.go`](../internal/control/auth.go) line 1129;
[`auth.go`](../internal/auth/auth.go) lines 136-146). The console shows
**Scoped access** when those grants come with only read permissions
([`authority.ts`](../web/src/shell/authority.ts) lines 53-61).

### The policy API

| Route | Permission | Notes |
| --- | --- | --- |
| `GET /v1/abac/policies` | `directory.read` | At most 500 policies, highest priority first. |
| `POST /v1/abac/policies` | `directory.write` | `201` with `Location`. `422` for missing `enabled`, a bad effect, or an unsupported resource key. |
| `DELETE /v1/abac/policies/{id}` | `directory.write` | `204`. |

The CLI is `probectl abac list|create|delete`. The console form defaults
`enabled` to on. API and CLI creates must send `enabled` explicitly; omission
returns `422` so a deny cannot appear installed while remaining inactive.
Send `"enabled": false` only when intentionally staging an inactive policy
([`abac.go`](../internal/control/abac.go) `handleCreatePolicy`;
[`AccessPoliciesCard.tsx`](../web/src/routes/admin/AccessPoliciesCard.tsx)).
There is no update route: delete and create again. Creating and deleting write
`abac.policy_create` and `abac.policy_delete`.

### Denials are audited

Each denial an attribute policy causes writes the audit event `abac.denied` to
the tenant's tamper-evident stream (target and data: the permission and the
user id; see [Audit](audit.md)). The write happens inside `decide`, so every
caller that reaches the decision records it. Repeats by the same user for the
same permission within one minute fold into the first row, across all control
plane replicas, so a looping client cannot grow the chain
([`abac.go`](../internal/control/abac.go) lines 295-347; test
`TestABACDenialIsAuditedOncePerWindow`). A failed audit write is logged and
never changes the `403`.

### Cache and fail-closed behaviour

The control plane caches each tenant's policies for **30 seconds**
([`abac.go`](../internal/control/abac.go) lines 35-69). Creating or deleting a
policy drops that tenant's entry on the local replica at once. Other replicas
refresh within 30 seconds.

| Situation | Result | Test |
| --- | --- | --- |
| Policy load fails on a cold cache | `503` "authorization policy is temporarily unavailable" (MCP: same message); handler does not run | `TestABACColdLoadFailureFailsClosed` |
| An entry expired and the refresh fails | `503`. The expired set is never served, even an empty or `allow` set | `TestABACExpiredCacheRefreshFailureFailsClosed` |
| A load error | Not cached, so the next request retries | `TestABACCacheNotPoisonedOnLoadError` |
| A policy change commits while a load is in flight | The load is discarded, not given a fresh TTL; one retry | `TestABACInvalidationPreventsStalePolicyPublication` |
| Churn invalidates the retry too | `503` | `TestABACRepeatedInvalidationDuringRefreshFailsClosed` |
| Many requests miss at once | One store read, shared | `TestABACCacheCollapsesConcurrentMisses` |
| The leader's request is cancelled | The shared read still finishes (5 second ceiling) | `TestABACCacheFillSurvivesLeaderCancellation` |
| Invalidating tenant A | Does not touch tenant B | `TestABACInvalidationGenerationIsTenantScoped` |
| A stored policy cannot be decoded | The read fails; it is not read as an empty (match-everything) policy | [`store/abac.go`](../internal/store/abac.go) lines 26-49 |

The cache can apply a policy up to 30 seconds old to a user whose session is
still valid. It cannot revive a revoked session, because deprovision deletes
sessions directly.

Some code paths reload the user's role grants and the policies in one
snapshot (the metadata operations and client reports). They use that snapshot
for every check and also require the originating credential's own scopes. A
mismatched tenant or user, a failed load or a cancelled request refuses the
operation ([`abac.go`](../internal/control/abac.go) lines 213-236;
[`current_user_authority.go`](../internal/control/current_user_authority.go)
lines 56-90).

## Permissions

`directory.read` and `directory.write` gate the directory surface: SCIM tokens,
ABAC policies and the user and role directory. Migration `0018` creates them
and grants both to the default tenant's `admin` role. Migration `0094` and
`Roles.EnsureSystemRoles` seed every tenant. By that seed SQL, the Administrator
role holds every permission except separation-of-duty keys, and the Viewer and
Editor roles hold **every `*.read` permission except `ir.investigate`,
`diagnostics.read`, `fairness.read` and `flow.agreements.read`**
([`rbac.go`](../internal/store/rbac.go) lines 451-502). That includes
`directory.read` *(read from the seed SQL; not run against a database)*. See
[Known limits](#known-limits).

**How effective permissions are read.** The permission query joins a binding to
its role and the role's permissions, and each join must match the same
`tenant_id`, so a row that points at another tenant's role grants nothing, legacy
rows included. It also returns nothing for a user whose status is not `active`
([`permissions.go`](../internal/store/permissions.go) lines 22-45). Code that
acts for a user in the background (such as a report source) gets only a read
permission or the AI query permission, with `MFASatisfied` set to false. MFA
(multi-factor authentication) reaches a policy only from the live request that
is being served ([`current_user_authority.go`](../internal/control/current_user_authority.go)
lines 100-141).

Both permissions are honored tenant-wide only. The directory routes use the
tenant-wide check, so a role delegated to one org, team or project never
satisfies them ([`server.go`](../internal/control/server.go) lines 781-788;
`Principal.Has` in [`auth.go`](../internal/auth/auth.go) lines 148-161).

The console's cards for people, sign-in, directory sync and access rules are
readable with `directory.read`. Their write controls need `directory.write`:
granting or removing roles, saving OIDC or SAML settings, creating or revoking
SCIM tokens, and creating or deleting ABAC policies. A read-only user sees
disabled controls and is told so
([`PeopleCard.tsx`](../web/src/routes/admin/PeopleCard.tsx)). The API stays the
authorization boundary.

The **Directory sync (SCIM)** card's status reads **SCIM token configured** when the tenant has at
least one unrevoked token. That shows a credential exists. It does not show that
the IdP is set up or a sync ran. A list that failed to load reads **SCIM token
status unavailable**. An empty list, or one with only revoked tokens, reads
**Needs SCIM token** ([`ScimCard.tsx`](../web/src/routes/admin/ScimCard.tsx)).
An admin card that gets `403` shows **Permission denied**
instead of an error that suggests the service is down
([`AdminQueryError.tsx`](../web/src/routes/admin/AdminQueryError.tsx) lines 19-26).

Registering a collector and minting an [enrollment token](glossary.md#enrollment-token) need a tenant-wide
`agent.write` ([`v1.go`](../internal/control/v1.go) lines 61-62). Only three
hierarchy routes accept a scoped grant at the route edge: `GET /v1/hierarchy`
and the two child-creation routes
([`hierarchyapi.go`](../internal/control/hierarchyapi.go) lines 45-55).

## Without SCIM: in-product people and roles

A tenant without an IdP push manages membership inside the product: **Admin →
Identity & access → People and roles**, `/v1/directory/users`, `/v1/directory/roles` and
`probectl directory …`. They list users with their roles, create a person
before their first login, and grant or revoke a role at tenant, org, team or
project scope (`scope_type` and `scope_id`). All are tenant-scoped, gated by
`directory.read` and `directory.write`, and audited. Removing the tenant's last
administrator returns `409`, and so does a SCIM group change that would empty the `admin` group ([`scim.go`](../internal/control/scim.go) lines 553-569 and 587-590). SCIM group sync and manual grants write the same
`role_bindings` rows, so a SCIM re-add restores a removed binding
([`directoryapi.go`](../internal/control/directoryapi.go) lines 25-118 and
292-422). [Admin](admin.md#identity-roles-and-access-rbac) walks through it.

Role grants and bindings must reference a role of the same tenant. Composite
tenant-and-role foreign keys enforce that in the pooled schema and in physical
silos. An upgrade refuses inconsistent historical rows without deleting or
reassigning them, and an operator must fix them before retrying
([`0193`](../migrations/0193_rbac_role_tenant_references.sql) lines 6-10).


## SSO and RBAC

Login, sessions and RBAC are covered in
[Identity and access](features/identity-and-access.md), in
[Self-hosted identity provider](auth/self-hosted-idp.md) and in
[Configuration](configuration.md#sso--rbac). The order on every `/v1` request is
the one in [ABAC over RBAC](#abac-over-rbac): tenant first, then the route's
permission, then ABAC.

One fact on this page has no home elsewhere. The session activity stamp is best
effort: on a read-only standby a session still resolves and only the idle clock
pauses ([`credentiallocators.go`](../internal/store/credentiallocators.go) lines
183-192). The SCIM token's last-used stamp behaves the same way: a failed stamp
does not fail the request ([`scimtokens.go`](../internal/store/scimtokens.go)
lines 115-118).

A user created on demand at first login (JIT, an account created at first sign-in) has no
roles. That path runs only under the `single` auth profile or with the tenant's
own identity provider (IdP). Otherwise login returns `403` "identity is not
provisioned in this tenant" ([`auth.go`](../internal/control/auth.go) lines
886-898 and 948-954). See [Self-hosted identity provider](auth/self-hosted-idp.md).

## One running example

Tenant `11111111-1111-4111-8111-111111111111`, user `ada@example.com`. Each step
names the committed test that asserts the behavior. The two output blocks are
real output of the commands shown above them. The others are labelled
illustrative.

**1. Mint the token.** Run it where the control plane's database is reachable.
The token is the only standard-output line (see [Mint a token](#mint-a-token)).

```sh
probectl-control scim-token --tenant 11111111-1111-4111-8111-111111111111 --name okta
```

Give the value to the identity provider as the bearer token for
`https://<your-control-plane>/scim/v2`.

**2. The provider creates Ada.** *(Illustrative.)* `POST /scim/v2/Users` with
`userName` `ada@example.com`, `externalId` `ext-1` and department `netops`
returns `201`. A second `POST` with the same `userName` returns `409`
`uniqueness`. A `GET /scim/v2/Groups?filter=displayName eq "Administrator"` finds
the group, and a `PATCH` adds Ada's id.
[`TestSCIMUserLifecycleAndConformance`](../internal/control/scim_integration_test.go)
asserts the `201`, the `409`, the filter and the delete.

**3. The provider deactivates her.** The user `PATCH` parser accepts a valueless
`replace`, `path: "active"` with the text `"False"`, and a department path, and
it refuses an unknown path. Command and real output:

```sh
go test ./internal/scim/ -count=1 -v -run 'TestApplyUserPatchDeactivation|TestApplyUserPatchUnsupportedPathFailsClosedAUTHZ32|TestApplyUserPatchEnterpriseDepartmentAUTHZ32'
```

```text
--- PASS: TestApplyUserPatchEnterpriseDepartmentAUTHZ32 (0.00s)
--- PASS: TestApplyUserPatchUnsupportedPathFailsClosedAUTHZ32
--- PASS: TestApplyUserPatchDeactivation
ok  	github.com/ctlplne/probectl/internal/scim
```

After the commit, her sessions are deleted and her MCP tokens are revoked.
[`TestSCIMDeprovisionRevokesSession`](../internal/control/scim_integration_test.go)
logs in, deprovisions over SCIM and checks that the next `GET /v1/me` returns
`401`. It needs a Postgres database (`//go:build integration`).

*(Unverified.)* Which exact `PATCH` shape a given identity provider (Okta,
Microsoft Entra) sends is not asserted by any committed test that names the
vendor. The parser tests above cover the shapes, not the vendors.

**4. A filter the server will not run.** Only `userName eq` and `externalId eq`
(users) and `displayName eq` (groups) run. Anything else is `400`
`invalidFilter`. Command and real output:

```sh
go test ./internal/control/ -run 'TestSCIMUserFilterFailsClosedAUTHZ32|TestSCIMGroupFilterFailsClosedAUTHZ32'
```

```text
ok  	github.com/ctlplne/probectl/internal/control	(PASS for both)
```

An explicit empty value (`userName eq ""`, `externalId eq ""`, or
`displayName eq ""`) returns `400 invalidFilter`; only an absent filter lists
every resource in the authenticated tenant.

**5. A policy that stops contractors.** *(Illustrative.)* Create the policy over
the API:

```sh
probectl abac create --body '{"name":"no-contractor-write","effect":"deny","permission":"test.write","subject":{"department":"contractor"},"priority":10,"enabled":true}'
```

The route and JSON are in the OpenAPI document and
[`surfaces.go`](../internal/cli/surfaces.go) lines 128-132. The exact `--body`
flag spelling was not run. The decision order is asserted by
`TestEvaluatePriorityAndTies` and `TestAuthorizeMatrix` (cases include
`contractor_blocked_by_ABAC`, `admin_denied_cross-tenant_resource` and
`nil_principal`):

```sh
go test ./internal/auth/ -count=1 -v -run 'TestEvaluatePriorityAndTies|TestAuthorizeMatrix'
```

```text
--- PASS: TestEvaluatePriorityAndTies
--- PASS: TestAuthorizeMatrix
ok  	github.com/ctlplne/probectl/internal/auth
```

The tenant boundary fires first, then RBAC, then the policy. A higher-priority
`allow` hides a lower-priority `deny`.

## Known limits

These are facts about the code, not promises.

- **A SCIM token without a role list can grant any role.** Group `PATCH` binds
  members to any role in the tenant, including Administrator, unless the token
  [names its roles](#mint-a-token). The Administrator group cannot end without
  an active member, and its last active member cannot be deactivated or deleted.
  Treat such a token like a tenant administrator's
  credential. Store it as one and revoke it when the integration ends
  ([G7-5](guardrails.md#g7-5--tenant-boundary-plus-rbacabac-on-every-path)).
- **Cleanup remains a separate transaction.** Directory deactivation and audit
  commit before session/MCP-token cleanup. A cleanup failure returns `503` and
  the inactive user's next request is refused. Reactivation retries cleanup
  before changing status, so a surviving token cannot become usable again.
- **Every group `PATCH` conflict reports `mutability`**, and `PUT` on a user does
  not enforce `userName` ([`scim.go`](../internal/control/scim.go) lines 263-273
  and 588-590).
- **A higher-priority `allow` policy cancels a lower-priority `deny`.**
- **API creates require an explicit `enabled` boolean.** An omitted value returns
  `422`; `false` deliberately stages an inactive policy.
- **Viewer and Editor roles hold `directory.read`.** It exposes ABAC policies,
  SCIM token metadata and the user and role lists to every viewer. *(Read from the
  seed SQL; not run.)*
- **Migration `0277` retires a legacy authentication path.** The unused
  `pretenant_authenticate_scim_token` function from migration `0070` now checks
  expiry and is no longer executable by request-serving or provider roles.
  Current SCIM authentication uses a credential locator followed by a
  tenant-scoped expiry check.
- **Not built:** pull connectors for LDAP or Active Directory, SAML, SCIM `Bulk`,
  `sort` and `etag`, and `PUT` or `DELETE` of a user's role through SCIM beyond
  group membership.
