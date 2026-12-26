# Administering probectl

> - **Kind:** Operations
> - **What it is:** The day-2 guide for the person who runs a probectl [tenant](glossary.md#tenant): which roles exist and what each can read, how people get access, how single sign-on is configured, where the audit trail is, and how to keep the agents that feed the [control plane](glossary.md#control-plane) enrolled and healthy.
> - **Why it exists:** A new tenant has no administrator, a new single-sign-on user has no role, and a control plane with no enrolled agent is healthy but empty. Each gap closes through a different command, screen or route. This page names them in one place and links the page that owns each detail.
> - **Use it when:** You grant or remove access, connect an identity provider, check what a role can read, review the audit trail, decide a [break-glass](glossary.md#break-glass) request, or enroll or revoke an agent.
> - **Read before:** [Install](install.md), for a running control plane and its first-run checklist.
> - **Read after:** [Identity & access](features/identity-and-access.md), for the order in which every request is authorized; [SCIM and ABAC](scim-abac.md), for directory sync and attribute rules; and [Audit log](audit.md), for the trail itself.

## The two halves of a deployment

The control plane stores, correlates and serves telemetry. **Agents and
collectors** produce it. A control plane with no producers is a healthy, empty
database, so enrolling and revoking agents is day-2 work (see
[Operating the agent fleet](#operating-the-agent-fleet-day-2)). To stand up the
first producer, follow [Getting started](getting-started.md). [Deploying
agents](deploying-agents.md) lists every kind.

## Finding a setting in the console

**Admin & Settings** is split into sections, listed down its left side, and opens on **Agents & collectors**:

| Section | What it holds |
| --- | --- |
| Agents & collectors | The agent fleet, enrollment, collector registration, staged rollouts, flow ingest quality and device collection outcomes |
| Identity & access | People, roles, single sign-on, [SCIM](glossary.md#scim) and attribute rules, per-tenant keys, secret backends and break-glass consent |
| Inventory & topology | Routing contexts and the entity registry, interface roles, [BGP](glossary.md#bgp) routing bindings, the site hierarchy and NMS import |
| Tags | Tag definitions, rules, assignments, subject resolution and the NetBox preview |
| Data & retention | Data lifecycle (retention, export, erasure), whether AI outside probectl may receive this tenant's data, and [SIEM](glossary.md#siem) forwarding posture |
| Operations & support | Internal destinations for [alert](glossary.md#alert) deliveries, remediation proposals, the support bundle and prospect engagement |
| Editions & license | What this deployment's license unlocks |

**Find a setting** above the list narrows it by what each section contains: type `scim`, `netbox` or `license`. Each section has its own address (`/ui/admin?section=identity`), so a link can open the right one ([`adminSectionList.ts`](../web/src/routes/admin/adminSectionList.ts)).

## How a request is decided

A request carries one credential, and the credential names exactly one tenant.
Isolation between tenants is enforced at the storage layer, not in handler code
([Tenant isolation models](isolation.md),
[Tenant isolation at the storage layer](security/tenant-isolation.md)). On top
of that, every `/v1` route except one runs these checks in order, and the first
refusal ends the request
([`requirePermissionMode`](../internal/control/auth.go) lines 642-675):

| Order | Check | A refusal |
| --- | --- | --- |
| 1 | The caller's tenant is not suspended, offboarded or quarantined. | `403` for suspended or offboarded, and `503` for quarantined. `503` "tenant lifecycle state is temporarily unavailable" when the state cannot be read. |
| 2 | Only when `PROBECTL_REQUIRE_MFA` is on: the session carries a second factor. | `403`, "multi-factor authentication required". |
| 3 | Role-based access control ([RBAC](glossary.md#rbac-and-abac)): the caller holds the permission the route names. | `403`. |
| 4 | Attribute-based access control ([ABAC](glossary.md#rbac-and-abac)): no tenant policy denies that permission. | `403`. |

The control plane loads permissions on every request, so a grant or removal
takes effect on the person's next request
([`middleware.go`](../internal/auth/middleware.go) lines 66-90).
[Identity & access](features/identity-and-access.md) explains the order.

**The exception.** `POST /v1/audit/ir/{event_ref}/reveal` runs the tenant check,
then requires a second factor whatever `PROBECTL_REQUIRE_MFA` says, then the
`ir.investigate` permission
([`server.go`](../internal/control/server.go) lines 785-787,
[`irattribution.go`](../internal/control/irattribution.go) lines 93-140).
Without a license that opens the [provider plane](glossary.md#provider-plane), the route answers `404`,
because no investigator is attached
([`irattribution.go`](../internal/control/irattribution.go) lines 99-100,
[`ee_attach.go`](../cmd/probectl-control/ee_attach.go) lines 271-298).

## Identity, roles, and access (RBAC)

RBAC gives each user roles, and each role a set
of permission keys such as `audit.read`.

### How people sign in

The default mode, `PROBECTL_AUTH_MODE=session`, signs people in through your
identity provider with OpenID Connect ([OIDC](glossary.md#sso)) single sign-on
([SSO](glossary.md#sso)). Tenant users have no password in probectl: the only
password column in any migration belongs to the operators of the [provider plane](glossary.md#provider-plane)
([`0024`](../migrations/0024_provider_plane.sql) line 23). Mode `dev` gives every
request every permission with no authentication. Release binaries refuse to
start with it, and a `devauth` build also needs `PROBECTL_DEV_AUTH_ACK` and a
loopback bind ([`builders.go`](../cmd/probectl-control/builders.go) lines
136-166). Both keys are in [Configuration](configuration.md#sso--rbac).

A login grants no role. Where first-login provisioning is allowed, a new SSO
user is created with no roles, and every scoped route answers `403` until an
administrator grants one. First-login provisioning is allowed under the
`single` deployment profile, when no profile is set, or when the login used the
tenant's own identity provider. Otherwise the login returns `403`, "identity is not provisioned in
this tenant", and the person must exist first
([`auth.go`](../internal/control/auth.go) lines 888-898 and 950-954). How a login
is matched to an account is in [Self-hosted identity
provider](auth/self-hosted-idp.md#how-a-login-is-matched-to-an-account). Two
more refusals are `401`: linking a pre-existing account needs the provider to
report `email_verified` as true ("sso identity binding refused"), and an account
that is not active gets "account is not active" (lines 783-806, 932-936 and 973).
`GET /v1/me`, or `probectl me show`, returns the caller's tenant and effective
permissions. The name is shown only to a user with a tenant-wide permission. A user with no
permission, or with only scoped grants, sees the tenant ID but not its name
([`auth.go`](../internal/control/auth.go) lines 1086-1101).
`licensed_surfaces` lists the licensed features this server answers for, so the
console never asks for one that is not there. It is empty in the free edition.

### The system roles

Every tenant has `admin`, `editor` and `viewer`. The [provider
plane](glossary.md#provider-plane) seeds them when it publishes a tenant
([`provider.go`](../ee/provider/provider.go) lines 155-160),
`probectl-control bootstrap-admin` seeds them again for an older tenant
([`EnsureSystemRoles`](../internal/store/rbac.go) lines 451-482), and
migration [`0094`](../migrations/0094_system_roles_every_tenant.sql) backfilled
tenants that already existed. `ir-investigator` is not seeded for every tenant.
It exists only in a tenant that existed when migration
[`0081`](../migrations/0081_ir_investigator_permission.sql) ran, or where a [SCIM](glossary.md#scim)
group with that slug has been created. The table is the state after the last migration
that touches these grants, and it is the same in every tenant
([`rbac.go`](../internal/store/rbac.go) `EnsureSystemRoles`,
[`0300`](../migrations/0300_system_roles_match_in_every_tenant.sql)).

| Role | Permissions it holds |
| --- | --- |
| `admin` | Every permission in the catalog except `ir.investigate`. |
| `editor` | Every `.read` permission except `diagnostics.read`, `fairness.read` and `flow.agreements.read`, plus `ai.query`, `test.write`, `alert.write`, `incident.write` and `metrics.write`. |
| `viewer` | The same `.read` permissions as `editor`, plus `ai.query`, which runs the traffic explorer and the assistant and changes nothing. |
| `ir-investigator` | `ir.investigate` only, where the role exists. The directory [API](glossary.md#api) (application programming interface) refuses to create or bind it (`403`). It is granted through [SCIM](glossary.md#scim) (System for Cross-domain Identity Management) group membership, or with `bootstrap-admin -role ir-investigator` (lines 94-100 of `bootstrap_admin.go`). |

What that means in practice:

- **`viewer` and `editor` can read the audit trail and the directory.** The rule
  "every `.read` key" includes `audit.read` and `directory.read`
  ([`0094`](../migrations/0094_system_roles_every_tenant.sql) lines 26-38). They
  can list every person and role, the SCIM token metadata, the ABAC policies and
  the tenant's identity-provider settings
  ([`v1.go`](../internal/control/v1.go) lines 207-208 and 233-246), and the
  audit trail shows every actor's email and client address. Weigh that when you
  assign these roles.
- **Only `admin` holds the administrative writes:** `directory.write`,
  `security.keys`, `lifecycle.export`, `lifecycle.erase`, `org.write`,
  `agent.write` and `audit.export`. `editor` adds only `test.write`,
  `alert.write`, `incident.write` and `metrics.write`.
- **One seeded key has no route behind it.** No handler checks `audit.export`.
  The audit read route needs `audit.read`, and `?export=true` only records an
  `audit.export` entry
  ([`audit.go`](../internal/control/audit.go) lines 161-174). Whoever may read
  the log can copy it, so a second key on the recorded download would only make
  people use the unrecorded way.
- **Every tenant has the same three roles.** Before v0.7.11 the default tenant
  differed: only there could a `viewer` or `editor` use `ai.query`, and an older
  tenant's `admin` could lack `governance.write`. Migration 0300 adds what was
  missing and takes nothing away.
- **A custom role holds nothing.** A SCIM group creates a role with no
  permissions. The exception is a group whose slug is `ir-investigator`: a
  database trigger ([`0081`](../migrations/0081_ir_investigator_permission.sql)
  lines 83-100, which also creates the role) and the group-create handler
  ([`scim.go`](../internal/control/scim.go) lines 399-410) both give it
  `ir.investigate`. No route grants a permission to a role.
- **A siloed tenant keeps its role tables in its own schema.** Migration 0300
  brings those in line too.

### Grant the first administrator

An SSO user starts with no role, so you grant the first administrator from the
control host, which has database access. The example tenant is
`11111111-1111-4111-8111-111111111111`:

```sh
probectl-control bootstrap-admin -tenant 11111111-1111-4111-8111-111111111111 \
  -email ada@example.com
```

The flags are `-tenant` (default: the default tenant), `-email` (required),
`-role` (default `admin`) and `-display-name`. In one tenant transaction the
command creates the user row if the person has not logged in yet, seeds the
system roles, binds the role at tenant scope and appends an `rbac.bind` audit
event with the actor `system:bootstrap-admin`
([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go) lines
51-110). The bind is idempotent, but each run appends one more audit event. The
command accepts any role slug that exists in the tenant, `ir-investigator`
included, because it is a control-host action and the directory API's refusal
(`directoryapi.go` lines 228-232, 247-258 and 305-311) does not apply to it. Like
every `probectl-control` subcommand it loads the control plane configuration
first. Without that configuration you see this real output:

```text
probectl-control: load config: PROBECTL_SESSION_HMAC_KEY is required and must be exactly 32 bytes (64 hex chars) for production session-cookie deployments (PROBECTL_AUTH_MODE=session under the single deployment profile)
PROBECTL_DATABASE_URL is required (postgres:// or postgresql:// URL); no default credential ships
```

The first-run checklist is in [Install](install.md#first-run-checklist).

### People and roles inside the product

A tenant administrator (`directory.write`) manages people and roles with no
SCIM, no control-host access and no SQL:

| Surface | How |
| --- | --- |
| UI | **Admin & Settings → Identity & access → People and roles**. The **Grant a role** form takes an email, a role and a scope. Somebody new is added, and the page shows what to send them: where to sign in, and with which login. probectl keeps no passwords, so that login has to know them too. The table lists each person, and each role on a person has a remove button ([`PeopleCard.tsx`](../web/src/routes/admin/PeopleCard.tsx)). |
| API | `GET` and `POST /v1/directory/users`, `GET /v1/directory/roles`, `POST /v1/directory/users/{id}/roles`, `DELETE /v1/directory/users/{id}/roles/{role}` |
| CLI | `probectl directory users`, `roles`, `create-user`, `grant <id>`, `revoke <id> <role>` |

The CLI reads `PROBECTL_API_URL`, `PROBECTL_API_TOKEN` and `PROBECTL_TENANT`.
Against a control plane that is not running, the real output is:

```text
$ probectl directory users
error: request failed: Get "https://localhost:8443/v1/directory/users": dial tcp [::1]:8443: connect: connection refused
```

Create a person who has not logged in yet, then grant an existing person a role:

```sh
probectl directory create-user --body '{"email":"grace@example.com","role":"viewer"}'
probectl directory grant <user-id> --body '{"role":"editor"}'
```

What the code does ([`directoryapi.go`](../internal/control/directoryapi.go)):

- **Lists come in pages of up to 500 rows** (`limit`), with the `total` and a
  `next_cursor` to pass as `after`. The console reads every page.
- **Every change is audited** as `directory.user_create`, `directory.role_bind`
  or `directory.role_unbind`, in the same tenant transaction as the change.
- **The last administrator cannot be removed.** Removing the only tenant-wide
  `admin` binding returns `409`. A delegated `admin` does not count
  (lines 410-418; [`rbac.go`](../internal/store/rbac.go) lines 369-372).
- **RBAC stays deny-by-default.** A person whose last role is removed can read
  nothing.
- **Manual grants and SCIM group sync write the same `role_bindings` rows.** A
  SCIM re-add restores a role that someone removed by hand.

**Delegated administration.** Add `scope_type` (`org`, `team` or `project`) and
`scope_id` to a grant, for example `{"role":"admin","scope_type":"org","scope_id":"<org id>"}`.
The branch must exist in the caller's tenant (`404` otherwise). Delegations
appear per person under `scoped_roles`. Only three routes accept a scoped grant
at the route edge: `GET /v1/hierarchy` and the two that create a team or a
project ([`hierarchyapi.go`](../internal/control/hierarchyapi.go) lines 45-55).
Every other route, the directory and SCIM tokens included, needs the permission
tenant-wide. The hierarchy is in [Identity &
access](features/identity-and-access.md#hierarchy-and-delegated-administration).

### Directory sync, SCIM tokens and attribute rules

An identity provider can create and remove users and map groups to roles over
[SCIM](glossary.md#scim) 2.0 at `/scim/v2/...`, authenticated by a per-tenant
bearer token. The **Directory sync (SCIM)** card creates and revokes those
tokens: `/v1/directory/scim-tokens`, or `probectl scim tokens`, `create-token`
and `revoke-token <id>`. A token can be limited to the roles you name, and then
cannot touch an administrator. The control plane shows the plaintext once and stores
only its hash. The token and its `directory.scim_token_create` audit event
commit together ([`scimtokensapi.go`](../internal/control/scimtokensapi.go) lines
66-135). ABAC policies are at `/v1/abac/policies` and `probectl abac list`,
`create` and `delete <id>`. Both need `directory.read` to read and
`directory.write` to change. Routes, filters, the deprovision path and the
policy fields are in [SCIM and ABAC](scim-abac.md).

The last-administrator check runs on the directory API and on a SCIM group
`PATCH`. Two SCIM user paths skip it: `DELETE /scim/v2/Users/{id}`, and a user
`PATCH` or `PUT` with `active:false`. The second deprovisions the person and
revokes their sessions, but the `admin` binding stays
([`scim.go`](../internal/control/scim.go) lines 263-362). Either path on the only
administrator leaves the tenant with no working one.

### API tokens

**Admin → Identity & access → API tokens** makes, lists and revokes tokens for
scripts and other tools. Say what the token is for, and it gets the least that this
needs: reading everything you can read, measurements and traffic for
[Grafana](glossary.md#grafana), tests and alert rules for
[Terraform](glossary.md#terraform), or everything you may do. The token is shown once,
with the call, the data source or the settings to paste. The list shows what each
token may do and when it was last used. **Revoke** stops it at once.

The API and the CLI do the same:

`POST`, `GET` and `DELETE /v1/api-tokens`, or `probectl api-tokens create`,
`list` and `revoke <id>`, mint, list and revoke bearer tokens for scripts. They
need `security.keys`, which only `admin` holds
([`v1.go`](../internal/control/v1.go) lines 192-194). The secret is returned
once. The lifetime is 90 days unless the request sets `expires_in_hours`, and
365 days at most ([`apitokensapi.go`](../internal/control/apitokensapi.go) lines
28-33 and 131-141). Creating and revoking a token append `apitoken.create` and
`apitoken.revoke` after the change commits. If that append fails, the control
plane logs a warning and the change stands (lines 154-157 and 205-208). Scopes
are in [Identity & access](features/identity-and-access.md#api-tokens). With
`PROBECTL_REQUIRE_MFA` on, a bearer token carries no second factor, so every
`/v1` call that uses one returns `403`
([`mcp.go`](../internal/control/mcp.go) lines 821-824,
[`auth.go`](../internal/control/auth.go) lines 658-660).

## Break-glass requests (MSP-hosted tenants)

If a managed service provider ([MSP](glossary.md#msp)) hosts your probectl, its
operators have no standing access to your telemetry. When one needs to look, they
request a time-bounded grant, and you decide. The **Break-glass requests** card
on **Admin & Settings** lists each request with its state, and has **Approve**,
**Deny** and **Revoke** ([`ConsentCard.tsx`](../ee/web/provider/ConsentCard.tsx)).
The card hides itself on a deployment with no [provider
plane](glossary.md#provider-plane).

The three routes behind it, `GET /provider/v1/consent`, `POST
/provider/v1/consent/{id}` and `POST /provider/v1/consent/{id}/revoke`, all need
`directory.write` and pass the ABAC check, with your tenant session
([`handler.go`](../ee/provider/handler.go) lines 49-51 and 227-232). What a grant
can reach and how it is audited is in [Provider
plane](provider-plane.md#break-glass-the-only-path-to-tenant-telemetry).

## The audit trail

Configuration changes and logins go to a **hash-chained, tamper-evident** audit
log scoped to your tenant. [Audit log](audit.md) is the home for how the chain
works, what is recorded, and how to read and verify it. Provider and
break-glass actions go to a separate provider stream. As an administrator:

- Open **Audit** in the console to filter events and select **Check for tampering**.
  The read and verify routes, `audit.read` and the CLI are in [Audit log](audit.md).
- A fetch with `?export=true` appends one `audit.export` entry, and returns no
  data if it cannot record it
  ([`audit.go`](../internal/control/audit.go) lines 161-174).

**Erased subjects.** Erasing a person does not rewrite old rows. It appends a
`privacy.subject_erase` marker, and the same transaction stores a one-way hash
of the subject in `audit_subject_erasures`. Reads then replace matching
identifiers with `[erased-subject]` and keep `seq`, `prev_hash` and `hash`
([`privacy.go`](../internal/audit/privacy.go) lines 41-66,
[`0077`](../migrations/0077_audit_subject_erasures.sql)). Request one with `POST
/v1/lifecycle/subjects/erase` (`lifecycle.erase`). See
[Audit log](audit.md#erased-subjects).

### Exporting to a SIEM

`GET /v1/audit?after=<cursor>` is a pull cursor: advance `after` to the last
`seq` you consumed. For push delivery to a security information and event management ([SIEM](glossary.md#siem)) system, the formats
(`syslog`, `cef`, `ecs` and `otlp`, chosen with `PROBECTL_SIEM_FORMAT`), the
cursor and the failure modes are in [SIEM export](siem.md); each format name is
defined there. Export applies the
same subject-erasure projection as the API reader.

## SSO (OIDC)

Configure the deployment fallback identity provider with
`PROBECTL_OIDC_ISSUER`, `PROBECTL_OIDC_CLIENT_ID`, `PROBECTL_OIDC_CLIENT_SECRET`
and `PROBECTL_OIDC_REDIRECT_URL` (`https://HOST/auth/callback`), and add
`PROBECTL_OIDC_CA_FILE` for a private certificate authority. Register the
callback with the provider. Login begins at `GET /auth/login`, the callback is
`GET /auth/callback` and logout is `POST /auth/logout`
([`server.go`](../internal/control/server.go) lines 728-730). Every key and
default, including `PROBECTL_SESSION_TTL` and `PROBECTL_SESSION_IDLE_TIMEOUT`,
is in [Configuration](configuration.md#sso--rbac).

**A tenant can use its own provider.** A tenant administrator
(`directory.write`) sets it in the card **Your own login: OpenID Connect**, with
`PUT /v1/identity/settings`, or with `probectl identity settings` and `set-settings`
([`tenantidpapi.go`](../internal/control/tenantidpapi.go)):

| Field | Rule |
| --- | --- |
| `issuer`, `redirect_url` | Absolute `https` URLs with no credentials and no fragment. |
| `client_id` | Required. |
| `client_secret` | Write-only. Required when you create the override, and again when you change the issuer. A blank value keeps the stored secret. |
| `scopes` | At most 16, and `openid` must be one. Omitted means `openid`, `email`, `profile`. |
| `enabled` | Defaults to true. |
| `flags` | At most 32 boolean entries. |

- **The secret is sealed.** The store seals it per tenant with [envelope encryption](glossary.md#envelope-encryption) and refuses to
  save a secret it could not seal (`503`)
  ([`tenantidp.go`](../internal/store/tenantidp.go) lines 105-135). `GET
  /v1/identity/settings` returns `client_secret_configured` and never the
  secret. With no tenant row it describes the deployment fallback.
- **The row is tenant-isolated.** The `tenant_idp` table has forced
  [RLS](glossary.md#rls) (the database filters each row by tenant) from its first migration
  ([`0055`](../migrations/0055_tenant_idp.sql) lines 22-23). Saving the settings
  and the `identity.idp_update` audit event happen in one tenant transaction.
- **Which provider wins.** An enabled tenant row wins. An absent or disabled row
  uses the deployment fallback. An enabled row that fails validation refuses
  the login with `503` "tenant SSO configuration is invalid", and one that cannot
  be read gives `503` "tenant SSO configuration is unavailable". Neither falls
  back to the shared provider
  ([`auth.go`](../internal/control/auth.go) lines 209-252).
- **A tenant issuer must resolve to a public address.** The deployment issuer
  may sit on a private network. See [Self-hosted identity
  provider](auth/self-hosted-idp.md#where-the-idp-may-live).

**Sessions.** The session cookie is `probectl_session`, `HttpOnly`,
`SameSite=Lax`, and `Secure` when the process or its edge serves Transport Layer Security ([TLS](glossary.md#tls))
([`manager.go`](../internal/auth/manager.go) lines 226-236,
[`config.go`](../internal/config/config.go) line 2405). The browser holds an
opaque token and the database holds a keyed hash. A session rotates when the
person's permissions change.

**Signing out** ends the session here. The sign-in with your identity provider goes
on in that browser, so the next sign-in may ask for no password. The console says so,
and offers the provider's own page for signing out, if the provider names one
(`end_session_endpoint` in its metadata). On a computer that several people use, sign
out there too ([`auth.go`](../internal/control/auth.go), `companySignOut`).

**Multi-factor authentication** comes from the provider. The control plane reads
the ID token (the signed proof of login that the provider returns) and its `amr`
and `acr` claims (the authentication-method and authentication-context claims, which say how the person proved who they are), and sets one flag
([`oidc.go`](../internal/auth/oidc.go) lines 186 and 205-245). It runs no second
factor of its own for tenant users. `PROBECTL_REQUIRE_MFA` refuses sessions
without the flag. Failed logins count against `PROBECTL_AUTH_RATE_*`.

## Other tenant settings

| Setting | UI card, API, permission, CLI | Home |
| --- | --- | --- |
| Organizations, teams, projects | **Organizations, teams and projects**; `GET /v1/hierarchy`, `POST /v1/hierarchy/orgs`; `org.read`, `org.write`; `probectl hierarchy` | [Identity & access](features/identity-and-access.md#hierarchy-and-delegated-administration) |
| AI outside probectl | **AI outside probectl**; `GET` and `PUT /v1/ai/consent`; `governance.read`, `governance.write`; `probectl ai consent`, `probectl ai set-consent` | [Remote-AI egress](ai-egress.md#turning-it-on) |
| Data governance policy | `GET` and `PUT /v1/governance/policy`; `governance.read`, `governance.write`; `probectl governance` | [Governance](governance.md) |
| Retention, export, erasure | **Data lifecycle**; `/v1/lifecycle/...`; `lifecycle.export`, `lifecycle.erase`; `probectl lifecycle` | [Data retention](data-retention.md) |
| Encryption keys | **Encryption keys**; `/v1/security/keys`; `security.keys`; `probectl key` | [BYOK](byok.md), [Secrets](secrets.md) |
| Isolation posture (read) | `GET /v1/isolation/status`; `tenant.read`; `probectl isolation status` | [Tenant isolation models](isolation.md) |
| Create, suspend, offboard a tenant | Provider plane: `/provider/v1/tenants`; `probectl tenant` | [Provider plane](provider-plane.md#tenant-lifecycle), [Provider console](provider-console.md) |

The routes and keys are in [`v1.go`](../internal/control/v1.go) lines 85-89 and
179-204.

## Operating the agent fleet (day-2)

An agent is useless until it holds a short-lived mutual TLS
([mTLS](glossary.md#mtls)) client certificate, called an
**[SVID](glossary.md#spiffe)** (a verifiable identity document). Its Secure
Production Identity Framework For Everyone ([SPIFFE](glossary.md#spiffe)) name
holds both its tenant and its agent ID. Without the certificate, the control
plane refuses the connection at the TLS handshake (the opening exchange that sets up the encrypted connection)
([`mtls.go`](../internal/crypto/mtls.go) lines 111 and 125). The agent generates
its private key on its own host and sends only a certificate request, so the
key never leaves that host
([`identity.go`](../internal/agent/identity.go) lines 169-190).
[Agent enrollment](agent/enrollment.md) is the home for the full lifecycle.

**What the fleet status means.** `online` is a claim about now. An agent reads
`online` only while its last heartbeat, or for a bus collector its last
tenant-verified batch, is inside a five-minute window. A longer gap reads
`offline`, and an agent that never checked in after enrollment reads
`registered`. [gRPC](glossary.md#grpc) agents heartbeat every 30 seconds by
default. A collector's verified batch counts as its heartbeat, recorded at most
once a minute ([`agents.go`](../internal/store/agents.go) lines 213-235,
[`tenantverify.go`](../internal/pipeline/tenantverify.go) lines 225-232,
[`config.go`](../internal/agent/config.go) line 473).

The **Agents** card on **Admin & Settings** shows per agent its status, version
and test-set sync, and a button that opens its details: the certificate and until
when it is valid, what the agent can do, its rollout cohort, its last failure and
the next safe action. The **Add a test agent** and **Register
collector** buttons need `agent.write`
([`AdminPage.tsx`](../web/src/routes/admin/AdminPage.tsx)). The operator
touchpoints:

| Task | Command or route | Needs | Home |
| --- | --- | --- | --- |
| Mint a one-time [enrollment token](glossary.md#enrollment-token) | `probectl-control enroll-token -tenant <uuid> [-agent <id>] [-name <label>] [-ttl 1h]`, or `POST /v1/agents/enroll-tokens`, or `probectl agent enroll-token` | database access, or `agent.write` | [Step 1](agent/enrollment.md#step-1-mint-an-enrollment-token) |
| Redeem it on the agent host | `probectl-agent enroll --server ... --token-stdin --expected-tenant <uuid> --dir ...` with `--ca-pin` or `--ca-file` | the token | [Step 2](agent/enrollment.md#step-2-redeem-the-token-on-the-sensor-host) |
| Register a collector (flow, device and other planes) | **Register collector** button, or `POST /v1/collectors/register` | `agent.write` | [Deploying agents](deploying-agents.md) |
| Revoke a compromised agent | `probectl-control revoke-agent -tenant <uuid> -agent <id>` (a running control plane refuses its handshakes within 30 seconds), or `POST /v1/agents/{id}/revoke` or `probectl agent revoke <id>` (the push is immediate only on the replica that handles the call; the others reload within 30 seconds) | database access, or `agent.write` | [Revoking an agent](agent/enrollment.md#revoking-an-agent) |
| Roll a new version out in waves | `probectl rollout create`, `advance`, `verify`, `halt`, `resume` | `agent.write` | [Staged fleet rollout](ops/fleet-rollout.md) |

Rotation runs on its own once `identity.server` is set in the agent
configuration ([Rotation](agent/enrollment.md#rotation)). Watch the agent log
for `agent SVID rotated` and for `identity rotation FAILED`, which means the
agent retries and its identity is refused once it expires
([`identity.go`](../internal/agent/identity.go) lines 642-646). Each renewal
appends the audit action `agent.identity.rotated`. There is no agent
self-update: the control plane plans and verifies waves, and your orchestrator
pushes the new version.

## Transport posture

The shipped deployments serve HTTPS at the application listener and public
edge, and the agent transport is mTLS with a tenant-bound identity. See
[Install](install.md) and [Hardening](hardening.md).

## Failure modes

| You see | Cause | Fix |
| --- | --- | --- |
| `403` "identity is not provisioned in this tenant" | The login used the deployment provider, the deployment profile is not `single`, and the person has no row. | Create the person with `probectl directory create-user`, or push them over SCIM, then log in again. |
| A new user is denied everything | A first-login user has no role. | Grant one. `probectl me show` lists the effective permissions. |
| `409` "cannot remove the last administrator of the tenant" | The directory API protects the only tenant-wide `admin`. | Grant `admin` to another person first. |
| `403` "the ir-investigator role is a separation-of-duty group" | The directory API never creates or binds that role. | Assign it through a SCIM group, or `bootstrap-admin -role ir-investigator`. |
| Every API call returns `403` "multi-factor authentication required" | `PROBECTL_REQUIRE_MFA` is on, and the caller is a bearer token or a single-factor session. | Sign in through a provider that asserts a second factor. A bearer token cannot satisfy it. |
| Login returns `503` "tenant SSO configuration is invalid" | The tenant's enabled provider row fails validation. | Fix it with `PUT /v1/identity/settings`, or disable it to use the deployment fallback. |
| Login returns `503` "tenant SSO configuration is unavailable" | The enabled row exists but the store could not read it. | Retry. If it persists, check the database and the control plane log. |
| Login returns `401` "sso identity binding refused" or "account is not active" | The provider did not verify the email, a second subject claims a bound account, or the account is deprovisioned. | Have the provider assert `email_verified`, or reactivate the person. See [Self-hosted identity provider](auth/self-hosted-idp.md#how-a-login-is-matched-to-an-account). |
| `PUT /v1/identity/settings` returns `503` | The deployment has no envelope encryption, so the secret cannot be sealed. | Configure at-rest encryption ([Secrets](secrets.md#envelope-encryption-at-rest)). |
