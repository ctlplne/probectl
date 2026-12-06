# Identity & access

> - **Kind:** Concept
> - **What it is:** The map of how probectl decides who a caller is and what that caller may do: sign-in, sessions, [API](../glossary.md#api) tokens, roles, attribute policies, directory provisioning and the organization hierarchy. Each part has a detail page. This page shows how the parts fit and which page owns each fact.
> - **Why it exists:** One wrong grant lets one customer read another customer's data. Every protected route runs the same ordered checks, so this page states that order once and the detail pages do not have to repeat it.
> - **Use it when:** You are connecting a login provider, handing out access, reviewing how a request is authorized, or looking for the page that owns an identity setting.
> - **Read before:** [Tenancy & hard isolation](tenancy.md), for the [tenant](../glossary.md#tenant) boundary that every check on this page sits inside.
> - **Read after:** [Self-hosted / air-gapped OIDC IdP](../auth/self-hosted-idp.md) for the login setup, then [SCIM and ABAC](../scim-abac.md) for directory sync and attribute policies.

## How a request is decided

A request carries one of two credentials. A browser sends the **session
cookie** it received at login. A script, the `probectl` command-line tool or an
[MCP](../glossary.md#mcp) client sends an `Authorization: Bearer` token. A **bearer token** is a secret string that
authenticates whoever presents it. The
[control plane](../glossary.md#control-plane) turns the credential into a
**principal**: exactly one tenant, the permissions that the user's roles grant,
and the user's attributes ([`Principal`](../../internal/auth/auth.go), line 103).
The tenant comes from the credential. A bearer token whose tenant differs from
an `X-Probectl-Tenant` header is refused
([`auth.go:506`](../../internal/control/auth.go)). If the control plane cannot
load the user's attributes, it returns no principal and the request fails as
unauthenticated ([`auth.go:549-566`](../../internal/control/auth.go)).

A protected route then runs these checks in order
([`requirePermissionMode`](../../internal/control/auth.go), line 641, and
[`Decide`](../../internal/auth/abac.go), line 144). The first refusal ends the
request.

```text
credential → principal (one tenant, permissions, attributes)       no principal → 401
  1. tenant lifecycle: a suspended or offboarded tenant is refused
  2. MFA, only when PROBECTL_REQUIRE_MFA is true                    single factor → 403
  3. tenant boundary: a resource of another tenant is refused       403, before RBAC
  4. RBAC: the principal must hold the route's permission           403 missing permission
  5. ABAC: the highest-priority matching policy is not a deny       403 denied by policy
  → the handler runs
```

Steps 1 and 2 are at [`auth.go:650-659`](../../internal/control/auth.go), and
[`tenantstatus.go:169-173`](../../internal/control/tenantstatus.go) lists the refused states.
Steps 3 to 5 are in [`Decide`](../../internal/auth/abac.go) (lines 144-165), and
[`authorize`](../../internal/control/abac.go) (line 271) maps each refusal to
its status. If the tenant's policy set cannot be read, the request fails with
503 instead of running without policies
([`abac.go:236-242`](../../internal/control/abac.go)).

Beneath these checks the database enforces the boundary a second time. The
hierarchy reads and the identity handlers run through `tenancy.InTenant`
([`hierarchyapi.go:56-57`](../../internal/control/hierarchyapi.go),
[`scim.go:145-147`](../../internal/control/scim.go)), so tenant isolation is
enforced at the storage layer, not in handler code.
[Tenant isolation models](../isolation.md) is the home of that mechanism, and
[RLS](../glossary.md#rls) is its glossary entry. The identity tables are
covered too: `tenant_idp` has forced RLS from its first migration
([`0055_tenant_idp.sql:22-23`](../../migrations/0055_tenant_idp.sql)).
[SCIM](../glossary.md#scim) provisioning is scoped the same way: every SCIM handler runs inside
`inTenantID`, which calls `tenancy.InTenant` for the tenant its bearer token
selected ([`scim.go:145-147`](../../internal/control/scim.go)), so provisioning is
scoped by tenant isolation enforced at the storage layer ([RLS](../glossary.md#rls)).

## The parts and their homes

| Part | What probectl does | Detail page |
| --- | --- | --- |
| Single sign-on ([SSO](../glossary.md#sso)) | Runs the OpenID Connect ([OIDC](../glossary.md#sso)) authorization-code flow with [PKCE](../glossary.md#pkce) (Proof Key for Code Exchange), through one identity provider per tenant. A deployment-wide provider is the fallback. | [Self-hosted / air-gapped OIDC IdP](../auth/self-hosted-idp.md), [SSO (OIDC) in the admin guide](../admin.md#sso-oidc) |
| Sessions | Keeps a server-side session per login. The browser holds an opaque token. The database holds a hash of it. | [SSO & RBAC in Configuration](../configuration.md#sso--rbac) |
| API tokens | Mints bearer tokens for scripts and MCP clients. | [Mint a token](../mcp.md#mint-a-token), [Getting started, step 2](../getting-started.md#step-2-mint-the-first-api-token) |
| Roles ([RBAC](../glossary.md#rbac-and-abac)) | Grants permissions through roles bound to users. | [Roles in the admin guide](../admin.md#identity-roles-and-access-rbac) |
| Attribute policies ([ABAC](../glossary.md#rbac-and-abac)) | Lets a tenant add deny rules on top of RBAC. | [SCIM and ABAC](../scim-abac.md) |
| Directory sync ([SCIM](../glossary.md#scim)) | Lets an identity provider create, update and remove users and map groups to roles. | [SCIM and ABAC](../scim-abac.md) |
| Hierarchy and delegated administration | Groups a tenant into organizations, teams and projects. | [below](#hierarchy-and-delegated-administration) |
| Audit | Records logins, failures, token and policy changes. | [Audit log](../audit.md) |

Every login, logout and failed login writes to the tenant's tamper-evident
audit stream (`auth.login`, `auth.logout`, `auth.login_failed`:
[`auth.go:978`](../../internal/control/auth.go),
[`auth.go:1047-1076`](../../internal/control/auth.go),
[`audit.go:112`](../../internal/control/audit.go)). So do token, policy,
directory and identity-settings changes
([`audit_policy.go:490-547`](../../internal/control/audit_policy.go)).
No edition gates any of these parts: [`internal/license`](../../internal/license/)
has no feature entry for SSO, SCIM, RBAC or ABAC, so [Editions](../editions.md)
does not list them.

## Accounts and multi-factor authentication

- **Tenant users have no password in probectl.** The only password column in
  any migration belongs to provider operators
  ([`0024_provider_plane.sql:23`](../../migrations/0024_provider_plane.sql)).
  Tenant users sign in through OIDC. An **identity provider** ([IdP](../glossary.md#idp)) is the system
  that owns the user directory and the login page. After a login it hands
  probectl an **ID token**: a signed statement made of **claims**, which are named
  facts about the user such as `email` or `amr`. SAML (Security Assertion Markup Language)
  login is not supported: no source file under `internal`, `cmd`, `ee`,
  `migrations` or `web/src` mentions it.
- **Provider operators are a separate domain.** An operator needs a password of
  at least 12 characters and a [TOTP](../glossary.md#totp) code on every login,
  with no password-only path
  ([`service.go:473`, `503-506`](../../ee/provider/service.go)). They do not sign
  in to tenant data. [Provider plane](../provider-plane.md) is the home.
- **For tenant users, multi-factor authentication ([MFA](../glossary.md#mfa)) is the identity
  provider's claim.** The control plane reads the ID token's `amr` and `acr`
  claims and sets one flag ([`oidc.go:173`, `186-230`](../../internal/auth/oidc.go)).
  The flag becomes the `mfa` attribute that ABAC policies can test. A directory
  value cannot forge it ([`auth.go:599-606`](../../internal/control/auth.go)).
- **`PROBECTL_REQUIRE_MFA` refuses single-factor callers.** The key is in
  [Configuration](../configuration.md). A bearer token never carries the flag
  ([`mcp.go:785`](../../internal/control/mcp.go)), so with the key on, every
  `/v1` request that uses a bearer token gets 403, and the MCP listener refuses
  every token ([`mcp.go:747-749`](../../internal/control/mcp.go)).

## Where roles come from

A login grants no role. A first-time SSO user is created with no roles where
first-login provisioning (JIT) is allowed, and is denied every scoped
resource until someone grants access ([`auth.go:949-958`](../../internal/control/auth.go)).
JIT is allowed under the `single` deployment profile, or when the login used the
tenant's own IdP ([`auth.go:887-893`](../../internal/control/auth.go)). The full rule is in [Self-hosted / air-gapped OIDC IdP](../auth/self-hosted-idp.md).
probectl reads no `groups` claim from the ID token
([`oidc.go:145-156`](../../internal/auth/oidc.go) is the whole claim set), so a
group revoked at the identity provider cannot keep working through a stale
token. Roles arrive in one of three ways:

1. **SCIM group sync.** A SCIM group maps to a role and its members become role
   bindings. A deactivation or delete attempts to revoke the user's sessions and API tokens
   in the same request. A failed revocation is only logged as a warning
   ([`scim.go:299`, `318`, `324-333`](../../internal/control/scim.go)). When the
   revocation succeeds, the user's next request fails.
2. **A tenant administrator** grants a role in the product: **Admin → Identity
   → People & roles**, `/v1/directory/users`, or `probectl directory`
   ([`v1.go:246-250`](../../internal/control/v1.go)). The last administrator of a
   tenant cannot be removed ([`directoryapi.go:379`](../../internal/control/directoryapi.go)).
3. **`probectl-control bootstrap-admin`**, from the control host, for the first
   administrator ([Getting started, step 1](../getting-started.md#step-1-grant-the-first-admin)).

Each tenant has these system roles. The seeding rule is
[`EnsureSystemRoles`](../../internal/store/rbac.go) (line 452), and two migrations removed over-grants from existing tenants.
[`0103`](../../migrations/0103_system_role_operator_key_exclusions.sql) removed
`ir.investigate` from admin and `diagnostics.read` and `fairness.read` from
viewer and editor. [`0192`](../../migrations/0192_capacity_agreement_permissions.sql)
removed `flow.agreements.read` and `.write` from viewer and editor and granted
both to admin; it touches only tenants that are `active` or `suspended` and not
audit-fenced (lines 13-28).

| Role | Permissions it holds |
| --- | --- |
| `admin` | Every permission in the catalog except `ir.investigate`. |
| `editor` | Every `.read` permission except `diagnostics.read`, `fairness.read` and `flow.agreements.read`, plus `test.write`, `alert.write` and `incident.write`. |
| `viewer` | The same `.read` permissions as `editor`, and nothing else. |
| `ir-investigator` | `ir.investigate` only. The directory API refuses to bind it (403). Only SCIM can assign it ([`directoryapi.go:215-218`, `286-292`](../../internal/control/directoryapi.go)). |

The rule `.read` includes `audit.read` and `directory.read`. So `viewer` and
`editor` can read the audit trail and the directory: users, roles, SCIM token
metadata, ABAC policies and the tenant's identity-provider settings
([`v1.go:237`, `240-248`](../../internal/control/v1.go),
[`0094`, lines 26-38](../../migrations/0094_system_roles_every_tenant.sql)).
Only `admin` holds `audit.export` and the `*.write` directory permissions.

## API tokens

`POST`, `GET` and `DELETE /v1/api-tokens` mint, list and revoke bearer tokens.
They need the `security.keys` permission
([`v1.go:194-196`](../../internal/control/v1.go)). The command-line form is
`probectl api-tokens create`:

```sh
probectl api-tokens create -h
```

```text
usage: POST /v1/api-tokens [--query k=v] [--body JSON | --body-file <0600-file|->]
mint an API token (returned once): name, expires_in_hours (<=8760), optional scopes (e.g. ["read"])
```

- The token is returned once. The database keeps its hash
  ([`apitokensapi.go:145-163`](../../internal/control/apitokensapi.go)).
- The lifetime is 90 days when `expires_in_hours` is omitted, and 365 days at
  most ([`apitokensapi.go:30-32`](../../internal/control/apitokensapi.go)).
- **A token never holds more than its owner.** The scope `read` keeps the
  permissions whose last segment is `read`, `list` or `view`. Any other scope
  entry is an explicit permission key, kept when the owner holds it
  ([`apitokensapi.go:44-97`](../../internal/control/apitokensapi.go)). Creation does
  not check the keys: an unknown key, or one the owner lacks, is accepted and
  grants nothing when the token is used.
- **Creation does not compare the caller's scopes.** `handleCreateAPIToken`
  ([`apitokensapi.go:118-165`](../../internal/control/apitokensapi.go)) uses only
  the request's `scopes`. A scoped token whose owner holds `security.keys` can
  call `POST /v1/api-tokens` with no `scopes` and receive an unscoped token that
  carries the owner's full permissions.
- A token whose owner is no longer `active` is refused
  ([`auth.go:524-526`](../../internal/control/auth.go)).
- A bearer token cannot approve a remediation: approval needs an interactive
  session ([`remediationapi.go:147`](../../internal/control/remediationapi.go)).
- Create, revoke and the first use of a token are audited
  ([`auth.go:540`](../../internal/control/auth.go),
  [`audit_policy.go:491-492`](../../internal/control/audit_policy.go)).

The token mechanics, the `probectl-control mcp-token` command and the lookup
path are in [MCP server](../mcp.md#mint-a-token).

## Hierarchy and delegated administration

A tenant can be split into **organizations**, each holding **teams**, each
holding **projects**. This page is the home of that structure.

| Surface | How |
| --- | --- |
| UI | **Admin → Organizations, teams and projects** ([`HierarchyCard.tsx:146`](../../web/src/routes/admin/HierarchyCard.tsx)) |
| CLI | `probectl hierarchy show`, `create-org`, `create-team`, `create-project` ([`surfaces.go:402-407`](../../internal/cli/surfaces.go)) |
| API | `GET /v1/hierarchy`, `POST /v1/hierarchy/orgs`, `POST /v1/hierarchy/orgs/{id}/teams`, `POST /v1/hierarchy/teams/{id}/projects` ([`v1.go:83-86`](../../internal/control/v1.go)) |

- **Reading** needs `org.read`. **Creating** an organization needs `org.write`
  tenant-wide. Creating a team or project needs `org.write` that covers its
  parent ([`hierarchyapi.go:204`, `246`, `291`](../../internal/control/hierarchyapi.go)).
- **You see only the branches you may read.** Each node is checked against RBAC
  and ABAC, with the resource attributes `tenant`, `org`, `team` and `project`.
  The response also carries `can_create_organization`, `can_create_team` and
  `can_create_project` ([`hierarchyapi.go:121-186`](../../internal/control/hierarchyapi.go)).
  An empty tree means a flat tenant or a policy that withholds every branch; the
  UI says so ([`HierarchyCard.tsx:164-167`](../../web/src/routes/admin/HierarchyCard.tsx)).
- **Delegated administration** is a role bound at `org`, `team` or `project`
  scope instead of tenant scope ([`0003_rbac.sql:53-54`](../../migrations/0003_rbac.sql)).
  Only `GET /v1/hierarchy`, `POST /v1/hierarchy/orgs/{id}/teams` and
  `POST /v1/hierarchy/teams/{id}/projects` accept a scoped grant
  ([`hierarchyapi.go:45-49`](../../internal/control/hierarchyapi.go)).
  `POST /v1/hierarchy/orgs` and every other route need the permission tenant-wide
  ([`server.go:766-769`](../../internal/control/server.go)). The scope must
  exist in the caller's tenant ([`directoryapi.go:310`](../../internal/control/directoryapi.go)).
- Creations are audited as `directory.hierarchy_org_create`,
  `directory.hierarchy_team_create` and `directory.hierarchy_project_create`
  ([`audit_policy.go:367-369`](../../internal/control/audit_policy.go)).

## One user, start to finish

Follow one person, `ana@example.com`, in tenant `example-co`. These are the real
routes and commands; no output below was captured from a live server.

1. **Ana signs in** through the tenant's IdP at `GET /auth/login`. Where JIT is
   allowed she is created with no roles. `probectl me show` returns an empty
   `permissions` list, and every scoped route answers 403.
2. **An administrator grants `viewer`.** The administrator lists people with
   `probectl directory users`, then runs `probectl directory grant <user-id>
   --body '{"role":"viewer"}'` ([`surfaces.go:603-609`](../../internal/cli/surfaces.go)).
   The grant changes Ana's permission fingerprint, so her session is replaced on
   her next request, and `permissions` now lists the `.read` keys
   ([`ResolveAndRotateForTenant`](../../internal/auth/middleware.go)).
3. **An attribute policy blocks one action.** The administrator runs
   `probectl abac create --body '{"name":"mfa-for-tests","effect":"deny","permission":"test.read","subject":{"mfa":"false"},"priority":100,"enabled":true}'`.
   Ana's IdP login carried no second factor, so her `mfa` attribute is `false`.
   Her next `GET /v1/tests` passes RBAC, because `viewer` holds `test.read`, and
   then ABAC refuses it with 403 `denied by an attribute policy: test.read`
   ([`abac.go:271-295`](../../internal/control/abac.go)). The refusal is audited as
   `abac.denied`.

## What you see

`probectl me show` calls `GET /v1/me`. It needs authentication and no
permission. The response carries `tenant_id`, `user_id`, `email`,
`mfa_satisfied`, the sorted `permissions` and `has_scoped_grants`
([`auth.go:1114-1128`](../../internal/control/auth.go)). A user with no tenant-wide permission
gets an empty permission list and no tenant name or slug
([`auth.go:1086-1108`](../../internal/control/auth.go)). `permissions` lists
tenant-wide grants only. Scoped grants show up as `has_scoped_grants: true`.

Without a reachable control plane, the real output is:

```text
error: request failed: Get "https://localhost:8443/v1/me": dial tcp [::1]:8443: connect: connection refused
```

## Limits

- **SAML is not supported.** Microsoft Entra ID and Okta use OIDC for login and
  SCIM for provisioning, so they need no extra connector
  ([SCIM and ABAC](../scim-abac.md)).
- **An ABAC `allow` never grants.** ABAC runs only after RBAC allowed the
  request. The highest-priority matching policy decides, and a deny wins a tie.
  A higher-priority `allow` therefore overrides a lower-priority `deny`
  ([`abac.go:42-69`](../../internal/auth/abac.go)).
- **A tenant-set issuer must resolve to a public address.** The deployment
  provider can sit on private addresses behind a private certificate authority
  ([`oidc.go:26-39`, `54-66`](../../internal/auth/oidc.go)). A self-hosted provider
  inside an air-gapped network therefore belongs in the deployment settings,
  `PROBECTL_OIDC_*`.
- **A broken tenant provider setting fails closed.** An absent or disabled row
  uses the deployment fallback. An enabled row that is invalid or unreadable
  refuses login rather than falling back
  ([`auth.go:208-251`](../../internal/control/auth.go)).
- **Dev mode grants every request full access.** Release binaries refuse to
  start with `PROBECTL_AUTH_MODE=dev`. A `devauth` build also needs
  `PROBECTL_DEV_AUTH_ACK=i-understand` and a loopback bind
  ([`builders.go:135-165`](../../cmd/probectl-control/builders.go)).

**Covers:** F22, F24, F25
