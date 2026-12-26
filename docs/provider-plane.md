# Provider / management plane

> - **Kind:** Concept
> - **What it is:** How the [provider plane](glossary.md#provider-plane) works: the operator accounts, sessions, [API](glossary.md#api) and database role that let an [MSP](glossary.md#msp)'s staff provision, suspend and offboard [tenants](glossary.md#tenant), watch fleet counts across them, and reach one [tenant](glossary.md#tenant)'s data only through a tenant-approved [break-glass](glossary.md#break-glass) grant.
> - **Why it exists:** A hosted multi-tenant service needs staff who can run tenants without being able to read them. This page shows where probectl splits those two powers and which guard sits where, so a reviewer can check each one.
> - **Use it when:** You are onboarding operators, provisioning tenants, answering a security review, or requesting, approving or revoking break-glass access.
> - **Read before:** [Editions](editions.md), for the license tiers and states this page refers to, and [Tenancy overview](features/tenancy.md), for what a tenant is.
> - **Read after:** [Provider console](provider-console.md), for the browser walk-through, and [Tenant isolation models](isolation.md), for how pooled, siloed and hybrid tenants are separated.

## What the provider plane is

The provider plane is the operator surface an MSP (managed service provider:
a company that runs probectl once and hosts many customers as tenants) uses
to run a multi-tenant deployment. Its code is in [`ee/provider`](../ee/provider/provider.go).

The plane exists only when the license grants it. The feature-to-tier table
lists `provider_plane` and `metering` under the MSP tier only
([`license.go`](../internal/license/license.go), lines 112-123), and the
[control plane](glossary.md#control-plane) builds the provider handler only inside
`if lic.Has(license.FeatureProviderPlane)`
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go), line 271). Without it,
every `/provider/` path answers a plain `404`, the same as any unknown path
([`server.go`](../internal/control/server.go), lines 808-819). The feature is
hidden, not locked. [Editions](editions.md) is the home for tiers and license
states.

One idea runs through the whole page: **a provider operator is a different
kind of user from a tenant user, and running a tenant gives an operator no
ability to read that tenant's data.** Think of a building manager. The master
key opens the boiler room and the breaker panel. It does not open the tenants'
filing cabinets. Every section below enforces that line.

Three isolation models appear on this page. A **pooled** tenant shares tables
with other tenants and is separated by [RLS](glossary.md#rls). A **siloed**
tenant (a silo) has its own schema or database. A **hybrid** tenant mixes the
two. [Tenant isolation models](isolation.md) is the home for the mechanics.

### What a request passes through

1. The control plane routes `/provider/` to the provider handler
   ([`server.go`](../internal/control/server.go)).
2. The handler reads the operator's session token from the
   `probectl_provider_session` cookie or an `Authorization: Bearer` header, looks it
   up in [Postgres](glossary.md#postgres), and refuses the request unless the operator's status is
   `active` and the role fits the route
   ([`handler.go`](../ee/provider/handler.go), `asOperator`;
   [`sessions.go`](../ee/provider/sessions.go)).
3. The provider store runs every database call through `tenancy.InProvider`,
   a transaction that first executes `SET LOCAL ROLE probectl_provider`
   ([`tenancy.go`](../internal/tenancy/tenancy.go), `BeginProvider`;
   [`pgstore.go`](../ee/provider/pgstore.go), `in`). Three paths use another
   identity, each on purpose:
   - The role seeder that gives a new tenant its system roles, the tenant-side
     break-glass revoke audit append, and the consent authorization load run in
     the tenant's own scope through `tenancy.InTenant`, which executes `SET
     LOCAL ROLE probectl_app` with that tenant's ID
     ([`provider.go`](../ee/provider/provider.go), lines 155-160, 269-274 and
     `coreTenantAuth`, line 317;
     [`tenancy.go`](../internal/tenancy/tenancy.go), line 200).
   - The break-glass read does not touch the database role at all: it reads the
     control plane's in-memory results model after the audit record commits.
   - Siloed-tenant Postgres DDL runs as the migration login, not as either role
     ([`isolation.go`](../internal/tenancy/isolation.go), line 157;
     [`ee_attach.go`](../cmd/probectl-control/ee_attach.go),
     `newSiloProvisioner`).
4. A mutation and its provider audit event commit together or not at all
   ([`store.go`](../ee/provider/store.go), `WithAuditedMutation`).
5. The database, not the Go code, decides what each role may touch (next
   section).

## The privilege model

Provider operators are a separate **privilege domain**: a self-contained
authentication world with its own accounts, sessions and audit, whose
credentials mean nothing in the tenant world and the reverse.

| What | Provider operators | Source |
| --- | --- | --- |
| Accounts | the `provider_operators` table, not tenant users | [`0004_provider.sql`](../migrations/0004_provider.sql) |
| Session cookie | `probectl_provider_session`, `HttpOnly`, `SameSite=Strict`, path `/provider` | [`sessions.go`](../ee/provider/sessions.go), lines 33, 204-209 |
| Session lifetime | 4 hours absolute, plus the inactivity window from `PROBECTL_SESSION_IDLE_TIMEOUT` | [`sessions.go`](../ee/provider/sessions.go), line 35; [`provider.go`](../ee/provider/provider.go), line 179 |
| Session storage | Postgres table `provider_sessions`, keyed token hash only, so every replica (one running copy of the control plane) honors the same session | [`pgstore.go`](../ee/provider/pgstore.go), `PutSession` |
| Audit | their own stream, `provider_audit_events`, a [tamper-evident](audit.md) chain | [`provider.go`](../ee/provider/provider.go), `providerAudit` |

`SameSite=Strict` means the browser refuses to attach the cookie to any
navigation that starts on another site, so a malicious page cannot ride an
operator's session. A logout, an expiry, or disabling the operator ends the
session on every replica, because each lookup re-reads the operator row
([`handler.go`](../ee/provider/handler.go), `handleOperatorStatus`). A
successful login first revokes the token the caller presented, then issues a new
one ([`handler.go`](../ee/provider/handler.go), `handleLogin`).

**Multi-factor authentication ([MFA](glossary.md#mfa)) is mandatory.** A sign-in needs the email,
the password and a time-based one-time password ([TOTP](glossary.md#totp), the six-digit code an
authenticator app shows; RFC 6238). There is no password-only path
([`service.go`](../ee/provider/service.go), `Login`). The password is hashed
with PBKDF2 (Password-Based Key Derivation Function 2, a deliberately slow, salted password hash) over HMAC-SHA-256 ([HMAC](glossary.md#hmac): hash-based message authentication code, a keyed hash) with
600,000 iterations and a 16-byte salt
([`password.go`](../internal/crypto/password.go), lines 33-37). The TOTP
secret is sealed under the deployment's [envelope key](glossary.md#envelope-encryption) before it is stored
([`service.go`](../ee/provider/service.go), `EnrollStart`). That is why the
plane refuses to build without `PROBECTL_ENVELOPE_KEY`
([`provider.go`](../ee/provider/provider.go), lines 111-112).

**Two roles split the duties.** An `admin` manages operators and the sensitive
writes; an `operator` can do everything else. The check passes an `admin` for any
role requirement ([`handler.go`](../ee/provider/handler.go), `asOperator`). The
[route table](#api) shows which role each route needs. Disabling an operator
revokes their live sessions at once, not at the next expiry
([`handler.go`](../ee/provider/handler.go), `handleOperatorStatus`).

### The database role holds no grant on telemetry

Operators have no implicit read access to tenant telemetry, and the database
enforces that. Every provider query runs as the `probectl_provider` role: a
`NOLOGIN`, `NOSUPERUSER`, `NOBYPASSRLS` role that the control plane's login can
assume but never inherits ([`0024_provider_plane.sql`](../migrations/0024_provider_plane.sql),
lines 52-58; [`tenancy.go`](../internal/tenancy/tenancy.go), `BeginProvider`).
`NOBYPASSRLS` means the role stays subject to [RLS](glossary.md#rls) policies.

The grants below are the state after every migration at this commit. Older
migration comments say otherwise, so read the table, not the comments.

| Tables | What the role may do | Migration |
| --- | --- | --- |
| `agents` | **Nothing.** The `SELECT` grant and the `provider_fleet_read` policy were removed. | [`0088`](../migrations/0088_provider_agent_fleet_aggregate_only.sql), lines 47-48 |
| Views `provider_agent_fleet_counts`, `provider_agent_fleet_versions` | `SELECT`. They return per-tenant counts and a version histogram, never agent rows. | `0088`, lines 43-44; [`0131`](../migrations/0131_provider_fleet_heartbeat_freshness.sql) |
| `audit_events` (tenant audit rows) | **Nothing.** [`0029`](../migrations/0029_lifecycle_grants.sql) added `SELECT, DELETE`, [`0045`](../migrations/0045_audit_provider_least_privilege.sql) narrowed it, and [`0109`](../migrations/0109_audit_retention_definer_least_priv.sql) (line 372) revoked both. Retention and erasure now run through `SECURITY DEFINER` functions that take the tenant ID as an argument. | `0109` |
| `tests`, `results`, other telemetry tables | **No grant.** | `0024`, lines 60-68 |
| `tenants` | `SELECT`, `INSERT`, `UPDATE` | `0024`, line 66 |
| `provider_operators`, `break_glass_grants` | `SELECT`, `INSERT`, `UPDATE`; `break_glass_grants` also `DELETE` | `0024`, line 67; `0029`, line 15 |
| `provider_audit_events` | `SELECT`, `INSERT`, `DELETE` | `0024`, line 68; [`0124`](../migrations/0124_provider_audit_prune_grant.sql) |
| `provider_sessions` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | [`0112`](../migrations/0112_tenant_app_role_provider_domain_fence.sql), line 61 |
| `tenant_provisioning`, `tenant_quarantine` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on `tenant_quarantine`; `SELECT`, `INSERT`, `DELETE` plus `UPDATE` (0089) on `tenant_provisioning` | [`0071`](../migrations/0071_tenant_provisioning.sql), [`0089`](../migrations/0089_tenant_provisioning_ledger.sql), [`0130`](../migrations/0130_tenant_quarantine.sql) |
| `usage_records`, `tenant_quotas` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | [`0026`](../migrations/0026_metering.sql), line 68; [`0119`](../migrations/0119_usage_flush_batch_idempotency.sql) |
| `tenant_keys` | **No raw grant.** Fixed functions return only a requested tenant's active key mode or destroy and erase keys after that tenant is offboarding with an audit write fence. Managed wrapped-key inventory and compare-and-swap require a separate one-shot maintenance login; [BYOK](glossary.md#byok) references never enter that inventory. | [`0274`](../migrations/0274_sensitive_provider_function_boundary.sql) |
| `tenant_governance`, `tenant_fairness`, `tenant_retention`, `tenant_branding`, `provider_branding` | Full read and write across tenants for provider-controlled settings. | [`0033`](../migrations/0033_governance.sql), [`0031`](../migrations/0031_fairness.sql), [`0028`](../migrations/0028_tenant_lifecycle.sql), [`0027`](../migrations/0027_branding.sql) |
| `usage_flush_batches` | `SELECT`, `INSERT`, `DELETE` | [`0119`](../migrations/0119_usage_flush_batch_idempotency.sql), line 32 |
| `usage_event_journal`, `usage_event_checkpoints` | `SELECT`, `INSERT`, `DELETE` (and `UPDATE` of a checkpoint), each limited by row policy to the one tenant the transaction has bound. The app role has no grant; tenant identity digests and counter increments commit together. | [`0284`](../migrations/0284_usage_event_journal.sql) |
| `credential_locators` | **No raw grant.** A fixed function erases only the requested tenant's locator rows after its offboarding write fence. Pre-tenant authentication still resolves opaque locators through its separate function owner. | [`0274`](../migrations/0274_sensitive_provider_function_boundary.sql) |
| `agent_identity_revocations` | **No raw grant.** The same fenced erasure function removes only the requested tenant's revocation rows. Certificate checks use the narrow pre-tenant function boundary. | `0274` |
| `cluster_state`, `cluster_singleton_leases` | `SELECT`, `UPDATE` | [`0032`](../migrations/0032_cluster_state.sql), [`0122`](../migrations/0122_cluster_singleton_lease_provider_grant.sql) |

The audit-chain bookkeeping tables carry these final grants. The
incident-response (IR) key, the IR sidecar and the [WORM](glossary.md#worm)
export directory are defined in [Audit](audit.md#encrypted-incident-response-attribution).

| Tables | What the role may do | Migration |
| --- | --- | --- |
| `audit_stream_heads` | `SELECT` only: 0075 granted `SELECT, INSERT, UPDATE`, and 0109 revoked `INSERT, UPDATE` | [`0075`](../migrations/0075_audit_stream_heads.sql), line 330; `0109`, line 373 |
| `provider_audit_stream_head` | `SELECT`, `INSERT`, `UPDATE` | `0075`, line 335 |
| `audit_subject_erasures` | `SELECT`, `INSERT`, `DELETE` | [`0077`](../migrations/0077_audit_subject_erasures.sql), line 50 |
| `ir_attribution_records`, `ir_key_shred_records`, `ir_post_shred_attempt_records` (the encrypted attribution sidecar and key-shred ledgers that [Audit](audit.md#encrypted-incident-response-attribution) describes) | `SELECT`, `INSERT` | [`0079`](../migrations/0079_ir_attribution_sidecar.sql), line 150; [`0082`](../migrations/0082_ir_key_shred_ledger.sql), line 195; [`0084`](../migrations/0084_ir_post_shred_attempts.sql), lines 145-146 |
| `ir_attribution_heads`, `ir_key_shred_heads`, `ir_post_shred_attempt_heads` | `SELECT`, `INSERT`, `UPDATE` | `0079`, lines 153-154; `0082`, line 198; `0084`, lines 149-150 |
| `ir_attribution_worm_coverage` | `SELECT`, `INSERT` | [`0080`](../migrations/0080_ir_attribution_worm_coverage.sql), lines 69-70 |
| `ir_attribution_worm_coverage_head` | `SELECT`, `UPDATE` | `0080`, lines 74-75 |

A siloed tenant's schema mirrors this: the provider holds no grant on its
`audit_events`, and `SELECT, INSERT, DELETE` on `audit_subject_erasures` and
`SELECT, INSERT` on `ir_attribution_records`
([`planner.go`](../ee/silo/planner.go), lines 490-524).

The role may also `EXECUTE` these functions, which run with their owner's
rights, take the tenant or target as an argument, and enforce their own
invariants:

| Function | What it does | Migration |
| --- | --- | --- |
| `provider_revoke_agent_enroll_token(uuid)` | cancels one unused agent [enrollment token](glossary.md#enrollment-token) | [`0070`](../migrations/0070_strict_pretenant_auth_rls.sql), line 195 |
| `provider_list_revoked_agent_identities()` | lists revoked agent certificates (serial, [SPIFFE](glossary.md#spiffe) ID, still live) | `0070`, line 209; redefined at `0073`, lines 501-502 |
| `cluster_promote(text, text)` | raises the writer epoch after a regional failover | [`0032`](../migrations/0032_cluster_state.sql), line 51 |
| `probectl_tenant_audit_schema`, `probectl_advance_tenant_audit_prune_anchor`, `probectl_prune_tenant_audit_prefix`, `probectl_erase_tenant_audit`, `probectl_count_tenant_audit_rows` | resolve a tenant's audit schema, move the prune anchor forward only, delete only an exported prefix, erase a whole stream only while the erasure fence is on, and count rows | [`0109`](../migrations/0109_audit_retention_definer_least_priv.sql), lines 62, 146, 254, 332, 366 |
| `probectl_advance_tenant_audit_head` (eight-argument form) | advances a tenant's audit head forward only | [`0110`](../migrations/0110_audit_stream_head_signature.sql), lines 86-90 |
| `probectl_tenant_audit_writes_allowed`, `probectl_enforce_tenant_audit_write_fence`, `probectl_enforce_tenant_write_fence` | the lifecycle write fences that refuse tenant writes during erasure | [`0083`](../migrations/0083_tenant_audit_write_fence.sql), lines 83 and 144; [`0086`](../migrations/0086_tenant_postgres_write_fence.sql), line 54 |

I re-read every `GRANT` and `REVOKE` that names `probectl_provider` across
`migrations/`, including the multi-line statements, and each table or
function appears above or is revoked; the per-silo recipes are in
`ee/silo/planner.go`.

The integration test `TestProviderRoleCannotReadTelemetry` proves the denial:
reads of `results`, `tests` and `agents` fail for the role, and the two fleet
views still work
([`pgstore_integration_test.go`](../ee/provider/pgstore_integration_test.go),
line 1073). It needs a real Postgres and was not run for this page; read it.

## Bootstrap → enrollment → login

This section covers how the first operator comes into existence on a fresh
deployment and how every later operator enrolls.

1. **Bootstrap the first admin.** Set `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` on
   the control plane, then `POST /provider/v1/auth/bootstrap` with that token.
   The control plane refuses to start if the token is set but weak
   ([`config.go`](../internal/config/config.go), lines 1808-1837).
   [Configuration](configuration.md#provider--management-plane-ee) owns the
   exact rule.
   - The route is throttled per source address before the token is checked, and
     only failed attempts count; a throttled attempt gets `429 rate_limited`
     ([`handler.go`](../ee/provider/handler.go), `handleBootstrap`).
   - Bootstrap works until an operator has enrolled, except while a first admin
     still holds a live enrollment token. So if the first admin lets that token
     run out, bootstrap again: the pending admin is replaced. A database
     advisory lock serializes the check, the insert and the
     mandatory `provider.bootstrap` audit event in one transaction
     ([`pgstore.go`](../ee/provider/pgstore.go), `BootstrapOperator`).
   - Two concurrent attempts that both saw bootstrap open: one wins, the
     other gets `409 conflict` and creates nothing.
   - Any attempt while bootstrap is closed gets `403 forbidden`, whether the
     token is right or wrong. The identical answer means the response cannot
     confirm the token ([`service.go`](../ee/provider/service.go), `Bootstrap`;
     test `TestBootstrapClosedResponseIsUniform`).
   - On an expired license (read-only state) bootstrap answers `403
     license_read_only` and creates no operator
     (`TestBootstrapBlockedWhenReadOnly`).
2. **Enroll.** Bootstrap, or an existing admin creating an operator
   (`POST /provider/v1/operators`), returns a **one-time enrollment token**.
   Only its hash is stored, and it works for **24 hours**
   ([`pgstore.go`](../ee/provider/pgstore.go), `OperatorEnrollTTL`). The
   response carries `enroll_token_expires_in` and `enroll_token_expires_at`
   ([`handler.go`](../ee/provider/handler.go), `enrollTokenResponse`). An expired
   token is refused exactly like an invented one. The operator then redeems it
   in two calls:
   - `enroll/start` generates the TOTP secret, seals it, and returns it once over
     [TLS](glossary.md#tls) for the authenticator app.
   - `enroll/complete` checks the first TOTP code, sets the password (at least 12
     characters) and activates the account
     ([`service.go`](../ee/provider/service.go), `EnrollComplete`).
   - The TOTP binding and activation each consume a single database state
     transition. A second `enroll/start`, a completion before binding, or a
     completion racing another successful completion is refused with `403`;
     the losing request cannot replace the authenticator or password.
3. **Log in** with email, password and TOTP. Every credential failure
   returns the same `403 forbidden`, so an attacker cannot tell a wrong
   password from a wrong code or an unknown email. Login attempts are
   throttled per source address and per account before authentication; a
   throttled attempt gets `429 rate_limited` with a `Retry-After` header, and
   a locked dimension refuses even a correct password. If the credentials are
   good but the `provider.login` audit append fails, login returns an internal
   error and issues no session
   ([`service.go`](../ee/provider/service.go), `Login`). The lockout is recorded on the provider audit stream
   ([`handler.go`](../ee/provider/handler.go), `handleLogin`;
   [`service.go`](../ee/provider/service.go), `RecordLoginLockout`). Behind an
   ingress (the reverse proxy or load balancer in front of the control plane), set `PROBECTL_TRUSTED_PROXIES` so the limiter keys on the real
   client address; see [Configuration](configuration.md).

An operator who did not enroll in time gets a new token from an admin: **New
token** beside their name in the console,
`probectl provider reissue-enrollment <operator-id>`, or
`POST /provider/v1/operators/{id}/enrollment`. The old token stops working, an
authenticator already bound with it is forgotten, and the provider audit stream
records `provider.operator_enrollment_reissue`. For an operator who has enrolled
the answer is `409 conflict`
([`service.go`](../ee/provider/service.go), `ReissueEnrollment`).

### The command line

The command-line interface (CLI) has a named command for each step: `probectl provider bootstrap`,
`enroll-start`, `enroll-complete` and `login`, plus `logout`, `provisioning`,
`abandon-provision` and `quarantine`
([`surfaces.go`](../internal/cli/surfaces.go), lines 562-598). The first four
carry credentials, so the CLI refuses inline `--body`. Pass the one JSON (JavaScript Object Notation) object
on standard input (`--body-file -`) or from a real, non-symlinked file with mode
`0600` ([`generic.go`](../internal/cli/generic.go), lines 265-273;
[`audit.go`](../internal/cli/audit.go), `readOwnerOnlyCLIFile`). The
output below came from running the built CLI:

```sh
probectl provider bootstrap --body '{"token":"x"}'
# credential-bearing request refuses --body; use --body-file <0600-file|->    (exit 2)
probectl provider bootstrap
# credential-bearing request requires --body-file <0600-file|->               (exit 2)
```

The login response includes a provider bearer token for later `probectl
provider ...` commands. Put it in the `PROBECTL_API_TOKEN` environment
variable, not in `--token`, so it stays out of the process list and shell
history ([`cli.go`](../internal/cli/cli.go), line 91).

## Worked example: onboard `example-co`

This example follows one MSP, `msp.example.com`, from an empty deployment to a
tenant named `example-co` and one break-glass grant. The commands are real;
the server responses are not pasted, because the steps need a licensed control
plane and a database that this page's author did not run. Each step names the
code that decides the response.

```sh
export PROBECTL_API_URL=https://control.msp.example.com

# 1. First admin. The token comes from the deployment, never from the command line.
printf '{"token":"%s","email":"root@msp.example.com","name":"Root"}' \
  "$PROBECTL_PROVIDER_BOOTSTRAP_TOKEN" | probectl provider bootstrap --body-file -
```

The reply is `201` with the operator and an enrollment token that expires in
24 hours ([`handler.go`](../ee/provider/handler.go), `enrollTokenResponse`;
`TestOperatorEnrollmentResponseMatchesTheDocumentedSchema`). Save the token in
`PROBECTL_ENROLL_TOKEN` without printing it.

```sh
# 2. Bind an authenticator, then activate the account.
printf '{"token":"%s"}' "$PROBECTL_ENROLL_TOKEN" | probectl provider enroll-start --body-file -
printf '{"token":"%s","password":"%s","totp":"%s"}' \
  "$PROBECTL_ENROLL_TOKEN" "$PROBECTL_OPERATOR_PASSWORD" "$PROBECTL_TOTP_CODE" \
  | probectl provider enroll-complete --body-file -

# 3. Log in; put the token field of the reply in PROBECTL_API_TOKEN.
printf '{"email":"root@msp.example.com","password":"%s","totp":"%s"}' \
  "$PROBECTL_OPERATOR_PASSWORD" "$PROBECTL_TOTP_CODE" | probectl provider login --body-file -

# 4. Provision the tenant (pooled is the default model).
probectl provider create-tenant --body '{"slug":"example-co","name":"Example Co"}'
```

Step 4 creates the tenant, seeds its `admin`, `editor` and `viewer` roles, and
writes `provider.tenant_provision` on the provider stream
([`service.go`](../ee/provider/service.go), `Provision`). The rest of the
example continues in [Break-glass](#break-glass-the-only-path-to-tenant-telemetry).

## Tenant lifecycle

Every action below is recorded on the provider audit stream with the acting
operator's identity. The deployment's license lifecycle lands on the same stream
as `license.loaded` and `license.state_changed`, with actor `system`
([`licenseaudit.go`](../internal/control/licenseaudit.go);
[`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go), line 444).

| Action | What happens |
| --- | --- |
| Provision | Creates the tenant from a slug (lowercase letters, digits and hyphens, 2 to 63 characters, starting with a letter or digit) and a name. Pooled tenants publish in one transaction. A siloed or hybrid tenant first appears in the inventory as `provisioning`, outside the routable tenant registry, while its stores are created ([`pgstore.go`](../ee/provider/pgstore.go), `CreateTenantProvision`). |
| Configure | Renames the tenant (`PATCH /provider/v1/tenants/{id}`). |
| On publication | Every tenant gets its system roles: `admin` (full access), `editor` (read everything; manage tests, [alerts](glossary.md#alert) and [incidents](glossary.md#incident)) and `viewer` (read-only). The first administrator can then be granted with `probectl-control bootstrap-admin -tenant <uuid> -email …` or through [SCIM](glossary.md#scim) (System for Cross-domain Identity Management) group mapping ([`rbac.go`](../internal/store/rbac.go), `EnsureSystemRoles`). |
| After publication | Install the tenant's incident-response (IR) public key (the wrapping key that [Audit](audit.md) describes) before any break-glass request: see [Audit](audit.md). Until then a request answers `409 ir_key_unavailable`. |
| Suspend | An `active` tenant becomes `suspended`. Its users get `403 tenant_suspended` at the API. Data, agents and ingestion stay untouched. |
| Resume | Only a `suspended` tenant. Each replica re-reads the status after at most 15 seconds, so users return everywhere without a restart. |
| Offboard | An `active` or `suspended` tenant becomes `offboarding`: its users get `403 tenant_offboarded` and its licensed band slot frees. Offboarding does not delete data. Deletion is the separate [erase flow](#erase). The move is one-way. |

Transitions the tenant's state does not allow answer `409 conflict`
([`store.go`](../ee/provider/store.go), `tenantTransitionConflict`). A tenant,
operator or grant ID that is not a well-formed UUID (universally unique identifier) answers `400 bad_request`,
never an internal error ([`pgstore.go`](../ee/provider/pgstore.go), `mapPGErr`).

How the API enforces suspension: the tenant API checks the tenant's status on
every request, after resolving the principal. It caches each status for 15
seconds. The cache never relaxes a known suspension on a read error, and with
nothing cached a read error answers `503` rather than assuming `active`. A
status of `offboarding` or `deleted` is cached for good
([`tenantstatus.go`](../internal/control/tenantstatus.go)). Only `active`
passes the lifecycle gate; an unrecognized state answers `503` without exposing
the stored value. The tenant table constrains stored states to the four named
values, and this refusal also protects future status-source implementations.
When offboarding
races a cached `active` status, a database fence still refuses the write and
the API answers `403 tenant_offboarded`
([`errors.go`](../internal/control/errors.go), lines 129-137;
[`0083`](../migrations/0083_tenant_audit_write_fence.sql)).

### The tenant band and the deployment profile

Provisioning past the licensed tenant band answers `403
tenant_band_exhausted`. A suspended tenant still holds a slot and an
offboarded one does not
([`pgstore.go`](../ee/provider/pgstore.go), `enforceTenantBand`). The check runs
before provisioning, and the final `active` publication rechecks it under a
database lock. A failed siloed attempt never consumes the band.

On the degraded single-tenant profile (`PROBECTL_DEPLOYMENT_PROFILE=single`
without every `*_TENANT_SCOPING` plane and strict tenant bus lanes), a second
tenant answers `409 single_profile_tenant_cap`
([`service.go`](../ee/provider/service.go),
`assertDeploymentProfileAllowsAnotherTenant`). The error names both ways out.
[Configuration](configuration.md) documents the keys.

### Siloed and hybrid tenants

On an **Enterprise** license (`siloed_isolation` without `provider_plane`) the
same console and `/provider/v1` serve as the isolation admin: operator
bootstrap, enrollment and login, operators, and the tenant lifecycle routes
only. Everything below about provisioning applies unchanged; the MSP-only
sections of this page (fleet, break-glass, usage, reports, branding) answer 404
there ([`isolation_admin.go`](../ee/provider/isolation_admin.go)). The real-stack
proof provisions a siloed tenant on an Enterprise license through the API and
the console in both themes ([`enterprise_isolation_realstack_integration_test.go`](../ee/silo/enterprise_isolation_realstack_integration_test.go)).

Only the provider plane's provisioning code writes a tenant's isolation model:
`isolation_model` is set in the three `INSERT` statements at
[`pgstore.go`](../ee/provider/pgstore.go) lines 425, 453 and 492, and the core
tenant store inserts only a slug and a name, so it always gets the default
`pooled` ([`tenants.go`](../internal/store/tenants.go), line 41). A siloed or
hybrid tenant can therefore be created only here, with `isolation_model` and an
optional `residency` in the request body. It needs the `siloed_isolation`
license feature ([`service.go`](../ee/provider/service.go), lines 613-616) and
a configured migration login, or the plane answers `409 silo_ddl_login_required`
and names `PROBECTL_MIGRATE_DATABASE_URL`
([`isolation.go`](../internal/tenancy/isolation.go), line 157). How each model
separates the stores is in [Tenant isolation models](isolation.md).

A siloed attempt that fails stays non-routable. Posting the same slug, name,
model and residency again resumes the same tenant ID. The failure is recorded
with a bounded category: `silo_provision_failed`, `registry_publish_failed`,
`canceled`, `deadline_exceeded`, `tenant_band_exhausted`,
`silo_ddl_login_required` or the default `provision_failed`. Raw backend text is never copied to the audit stream
([`service.go`](../ee/provider/service.go), `tenantProvisionFailureCategory`).
An operator sees stranded attempts with `probectl provider provisioning` and
removes one with `abandon-provision` (admin only), which tears down the silo
first and then removes the staging row. One elected replica also sweeps attempts
older than a configured age, a bounded number per run
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go), the
`provider-provision-reaper` singleton). [Configuration](configuration.md)
lists the three `PROBECTL_PROVISION_REAP_*` keys.

### Quarantined tenants

With `PROBECTL_SILO_FAILURE_MODE=quarantine`, a replica that cannot prove a
siloed or hybrid tenant's isolation targets at startup quarantines that tenant
instead of refusing to start. The tenant's users get `503 tenant_quarantined`
and every other tenant runs. `GET /provider/v1/tenants/quarantine` (CLI
`probectl provider quarantine`) lists each tenant and replica with the failed
check, plane, cause and fix, and when the replica last re-checked it; a row is
`stale` after three recheck intervals
([`provider.go`](../ee/provider/provider.go), `WithQuarantineStaleAfter`). The
replica releases the tenant itself when the check passes. Entering and release
land on the provider stream and the tenant's own chain
([`quarantine.go`](../ee/silo/quarantine.go), lines 52-53).

On the provider side, a quarantined tenant is refused `409 tenant_quarantined` for:

- a break-glass request
  ([`service.go`](../ee/provider/service.go), line 953);
- a break-glass read
  ([`service.go`](../ee/provider/service.go), line 1322);
- erasure
  ([`tenantlife.go`](../internal/tenantlife/tenantlife.go), line 504).

[Tenant isolation models](isolation.md) explains the supervisor.

### Erase

`POST /provider/v1/tenants/{id}/erase` (admin only) runs the core lifecycle
engine. The body must carry `confirm` equal to the tenant slug, because
erasure is irreversible. It refuses a tenant still `provisioning`, records the
erasure on the provider stream, and returns the engine's attestation
([`erase.go`](../ee/provider/erase.go)). The [tenant offboarding runbook](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable)
is the home for the engine and its attestation.

### Fleet counts

`GET /provider/v1/fleet` returns per-tenant aggregates read from the two fleet
views, never raw agent records. **Online** counts agents whose stored status is
online *and* whose last heartbeat is within five minutes. **Stale** counts agents
still marked online whose last heartbeat is older. An agent with no heartbeat
timestamp counts toward the total only
([`0131`](../migrations/0131_provider_fleet_heartbeat_freshness.sql)).

## Break-glass: the only path to tenant telemetry

Operators have no standing access to tenant data, so break-glass is the one
narrow, controlled way in. The name is the fire-alarm cover: access exists for
a genuine emergency, but using it visibly breaks the glass. The package comment
states the rule: the only path to tenant telemetry is an explicit, time-bounded,
tenant-consented grant, and every access is written to the provider audit
stream before data is returned ([`provider.go`](../ee/provider/provider.go),
lines 21-23).

A grant has a `scope`. The database allows `read` or `write`
([`0004_provider.sql`](../migrations/0004_provider.sql), line 24), but the
service always creates `read` ([`service.go`](../ee/provider/service.go), line
962). The table also requires `expires_at > granted_at`
([`0004_provider.sql`](../migrations/0004_provider.sql), line 30).

### The five steps

1. **An operator requests access** (`POST /provider/v1/breakglass`) with a
   reason and a lifetime in minutes (`ttl_minutes`). A blank reason or a
   lifetime above `PROBECTL_PROVIDER_BREAKGLASS_MAX_TTL_MINUTES` answers
   `400 bad_request`. The grant starts `pending`. The tenant's IR public key
   must already be in the keyring ([Audit](audit.md) has the two commands);
   otherwise the request answers `409 ir_key_unavailable`, names the missing file
   and commands, and records nothing
   ([`service.go`](../ee/provider/service.go), `tenantIRKeyError`).
2. **The tenant decides, not the operator.** A tenant user with the
   `directory.write` permission approves or denies the request ([`handler.go`](../ee/provider/handler.go),
   line 51):
   - in the tenant app under **Admin → Break-glass requests**, which shows the
     operator, reason, scope, state, request and expiry times, the count of
     audited reads, and Approve, Deny and Revoke buttons; the card is absent
     when the deployment has no provider plane
     ([`ConsentCard.tsx`](../ee/web/provider/ConsentCard.tsx));
   - through `GET /provider/v1/consent`, `POST /provider/v1/consent/{id}` with
     `{"decision":"approve"}` or `"deny"`, and `POST /provider/v1/consent/{id}/revoke`;
   - through the CLI commands `probectl provider consent`, `decide-consent <id>`
     and `revoke-consent <id>`. They authenticate with the **tenant session
     cookie**, read from an owner-only file named by `--session-cookie-file` or
     `PROBECTL_SESSION_COOKIE_FILE`, and refuse to run without one
     ([`audit.go`](../internal/cli/audit.go), `loadSessionCookie`).

   The consent check resolves the tenant from the session first, then requires
   the permission, then applies the tenant's [ABAC](glossary.md#rbac-and-abac) (attribute-based access
   control) deny policies to the user's current attributes. A failure to load
   policies or attributes denies the decision
   ([`handler.go`](../ee/provider/handler.go), `asTenantAdmin`). A tenant sees
   and decides only its own grants: asking about another tenant's grant answers
   `403`, which never confirms the grant exists
   ([`service.go`](../ee/provider/service.go), `Consent`).
   **Separation of duties:** approval is refused with `403 separation_of_duties`
   when the tenant identity deciding the grant is any provider operator, the
   requester or another, so an operator who also holds a tenant-admin account
   cannot approve their own access.
3. **Only an `active` grant unlocks the read**, and only for the operator who
   requested it (`GET /provider/v1/breakglass/{id}/results`). The surface is the
   control plane's in-memory latest-results model for that tenant
   ([`service.go`](../ee/provider/service.go), `BreakGlassResults`;
   [`resultview.go`](../internal/control/resultview.go), line 60).
4. **Every access is recorded before the data returns.** The grant check, the
   `use_count` increment and the audit event share one transaction, so an
   access that cannot be recorded does not happen, and a revoke racing a read
   either wins first or follows a fully recorded access. Revocation, denial or
   expiry ends access immediately, and `use_count` shows how many audited reads
   the grant carried.
5. **The tenant can revoke what it approved.** An approved grant stays on the
   **Break-glass requests** card with a **Revoke** button while it is usable.
   Revoking records the event on both the provider break-glass stream and the
   tenant's own audit chain. The provider revoke and provider receipt commit
   first, ending access. If the tenant chain is temporarily unavailable, the
   grant retains a durable pending-delivery marker and the response is an error;
   the grant stays revoked. A tenant retry or the singleton background worker
   retries the tenant receipt without a second provider event. The worker runs
   on lease acquisition and every minute in bounded batches. The tenant audit
   appender deduplicates a grant receipt under that tenant's audit-chain lock
   while the original event is retained
   ([`service.go`](../ee/provider/service.go), `TenantRevoke`). Operators keep
   their own `POST /provider/v1/breakglass/{id}/revoke`.

If `tenant break-glass revoke audit reconciliation incomplete` appears in the
control-plane log, inspect provider-owned `break_glass_grants` rows with
`tenant_revoke_audit_pending = true`, including `tenant_id`, `revoked_at` and
`tenant_revoke_audit_attempted_at`. Restore the tenant audit writer or silo
routing; the worker retries. Do not clear the marker directly or re-enable the
grant. A historical revoke committed before migration
[`0282`](../migrations/0282_breakglass_tenant_audit_delivery.sql) has no pending
marker, so the worker cannot infer whether its tenant receipt was omitted;
review those older provider and tenant streams separately if needed.
If a pending marker survives beyond the tenant audit retention period, review
the provider and tenant streams before clearing it: the original receipt may
have been pruned, so automatic retry cannot prove that a second receipt is
unnecessary.

An operator holds at most one live consented grant per tenant. Once a grant has
expired, the next approval supersedes it
([`0123`](../migrations/0123_break_glass_supersede_expired.sql)).

### Grant states

| State | Meaning |
| --- | --- |
| `pending` | requested, not yet decided, not expired |
| `active` | consented, not revoked, not expired: the only state that unlocks a read |
| `denied` | the tenant refused |
| `revoked` | the tenant or an operator ended it |
| `expired` | `expires_at` passed |

State is derived at read time with this precedence: revoked, denied, expired,
pending, active ([`store.go`](../ee/provider/store.go), lines 115-127), so a
list can never show an expired grant as active.

### What you see when a step is refused

| Response | Cause |
| --- | --- |
| `409 ir_key_unavailable` | the tenant's IR public key is not installed |
| `403 separation_of_duties` | a provider operator tried to approve |
| `403 breakglass_not_active` | the read needs a consented, unexpired, unrevoked grant |
| `403 forbidden` | the caller is not the grant's operator, or the grant belongs to another tenant |
| `400 bad_request` | a second approve or deny on a grant that is no longer pending ("grant is X, not pending") |
| `409 breakglass_decided` | a decision that lost a race, or a tenant revoke after an operator-side revoke or denial ([`pgstore.go`](../ee/provider/pgstore.go)) |
| `500 internal_error` | a tenant-side revoke already ended access but its tenant audit receipt or delivery marker could not be completed; the durable pending marker is retried |
| `409 tenant_quarantined` | the tenant's isolation could not be proven |
| `503 tenant_audit_unavailable` | this deployment has no tenant audit writer attached, so a tenant-side revoke is refused |

([`handler.go`](../ee/provider/handler.go), `writeErr`.)

Continuing the worked example, with `$TENANT_ID` set to the ID that step 4
returned:

```sh
probectl provider request-breakglass \
  --body '{"tenant_id":"'"$TENANT_ID"'","reason":"example-co outage, ticket 1042","ttl_minutes":60}'
# The tenant admin approves in Admin -> Break-glass requests, or with a
# tenant session cookie file (not the operator session):
# probectl provider decide-consent <grant-id> --session-cookie-file "$PROBECTL_SESSION_COOKIE_FILE" \
#   --body '{"decision":"approve"}'
probectl provider breakglass-results <grant-id>
probectl provider revoke-breakglass <grant-id>
```

The first command returns the `pending` grant. After approval,
`breakglass-results` returns the tenant's latest results and raises `use_count`
by one. Without the installed IR key, the first command answers `409
ir_key_unavailable`.

## License degrade

The provider plane follows the same expiry ladder as the rest of the editions
system. [Editions](editions.md) is the home for the states: `active` and
`grace` keep full function, and `read_only` (past the 30-day grace) refuses
commercial writes. In `read_only` the provider handler refuses these with
`403 license_read_only`: bootstrap, creating or disabling operators,
provisioning, renaming, suspend, resume, offboard, break-glass requests, erase, quota,
fairness, governance and brand writes, and report requests
([`service.go`](../ee/provider/service.go), `writable`). Reads keep working, as
do logins, abandoning a stranded provision, tenant approvals, denials and
revokes of break-glass grants, and reads on an already active grant.
Running telemetry is never touched. The console shows the grace state
([`ProviderConsole.tsx`](../ee/web/provider/ProviderConsole.tsx), line 334).

## MSP consumption and export

The MSP tier counts usage with the local usage meters. [Metering](metering.md)
is the home for the meters, their semantics and the export columns. The path is
one-way and operator-driven:

1. tenant-scoped streams update meters inside the deployment;
2. an authenticated operator requests
   `GET /provider/v1/usage/export?format=csv` or `format=jsonl`;
3. the operator decides what to do with that file: probectl never fetches it,
   and nothing is sent automatically. If the operator chooses to send it
   anywhere, the operator does so; the operator may also map the same data into
   its own customer pricing.

Both the usage read and export are written to the provider audit stream before
they are served, and each route refuses to answer if its record cannot be
written. The exported file carries a
detached Ed25519 (a public-key signature scheme) signature in response headers, and the route refuses to answer
if no signing key is configured
([`handler.go`](../ee/provider/handler.go), `auditedRead`;
[`metering.go`](../ee/provider/metering.go), `handleUsageExport`). The export handler only writes the response to the
requesting operator ([`metering.go`](../ee/provider/metering.go),
`handleUsageExport`), so if the operator does not run an export, the meters stay in the
deployment. One optional path is separate: if
`PROBECTL_HALO_PSA_BILLING_CONFIG` or `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` is
set (each must be a deployment secret reference, or the control plane refuses to
start; [`ee_attach.go`](../cmd/probectl-control/ee_attach.go), lines 168-170), a background worker (`psa-billing-sync`, started at
[`ee_attach.go`](../cmd/probectl-control/ee_attach.go), lines 157-193) sends
device and agent counts to the MSP's own [PSA](glossary.md#psa) (professional services automation)
system every 15 minutes. It sends nothing to probectl and none of the meters;
[Metering](metering.md#psa-billing-sync) owns the details.

## The console

Moved to [The console](provider-console.md#the-console).

## Engineering eval smoke

Moved to [Engineering eval smoke](development.md#engineering-eval-smoke).

## API

The provider API is `/provider/v1/*`, documented in
[`openapi.json`](../ee/provider/openapi.json). The test
`TestProviderOpenAPIMatchesRoutes` fails when the spec and the route table
drift. Core mounts the whole surface as an opaque `http.Handler` through
`Server.WithProviderPlane`, handed in from the `attachEE` seam in
[`ee_attach.go`](../cmd/probectl-control/ee_attach.go) (build tag
`!probectl_core`). Core never imports the provider package, which keeps the
rule that core never imports `ee/`.

### Route reference

A role of "any" means any active operator. "Admin" means `admin` only.

| Route group | Role | Notes |
| --- | --- | --- |
| `POST auth/bootstrap`, `auth/enroll/start`, `auth/enroll/complete`, `auth/login`, `auth/logout` | none (public, token or credential gated) | the closed set in [`handler.go`](../ee/provider/handler.go), `providerPublicAuthPatterns` |
| `GET me`, `GET license` | any | |
| `GET`, `POST operators`, `POST operators/{id}/status` | admin | |
| `GET`, `POST tenants`, `PATCH`, suspend, resume, offboard | any | `GET tenants` is an audited read |
| `GET fleet`, `GET tenants/quarantine` | any | audited reads |
| `GET tenants/provisioning` | any | optional `older_than` duration |
| `POST tenants/provisioning/{id}/abandon` | admin | |
| `GET`, `PUT tenants/{id}/brand` | admin | |
| `POST tenants/{id}/erase` | admin | |
| `breakglass` list, request, revoke, results | any | |
| `consent` list, decide, revoke | a tenant session with `directory.write` | not an operator route |
| `GET fairness`; `PUT tenants/{id}/fairness` | any; admin | [Fairness](fairness.md) |
| `GET`, `PUT tenants/{id}/governance` | any; admin | [Governance](governance.md) |
| `GET usage`, `GET usage/export`, `GET`, `PUT tenants/{id}/quotas` | any; `PUT` admin | [Metering](metering.md) |
| monthly, compliance and DDoS (distributed denial of service) report requests, prospect report | operator | [Provider console](provider-console.md) |
| `GET audit` | admin | see below |

Paths are in [`handler.go`](../ee/provider/handler.go) lines 168-232.

`GET /provider/v1/audit` pages the provider audit stream: `?after=<seq>`
oldest first, or `?order=desc&before=<seq>` newest first, with `actor`,
`action` and `target` case-insensitive substring filters. `limit` defaults to 50
and is capped at 1,000 ([`handler.go`](../ee/provider/handler.go),
`handleListAudit`; [`export.go`](../internal/audit/export.go), line 36). The CLI
form is `probectl provider audit`. Reads of the tenant list, fleet and
quarantine view are themselves recorded on the stream. A failed record is logged
and does not block a plain read; it does block the usage export
([`handler.go`](../ee/provider/handler.go), `auditedRead`).

## Configuration

### Key reference

[Configuration](configuration.md) is the home for every key and default. The
provider plane reads these:

| Key | What it does here |
| --- | --- |
| `PROBECTL_ENVELOPE_KEY` | required: seals operator TOTP secrets |
| `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` | single-use first-admin bootstrap |
| `PROBECTL_PROVIDER_BREAKGLASS_MAX_TTL_MINUTES` | caps a break-glass lifetime |
| `PROBECTL_IR_PUBLIC_KEY_DIR` | required to start the plane: the tenant IR public keys |
| `PROBECTL_AUDIT_WORM_DIR` | required to start the plane: signed audit export |
| `PROBECTL_SESSION_IDLE_TIMEOUT`, `PROBECTL_SESSION_HMAC_KEY` | operator inactivity window; keyed session hashing |
| `PROBECTL_TRUSTED_PROXIES` | which proxies' client address the login limiter trusts |
| `PROBECTL_MIGRATE_DATABASE_URL` | needed to create siloed tenants |
| `PROBECTL_DEPLOYMENT_PROFILE` | the single-tenant ceiling |
| `PROBECTL_SILO_FAILURE_MODE`, `PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL` | quarantine behaviour |
| `PROBECTL_PROVISION_REAP_INTERVAL`, `_AFTER`, `_MAX` | the stranded-provisioning sweep |

The plane also needs an MSP-tier license (`PROBECTL_LICENSE_FILE`); see
[Editions](editions.md). If a hard requirement is missing, startup returns an
error: the plane needs a database pool, the license manager, the IR sidecar
and `PROBECTL_ENVELOPE_KEY`. Only the last of these errors names a setting
([`provider.go`](../ee/provider/provider.go), lines 101-113). The IR public
keyring ([`ir_investigator.go`](../cmd/probectl-control/ir_investigator.go),
line 42) and the signed audit export
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go), lines 608-613).

## Tenant-consented monthly and compliance reports

Moved to [Tenant-consented monthly and compliance reports](provider-console.md#tenant-consented-monthly-and-compliance-reports).

## Prospect assessments

Moved to [Prospect assessments](provider-console.md#prospect-assessments).
