# Stand up and isolate a tenant (MSP / provider)

> - **Kind:** How-to
> - **What it is:** Journey J4: the route a provider operator at an [MSP](../glossary.md#msp) follows to create one customer [tenant](../glossary.md#tenant), choose how isolated its data is, set its limits and brand, hand its first administrator the keys, and export its usage.
> - **Why it exists:** Setting up a customer takes actions in two separate privilege domains, the [provider plane](../glossary.md#provider-plane) and the customer's own tenant. Several pages each own one part. This page puts the parts in order, says who acts at each step, and says what you should see afterwards.
> - **Use it when:** You run a multi-customer probectl deployment and a new customer has signed.
> - **Read before:** [Provider plane](../provider-plane.md), for how operators sign in, and [Editions](../editions.md), for the licence features this journey needs.
> - **Read after:** [Onboarding: from zero to first data](onboarding.md), which gives the new tenant its first [sensor](../glossary.md#sensor) and first result, and [Govern cost, SLOs and sustainability](cost-and-slo-governance.md), which tunes its spend.

## Who this is for

A provider operator at an MSP who holds a provider-plane account and a licence for the provider plane, and who has a new customer to set up. Step 5 needs shell access to the control host, and step 6 belongs to the customer's administrator.

## How it works

A [tenant](../glossary.md#tenant) is one customer's slice of a shared probectl
deployment. An [MSP](../glossary.md#msp) (managed service provider) runs that
deployment for many customers. Two groups of people touch a tenant, and they live
in separate privilege domains.

| | Provider operator | Tenant administrator |
| --- | --- | --- |
| Signs in with | Email, password and a [TOTP](../glossary.md#totp) (time-based one-time password) code, on the provider plane | The customer's identity provider, or a token the tenant mints |
| Session | Its own cookie, `probectl_provider_session` | The tenant session |
| Can do | Create, rename, suspend, resume and offboard tenants; set fairness, quotas and brand; export usage | Everything inside one tenant that its roles allow |
| Can read the tenant's telemetry | Only through a tenant-approved, time-bounded [break-glass](../glossary.md#break-glass) grant ([`service.go`](../../ee/provider/service.go) lines 1302 to 1342) | Yes |

Sources: [`sessions.go`](../../ee/provider/sessions.go) for the cookie and
[`handler.go`](../../ee/provider/handler.go) for the routes. Operator sign-in
needs a TOTP code: [Provider plane](../provider-plane.md#the-privilege-model).

Provisioning a tenant therefore gives you no way to read its telemetry. The
database role the provider plane runs as has no grant on the telemetry tables
([`tenancy.go`](../../internal/tenancy/tenancy.go) lines 100 to 110), and the
integration test `TestProviderRoleCannotReadTelemetry`
([`pgstore_integration_test.go`](../../ee/provider/pgstore_integration_test.go))
proves the role is denied. The fleet view shows counts and agent versions only
([`TenantFleet`](../../ee/provider/store.go)). The one way in is a break-glass
grant, covered in [What you can and cannot see](#what-you-can-and-cannot-see).

The journey has seven steps. The operator does steps 1 to 4. The customer's
administrator does steps 5 and 6. The operator does step 7 at each billing
period.

| Step | Who | You do | State you should see |
| --- | --- | --- | --- |
| 1. Sign in | Operator | Log in to the provider plane. | A provider bearer token |
| 2. Provision | Operator | Create the tenant and choose its isolation model. | Hypertext Transfer Protocol ([HTTP](../glossary.md#http)) 201 and a tenant with `status` `active` |
| 3. Limits | Operator | Set fairness bounds. | The bounds echoed back, and counters under `GET /provider/v1/fairness` |
| 4. Brand | Operator | Set the customer's name, logo, colours or host. | A new brand `revision` |
| 5. First admin | Control host | Bind the customer's first administrator. | A tenant user holding the `admin` role |
| 6. Identity | Tenant administrator | Connect the customer's identity provider and a System for Cross-domain Identity Management ([SCIM](../glossary.md#scim)) token. | Identity settings with `configured` true, and a SCIM token shown once |
| 7. Usage | Operator | Export the signed usage feed. | One row per tenant, meter and day |

## What you need

- A [control plane](../glossary.md#control-plane) built with the commercial `ee/` code and licensed for the
  provider plane. Without that licence every `/provider/*` route answers 404
  ([Provider plane](../provider-plane.md)). [Editions](../editions.md#tiers-and-the-featuretier-table)
  owns the feature-to-tier table.
- A deployment encryption key, `PROBECTL_ENVELOPE_KEY`. The provider plane
  refuses to start without it
  ([Provider plane, Configuration](../provider-plane.md#configuration)).
- A deployment profile that allows a second tenant. A fresh install seeds the
  built-in tenant `default` as active
  ([`0008_seed_default_tenant.sql`](../../migrations/0008_seed_default_tenant.sql)),
  and the default profile is `single`
  ([`config.go`](../../internal/config/config.go) line 1166). On `single`, creating another tenant fails with `409
  single_profile_tenant_cap` unless every [ClickHouse](../glossary.md#clickhouse)
  lane has tenant scoping on (flow, [OpenTelemetry](../glossary.md#opentelemetry), [eBPF](../glossary.md#ebpf), path and endpoint) and
  `PROBECTL_INGEST_STRICT_TENANT_LANES` is true
  ([`config.go`](../../internal/config/config.go) lines 2389 to 2393,
  [`service.go`](../../ee/provider/service.go) lines 778 to 794). The simpler fix is
  `PROBECTL_DEPLOYMENT_PROFILE=multi-tenant`, which turns those on. The keys are in
  [Configuration](../configuration.md#cli-environment) under the deployment profile and
  `*_TENANT_SCOPING` rows.
- For a `siloed` tenant, the migration login `PROBECTL_MIGRATE_DATABASE_URL`.
  Without it siloed provisioning answers `409 silo_ddl_login_required`
  ([`handler.go`](../../ee/provider/handler.go) line 936, [Isolation](../isolation.md#lifecycle)).
- A provider operator account, enrolled with a TOTP code. The enrolment flow is
  in [Provider plane](../provider-plane.md#bootstrap--enrollment--login).
- The control plane's certificate authority ([CA](../glossary.md#ca)) file,
  `ca.crt`, on the machine that runs the command-line interface (CLI).
- Shell access to the control host, for step 5.

The running example uses the control plane at `https://control.example:8443`, the
operator `ops@example.com`, the tenant slug `acme` named "Acme Corp", and the
customer administrator `alice@example.com`.

## Step 1: sign in as an operator

The CLI reads the control plane's address and CA from `PROBECTL_API_URL` and
`PROBECTL_CA_FILE` ([Configuration](../configuration.md#cli-environment)).
Login carries a password, so the CLI refuses an inline `--body`. Put the three
fields in a file only you can read:

```sh
export PROBECTL_API_URL=https://control.example:8443
export PROBECTL_CA_FILE=./ca.crt
umask 077 && cat > login.json   # {"email":"ops@example.com","password":"...","totp":"123456"}
probectl --json provider login --body-file login.json
```

`POST /provider/v1/auth/login` checks the password and TOTP code, slows repeated
failures per address and per account, and returns the operator and a `token`
([`handler.go`](../../ee/provider/handler.go) lines 490 to 528). Export the token
as `PROBECTL_API_TOKEN` so it stays out of the process list. Delete `login.json`
afterwards. A wrong password, a wrong code and an unknown email all give the same
answer ([Provider plane](../provider-plane.md#bootstrap--enrollment--login)).

You see a JSON object with `operator` and `token`. If the licence does not grant
the provider plane, you see 404.

## Step 2: provision the tenant and choose its isolation

`probectl provider create-tenant` is `POST /provider/v1/tenants`
([`surfaces.go`](../../internal/cli/surfaces.go) line 564). Any operator role may
call it. Choose the isolation model in the same call:

| `isolation_model` | What the tenant gets | Needs |
| --- | --- | --- |
| `pooled` (default when omitted) | Shared stores, separated by tenant ID | Nothing extra |
| `hybrid` | A pooled [Postgres](../glossary.md#postgres) control plane, with per-tenant telemetry database, bus namespace and object namespace | The `siloed_isolation` feature |
| `siloed` | Its own database schema, telemetry database, bus topics and object-store namespace | The `siloed_isolation` feature |

The table is a summary. [Isolation](../isolation.md) owns the definitions, the
residency pin and the per-tenant stores. [Editions](../editions.md#tiers-and-the-featuretier-table) lists which tiers
grant `siloed_isolation`. Choosing
`siloed` or `hybrid` without the feature is refused
([`service.go`](../../ee/provider/service.go) lines 613 to 616). The slug must be
lowercase letters, digits and hyphens, 2 to 63 characters, starting with a letter or digit
([`store.go`](../../ee/provider/store.go) line 256). A `residency` is
accepted only on a siloed or hybrid tenant, and only if it names a configured
data plane ([`service.go`](../../ee/provider/service.go) lines 603 to 622).

```sh
probectl --json provider create-tenant \
  --body '{"slug":"acme","name":"Acme Corp","isolation_model":"siloed"}'
```

What happens inside, in the order of `Provision`
([`service.go`](../../ee/provider/service.go) lines 599 to 727):

1. The control plane validates the slug, the model and the residency.
2. It counts active and suspended tenants against the licence's `tenant_band`.
   `0` or absent means unlimited ([Editions](../editions.md#the-license-file)).
   A full band answers `403 tenant_band_exhausted`. Existing tenants are not
   affected, and an offboarded tenant frees its slot.
3. For a pooled tenant, it creates the tenant and writes a provider audit event
   in one transaction.
4. For a siloed or hybrid tenant, it stages the tenant as `provisioning`, outside
   the routable registry, then creates the isolated stores, then publishes the
   tenant as `active`. A failed attempt stays `provisioning` and does not use a
   band slot. Posting the same slug, name, model and residency again resumes it.
5. It seeds the tenant's three system roles: `admin`, `editor` and `viewer`.

The call returns 201 with a tenant object whose fields are `id`, `slug`, `name`,
`status`, `isolation_model`, `residency` and `created_at`
([`Tenant`](../../ee/provider/store.go)). Keep the `id` and export it as `TENANT_ID`: every later step uses it.
The CLI allows five minutes for this call
([`cli.go`](../../internal/cli/cli.go) line 197).

Check the result from both sides. The operator lists tenants with `probectl
provider tenants`. The customer's administrator, once they exist after step 5,
confirms the model the tenant actually routes to with `probectl isolation status`
(`GET /v1/isolation/status`, [`isolationapi.go`](../../internal/control/isolationapi.go)).

The console does the same thing: **Provision** on the **Tenants** card, with
an **Isolation** selector ([`TenantsCard.tsx`](../../ee/web/provider/TenantsCard.tsx)).

## Step 3: set fairness bounds

Many tenants share one pipeline, so a noisy tenant could slow the others. Fairness
bounds each tenant's ingest and query rates. [Fairness](../fairness.md) owns the
policy fields and the shedding rules. The operator reads the live view across all
tenants, then replaces one tenant's policy. The write needs the provider `admin`
role ([`handler.go`](../../ee/provider/handler.go) line 215):

```sh
probectl --json provider fairness
probectl --json provider set-fairness "$TENANT_ID" \
  --body '{"results_per_sec":5000,"queries_per_min":200}'
```

`$TENANT_ID` is the `id` from step 2. A field you leave out keeps its value, and `0`
goes back to the deployment default
([`fairness.go`](../../ee/provider/fairness.go), `handlePutFairness`). The control plane
rejects a negative value, drops its cached policy so the next admission uses the
new one, and writes a provider audit event. You see the policy echoed back. In the
read view, each tenant's `ingest` map carries `admitted_calls`, `admitted_units`,
`shed_calls` and `shed_units` per meter
([`fairness.go`](../../internal/fairness/fairness.go) lines 210 to 229). Rising
shed counters mean the tenant exceeded its rate. We recommend alerting on them.

## Step 4: set the customer's brand

White-label branding is part of the provider plane, so it needs the same MSP
licence. [MSP customer branding](../white-label.md) owns what a brand may contain,
the host and certificate set-up, and the fixed **Powered by probectl**
attribution. The operator needs the provider `admin` role
([`handler.go`](../../ee/provider/handler.go) lines 184 and 185). Brand changes
use a revision so two operators cannot overwrite each other:

```sh
probectl --json provider brand "$TENANT_ID"
printf '{"name":"Acme Network Portal"}' > brand.json
probectl --json provider set-brand "$TENANT_ID" --revision 0 --body-file brand.json
```

`brand` reads the current brand and its `revision`. `set-brand` sends the whole
document with that revision as `If-Match`, a request header that makes the write succeed only if the stored revision still matches. The first revision is `0`
([`customer_brand.go`](../../ee/provider/customer_brand.go) lines 62 to 107). The
control plane refuses a missing revision with 428 `brand_revision_required`, a
stale one with 409 `brand_revision_conflict`, and a host another tenant already
holds with 409 `brand_domain_in_use`
([`handler.go`](../../ee/provider/handler.go) lines 951 to 956). It validates the
name, logo, colours and host, writes the brand and a provider audit event in one
transaction, and returns the new revision in the `ETag` header, a response header that names the current version of the stored brand. The console's
**Brand** action does the same.

A brand never hides the tenant. The console still shows the tenant indicator, and
the provider console stays a separate surface with its own banner
([Provider console](../provider-console.md#the-console)).

## Step 5: bind the customer's first administrator

A person who signs in through single sign-on ([SSO](../glossary.md#sso), using
OpenID Connect, OIDC) is created with no roles, so a new tenant has nobody who can
grant the first role ([Admin](../admin.md)). The provider application programming interface ([API](../glossary.md#api)) cannot grant tenant
roles. Run this on the control host, which has database access:

```sh
probectl-control bootstrap-admin -tenant "$TENANT_ID" -email alice@example.com
```

In the provider console, **Set up** beside the tenant shows this command with the
tenant's ID filled in, for Docker Compose, for [Kubernetes](../glossary.md#kubernetes) and for a program on the
server. The command is idempotent, writes an `rbac.bind` audit event, and creates the
user if they have not signed in yet. For a siloed tenant it uses the same tenancy
router as the server, so the role lands in that tenant's own schema
([Isolation](../isolation.md)). The flags, the container wrapper and the expected
output are in [Getting started, step 1](../getting-started.md#step-1-grant-the-first-admin).

You see a line naming the role, the email, the tenant and the user ID.
`alice@example.com` can now sign in, and the tenant's own roles decide what she
sees.

## Step 6: connect the customer's identity provider and SCIM

The tenant administrator does this in the tenant, with a tenant session or an
API token that holds `directory.write`. The operator does not.

**The identity provider.** `PUT /v1/identity/settings` (CLI: `probectl identity
set-settings`) stores a per-tenant OIDC override. Send `issuer`, `client_id`,
`client_secret` and `redirect_url`; `scopes` defaults to `openid email profile`.
The issuer and redirect URL must use HTTPS (HTTP over [TLS](../glossary.md#tls)). The secret is write-only and stored
sealed ([`tenantidpapi.go`](../../internal/control/tenantidpapi.go) lines 69 to
133). The issuer of a tenant-configured provider must resolve to a public address
([Self-hosted identity provider](../auth/self-hosted-idp.md#where-the-idp-may-live)).
If the customer's provider is inside a private network, use the deployment-level
settings instead. If a custom brand host is set, register that host's
`/auth/callback` URL at the provider ([MSP customer branding](../white-label.md#change-a-customers-brand)).
Read the result with `probectl identity settings`: `configured` and `valid` tell
you the override is in force.

**SCIM.** Mint a per-tenant bearer token so the customer's directory can push
users and groups. `roles` limits what it may hand out, so a leaked token cannot
make an administrator:

```sh
curl --cacert ./ca.crt -X POST \
  -H "Authorization: Bearer $TENANT_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"okta","roles":["viewer","editor"]}' \
  https://control.example:8443/v1/directory/scim-tokens
```

`$TENANT_ADMIN_TOKEN` is an API token for the tenant administrator ([Getting started, step 2](../getting-started.md#step-2-mint-the-first-api-token)). The response has `id`, `name` and `token`, with status 201. Only a hash of the
token is stored, so this is the only time it is shown
([`scimtokensapi.go`](../../internal/control/scimtokensapi.go) lines 64 to 133).
The customer's directory then calls `/scim/v2`; a SCIM group maps to a tenant
role, and deactivating a user deletes their sessions at once
([SCIM and ABAC](../scim-abac.md#deprovision--immediate-revocation)). A user who
signs in without a SCIM group or a grant has no roles
([Self-hosted identity provider](../auth/self-hosted-idp.md)). You can also use
`probectl scim create-token`, the console's **Directory sync (SCIM)** card, or
`probectl-control scim-token`.

## Step 7: export usage for billing

The operator exports the metering feed for the current period. probectl exports
counts; it does not invoice. The feed needs the `metering` feature, which only
the MSP tier grants ([Editions](../editions.md#tiers-and-the-featuretier-table)). Without it the route answers 404.

```sh
probectl billing export --query format=csv > usage.csv
```

`GET /provider/v1/usage/export` renders the feed, signs the exact bytes with an
Ed25519 key (a public-key signature algorithm), and records the export in the provider audit stream first. If it
cannot sign or record, it serves nothing
([`metering.go`](../../ee/provider/metering.go) lines 148 to 192). The CLI checks
the signature before it prints the body ([`cli.go`](../../internal/cli/cli.go)
lines 480 to 507).

The defaults are month to date with a day rollup, and `from`, `to`, `tenant_id`
and `rollup=hour|day` change them
([`metering.go`](../../ee/provider/metering.go) lines 60 to 98). You see this
header and then one row per tenant, meter and day: counters summed, gauges at their
peak ([`export.go`](../../ee/billing/export.go) lines 20 to 33,
[`billing.go`](../../ee/billing/billing.go) lines 124 to 161):

```text
tenant_id,tenant_slug,meter,kind,period_start,period_end,value,unit
```

The meters, the signature headers and the quota rules are in [Metering](../metering.md).

## What you can and cannot see

After step 7 the operator has created, limited, branded and billed a tenant
without reading any of its telemetry. These are the operator's views:

| View | Route | What it shows |
| --- | --- | --- |
| Tenant inventory | `GET /provider/v1/tenants` | Slug, name, status, isolation model |
| Fleet | `GET /provider/v1/fleet` | Agent counts and versions per tenant |
| Usage | `GET /provider/v1/usage` | Meter values |
| Provider audit | `GET /provider/v1/audit` (admin) | The plane's own activity |

Reads of the fleet, tenant list and export are themselves recorded in the audit
stream ([`handler.go`](../../ee/provider/handler.go) lines 181, 197, 219 and 315 to 328).

To read a tenant's latest results during an emergency, an operator needs a
break-glass grant. The grant is explicit and time-bounded. The tenant, not the
operator, approves it, and only for the requesting operator
([`service.go`](../../ee/provider/service.go) lines 940 to 1037 and 1089 to 1157).
An approval by a provider operator is refused as a separation-of-duties
violation, and the tenant can revoke the grant at any time
([Provider plane](../provider-plane.md#break-glass-the-only-path-to-tenant-telemetry)).
Each read increments the grant's use count and appends an access record in the
same transaction, so an access that cannot be recorded does not happen
([`service.go`](../../ee/provider/service.go) lines 1307 to 1347). A request is
refused until the tenant's incident-response public key is installed
(`409 ir_key_unavailable`). Installing that key is a separate step after publication, not part of the
provision call, and break-glass stays unavailable until it is done
([`service.go`](../../ee/provider/service.go) lines 932 to 935,
[Provider plane](../provider-plane.md#tenant-lifecycle)).

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| 404 on every `/provider/*` route | The licence does not grant `provider_plane`, or the build is core-only | Load an MSP licence ([Editions](../editions.md)) |
| `409 single_profile_tenant_cap` | The profile is `single`, tenant scoping is not on for every lane, and a tenant is already active ([`service.go`](../../ee/provider/service.go) lines 778 to 794) | Set `PROBECTL_DEPLOYMENT_PROFILE=multi-tenant` (or `regulated`), or turn on every lane's tenant scoping plus strict tenant lanes (see Prerequisites) |
| `403 tenant_band_exhausted` | The licensed tenant count is used | Offboard a tenant or raise the band |
| Siloed or hybrid refused with a licence error | No `siloed_isolation` feature | Check the licence ([Editions](../editions.md)) |
| `409 silo_ddl_login_required` | No `PROBECTL_MIGRATE_DATABASE_URL` | Set it ([Isolation](../isolation.md#lifecycle)) |
| A tenant stays `provisioning` | The isolated stores failed to build | Post the same body again, or list with `probectl provider provisioning` and abandon it |
| `license_read_only` on a write | The licence is past its 30-day grace | Renew ([Provider plane](../provider-plane.md#license-degrade)) |
| 428 or 409 on `set-brand` | Missing or stale revision, or a host in use | Re-read with `brand`, then retry |
| The first admin cannot sign in | No identity provider is configured for the tenant or the deployment | Set one in step 6, or mint a token ([Getting started, step 2](../getting-started.md#step-2-mint-the-first-api-token)) |

## You are done when

- `probectl provider tenants` lists the tenant as `active` with the isolation
  model you chose.
- The tenant's own administrator can sign in, and `probectl isolation status`
  returns the same model.
- Fairness bounds, and a brand if the customer wants one, are set.
- The customer's directory is connected, and the usage export includes the tenant.
- The operator still has no route to the tenant's telemetry except a grant that
  the tenant approved.

## Next

Give the tenant its first sensor and result in
[Onboarding: from zero to first data](onboarding.md), then tune its spend and
service-level objectives in [Govern cost, SLOs and sustainability](cost-and-slo-governance.md).

**Journey:** J4 · **Visits:** F50, F51, F52, F53, F54, F57, F22, F25
