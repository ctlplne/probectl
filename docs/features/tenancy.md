# Tenancy & hard isolation

> - **Kind:** Concept
> - **What it is:** The overview of how probectl serves many customers (tenants) from one deployment: what a [tenant](../glossary.md#tenant) is, the three isolation models (pooled, siloed, hybrid), fairness, editions and licensing, the [provider plane](../glossary.md#provider-plane) and its console, white-label branding, and metering.
> - **Why it exists:** Leaking one customer's data to another is the worst failure a shared monitoring platform can have. This page shows where probectl draws the boundary, which code enforces it, and which edition and license opens each piece, so you can pick the right detail page.
> - **Use it when:** You are an architect, security reviewer or operator at a managed service provider ([MSP](../glossary.md#msp)) deciding how to host tenants, or you want the map before reading the isolation, fairness, editions and provider pages.
> - **Read before:** [Architecture](../architecture.md), for the [control plane](../glossary.md#control-plane), the stores and the bus that this page refers to.
> - **Read after:** [Tenant isolation models](../isolation.md), for the mechanism behind each model.

## What a tenant is

A [tenant](../glossary.md#tenant) is one customer or organization whose data
probectl keeps apart from every other customer's data in the same deployment.
Every record, query, metric and agent belongs to exactly one tenant. probectl
checks the tenant before it checks roles and permissions, so the tenant is the
outermost boundary.

The analogy is an apartment building. Many residents share the structure, and
every unit has its own lock. The building manager's master key opens the boiler
room, not anyone's flat. The provider plane (below) is that manager.

probectl is multi-tenant because a managed service provider
([MSP](../glossary.md#msp)) hosts many customers on one installation it runs
for them, and a team that runs one installation for one company is the same
design with one tenant.

**Single-tenant is the one-tenant case, with no separate code path.** The
repository shows it three ways:

- The seeded default tenant is an ordinary tenant with a fixed identifier
  ([`tenancy.go:27-29`](../../internal/tenancy/tenancy.go)). It reads and writes
  through the same `tenancy.InTenant` wrapper as every other tenant
  ([`tenancy.go:120`](../../internal/tenancy/tenancy.go)).
- The deployment profile `PROBECTL_DEPLOYMENT_PROFILE` takes `single`,
  `multi-tenant` or `regulated`, and `single` is the default
  ([`config.go:1139`](../../internal/config/config.go)). The profile does not
  pick a different storage path. It sets the defaults for the [ClickHouse](../glossary.md#clickhouse) and bus
  protections: off under `single`, on under the other two
  ([`config.go:1140-1141`](../../internal/config/config.go),
  [`config.go:1331-1341`](../../internal/config/config.go)). The [Postgres](../glossary.md#postgres)
  row-security boot check (`AssertIsolationPosture`) runs in every profile
  ([`builders.go:184`](../../cmd/probectl-control/builders.go)). A separate
  login-role check (`AssertLoginRolePosture`,
  [`posture.go:52-58`](../../internal/tenancy/posture.go)) can be relaxed only
  by the explicit, dangerous override `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB`
  ([`config.go:1173`](../../internal/config/config.go)). [Configuration](../configuration.md)
  lists both keys.
- A control plane that runs `single` refuses to start once Postgres holds more
  than one tenant, unless you turn the ClickHouse protections on yourself
  ([`posture.go:877-890`](../../internal/tenancy/posture.go), called from
  [`builders.go:193`](../../cmd/probectl-control/builders.go)).

## How the pieces fit

| Piece | What it is | Why it exists | Where the code lives | Detail page |
| --- | --- | --- | --- | --- |
| Isolation models | Pooled (shared stores), siloed (per-tenant stores), hybrid (shared control state, per-tenant telemetry) | Trade cost and density against physical separation, per deployment and per tenant | [`internal/tenancy`](../../internal/tenancy/isolation.go) (the vocabulary), [`ee/silo`](../../ee/silo/planner.go) (siloed and hybrid) | [Tenant isolation models](../isolation.md) |
| Fairness | Per-tenant rate and query limits | One busy tenant must not starve the others | [`internal/fairness`](../../internal/fairness/), built in [`fairness_gate.go`](../../cmd/probectl-control/fairness_gate.go) | [Fairness](../fairness.md) |
| Editions and licensing | A signed license file that opens `ee/` features | One binary serves free and commercial use | [`internal/license`](../../internal/license/license.go), seams in [`ee_attach.go`](../../cmd/probectl-control/ee_attach.go) | [Editions](../editions.md) |
| Provider plane | The operator surface an MSP uses to run tenants | Provisioning and fleet health need a cross-tenant domain that cannot read telemetry | [`ee/provider`](../../ee/provider/provider.go) | [Provider plane](../provider-plane.md), [Commercial plane](commercial-plane.md) |
| Provider console | The web app for those operators | A separate screen so an operator never mistakes it for a tenant | [`ee/web/provider`](../../ee/web/) | [Provider console](../provider-console.md) |
| White-label | A customer's own name, logo, colours and domain | An MSP resells under its customer's brand | [`ee/whitelabel`](../../ee/whitelabel/) | [MSP customer branding](../white-label.md) |
| Metering | Per-tenant usage counters, quotas and a signed export | An MSP bills its customers | [`ee/billing`](../../ee/billing/billing.go) | [Metering](../metering.md) |

Organizations, teams and projects inside one tenant are a separate topic. You
can read them with `probectl hierarchy show` or `GET /v1/hierarchy`.
[Identity and access](identity-and-access.md) is their home.

## How isolation works

The boundary sits in the storage layer, below handler code. A handler that
forgets a filter still cannot read another tenant's rows. Each store does it its
own way:

| Store | Mechanism | Evidence |
| --- | --- | --- |
| Postgres (state) | Every tenant-owned table carries a non-null `tenant_id` and has `FORCE ROW LEVEL SECURITY` (row-level security, or [RLS](../glossary.md#rls)) with a `tenant_isolation` policy that matches the session's tenant. `FORCE` binds the table owner too. | [`0002_tenancy_core.sql:61-100`](../../migrations/0002_tenancy_core.sql) |
| Postgres (access path) | `InTenant` assumes the non-superuser role `probectl_app` and sets the tenant for the transaction. No tenant in context returns `ErrNoTenant`. | [`tenancy.go:33-37`](../../internal/tenancy/tenancy.go), [`tenancy.go:120`](../../internal/tenancy/tenancy.go) |
| Postgres (boot check) | At startup the control plane checks, inside a real `probectl_app` transaction, that the role is neither superuser nor `BYPASSRLS`, and that every table with a `tenant_id` column forces row security. A violation stops the start. | [`posture.go:35-58`](../../internal/tenancy/posture.go), [`builders.go:184`](../../cmd/probectl-control/builders.go) |
| ClickHouse (events) | `tenant_id` leads the partition key. Under `multi-tenant` and `regulated`, tenant scoping on reads is on by default for every plane (`WithTenantScoping`). The row policy and reader login are described in [How each store enforces isolation](../isolation.md#how-each-store-enforces-isolation). | [`clickhouse.go:45`](../../internal/store/flowstore/clickhouse.go), [`clickhouse.go:372-377`](../../internal/store/flowstore/clickhouse.go), [`config.go:1331`](../../internal/config/config.go) |
| Siloed Postgres | A per-tenant schema. Row security is recreated there as `FORCE` plus a `RESTRICTIVE` guard tied to the schema's tenant, so a stray permissive policy cannot open it. The boot check scans every schema. | [`planner.go:75-100`](../../ee/silo/planner.go), [`posture.go:130-141`](../../internal/tenancy/posture.go) |
| Bus (message pipe) | A siloed tenant's topics sit in a namespace: `TopicFor("t-acme", "probectl.network.results")` gives `probectl.t-acme.network.results`. An invalid namespace is an error, never a fall back to the shared topic. | [`bus.go:301-321`](../../internal/bus/bus.go), [`isolation.go:151`](../../internal/tenancy/isolation.go) |
| Object store | A siloed or hybrid tenant's artifacts use the key prefix `silo/<tenant-id>`. A pooled tenant keeps `tenant/<id>/`. | [`isolation.go:159-162`](../../internal/tenancy/isolation.go) |

Physical separation stacks on top of the pooled scoping and never replaces it.
The router that picks a tenant's stores must fail closed. A routing error
surfaces as an error, and a siloed tenant never drops back to the shared stores
([`isolation.go:77-80`](../../internal/tenancy/isolation.go)). A tenant that the
registry does not know is refused
([`router.go:238-244`](../../ee/silo/router.go)).

The cross-tenant isolation gate runs with `make test-isolation`, which runs
`go test -tags=isolation -race -count=1 -timeout 60m ./...`
([`Makefile:177-179`](../../Makefile)). The suite includes
`TestCrossTenantIsolation`, which shows that a predicate-free query still returns
only the caller's rows
([`isolation_gate_test.go:68`](../../internal/tenancy/isolation_gate_test.go)),
and `TestAssertIsolationPostureCatchesUnforcedRLS`, which shows the boot check
is not vacuous
([`posture_isolation_test.go:59`](../../internal/tenancy/posture_isolation_test.go)).
Those tests need a Postgres database. The next section runs the ones that do
not.

## Running example: one tenant, then a second

Take a deployment that starts as `single` and holds one tenant, `acme`. Two
checks decide what happens when a second tenant appears. First, the configuration
test shows what each profile turns on by default:

```sh
go test -count=1 -v -run 'TestDeploymentProfileDefaultsCHScoping' ./internal/config/
```

```text
=== RUN   TestDeploymentProfileDefaultsCHScoping
=== RUN   TestDeploymentProfileDefaultsCHScoping/single_keeps_app-layer_scoping
=== RUN   TestDeploymentProfileDefaultsCHScoping/multi-tenant_enables_DB-layer_isolation_on_every_plane
=== RUN   TestDeploymentProfileDefaultsCHScoping/regulated_enables_DB-layer_isolation_on_every_plane
=== RUN   TestDeploymentProfileDefaultsCHScoping/single_profile_may_explicitly_enable_one_DB_scoping_plane
--- PASS: TestDeploymentProfileDefaultsCHScoping (0.01s)
    --- PASS: TestDeploymentProfileDefaultsCHScoping/single_keeps_app-layer_scoping (0.00s)
    --- PASS: TestDeploymentProfileDefaultsCHScoping/multi-tenant_enables_DB-layer_isolation_on_every_plane (0.00s)
    --- PASS: TestDeploymentProfileDefaultsCHScoping/regulated_enables_DB-layer_isolation_on_every_plane (0.00s)
    --- PASS: TestDeploymentProfileDefaultsCHScoping/single_profile_may_explicitly_enable_one_DB_scoping_plane (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/config	0.432s
```

Second, the boot check counts tenants. With one tenant, `single` starts. With
two, it refuses:

```sh
go test -count=1 -v -run '^TestAssertDeploymentProfilePosture$' ./internal/tenancy/
```

```text
=== RUN   TestAssertDeploymentProfilePosture
=== RUN   TestAssertDeploymentProfilePosture/multi-tenant_profile_skips_the_check
=== RUN   TestAssertDeploymentProfilePosture/regulated_profile_skips_the_check
=== RUN   TestAssertDeploymentProfilePosture/single_but_operator_explicitly_scoped_CH
=== RUN   TestAssertDeploymentProfilePosture/single,_one_tenant_is_fine
=== RUN   TestAssertDeploymentProfilePosture/single,_zero_tenants_is_fine
=== RUN   TestAssertDeploymentProfilePosture/single,_two_tenants_REFUSES_(fail_closed)
=== RUN   TestAssertDeploymentProfilePosture/single,_many_tenants_REFUSES
--- PASS: TestAssertDeploymentProfilePosture (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/multi-tenant_profile_skips_the_check (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/regulated_profile_skips_the_check (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/single_but_operator_explicitly_scoped_CH (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/single,_one_tenant_is_fine (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/single,_zero_tenants_is_fine (0.00s)
    --- PASS: TestAssertDeploymentProfilePosture/single,_two_tenants_REFUSES_(fail_closed)
    --- PASS: TestAssertDeploymentProfilePosture/single,_many_tenants_REFUSES
PASS
ok  	github.com/ctlplne/probectl/internal/tenancy	0.096s
```

What this shows: you do not move to a different product to add a second
customer. You change `PROBECTL_DEPLOYMENT_PROFILE` to `multi-tenant` (or
`regulated`), and the ClickHouse and bus protections come on. The same
`InTenant` path and the same Postgres policies served `acme` all along.

Once running, a tenant can read its own effective posture. The command prints
the usage line below; the response shape and fields are on the
[isolation page](../isolation.md).

```sh
go run ./cmd/probectl isolation status -h
```

```text
usage: GET /v1/isolation/status [--query k=v] [--body JSON | --body-file <0600-file|->]
show this tenant's effective isolation posture
```

## Fairness

In a pooled deployment many tenants share one pipeline and one set of stores.
The noisy-neighbor problem is one tenant flooding results or queries until the
others slow down. Fairness gives each tenant its own ingest token buckets and
query limits, and counts what it sheds, so the damage stops at that tenant.

Fairness enforcement is core and runs in every edition. The license table says
so ([`license.go:108-111`](../../internal/license/license.go)), and the control
plane builds the gate whatever the license is
([`serve_runtime.go:503`](../../cmd/probectl-control/serve_runtime.go)). The
limits, their defaults and the `/v1/fairness` accounting are on the
[fairness page](../fairness.md) and in [Configuration](../configuration.md).

## Editions and licensing

probectl is source-available. The core is licensed under the Business Source
License 1.1 (BUSL-1.1). Its Additional Use Grant requires preserving the probectl
name, logos and "Powered by probectl" attribution, and each version converts to
the Mozilla Public License 2.0 (MPL-2.0) on its Change Date. The client tree
(`pkg/`, `proto/`, `examples/`) is MPL-2.0 ([`LICENSE:5-21`](../../LICENSE)).
Commercial code lives only under `ee/`.

The table `tierFeatures` decides each tier's feature set
([`license.go:112-123`](../../internal/license/license.go)). A license file may also list extra features beyond its tier
(`claims.Features`, checked in `granted()`,
[`license.go:495-510`](../../internal/license/license.go)):

| Tier | Opens, among its features |
| --- | --- |
| Core (no license file) | Everything not listed below, including pooled isolation and fairness. |
| Enterprise | `siloed_isolation`, plus `fips`, `byok`, `governance`, `remediation`, `ha_support`. |
| MSP | The Enterprise set, plus `provider_plane` and `metering`. |

White-label branding has no feature of its own. The provider-plane seam builds
it, so it needs `provider_plane`
([`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go),
[`ee_attach.go:296`](../../cmd/probectl-control/ee_attach.go)). Enterprise gets
siloed and hybrid isolation but not the provider plane, metering or branding.
[Editions](../editions.md) holds the full table and the license file format.

How a license is checked and what happens when it lapses:

- **Offline.** The control plane verifies an Ed25519 signature locally against
  public keys compiled into the binary. It makes no network call
  ([`license.go:7-10`](../../internal/license/license.go)).
- **No file means Core.** The full core runs, with no time limit
  ([`license.go:18`](../../internal/license/license.go)). A present but
  invalid file is a startup error ([`license.go:19-21`](../../internal/license/license.go)).
- **Gated at the seams.** Tier checks live in `internal/license`. The
  `Build*` and attach functions in `cmd/probectl-control` call `lic.Has(...)` for
  siloed isolation, metering and the provider plane
  ([`ee_attach.go:71`](../../cmd/probectl-control/ee_attach.go),
  [`ee_attach.go:144`](../../cmd/probectl-control/ee_attach.go),
  [`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go)).
  A feature without a license behaves like a disabled flag.
- **Expiry.** `GracePeriod` is 30 days
  ([`license.go:194`](../../internal/license/license.go)). Before expiry the
  state is `active`. For 30 days after, it is `grace` and features keep working
  with a banner. After that it is `read_only`: `Mode` reports `read_only` for every
  granted feature ([`license.go:463-470`](../../internal/license/license.go),
  [`license.go:512-521`](../../internal/license/license.go)), and commercial
  write paths check it and return `ErrReadOnly`
  ([`license.go:217-220`](../../internal/license/license.go)). Two consumers: the provider plane's `writable()` refuses mutations
  ([`service.go:335-339`](../../ee/provider/service.go)), and the remote monitoring and management ([RMM](../glossary.md#rmm)) inventory
  sync does the same ([`sync.go:116`](../../ee/rmm/sync.go)). Telemetry paths do
  not use the error.
- **Hidden, not locked.** An unlicensed commercial feature does not appear in
  the interface. Admin → Editions (`GET /v1/editions`) is the one place that
  lists what exists and what your file grants
  ([`editions.md`](../editions.md#unlicensed-ux),
  [`v1.go:180`](../../internal/control/v1.go)).

## Provider plane, console and break-glass

The [provider plane](../glossary.md#provider-plane) is the surface an MSP's own
staff use to create, suspend and offboard tenants and to watch fleet health. Its
operators are a separate kind of account from tenant users, with their own
sessions, mandatory multi-factor sign-in and their own audit stream
([`provider.go:14-16`](../../ee/provider/provider.go)).

**Operators get no implicit read of tenant telemetry.** Every provider query runs
as the `probectl_provider` Postgres role. It has no read on `tests`, `results`,
`incidents` or any other telemetry table. Its row-level read on `agents` was
revoked; it sees the fleet only through two aggregate views of counts and
versions
([`0088_provider_agent_fleet_aggregate_only.sql:43-48`](../../migrations/0088_provider_agent_fleet_aggregate_only.sql)).
Its direct read and delete on tenant `audit_events` were revoked too; audit
retention and erasure run through definer functions that take the tenant ID
([`0109_audit_retention_definer_least_priv.sql:372`](../../migrations/0109_audit_retention_definer_least_priv.sql)).
It keeps management grants on non-telemetry tables such as `usage_records`,
`tenant_quotas`, `tenant_keys` and `tenant_governance`. The full table of
grants is on the [provider plane](../provider-plane.md#the-database-role-holds-no-grant-on-telemetry) page.
`TestProviderRoleCannotReadTelemetry` proves the role is denied
([`pgstore_integration_test.go:1025`](../../ee/provider/pgstore_integration_test.go)).

The one way in is [break-glass](../glossary.md#break-glass). A grant names an
operator, a tenant, a reason and a scope, and it carries an
`expires_at` that must be later than `granted_at`
([`0004_provider.sql:19-30`](../../migrations/0004_provider.sql)). The schema allows the scope `read` or `write`, but the only code that creates a grant, `RequestBreakGlass`, hard-codes `read` ([`service.go:935`](../../ee/provider/service.go)); no path issues a write grant. The tenant
consents to it, and each access is written to the provider audit stream before
data is returned ([`provider.go:21-23`](../../ee/provider/provider.go)). The
maximum lifetime is `PROBECTL_PROVIDER_BREAKGLASS_MAX_TTL_MINUTES`
([`config.go:1526`](../../internal/config/config.go)); the request, consent and
audit steps are on the [provider plane page](../provider-plane.md#break-glass-the-only-path-to-tenant-telemetry).

Without the `provider_plane` license feature, the handler is never attached
([`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go)). The
[provider console](../provider-console.md) is the web screen for the plane.

## White-label and metering

**White-label.** A provider sets a customer's name, logo, colours and domain.
The fixed attribution string is "Powered by probectl"
([`branding.go:19`](../../internal/branding/branding.go)), and the tenant
indicator and the separate provider console stay in place. See
[MSP customer branding](../white-label.md).

**Metering.** The MSP counts each tenant's usage for showback and its own
billing. `attachMetering` returns nothing unless the license has `metering`
([`ee_attach.go:71-73`](../../cmd/probectl-control/ee_attach.go)). Usage is
exported by the operator and not sent anywhere by probectl. See
[Metering](../metering.md).

## Limits to know

- The guarantee probectl makes is the one the isolation suite tests: a query for
  another tenant's rows returns nothing. Pooled is shared infrastructure that the
  storage layer hardens. It is not physical separation. If your compliance rules need that, choose siloed or
  hybrid ([Tenant isolation models](../isolation.md)).
- The deployment profile only changes ClickHouse and bus defaults. The Postgres
  row-security boot check never turns off (the login-role check has the override named above). `single` with several tenants is refused at boot,
  and the `multi-tenant` profile adds stricter requirements, such as durable
  stores and verified Transport Layer Security ([TLS](../glossary.md#tls)) to the datastores
  ([`config.go:1688-1692`](../../internal/config/config.go),
  [`config.go:1919-1934`](../../internal/config/config.go)).
- Residency, schema upgrades across silos and the object-store namespace limits
  belong to the isolation page; this page does not repeat them.
- When a tenant cannot be established, a path returns nothing. Empty results are
  intended behaviour.

**Covers:** F50, F52, F57
