# Tenant isolation at the storage layer

> - **Kind:** Concept
> - **What it is:** The security-review view of [tenant](../glossary.md#tenant) isolation: what stops one tenant reading another's data when application code is wrong, which privileged accounts can still cross tenants, and which tests prove it.
> - **Why it exists:** A buyer or auditor asks one question: "If a handler forgets its tenant filter, what then?" The mechanics are in [Isolation](../isolation.md). This page answers the review question: the failure each layer absorbs, the reach each account keeps, and the evidence you can rerun.
> - **Use it when:** You are assessing probectl for a procurement or an audit, or you need the list of residual cross-tenant reach and where each item is owned.
> - **Read before:** [Isolation](../isolation.md), for the pooled, siloed and hybrid models and how each store enforces them.
> - **Read after:** [Threat model](threat-model.md), for the same residual risks set against attackers, and [Hardening](../hardening.md), for the deployment settings that close them.

## The review question

[Guardrail G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary)
says tenant isolation is enforced at the storage layer, never in handler code
alone. A handler that forgets a `WHERE tenant_id = ...` filter is the failure
the design assumes will happen. The database then refuses to return another
tenant's rows, because the policy sits below the handler.

This page does not repeat how each store does that. It records, for each store,
what stops a query that lost its tenant filter and what does not.

Terms used below, each defined where [Isolation](../isolation.md) explains it:
a **pooled** tenant shares tables with other tenants, a **siloed** tenant has
its own [Postgres](../glossary.md#postgres) schema and [ClickHouse](../glossary.md#clickhouse) database (a **silo**), and a **hybrid**
tenant is pooled in Postgres and siloed in ClickHouse
([the three models](../isolation.md#the-idea)). A **row policy** is a database
rule that filters the rows a query may see. The **reader login** is the
ClickHouse account that runs tenant reads under such a policy, and the
**control login** is the account that inserts, migrates and erases. The
**deployment profile** (`single`, `multi-tenant` or `regulated`) sets whether
ClickHouse tenant scoping is on by default. The **provider role**
(`probectl_provider`) is the Postgres role the [provider plane](../glossary.md#provider-plane)
uses for cross-tenant operations.

| Store | What stops a query that lost its filter | What it does not stop |
| --- | --- | --- |
| Postgres | An [RLS](../glossary.md#rls) policy on every table with a `tenant_id` column. `FORCE` makes the policy bind the table's owner too; without it the owner bypasses the policy. The policy matches rows to the tenant that `tenancy.InTenant` bound to the transaction, and matches no row when none is bound ([`0002_tenancy_core.sql:84-107`](../../migrations/0002_tenancy_core.sql), [`tenancy.go:143-199`](../../internal/tenancy/tenancy.go)). The role the transaction assumes, `probectl_app`, is `NOLOGIN NOSUPERUSER NOBYPASSRLS` ([`0007_app_role.sql:14`](../../migrations/0007_app_role.sql)). | A login role that bypasses RLS, on paths that never assume `probectl_app`. The provider role and two grants on the audit retention function keep cross-tenant reach on purpose. See [Residual reach](#residual-reach). |
| ClickHouse | The reader-scope row policy `probectl_reader_scope`, when tenant scoping is on. See [ClickHouse](#clickhouse). Tenant-keyed calls with no tenant fail with `ErrNoTenant` ([`flowstore/clickhouse.go:616-618`](../../internal/store/flowstore/clickhouse.go), [`pathstore/clickhouse.go:564`](../../internal/store/pathstore/clickhouse.go), [`ebpfstore/clickhouse.go:304`](../../internal/store/ebpfstore/clickhouse.go)). | The control login, which no row policy filters. With scoping off, the application filter is the only boundary. |
| Metrics store, object store | A label or a key prefix added by code ([`selector.go:203-214`](../../internal/promapi/selector.go), [`objectstore.go:285-288`](../../internal/objectstore/objectstore.go)). | A defect in that code. These stores have no database policy behind it. |
| [Message bus](../glossary.md#message-bus) | Topic and lane routing by tenant, in code. The bus has no database-level filter. See [Isolation](../isolation.md#the-message-bus). | A defect in that routing. |

The mechanics of each store are in [Isolation](../isolation.md#how-each-store-enforces-isolation).

## Postgres: what refuses to start

Before the [control plane](../glossary.md#control-plane) accepts traffic, it checks its own database
configuration and exits when a check fails
([`builders.go:180-195`](../../cmd/probectl-control/builders.go)). The checks
exist because RLS binds only a role that cannot bypass it. A superuser
connection ignores every policy.

| Check | What makes the control plane refuse to start | Code |
| --- | --- | --- |
| Login role | The login is a superuser or has `BYPASSRLS`, or it inherits `probectl_provider` instead of being allowed only to assume it, or it cannot assume it. | [`posture.go:59-102`](../../internal/tenancy/posture.go) |
| Assumed role | After `SET LOCAL ROLE probectl_app`, the role is a superuser or has `BYPASSRLS`. | [`posture.go:123-128`](../../internal/tenancy/posture.go) |
| `FORCE` on every tenant table | Any table in any non-system schema, silo schemas included, has a `tenant_id` column without RLS enabled and forced. Finding no tenant table at all also refuses. | [`posture.go:205-207, 219-221, 228-231`](../../internal/tenancy/posture.go) |
| Silo guard | A silo table has no `tenant_id uuid NOT NULL`, or lacks the `RESTRICTIVE` policy that binds rows to the tenant in the schema name. | [`posture.go:187-200, 281-330`](../../internal/tenancy/posture.go) |
| Pre-tenant tables | One of eight tables that resolve authentication or provider metadata before a tenant is bound does not have exactly one strict application policy, so an unset tenant could match rows. | [`posture.go:378-387`](../../internal/tenancy/posture.go) |
| Provider reads | The provider role holds an unscoped read policy on a table that carries tenant data, other than the tables classified as provider-managed. A classified table that no longer carries a provider policy also refuses. | [`posture.go:453-466, 480-556`](../../internal/tenancy/posture.go) |
| Provider-owned settings | `probectl_app` can write one of five provider-owned configuration tables, or holds any privilege on one of four provider-domain tables. | [`posture.go:638-645, 716-721`](../../internal/tenancy/posture.go) |
| Grants match policies | A permissive `ALL` or `SELECT` policy names `probectl_app` and the role lacks `SELECT` on the table. Provider-managed tables are exempt. | [`posture.go:582-606`](../../internal/tenancy/posture.go) |
| Profile | `PROBECTL_DEPLOYMENT_PROFILE=single` with more than one tenant in the registry, while ClickHouse tenant scoping or strict lanes are incomplete. | [`posture.go:877-899`](../../internal/tenancy/posture.go) |

The checks are real, not decorative. The `cross-tenant-isolation` continuous integration (CI) job runs
tests that pass on a correctly migrated database and reject a deliberately
unforced table ([`posture_isolation_test.go:59`](../../internal/tenancy/posture_isolation_test.go)).


## Residual reach

Each row is one place where a privileged account or a code path can still
cross tenants. Each has one owner page. This page does not restate that page.
The table is not exhaustive: [Provider plane](../provider-plane.md#the-database-role-holds-no-grant-on-telemetry)
holds the full grant list, including `SELECT` and `INSERT` on
`ir_attribution_records` ([`0079:150`](../../migrations/0079_ir_attribution_sidecar.sql))
and, in each silo, the provider grants on `audit_subject_erasures`
([`planner.go:496-501`](../../ee/silo/planner.go)).

| Residual reach | Guardrail | Owner |
| --- | --- | --- |
| With `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true`, the login check returns success for a superuser or `BYPASSRLS` login ([`posture.go:59-82`](../../internal/tenancy/posture.go)). Paths on the bare pool, which never assume `probectl_app`, then read across tenants ([`posture.go:50-58`](../../internal/tenancy/posture.go)). | [G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) | [Configuration](../configuration.md) |
| The provider role has no raw grant or permissive policy on `credential_locators` or `agent_identity_revocations`. A fenced, tenant-specific erasure function and a narrow revocation-list function replace the former global table reads/deletes ([`0274`](../../migrations/0274_sensitive_provider_function_boundary.sql)). The migration owner and pre-tenant function owner remain privileged. | G7-1 | [Provider plane](../provider-plane.md#the-database-role-holds-no-grant-on-telemetry) |
| Ordinary [BYOK](../glossary.md#byok) operations use a separate online key login and tenant-scoped RLS with a write-fence lease ([`0276`](../../migrations/0276_online_tenant_key_role.sql)). The request and provider roles have no raw `tenant_keys` grant. The online key login can assume the app role for atomic audit and can set any tenant GUC, so its credential remains a cross-tenant secret. A separate one-shot login can inventory and compare-and-swap managed wrapped KEKs, never BYOK refs ([`0274`](../../migrations/0274_sensitive_provider_function_boundary.sql)). | G7-1, [G7-6](../guardrails.md#g7-6--secrets) | [BYOK](../byok.md#who-can-read-the-key-table) |
| The audit retention function `probectl_prune_tenant_audit_prefix` trusts the tenant, watermark and cutoff its caller passes in. `EXECUTE` is granted to `probectl_app` as well as the provider role, so a session holding either role can delete an older prefix of any tenant's chain ([`0109:158-246, 254-256`](../../migrations/0109_audit_retention_definer_least_priv.sql)). | [G7-7](../guardrails.md#g7-7--audit-everything) | [Audit](../audit.md#retention-and-the-chain) |
| The ClickHouse control login is not filtered by any row policy ([`siloscope.go:25-27`](../../internal/store/chclient/siloscope.go), [`clickhouse-init.sh:15-19`](../../deploy/compose/prod/clickhouse-init.sh)). It inserts, migrates, erases and counts, and holds `INSERT` on every database ([`clickhouse-init.sh:68`](../../deploy/compose/prod/clickhouse-init.sh)), so it can write into any tenant's partition. | G7-1 | [Configuration](../configuration.md) |
| The control login serves tenant reads only when tenant scoping is off, which is the `single` profile default ([`config.go:1139-1140`](../../internal/config/config.go), [`reader.go:119-122`](../../internal/store/chclient/reader.go)). The application filter is then the only boundary. With scoping on, reads use the reader lane. The profile check above refuses `single` with more than one tenant. | G7-1 | [Isolation](../isolation.md#clickhouse-database-level-tenancy) |

## ClickHouse

Production installs one row policy, `probectl_reader_scope`, through
`installCHReaderPolicy` and `EnsureReaderRowPolicy`, and the control plane
exits if the live proof of the reader fails
([`builders.go:646-672`](../../cmd/probectl-control/builders.go)). The policy,
the per-tenant silo scope, the reader's boot proof and the scoping defaults are
described in [Isolation](../isolation.md#clickhouse-database-level-tenancy), and
the keys are in [Configuration](../configuration.md). The review points are:

- A read with no tenant setting matches no row and fails closed, because the
  compose ClickHouse `default` profile sets the setting to the empty string
  ([`users.xml:10-12`](../../deploy/compose/prod/clickhouse/users.xml)).
- With scoping on and no reader credential, a read fails. It never falls back
  to the control login ([`reader.go:119-138`](../../internal/store/chclient/reader.go)).
- `probectl_tenant_isolation`, keyed on `currentUser()`, has no production
  installer: `ensureRowPolicies` is unexported and only test files call it
  ([`flowstore/clickhouse.go:655`](../../internal/store/flowstore/clickhouse.go)).
  The repository ships no installer for a per-tenant ClickHouse login.
- Values in flow and path store queries are server-bound parameters, so a tenant
  id such as `x' OR '1'='1` arrives as data. The CI check `no-stringbuilt-sql`
  scans value interpolation only in `flowstore`, `pathstore` and `chmigrate`
  ([`check_stringbuilt_sql.sh:25`](../../scripts/check_stringbuilt_sql.sh)).
  Repository-wide it bans only the old `chStr`, `chTime` and `sqlStr` helpers
  (`:31-33`). The [OTLP](../glossary.md#otlp) ([OpenTelemetry](../glossary.md#opentelemetry) protocol), [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter), endpoint and silo code are not scanned.
- Names that SQL cannot bind are matched against a strict pattern first: reader
  and service user names in the stores (`chUserRe`, for example
  [`flowstore/clickhouse.go:678`](../../internal/store/flowstore/clickhouse.go))
  and silo database, table and user names ([`siloscope.go:39-45`](../../internal/store/chclient/siloscope.go)).

### What the policy does not contain

The reader policy contains a lost or misrouted query. It is not proven against
injected SQL. The reader is created without `READONLY`
([`clickhouse-init.sh:73-75`](../../deploy/compose/prod/clickhouse-init.sh)), and
no test in the repository sends SQL that sets `SQL_probectl_tenant` itself.
*(Unverified: ClickHouse would let such text override the request's setting,
and let the reader list other tenants' database names. The repository neither
shows nor tests either. Treat the policy as a guard against a lost filter, not
against injection.)* The store adds the setting itself from the authenticated
tenant.

## At-rest encryption of sensitive tenant values

Sealed values (for example the secrets in [alert](../glossary.md#alert) rules and tenant identity-provider settings, sealed in [`alertrules.go`](../../internal/store/alertrules.go) and [`tenantidp.go`](../../internal/store/tenantidp.go)) use the deployment
envelope key, or a per-tenant key on the licensed tier. The home for this is
[Hardening](../hardening.md#0c-at-rest-encryption--who-encrypts-what), and the
per-tenant case is in [BYOK](../byok.md). Two behaviours matter to a reviewer:

- Without an envelope key, the control plane refuses to start unless the
  keyless development flag is set. The flag is in
  [Configuration](../configuration.md) and stores tenant secrets in plaintext
  ([`builders.go:937-943`](../../cmd/probectl-control/builders.go)).
- A stored value with a sealed prefix (`dv1` or `tk1`) and no registered sealer
  fails to open. It is never returned as text
  ([`tenantcrypto.go:106-120, 191-209`](../../internal/tenantcrypto/tenantcrypto.go)).
  A value with no known prefix is read as legacy plaintext.

## Evidence you can rerun

The isolation lane and the CI job `cross-tenant-isolation` that runs it are
described in [Isolation](../isolation.md#the-isolation-test-suite), with the
posture, silo and reader-lane tests. These are also in the isolation lane:


| Test | What it proves |
| --- | --- |
| `TestAssertLoginRolePosture` ([`login_posture_isolation_test.go:28`](../../internal/tenancy/login_posture_isolation_test.go)) | A superuser login is refused, the override allows it, and a least-privilege login passes. |
| `TestClickHouseSettingScopedReaderPolicy` ([`query_scoping_isolation_test.go:123`](../../internal/store/flowstore/query_scoping_isolation_test.go)) | A reader issuing a predicate-free read sees only its tenant's rows, and sees none when the setting is absent. |
| `TestFlowIngestCrossTenantInjectionRealStores` ([`isolation_ingest_test.go:152`](../../internal/pipeline/isolation_ingest_test.go)) | A flow batch that claims another tenant does not land in that tenant's data. |
| `TestOTLPIngestCrossTenantInjection` ([`isolation_test.go:31`](../../internal/otel/otlp/isolation_test.go)) | An [OTLP](../glossary.md#otlp) ([OpenTelemetry](../glossary.md#opentelemetry) protocol) push authenticated as one tenant and naming another is rejected. |

## Measured result: re-applying the reader policy

The reader policy is converged in two steps, `CREATE ROW POLICY IF NOT EXISTS …`
and then `ALTER ROW POLICY …`, at every boot and on every per-tenant table. The
policy is never replaced: ClickHouse runs `CREATE ROW POLICY OR REPLACE` as
remove-then-insert, and a reader query that started in between found no policy
and read every row (measured on the pinned 24.8 image: 291 of 17,685 concurrent
foreign-tenant reads unfiltered while one replica re-applied the policy; zero
with create-then-alter). The real-ClickHouse proof is
`TestReaderRowPolicyReapplyNeverOpensTheTable` (`internal/store/chclient`,
`-tags isolation`).
