# Guardrails

> - **Kind:** Reference
> - **What it is:** The twelve non-negotiable rules of probectl, numbered G7-1 to G7-12, each with the rule as written, what it means in plain words, why it exists, where the repository enforces it, and the known limits.
> - **Why it exists:** probectl is source-available, and the security properties an operator trusts are more useful stated plainly than inferred from code. Source files cite these rules by number, so a reader can tell a deliberate constraint from an accident.
> - **Use it when:** You read a `docs/guardrails.md G7-N` comment in the code, review a change that touches a boundary, or check what a security claim rests on.
> - **Read before:** [Glossary](glossary.md), for any term below you do not know, and [Architecture](architecture.md), for the parts the rules protect.
> - **Read after:** [Threat model](security/threat-model.md), for the attackers and the open items, and [Hardening](hardening.md), to apply the rules to a deployment.

## How to read this page

These twelve invariants are non-negotiable properties of probectl. They are not
style preferences and not aspirations: each one is enforced somewhere you can
check — a CI gate, a test, or a build constraint — and a change that requires
violating one is refused rather than accommodated.

Where a rule rests on a design choice that no gate checks directly, its
section says so.

The rules use a few terms. A [tenant](glossary.md#tenant) is one customer's slice of a
deployment. [RBAC and ABAC](glossary.md#rbac-and-abac) are the permission models. [MCP](glossary.md#mcp) is the protocol an AI
assistant uses to call tools. A provider operator's audited, time-limited access to a tenant is
[break-glass](glossary.md#break-glass). [TLS](glossary.md#tls) and HTTPS encrypt a connection ([HTTPS](glossary.md#tls) is [HTTP](glossary.md#http) over TLS).
[SPIFFE](glossary.md#spiffe) names an agent's identity. [BYOK](glossary.md#byok) is a tenant bringing its own key,
and [FIPS](glossary.md#fips) is a standard for validated cryptographic modules. An [IPS](glossary.md#ips) blocks traffic
inline, and a [SIEM](glossary.md#siem) collects security events. [RLS](glossary.md#rls) is database-enforced row filtering.

Source files cite the rules directly. When you read `docs/guardrails.md G7-1`
in a comment, the code is telling you which rule the surrounding lines exist to
hold. The same numbers appear in the headings below, and other pages link to
those headings.

They are published deliberately. A reader who runs probectl is trusting these
properties, so the page states them.

Every section has the same four parts:

| Part | What it gives you |
| --- | --- |
| **Rule of record** | The rule exactly as the project wrote it. It does not change when the explanation changes. |
| **In plain words** | The rule with its terms defined. |
| **Why it exists** | The failure the rule prevents, taken from the code or the page that owns the mechanism. |
| **Where it is enforced** | The gate, test or code, with a link to the file and lines. After it, **Known limits** lists what the rule does not cover, and links to the page that owns the detail. |

The table is the short form. The line numbers in each section are for the
revision this page describes. If a link drifts, search the file for the name.

| Rule | In one line | Strongest check |
| --- | --- | --- |
| [G7-1](#g7-1--tenant-isolation-is-the-outermost-boundary) | The database, not handler code, keeps one [tenant](glossary.md#tenant)'s data from another. | Startup role check and the `cross-tenant-isolation` CI job |
| [G7-2](#g7-2--no-phone-home-ever) | probectl sends nothing to a vendor by default. | `TestE2E` watches the release image and an agent for any contact outside their own network |
| [G7-3](#g7-3--crypto-only-through-internalcrypto) | One package owns every cryptographic primitive. | `scripts/check_crypto_imports.sh`, run by `make lint-go` |
| [G7-4](#g7-4--mtls-between-agents-and-the-control-plane) | Agents prove who they are with a certificate that names their tenant. | The agent listener's [TLS](glossary.md#tls) configuration |
| [G7-5](#g7-5--tenant-boundary-plus-rbacabac-on-every-path) | Every path checks tenant, then permission. | `TestEveryRouteRefusesAnUnderPrivilegedPrincipal` |
| [G7-6](#g7-6--secrets) | Secrets are not hardcoded, logged, put in URLs or committed. | The `secret-scan` CI job |
| [G7-7](#g7-7--audit-everything) | Audit entries form a chain, and provider actions have their own chain. | Chain verification in `internal/audit` |
| [G7-8](#g7-8--remediation-is-observe-only-or-human-gated) | probectl records approvals and never executes a change. | `DOCS-S04` and `TestBPFProgramsAreObserveOnly` |
| [G7-9](#g7-9--detection-is-a-signal-never-an-ips) | Detections are scored signals and never block traffic. | `DOCS-S07` |
| [G7-10](#g7-10--open-data-and-threat-intelligence) | Public data is fetched once, over verified TLS, and treated as untrusted. | `TestEnricherDegradesOnFailure` and the hardened client |
| [G7-11](#g7-11--no-browser-storage-beyond-the-design) | The UI stores one preference and calls no third party. | The Content Security Policy and the web lint rule that bans absolute fetch targets |
| [G7-12](#g7-12--tls-everywhere-fail-closed) | Every listener uses TLS, and a missing credential stops the call. | `internal/crypto/tls.go` and startup validation |

## G7-1 — Tenant isolation is the outermost boundary

**Rule of record**

Catastrophic if broken. Every tenant-scoped query is enforced at the storage
layer — row-level security, partitioning, or a per-tenant silo — never in handler
code alone, and always above RBAC. Every data-path change ships with an isolation test, and CI
runs a standing cross-tenant isolation suite. AI and MCP paths resolve tenant
first, then RBAC. Provider operators get no implicit telemetry read: access is
explicit, time-bounded, consented, and separately audited break-glass. In doubt,
fail closed.

**In plain words**

A [tenant](glossary.md#tenant) is one customer's slice of a deployment.
[RLS](glossary.md#rls) is a [Postgres](glossary.md#postgres) feature that
filters every query to the rows a policy allows, and the database enforces it.
A **silo** is a separate schema or database for one tenant. The rule puts the
tenant check inside the store, so a handler that forgets to filter still
cannot read another tenant's rows. [RBAC and ABAC](glossary.md#rbac-and-abac)
(role-based and attribute-based access control) then decide what a person in
that tenant may do. The check order is tenant, then permission. The [provider
plane](glossary.md#provider-plane) is the separate operator role of an
[MSP](glossary.md#msp) (managed service provider). It can run the deployment
but reads a tenant's telemetry only through [break-glass](glossary.md#break-glass),
which is a grant the tenant consents to, that expires, and that has its own audit
entries.

**Why it exists**

Cross-tenant leakage is the failure the project ranks highest ([Threat
model](security/threat-model.md#what-probectl-protects)). A database login that
bypasses RLS would turn one SQL injection into a read of the whole database, so
the [control plane](glossary.md#control-plane) checks its own login role at startup
([`posture.go`](../internal/tenancy/posture.go), lines 55-61).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Tenant transaction | `InTenant` takes the tenant from the request context and returns `ErrNoTenant` when there is none. It then assumes the least-privilege application role and sets the session's tenant before any statement runs. | [`tenancy.go`](../internal/tenancy/tenancy.go), lines 150-158, 173-178, 200, 222 |
| Table policy | The tenancy migration forces the RLS policy on each tenant table, so the table owner is not exempt. | [0002_tenancy_core.sql](../migrations/0002_tenancy_core.sql), line 95 |
| Login role at startup | The control plane refuses to start when its Postgres login is a superuser or has the `BYPASSRLS` attribute. | [`posture.go`](../internal/tenancy/posture.go), lines 63-89 |
| Standing suite | `make test-isolation` runs every test tagged `isolation` with the race detector. The CI job `cross-tenant-isolation` runs it. `TestCrossTenantIsolation` proves that a raw query with no tenant predicate still returns only the caller's rows. | [`Makefile`](../Makefile), lines 178-180; [ci.yml](../.github/workflows/ci.yml), lines 1512 (job), 1472-1477 (run step); [`isolation_gate_test.go`](../internal/tenancy/isolation_gate_test.go), line 68 |
| AI and MCP order | The query engine takes the tenant from the signed-in principal, never from the query, then checks RBAC, then the ABAC deny rules. The MCP server answers a request with no tenant with an error and learns nothing more. | [`engine.go`](../internal/ai/engine.go), lines 94-110, 174-182 (ABAC override); [`server.go`](../internal/ai/mcp/server.go), lines 172-194 |
| Break-glass | `RequestBreakGlass` opens a pending grant that a tenant admin must consent to, with a capped time to live. `BreakGlassResults` is the only telemetry read path for a provider operator, and it writes a provider audit record before it returns data. | [`service.go`](../ee/provider/service.go), lines 923-924 (consent and capped time to live), 913 (`RequestBreakGlass`), 1275-1283 (`BreakGlassResults`) |

Mechanics, the three isolation models and the test inventory live in
[Tenant isolation](isolation.md). The provider grants and the break-glass
procedure live in [Provider plane](provider-plane.md#break-glass-the-only-path-to-tenant-telemetry).

**Known limits**

- A deployment that sets `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true` skips the
  login-role refusal. `AssertLoginRolePosture` returns nil for it
  ([`posture.go`](../internal/tenancy/posture.go), lines 77-79). The override is for
  non-production sandboxes.
- [ClickHouse](glossary.md#clickhouse) reads are policy-scoped only when tenant scoping is on, and
  [Threat model: residual risks](security/threat-model.md#residual-risks) lists
  each open risk with its owning page.
- The provider database role, after the last migration: full read and write on
  `tenant_keys` ([0030](../migrations/0030_tenant_keys.sql), line 59); `SELECT` and
  `DELETE` on `credential_locators` ([0073](../migrations/0073_silo_pretenant_credential_locators.sql), lines 101-103);
  no grant on `agents` ([0088](../migrations/0088_provider_agent_fleet_aggregate_only.sql), lines 47-48); and no direct grant on tenant `audit_events`
  ([0109](../migrations/0109_audit_retention_definer_least_priv.sql), lines 372, 394). [Provider plane](provider-plane.md#the-database-role-holds-no-grant-on-telemetry) owns the full list.

## G7-2 — No phone-home, ever

**Rule of record**

No default outbound telemetry, beacons, or update checks. License verification is
offline math against baked-in public keys. Adoption metrics are opt-in or
download-proxy only. Consumption reporting for resellers is export-based — the
deployment never calls home to report usage.

**In plain words**

A fresh install contacts no vendor server. It does not report that it is
running, check for a newer version, or send usage numbers. A license is a file
that the control plane checks with a public key already inside the program, so
checking needs no network. Anything that does leave the deployment is
something the operator turned on, such as a remote AI provider, an [OTLP](glossary.md#otlp)
([OpenTelemetry](glossary.md#opentelemetry) protocol) export endpoint or an open-data fetch. A
reseller reports usage by exporting a file and sending it themselves.

**Why it exists**

The rule is its own reason: the deployment sends nothing to a vendor by default,
and the license check needs no network ([`license.go`](../internal/license/license.go), line 245).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Nothing leaves by default | `TestE2E` runs the release image and a synthetic agent with default settings, each inside a network namespace whose every outgoing packet is written down. It fails on an address off the test's own network and on a [DNS](glossary.md#dns) question about any name the configuration does not hold. It then plants one of each, so an empty list is proof. | [`egress_test.go`](../test/e2e/egress_test.go), [`main_linux.go`](../test/e2e/egresswatch/main_linux.go) |
| No vendor SDK or URL | `DOCS-S02` fails the claims gate when non-test Go source in `internal`, `cmd` or `pkg` matches one of these names: posthog, sentry-go, segment.io, datadoghq, newrelic, `https://api.anthropic` or `https://api.openai`. | [check_docs_claims.sh](../scripts/check_docs_claims.sh), lines 48-56 (the pattern is line 52) |
| No hardcoded export target | `DOCS-S09` fails the gate unless the OTLP exporter file keeps `ExporterConfig` and the text `requires an endpoint URL`, and contains no address that starts `https://api.`, `https://otel.` or `https://telemetry.`. | [check_docs_claims.sh](../scripts/check_docs_claims.sh), lines 117-123 (the tests are lines 119-121) |
| Offline license check | `Verify` checks the Ed25519 signature against keys embedded in the build and fails when the build holds none. The keys come from `trusted_keys/*.pub` and an optional link-time value. | [`license.go`](../internal/license/license.go), lines 245-270; [`keys.go`](../internal/license/keys.go), lines 17-40 |
| Remote AI is off by default | The egress gate denies every remote call unless a tenant has consented. A gate with no consent source denies all calls. | [`egressgate.go`](../internal/ai/egressgate.go), lines 17-40; [Remote-AI egress](ai-egress.md) |
| Reseller usage is a file | The billing export writes a fixed column set as CSV (comma-separated values) or JSON Lines (one JSON object per line), and the reseller imports the file. | [`export.go`](../ee/billing/export.go), lines 17-30 (column contract), 33 (`WriteCSV`), 52-54 (`WriteJSONL`); [Metering](metering.md) |

The S02 gate finds none of the named vendor SDKs. Open-data and threat-intelligence sources are each off until the operator
sets their key ([Open-data sources](opendata-sources.md#open-data-enrichment)).

**Known limits**

- The `DOCS-S02` and `DOCS-S09` checks are text searches over the source. They
  match the names and address prefixes listed above and nothing else.
- `TestE2E` watches the control plane and the synthetic agent for the minutes
  that the test runs. It does not cover the other agents, the edition with a
  license, or something that would first happen after days.
- Operator-enabled outbound paths exist by design. Each page that owns one states
  its destination: [Remote-AI egress](ai-egress.md), [OTLP](otlp.md),
  [SIEM](siem.md) and [Open-data sources](opendata-sources.md).

## G7-3 — Crypto only through `internal/crypto`

**Rule of record**

One door for every cryptographic primitive, so the implementation is
FIPS 140-3 swappable. Per-tenant keys and BYOK build on it rather than beside it.
A CI import gate keeps other packages from reaching for primitives directly.

**In plain words**

A **cryptographic primitive** is a low-level operation such as AES, a hash or
a signature. [FIPS](glossary.md#fips) 140-3 is a US standard for validated
cryptographic modules, and a FIPS build swaps the module underneath. That swap
is only possible when every primitive call goes through one package. Per-tenant
keys and [BYOK](glossary.md#byok) (bring your own key) call that package, so they
inherit the swap.

**Why it exists**

The rule states the reason: one door keeps the implementation swappable for a
FIPS 140-3 module. [Hardening](hardening.md#1-fips-140-3-mode) describes the FIPS build.

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Import gate | The script [check_crypto_imports.sh](../scripts/check_crypto_imports.sh) searches every Go file outside `internal/crypto` for an import of a primitive package from the Go standard library's crypto tree (AES, random bytes, SHA-2, Ed25519 and the other listed ones) or of `golang.org/x/crypto`, and exits non-zero on a hit. | [check_crypto_imports.sh](../scripts/check_crypto_imports.sh), lines 12-25 |
| CI wiring | `make lint-go` runs the gate, and the CI job `lint-go` runs `make lint-go`. | [`Makefile`](../Makefile), line 494; [ci.yml](../.github/workflows/ci.yml), lines 158-181 |
| One TLS policy | The TLS floors and cipher lists live in `internal/crypto`, so a caller builds a configuration through it. | [`tls.go`](../internal/crypto/tls.go), lines 26-130 |
| Envelope encryption | The envelope type wraps a fresh data key under a key provider. | [`envelope.go`](../internal/crypto/envelope.go), lines 118-135 |

The FIPS build and its algorithm table are in [Hardening](hardening.md#1-fips-140-3-mode).
BYOK is in [BYOK](byok.md).

**Known limits**

- The gate allows the standard library's TLS and X.509 packages. Their primitives change at
  compile time in a FIPS Go build, and the TLS policy stays in `internal/crypto`
  ([check_crypto_imports.sh](../scripts/check_crypto_imports.sh), lines 6-8).
- The gate checks imports, not behaviour. It cannot tell that a call through
  `internal/crypto` is a sound use of the primitive.

## G7-4 — mTLS between agents and the control plane

**Rule of record**

SPIFFE-style, tenant-bound identity established at enrollment; the tenant comes
from the certificate, never from the payload. There is no plaintext agent
transport.

**In plain words**

[mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) means the agent and the
[control plane](glossary.md#control-plane) each show a certificate. The agent's
certificate carries a [SPIFFE](glossary.md#spiffe) name of the form
`spiffe://probectl/tenant/<tenantID>/<plane>/<agentID>`. The control plane
reads the tenant from that name. A message body that claims another tenant has
no effect.

**Why it exists**

A tenant taken from a payload could be forged by any sender. A tenant taken
from a certificate that the control plane's own [CA](glossary.md#ca) (certificate authority)
issued cannot. The private key never leaves the agent, because enrollment uses
a [CSR](glossary.md#csr) (certificate signing request)
([`enroll.go`](../internal/enroll/enroll.go), lines 9-17).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Mutual TLS handshake | The agent [gRPC](glossary.md#grpc) server uses a configuration that requires and verifies a client certificate. A connection with no certificate fails at the handshake. | [`server.go`](../internal/agenttransport/server.go), lines 132, 171; [`mtls.go`](../internal/crypto/mtls.go), lines 112-129 |
| Tenant from the certificate | The `authenticate` wrappers read the identity from the verified certificate, and the A2A mesh handler sets the tenant with `tenancy.WithTenant` from `id.TenantID`. | [`peer.go`](../internal/agenttransport/peer.go), lines 87-102; [`a2a_mesh.go`](../internal/agenttransport/a2a_mesh.go), line 40; [`spiffe.go`](../internal/crypto/spiffe.go), line 138 |
| No session resumption | The server turns session tickets off, so the identity checks run on every handshake and a revoked agent cannot resume. | [`tls.go`](../internal/crypto/tls.go), lines 59-70 |
| Revocation | A revoked certificate is refused by serial number or SPIFFE identity; an already-open results stream rechecks before each frame reaches the bus. | [`peer.go`](../internal/agenttransport/peer.go), lines 104-131; [`service.go`](../internal/agenttransport/service.go) |
| No plaintext client | The agent dials with TLS credentials only, and its setting that skips certificate checks is rejected at load. | [`client.go`](../internal/agent/client.go), line 49; [`config.go`](../internal/agent/config.go), lines 588-590 |

Enrollment is in [Agent enrollment](agent/enrollment.md).

**Known limits**

- The agent listener certificate does not rotate while the process runs. The
  [threat model](security/threat-model.md#residual-risks) lists it.
- The enrollment client can verify the control plane by a pinned certificate
  digest in place of a chain, for a first contact with a self-signed server. A
  mismatch refuses the connection, and there is no trust-on-first-use fallback
  ([`identity.go`](../internal/agent/identity.go), lines 724-748).

## G7-5 — Tenant boundary plus RBAC/ABAC on every path

**Rule of record**

Including AI answers and MCP tools. A path that cannot express its tenant scope
does not get built.

**In plain words**

Every way into probectl checks the tenant first and the person's permissions
second. The paths include the REST [API](glossary.md#api), the AI query engine
and the [MCP](glossary.md#mcp) (Model Context Protocol) tools that an AI assistant calls. A tool that cannot say
which tenant it reads for is not added.

**Why it exists**

One engine serves the API, the AI and [RCA](glossary.md#rca) layer and the MCP server, so one
check covers all three ([`engine.go`](../internal/ai/engine.go), lines 29-33).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Every route refuses a low-privilege caller | `TestEveryRouteRefusesAnUnderPrivilegedPrincipal` walks the route table and expects a refusal for each route that declares a permission. A second test, `TestRouteDenialCoverageCanFail`, proves the first can fail. | [`authz_route_denial_test.go`](../internal/control/authz_route_denial_test.go), lines 47, 141 |
| The spec matches the routes | `TestOpenAPISecurityModelMatchesRoutes` checks that the OpenAPI document declares how each operation is authenticated and which permission it needs. | [`openapi_authz_test.go`](../internal/control/openapi_authz_test.go), lines 160-180 |
| AI queries | The engine returns `ErrNoTenant` for a principal with no tenant, then checks the permission for the query's domain, then the ABAC deny override. | [`engine.go`](../internal/ai/engine.go), lines 94-110, 174-182 |
| MCP tools | A tool call checks the tenant, then the tool's permission, then the tenant's ABAC policy. A policy that cannot load fails the call. | [`server.go`](../internal/ai/mcp/server.go), lines 172-194, 385-413; [MCP](mcp.md#how-a-tool-call-is-checked) |

The query layer's two-level scoping is in [AI query](ai-query.md#two-level-scoping-tenant-first-then-rbac).

**Known limits**

- One route is exempt from the denial test: `GET /v1/me` declares no
  permission, because it returns only the caller's own principal
  ([`authz_route_denial_test.go`](../internal/control/authz_route_denial_test.go), lines 17-19).
- The audit IR reveal route (`POST /v1/audit/ir/{event_ref}/reveal`) answers 404
  until an investigator capability is mounted, so the generic test cannot reach
  it. A dedicated test proves its refusals (same file, lines 24-33).
- The second sentence of the rule is a build-time design rule. No gate reads a
  new path and tests that it expresses a tenant scope. The checks above cover
  the routes, the engine and the MCP server.
- A stolen token with `security.keys` can mint same-scope successors until it
  is revoked. See [Threat model: residual risks](security/threat-model.md#residual-risks).

## G7-6 — Secrets

**Rule of record**

Never hardcoded, never logged, never in URLs, never in git. Envelope encryption
at rest. No plaintext private keys server-side.

**In plain words**

A **secret** is a password, token or key. [Envelope
encryption](glossary.md#envelope-encryption) encrypts each stored value with its
own data key, then encrypts that data key under a master key. A private key that
identifies an agent is made on the agent and is never sent to the server.

**Why it exists**

A secret in a log, a URL or a commit is copied to places the operator does not
control. A deleted key is still recoverable from git history, so the scan covers
every commit.

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Secret scan | The CI job `secret-scan` runs gitleaks (a secret scanner) over every reachable commit, with an allowlist in `.gitleaks.toml`. | [ci.yml](../.github/workflows/ci.yml), lines 88 (job), 102-105 (scan steps) |
| Envelope encryption | Each value gets a fresh data key. The data key is wrapped by the key provider. The ciphertext is AES-256-GCM with a nonce prefix. | [`envelope.go`](../internal/crypto/envelope.go), lines 118-135 |
| Agent keys stay on the agent | Enrollment is CSR-based, the private key never leaves the agent, and the server ignores extensions the CSR requests. | [`enroll.go`](../internal/enroll/enroll.go), lines 9-17 |
| Plaintext at rest refused | Without a configured key, the control plane refuses to start unless the operator sets the keyless development switch. | [`builders.go`](../cmd/probectl-control/builders.go), lines 943, 947-949 |

The resolver, the logging and URL rules, and file modes are in [Secrets](secrets.md).
Key custody is in [BYOK](byok.md).

**Known limits**

- The one-shot envelope-maintenance login can inventory managed wrapped
  tenant keys and compare-and-swap their ciphertext. It never receives BYOK
  references or a raw table grant. The migration owner remains privileged.
  See [BYOK: who can read the key table](byok.md#who-can-read-the-key-table).

## G7-7 — Audit everything

**Rule of record**

Immutable, tamper-evident per-tenant audit streams, with a separate stream for
provider and break-glass activity so cross-tenant action cannot hide inside
tenant history.

**In plain words**

Each tenant has an append-only list of audit entries. Every entry carries a
[SHA-256](glossary.md#sha-256) hash of the entry before it, which forms a
**hash chain**: changing a middle entry breaks every hash after it, and a check
detects that. Provider and break-glass actions go to one separate chain, so a
provider operator's work on a tenant is recorded outside that tenant's history.

**Why it exists**

Tenant history alone cannot show what the people who run the deployment did. A
second chain that they cannot edit through the tenant API closes that gap.

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Tenant chain | `TenantAppend` adds an entry that holds the previous hash. `TenantVerify` recomputes the chain. | [`audit.go`](../internal/audit/audit.go), lines 224-292 |
| Provider chain | `ProviderAppend` and `ProviderAppendBreakGlass` write to the fixed stream named `provider`. | [`audit.go`](../internal/audit/audit.go), lines 36, 343-405 |
| Break-glass records | `RequestBreakGlass`, `Consent`, `Revoke`, `TenantRevoke` and `BreakGlassResults` each write a provider-stream entry. The read writes it before data returns. | [`service.go`](../ee/provider/service.go), lines 972, 1133, 1165, 1217, 1325 |
| Append-only for the application role | The application role holds `SELECT` and `INSERT` on `audit_events` and no policy for update or delete. | [Audit: who can read and change the audit rows](audit.md#who-can-read-and-change-the-audit-rows) |

[Audit log](audit.md) covers the chain, the signed head, the [WORM](glossary.md#worm) (write once,
read many) export and retention. [SIEM integration](siem.md) covers forwarding.

**Known limits**

- Retention and erasure delete rows through `SECURITY DEFINER` functions, and the
  prune function trusts its caller's tenant, watermark and cutoff
  ([Audit: retention and the chain](audit.md#retention-and-the-chain)).
- The provider role holds `SELECT`, `INSERT` and `DELETE` on
  `provider_audit_events` with no row policy. The signed WORM copy is the
  safeguard ([Audit](audit.md#who-can-read-and-change-the-audit-rows)).
- Only the tenant head signature sits in Postgres, and only the provider stream
  goes to WORM. [Audit: head anchoring](audit.md#head-anchoring-what-a-database-writer-cannot-forge)
  says what a database writer can and cannot forge.

## G7-8 — Remediation is observe-only or human-gated

**Rule of record**

Explicit approval, dry-run, blast-radius limits, tenant and RBAC scoping, fully
audited. Never un-gated autonomous action.

**In plain words**

**Remediation** is a proposed fix, such as a routing change. probectl does not
carry one out. A person files or reviews a proposal, a **dry run** simulates it
read-only, and a **blast radius** counts what it would touch. A different person
then approves it, and probectl records the approval and stops. An operator acts
in their own tooling. The [eBPF](glossary.md#ebpf) host agent only
observes.

**Why it exists**

probectl records an approval and never executes the change, so a person stays
accountable for it ([`remediation.go`](../ee/remediation/remediation.go), lines 10-11).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| No executor | `DOCS-S04` fails the claims gate when Go source under `internal`, `ee` or `cmd` defines an apply, enact or push remediation function, dials [SSH](glossary.md#ssh), or commits over NETCONF (a protocol for changing device configuration). | [check_docs_claims.sh](../scripts/check_docs_claims.sh), lines 72-79 |
| Propose never approves | `Propose` files the proposal in state `proposed`, runs the read-only dry run, and marks an unknown blast radius as unknown. | [`remediation.go`](../ee/remediation/remediation.go), lines 103-157 |
| Approval gates | `Approve` refuses when approvals are off, when the proposal is not in state `proposed`, when the approver is the proposer, when the blast radius is unknown or above the limit, and for the routing-review kinds, which must be approved from their exact review (lines 184-186). A refusal for self-approval, an unavailable proposer identity, an unknown blast radius or an over-limit blast radius writes an `approve_blocked` audit entry. | [`remediation.go`](../ee/remediation/remediation.go), lines 173-225 |
| eBPF programs observe only | `TestBPFProgramsAreObserveOnly` parses the C sources and fails when a program attaches a non-observation hook or calls a traffic-altering helper. | [`observeonly_test.go`](../internal/ebpf/observeonly_test.go), lines 22-77 |

The workflow, the policy and the audit events are in [Guarded remediation](remediation.md).

**Known limits**

- `DOCS-S04` is a text search for named function shapes. A new executor with
  another name would not match it, so review still matters.
- Remediation is an `ee/` feature of the Enterprise and MSP tiers. Without the
  license, the routes answer 404 ([Remediation](remediation.md#edition-and-licence-gating)).

## G7-9 — Detection is a signal, never an IPS

**Rule of record**

Confidence-scored, tunable, suppressible, SIEM-exportable. probectl never blocks
traffic inline.

**In plain words**

A **detection** is a finding such as "this host looks like it contacts a known-bad
address". It is a signal with a confidence number and the evidence behind it.
An [IPS](glossary.md#ips) (intrusion prevention system) sits in the traffic
path and drops packets. probectl never sits there. A person can tune a rule's
thresholds, suppress an [alert](glossary.md#alert) and forward findings to a [SIEM](glossary.md#siem)
(security information and event management) system.

**Why it exists**

The detection engine emits signals only, and its package has no enforcement
surface ([`ndr.go`](../internal/threat/ndr.go), lines 17-18).

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| Signals only | The detection engine emits `incident.Signal` values. The package has no enforcement surface. | [`ndr.go`](../internal/threat/ndr.go), lines 15-26 |
| Confidence and suppression | Each detector scores a confidence from a base value and its evidence, and keeps a per-rule, per-entity suppression window. | [`ndr.go`](../internal/threat/ndr.go), lines 284, 298, 394 |
| Mutes | A tenant can mute a kind, a target or both, for indicator, behavioral and certificate detections alike. | [`detection_mutes.go`](../internal/control/detection_mutes.go), `TestDetectionMuteSilencesOneTenantUntilItEnds` |
| Claims gate | `DOCS-S07` fails unless the docs keep the confidence-scored signals wording and the code keeps the `detector.confidence` attribute and a `Confidence` field. | [check_docs_claims.sh](../scripts/check_docs_claims.sh), lines 98-103 |
| Non-goal stays visible | `DOCS-S08` fails unless the limitations page keeps the inline IPS and firewall non-goal. | [check_docs_claims.sh](../scripts/check_docs_claims.sh), lines 105-112 |

The detectors and tuning are in [NDR-lite](ndr.md). Threat-intelligence matching is in
[Threat intelligence](threat-intel.md#the-one-rule-that-shapes-everything-a-signal-not-an-ips).

**Known limits**

- The two gates read documentation text and a few identifiers. The absence of an
  enforcement surface rests on the package design and on review.
- [NDR-lite: limits](ndr.md#limits) lists what the detectors do not cover.

## G7-10 — Open data and threat intelligence

**Rule of record**

Read-only, ingested once then scoped per tenant, cached, and degrading
gracefully when a source is unavailable. TLS is validated and never disabled.
Fetched content is untrusted input. Per-source acceptable-use terms and
provenance are tracked.

**In plain words**

**Open data** is public reference data, such as which network owns an [IP](glossary.md#ip)
address. probectl reads it and never writes to the publisher. It fetches a
source one time for the whole deployment, then a caller attaches the result to a
tenant's own record, so one tenant cannot see another's lookups. A cache keeps
repeat lookups cheap. A source that fails is skipped and the core path keeps
running. The fetch uses [TLS](glossary.md#tls) with certificate checks, and probectl
treats the body as untrusted input. Each source records its license and its
commercial-use rating.

**Why it exists**

The code comment states the aim: a source that is disabled or failing is
skipped and must never break a core path, and fetched content is treated as
untrusted ([`source.go`](../internal/opendata/source.go), lines 16-19).

**Where it is enforced**

Open-data sources hold the full table of rules, each with its code and its
exceptions: [Open-data sources: the open-data rules, per
source](opendata-sources.md#the-open-data-rules-per-source). The main points:

| Check | What it does | Where |
| --- | --- | --- |
| Tenant-agnostic enrichment | The enricher returns plain data, and the caller stores it on a tenant-scoped record. | [`source.go`](../internal/opendata/source.go), lines 12-19 |
| Degrade, never break | `runSource` turns a timeout, an error or a panic into a degraded status and skips the source. | [`enricher.go`](../internal/opendata/enricher.go), lines 98-113, 259-285; `TestEnricherDegradesOnFailure`, [`enricher_test.go`](../internal/opendata/enricher_test.go), line 74 |
| Validated TLS | Network sources build their client with `crypto.HardenedHTTPClient`, which keeps certificate validation on. | [`peeringdb.go`](../internal/opendata/peeringdb.go), line 44; [`intelsource.go`](../internal/opendata/intelsource.go), line 81 |
| Untrusted content | Responses are read through a size limit. | [`peeringdb.go`](../internal/opendata/peeringdb.go), line 108; [`intelsource.go`](../internal/opendata/intelsource.go), line 60 |
| Terms recorded | Each source carries an `AUP` (acceptable-use policy) record with license, attribution and a commercial-use rating. | [`source.go`](../internal/opendata/source.go), lines 40-65 |

The matrix of terms is in [Open-data provenance and acceptable use](opendata-aup.md).

**Known limits**

- The commercial-use rating is a label the code records and shows. It does not
  block a source ([Open-data sources](opendata-sources.md#the-open-data-rules-per-source)).
- Team Cymru is queried over [DNS](glossary.md#dns), so no TLS applies to it. Open-data mirrors accept local files or certificate-validated `https://`; the loader and mirror client refuse plain `http://` ([`config.go`](../internal/config/config.go), [`mirror.go`](../internal/opendata/mirror.go)). [Open-data sources](opendata-sources.md#the-open-data-rules-per-source) has the detail per source.
- [BGP](glossary.md#bgp) collector ingest runs per tenant by decision of record, and the shared
  fan-out is a recorded scaling limit ([BGP ingest model](adr/bgp-ingest-model.md)).

## G7-11 — No browser storage beyond the design

**Rule of record**

The UI stores only what the design calls for, and stays usable without
third-party calls. No third-party or phoning-home assets.

**In plain words**

The web console keeps nothing in the browser except what its design lists. That
list holds one item: the light or dark theme choice, saved in `localStorage`
under the key `probectl.theme`. Filters, saved views and the demo mode live in
the URL or in memory. The console loads scripts, styles, fonts and images from
its own origin only.

**Why it exists**

The rule limits what the browser keeps and what it loads. The checks below
hold each limit.

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| The one stored value | The theme provider is the only code that reads or writes `localStorage`, and its comment names this rule. | [`ThemeProvider.tsx`](../web/src/theme/ThemeProvider.tsx), lines 12, 62-63, 79 |
| Views stay out of storage | A test replays a saved view through the URL and expects no storage read or write. | [`context-contract.test.tsx`](../web/src/test/context-contract.test.tsx), lines 95-108 |
| Same-origin content | The Content Security Policy sets `default-src 'self'`, so the browser refuses a third-party load. It also allows inline `data:` images (`img-src 'self' data:`). [Hardening](hardening.md) is the home of the full header set. | [`middleware.go`](../internal/control/middleware.go), lines 39-43 |
| No absolute fetch targets | ESLint (a tool that flags code patterns in JavaScript) bans a `fetch` call whose first argument is an absolute `http://` or `https://` address. | [`eslint.restrictions.js`](../web/eslint.restrictions.js), lines 28-41 |
| Vendored assets declared | A gate fails on a font, geodata file or other asset that has no recorded provenance. | [check_vendored_asset_inventory.sh](../scripts/check_vendored_asset_inventory.sh), lines 1-20 |

**Known limits**

- No test reads the whole source tree for storage calls. The enforcement is the
  theme provider's single use, the one test above, and review.
- Other pages that describe the console's security headers: [Hardening](hardening.md).

## G7-12 — TLS everywhere, fail closed

**Rule of record**

TLS on every listener (1.2 minimum, 1.3 preferred). Deployments are HTTPS by
default with HSTS, CSP, and secure cookies. Every ingest surface is
authenticated, tenant-scoped, and signature-verified where senders sign, and
treats its input as untrusted. Datastore and bus traffic is encrypted in
transit; outbound connections validate certificates. A missing channel,
credential, or signature fails closed.

**In plain words**

A **listener** is a port that probectl opens. [TLS](glossary.md#tls) (Transport
Layer Security) encrypts it and proves the server's identity, and
[HTTPS](glossary.md#tls) is [HTTP](glossary.md#http) over TLS. HSTS (HTTP Strict
Transport Security) tells a browser to use only HTTPS for the site. CSP (Content
Security Policy) is the page's allowlist of what may load or run. An **ingest
surface** is any door that accepts data from outside. It must prove who sent
the data, put the data in that sender's tenant, check a signature when the
sender signs, and distrust the contents. When a needed channel, credential
or signature is missing, probectl stops the call. It does not fall back to a
weaker path.

**Why it exists**

The TLS policy comment records the reasoning for the two floors: probectl's own
endpoints have nothing older to serve, and monitored targets may
([`tls.go`](../internal/crypto/tls.go), lines 26-37).

**Enforced as**

The rule text allows TLS 1.2 and prefers 1.3. The code sets these floors:

- Own listeners and probectl-to-probectl clients (API, OTLP and MCP servers, agent mTLS, the enrollment client): TLS 1.3 ([`tls.go`](../internal/crypto/tls.go), lines 59-70, 77-85, 130).
- The shared outbound client (remote AI, open-data fetches, [gNMI](glossary.md#gnmi) device connections): TLS 1.2 floor ([`tls.go`](../internal/crypto/tls.go), lines 40-53, 103, 109-111).
- The HTTP and DNS-over-TLS [canary](glossary.md#canary) probes build their own `tls.Config` with a TLS 1.2 floor ([`http.go`](../internal/canary/http.go), line 379; [`dns.go`](../internal/canary/dns.go), line 234).
- The enrollment client starts from the TLS 1.3 client policy and swaps chain verification for a pin check when a pin is set ([`identity.go`](../internal/agent/identity.go), lines 729, 737).

Certificate validation is on in each, except where the exceptions below say
otherwise. [Hardening](hardening.md) is the home of the full TLS posture.

**Where it is enforced**

| Check | What it does | Where |
| --- | --- | --- |
| HTTPS by default | A control-plane listener with no TLS configuration starts only when it binds to loopback or the operator sets `PROBECTL_ALLOW_PLAINTEXT_HTTP`, and it logs a warning when it does. | [`server.go`](../internal/control/server.go), lines 829-841, 935-942 |
| Security headers | The control plane sets HSTS when enabled, a Content Security Policy, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. Cookies are secure when TLS is on or `PROBECTL_PUBLIC_TLS` says a TLS ingress fronts it. | [`middleware.go`](../internal/control/middleware.go), lines 39-86; [`config.go`](../internal/config/config.go), line 2400 |
| OTLP receiver | The receiver refuses to build without a TLS configuration. | [`server.go`](../internal/otel/otlp/server.go), lines 53-68 |
| Agent channel | The agent listener requires mTLS (G7-4 above). | [`server.go`](../internal/agenttransport/server.go), lines 132, 171 |
| Datastores | Under the `multi-tenant` and `regulated` deployment profiles, the control plane refuses a Postgres URL that does not verify the server certificate, and a ClickHouse or [Prometheus](glossary.md#prometheus) endpoint that is not `https://`. | [`config.go`](../internal/config/config.go), lines 1959-1984, 1987-2034 |
| Bus | A networked bus ([Kafka](glossary.md#kafka) or [NATS](glossary.md#nats)) without TLS fails validation unless the operator sets the development-only plaintext flag. | [`security.go`](../internal/bus/security.go), lines 65-83 |
| Signed senders | A GitHub change webhook is accepted only with a valid `X-Hub-Signature-256`. The OTLP receiver can require a signed, timestamped, single-use request. | [`github.go`](../internal/change/github.go), lines 20-32; [OTLP](otlp.md) |
| Outbound validation | The shared outbound client config never sets `InsecureSkipVerify`. The agent rejects a config setting that would disable verification. | [`tls.go`](../internal/crypto/tls.go), lines 99-103; [`config.go`](../internal/agent/config.go), lines 588-590 |
| Missing tenant | A call with no tenant in context returns `ErrNoTenant` instead of reading unscoped. | [`tenancy.go`](../internal/tenancy/tenancy.go), lines 173-178 |

**Exceptions the code makes**

These paths do not use TLS, or do not use the standard certificate check. Each is
narrow, and the rule text above is unchanged.

| Exception | What the code does | Where |
| --- | --- | --- |
| Control plane on loopback, or behind a TLS ingress | Serves plain HTTP when it binds loopback, or when `PROBECTL_ALLOW_PLAINTEXT_HTTP` is set. The opt-in is for a TLS-terminating ingress in front of the process. | [`server.go`](../internal/control/server.go), lines 829-841, 935-956 |
| OTLP export to a local collector | The export client may be plaintext only for a loopback endpoint. A remote endpoint with the insecure flag is refused. | [`otlpexport.go`](../cmd/probectl-control/otlpexport.go), lines 26-29, 55-58 |
| TLS posture probe | The probe that observes a server's TLS settings offers old versions and does not trust the chain, because it records what the server offers. It is an observation, not a request that carries data. | [`http.go`](../internal/canary/http.go), lines 428-436 |
| HTTP canary certificate capture | The HTTP canary sets the standard check aside and verifies the chain itself, so it can record an invalid chain. An invalid chain still fails the probe. | [`http.go`](../internal/canary/http.go), lines 382-398 |
| Enrollment pin | The enrollment client may check a pinned certificate digest instead of a chain, and refuses a mismatch. | [`identity.go`](../internal/agent/identity.go), lines 724-748 |
| Flow collectors | [NetFlow](glossary.md#netflow), IPFIX and sFlow (flow export protocols) arrive over [UDP](glossary.md#tcp-and-udp) and cannot carry a certificate. The collector sets the tenant from its own configuration and ignores any tenant in a datagram. It checks each datagram's source address against the listener's `allowed_sources` list, and an empty list admits every sender. A non-loopback listener must have the list or startup is refused, so only a loopback listener can run with an empty list and accept any local sender. | [`collector.go`](../internal/flow/collector.go), lines 321, 342, 512-532; [`config.go`](../internal/flow/config.go), lines 348-349; [Flow: trust and tenant binding](flow.md#trust-and-tenant-binding) |
| [SNMP](glossary.md#snmp) trap listener | A trap is a [UDP](glossary.md#tcp-and-udp) datagram and cannot carry a certificate. The listener is off unless `traps.enabled` is set, and it refuses to start without at least one named source. An SNMPv3 trap must carry a verified signature; an SNMPv2c trap must match the source's address and community, which cross the network readable, so the agent logs a warning for each such source. The tenant comes from the agent's own configuration. | [`trap.go`](../internal/device/trap.go); [SNMP trap authentication](device-telemetry.md#snmp-trap-authentication) |

**Known limits**

- The eBPF health and agent metrics listeners are open items in the [threat
  model](security/threat-model.md#open-items).
- The [Helm](glossary.md#helm) chart accepts `sslmode=require` for the Postgres URL under
  `multi-tenant` and `regulated` ([configmap.yaml](../deploy/helm/probectl/templates/configmap.yaml), line 166), and the control plane then refuses to start
  ([Threat model: open items](security/threat-model.md#open-items)).
- Every TLS setting, the HSTS keys and their defaults are in
  [Hardening](hardening.md) and [Configuration](configuration.md).
