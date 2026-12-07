# Commercial capabilities (`ee/`)

> - **Kind:** Concept
> - **What it is:** The map of probectl's commercial capabilities under `ee/`: the [provider plane](../glossary.md#provider-plane) and its console, metering, white-label branding, per-tenant keys ([BYOK](../glossary.md#byok)), data governance, guarded remediation, [FIPS](../glossary.md#fips), high-availability ([HA](../glossary.md#ha)) support and siloed isolation. For each one it says what it is, why it exists, which license tier opens it and where its code lives.
> - **Why it exists:** Each capability has its own detail page, and a reader who asks "what does my license open?" has to open several of them. This page answers the licensing question once, against the one table the code uses, and sends you on.
> - **Use it when:** You are an [MSP](../glossary.md#msp) (managed service provider) or a self-hosting enterprise deciding which commercial capabilities you need, or you review which code is gated and how.
> - **Read before:** [Tenancy and hard isolation](tenancy.md), for what a [tenant](../glossary.md#tenant) is and the isolation models.
> - **Read after:** [Editions](../editions.md), for the license file, the tiers and the grace period in full.

## How a capability gets opened

Commercial code lives only under `ee/`. The core never imports it. The
default build links `ee/` and the core-only build (`-tags probectl_core`)
leaves it out ([`ee_attach.go:1-18`](../../cmd/probectl-control/ee_attach.go)).
The gate is `scripts/check_editions_imports.sh`, run by `make editions-gate`.
That target also builds and tests the core packages with `-tags probectl_core`
([`Makefile:357-361`](../../Makefile)).
Linking does not turn a capability on. A signed license file does. That file
is signed with Ed25519 and verified offline against public keys built into the
binary ([`license.go:248-266`](../../internal/license/license.go),
[`keys.go:39-49`](../../internal/license/keys.go)). Nothing calls home, and an
operator cannot supply a key at run time (`keys.go:42-45`).

Three pieces decide what is on:

1. **One table.** `tierFeatures` maps each tier (`core`, `enterprise`, `msp`)
   to its features. The code calls it the only such table in the codebase
   ([`license.go:108-123`](../../internal/license/license.go)).
2. **One check per feature.** `attachEE` asks `lic.Has(<feature>)` once for each
   feature and builds the capability only when it is licensed. An unlicensed
   capability is never built, and its routes return 404, so it is hidden
   rather than locked ([`ee_attach.go:122-126`](../../cmd/probectl-control/ee_attach.go)).
   The edition checks sit only at these seams.
3. **A clock.** `attachEE` creates one shared write check,
   `lic.WriteCapability()`, and hands it to the key, governance and
   remediation wrappers, so their writes stop together when the license goes
   read-only
   ([`ee_attach.go:134-138`](../../cmd/probectl-control/ee_attach.go),
   [`license.go:535-543`](../../internal/license/license.go)).
   [Editions](../editions.md) owns the license file, the grace period and the
   state machine.

A license can also list extra features beyond its tier for a bespoke deal
(`Claims.Features`, [`license.go:179`](../../internal/license/license.go)).
A non-MSP license cannot list an MSP-only feature: verification refuses it
([`license.go:296-302`](../../internal/license/license.go)).
The tiers below are the default grants. [Editions](../editions.md) is the home
of the tier definitions. This table is the map.

## Which tier opens what

`tierFeatures` ([`license.go:112-123`](../../internal/license/license.go))
grants these features:

| Capability | Feature key | Enterprise | MSP | Seam | Code |
| --- | --- | --- | --- | --- | --- |
| Provider plane and console | `provider_plane` | no | yes | [`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go) | [`ee/provider`](../../ee/provider/), [`ee/web/provider`](../../ee/web/provider/) |
| White-label branding | none of its own | no | yes | inside the provider-plane seam, [`ee_attach.go:296-297`](../../cmd/probectl-control/ee_attach.go) | [`ee/whitelabel`](../../ee/whitelabel/) |
| Metering and usage export | `metering` | no | yes | [`ee_attach.go:71`](../../cmd/probectl-control/ee_attach.go) | [`ee/billing`](../../ee/billing/) |
| Per-tenant keys (BYOK) | `byok` | yes | yes | [`ee_attach.go:201`](../../cmd/probectl-control/ee_attach.go) | [`ee/tenantkeys`](../../ee/tenantkeys/) |
| Governance | `governance` | yes | yes | [`ee_attach.go:232`](../../cmd/probectl-control/ee_attach.go) | [`ee/governance`](../../ee/governance/) |
| Remediation | `remediation` | yes | yes | [`ee_attach.go:254`](../../cmd/probectl-control/ee_attach.go) | [`ee/remediation`](../../ee/remediation/) |
| Siloed isolation | `siloed_isolation` | yes | yes | [`ee_attach.go:144`](../../cmd/probectl-control/ee_attach.go) | [`ee/silo`](../../ee/silo/) |
| FIPS build | `fips` | yes | yes | no runtime seam (see below) | build artifact |
| HA support | `ha_support` | yes | yes | no `attachEE` seam | support entitlement |

The MSP tier is a strict superset of Enterprise. It adds exactly two
features, `provider_plane` and `metering`
([`license.go:118-121`](../../internal/license/license.go)). A test locks
both facts ([`license_test.go:275-325`](../../internal/license/license_test.go)).

**Remediation is in both tiers.** The feature appears in the `TierEnterprise`
list ([`license.go:114-117`](../../internal/license/license.go)) and again in
the `TierMSP` list ([`license.go:118-121`](../../internal/license/license.go)).
So an MSP license opens it as well.

**White-label is MSP-only because of where it is built.** The
`whitelabel.NewStore` call and the `srv.WithCustomerBranding` call sit
inside the `if lic.Has(license.FeatureProviderPlane)` block that starts at
[`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go)
([`ee_attach.go:296-297`](../../cmd/probectl-control/ee_attach.go)). No other
call site in `cmd/` or `internal/` builds the store. White-label has no
feature key of its own, and verification refuses a non-MSP license that lists
the MSP-only `provider_plane` as an extra
([`license.go:296-302`](../../internal/license/license.go)), so white-label is
MSP-only.

## The capabilities

### Provider plane and console

The provider plane is the operator surface an MSP uses to run many
[tenants](../glossary.md#tenant): provisioning, suspending, fleet health and
quotas. It is a separate privilege domain. An operator account is not a
tenant user, and running a tenant does not let an operator read that
tenant's telemetry. The one way in is [break-glass](../glossary.md#break-glass),
which needs the tenant's consent. The tenancy page has the
[apartment-building picture](tenancy.md#what-a-tenant-is).

It exists because an MSP needs power to run the platform and none to read
its customers' data. `provider.Build` receives the license manager, the
metering, silo, governance and fairness views, and the [control plane](../glossary.md#control-plane) mounts the
result with `srv.WithProviderPlane`
([`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go),
[`ee_attach.go:354`](../../cmd/probectl-control/ee_attach.go)). Provider
actions go to their own audit stream, separate from the tenant streams
([`handler.go:713-716`](../../ee/provider/handler.go),
[`provider-plane.md`](../provider-plane.md)). The console is a separate
web app under `/provider` whose source lives in `ee/web/provider`
([`provider-console.md`](../provider-console.md)). The plane refuses to
start without `PROBECTL_ENVELOPE_KEY`, because operator authenticator secrets
are sealed at rest
([`provider.go:111-112`](../../ee/provider/provider.go)). Tier: MSP only.

Details: [Provider plane](../provider-plane.md),
[Provider console](../provider-console.md).

### Metering and export-based usage reporting

Metering counts each tenant's usage so an MSP can bill its own customers.
Usage leaves probectl only as an export that the provider pulls from
`GET /provider/v1/usage/export`
([`handler.go:217`](../../ee/provider/handler.go)). The MSP imports the file
into its own billing system. probectl sends the numbers nowhere.

`attachMetering` returns nothing unless `metering` is licensed. When it is,
it starts the recorder, the collector and the quota checker, and every export
is signed with an Ed25519 key. With neither `PROBECTL_EVIDENCE_SIGNING_KEY`
nor `PROBECTL_EVIDENCE_SIGNING_KEY_FILE` set, the seam mints an ephemeral key
and logs a warning, so the signing key changes on restart
([`ee_attach.go:65-119`](../../cmd/probectl-control/ee_attach.go)).
Quotas gate resource creation, not telemetry
([`ee_attach.go:65-69`](../../cmd/probectl-control/ee_attach.go)). Tier: MSP
only.

Details: [Metering](../metering.md).

### White-label and branding

White-label lets an MSP show a customer's name, logo, colors and domain
instead of probectl's own. Every branded surface still carries the fixed
**Powered by probectl** attribution
([`branding.go:19`](../../internal/branding/branding.go)), and the tenant
indicator and the separate provider console stay
([`white-label.md`](../white-label.md)). It exists because an MSP resells the
service under its customers' brands. Tier: MSP only, built inside the
provider-plane seam as shown above. Code: `ee/whitelabel`.

Details: [MSP customer branding](../white-label.md).

### BYOK (per-tenant keys)

Each tenant's sensitive at-rest values can be sealed under that tenant's own
key. In managed mode probectl wraps a random per-tenant key under the
deployment master key. In [BYOK](../glossary.md#byok) mode the key stays in
the customer's secret manager and probectl stores only a reference. It exists
so tenants are cryptographically separable and so offboarding can destroy a
key.

The seam refuses to start when `byok` is licensed but
`PROBECTL_ENVELOPE_KEY` is unset
([`ee_attach.go:201-206`](../../cmd/probectl-control/ee_attach.go)). It also
warns that BYOK references fail closed while `PROBECTL_BYOK_REF_PREFIX` is
unset ([`ee_attach.go:218-220`](../../cmd/probectl-control/ee_attach.go)).
[Configuration](../configuration.md) documents both keys. Tier: Enterprise
and MSP.

Details: [BYOK](../byok.md).

### Governance

Governance gives each tenant its own data classification and redaction policy
and a tenant-scoped policy [API](../glossary.md#api) (the set of requests one program accepts from another). The classification and redaction mechanism is
core. The licensed part is the per-tenant policy and its management surface
([`ee_attach.go:226-246`](../../cmd/probectl-control/ee_attach.go)). It exists
for privacy-strict organizations that must control what leaves a tenant.
Tier: Enterprise and MSP.

Details: [Governance](../governance.md).

### Remediation (propose, approve, never execute)

Remediation lets the assistant or an operator propose a corrective network
change and lets a different person approve or reject it. probectl never
carries the change out. The rule is guardrail G7-8
([`docs/guardrails.md`](../guardrails.md)): a person decides and probectl
never acts. Detection stays a signal and never blocks traffic.

Four pieces of code enforce the human gate:

- **No executor.** The service has no `Apply`, `Execute`, `Run`, `Perform`,
  `Act`, `Remediate`, `Dispatch` or `Enact` method, and there is no
  "executed" state. A state `applied` exists, but it only records that an
  operator says they carried the change out
  ([`remediation.go:84`](../../internal/remediation/remediation.go)). `TestNoExecutor` fails if one appears
  ([`remediation_test.go:505-523`](../../ee/remediation/remediation_test.go)).
  The seam comment says the same: there is no executor in the codebase
  ([`ee_attach.go:247-253`](../../cmd/probectl-control/ee_attach.go)).
- **Approvals off by default.** `Approve` returns `ErrApprovalsDisabled`
  while the master switch is off. The switch is
  `PROBECTL_REMEDIATION_APPROVALS_ENABLED` and defaults to false
  ([`config.go:1541`](../../internal/config/config.go),
  [Configuration](../configuration.md),
  [`remediation.go:173-176`](../../ee/remediation/remediation.go)).
- **Four eyes.** The proposer cannot approve their own proposal. The attempt
  is recorded as `remediation.approve_blocked` and returns `ErrSelfApproval`
  ([`remediation.go:199-208`](../../ee/remediation/remediation.go),
  [`remediation.go:169-171`](../../internal/remediation/remediation.go)).
- **Stored proposer identity.** The database refuses a proposal whose author
  is not an active user in the same physical tenant, and refuses later changes
  to that author. Approval also rechecks the author. [SCIM](../glossary.md#scim) deletion retains the
  historical author ID; an orphaned proposal cannot receive a new approval.
  The fence applies to pooled and siloed tables
  ([`0280_remediation_proposer_tenant_fence.sql`](../../migrations/0280_remediation_proposer_tenant_fence.sql)).
- **Blast-radius limit.** An unknown or over-limit blast radius blocks the
  approval, and the blocked attempt is audited
  ([`remediation.go:210-224`](../../ee/remediation/remediation.go)).

The seam builds the service with those settings and wraps it so that
writes stop when the license is read-only
([`ee_attach.go:254-264`](../../cmd/probectl-control/ee_attach.go)). The
approval trail goes to the tenant's tamper-evident audit stream
([`ee_attach.go:247-253`](../../cmd/probectl-control/ee_attach.go)). Tier: Enterprise and MSP.

Details: [Remediation](../remediation.md).

### FIPS

FIPS (Federal Information Processing Standards) 140-3 is the US standard for
validated cryptographic modules. probectl's FIPS distribution is built with
`make build-fips`, not switched on by a license check. The feature key `fips`
exists in `tierFeatures` only to record that the distribution belongs to the
Enterprise and MSP tiers ([`license.go:97`](../../internal/license/license.go);
[Editions](../editions.md) explains the FIPS exception). The control plane reports its FIPS
state as a status indicator
([`editionsapi.go:73-85`](../../internal/control/editionsapi.go)).

Details: [FIPS evidence](../compliance/fips-evidence.md).

### HA support

`ha_support` is a support and service-level entitlement. It is not the
high-availability runtime. The control plane can run the documented HA
reference deployment in core, and the license buys the support path around it
(see [Editions](../editions.md)). The feature displays as "HA
support/SLA" ([`license.go:606-611`](../../internal/license/license.go)). No
`attachEE` check builds anything for it.

Details: [High availability](../ha.md).

### Siloed isolation

Siloed isolation gives a tenant its own schema and stores instead of shared
tables. The Enterprise and MSP tiers open the code that provisions and routes
to those stores. It exists for tenants whose contract or regulator wants
physical separation. The seam attaches it before the provider plane so that
tenant provisioning can create isolated stores from the first call
([`ee_attach.go:140-152`](../../cmd/probectl-control/ee_attach.go)). Tier:
Enterprise and MSP.

Details: [Tenant isolation models](../isolation.md).

## What stays in core

Some capabilities that sound commercial are free and never appear in
`tierFeatures`: per-tenant export and verifiable deletion, fairness
enforcement and support-bundle generation
([`license.go:108-111`](../../internal/license/license.go)). Fairness is on
in every edition, but its operator views ride the provider plane
([`ee_attach.go:347`](../../cmd/probectl-control/ee_attach.go)).
The page on [fairness](../fairness.md) has the details.

## Running example: check the table with tests

The tier table is code, so tests can prove it. This run checks that Enterprise
has no `provider_plane` or `metering`, that MSP has both, and that an
Enterprise license grants BYOK and siloed isolation but not the provider
plane:

```sh
go test -count=1 -v -run 'TestTierTableAndExtras' ./internal/license/
```

```text
=== RUN   TestTierTableAndExtras
--- PASS: TestTierTableAndExtras (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/license	0.110s
```

Next, a source-reading test checks the seam. It reads `ee_attach.go` as text,
counts `lic.WriteCapability()` (exactly one) and looks for the three wrapper
strings. It runs no wrapper
([`ee_attach_test.go:110-128`](../../cmd/probectl-control/ee_attach_test.go)):

```sh
go test -count=1 -v -run 'TestLicenseReadOnlyMutationCapabilityInstalledOnceAtEEAttach' ./cmd/probectl-control/
```

```text
=== RUN   TestLicenseReadOnlyMutationCapabilityInstalledOnceAtEEAttach
--- PASS: TestLicenseReadOnlyMutationCapabilityInstalledOnceAtEEAttach (0.00s)
PASS
ok  	github.com/ctlplne/probectl/cmd/probectl-control	1.112s
```

Last, the remediation human gate: no executor method exists, and a proposer
is blocked from approving their own proposal:

```sh
go test -count=1 -v -run 'TestNoExecutor|TestApprove_SelfApprovalBlocked' ./ee/remediation/
```

```text
=== RUN   TestApprove_SelfApprovalBlocked
--- PASS: TestApprove_SelfApprovalBlocked (0.00s)
=== RUN   TestNoExecutor
--- PASS: TestNoExecutor (0.00s)
PASS
ok  	github.com/ctlplne/probectl/ee/remediation	0.656s
```

What this shows: the edition table, the single write check at the seam and
the human gate are all checked by tests. For the behavior itself,
`TestLicenseReadOnlyMutationCapabilityTransitionsWithoutRestart` moves the
clock through active, grace and expired and shows the same captured write
check changing its answer without a rebuild
([`license_test.go:236-273`](../../internal/license/license_test.go)).

## Failure modes

| Symptom | Cause | Evidence |
| --- | --- | --- |
| A provider, metering or branding route returns 404 | The license does not grant `provider_plane` or `metering`. The capability was never built. | [`ee_attach.go:71`](../../cmd/probectl-control/ee_attach.go), [`ee_attach.go:267`](../../cmd/probectl-control/ee_attach.go) |
| An Enterprise license shows no branding settings | White-label is built only inside the provider-plane seam. | [`ee_attach.go:296-297`](../../cmd/probectl-control/ee_attach.go) |
| The control plane stops at startup with a BYOK message | `byok` is licensed and `PROBECTL_ENVELOPE_KEY` is unset. | [`ee_attach.go:201-206`](../../cmd/probectl-control/ee_attach.go) |
| BYOK references are refused | `PROBECTL_BYOK_REF_PREFIX` is unset. | [`ee_attach.go:218-220`](../../cmd/probectl-control/ee_attach.go) |
| A remediation approval returns `approvals_disabled` | The approvals master switch is off, which is its default. | [`remediation.go:173-176`](../../ee/remediation/remediation.go), [`remediation.go:164`](../../internal/remediation/remediation.go) |
| The control plane stops at startup with a provider-plane message | `provider_plane` is licensed and `PROBECTL_ENVELOPE_KEY` is unset. | [`provider.go:111-112`](../../ee/provider/provider.go) |
| Commercial writes are refused after expiry | The grace period ended, so the shared write check returns false. Reads and telemetry continue. | [`license.go:535-543`](../../internal/license/license.go) |

The commercial terms for each tier are set per agreement. The repository
publishes no price list.
