# Plans and metering

> - **Kind:** Reference
> - **What it is:** The buyer-facing statement of what the three probectl plans (Core, Enterprise and [MSP](glossary.md#msp)) include, which features a license gates, and which usage meters an MSP can export.
> - **Why it exists:** A buyer must see where the free core ends and the commercial plans begin before talking to anyone. This page states that boundary and publishes no price, because no price list or pricing model exists in this repository.
> - **Use it when:** You are choosing a plan, answering "what do I get for free?", or checking what an MSP can export about each customer's usage.
> - **Read before:** [Editions and licensing](editions.md), which owns the tier table, the license file and the expiry ladder.
> - **Read after:** [Offline TCO calculator](pricing/tco-calculator.md), to model what running probectl yourself costs, and [Per-tenant metering](metering.md), for the meter definitions.

This page says what each plan contains. It never says what a plan costs. **No
price list or pricing model is published.** Commercial terms, including rates,
reseller terms and support commitments, are set per agreement. They are
counsel-owned paper, so they do not create another runtime feature table.

## How it works

Three separate things decide what a deployment may do. This page covers the
first and third; [Editions and licensing](editions.md) covers the second.

| Layer | Question it answers | Home |
| --- | --- | --- |
| Source license | What may I do with the code in a directory? | [`LICENSE`](../LICENSE), [`LICENSING.md`](../LICENSING.md) |
| Runtime license | Which commercial features switch on in this running [control plane](glossary.md#control-plane)? | `tierFeatures` in [`license.go`](../internal/license/license.go), explained in [Editions and licensing](editions.md#tiers-and-the-featuretier-table) |
| Metering | How much did each [tenant](glossary.md#tenant) use? | [Per-tenant metering](metering.md) |

The runtime license is a signed file. The control plane checks it with
public-key math on the local machine and never phones home. Three plans follow
from it: `core` needs no file, and `enterprise` and `msp` each need one.

## Plan boundary

| Plan | Boundary |
|---|---|
| Core | The full five-plane platform: observability, artificial intelligence (AI) assistant and [MCP](glossary.md#mcp) (Model Context Protocol), security and threat signals, topology, cost and [SLO](glossary.md#slo) (service-level objective) views, OpenID Connect (OIDC) single sign-on ([SSO](glossary.md#sso)), [SCIM](glossary.md#scim) (System for Cross-domain Identity Management), and role-based and attribute-based access control ([RBAC and ABAC](glossary.md#rbac-and-abac)), per-tenant export and deletion, fairness enforcement, and support-bundle generation. Free to run in production under the [Additional Use Grant](../LICENSE), which has four conditions: no hosted or managed service for third parties (operating on a customer's own deployment as its service provider is allowed), no embedding in a competing product, no circumventing the license key, and keeping the probectl name, logos, and “Powered by probectl” attribution ([`LICENSING.md`](../LICENSING.md)). |
| Enterprise | A self-hosted commercial license. It opens the gated features in the next section: `fips`, `byok`, `governance`, `remediation`, `ha_support` and `siloed_isolation`. |
| MSP | The complete Enterprise set plus the [provider plane](glossary.md#provider-plane) and metering. The license opens these gates for every tenant the MSP hosts. The MSP sets its own customer prices and offers customer branding with fixed **Powered by probectl** attribution. |

Two limits apply to the table.

- `tenant_band` is a field in the license file. It caps how many tenants the
  provider plane may create. It is a provisioning ceiling, not a telemetry kill
  switch: telemetry that is already running never stops at the band
  ([Editions and licensing](editions.md#the-license-file)).
- `pricing_model` is a field in the license file that is informational only. It
  sets no price and grants nothing. It is not a published pricing model
  ([Editions and licensing](editions.md#the-license-file)).

OIDC SSO, SCIM, RBAC and ABAC are core, so single sign-on is not a paid
upgrade. probectl does not support SAML at all, in any plan
([Identity and access](features/identity-and-access.md) lists it as not
supported).

The assistant is core too. The AI assistant, grounded root-cause analysis,
semantic query, MCP server and the deterministic air-gapped engine all run
without a license. If you connect a remote model, that provider's bill is
yours, and probectl sends tenant evidence only after the gates in
[Remote-AI egress](ai-egress.md) pass.

The [Offline TCO calculator](pricing/tco-calculator.md) models the
infrastructure, labor, support and migration cost of running probectl yourself.
Its license-fee inputs are recorded as unknown, so the commercial plans report
an unknown total.

## What is gated

The gated features are the ones in the license table `tierFeatures`. A test,
`TestTierTableAndExtras`, asserts the table's shape. It passes at this commit:

```sh
go test -count=1 ./internal/license -run 'TestTierTableAndExtras' -v
```

```text
=== RUN   TestTierTableAndExtras
--- PASS: TestTierTableAndExtras (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/license	0.337s
```

| Plan | Gated features |
|---|---|
| Enterprise | `fips`, `byok`, `governance`, `remediation`, `ha_support` (shown as [HA](glossary.md#ha) support/SLA), `siloed_isolation` |
| MSP | Every Enterprise feature, plus `provider_plane` and `metering` |

MSP is a strict superset of Enterprise. Enterprise never opens `provider_plane`
or `metering`, because those are resale operations and not self-hosted
capabilities. [Editions and licensing](editions.md#tiers-and-the-featuretier-table)
owns what each feature opens, including which keys are labels with no runtime
check and how an Enterprise deployment creates siloed tenants.

## Metering units

An MSP counts per-tenant usage with the `metering` feature. The same counters
feed showback, capacity planning, fairness reviews and the MSP's own customer
billing. probectl collects them locally from the tenant-tagged streams that
already flow through the deployment.

The six meters are `agents`, `tests`, `results_ingested`, `ingest_bytes`,
`flow_events` and `ai_calls`. [Per-tenant metering](metering.md#the-meters)
owns each meter's kind, unit and recording rule.

The six meters reach anyone only through an **operator-run export**: the
operator downloads CSV or JSON Lines from the provider plane, and probectl
never uploads them or gains access to tenant telemetry. Separately, an MSP can
set `PROBECTL_HALO_PSA_BILLING_CONFIG` or `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG`.
Under a `metering` license that starts a worker that writes monitored-device
and registered-agent counts, not the six meters, to the MSP's own HaloPSA or
Autotask instance ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)). The
contract marks that sync as a preview
([PSA billing sync](metering.md#psa-billing-sync)). The MSP chooses how meters
map to its customer pricing. probectl configures no downstream price.

Quotas (`max_agents`, `max_tests`) cap how many agents and tests a tenant may
create. They never drop telemetry. [Per-tenant metering](metering.md) owns the
quota rules, and [Tenant fairness](fairness.md) is the layer that protects a
shared deployment under load.

## License and expiry behavior

Commercial activation is offline: the control plane verifies the signed license
file locally and never phones home. A feature the license does not grant is not
built, and only Admin → Editions shows it. When a license expires, commercial
features get a grace period and then turn read-only, and telemetry pipelines
keep running. [Editions and licensing](editions.md#runtime-states-the-expiry-ladder)
owns the ladder and its dates.

The core license grant is already final: first-party source outside `ee/`,
`pkg/`, `proto/` and `examples/` is covered by the Business Source License 1.1
(BUSL-1.1) text and parameters in the root [`LICENSE`](../LICENSE). Each core
version converts to the Mozilla Public License 2.0 (MPL-2.0) four years after publication
([`LICENSING.md`](../LICENSING.md)). Production use under the Additional Use
Grant carries the four conditions in the Core row above, including preserving the
probectl name, logos, and “Powered by probectl” attribution wherever the
software displays them. `pkg/`, `proto/` and
`examples/` use the MPL-2.0 text that follows it. The draft `ee/LICENSE`,
commercial agreements, reseller terms, data-processing and master-service
agreements, trademark posture and open-data resale review remain counsel-owned
([Limitations](limitations.md#parked-and-provisional-proofs)). This page
describes product packaging and metering. It does not replace that commercial
paper.
