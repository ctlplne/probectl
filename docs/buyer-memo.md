# Buyer memo: probectl

> - **Kind:** Concept
> - **What it is:** A decision memo for a buyer or evaluator. It says who should buy probectl and who should not, which proof exists for each claim, which proof is still missing, and how to run a pilot.
> - **Why it exists:** A product page promises. A buyer needs to know which promises a command, a test or a recorded run backs, and which promises are still targets. This memo points at the proof and names the gaps.
> - **Use it when:** You are deciding whether to pilot probectl, preparing a security or procurement review, or checking a sales claim against the repository.
> - **Read before:** [Features](features.md), the index of what probectl does.
> - **Read after:** [Limitations](limitations.md), the one list of what is not built or not served, and [Plans and metering](pricing.md), for what each plan contains.

probectl is a self-hosted network observability [control plane](glossary.md#control-plane)
for operators who need the answer to "what broke?" without sending telemetry
to a vendor's cloud. Its slogan is **see everything, send nothing**. You run the
control plane in your own account, datacenter or [MSP](glossary.md#msp) environment. You
enroll your own agents and collectors. You keep [tenant](glossary.md#tenant) data, credentials, traces,
flows, [BGP](glossary.md#bgp) (Border Gateway Protocol) events, device telemetry and artificial intelligence (AI) evidence inside your boundary.
[Guardrail G7-2](guardrails.md#g7-2--no-phone-home-ever) is the rule behind the
slogan.

## Decision in one sentence

Buy probectl when the winning requirement is sovereign, multi-plane network
visibility, with hard [tenant](glossary.md#tenant) isolation and proof-based
operations, on infrastructure and staff you control. Do not buy it when you need
a vendor-hosted software-as-a-service (SaaS) product, a global vendor probe fleet, an application performance monitoring (APM) replacement, a [SIEM](glossary.md#siem) (security
information and event management system) or an inline [IPS](glossary.md#ips) (intrusion prevention system). [Limitations](limitations.md#standing-non-goals) lists each
non-goal and its proof.

No price list or pricing model is published, so this memo makes no cost claim.
To model the cost of running probectl yourself, use the
[TCO calculator](pricing/tco-calculator.md).

## What it replaces or reduces

probectl is not a clone of one incumbent. It covers the jobs that buyers often
spread across several tools. The middle column is shorthand for those tools.
This memo makes no claim about how those products behave *(unverified here: the
repository holds no evidence about them)*. The right column says what probectl
does and how far the [product contract](contract/product-contract.json) says it
is delivered.

| Buyer job | Tool shape buyers compare | What probectl offers, and its contract status |
|---|---|---|
| Traffic, routing and cost visibility | Kentik-style flow, BGP and cost analytics | Flow analytics (delivered), BGP monitoring (delivered), a live topology graph (delivered), and [FinOps](glossary.md#finops) egress cost and [SLO](glossary.md#slo) views (both partial), all on one tenant-scoped model. |
| Active path and synthetic monitoring | ThousandEyes-style tests and path visibility | Tenant-bound [canary](glossary.md#canary) agents that run from sites you control (delivered), path visualization (delivered). Agent-to-server and agent-to-agent network tests are partial. probectl has no global probe fleet of its own. |
| Device telemetry and network health | SolarWinds-style polling and operational inventory | Device telemetry over [SNMP](glossary.md#snmp) (Simple Network Management Protocol) and [gNMI](glossary.md#gnmi) ([gRPC](glossary.md#grpc) Network Management Interface) (partial), plus topology, [incidents](glossary.md#incident) and [alerts](glossary.md#alert) in the same control plane as active tests and flows. |
| Network observability inside a larger telemetry estate | Datadog-style dashboards and cross-signal views | [OpenTelemetry](glossary.md#opentelemetry)-aligned data and [OTLP](glossary.md#otlp) (OpenTelemetry Protocol) ingest and export (delivered), and metrics and [CMDB](glossary.md#cmdb) (configuration management database) [federation](glossary.md#federation) (delivered). probectl stays focused on network planes and does not replace APM. |
| MSP resale | A managed monitoring platform with per-customer portals | The self-hosted MSP tier: a [provider plane](glossary.md#provider-plane), tenant isolation, operator-run usage export, and a customer name, logo, colors and domain alongside fixed **Powered by probectl** attribution (all delivered). |

[Telemetry planes](features/telemetry-planes.md) describes the five planes.
Device telemetry and the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) host and layer-7 ([L7](glossary.md#l4-and-l7)) agent have a partial status in the contract's feature rows, so
read their feature pages before you plan around them.

## Custody and sovereignty

The custody stance is the product. probectl is source-available and self-hosted.
A fresh install sends no default telemetry, diagnostics, usage beacons, flow
records, probe results or device data to the vendor, and there is no phone-home
path ([G7-2](guardrails.md#g7-2--no-phone-home-ever)). The default AI engine runs
in the control plane, and a remote model is off until you pass the gates in
[Remote-AI egress](ai-egress.md). License verification is local math on a file you
install ([Editions and licensing](editions.md#how-it-works)). Open-data and
threat-intel fetches are read-only, cached and validated over [TLS](glossary.md#tls) (Transport Layer Security), and they degrade
gracefully when the source is down ([G7-10](guardrails.md#g7-10--open-data-and-threat-intelligence)).

A regulated enterprise can run one sovereign tenant. An MSP or an internal
platform team can run many tenants on the same codebase, because single-tenant is
the one-tenant case with no separate code path
([Tenancy](features/tenancy.md)). The MSP owns and operates the platform, and
probectl's vendor has no managed-service custody path. Provider operators get no
silent tenant telemetry access. Break-glass is explicit, time-bounded and
tenant-consented, and the provider audit stream records it
([Provider plane](provider-plane.md)). [Tenant isolation](security/tenant-isolation.md)
holds the isolation proof.

## Commercial posture

The commercial posture follows who bears the operating cost:

- Core is the free five-plane self-hosted platform under the Business Source
  License 1.1 (BUSL-1.1) Additional Use Grant. The grant has four conditions:
  no hosted or managed service for third parties (operating on a customer's own
  deployment as its service provider is allowed), no embedding in a competing
  product, no circumventing the license key, and keeping the probectl name, logos
  and “Powered by probectl” attribution ([`LICENSING.md`](../LICENSING.md)).
- Enterprise and MSP are commercial tiers. Enterprise is a self-hosted license
  that opens every non-resale `ee/` capability. MSP receives the Enterprise set
  plus provider operations, and sells at its own customer pricing. It can give
  each customer a brand and domain alongside fixed **Powered by probectl**
  attribution.
- No price list or pricing model is published; commercial terms are set per
  agreement.
- Usage counters are collected locally. The six meters leave only through an
  operator-run export. An MSP can also turn on a [PSA](glossary.md#psa) billing sync that writes
  agent and device counts to its own PSA, which the contract marks as a preview
  ([PSA billing sync](metering.md#psa-billing-sync)). There is no phone-home
  billing path.

[Plans and metering](pricing.md) owns the plan boundary and the meter list.
[Editions and licensing](editions.md) owns the tier table and the license file.

## Proof receipts

A **receipt** is a command, test or recorded run that backs a claim. Ask for the
receipt that matches the surface you plan to buy. The commands below are the
repository's own targets; each description comes from the target's help text in
the [`Makefile`](../Makefile) or from `web/package.json`.

| Area | Receipt to ask for | What it covers |
|---|---|---|
| Lint and edition boundary | `make lint`, `make test`, `make editions-gate` | Linters and offline policy guards, unit tests, and a core-only build and test run with no `ee/` code linked. |
| Web surface coverage | `npm --prefix web run coverage-gate`, `npm --prefix web test`, `npm --prefix web run build` | The surface-coverage and i18n tests, the web unit tests, and the type-check and production build. |
| End-to-end tenant isolation | `make e2e` | A black-box run of the release image with real Dex sign-in, two-tenant [HTTPS](glossary.md#tls) writes and reads, an [mTLS](glossary.md#mtls) canary and a flow boundary. |
| Integration services | `make test-integration` | Integration tests against real [Postgres](glossary.md#postgres), [Kafka](glossary.md#kafka), [ClickHouse](glossary.md#clickhouse), [Prometheus](glossary.md#prometheus) and [NATS](glossary.md#nats). |
| Failover mechanics | `make failover-drill` | A timed drill that kills the primary database, promotes the streaming replica and measures recovery time (RTO) and recovery point ([RPO](glossary.md#rpo-and-rto)) on the local stack. It is destructive to the dev stack (`make failover-drill-isolated` runs it in a disposable Compose project). A regional failover also re-points [DNS](glossary.md#dns) (Domain Name System); regional WAN, DNS, proxy, fence, ClickHouse, and object-store recovery still need operator reference evidence ([Multi-region](multi-region.md#the-rporto-targets-locally-rehearsed-regional-proof-still-required)). |
| Scale | `make scale-gate-m`; pending `make scale-gate TIER=L`, `XL`, `XXL` on `PERF-REF-CLUSTER-*` | The M profile runs at continuous integration (CI) scale. L, XL and XXL production capacity stays provisional until reference-cluster rows are recorded in [Scale gate](scale-gate.md#receipts). |

Do not treat a capability as production-served until its receipt matches the
surface and the denominator you are discussing. A green unit test for a library
is not a served buyer surface. [Limitations](limitations.md#built-not-yet-served-edges)
lists the capabilities that exist in code and are not yet served.

## Known limitations and accepted risks

These are decision inputs, not footnotes. [Limitations](limitations.md) is the
home of each one; this memo lists only what changes a buying decision.

- Core is licensed under BUSL-1.1 and converts to the Mozilla Public License 2.0 (MPL-2.0) four
  years after each version's publication. The [Additional Use Grant](../LICENSE)
  carries the four conditions in [Commercial posture](#commercial-posture),
  including preserving the probectl name, logos, and “Powered by probectl”
  attribution wherever displayed. `pkg/`, `proto/` and `examples/` are MPL-2.0. `ee/` remains
  separately commercial. Counsel still must finalize the `ee/LICENSE` draft,
  reseller terms, the data-processing agreement (DPA), the master services agreement (MSA) and trademark posture before any commercial or MSP
  motion ([`LICENSING.md`](../LICENSING.md#trademarks-and-legal-review)).
- L, XL and XXL scale rows are targets until reference-cluster runs are
  recorded ([Scale gate](scale-gate.md)).
- The regional disaster-recovery receipt is partial: the drill covers local
  failover mechanics, and regional DNS, WAN, proxy and fence timing, plus
  ClickHouse and object-store recovery, need an operator-run reference drill
  ([Disaster recovery](ops/dr.md)).
- Live-kernel eBPF overhead needs a Linux reference-host receipt for the exact
  kernel and workload you claim ([Agent overhead](agent-overhead.md)).
- probectl is not a vendor-hosted public SaaS, an APM replacement, a SIEM, an
  inline IPS or firewall, or an autonomous remediation engine.
- Remediation is observe-only and human-gated: probectl proposes, a person
  approves, and probectl never executes a network change
  ([Guarded remediation](remediation.md)).
- The served-versus-library list is canonical in
  [`limitations.md`](limitations.md#built-not-yet-served-edges). If a page sounds
  stronger than that list, the limitation wins until the serving path and
  receipt exist.

## Managed-SaaS replacement strategy

For a buyer replacing managed SaaS, the pattern is:

1. Put probectl in a customer-owned or MSP-owned environment.
2. Use owned agents, collectors, vantages and integrations.
3. Keep telemetry, AI prompts, evidence and exports inside that environment.
4. Federate outward only through explicit operator-configured exports such as
   OTLP, SIEM export or support bundles.
5. Budget the deployment on the infrastructure and operations you control. Use
   [Operating cost](operating-cost.md) for the formulas and [Capacity](capacity.md)
   for the sizing tiers. Commercial terms are set per agreement.

The strategy trades a vendor's global hosted fabric for local custody and
auditable tenant isolation. If your must-have is "someone else runs a first-party
public SaaS and holds all the telemetry," probectl is the wrong answer.

## Pilot checklist

A good pilot has five pass-or-fail questions:

- **Custody:** Can you operate the stack without default outbound vendor
  telemetry?
- **Coverage:** Do the five network planes cover the top incident classes you
  actually have?
- **Isolation:** Can two test tenants fail to see each other's data through the
  [API](glossary.md#api), user interface (UI), AI and [MCP](glossary.md#mcp) (Model Context Protocol) surfaces, exports and stores?
- **Scale:** Does your chosen deployment tier have a fresh receipt for your
  expected agent, flow, probe and tenant counts? [Capacity](capacity.md) names
  the tiers.
- **Operations:** Can you run backup, restore, failover, upgrades, support-bundle
  export and evidence review with your own team or MSP?

If all five pass, the adoption case is strong. If any fails, turn this memo into
a remediation plan, not a sales deck.

## Source map

- Positioning and quickstart: [`../README.md`](../README.md)
- Editions and source-available boundary: [`editions.md`](editions.md)
- Plans and metering: [`pricing.md`](pricing.md)
- Tenant isolation: [`security/tenant-isolation.md`](security/tenant-isolation.md)
- Provider/MSP plane: [`provider-plane.md`](provider-plane.md)
- Scale receipts and provisional rows: [`scale-gate.md`](scale-gate.md)
- Limitations and non-goals: [`limitations.md`](limitations.md)
- Compliance evidence: [`compliance/control-evidence.md`](compliance/control-evidence.md)
- AI egress and custody: [`ai-egress.md`](ai-egress.md)
