# Feature index

> - **Kind:** Index
> - **What it is:** A list of every probectl capability page, grouped as the docs navigation groups them, with one line on what each capability does and its delivery status.
> - **Why it exists:** probectl has more than one hundred capability pages. A reader who knows the capability they want needs one place to find the page, and to see whether the product contract calls the capability delivered.
> - **Use it when:** You ask "where is feature X explained?", or you want to know whether a capability is delivered, partial or future.
> - **Read before:** [User journeys](journeys.md) — the end-to-end paths that use these capabilities, if you want a task rather than a capability.
> - **Read after:** [Limitations and non-goals](limitations.md) — what probectl deliberately does not do.

## How to read this page

Each group below matches a group in the docs navigation ([`nav.json`](nav.json)). Each row gives the page, one line on what the capability does, and its status.

The status comes from the feature delivery matrix in the [product contract](contract/product-contract.json). The web app mirrors that matrix in [`web/src/featureCatalog.ts`](../web/src/featureCatalog.ts). The contract uses three statuses:

| Status | Meaning in the contract |
| --- | --- |
| `delivered` | The feature is built and served. |
| `partial` | Part of the feature is built and part is not. The feature's page names the missing part. |
| `future` | The feature is not built. |

"Part of F9 (delivered)" means the contract names this page as evidence for feature F9, although the page covers only one part of it. "No contract row" means no feature in the contract names the page, so the page states no delivery status.

Install, journey, evaluation, reference and contributor pages are not capabilities. Find them in the navigation groups "Start here", "User journeys", "Install and deploy", "Evaluate and buy", "Reference", "Contribute" and "Decision records".


## Test and measure

| Page | What it does | Contract status |
| --- | --- | --- |
| [Telemetry planes](features/telemetry-planes.md) | The five planes (active, [BGP](glossary.md#bgp) (Border Gateway Protocol), flow, device, [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter)): what each measures, where its [sensor](glossary.md#sensor) sits, what it sends, and how [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) data fits. | F12, F17 delivered; F11, F18 partial |
| [Active / synthetic network testing](features/active-testing.md) | Synthetic tests that agents run on a schedule, plus run-now and coverage receipts. | F1, F2, F4, F5 delivered |
| [Path discovery and visualization](path-discovery.md) | The path engine that traces hops through [ECMP](glossary.md#ecmp) (equal-cost multipath) paths and reads the label stacks routers report. | F3 delivered |
| [Voice / RTP tests](voice.md) | The voice [canary](glossary.md#canary) that scores call quality across a path, and the one that asks a phone server whether it answers. | F21 delivered |
| [Browser / transaction synthetic](browser-synthetic.md) | Scripted browser tests that load a page like a user. | F15 delivered |
| [Digital experience monitoring (from the user's edge)](features/digital-experience.md) | Overview of browser, endpoint, real-user, voice and last-mile views of user experience. | F15, F16, F20, F21, F46 delivered |
| [RUM convergence](rum.md) | Real-user monitoring ([RUM](glossary.md#rum) (real user monitoring)): timings from actual visitors' browsers. | F20 delivered |
| [Endpoint agent — last-mile / WiFi DEM](endpoint-dem.md) | The endpoint agent that measures last-mile, Wi-Fi and [DEM](glossary.md#dem) (digital experience monitoring) from a user's device. | F16, F46 delivered |
| [TLS / certificate observability](tls-observability.md) | [TLS](glossary.md#tls) (Transport Layer Security) and certificate observations taken from HTTPS tests. | F36 delivered |
| [Resolver dnstap coverage and pressure](resolver-dnstap.md) | Reduced dnstap client-response records from an operator-owned [DNS](glossary.md#dns) (Domain Name System) resolver. | no contract row |

## Flow, device and host telemetry

| Page | What it does | Contract status |
| --- | --- | --- |
| [Flow analytics — NetFlow / IPFIX / sFlow / cloud flow logs](flow.md) | Flow analytics: who talked to whom, from the [NetFlow](glossary.md#netflow), IPFIX and sFlow record formats and from cloud flow logs. | F17 delivered |
| [Cloud flow logs: AWS, Azure and GCP](flow-cloud-logs.md) | Import of cloud flow logs into the flow plane. | no contract row |
| [Tenant-defined tags](tenant-tags.md) | Tenant-owned tags for customer, site, role, circuit and contract metadata. | F58 delivered |
| [OTLP exposure & OBI](otlp.md) | OTLP ingest and export, and the push path the page describes. | F12 delivered |
| [Canonical signal → OpenTelemetry mapping](otel-mapping.md) | How each probectl signal maps to [OTel](glossary.md#opentelemetry) (OpenTelemetry) semantic conventions. | F12 delivered |
| [Device / streaming telemetry — SNMP + gNMI](device-telemetry.md) | Device telemetry polled over [SNMP](glossary.md#snmp) (Simple Network Management Protocol) or streamed over [gNMI](glossary.md#gnmi) (the [gRPC](glossary.md#grpc) Network Management Interface; gRPC is a remote-procedure-call protocol). | F18 partial |
| [eBPF host agent](ebpf-agent.md) | The eBPF host agent, which watches network activity from inside a host. | F11 partial |
| [eBPF L7 capture: TLS plaintext, consent and redaction](ebpf-l7-capture.md) | Application-protocol capture by the eBPF agent, with consent and redaction. | F11 partial |
| [Agent overhead — methodology and measured numbers](agent-overhead.md) | Method and measured numbers for the eBPF agent's overhead, with a CI tripwire. | no contract row |

## Routing and the internet

| Page | What it does | Contract status |
| --- | --- | --- |
| [BGP & routing monitoring — know the moment the internet starts sending your traffic the wrong way](bgp.md) | [BGP](glossary.md#bgp) (Border Gateway Protocol) and routing monitoring: detecting when the internet starts sending your traffic the wrong way. | F6 delivered |
| [Watch your addresses with your own BGP routers](bgp-own-routers.md) | An alarm when your own router hears that somebody else announces your addresses, or loses a route. | F6 delivered |
| [BGP prefix visibility preview](bgp-prefix-visibility.md) | How widely a monitored prefix is visible on the public internet. | F6 delivered |
| [AS-path history for monitored prefixes](bgp-as-path-history.md) | AS-path history for monitored prefixes, with [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) state. | F6 delivered |
| [BMP session history](bgp-session-history.md) | Router session transitions and connection lifecycle seen over [BMP](glossary.md#bmp) (BGP Monitoring Protocol). | F6 delivered |
| [Router-local selected-RIB bindings](bgp-routing-bindings.md) | Binding the routes a router selected to flow records, learned over BMP. | F6 delivered |
| [Flow routing context and peering estimates](flow-routing-and-peering.md) | Routing context and peering estimates over stored flow records. | no contract row |
| [Open-data enrichment and the internet-outage view](features/open-data-and-outage.md) | Overview of open-data enrichment and the internet-outage view. | F7, F19 delivered |
| [Collective internet-outage view](outage.md) | The view that answers whether a fault is yours or the internet's. | F19 delivered |
| [Owned outside-in monitoring](outside-in.md) | Testing a service from vantage points that act like users. | no contract row |
| [Open-data sources](opendata-sources.md) | Each public data source probectl can read: what it fetches, what it sends and its default state. | F7 delivered |
| [Interface role configuration](features/interface-roles.md) | Declaring provider roles on owned interfaces in Admin. | no contract row |
| [Regional ISP subscriber usage](regional-isp-usage.md) | A per-subscriber usage report built from a [tenant](glossary.md#tenant) prefix tag and a saved Flow Explorer view. | no contract row |

## Topology and change

| Page | What it does | Contract status |
| --- | --- | --- |
| [Topology & change intelligence](features/topology-and-change.md) | Overview of path topology, change intelligence and the live topology graph. | F3, F39, F40 delivered |
| [Topology graph](topology.md) | The live topology graph and what-if analysis. | F40 delivered |
| [Cloud inventory sync](cloud-inventory.md) | Refreshing one tenant's cloud inventory. | no contract row |
| [Change intelligence + change-to-incident correlation](change-intel.md) | Linking outages to the changes that preceded them. | F39 delivered |
| [Canonical entity registry (FX-2)](entity-registry.md) | A registry of devices, interfaces, addresses, prefixes, services and sites. | part of F40 (delivered) |
| [Incumbent NMS import](nms-import.md) | Importing one tenant's inventory from LibreNMS. | no contract row |

## Investigate and respond

| Page | What it does | Contract status |
| --- | --- | --- |
| [Alerting and incidents](features/alerting-and-incidents.md) | Overview of [alert](glossary.md#alert) rules, incidents, dashboards and the [incident](glossary.md#incident) timeline. | F8, F9 delivered |
| [Alerting](alerting.md) | Alert rules that watch metrics and notify a person. | F8 delivered |
| [Incident evidence package](incident-evidence.md) | The evidence package handed off with an incident. | part of F9 (delivered) |
| [Explorer](explorer.md) | Asking flow questions and previewing the query plan. | no contract row |
| [Dashboards and tenant report delivery](dashboard-reporting.md) | Operator and executive dashboards, and tenant report delivery. | F9 delivered |
| [Reporting what was not measured](verdict-coverage.md) | How each verdict names the layers it could not see. | no contract row |
| [On-call + ITSM integration](oncall-itsm.md) | Routing incidents to on-call tools and to [ITSM](glossary.md#itsm) (IT service management) ticketing. | F27 delivered; part of F53 (delivered) |
| [Guarded agentic remediation (Enterprise: `remediation`)](remediation.md) | Remediation that probectl proposes and a human approves. | F44 delivered |
| [DDoS response runbook](ddos-response-runbook.md) | Runbook for responding to the distributed denial of service (DDoS) query alert. | no contract row |
| [DDoS mitigation evidence: RTBH and routing transfers](ddos-mitigation.md) | Evidence for a DDoS mitigation, from a scheduled receipt and the protected prefix. | no contract row |
| [Synthetic DDoS detection benchmark](ddos-detection-benchmark.md) | A synthetic DDoS detection benchmark, run from a clean checkout. | no contract row |

## AI

| Page | What it does | Contract status |
| --- | --- | --- |
| [The AI assistant — grounded RCA, query, MCP, and authoring](features/ai-assistant.md) | Overview of AI root-cause analysis, natural-language query, [MCP](glossary.md#mcp) and authoring. | F13, F14, F45 delivered |
| [Using the AI: first question → your own model → your own tools](ai-quickstart.md) | Task-ordered walkthrough of the AI surface. | no contract row |
| [AI root-cause analysis and natural-language query](ai-rca.md) | AI root-cause analysis over cross-plane evidence. | F13 delivered |
| [The unified semantic query layer](ai-query.md) | Natural-language query across the platform's data. | F13 delivered |
| [AI test authoring and auto-discovery](ai-authoring.md) | AI-assisted authoring of tests, and discovery. | F45 delivered |
| [AI egress and sovereignty](ai-egress.md) | Which data can reach a remote AI model, and the three gates that control it. | no contract row |
| [MCP server](mcp.md) | The [MCP](glossary.md#mcp) (Model Context Protocol) server that exposes probectl to AI applications. | F14 delivered |

## Threat detection

| Page | What it does | Contract status |
| --- | --- | --- |
| [Security and threat](features/security-and-threat.md) | Overview of TLS observability, detection, threat intelligence, segmentation and remediation. | F36, F37, F38, F44 delivered; F43 partial |
| [NDR-lite detection engine](ndr.md) | The [NDR](glossary.md#ndr) (network detection and response)-lite detection engine, which raises confidence-scored signals. | F37 delivered |
| [Threat-intel enrichment](threat-intel.md) | Threat-intelligence enrichment. | F38 delivered |
| [SIEM export](siem.md) | Forwards the audit log and threat-plane signals to your [SIEM](glossary.md#siem) (security information and event management). It is a forwarder, not a SIEM. | F26 delivered |

## Cost, SLO and capacity

| Page | What it does | Contract status |
| --- | --- | --- |
| [Cost, reliability, chaos & carbon intelligence](features/cost-slo-and-chaos.md) | Overview of [FinOps](glossary.md#finops) (financial operations), service-level objectives ([SLOs](glossary.md#slo)), network chaos and carbon. | F41, F42, F47, F48 delivered |
| [SLO + business-impact engine](slo.md) | Service-level objective ([SLO](glossary.md#slo)) and business-impact engine. | F42 delivered |
| [FinOps / egress cost observability](finops.md) | Egress cost from flow data, and its difference from a cloud bill. | F41 delivered |
| [Carbon / power observability (estimate)](carbon.md) | Carbon and power estimates for network traffic. | F48 delivered |
| [Recorded capacity agreements and carrier SLAs](flow-capacity-agreements.md) | Recording capacity agreements and carrier service-level agreement (SLA) terms. | no contract row |
| [Capacity Model](capacity.md) | Capacity planning for probectl itself. | no contract row |
| [Operating Cost Model](operating-cost.md) | Monthly cost estimate of running probectl. | no contract row |

## Tenants, editions and MSPs

| Page | What it does | Contract status |
| --- | --- | --- |
| [Tenancy & hard isolation](features/tenancy.md) | Overview of tenants, isolation models and fairness. | F50, F52, F57 delivered |
| [Tenant isolation models](isolation.md) | Pooled, siloed and hybrid tenant isolation. | F52 delivered |
| [Tenant fairness / noisy-neighbor isolation](fairness.md) | Limits that keep one tenant from starving others. | F57 delivered |
| [Editions & licensing](editions.md) | How the commercial boundary is enforced: one repository, no edition branches, a license file and a directory fence. | no contract row |
| [Commercial capabilities (`ee/`)](features/commercial-plane.md) | Which license tier opens the [provider plane](glossary.md#provider-plane), metering, white-label, [BYOK](glossary.md#byok), governance, remediation, [FIPS](glossary.md#fips), [HA](glossary.md#ha) support and siloed isolation. | F51, F53, F54, F55, F56 delivered |
| [Provider / management plane](provider-plane.md) | The operator surface a [MSP](glossary.md#msp) (managed service provider) uses across its tenants. | F51 delivered |
| [Provider console: MSP operator workflows](provider-console.md) | The provider console at /provider. | F51 delivered |
| [MSP customer branding](white-label.md) | MSP customer branding with fixed attribution. | F54 delivered |
| [Per-tenant metering, usage & billing export](metering.md) | Usage metering and billing export. | F53 delivered |

## Secure and comply

| Page | What it does | Contract status |
| --- | --- | --- |
| [Identity & access](features/identity-and-access.md) | Overview of [SSO](glossary.md#sso) (single sign-on), roles, the tenant hierarchy, [SCIM](glossary.md#scim) (System for Cross-domain Identity Management) and [ABAC](glossary.md#rbac-and-abac) (attribute-based access control). | F22, F24, F25 delivered |
| [Self-hosted IdP](auth/self-hosted-idp.md) | Running a self-hosted [OIDC](glossary.md#sso) (OpenID Connect) identity provider. | F22 delivered |
| [Enterprise identity: SCIM 2.0 + ABAC + directory integration](scim-abac.md) | SCIM provisioning and attribute-based access control. | F25 delivered |
| [Secrets integration](secrets.md) | How probectl handles secrets so you do not paste them into configuration. | F31 delivered |
| [Per-tenant key isolation / BYOK](byok.md) | Per-tenant encryption keys, including keys you bring. | F56 delivered |
| [Hardening and FIPS 140-3 guide](hardening.md) | Running probectl in a hardened or regulated posture: the [FIPS](glossary.md#fips) (Federal Information Processing Standards) 140-3 build, a hardening checklist and a secure-defaults review. | F32 delivered |
| [Audit log](audit.md) | The permanent, ordered record of every action that changes configuration or touches data: who did it, to what, from where and when. | F23 delivered |
| [Advanced data governance (Enterprise: `governance`)](governance.md) | One place to control how a tenant's data is classified, redacted, retained, located and encrypted. | F34 partial |
| [Data retention](data-retention.md) | What data probectl keeps and for how long. | no contract row |
| [Compliance / segmentation validation](compliance.md) | Segmentation validation and the audit evidence it produces. | F43 partial |
| [SOC 2 / ISO 27001 control evidence](compliance/control-evidence.md) | Map from SOC 2 and ISO 27001 audit criteria to probectl evidence. | no contract row |
| [FIPS 140-3 Evidence](compliance/fips-evidence.md) | Dated record of FIPS 140-3 evidence. | part of F32 (delivered) |
| [Open-data sources — provenance and acceptable-use matrix](opendata-aup.md) | Acceptable-use terms of the open-data sources. | no contract row |
| [probectl threat model](security/threat-model.md) | The system-wide threat model. | no contract row |
| [Tenant isolation at the storage layer](security/tenant-isolation.md) | How tenant isolation is enforced. | no contract row |
| [The probectl eBPF agent — security whitepaper](security/agent-whitepaper.md) | The eBPF agent's security whitepaper, for a security team to review before privileged code runs on its hosts. | no contract row |
| [Incident response plan](security/incident-response.md) | How the maintainer rates, contains, evidences, announces and reviews a security flaw in probectl, and the steps an operator takes inside one deployment. | no contract row |
| [Guardrails](guardrails.md) | The twelve invariants probectl treats as non-negotiable, each enforced by a CI gate, a test or a build constraint. | no contract row |

## Run in production

| Page | What it does | Contract status |
| --- | --- | --- |
| [Running probectl in production](features/operations.md) | Overview of lifecycle, FIPS-mode crypto, multi-region, governance and supportability. | F28, F32, F35 delivered; F33, F34 partial |
| [Administering probectl](admin.md) | Day-2 administration of an installed deployment. | no contract row |
| [Zero-downtime lifecycle](lifecycle.md) | Zero-downtime upgrades and fleet rollout. | F28 delivered |
| [Upgrade notes by release](upgrade-notes.md) | Operator steps that a release needs before its pods can start, newest first. | no contract row |
| [High availability: replicas and leased singletons](ha.md) | Why the shipped references can run more than one control-plane replica without split-brain read views. probectl claims no high availability yet. | F33 partial |
| [Multi-region and active-active HA](multi-region.md) | Multi-region deployment. | F33 partial |
| [Data plane: sizing and day-2 operation](ops/data-plane.md) | Sizing the data tier. | no contract row |
| [Backup and restore](ops/backup-restore.md) | Backing up and restoring state. | no contract row |
| [Disaster recovery: objectives and the failover drill](ops/dr.md) | The plan and timed drill for losing a whole region. | no contract row |
| [Runbook: region failover](runbooks/region-failover.md) | Runbook: move the writer to a new region. | no contract row |
| [Runbook: tenant offboarding (export → erase → attest)](runbooks/tenant-offboarding.md) | Runbook: export and delete a tenant. | no contract row |
| [Runbook: probectl self-alerts](runbooks/probectl-self-alerts.md) | Runbook: alerts that watch probectl itself. | no contract row |
| [Dead-letter replay](ops/dead-letter-replay.md) | Replaying messages that a consumer could not store. | no contract row |
| [Supportability](supportability.md) | A one-command support bundle, deep health checks and readiness findings for a misbehaving deployment. | F35 delivered |
| [Network chaos / fault injection](chaos.md) | Injects a known fault to check that probectl's detection and SLO alerts surface it. | F47 delivered: a local harness by design |
| [The L/XL/XXL scale gate](scale-gate.md) | The test that checks probectl at scale. | no contract row |
| [probectl performance baseline](perf-baseline.md) | The checked-in performance baseline. | no contract row |

## APIs and integrations

| Page | What it does | Contract status |
| --- | --- | --- |
| [Control plane](features/control-plane.md) | The [control plane](glossary.md#control-plane)'s interfaces (the contract's “F10 — Control plane (REST/gRPC + CLI)”): the [REST](glossary.md#api) (representational state transfer) [API](glossary.md#api) (application programming interface), the gRPC interface agents use, and the `probectl` command-line interface (CLI). | F10 delivered |
| [Integrations overview](features/integrations.md) | Overview of SIEM, on-call, infrastructure-as-code (IaC), [CMDB](glossary.md#cmdb) (configuration management database), [federation](glossary.md#federation) and secrets integrations. | F26, F27, F29, F30, F31 delivered |
| [Ecosystem integrations: Grafana, Prometheus, CMDB and cloud metrics](ecosystem-integrations.md) | Fitting probectl into the [Grafana](glossary.md#grafana), [Prometheus](glossary.md#prometheus), CMDB and cloud-metrics tools you already run. | F30 delivered |

## Capabilities that are not built

F49 — Plugin/detection marketplace: the [contract](contract/product-contract.json) marks it `future` and calls it a deliberate Phase-4 future bet. The plugin/detection marketplace is listed under Standing non-goals in [limitations.md](limitations.md).
