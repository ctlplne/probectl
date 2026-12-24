# Integrations overview

> - **Kind:** Index
> - **What it is:** The map of every tool probectl exchanges data with, sorted by direction, with the feature-catalog row that covers each one and the page that tells you how to wire it.
> - **Why it exists:** probectl fits beside the [SIEM](../glossary.md#siem) (security information and event management system), pager, ticket queue, metrics stack and identity provider you already run. Each connection has its own page, so a reader needs one place that shows which pages exist, what each connection can and cannot do, and which parts the repository has tested.
> - **Use it when:** You are evaluating what probectl connects to, you need the right page for one connection, or you want to know what is tested and what is not.
> - **Read before:** [Features](../features.md), for the whole feature catalog this page is one part of.
> - **Read after:** [Ecosystem integrations](../ecosystem-integrations.md), for the steps that connect [Grafana](../glossary.md#grafana), [Prometheus](../glossary.md#prometheus), a [CMDB](../glossary.md#cmdb) (configuration management database) and cloud metric exports.

An **integration** here is any connection between probectl and a tool you run.
The feature catalog is the [product contract](../contract/product-contract.json):
each row has an id such as F26 and a status. This page cites that id and status
and does not repeat what the detail pages explain. Every connection falls into
one of three directions.

1. **probectl sends out.** The [control plane](../glossary.md#control-plane)
   opens a connection to a tool you name, such as a SIEM.
2. **probectl takes in.** A tool you run sends data to a probectl listener,
   such as an [OpenTelemetry](../glossary.md#opentelemetry) collector.
3. **Your tool queries probectl.** Grafana, an AI client or a script reads from
   a probectl [API](../glossary.md#api) (application programming interface).

Terms on this page: [Prometheus](../glossary.md#prometheus),
[Grafana](../glossary.md#grafana), [remote-write](../glossary.md#remote-write)
and [federation](../glossary.md#federation) are defined in the glossary.
**ServiceNow** and **NetBox** are asset-inventory systems.

## What probectl sends out

| You connect | Catalog row | What probectl does | Wire it |
| --- | --- | --- | --- |
| A SIEM: Splunk, Microsoft Sentinel, Elastic, OpenSearch, Google Chronicle or a generic endpoint | F26, delivered | Forwards the audit log and the threat signals. It is a forwarder and does not search or store events for you. You can also pull the audit log yourself at `GET /v1/audit?after=<cursor>`, which needs `audit.read` ([`audit.go`](../../internal/control/audit.go) line 126). | [SIEM export](../siem.md), [Audit log](../audit.md) |
| A pager, chat or ticket tool: PagerDuty, Opsgenie, Slack, Teams, ServiceNow, Jira, Autotask, HaloPSA or a generic [PSA](../glossary.md#psa) (professional services automation) tool | F27, delivered | Mirrors each [incident](../glossary.md#incident) outward. probectl stays the record of the incident. | [On-call and ITSM](../oncall-itsm.md) |
| A [CMDB](../glossary.md#cmdb): ServiceNow or NetBox | F30, delivered | Reads configuration items for incidents and agents. It never writes. | [Ecosystem integrations](../ecosystem-integrations.md#link-incidents-to-your-cmdb) |
| A secret store, through a reference such as `vault:kv/netops/snmp#auth` | F31, delivered (Vault-compatible KV v2) | Resolves the real value when it is needed, so config files hold no secret. | [Secrets integration](../secrets.md) |
| An OpenTelemetry collector, or a service that takes OpenTelemetry | F12, delivered | Sends a [tenant](../glossary.md#tenant)'s test results there as [OTLP](../glossary.md#otlp) (OpenTelemetry Protocol) metrics. A tenant admin sets it up in the console. The operator can also forward everything that comes in. | [OTLP export](../otlp.md#export) |
| A remote AI model | F13, delivered | Sends data only after the operator acknowledges it and the [tenant](../glossary.md#tenant) consents, and records each call. | [Remote-AI egress](../ai-egress.md) |

## What probectl takes in

| Your tool sends | Catalog row | What probectl does | Wire it |
| --- | --- | --- | --- |
| OTLP metrics, traces and logs | F12, delivered | Receives them over [gRPC](../glossary.md#grpc) (a remote-call protocol) and [HTTP](../glossary.md#http) (Hypertext Transfer Protocol), and binds each one to a [tenant](../glossary.md#tenant). | [OTLP exposure](../otlp.md) |
| Syslog from network devices | no separate row | Receives it on a TLS-only listener as a correlation signal. It does not make probectl a log-search system. | [Inbound syslog](../siem.md#inbound-syslog-is-a-different-feature) |
| A ticket status change | F27, delivered | Resolves the matching incident through an authenticated webhook (an [HMAC](../glossary.md#hmac) signature or a shared token). | [Inbound status sync](../oncall-itsm.md#inbound-status-sync) |
| Change events from CI, Git or automation | F39, delivered | Ranks them as candidate causes of an incident. Per the contract row, original owned-router updates and the shared current-source cursor readers are previews pending real-router qualification. | [Change intelligence](../change-intel.md) |
| Prometheus remote-write, or local cloud metric exports | F30, delivered | Writes them to the tenant's metrics store. | [Ecosystem integrations](../ecosystem-integrations.md#push-metrics-in-with-remote-write) |
| Users and groups from an identity provider | F25, delivered | Creates, changes and removes them over [SCIM](../glossary.md#scim) (System for Cross-domain Identity Management). | [SCIM and ABAC](../scim-abac.md) |
| A login through an OpenID Connect identity provider | F22, delivered | Signs people in through [SSO](../glossary.md#sso) (single sign-on). | [Self-hosted IdP](../auth/self-hosted-idp.md) |

## What queries probectl

| Your tool | Catalog row | What probectl serves | Wire it |
| --- | --- | --- | --- |
| Grafana | F30, delivered | A Prometheus-compatible data source API. | [Ecosystem integrations](../ecosystem-integrations.md#connect-grafana) |
| Prometheus | F30, delivered | A federation endpoint that Prometheus scrapes. | [Ecosystem integrations](../ecosystem-integrations.md#let-prometheus-scrape-probectl) |
| An AI client | F14, delivered | An [MCP](../glossary.md#mcp) (Model Context Protocol) server with tenant and permission checks on every tool call. | [MCP server](../mcp.md) |
| A script, the `probectl` command or a Go program | F10, delivered | The versioned REST API, the CLI and a generated Go client in [`pkg/sdk`](../../pkg/README.md). | [Control plane](control-plane.md) |

## What deploys probectl

| Your tool | Catalog row | What probectl ships | Wire it |
| --- | --- | --- | --- |
| [Terraform](../glossary.md#terraform), [Helm](../glossary.md#helm), Argo CD or Flux | F29, delivered | One hardened chart, Terraform modules, GitOps manifests and a Terraform provider for resources inside a running control plane. | [IaC, GitOps and Helm hardening](../iac-gitops.md) |

## Rules that hold across the map

**Outbound connections are off until you configure them.** SIEM export needs
`PROBECTL_SIEM_ENABLED=true`, connectors need `PROBECTL_NOTIFY_CONNECTORS`, CMDB
lookups need `PROBECTL_CMDB_PROVIDER`, OTLP export needs an endpoint (the
operator's, or one that a tenant admin gives), and the
syslog receiver needs a listen address. Each key's default is in
[Configuration](../configuration.md). The control plane builds none of these
senders while its key is empty
([`siem.go`](../../internal/control/siem.go) lines 49 to 54,
[`notify.go`](../../internal/control/notify.go) lines 186 to 188,
[`BuildCMDB`](../../internal/control/cmdb.go)).

**Tenant handling differs by connection, so read the page for yours.**

| Connection | How the tenant is chosen |
| --- | --- |
| On-call and [ITSM](../glossary.md#itsm) (IT service management) connectors | Each connector entry names one tenant, and an incident reaches only that tenant's connectors ([`dispatch.go`](../../internal/notify/dispatch.go)). |
| SIEM export | One endpoint serves the whole deployment, and how firmly each event is bound to its tenant depends on the bus lane it arrived on, which [SIEM export](../siem.md#tenant-scoping) explains. |
| CMDB | One CMDB serves the deployment, and each lookup answers only for keys the calling tenant already owns. Key ownership is necessary but not sufficient when tenants reuse private addresses, so the ServiceNow tenant binding and the NetBox tenant map are the other controls ([Ecosystem integrations](../ecosystem-integrations.md#link-incidents-to-your-cmdb), [Configuration](../configuration.md#ecosystem-integrations)). |
| Inbound listeners and webhooks | The tenant comes from the sender's credential and never from the payload ([OTLP exposure](../otlp.md), [On-call and ITSM](../oncall-itsm.md#the-webhook)). |

**Inbound deliveries fail closed.** A webhook delivery with no valid signature or
token is rejected before any state change, and a delivery to an endpoint with no
configured secret is rejected too
([`inbound.go`](../../internal/notify/inbound.go) lines 27 to 46).

**probectl forwards and mirrors; it does not replace the destination tool.** It
is not a SIEM, not a CMDB and not an on-call scheduler. A threat finding is a
signal for your SIEM to act on, and probectl does not block traffic
([SIEM export](../siem.md#what-siem-export-is)). The audit log that SIEM export
drains is [hash-chained](../audit.md) per tenant.

**No integration here needs a commercial license.** The license table gates
other features ([Editions and licensing](../editions.md#tiers-and-the-featuretier-table)).
One exception sits inside the Terraform provider: its `probectl_provider_tenant`
resource calls a route that belongs to the [provider plane](../glossary.md#provider-plane)
([IaC, GitOps and Helm hardening](../iac-gitops.md)).

## What the repository has tested

The contract rows state what each shipped test exercises. Three limits matter
when you plan a rollout:

- **On-call and ITSM (F27).** The test uses endpoints written from the public
  PagerDuty, Opsgenie, ServiceNow and Jira contracts. The contract says the
  vendors' hosted services are not exercised.
- **CMDB and Grafana (F30).** The test runs stock Prometheus, `promtool`, a
  stock Grafana container and a NetBox behind a private [CA](../glossary.md#ca) (certificate authority). The
  test uses the digest-pinned Grafana image in `test/grafana/compose.yml` unless
  `PROBECTL_TEST_GRAFANA_IMAGE` names another
  ([`shipped_ecosystem_integration_test.go`](../../internal/promapi/shipped_ecosystem_integration_test.go) lines 602 to 610).
  The contract row says a Grafana runtime runs only when the operator supplies
  an image; the code does otherwise (logged as a contract mismatch). The contract says ServiceNow is not exercised.
  How a ServiceNow instance behaves beyond the documented Table API calls is
  *(unverified: the instance is outside this repository)*.
- **Secrets (F31).** The test uses an OpenBao server with AppRole. CyberArk, AWS,
  Azure and Google backends exist in code and are tested only against fake
  servers, so [Secrets integration](../secrets.md#which-backends-are-supported)
  does not count them as supported yet.

SIEM export (F26) is tested against OpenSearch. For Splunk, Sentinel and
Chronicle, a preset sets the authorization header and the default format
([SIEM export](../siem.md#presets-and-authentication)). How those services
accept them is *(unverified: the services are outside this repository)*.
