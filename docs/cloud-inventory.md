# Cloud inventory sync

> - **Kind:** Reference
> - **What it is:** The reference for `probectl-control sync-cloud-topology`, the one-shot command that reads the network layout of one Amazon Web Services (AWS) account and region, one Azure subscription or one Google Cloud project, stores it for one [tenant](glossary.md#tenant), and shows it on the Topology graph.
> - **Why it exists:** Observed traffic shows what talks to what, but not how your cloud networks are configured. This page defines what the command reads, which credential it needs, what leaves your network, where the credential and the result are stored, and how the stored result ages out.
> - **Use it when:** You are adding cloud networks to Topology, deciding whether a cloud credential may be used, or tracing where cloud inventory data goes.
> - **Read before:** [Topology](topology.md), for the graph that the inventory is added to.
> - **Read after:** [Change intelligence](change-intel.md), for the change events that Topology correlates with the graph.

## Cloud inventory

Cloud inventory is a **preview**. It is an optional layer on the Topology
graph: configured cloud networks (virtual private clouds, VPCs, and Azure virtual networks, VNets), subnets, gateways (internet, network address translation or NAT, and virtual private network or VPN) and peering connections
that a cloud provider reports, shown beside what probectl observed on the
wire. The product contract keeps the feature in preview until live account
proof exists ([`product-contract.json`](contract/product-contract.json), the
`FX-43` sentence in the topology entry). The unit tests for the three
providers use recorded responses, not live accounts
([AWS](../internal/topology/cloud_inventory_aws_test.go),
[Azure](../internal/topology/cloud_inventory_azure_test.go),
[Google Cloud](../internal/topology/cloud_inventory_gcp_test.go)).

The layer is read-only toward the cloud. The code sends only `GET` requests
to Azure and Google Cloud, and only `Describe*` queries plus
`GetCallerIdentity` to AWS. It does not create, change or delete any cloud
resource ([`cloud_inventory_aws.go`](../internal/topology/cloud_inventory_aws.go),
[`cloud_inventory_azure.go`](../internal/topology/cloud_inventory_azure.go),
[`cloud_inventory_gcp.go`](../internal/topology/cloud_inventory_gcp.go)).

## How it works

A refresh is one run of one command. Nothing in the [control plane](glossary.md#control-plane) runs it on
a timer: the only callers of the three `Discover*CloudInventory` functions are
the command itself ([`cloud_topology.go`](../cmd/probectl-control/cloud_topology.go)).
You schedule it with the job runner you already use.

| Step | What happens inside | Where |
| --- | --- | --- |
| 1. Parse | The command requires an explicit tenant UUID (universally unique identifier) and exactly one source: AWS (account and region together), Azure (subscription) or Google Cloud (project). | [`cloud_topology.go:27-47`](../cmd/probectl-control/cloud_topology.go) |
| 2. Check the tenant | The tenant must be `active`. The whole run has a two-minute limit. | [`cloud_topology.go:47-52`](../cmd/probectl-control/cloud_topology.go) |
| 3. Resolve the credential | The `--credential-ref` value is resolved through the [secrets integration](secrets.md), on every run, with no cache. | [`secrets.go:205-207`](../internal/secrets/secrets.go) |
| 4. Read the provider | The command calls the provider [APIs](glossary.md#api) (application programming interfaces) over [HTTPS](glossary.md#tls) ([HTTP](glossary.md#http) over Transport Layer Security) and pages through every list. Any error discards the whole read. | The three provider files above |
| 5. Store | One transaction in the tenant's scope replaces that source's snapshot and appends an audit event. | [`cloud_topology.go:70-79`](../cmd/probectl-control/cloud_topology.go), [`store/cloud_topology.go`](../internal/store/cloud_topology.go) |
| 6. Log | The command logs `cloud topology synchronized` with the tenant, provider and counts. | [`cloud_topology.go:81-82`](../cmd/probectl-control/cloud_topology.go) |

A **snapshot** is the complete set of resources and links that one source
reported at one moment. The command stores a snapshot only when every list
for that source was read completely. A refresh that fails part-way stores
nothing, so the previous snapshot stays in place.

### Running example

One tenant and one source of each kind. The values are placeholders: the
AWS account number is not a real account.

```sh
export TENANT_ID=00000000-0000-4000-8000-000000000001

# AWS: account 111122223333 in eu-west-1
probectl-control sync-cloud-topology --tenant "$TENANT_ID" \
  --aws-account 111122223333 --aws-region eu-west-1 \
  --credential-ref env:AWS_TOPOLOGY_READER

# Azure: one subscription
probectl-control sync-cloud-topology --tenant "$TENANT_ID" \
  --azure-subscription 00000000-0000-4000-8000-0000000000a1 \
  --credential-ref env:AZURE_TOPOLOGY_READER

# Google Cloud: one project
probectl-control sync-cloud-topology --tenant "$TENANT_ID" \
  --gcp-project example-project-1 \
  --credential-ref env:GCP_TOPOLOGY_READER
```

These commands were not run for this page: they need a [Postgres](glossary.md#postgres) database and a
cloud account, and the repository has no recorded output for the command.
The tests above drive each provider against a recorded fake endpoint
instead. On success the command exits with status 0 and writes the log line
from step 6. On failure it prints one of the error strings in
[Failure modes](#failure-modes) and stores nothing.

## Flags

| Flag | Meaning |
| --- | --- |
| `--tenant` | Tenant UUID that owns the inventory. Required. |
| `--aws-account` | Expected 12-digit AWS account ID. Use with `--aws-region`. |
| `--aws-region` | AWS region, for example `eu-west-1`. |
| `--azure-subscription` | Azure subscription UUID. |
| `--gcp-project` | Google Cloud project ID. |
| `--credential-ref` | Secrets reference for a read-only cloud identity. Required, and it must be a reference, not a literal value. |

Source: [`cloud_topology.go:27-34`](../cmd/probectl-control/cloud_topology.go)
and [`secrets.go:77-103`](../internal/secrets/secrets.go). Supplying flags
for more than one source, or for none, ends the run with an error. The
subcommand needs the same database and secrets environment as `serve`; the
dispatcher registers it with the other database commands
([`builders.go:800`](../cmd/probectl-control/builders.go),
[`builders.go:824-825`](../cmd/probectl-control/builders.go)).
The configuration home for the secret backends is
[Configuration: Secrets integration](configuration.md#secrets-integration).

## Credentials and secrets

This section answers three questions: what credential each provider needs,
where it is stored, and what the code does with it. It applies guardrails
G7-6 (secrets) and
G7-2 (no default outbound reporting), both in [Guardrails](guardrails.md).

### What each provider needs

| Provider | Credential in the secret | How the code uses it |
| --- | --- | --- |
| AWS | JSON with `access_key_id`, `secret_access_key` and optional `session_token`. The same JSON as [cloud flow-log imports](flow-cloud-logs.md). | Signs each request with AWS Signature Version 4. The secret key itself is not sent. |
| Azure | A current OAuth (Open Authorization) access token for Azure Resource Manager (ARM). | Sent as `Authorization: Bearer` to `management.azure.com` only. |
| Google Cloud | A current OAuth access token that can read Compute Engine in the project. | Sent as `Authorization: Bearer` to `compute.googleapis.com` only. |

Sources: [`aws_sigv4.go:27-38`](../internal/crypto/aws_sigv4.go) (the JSON
fields and their checks), [`cloud_inventory_aws.go:81-95`](../internal/topology/cloud_inventory_aws.go),
[`cloud_inventory_azure.go:197-203`](../internal/topology/cloud_inventory_azure.go),
[`cloud_inventory_gcp.go:170-177`](../internal/topology/cloud_inventory_gcp.go).

The Azure and Google Cloud tokens are short-lived. probectl does not mint or
renew them. Supply a current token for each refresh, for example by writing a
fresh value to the secret before the job runs. A token must match
`^[a-zA-Z0-9_.~+/\-]+=*$` and be at most 8192 bytes, or the run stops with
`requires an OAuth access token`
([`cloud_inventory_http.go:23,31-45`](../internal/topology/cloud_inventory_http.go)).

The code does not choose the provider-side permission. It calls these
operations, so the identity must be allowed to make them:

| Provider | Calls the code makes |
| --- | --- |
| AWS | `sts:GetCallerIdentity`, then `ec2:DescribeVpcs`, `DescribeSubnets`, `DescribeInternetGateways`, `DescribeNatGateways`, `DescribeVpnGateways`, `DescribeVpcPeeringConnections` ([`cloud_inventory_aws.go:66`](../internal/topology/cloud_inventory_aws.go), [`:161-166`](../internal/topology/cloud_inventory_aws.go)). |
| Azure | List virtual networks and NAT gateways in the subscription, list `virtualNetworkGateways` resources, then read each gateway; at most 128 gateways per refresh ([`cloud_inventory_azure.go:66-87`](../internal/topology/cloud_inventory_azure.go), [`:30`](../internal/topology/cloud_inventory_azure.go)). |
| Google Cloud | List `networks`, `subnetworks`, `vpnGateways`, `targetVpnGateways`, `routers` and `routes` in the project ([`cloud_inventory_gcp.go:74-85`](../internal/topology/cloud_inventory_gcp.go)). |

The role and scope names that grant those calls are the provider's, and the
repository does not define them. The earlier version of this page named
`Microsoft.Network/virtualNetworks/read` and related Azure actions, and the
`compute.readonly` Google scope. Those names come from provider
documentation and are not checked here *(unverified: provider-side names are
outside this repository)*. Check them against the provider links at the end
of this page.

### Where the credential is stored

The credential is not stored by this feature. The command's flag holds only a
reference such as `env:AWS_TOPOLOGY_READER`. The value is read at run time:

1. The reference must name a known backend (`env`, `vault`, `cyberark`,
   `aws`, `azure` or `gcp`). Any other string, including a `literal:` value,
   is rejected before any network call ([`secrets.go:77-103`](../internal/secrets/secrets.go),
   [`cloud_inventory_http.go:31-33`](../internal/topology/cloud_inventory_http.go),
   [`cloud_inventory_aws.go:46-48`](../internal/topology/cloud_inventory_aws.go)).
2. The command resolves it with `ResolveBytesUncached`: no lease cache, and
   no entry in the shared backend health counters
   ([`secrets.go:199-207`](../internal/secrets/secrets.go)). A tenant that
   revokes a secret sees the next refresh fail, not a cached copy.
3. Memory handling differs by provider, and it is partial. For AWS, the
   resolver buffer is released right after the JSON is decoded, and only the
   secret key bytes are zeroed, together with the derived signing keys. The
   access key ID and session token are ordinary strings and are not zeroed
   ([`cloud_inventory_aws.go:55-60`](../internal/topology/cloud_inventory_aws.go),
   [`aws_sigv4.go:87-95`](../internal/crypto/aws_sigv4.go)). For Azure and
   Google Cloud, the buffer is released when the read ends, but the token is
   copied into the `Authorization` header string, which is not zeroed
   ([`cloud_inventory_azure.go:52-56,202`](../internal/topology/cloud_inventory_azure.go),
   [`cloud_inventory_gcp.go:176`](../internal/topology/cloud_inventory_gcp.go)).
4. The value never appears in a URL. AWS sends it only as a signature; Azure
   and Google Cloud send it in the `Authorization` header
   ([`azure.go:202`](../internal/topology/cloud_inventory_azure.go),
   [`gcp.go:176`](../internal/topology/cloud_inventory_gcp.go)), never in the
   query string; the URL builders take no credential
   ([`azure.go:111-117`](../internal/topology/cloud_inventory_azure.go),
   [`gcp.go:100`](../internal/topology/cloud_inventory_gcp.go)).
5. Errors never include it. The resolver errors are replaced with fixed text
   such as `credential could not be resolved`
   ([`cloud_inventory_http.go:31-38`](../internal/topology/cloud_inventory_http.go)),
   and the log line carries only the tenant, provider and counts.

With an `env:` reference the secret lives in the environment of the
`probectl-control` process, which is as safe as that environment. A `vault:`
reference reads it from your Vault. The `aws:`, `azure:` and `gcp:`
secret-manager backends exist in code, but [Secrets integration](secrets.md)
says they have no real-backend proof and the beta does not support them.

What the database stores is the result, not the credential: a JSON document of
resource IDs, types, states, address ranges and links, plus the provider,
account, location and observation time
([`cloud_inventory.go:38-67`](../internal/topology/cloud_inventory.go),
[migration 0267](../migrations/0267_cloud_topology_inventory.sql)).
Account and subscription identifiers are stored in the clear.

### What leaves your network

Each refresh opens outbound HTTPS connections to the provider, plus the two
exceptions below. The control plane sends nothing to probectl, and no part of this
feature reports usage or checks for updates (guardrail G7-2). The code
contains no other destination for these calls.

| Provider | Hosts | What the request carries |
| --- | --- | --- |
| AWS | `sts.<region>.amazonaws.com`, `ec2.<region>.amazonaws.com` (`.amazonaws.com.cn` for `cn-` regions) | A form-encoded `POST` with the action name, API version and paging token; your account ID as an `owner-id` filter on `DescribeVpcs`, `DescribeSubnets` and `DescribeInternetGateways` only; the access key ID, the `X-Amz-Date` header, the request signature and, when the credential has one, the session token in `X-Amz-Security-Token`. |
| Azure | `management.azure.com` | Your subscription ID in the path, an `api-version`, a `$filter` for gateways, and the bearer token. |
| Google Cloud | `compute.googleapis.com` | Your project ID in the path, `maxResults`, `returnPartialSuccess=false` on regional lists, `pageToken` values, and the bearer token. |

Sources: [`crypto/aws_sigv4.go:47-53`](../internal/crypto/aws_sigv4.go),
[`cloud_inventory_aws.go:88-94,123,161-166`](../internal/topology/cloud_inventory_aws.go),
[`aws_sigv4.go:61-67`](../internal/crypto/aws_sigv4.go),
[`cloud_inventory_azure.go:25,111-117`](../internal/topology/cloud_inventory_azure.go),
[`cloud_inventory_gcp.go:94-100`](../internal/topology/cloud_inventory_gcp.go).

Each refresh opens connections to the provider only, plus two exceptions. If your reference is `vault:` or another
secret manager, the command also calls that backend, which you operate. If
`HTTPS_PROXY` is set in the process environment, the provider calls go through
that proxy ([`tls.go:186-190`](../internal/crypto/tls.go)).

The transport rules (guardrail [G7-10](guardrails.md#g7-10--open-data-and-threat-intelligence)
for outbound calls):

- The client comes from `internal/crypto`. It checks the provider's
  certificate with the system trust roots and requires TLS 1.2 or later
  ([`cloud_inventory_http.go:25-28`](../internal/topology/cloud_inventory_http.go),
  [`tls.go:40-52`](../internal/crypto/tls.go)). There is no setting that turns
  validation off.
- The command follows no redirect. A redirect response ends as a non-200
  status, and the run fails, so a bearer token cannot be forwarded to another
  host ([`cloud_inventory_http.go:25-28,47-54`](../internal/topology/cloud_inventory_http.go)).
- Responses are untrusted input. Each page may be at most 2 MiB, a list at
  most 32 pages, a snapshot at most 2048 resources and 4096 links, and a
  provider read at most 90 seconds ([`cloud_inventory.go:23-29`](../internal/topology/cloud_inventory.go)).
  Each HTTP request has a 20-second client timeout
  ([`cloud_inventory_http.go:26`](../internal/topology/cloud_inventory_http.go)),
  and the whole command has two minutes. An Azure continuation link must stay
  on the configured host, path and API version
  ([`cloud_inventory_azure.go:148-195`](../internal/topology/cloud_inventory_azure.go)).
  A Google Cloud page token is only a `pageToken` parameter on a fixed
  endpoint: it must be printable text of at most 2048 bytes and must not
  repeat ([`cloud_inventory_gcp.go:100,117-121`](../internal/topology/cloud_inventory_gcp.go)).

After the read, probectl sends nothing further. The result goes to your own
Postgres database. Reading it through the [MCP](glossary.md#mcp) (Model Context Protocol) tool is a separate path, covered
in [View the inventory](#view-the-inventory).

## What each provider reports

| Provider | Reads | Notes |
| --- | --- | --- |
| AWS | VPCs, subnets, internet, NAT and VPN gateways, VPC peering connections, in one account and region | The command first calls `GetCallerIdentity` and refuses to continue when the account differs from `--aws-account`. A peering shows as external when either endpoint is not among the VPCs read ([`cloud_inventory_aws.go:66-71`](../internal/topology/cloud_inventory_aws.go), [`cloud_inventory_aws_resources.go:170-181`](../internal/topology/cloud_inventory_aws_resources.go)). |
| Azure | VNets with their subnets and peerings, NAT gateways, virtual network gateways (VPN and ExpressRoute) | Every resource ID must belong to the configured subscription. Pagination must stay inside the configured list ([`cloud_inventory_azure.go:89-109,148-195`](../internal/topology/cloud_inventory_azure.go)). |
| Google Cloud | VPC networks, subnets, [HA](glossary.md#ha) and Classic VPN gateways, Cloud NAT configurations on routers, the default internet gateway when a route uses it, network peerings | The command refuses a response with a warning other than `NO_RESULTS_ON_PAGE`, a regional list marked unreachable, or a response whose `kind` is for a different collection. A peering to a network outside the project is external ([`cloud_inventory_gcp.go:108-110,126-128,182`](../internal/topology/cloud_inventory_gcp.go), [`cloud_inventory_gcp_resources.go:164-192`](../internal/topology/cloud_inventory_gcp_resources.go)). |

The AWS call for `DescribeVpnGateways` is not paginated; the other five are.
The unit tests check account verification, scoped pagination, continuation
pinning and project scoping:
`TestAWSCloudInventoryVerifiesAccountAndFollowsScopedPagination`,
`TestAzureCloudInventoryPinsContinuationAndResourceIdentity` and
`TestGCPCloudInventoryKeepsReadsAndPeeringsInTheSelectedProject`. They pass at
this commit (`go test ./internal/topology -run 'AWS|Azure|GCP|Cloud'`).

## Storage and retention

| Property | Value | Source |
| --- | --- | --- |
| Table | `cloud_topology_inventories`, keyed by tenant, provider, account and location | [migration 0267](../migrations/0267_cloud_topology_inventory.sql) |
| Isolation | The table has a tenant policy and a write fence in the database, and the application role may only read and write rows of the current tenant. | [migration 0267](../migrations/0267_cloud_topology_inventory.sql), [Tenant isolation](security/tenant-isolation.md) |
| What a source keeps | Only its newest complete snapshot. A refresh replaces the old one, and an older observation cannot overwrite a newer one. | [`cloud_topology.go:27-60`](../internal/store/cloud_topology.go) |
| Sources per tenant | At most 8. A ninth source is refused with a conflict. | [`cloud_topology.go:20,48`](../internal/store/cloud_topology.go) |
| Snapshot size | At most 1 MiB as written, 2 MiB in the table check. | [`cloud_topology.go:21,35`](../internal/store/cloud_topology.go), migration 0267 |
| Audit | Each refresh appends `cloud_topology.refresh` to the tenant audit stream, from the actor `deployment:cloud-inventory`, with provider, account, location and counts. | [`cloud_topology.go:74-76`](../cmd/probectl-control/cloud_topology.go) |
| Pruning | The tenant lifecycle engine deletes rows older than the derived-identity retention window, even when live topology collection is off (read from the code, no test covers it), and records a `lifecycle.retention_sweep` receipt under the store name `cloud_topology_inventories`. | [`tenantlife.go:1710-1722,1864-1895,1920-1958`](../internal/tenantlife/tenantlife.go) |
| Tenant deletion | Tenant deletion cascades to the rows, in the pooled table and in a siloed tenant's own table. | [migration 0267](../migrations/0267_cloud_topology_inventory.sql), [`planner.go:613-623`](../ee/silo/planner.go) |

The retention window defaults to 90 days from
`PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS`
([`config.go:1307`](../internal/config/config.go)). A tenant's
`derived_identity` policy overrides the deployment value, and a tighter
`flow_retention_days` shortens it. A value of 0 or below disables pruning, so
rows stay until the tenant is deleted
([`tenantlife.go:1710-1722`](../internal/tenantlife/tenantlife.go)). The key's
home is [Configuration](configuration.md#control-plane-probectl-control); see
[Data retention](data-retention.md) for the matrix.

Two clocks are in play. The **freshness window** is one hour: a read at time
*T* shows a snapshot only when its observation time is after *T* minus one
hour and not after *T* ([`cloud_topology.go:22,65-67`](../internal/store/cloud_topology.go)).
The **retention window** is the pruning above. After a failed refresh the last
complete snapshot stays in the table until retention removes it, but it stops
appearing on the graph once it is an hour old. The observation time is taken
before the provider reads begin ([`cloud_inventory_aws.go:154`](../internal/topology/cloud_inventory_aws.go)).
Schedule the command at an interval well under one hour if you want the layer
to stay visible.

## View the inventory

| Surface | How | Permission |
| --- | --- | --- |
| Web UI | On the Topology page open **History & filters** and select **Show cloud inventory**. Select a cloud node to see its source, full resource ID, prefixes and observation time. | `topology.read` |
| [API](glossary.md#api) | `GET /v1/topology?include_cloud=true`. Any value other than `true` or `false` returns a 400 error. | `topology.read` |
| CLI | `probectl topology show --query include_cloud=true` | `topology.read` |
| [MCP](glossary.md#mcp) | The `topology_cloud` tool returns the cloud part of the graph, with an optional `at` time. | `topology.read` and `ai.query`, plus the tenant's MCP egress consent |

Sources: [`TopologyPage.tsx:336-350`](../web/src/routes/TopologyPage.tsx),
[`messages.ts:223`](../web/src/i18n/messages.ts),
[`topologyapi.go:121-129`](../internal/control/topologyapi.go),
[`v1.go:168`](../internal/control/v1.go),
[`surfaces.go:635`](../internal/cli/surfaces.go),
[`mcp/cloud_topology.go:26-32`](../internal/ai/mcp/cloud_topology.go),
[`mcp_cloud_topology.go:22-48`](../internal/control/mcp_cloud_topology.go).
The `History & filters` label is asserted by
[`topology.test.tsx:140`](../web/src/test/topology.test.tsx).

The response carries `cloud_latest_only: true`, which names the policy "each
source shows only its latest complete snapshot"
([`topologyapi.go:128`](../internal/control/topologyapi.go)). Every node
records its source and observation time.

The MCP tool is the one place where inventory data can leave your network,
because the caller is an external AI client. It runs under the same egress
gate as every MCP tool: the tenant must have opted in, the result is
redacted, and the call is audited. The gate is described in
[MCP: External-AI egress](mcp.md#external-ai-egress-consent-redaction-audit).

## Relationship to the rest of Topology

- **Overlapping address ranges stay separate.** A cloud node's ID is a hash of
  provider, account, location and resource ID, so two VPCs with the same [CIDR](glossary.md#prefix)
  (Classless Inter-Domain Routing) block are two nodes
  ([`cloud_inventory.go:157-163`](../internal/topology/cloud_inventory.go)).
- **Peerings show what is known.** A peering whose far side is not in the
  stored inventory is marked external, which the provider normalizers decide
  ([`cloud_inventory_aws_resources.go:170-181`](../internal/topology/cloud_inventory_aws_resources.go),
  [`cloud_inventory_gcp_resources.go:179-192`](../internal/topology/cloud_inventory_gcp_resources.go)).
  In Google Cloud, a peering to another project stays a local reference.
- **What-if does not use cloud links.** The cloud relationships are added to
  the display only, and failure simulations keep using the observed
  dependency graph ([`cloud_inventory.go:151-152`](../internal/topology/cloud_inventory.go),
  [`openapi.json`](../internal/control/openapi.json), the `include_cloud`
  parameter). See [Topology](topology.md) for what-if and
  [Change intelligence](change-intel.md) for change events.

## Failure modes

| You see | Cause | Source |
| --- | --- | --- |
| `sync-cloud-topology requires an explicit tenant UUID` | `--tenant` missing, not a UUID, or extra arguments. | [`cloud_topology.go:37-39`](../cmd/probectl-control/cloud_topology.go) |
| `requires one source: --aws-account with --aws-region, --azure-subscription, or --gcp-project` | Zero, or more than one, source selected. | [`cloud_topology.go:45`](../cmd/probectl-control/cloud_topology.go) |
| `requires an active tenant` | The tenant is suspended, deleted or unknown. | [`cloud_topology.go:52`](../cmd/probectl-control/cloud_topology.go) |
| `credential could not be resolved` | The reference's backend is not configured, or the secret is missing. | [`cloud_inventory_http.go:37`](../internal/topology/cloud_inventory_http.go) |
| `AWS credential account does not match the configured source` | The credential belongs to another account. Nothing was read from EC2. | [`cloud_inventory_aws.go:69-71`](../internal/topology/cloud_inventory_aws.go) |
| `returned HTTP <status>` | The provider refused or the token expired. | [`cloud_inventory_http.go:54`](../internal/topology/cloud_inventory_http.go) |
| `exceeds the page budget`, `exceeded the resource budget` | The source is larger than the limits in [What leaves your network](#what-leaves-your-network). | provider files |
| `cloud topology source limit or newer observation prevents replacement` | The tenant already has 8 sources, or a newer snapshot is stored. | [`cloud_topology.go:57`](../internal/store/cloud_topology.go) |

In every case the previous snapshot for that source is untouched.

## Provider references

[AWS account identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) ·
[EC2 VPC inventory](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcs.html) ·
[Azure virtual networks](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/virtual-networks/list-all?view=rest-virtualnetwork-2025-05-01) ·
[Azure NAT gateways](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/nat-gateways/list-all?view=rest-virtualnetwork-2025-05-01) ·
[Azure virtual network gateways](https://learn.microsoft.com/en-us/rest/api/network-gateway/virtual-network-gateways?view=rest-network-gateway-2025-05-01) ·
[Google networks](https://docs.cloud.google.com/compute/docs/reference/rest/v1/networks/list) ·
[Google VPN gateways](https://docs.cloud.google.com/compute/docs/reference/rest/v1/vpnGateways/aggregatedList) ·
[Google routes](https://docs.cloud.google.com/compute/docs/reference/rest/v1/routes/list)
