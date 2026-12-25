# Ecosystem integrations: Grafana, Prometheus, CMDB and cloud metrics

> - **Kind:** How-to
> - **What it is:** The steps to connect probectl to four tools you may already run: [Grafana](glossary.md#grafana) (as a [Prometheus](glossary.md#prometheus) data source), Prometheus (scraping probectl, or pushing metrics into it), a ServiceNow or NetBox [CMDB](glossary.md#cmdb), and local exports of cloud metrics.
> - **Why it exists:** A metrics query interface can read anyone's data if it trusts the caller. These four connections each cross the [tenant](glossary.md#tenant) boundary in a different way, so each needs its own steps and its own list of what can fail.
> - **Use it when:** You point Grafana or Prometheus at probectl, push Prometheus metrics into it, link [incidents](glossary.md#incident) to configuration items in your CMDB, or load AWS, Azure or Google metric exports.
> - **Read before:** [Integrations overview](features/integrations.md), for the full map of what probectl connects to, and [Configuration](configuration.md#ecosystem-integrations), for the keys these steps name.
> - **Read after:** [Tenant isolation](isolation.md), for the storage rules that sit underneath the checks on this page.

Every step below uses the same example: the [tenant](glossary.md#tenant) is the
seeded tenant `00000000-0000-0000-0000-000000000001`, and the [control plane](glossary.md#control-plane) is
`probectl.example.com`.

## Terms on this page

The metrics terms [Prometheus](glossary.md#prometheus),
[Grafana](glossary.md#grafana), [federation](glossary.md#federation),
[remote-write](glossary.md#remote-write) and [TSDB](glossary.md#tsdb)
(time-series database) are defined in the glossary. These terms are used here too:

- **`promtool`**: Prometheus's own command-line tool, which can query a Prometheus-compatible [API](glossary.md#api).
- **Snappy and protobuf**: a fast compression format and a compact binary encoding; together they are the remote-write body.
- **JSONL** (JSON Lines): a file with one JSON object per line.
- **ServiceNow** and **NetBox**: two systems that keep an inventory of assets (a [CMDB](glossary.md#cmdb)).
- **[TTL](glossary.md#ttl)** (time to live): how long a cached answer counts as fresh.

## How the four connections fit

```mermaid
flowchart LR
  G[Grafana] -- "Prometheus data source API" --> P[probectl control plane]
  Prom[Prometheus] -- "scrape /v1/prometheus/federate" --> P
  Ext[vmagent, Alloy or Prometheus] -- "remote-write /v1/prometheus/write" --> P
  Cloud[probectl-cloud-metrics] -- "remote-write" --> P
  P -- "read-only lookups over TLS" --> SN[ServiceNow or NetBox]
```

| Connection | Direction | What carries it | Permission the caller needs | Keys |
| --- | --- | --- | --- | --- |
| Grafana data source | Grafana reads from probectl | `/v1/grafana/api/v1/*` | `metrics.read`, and `flow.read` for traffic | none: [Configuration](configuration.md#ecosystem-integrations) |
| Prometheus federation | Prometheus scrapes probectl | `GET /v1/prometheus/federate` | `metrics.read` | none |
| Prometheus remote-write | A sender pushes into probectl | `POST /v1/prometheus/write` | `metrics.write` | none |
| Cloud metric import | A local file is pushed into probectl | the `probectl-cloud-metrics` command, then remote-write | `metrics.write` | [Configuration](configuration.md#cloud-metric-import) |
| CMDB correlation | probectl reads from your CMDB | `/v1/cmdb/lookup`, `/v1/incidents/{id}/cis`, `/v1/agents/{id}/ci` | `cmdb.read`, `incident.read` or `agent.read` (per route) | [Configuration](configuration.md#ecosystem-integrations) |

The three metric surfaces are the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) handlers in
[`internal/control/prometheus.go`](../internal/control/prometheus.go), with the
parser and renderers in [`internal/promapi`](../internal/promapi/doc.go). The
route table that attaches each permission is
[`internal/control/v1.go`](../internal/control/v1.go) lines 142 to 154,
167, 206 and 207. The migration that created `metrics.write` and `cmdb.read` is
[`0022_metrics_cmdb_permissions.sql`](../migrations/0022_metrics_cmdb_permissions.sql).
`metrics.read` already existed (migration `0015`, per the comment in that file).
None of these connections needs a commercial license: the license table in
[Editions and licensing](editions.md#tiers-and-the-featuretier-table) gates
other features.

## How probectl keeps each caller inside its tenant

A query language is powerful enough to ask for anyone's data. probectl closes
that hole before it evaluates anything. The control plane checks the
[tenant](glossary.md#tenant) first and the permission second, as
[Tenant isolation](isolation.md) and the [guardrails](guardrails.md) require.
Four rules apply to the metric surfaces:

1. **Only plain series selectors parse.** A selector is a metric name plus label
   filters, such as `probectl_probe_loss_ratio{agent="a1"}`. Functions,
   operators, offsets and subqueries return a `400 bad_data` error, because a
   query probectl cannot fully parse is a query it cannot scope to a tenant
   ([`selector.go`](../internal/promapi/selector.go), `ParseSelector`).
2. **The tenant is forced, not trusted.** `ForceTenant` deletes every
   `tenant_id` matcher the caller wrote and adds one `tenant_id="<caller's
   tenant>"` equality
   ([`selector.go`](../internal/promapi/selector.go), `ForceTenant`). The
   caller's tenant comes from the credential, never from the query.
3. **Only the rebuilt selector goes upstream.** When the control plane runs with
   `PROBECTL_TSDB_MODE=prometheus`, it forwards the selector it rebuilt from the
   parsed form, never the caller's text. It then drops any returned series whose
   `tenant_id` differs from the caller's
   ([`upstream.go`](../internal/promapi/upstream.go),
   `tenantFilteredSeries` in `prometheus.go`).
4. **Remote-write payloads are untrusted.** The decoder overwrites every
   series' `tenant_id` with the caller's tenant and enforces size caps (see
   [Push metrics in](#push-metrics-in-with-remote-write)).

Each route then checks one permission. Only `GET /v1/cmdb/lookup` needs
`cmdb.read`. The incident and agent CMDB routes need the permission to read
that incident or agent
([`v1.go`](../internal/control/v1.go) lines 167, 206 and 207). The Grafana and
federation routes need `metrics.read`, and remote-write needs `metrics.write`.

## Connect Grafana

probectl does not bundle, require or pin Grafana. `/v1/grafana` is probectl's
own Prometheus-compatible wire [API](glossary.md#api) (application programming interface), so an operator who already runs Grafana adds
it as a Prometheus data source with no plugin. The
[dependency policy](dependency-policy.md) states the boundary.

1. In probectl, open **Admin → Identity & access → API tokens** and choose
   **Create a token**, for **Grafana**. The token can read measurements and
   traffic, and nothing else. Making one needs the `security.keys` permission.
2. The next page shows the token once. Check **Address of this server** there:
   it must be the address that Grafana reaches, which is not `localhost` when
   Grafana runs in a container or on another computer.
3. Follow the steps on that page. In Grafana, open Connections, Data sources,
   Add new data source, and choose Prometheus. Paste the Prometheus server URL,
   `https://probectl.example.com/v1/grafana`. Under HTTP headers, add the header
   `Authorization` with the value `Bearer <token>`, then choose Save & test.
   Nothing has to be restarted. (The names are those of Grafana 11.) If you keep
   Grafana's settings in files, **Set it up with a file instead** has the same
   data source for `provisioning/datasources/probectl.yaml`.
4. Choose **Save the dashboard** on the same page, and import the file in Grafana
   under Dashboards, New, Import. The same file is in the repository as
   [`probectl-network.json`](../deploy/grafana/dashboards/probectl-network.json).
   It charts traffic by service and by site, the largest senders, receivers and
   networks, your tests, interfaces and agents.
5. If a private [CA](glossary.md#ca) (certificate authority) issued the control plane's certificate,
   choose Add self-signed certificate under the data source's [TLS](glossary.md#tls) (Transport Layer Security)
   settings, and paste the certificate of that CA. Do not turn certificate
   checking off.

A script can make the token too: `POST /v1/api-tokens` with the scopes
`metrics.read`, `flow.read`, `test.read` and `agent.read`, or `probectl api-tokens
create` (see [Mint a token](mcp.md#mint-a-token)).

The control plane answers `status/buildinfo` and the constant query `1+1`
itself; the code comment says Grafana's data source health check sends that
query ([`prometheus.go`](../internal/control/prometheus.go) lines 143 to 147).
You should see Grafana report that the data source works. If it reports an
error, see [What fails and what you see](#what-fails-and-what-you-see).

The same settings, as provisioning-as-code, are in
[`deploy/grafana/provisioning/datasources/probectl.yml`](../deploy/grafana/provisioning/datasources/probectl.yml).
Under a local evaluation build with `PROBECTL_AUTH_MODE=dev`, requests carry the
default tenant and need no credential; see that file's comments and
[Configuration](configuration.md) for the key.

The data source API under `/v1/grafana/api/v1/`:

| Endpoint | Methods | Behaviour |
| --- | --- | --- |
| `query` | GET, POST | Instant query: the latest sample of each match within a 5-minute lookback |
| `query_range` | GET, POST | Samples between `start` and `end`; a window over 31 days returns `400` |
| `series` | GET, POST | Series that match `match[]` selectors |
| `labels` | GET, POST | Label names in your tenant |
| `label/{name}/values` | GET | Values of one label in your tenant |
| `status/buildinfo` | GET | Version information for Grafana's health probe |
| `metadata` | GET | Always an empty object |

([`v1.go`](../internal/control/v1.go) lines 142 to 152; the 5-minute lookback is
`DefaultLookback` in [`eval.go`](../internal/promapi/eval.go); the 31-day cap is
in `handlePromQueryRange`.)

With the in-memory TSDB (time-series database; the lightweight default),
`query_range` returns the **raw stored samples** in the window, with no step
interpolation, so use Grafana transformations for client-side math. With
`PROBECTL_TSDB_MODE=prometheus`, the control plane forwards the rebuilt selector
and the `step` (default `15s`) to the backing Prometheus or VictoriaMetrics, and
that server's step rules apply. Both modes read the `probectl_*` series that the
pipelines write.

### Names in Grafana

A series carries the ids of its test and its agent. An answer to `query` and
`query_range` adds what you call them, as the labels `test` and `agent`, so a legend can
say `{{test}} from {{agent}}`. A query can ask by name too:
`probectl_probe_success{test="Shop",agent="hq"}`. Names need `test.read` and
`agent.read`; without them, the ids are all there is
([`prometheus_names.go`](../internal/control/prometheus_names.go)).

A dashboard asks for all its panels at once. When that is more than your tenant may ask
at one time, a panel waits its turn for up to 20 seconds
([Fairness](fairness.md#query-guards)).

### Traffic in Grafana

`probectl_flow_bits_per_second` is the traffic that your routers and hosts report,
in bits a second. No such series is stored: the control plane works it out from the
flow records when Grafana asks, so a chart in Grafana and the Flow page show the
same numbers. It needs `flow.read` as well as `metrics.read`. A token
without it is refused with `403`, and the metric is not offered to it.

The label `by` says what to split the traffic by. Every line has a `name` to show in
the legend and a `key`, the value itself:

```text
probectl_flow_bits_per_second{by="site"}
probectl_flow_bits_per_second{by="port",exporter="198.51.100.1"}
```

| Label | Values |
| --- | --- |
| `by` | `src` (the default), `dst`, `pair`, `src_asn`, `dst_asn`, `as_name`, `src_country`, `dst_country`, `port`, `protocol`, `exporter`, `site` |
| `src`, `dst`, `src_asn`, `dst_asn`, `as_name`, `src_country`, `dst_country`, `port`, `protocol`, `exporter`, `site` | narrow the traffic to one value each; only `=` works here |

A chart over time shows the six largest over its whole range. Each point is the average
of a step, and of a minute at least. An instant query lists the ten largest of the last five
minutes. The series is not part of the federation route below: a scrape cannot say
what to split by ([`prometheus_flows.go`](../internal/control/prometheus_flows.go)).

## Let Prometheus scrape probectl

`GET /v1/prometheus/federate?match[]=<selector>` returns the latest sample of
every matching series in the Prometheus text exposition format: one
`name{labels} value` line per series. Add it to a scrape config:

```yaml
scrape_configs:
  - job_name: probectl
    honor_labels: true
    metrics_path: /v1/prometheus/federate
    params:
      "match[]": ["{__name__=~\"probectl_.*\"}"]
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/probectl-token # an API token with metrics.read
    # tls_config: { ca_file: /etc/prometheus/probectl-ca.crt } # for a private CA
    static_configs: [{ targets: ["probectl.example.com"] }]
```

The scrape sees only the token's tenant. A `tenant_id` matcher in `match[]` is
replaced with the caller's own. A series that satisfies several `match[]`
selectors appears once; the code comment says a scraper would drop or reject a
repeated line *(unverified: Prometheus behaviour)*
([`handlePromFederate`](../internal/control/prometheus.go)). A request with no
`match[]` selects everything in the caller's tenant.

**Series cap (in-memory TSDB only).** Cardinality is the number of distinct
series: every unique label combination adds one. With the in-memory TSDB, a
scrape that matches more than 5000 series (`DefaultMaxSeries` in
[`eval.go`](../internal/promapi/eval.go)) fails closed with a `422` error that
reads "query matches more than 5000 series (cardinality cap); narrow the
selector". The control plane rejects an over-broad selector and never truncates
it. Narrow `match[]` until the error stops. With `PROBECTL_TSDB_MODE=prometheus`
the control plane adds no such cap: it forwards the selector upstream
([`prometheus.go`](../internal/control/prometheus.go) lines 449 to 462), so the
backing server's own limits apply.

To check the same endpoint from the command line, use `probectl metric
federate`. Its usage line, from `probectl metric federate -h`, is:

```text
usage: GET /v1/prometheus/federate [--query k=v] [--body JSON | --body-file <0600-file|->]
```

Repeat `--query` to send several selectors: a test passes
`--query 'match[]={__name__=~"probectl_.*"}' --query 'match[]=up'` and the server
receives both
([`metric_federate_test.go`](../internal/cli/metric_federate_test.go) lines 32 to 41).
The command needs a live control plane, so this page shows no output for it.

## Push metrics in with remote-write

`POST /v1/prometheus/write` accepts the standard Prometheus remote-write
version 1 body: a protobuf `WriteRequest` compressed with snappy. An existing
Prometheus, vmagent or Grafana Alloy can push into probectl:

```yaml
remote_write:
  - url: https://probectl.example.com/v1/prometheus/write
    # credentials for a principal holding metrics.write
```

Inside, the handler works in this order
([`handlePromWrite`](../internal/control/prometheus.go)):

1. It reads at most 8 MiB of compressed body, else `413`.
2. It charges the byte count to the tenant's fairness budget, else `429` with
   `Retry-After: 1`.
3. It decodes the body and applies the limits below, else `400`.
4. It charges the number of decoded entries to the fairness budget, else `429`.
   The decoder makes one entry per sample, so this is the sample count, not the
   series count ([`remotewrite.go`](../internal/promapi/remotewrite.go) lines 101 to 108).
5. It writes the entries to the TSDB with `tenant_id` forced to the caller's
   tenant and answers `204`. If the write fails it answers `500` "tsdb write
   failed" and logs the error.

| Limit | Value |
| --- | --- |
| Decoded size | 64 MiB |
| Series per request | 20000 |
| Samples per request | 100000 |
| Labels per series | 64 |
| Bytes per label name or value | 2048 |

([`remotewrite.go`](../internal/promapi/remotewrite.go).) A series without a
`__name__` label is rejected. Samples keep the sender's metric names, so the
`probectl_.*` selector in the scrape example does not match a metric you pushed
under another name. Pushed series are then queryable through the routes above.
The fairness budgets are described in [Fairness](fairness.md).

## Cloud metric import

`probectl-cloud-metrics` reads newline-delimited JSON that you exported from
your own cloud pipeline and posts it to `/v1/prometheus/write` on your
control plane. It never calls an AWS, Azure or Google API. The credential
decides the tenant. The importer sends `--tenant` (or `PROBECTL_TENANT`) as the
`X-Probectl-Tenant` header, but with a bearer token that header is only an
assertion: if it differs from the token's tenant, the control plane rejects the
request as an invalid token (`401`)
([`auth.go`](../internal/control/auth.go) lines 506 to 508). Set the header to
the token's own tenant. A `tenant_id` field inside the file is ignored, and the
control plane forces the tenant again when it decodes the write
([`cmd/probectl-cloud-metrics/main.go`](../cmd/probectl-cloud-metrics/main.go),
[`cloudmetrics.go`](../internal/cloudmetrics/cloudmetrics.go)).

Check a file first with `-dry-run`, which parses and validates without posting.
This is the real output at this commit, for the one CloudWatch Metric Streams
row below. `cw.jsonl` holds exactly this line:

```json
{"namespace":"AWS/EC2","metric_name":"CPUUtilization","timestamp":1765000000000,"value":{"max":42,"min":10,"sum":120,"count":6},"unit":"Percent","region":"us-east-1","dimensions":{"InstanceId":"i-0example"}}
```

```bash
export PROBECTL_TENANT=00000000-0000-0000-0000-000000000001
export PROBECTL_API_URL=https://probectl.example.com

probectl-cloud-metrics -provider aws_cloudwatch_export -file cw.jsonl -dry-run
# validated 1 cloud metric samples for tenant 00000000-0000-0000-0000-000000000001
```

An unknown provider stops with
`probectl-cloud-metrics: cloudmetrics: unknown provider "bogus"` and exit
status 1. Drop `-dry-run` and set `PROBECTL_API_TOKEN` to import. The importer
refuses `-token` flags so the bearer does not appear in process arguments. It
prints `imported N cloud metric samples for tenant <id>` when every batch posts.
The API URL must be HTTPS; plain `http` is allowed only for a loopback host.
The importer uses the hardened HTTP client with system trust roots by default.
For a control plane behind a private CA, set `PROBECTL_CA_FILE` to its PEM CA
bundle or pass `-ca-file`; certificate verification remains enabled
([`main.go`](../cmd/probectl-cloud-metrics/main.go)). It posts
batches one after another (`PROBECTL_CLOUD_METRICS_BATCH_SIZE`), so a failure
midway leaves the earlier batches acknowledged. The error reports how many
samples received a successful response; the failed batch may still have been
accepted before the connection failed. Inspect the target before replaying a
partial import. There is no automatic resume cursor.
The flags and their environment variables are in
[Configuration](configuration.md#cloud-metric-import).

The provider values are `aws_cloudwatch_export`, `azure_monitor_export` and
`gcp_cloud_monitoring_export`. Each row becomes a series named
`probectl_cloud_<aws|azure|gcp>_<metric>` with labels such as `cloud_provider`,
`source_metric` and `cloud_namespace`.

For `aws_cloudwatch_export` the importer accepts the native CloudWatch Metric
Streams shape that Kinesis Firehose delivers: a numeric epoch-millisecond
`timestamp` and a statistic-set `value` of `{"max","min","sum","count"}`. It also
accepts the hand-shaped form: a quoted RFC 3339 or numeric-string `timestamp`
and a scalar `value`. A statistic set becomes one sample. The importer uses
`sum / count` as the average when `count` is not zero, then falls back to
`sum`, `maximum`, `minimum` and `count`. The statistic it used is in the
`aggregation` label of the series
([`parseAWSValue`](../internal/cloudmetrics/cloudmetrics.go)).

The Azure Monitor and Google Cloud Monitoring row shapes are defined by
`decodeAzure` and `decodeGCP` in
[`cloudmetrics.go`](../internal/cloudmetrics/cloudmetrics.go) and exercised in
[`cloudmetrics_test.go`](../internal/cloudmetrics/cloudmetrics_test.go).

## Link incidents to your CMDB

A [CMDB](glossary.md#cmdb) is your asset inventory. A CI (configuration item) is
one tracked asset in it. probectl reads your CMDB and never writes to it
([`cmdb.go`](../internal/cmdb/cmdb.go)). Set the provider with environment
variables. These are the two minimal sets; every key, default and the
ServiceNow tenant-binding rule is in [Configuration](configuration.md#ecosystem-integrations):

```bash
export PROBECTL_CMDB_PROVIDER=servicenow
export PROBECTL_CMDB_URL=https://acme.service-now.com
export PROBECTL_CMDB_SECRET='integration-user:example-password'   # env only
```

```bash
export PROBECTL_CMDB_PROVIDER=netbox
export PROBECTL_CMDB_URL=https://netbox.example.com
export PROBECTL_CMDB_SECRET="$NETBOX_READ_TOKEN"                  # env only
export PROBECTL_CMDB_NETBOX_TENANT_MAP='{"<probectl tenant UUID>":"<NetBox tenant id>"}'
```

If your CMDB uses a private CA, set `PROBECTL_CMDB_CA_FILE` to a PEM (text-encoded certificate) bundle.
probectl then trusts only that bundle for CMDB lookups, and it refuses to start
when the file is unreadable
([`config/cmdb.go`](../internal/config/cmdb.go), `validateCMDBCAFile`).

**NetBox ownership.** Each NetBox request carries the `tenant_id` filter for the
calling tenant's mapped NetBox tenant, and the lookup refuses a result unless the
returned [IP](glossary.md#ip) (Internet Protocol) address, device or virtual machine attests that exact tenant
([`netbox.go`](../internal/cmdb/netbox.go) lines 89, 164 and 217 for the filter, and 124-131, 192-195 and 243-246 for the check). A
hostname or private IP address that matches is not proof of ownership. A result with no tenant, a different tenant or duplicate ownership fields is
refused, and a tenant with
no map entry gets no NetBox data
([`netbox_tenancy.go`](../internal/cmdb/netbox_tenancy.go) lines 86-95). The
cache key holds both the probectl tenant and the NetBox tenant
([`netbox_tenancy.go`](../internal/cmdb/netbox_tenancy.go) lines 97-104). An outage may
serve that tenant's stale entry, but a binding error, a limit refusal or an
incomplete result deletes the entry and rejects any older response still in
flight ([`cmdb.go`](../internal/cmdb/cmdb.go) lines 138-186).

What each provider does on a lookup:

- **ServiceNow** calls the Table API with an encoded query that matches the key
  as an IP address, a fully qualified domain name or a name:
  `ip_address=<k>^ORfqdn=<k>^ORname=<k>`, ordered by `sys_id`
  ([`servicenow.go`](../internal/cmdb/servicenow.go) line 82).
- **NetBox** calls `/api/ipam/ip-addresses/`, `/api/dcim/devices/` and
  `/api/virtualization/virtual-machines/`
  ([`netbox.go`](../internal/cmdb/netbox.go) lines 116, 183 and 234).
- Both read the whole result in pages of 100. If the complete answer would exceed
  the lookup limits, the lookup is refused and not returned partially
  ([`netbox_pages.go`](../internal/cmdb/netbox_pages.go),
  [`lookup_budget.go`](../internal/cmdb/lookup_budget.go)).

Three routes use the CMDB:

| Route | What it returns |
| --- | --- |
| `GET /v1/cmdb/lookup?key=<ip or hostname>` | The CIs for one key |
| `GET /v1/incidents/{id}/cis` | CIs matched to the incident's target and its signals' targets |
| `GET /v1/agents/{id}/ci` | CIs matched to the agent's hostname and name |

The CMDB is one system for the whole deployment, so `GET /v1/cmdb/lookup`
answers only for keys your tenant already owns: an agent hostname or name, an
incident or signal target, or a device target it collects
([`cmdbkeys.go`](../internal/store/cmdbkeys.go), `TenantOwns`). Any other key,
including a key that exists in the CMDB, returns `404` with "no configuration
item for that key in this tenant", so the answer never confirms that the item
exists elsewhere. Owning the key is necessary but not sufficient: when tenants
reuse private IP addresses or hostnames, the key alone cannot prove which CI is
theirs ([`cmdbkeys.go`](../internal/store/cmdbkeys.go) comment). The other
controls are the ServiceNow credential-to-tenant binding
(`PROBECTL_CMDB_SERVICENOW_TENANT_ID`) and the NetBox tenant map
(`PROBECTL_CMDB_NETBOX_TENANT_MAP`); their rules and defaults are in
[Configuration](configuration.md#ecosystem-integrations). Set them before you
serve more than one tenant. The lookup canonicalizes the key first: it lowercases it and
strips a scheme and port, and it drops [CIDR](glossary.md#prefix) (classless inter-domain routing) prefixes and free text before any
query leaves probectl ([`CanonicalKey`](../internal/cmdb/cmdb.go)). From the
command line, `probectl cmdb lookup --query key=192.0.2.10` calls the route
*(command not run here: it needs a live control plane)*.

**Cache and outages.** Results, including misses, are cached for
`PROBECTL_CMDB_CACHE_TTL`. When the CMDB is unreachable and a cached entry
exists, probectl serves that entry even if it has expired. When no entry exists,
`/v1/cmdb/lookup` answers `503` "CMDB lookup failed (provider unreachable)". The
incident and agent routes skip the key and return no match for it. A tenant
binding failure, a limit refusal or an incomplete result removes the cached entry
instead of serving it ([`Lookup`](../internal/cmdb/cmdb.go)). The control
plane calls the CMDB only from the three routes above and from the NetBox tag
paths: the preview ([`tag_import.go`](../internal/control/tag_import.go)), the
native [MCP](glossary.md#mcp) tool ([`mcp_tag_netbox.go`](../internal/control/mcp_tag_netbox.go)
line 21) and the recheck when a tag import is applied
([`tag_import_apply.go`](../internal/control/tag_import_apply.go) line 82). These
are described in [Tenant tags](tenant-tags.md). A CMDB outage does not touch
telemetry ingest.

## What fails and what you see

| You see | Cause | Fix |
| --- | --- | --- |
| `503` "metrics store not configured", or "metrics queries need the in-memory TSDB or PROBECTL_TSDB_MODE=prometheus with PROBECTL_TSDB_URL" | No TSDB is attached, or no upstream is configured | Configure the TSDB; see [Configuration](configuration.md) |
| `502` `upstream` | `PROBECTL_TSDB_MODE=prometheus` and the upstream is unreachable, fails, or returns a body the control plane cannot decode | Check the upstream server and `PROBECTL_TSDB_URL` |
| `400 bad_data` with a selector error | The query holds a function, operator or offset | Send a plain selector; do the math in Grafana |
| `403` "traffic needs the flow.read permission" | The token may read measurements but not traffic | Make a token for Grafana in the console, or add the scope `flow.read` |
| `422` "query matches more than 5000 series" | In-memory TSDB only: a scrape or query matched too many series | Narrow the selector |
| `400` "query range exceeds the 31-day maximum" | `query_range` spans over 31 days | Narrow `start` and `end` |
| `401` or `403` | The token is missing, expired, or lacks the route's permission; or the `X-Probectl-Tenant` header names a tenant other than the token's | Mint a token whose scope includes the permission |
| `413` on remote-write | The compressed body is over 8 MiB | Lower the sender's batch size |
| `429` with `Retry-After` on remote-write | The tenant's fairness budget is spent | Let the sender back off; see [Fairness](fairness.md) |
| `500` "tsdb write failed" on remote-write | The TSDB write failed (the control plane logs the error) | Check the TSDB and the control plane log |
| `400` "key must be an IP address or hostname" | The CMDB lookup key is not an IP address or a plausible hostname | Send an address or hostname |
| `503` "CMDB complete lookup exceeded deployment capacity", or "CMDB source returned an incomplete result" | The complete answer is over the lookup limits, or the source gave inconsistent pages | Narrow the source data or raise the limits in [Configuration](configuration.md#ecosystem-integrations) |
| `503` "no CMDB provider configured" | `PROBECTL_CMDB_PROVIDER` is empty | Set the provider keys above |
| `404` from `/v1/cmdb/lookup` | The tenant does not own that key | Look up a key that appears on your own agents, devices or incidents |
| `unknown provider` from `probectl-cloud-metrics` | `-provider` is not one of the three values | Use `aws_cloudwatch_export`, `azure_monitor_export` or `gcp_cloud_monitoring_export` |

## How this is proven

The unit and handler tests are in `internal/promapi`, `internal/cmdb`,
`internal/cloudmetrics`, `internal/control` and `cmd/probectl-cloud-metrics`.
They cover the selector grammar, tenant forcing, the series cap, federation
output, remote-write limits, the Grafana request sequence against a seeded
store, the CMDB clients against `httptest` doubles and the cloud importer
through the same decoder that `/v1/prometheus/write` uses.

The real-stack proof is
[`TestShippedFederationDatasourceAndCMDBServeOnlyTheirTenant`](../internal/promapi/shipped_ecosystem_integration_test.go)
(an `integration`-tagged test that `make test-integration` runs). It starts the
shipped control plane and agents for two tenants, and starts the other side of
each connection as stock software: one Prometheus per tenant that scrapes the
federation route over TLS with that tenant's token, `promtool` against
`/v1/grafana`, and a NetBox behind a private CA. Each tenant sees only its own
series and records, even when it names the other tenant. The same test starts a
stock Grafana as a separate test container, provisions one data source per
tenant and queries through Grafana's `/api/ds/query`. The
[dependency policy](dependency-policy.md#test-counterparties) allows that
container in tests only. By default that leg runs the digest-pinned image in
[`test/grafana/compose.yml`](../test/grafana/compose.yml); `PROBECTL_TEST_GRAFANA_IMAGE` selects another image for
that leg (declared in
[`ecosystem_counterparties_integration_test.go`](../internal/promapi/ecosystem_counterparties_integration_test.go)).

## Where the other integrations are

[SIEM](glossary.md#siem) (security information and event management) export, on-call and [ITSM](glossary.md#itsm) (IT service management) connectors, the [Terraform](glossary.md#terraform) provider and GitOps,
secret references, [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol), [MCP](glossary.md#mcp) (Model Context Protocol) and single sign-on are not covered on this page.
[Integrations overview](features/integrations.md) maps each to its page.
