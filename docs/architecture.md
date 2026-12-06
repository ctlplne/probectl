# Architecture

> - **Kind:** Concept
> - **What it is:** The map of how probectl is built: the [sensors](glossary.md#sensor) that measure, the [message bus](glossary.md#message-bus) that carries results, the [control plane](glossary.md#control-plane) that stores and serves them, the stores, the [tenant](glossary.md#tenant) boundary, the AI layer and the [provider plane](glossary.md#provider-plane), followed through one measurement from the program that measures it to the screen.
> - **Why it exists:** probectl is several programs and four kinds of storage that must keep each customer's data apart. You cannot install it, debug it or extend it safely until you know which part does what and where the tenant boundary is enforced.
> - **Use it when:** You are about to install probectl, add a feature or a sensor, review its isolation design, or work out why a fresh install shows no data.
> - **Read before:** [Glossary](glossary.md), for any term you do not know.
> - **Read after:** [Getting started](getting-started.md), to watch the loop run on one machine, and [Deploying agents](deploying-agents.md), to choose and place sensors.

## The one idea

probectl is built around one rule. A tenant, one customer or organization whose data the deployment keeps apart from every other customer's, is the outermost boundary in the system. The database, the bus and the metric store enforce that boundary themselves, underneath the application code. A handler that forgets a check then cannot leak one tenant's data to another, because the storage layer refuses to return it.

Everything below is arranged to keep that rule true. Hold on to it and the rest follows.

## The parts

```mermaid
flowchart TB
    Provider["Provider plane (MSP operators)<br/>separate privilege domain, no implicit tenant data access"]
    subgraph CP["Control plane (Go)"]
        Edge["REST /v1 · gRPC for sensors (mTLS) · MCP · webhooks and OTLP<br/>sign-in, RBAC, ABAC, audit"]
        Subsys["consumers and subsystems: pipeline · alerting · incidents · topology · AI"]
    end
    Sensors["Sensors (Go binaries, bound to one tenant)<br/>synthetic · flow · device · eBPF · endpoint"]
    Analyzer["BGP analyzer (Python, one per tenant)"]
    Bus["Message bus<br/>memory · nats · kafka"]
    Stores["Postgres · ClickHouse · Prometheus or VictoriaMetrics · object store"]
    Feeds["Public feeds (read-only, cached)<br/>route collectors · RPKI · geo · threat intel"]

    Provider --> CP
    Sensors -->|gRPC over mTLS| Edge
    Sensors -->|publish directly| Bus
    Edge -->|results, keyed by tenant| Bus
    Analyzer -->|probectl.bgp.events| Bus
    Bus --> Subsys
    Subsys --> Stores
    Feeds -.-> Analyzer
    Feeds -.-> Subsys
```

Each part has one job. In the diagram, REST /v1 is the [HTTP](glossary.md#http) [API](glossary.md#api) that the UI, the CLI and integrations call, and [gRPC](glossary.md#grpc) is the remote-procedure-call framework that sensors use to stream results ([`agent.proto`](../proto/probectl/agent/v1/agent.proto)).

| Part | Job | Code |
| --- | --- | --- |
| Sensors | Measure the network and ship results. The code calls them agents. | `cmd/probectl-*`, [`internal/agent`](../internal/agent/doc.go) |
| Message bus | Carry records from whoever produces them to whoever stores them. | [`internal/bus`](../internal/bus/bus.go) |
| Control plane | Receive, verify, store, correlate and serve. It measures nothing itself. | `cmd/probectl-control`, [`internal/control`](../internal/control/server.go) |
| Stores | Hold state and history. | [`internal/store`](../internal/store/doc.go) |
| AI layer | Answer questions and propose root causes over the same stores. | [`internal/ai`](../internal/ai/doc.go), [`internal/ai/mcp`](../internal/ai/mcp/doc.go) |
| Provider plane | Let an [MSP](glossary.md#msp) run many tenants without reading their data. | `ee/provider` |

The control plane keeps no state of its own in its request path. Durable state lives in the stores, and background loops that must run once at a time take a database lease ([`cmd/probectl-control/builders.go:1386`](../cmd/probectl-control/builders.go)). The package map is in [Repository layout](repository-layout.md). Package lists are not repeated here.

The five kinds of measurement, called [telemetry planes](glossary.md#telemetry-plane), are described in [Telemetry planes](features/telemetry-planes.md). This page covers what they share.

### Producers and consumers: why no sensors means no data

The sensors are the producers. The control plane is the consumer. It does not probe, sniff or poll the networks you monitor. It starts path discovery itself when an operator asks for it ([Path discovery](path-discovery.md), [`v1.go:56`](../internal/control/v1.go)). Public routing data arrives through a separate sidecar process, `probectl-control bgp-analyzer`, which runs one analyzer per tenant and publishes to the bus like a sensor ([`builders.go:792`](../cmd/probectl-control/builders.go), [`bgp_analyzer.go:38-41`](../cmd/probectl-control/bgp_analyzer.go)). A new control plane with no sensors attached therefore starts, passes its health checks, serves the UI and shows no network data. That is by design. When a fresh install shows nothing, ask what is producing.

Public feeds (route collectors, geo data, threat intelligence) are context for what sensors observe. They are not measurements of your network, so they do not change this rule.

Sensors reach the control plane in three ways. The code decides which, not a setting:

| Sensor | Observes | Path to the stores |
| --- | --- | --- |
| `probectl-agent` | active probes and traceroutes it runs | gRPC `StreamResults` to the control plane, which publishes `probectl.network.results` |
| `probectl-flow-agent` | [NetFlow](glossary.md#netflow), IPFIX and sFlow datagrams | publishes `probectl.flow.events` and `probectl.flow.ingest-quality` to the bus ([`bus.go:55`](../internal/bus/bus.go), [`internal/flow/emit.go`](../internal/flow/emit.go)) |
| `probectl-device-agent` | [SNMP](glossary.md#snmp) and [gNMI](glossary.md#gnmi) metrics, optional neighbor discovery | publishes `probectl.device.metrics`, `probectl.device.neighbors` and further device topics such as counters and trap events ([`bus.go:67-81`](../internal/bus/bus.go), [`internal/device/emit.go`](../internal/device/emit.go)) |
| `probectl-ebpf-agent` | host flows and the service map, using [eBPF](glossary.md#ebpf) | publishes `probectl.ebpf.flows` ([`internal/ebpf/emit.go`](../internal/ebpf/emit.go)) |
| `probectl-endpoint` | last-mile experience on a user device | enrolled: gRPC `StreamResults` with the endpoint capability. Not enrolled: publishes `probectl.endpoint.results` ([`main.go:119-124`](../cmd/probectl-endpoint/main.go)) |
| `probectl-cloud-metrics` | exported cloud metrics | [HTTP](glossary.md#http) POST to `/v1/prometheus/write` ([`main.go:115`](../cmd/probectl-cloud-metrics/main.go)) |

[Deploying agents](deploying-agents.md) covers how to place them. The topic constants are in [`internal/bus/bus.go`](../internal/bus/bus.go).

## One measurement, end to end

The rest of the page follows one result: an HTTP check of `example.com` that a `probectl-agent` runs for the tenant Example Networks. Each step names the code that does it.

| # | What happens | Where |
| --- | --- | --- |
| 1 | The agent's scheduler runs the compiled-in HTTP [canary](glossary.md#canary). A failed probe is a result with `Success=false`. Only a fault in the plugin itself is logged as a fault. | [`host.go:241`](../internal/agent/host.go) |
| 2 | The agent wraps the result in a JSON envelope stamped with its tenant, agent id and a fresh result id, and appends it to a disk buffer. | [`host.go:298`](../internal/agent/host.go), [`buffer.go:111`](../internal/agent/buffer.go) |
| 3 | A forwarder takes a batch from the buffer's head and sends it over one gRPC stream. It removes records only after the control plane acknowledges them. | [`agent.go:343`](../internal/agent/agent.go) |
| 4 | The control plane authenticates the stream from the client certificate. | [`service.go:455`](../internal/agenttransport/service.go) |
| 5 | It overwrites the result's `TenantId` and `AgentId` with the certificate's identity. | [`service.go:553`](../internal/agenttransport/service.go) |
| 6 | It resolves the tenant's bus lane and publishes the result keyed by tenant. | [`service.go:593`](../internal/agenttransport/service.go), [`service.go:641`](../internal/agenttransport/service.go) |
| 7 | It flushes the bus, and only then acknowledges the batch. | [`service.go:493`](../internal/agenttransport/service.go) |
| 8 | A consumer reads the record, compares the payload's tenant with the bus key's tenant, and fails closed: it drops the record on a mismatch. | [`consumer.go:572`](../internal/pipeline/consumer.go) |
| 9 | It converts the result to time series and writes them to the time-series store. | [`convert.go:39`](../internal/pipeline/convert.go), [`consumer.go:443`](../internal/pipeline/consumer.go) |
| 10 | A second consumer keeps the newest result per test, target and agent in a per-tenant read model. | [`resultview.go:262`](../internal/control/resultview.go) |
| 11 | The web UI calls `GET /v1/results/latest`. The control plane takes the tenant from the signed-in caller, checks the caller's permission, and reads only that tenant's partition. | [`auth.go:641`](../internal/control/auth.go), [`resultview.go:317`](../internal/control/resultview.go) |

The sections below explain steps 1 to 11 in order.

### Steps 1 to 3: the sensor buffers first

`probectl-agent` is one static binary with no database. A plugin host runs the canaries on a schedule. Probing does not wait for the network to the control plane. The host appends each result to a bounded, disk-backed buffer, and a separate forwarder drains it, reconnecting with jittered backoff ([`internal/agent/agent.go:154`](../internal/agent/agent.go)). If the control plane is down, the agent keeps measuring and the buffer grows.

Delivery is at-least-once. A result can arrive twice, because the agent removes a record only after the acknowledgement. It cannot be lost on the wire. Redelivery is safe because the time-series store treats a sample with the same series and timestamp as one sample ([`agent.go:336`](../internal/agent/agent.go)).

The buffer is bounded. When it is full, `Enqueue` returns `ErrBufferFull` and the host drops the newest result with a log line ([`buffer.go:24`](../internal/agent/buffer.go), [`host.go:298`](../internal/agent/host.go)). A frame the agent cannot decode is moved to a quarantine file so the frames behind it can drain ([`agent.go:366`](../internal/agent/agent.go)).

### Steps 4 and 5: identity comes from the certificate

Sensors talk to the control plane over gRPC with [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)): the control plane demands a client certificate and checks it ([`internal/crypto/identity.go:171`](../internal/crypto/identity.go)). The certificate carries a [SPIFFE](glossary.md#spiffe) name of the form `spiffe://probectl/tenant/<tenantID>/<plane>/<agentID>` ([`internal/crypto/spiffe.go:22`](../internal/crypto/spiffe.go)). The server reads the tenant and agent from that name, never from the request body. A compromised agent cannot claim another tenant, because it would need that tenant's certificate.

The plane in the name keeps credentials apart. The server parses the `agent` plane for ordinary calls, the `ebpf` plane for the eBPF collector's two [L7](glossary.md#l4-and-l7) calls, and an evidence-only plane for entity evidence ([`internal/agenttransport/peer.go:87-102`](../internal/agenttransport/peer.go)). One plane's credential does not work for another.

The sensor service is `probectl.agent.v1.AgentService` ([`agent.proto`](../proto/probectl/agent/v1/agent.proto)). It includes `Register`, `Attest`, `Heartbeat`, `StreamResults`, `PollCoordination`, `ReportEndpoint` and `FetchTestBundle`. Tests defined centrally are pulled by the sensor, never pushed: the sensor verifies a signed bundle against the key it received at enrollment, checks that the bundle names its tenant, and, while it runs, refuses an older version. At start there is no running version to compare, so a correctly signed older bundle saved in the sensor's state directory applies until the first successful pull replaces it ([`testsync.go:50-55`](../internal/agent/testsync.go), [`adr/central-test-distribution.md`](adr/central-test-distribution.md)). `StreamConfig` stays in the schema but returns `Unimplemented`: config push is not a capability ([`service.go:445`](../internal/agenttransport/service.go), [`adr/config-push.md`](adr/config-push.md)). How a sensor gets its certificate is in [Agent enrollment](agent/enrollment.md).

### Steps 6 and 7: the bus carries a tenant key

The bus decouples producers from consumers. `PROBECTL_BUS_MODE` selects one of three transports ([`internal/config/config.go:228-243`](../internal/config/config.go), [`bus.go:332`](../internal/bus/bus.go)):

| Mode | What it is |
| --- | --- |
| `memory` | In-process and volatile. Nothing survives a restart, and a record published with no subscriber in the same process is dropped. For development and tests. |
| `nats` | One [NATS](glossary.md#nats) server with JetStream. Records are on disk and consumer positions survive a restart. For small deployments. |
| `kafka` | [Kafka](glossary.md#kafka) brokers. The choice at scale. |

The networked modes require broker addresses and TLS settings, and refuse to start without them ([`config.go:1604`](../internal/config/config.go)). The `multi-tenant` and `regulated` deployment profiles refuse volatile modes ([`config.go:1691`](../internal/config/config.go)). Keys and defaults are in [Configuration](configuration.md).

Every message carries a key. For results the key is the tenant id plus a hash bucket of the agent id, `<tenant>|b<letter>` ([`bus.go:399`](../internal/bus/bus.go)). Records of one agent keep their order, and one large tenant spreads over 16 partitions instead of one. A tenant that the deployment isolates in a silo gets its own namespaced topics, such as `probectl.t-acme.network.results` ([`bus.go:301`](../internal/bus/bus.go)). If the control plane cannot resolve that lane, it drops the result with an error and the agent retries from its buffer; it never falls back to the shared lane ([`service.go:593`](../internal/agenttransport/service.go)).

Consumer groups mean the same in the memory and Kafka transports: a record reaches every group and exactly one member of each. A parity test runs one dead-letter replay scenario against both ([`replay_bus_parity_test.go`](../internal/pipeline/replay_bus_parity_test.go)).

The control plane acknowledges a batch only after the bus confirms the records are durable. If the flush fails, it returns `Unavailable` and the agent retries the buffered batch ([`service.go:493-503`](../internal/agenttransport/service.go)).

### Steps 8 and 9: verify, convert, write

The consumer does not trust the payload. On the shared lane it compares the tenant in the payload with the tenant in the bus key and drops the record on a mismatch, so a hostile or misrouted record fails closed. It counts it in `probectl_pipeline_tenant_rejected_total` ([`consumer.go:572-583`](../internal/pipeline/consumer.go)). A credential for tenant A therefore cannot store a record under tenant B. On a siloed tenant's lane, the lane's tenant wins ([`consumer.go:539`](../internal/pipeline/consumer.go)).

Next come per-tenant fairness bounds and series-cardinality caps. Shed and dropped work is counted, never silent ([`consumer.go:584-611`](../internal/pipeline/consumer.go)). The converter maps a result to `probectl_probe_success`, `probectl_probe_duration_seconds` and one series per custom metric. The labels are `tenant_id`, `agent_id`, `canary_type`, `server_address` and `test_id` ([`convert.go:14-58`](../internal/pipeline/convert.go)). Names follow [OpenTelemetry](glossary.md#opentelemetry) conventions; see [OTel mapping](otel-mapping.md).

The write is retried. A transient failure goes to a dead-letter topic that can be replayed. A permanent rejection from the store is counted and dropped, so replay terminates ([`consumer.go:443-478`](../internal/pipeline/consumer.go)). The bus offset moves only after the write is durable or dead-lettered.

The writer is `memory` or `prometheus` (`PROBECTL_TSDB_MODE`, [remote-write](glossary.md#remote-write) to [Prometheus or VictoriaMetrics](configuration.md)). A time-series store has no per-row security, so the writer interface refuses a tenant-owned series with no `tenant_id` label ([`tsdb.go:96`](../internal/store/tsdb/tsdb.go)), and reads force a `tenant_id` matcher ([`internal/promapi/doc.go:14-19`](../internal/promapi/doc.go)).

### Steps 10 and 11: reading it back

Many consumers share one decoded copy of each result through a fan-out ([`serve_runtime.go:887`](../cmd/probectl-control/serve_runtime.go)). One of them, `result-view`, keeps the newest result per (test, type, target, agent) in memory, in a partition per tenant, bounded to 5000 per tenant ([`resultview.go:262`](../internal/control/resultview.go), [`resultview.go:48`](../internal/control/resultview.go)). That read model serves `GET /v1/results/latest` and `GET /v1/results/history` ([`v1.go:154`](../internal/control/v1.go)). Long history lives in the time-series store.

The handler never takes a tenant from the request. It reads the tenant from the signed-in principal ([`auth.go:618`](../internal/control/auth.go)). Before the handler runs, the control plane checks the tenant's lifecycle state, then [RBAC](glossary.md#rbac-and-abac) (role-based access control) and the tenant's ABAC (attribute-based access control) deny policies ([`auth.go:641-672`](../internal/control/auth.go)).

If the read model has no result source attached, the response says `"collector_running": false` instead of an empty list that looks healthy ([`resultview.go:317`](../internal/control/resultview.go)). To see the loop on your machine, call it with a token for your tenant:

```sh
curl -sS -H "Authorization: Bearer $PROBECTL_TOKEN" https://control.example.com/v1/results/latest
```

The response is an `items` list of results and `collector_running`. The token format and sign-in are in [Getting started](getting-started.md).

## First principles

- **Tenant is the outermost scope.** Every tenant-owned record, bus message, metric series and object key is scoped by tenant in the storage or query layer, never in handler code alone. A cross-tenant isolation test runs in CI as the `cross-tenant-isolation` job. The models are in [Isolation](isolation.md).
- **OpenTelemetry-native.** Result and event schemas follow OTel resource and network conventions from the first line that emits them. probectl ingests and exports [OTLP](glossary.md#otlp); see [OTLP](otlp.md). It is not an application-tracing product.
- **Self-hosted.** probectl runs in your network. The [guardrails](guardrails.md) list what it may send out.
- **Crypto goes through `internal/crypto`.** Handlers never call a crypto primitive directly, so a [FIPS](glossary.md#fips) module can be swapped in.
- **TLS on every listener.** probectl's own listeners and its sensor links require TLS 1.3 ([`internal/crypto/tls.go:59-61`](../internal/crypto/tls.go)). Outbound probes to third-party targets accept TLS 1.2 so that legitimate targets still work, and always validate certificates ([`tls.go:40-42`](../internal/crypto/tls.go)).
- **Remediation is observe-only and human-gated.** Detection is a signal: it never does inline blocking. probectl says what is wrong and, at most, proposes a fix that a person approves.

## Tenant-scoped data model

The hierarchy is Tenant, Organization, Team, Project ([`migrations/0002_tenancy_core.sql`](../migrations/0002_tenancy_core.sql)). A tenant is the hard boundary: one customer of an MSP, or the one organization of a sovereign install. Organizations, teams and projects subdivide it. Every tenant-owned table has a non-null `tenant_id` and an index from its first migration. The `tenants` table is the registry itself and has neither a `tenant_id` nor a policy.

| Table | Scope |
| --- | --- |
| `tenants` | global registry, provider-managed |
| `organizations`, `teams`, `projects`, `users`, `service_accounts` | tenant-owned |
| `permissions` | global catalog of grantable actions |
| `roles`, `role_permissions`, `role_bindings` | tenant-owned |
| `provider_operators`, `break_glass_grants` | provider plane, global ([`0004_provider.sql`](../migrations/0004_provider.sql)) |
| `audit_events` | tenant-owned, one chain per tenant |
| `provider_audit_events` | provider plane, one separate chain |
| `agents`, `tests` | tenant-owned |

`0006_placeholders.sql` also creates a `results` table with the same policy. Probe samples do not live there: they go to the time-series store, as shown above.

### Where the stores enforce the boundary

| Store | Holds | How it separates tenants |
| --- | --- | --- |
| [Postgres](glossary.md#postgres) | state: tenants, users, tests, agents, settings, audit | pooled mode: forced [Row-Level Security (RLS)](glossary.md#rls) on `tenant_id`. Siloed mode: a schema per tenant |
| [ClickHouse](glossary.md#clickhouse) | event data: flow, path, eBPF, endpoint, OTLP traces and logs | `tenant_id` leads the partition key and the sort key, for example [`flowstore/clickhouse.go:45`](../internal/store/flowstore/clickhouse.go). A setting-scoped row policy on a reader user adds a database-side filter. The deployment profile decides whether it is on ([`PROBECTL_DEPLOYMENT_PROFILE`](configuration.md), [`config.go:1331`](../internal/config/config.go)) |
| [Prometheus](glossary.md#prometheus) or VictoriaMetrics | probe time series | a `tenant_id` label, forced at write and at query |
| Object store | screenshots and artifacts | a per-tenant key prefix |

The object store hands callers a tenant-bound view that prepends the tenant namespace to every path ([`objectstore.go:70`](../internal/objectstore/objectstore.go)). [Isolation](isolation.md) compares the pooled, siloed and hybrid layouts.

### Pooled isolation: two independent layers

In pooled mode many tenants share the same Postgres tables. Two layers keep a forgotten `WHERE` clause from leaking:

1. **Storage layer.** Every tenant-owned table has Row-Level Security (RLS) enabled and forced, with a `tenant_isolation` policy that compares `tenant_id` with the transaction setting `probectl.tenant_id` ([`0002_tenancy_core.sql:95`](../migrations/0002_tenancy_core.sql)). With no setting, the policy matches no rows. A bare `SELECT * FROM organizations` returns only the current tenant's rows.
2. **Query layer.** `tenancy.InTenant` ([`internal/tenancy/tenancy.go:120`](../internal/tenancy/tenancy.go)) is the way to get a tenant-scoped transaction. It refuses a context with no tenant. It runs `SET LOCAL ROLE probectl_app`, a role created `NOSUPERUSER NOBYPASSRLS`, so RLS applies even when the login role is a superuser ([`0007_app_role.sql:14`](../migrations/0007_app_role.sql), [`tenancy.go:170`](../internal/tenancy/tenancy.go)). Then it sets the tenant, and only then runs your function ([`tenancy.go:192`](../internal/tenancy/tenancy.go)).

Audit tables go further: `audit_events` has a SELECT and an INSERT policy and no UPDATE or DELETE policy, so the application role cannot rewrite history ([`0005_audit.sql:37-49`](../migrations/0005_audit.sql)). The login role must be able to assume `probectl_provider` ([`0024_provider_plane.sql:79-80`](../migrations/0024_provider_plane.sql)) without inheriting it: the control plane refuses to start if the login inherits that role, and prints the assume-only grant to use instead ([`posture.go:90-96`](../internal/tenancy/posture.go)). Siloed and hybrid isolation add physical separation on top; see [Isolation](isolation.md) and [Tenant isolation](security/tenant-isolation.md).

Collector ingestion is per tenant for [BGP](glossary.md#bgp). The analyzer needs a tenant id and refuses a config without one ([`config.py:57`](../analyzer/probectl_analyzer/config.py)), and the Go bridge runs one analyzer subprocess per tenant ([`internal/bgp/runner.go:58`](../internal/bgp/runner.go)). Twenty monitored tenants mean twenty feed consumers. The open-data and threat-intelligence feeds are ingested once, shared, and then scoped per tenant when stored ([`internal/opendata/source.go:12`](../internal/opendata/source.go)). The reasoning and the point at which a shared fan-out becomes worth building are in [the decision record](adr/bgp-ingest-model.md).

### Provider plane and break-glass

Provider operators are the MSP's staff. They form a separate privilege domain from tenant users. Running a tenant gives an operator no read access to its telemetry. The role `probectl_provider` holds grants only on operational tables, such as the tenant registry, provider operators and sessions, [break-glass](glossary.md#break-glass) grants, the provider audit stream, metering, branding, fairness and the cluster lease ([`0024_provider_plane.sql:61-68`](../migrations/0024_provider_plane.sql) and later migrations; `grep probectl_provider migrations/` lists them). It sees the sensor fleet only as counts and version histograms: its row-level read on `agents` was revoked ([`0088_provider_agent_fleet_aggregate_only.sql:24-48`](../migrations/0088_provider_agent_fleet_aggregate_only.sql)). It has no grant on tests, results or [incidents](glossary.md#incident), and its read on the tenant `audit_events` table was revoked ([`0109_audit_retention_definer_least_priv.sql:372`](../migrations/0109_audit_retention_definer_least_priv.sql)). To read a tenant's data an operator needs a break-glass grant that is time-bounded (`expires_at`), consented to by the tenant, and recorded on the provider audit stream ([`0004_provider.sql:27`](../migrations/0004_provider.sql), [`ee/provider/provider.go:22-24`](../ee/provider/provider.go), [`provider.go:230`](../ee/provider/provider.go)). Reads go through `InTenant` for that tenant ([`internal/tenancy/doc.go`](../internal/tenancy/doc.go)). The provider plane is an MSP-tier feature under `ee/`; see [Provider plane](provider-plane.md) and [Editions](editions.md).

### Audit: two tamper-evident streams

There are two append-only, hash-chained logs: the tenant stream (`audit_events`, one chain per tenant) and the provider stream (`provider_audit_events`, for operator and break-glass actions). Each record's hash covers the previous record's hash through `internal/crypto` ([`internal/audit/audit.go:138`](../internal/audit/audit.go)), so deleting, reordering or editing an entry breaks the chain. `TenantVerify` detects that ([`audit.go:292`](../internal/audit/audit.go)). The two streams stay separate so provider activity cannot hide inside tenant logs. See [Audit](audit.md).

## The AI layer

The AI layer and the [MCP](glossary.md#mcp) server read the same stores through one query layer, [`internal/ai`](../internal/ai/doc.go). A `Query` has no tenant field. The tenant comes from the authenticated principal, so a query cannot name another tenant ([`query.go:31`](../internal/ai/query.go)). The layer applies the tenant first and the caller's RBAC second, then tenant ABAC deny policies, and does not rely on a model to censor itself. The MCP server follows the same order, lists only the tools the caller may use, and exposes read tools ([`internal/ai/mcp/doc.go:13-23`](../internal/ai/mcp/doc.go)).

The model provider is `builtin` (deterministic, inside the control plane), `ollama`, `openai` or `anthropic` ([`config.go:1437`](../internal/config/config.go)). A remote model needs the tenant's consent before data leaves, and the call is audited ([`internal/ai/egress.go:76`](../internal/ai/egress.go)). A root-cause answer carries validated citations to the evidence it used ([`internal/ai/rca.go:37`](../internal/ai/rca.go)). See [AI query](ai-query.md), [AI root cause](ai-rca.md), [AI egress](ai-egress.md) and [MCP](mcp.md).

## Failure modes

| Situation | What you see | Why |
| --- | --- | --- |
| New control plane, no sensors | Healthy UI, no data | No producer is attached |
| Control plane unreachable | Agent logs reconnects. Results queue on disk. They drain on reconnect | The buffer decouples probing from the link |
| Agent buffer full | Newest results dropped, logged `dropping result (buffer full)` | Bounded buffer ([`host.go:298`](../internal/agent/host.go)) |
| Bus flush fails | Agent gets `Unavailable`, retries the batch | No acknowledgement before durability ([`service.go:493`](../internal/agenttransport/service.go)) |
| Payload tenant differs from the bus key | Record dropped, `probectl_pipeline_tenant_rejected_total` rises | [`consumer.go:572`](../internal/pipeline/consumer.go) |
| Siloed tenant's lane cannot be resolved | Result dropped with an error, agent retries | No fallback to the shared lane ([`service.go:593`](../internal/agenttransport/service.go)) |
| `memory` bus with a separate collector process | Every batch dropped, loud startup warning | The memory bus delivers only inside one process ([`bus.go:375`](../internal/bus/bus.go)) |
| Store write fails | Record goes to a dead-letter topic for replay | [`consumer.go:443`](../internal/pipeline/consumer.go) |

## Moved sections

Each heading below keeps an old anchor alive. The content now lives on the linked page.

## Concurrency idioms

Moved to [Concurrency idioms](development.md#concurrency-idioms).

## Store transport

Moved to [Store transport](development.md#store-transport).

## Network tests and agent-to-agent

Moved to [Network tests and agent-to-agent](features/active-testing.md#network-tests-and-agent-to-agent).

## DNS tests

Moved to [DNS tests](features/active-testing.md#dns-tests).

## HTTP server tests

Moved to [HTTP server tests](features/active-testing.md#http-server-tests).

## Browser transaction tests

Moved to [Browser transaction tests](features/active-testing.md#browser-transaction-tests).

## Path discovery

Moved to [Path discovery](path-discovery.md#path-discovery).

## Path visualization

Moved to [Path visualization](path-discovery.md#path-visualization).

## BGP / routing intelligence

Moved to [BGP / routing intelligence](bgp.md#bgp--routing-intelligence).

## Open-data enrichment

Moved to [Open-data enrichment](opendata-sources.md#open-data-enrichment).

## Alerting engine

Moved to [Alerting engine](alerting.md#alerting-engine).

## Incident timeline and correlation

Moved to [Incident timeline and correlation](incident-evidence.md#incident-timeline-and-correlation).

## SSO and RBAC

Moved to [SSO and RBAC](scim-abac.md#sso-and-rbac).

## Load/perf harness

Moved to [Load/perf harness](development.md#loadperf-harness).

## Synthetic result views

Moved to [Synthetic result views](features/active-testing.md#synthetic-result-views).
