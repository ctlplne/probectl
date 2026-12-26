# Flow analytics — NetFlow / IPFIX / sFlow / cloud flow logs

> - **Kind:** Concept
> - **What it is:** The model behind the flow [telemetry plane](glossary.md#telemetry-plane): how routers export flow records over [UDP](glossary.md#tcp-and-udp), how `probectl-flow-agent` admits, decodes and binds them to one [tenant](glossary.md#tenant), and how the [control plane](glossary.md#control-plane) stores and queries them.
> - **Why it exists:** Flow export has no authentication, so a reader who deploys a collector needs to know exactly what stops a stray or forged datagram, which limits protect the collector, and where a record can be lost.
> - **Use it when:** You are placing a flow collector, pointing a router at it, debugging "no flows", or reading the top-talkers, capacity and anomaly queries.
> - **Read before:** [Telemetry planes](features/telemetry-planes.md) — the five planes and how [sensors](glossary.md#sensor) reach the control plane.
> - **Read after:** [Cloud flow logs](flow-cloud-logs.md) — the cloud-account import path, and [Deploying agents](deploying-agents.md) — the registered, TLS-to-the-bus collector walk-through.

## What flow is

A router or switch can summarize the packets it forwards into **flow
records**. A record holds a **five-tuple** (source address, destination
address, source port, destination port, protocol) plus byte and packet counts.
The device sends these records to a **collector**. The device that sends them
is the **exporter**.

Three export formats are in common use: [NetFlow, IPFIX and sFlow](glossary.md#netflow).
IPFIX is short for [IP](glossary.md#ip) Flow Information Export. NetFlow v5 has a fixed layout. NetFlow v9 and IPFIX describe
their layout in **templates** that the exporter re-sends. sFlow sends sampled
packet headers instead of summaries.

A flow record is a line on an itemized phone bill. It cannot tell you how a
call sounded. It tells you, after the fact, who talked to whom and how many
bytes moved. That is the flow plane: the passive view of real traffic, next to
the active plane, where probes send test traffic on purpose.

## Connect a router

In the console open **Planes → Flow** and choose **Connect a router**. You give the
address the router sends from, a name and the site it stands at. The page then shows
where to send, with the commands for the common makes (Cisco IOS XE, Junos, EOS,
RouterOS, FortiGate and Linux with softflowd), and says when the first record has
arrived. The **Routers** card lists every router that sends or should: **Sending**,
**Sending, with problems**, **Went quiet**, **Waiting for its first record**, or
**Not allowed** with an **Allow** button. The same list is on the command line:

```sh
probectl flow-sender list
probectl flow-sender save 192.0.2.10 --body '{"name":"hq-edge-1","site":"HQ"}'
probectl flow-sender remove 192.0.2.10
```

A name and a site also say how traffic is ranked: `by=exporter` carries the name, and
`by=site` adds up the routers of one site.

On a [single server](server-install.md) that is all: its collector is there and knows the
list. A collector that you installed yourself must ask the control plane which routers its
tenant added. Give it the address and a token that can do nothing else, and restart it:

```sh
probectl api-tokens create --body '{"name":"edge-flow-1 routers","scopes":["flow.senders.collect"],"expires_in_hours":8760}'
```

```yaml
senders:
  api_url: https://probectl.example.com
  token_file: /etc/probectl/flow-senders-token
```

It asks twice a minute, tells the console its addresses and ports, and keeps the last
list while the control plane is away ([`senders.go`](../internal/flow/senders.go),
[`flow_senders.go`](../internal/control/flow_senders.go)). The console lists one
address at a time, never a range, for at most 1,000 routers. A range belongs in the
collector's own `allowed_sources`, which stays in force. Adding, renaming and removing
a router needs `agent.write` and is audited as `flow.sender_save` and
`flow.sender_remove`; a collector that gets a changed list is audited as
`flow.senders_collect`. The router's UDP packets are as unauthenticated as before:
what [Trust and tenant binding](#trust-and-tenant-binding) says about forged
addresses holds for this list too.

## Traffic that passes several routers

A copy from an office to the data center passes a router at each end, and both report
it. probectl counts it once. For each two addresses it takes the router that reported
most of their traffic in the window, and another one for the time in which that one had
nothing to say, such as after the way has changed.

Two routers that share the load are added up. The reports tell the two cases apart:
routers in a row name the same connections, routers that share the load name different
ones ([`once.go`](../internal/store/flowstore/once.go)).

This holds for the rankings and charts of **Planes → Flow**, for [Explorer](explorer.md),
for costs and emissions, for the summary that goes out by mail and for the answers of the
AI. A site is asked for
what passed it, so only its own routers compete. What each router reported is there, too:
rank by router (`by=exporter`), or choose one (`filter=exporter:192.0.2.10`). An Explorer
question about something that a router says of itself, such as its interfaces or its next
hop, also gets what each router reported.

Four things to know:

- **Records without addresses or ports.** Some routers add up what they report and
  leave those out. Two such records may look alike and be about different traffic, so
  records without addresses always count, and records without ports do not show that
  two routers stand in a row.
- **Sampling.** Each router picks its own packets, so a total stays an estimate. Two
  routers that each picked one packet in 1,000 came to within 6 % of what was sent in
  [our test](../internal/store/flowstore/once_test.go).
- **Address translation** between two routers. The traffic has other addresses on each
  side, so it counts on both.
- **Both directions on one router.** A router that reports a packet when it comes in and
  again when it goes out reports it twice itself. Let it report on one side only, as a
  rule where traffic comes in, on all of its interfaces.

## Names instead of addresses

An address in the rankings goes by the name that you gave its [agent](glossary.md#sensor), its
router or its device. For the other computers of the company, let the server ask your own
name server: set `PROBECTL_OWN_RDNS=true` ([Configuration](configuration.md)). Only private
addresses are asked for, and only for the first organization on the server, whose name
server it is ([`flows.go`](../internal/control/flows.go)).

## How it works

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  R[routers / switches<br/>NetFlow v5/v9 · IPFIX · sFlow v5] -- UDP --> C[probectl-flow-agent<br/>source list · decode · templates · sampling]
  CL[cloud flow-log exports<br/>AWS VPC · Azure NSG/VNet · GCP VPC] -- "local file / object export" --> C
  C -- "probectl.flow.events (FlowBatch, tenant-keyed)" --> B[(bus)]
  C -- "probectl.flow.ingest-quality (bounded receipt, tenant-keyed)" --> B
  B --> P["control-plane FlowConsumer<br/>verify tenant · ASN/geo enrich (opt-in)"]
  B --> Q[FlowQualityConsumer<br/>verify tenant + agent · validate allowlists]
  P --> S[(ClickHouse probectl_flows<br/>tenant-first partition + ORDER BY)]
  Q --> PG[(PostgreSQL current receipts<br/>tenant_id + forced row-level security)]
  S --> API["/v1/flows/top · /v1/flows/capacity · /v1/flows/anomalies"]
  PG --> APIQ["/v1/flows/ingest-quality"]
```

Every other section zooms in on one arrow. In order:

1. **Admit.** A [UDP](glossary.md#tcp-and-udp) datagram arrives on one of the
   collector's listeners ([`collector.go`](../internal/flow/collector.go)). The
   listener's source list decides whether the datagram is read at all.
2. **Decode.** The decoder sniffs the format from the first bytes and turns
   the datagram into normalized `Record` values ([`decode.go`](../internal/flow/decode.go),
   [`model.go`](../internal/flow/model.go)).
3. **Bind.** The collector stamps each record with its own configured tenant
   and agent ID. Nothing in the datagram can change either value.
4. **Publish.** The collector checks that every record names its configured
   tenant and one nonempty agent ID, then publishes a `FlowBatch` to the
   [message bus](glossary.md#message-bus) topic `probectl.flow.events`, keyed
   by tenant ([`emit.go`](../internal/flow/emit.go)). An inconsistent batch is
   refused before any bus publish.
5. **Verify and store.** The control plane's `FlowConsumer` re-verifies the
   tenant, optionally enriches, and inserts rows into
   [ClickHouse](glossary.md#clickhouse) ([`flow.go`](../internal/pipeline/flow.go),
   [`flowstore`](../internal/store/flowstore/clickhouse.go)).
6. **Query.** The `/v1/flows/*` handlers read that store for the signed-in
   principal's tenant only ([`flows.go`](../internal/control/flows.go)).

In parallel the collector summarizes the health of what it accepted into a
small receipt on `probectl.flow.ingest-quality`. [Per-exporter ingest quality
receipts](#per-exporter-ingest-quality-receipts) covers that path.

## Sources, versions and listener defaults

The collector binds up to three UDP listeners. One socket serves NetFlow v5
and v9. IPFIX and sFlow each have their own. A listener can be disabled with
its `enabled` key, and `probectl-flow-agent` refuses to start when all three
and the cloud import are off ([`config.go`](../internal/flow/config.go)).
[Configuration](configuration.md#flow-collector-probectl-flow-agent) owns every key.

| Source | Version decoded | Default listen | What the decoder reads |
| --- | --- | --- | --- |
| NetFlow v5 | 5 | `127.0.0.1:2055` | Fixed layout. At most 30 records per datagram ([`netflow5.go`](../internal/flow/netflow5.go)). |
| NetFlow v9 | 9 | `127.0.0.1:2055` (shared) | Template-based. At most 4,096 records per datagram ([`netflow9.go`](../internal/flow/netflow9.go)). |
| IPFIX | 10 (the IPFIX version word) | `127.0.0.1:4739` | Template-based. Unmapped enterprise and variable-length fields are skipped by their declared length. At most 4,096 records per datagram ([`ipfix.go`](../internal/flow/ipfix.go)). |
| sFlow | 5 | `127.0.0.1:6343` | Flow samples and expanded flow samples. It parses the sampled header (Ethernet, 802.1Q, IPv4, IPv6, TCP and UDP) far enough for the five-tuple. Counter samples are skipped. At most 256 samples per datagram and 64 records per sample ([`sflow.go`](../internal/flow/sflow.go)). |
| Cloud flow logs | n/a | no socket | Imported by file or object, not by UDP. [Cloud flow logs](flow-cloud-logs.md) owns the per-provider formats. |

The decoder chooses the format from the datagram, not from the port. It reads
the first 16 bits as a version (5, 9 or 10) or the first 32 bits as 5 for
sFlow, and drops anything else as a decode error
([`decode.go`](../internal/flow/decode.go)). Every listener therefore decodes
every format. The listener decides only which source addresses are admitted.

## Trust and tenant binding

NetFlow, IPFIX and sFlow have no authentication and no encryption. A UDP
exporter cannot hold a certificate. probectl therefore treats every datagram as
untrusted input and puts the trust boundary in the collector's configuration.
The table answers the questions a security reviewer asks, in the order the
code applies them. [Guardrails](guardrails.md) states the rule (G7-12).

| Question | Answer | Code |
| --- | --- | --- |
| Which tenant owns a datagram? | The tenant of the collector process that read it. One collector has exactly one `tenant_id`, and `probectl-flow-agent` refuses to start without it. The collector overwrites `TenantID` and `AgentID` on every decoded record. The datagram cannot set either. | [`config.go`](../internal/flow/config.go), [`collector.go`](../internal/flow/collector.go) |
| How do two tenants share a router fleet? | They do not share a collector. Run one collector per tenant, each with its own listen addresses and exporter list, and optionally its own bus lane. | [`config.go`](../internal/flow/config.go) |
| Who may send? | Each listener has an exporter source list, `allowed_sources`: literal IPs or [CIDR](glossary.md#prefix) prefixes. A non-loopback listener with an empty list refuses to start. Only a listener bound to a loopback address may run with an empty list, and then it admits any local sender. A collector told to [take the routers added in the console](#connect-a-router) admits those addresses as well, one address each, and admits nobody until its first answer. | [`config.go`](../internal/flow/config.go), [`senders.go`](../internal/flow/senders.go) |
| What happens to a datagram from an unlisted source? | The collector drops it before decode and adds one to `source_drops`. Once a minute it reports who it turned away, so you can add a router you forgot: the address, the listener and a packet count, in a receipt with state `refused` and in one log line when the set changes. Anyone who can reach the listener chooses that address, so a report names at most 32 senders, a sender leaves the list three minutes after its last refusal, and the control plane deletes the row within ten. | [`collector.go`](../internal/flow/collector.go), [`TestCollectorRejectsUnlistedSource`](../internal/flow/collector_test.go) |
| Does the list prove who sent a datagram? | No. It is an admission filter on the UDP source address, and UDP source addresses can be forged on a shared segment. Deploy the collector next to its exporters, on a management network, so a datagram never crosses an untrusted segment. | [`collector.go`](../internal/flow/collector.go) |
| How is size limited? | The read buffer is 65,535 bytes, the largest UDP payload. The decoders cap records per datagram (table above). A datagram shorter than 4 bytes, with an unknown version, or with an implausible count is a counted decode error. | [`collector.go`](../internal/flow/collector.go), [`decode.go`](../internal/flow/decode.go) |
| How is rate limited? | The collector has no per-exporter or per-source rate limiter. Admitted records go to a bounded queue. When the queue is full the collector drops the record and counts it in `queue_drops`. When the fairness gate is wired, the control plane also bounds each verified tenant's admitted flow rate and sheds the excess batch. | [`collector.go`](../internal/flow/collector.go), [`flow.go`](../internal/pipeline/flow.go) |
| Can a hostile exporter grow memory? | Not without bound. Template state is capped and expires, learned sampling state is capped, the quality table is capped, and a decoder panic is recovered. The recovered panic adds one to `decode_errors` in the recovery and one more in the read loop, so it counts twice. | [`templates.go`](../internal/flow/templates.go), [`collector.go`](../internal/flow/collector.go) |
| How does the collector reach the control plane? | It does not use [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) or [gRPC](glossary.md#grpc) to the control plane. It publishes to the message bus, and the control plane's consumer reads the topic. In [Kafka](glossary.md#kafka) or [NATS](glossary.md#nats) mode (`kafka` or `nats`) the bus refuses to start without TLS to the brokers unless a developer sets `PROBECTL_FLOW_BUS_ALLOW_PLAINTEXT=true`. The bus hop can use broker mTLS: when `PROBECTL_FLOW_BUS_TLS_CERT_FILE` and `PROBECTL_FLOW_BUS_TLS_KEY_FILE` are set, the collector presents that client certificate. | [`main.go`](../cmd/probectl-flow-agent/main.go), [`security.go`](../internal/bus/security.go) |
| Does the control plane trust the stamped tenant? | No. For a batch on the shared lane it checks the claimed tenant and agent against the agent registry. For a batch on a tenant's own lane it overwrites the payload tenant with the lane's tenant, and the agent must still be registered in that lane's tenant or the batch is rejected. A mixed batch, a missing tenant or an unregistered pair is rejected and logged as a rejected batch. | [`tenantverify.go`](../internal/pipeline/tenantverify.go), [`flow.go`](../internal/pipeline/flow.go) |
| Where is mTLS used? | Optionally to the brokers on the bus hop (above), and to the control plane only on the optional [exporter evidence channel](#optional-exporter-evidence-channel). The evidence certificate's identity must equal the configured tenant and agent, or the collector refuses to start. | [`main.go`](../cmd/probectl-flow-agent/main.go) |

On the shared lane the registry check confirms only that the claimed tenant
and agent exist as a pair. It cannot tell a real collector from a holder of
that bus credential who claims the same pair. The setting
`PROBECTL_INGEST_STRICT_TENANT_LANES` makes the control plane refuse flow on
the shared lane. Any deployment profile other than `single` requires it
([`config.go`](../internal/config/config.go)), and the profile sets its
default. The shared-lane registry check is therefore the path of the `single`
profile only. A collector in any other profile publishes on its tenant's own
lane. [Deploying agents](deploying-agents.md#register-bus-collectors) shows
registration and the lane name. [Configuration](configuration.md) documents
the key.

The code comments name the same posture: the unlisted exporter is rejected
before decode, decoders are bounds-checked, template state is bounded, and a
record becomes trusted only through the collector's own tenant binding
([`collector.go`](../internal/flow/collector.go)). A batch whose tenant the
control plane cannot verify fails closed: the consumer drops it and logs it
([`flow.go`](../internal/pipeline/flow.go)).

### What you should see

This is the running example for the page. The tenant is `tenant-example`, the
collector is `flow-edge-1`, and the only exporter is `192.0.2.10`. The outputs
below were recorded by running the built `probectl-flow-agent` at this commit.

With no tenant, the collector refuses to start:

```text
$ probectl-flow-agent
probectl-flow-agent: flow: tenant_id is required (PROBECTL_FLOW_TENANT)
```

With a tenant but no exporter list, the collector starts only on loopback.
It still uses the in-process `memory` bus and cannot deliver to a separate
control plane. This gives a safe local starting point without exposing an
unauthenticated UDP listener. To admit a remote exporter, set a non-loopback
listen address and its source list together; either one alone is insufficient.
An older configuration that sets only `allowed_sources` now gets a startup
error instead of silently listening on loopback while losing remote telemetry.

With a listed exporter on all three listeners, the collector starts. Without a
bus it uses the in-process `memory` bus and logs a loud warning that nothing
will receive the records. Use `kafka` or `nats` for a real collector.

```sh
PROBECTL_FLOW_TENANT=tenant-example PROBECTL_FLOW_AGENT_ID=flow-edge-1 \
PROBECTL_FLOW_NETFLOW_LISTEN=:2055 PROBECTL_FLOW_IPFIX_LISTEN=:4739 \
PROBECTL_FLOW_SFLOW_LISTEN=:6343 \
PROBECTL_FLOW_NETFLOW_ALLOWED_SOURCES=192.0.2.10 \
PROBECTL_FLOW_IPFIX_ALLOWED_SOURCES=192.0.2.10 \
PROBECTL_FLOW_SFLOW_ALLOWED_SOURCES=192.0.2.10 probectl-flow-agent
```

```text
{"level":"INFO","msg":"flow: listening","protocol":"netflow","addr":"[::]:2055","workers":2,"tenant":"tenant-example"}
{"level":"INFO","msg":"flow: listening","protocol":"ipfix","addr":"[::]:4739","workers":2,"tenant":"tenant-example"}
{"level":"INFO","msg":"flow: listening","protocol":"sflow","addr":"[::]:6343","workers":2,"tenant":"tenant-example"}
```

(The recorded lines also carry a `time` field, which this page leaves out.)
Switching the bus to `kafka` without TLS is refused:

```text
$ PROBECTL_FLOW_BUS_MODE=kafka PROBECTL_FLOW_BUS_BROKERS=198.51.100.10:9092 ... probectl-flow-agent
probectl-flow-agent: bus: a networked bus without TLS is refused — enable TLS (PROBECTL_FLOW_BUS_TLS_ENABLED=true, optionally PROBECTL_FLOW_BUS_TLS_CA_FILE / client cert + credentials) or set the explicit dev-only PROBECTL_FLOW_BUS_ALLOW_PLAINTEXT=true flag
```

The unlisted-source behavior comes from a focused test, not from a hand-run
datagram, because a test host cannot send from `192.0.2.10`:

```sh
go test -count=1 ./internal/flow -run 'TestCollectorRejectsUnlistedSource|TestCollectorAllowsListedSource|TestCollectorValidation' -v
```

```text
--- PASS: TestCollectorAllowsListedSource (0.01s)
--- PASS: TestCollectorRejectsUnlistedSource (0.01s)
--- PASS: TestCollectorValidation (0.00s)
```

[Deploying agents](deploying-agents.md#run-the-flow-collector-a-worked-example)
carries the full registered walk-through: register the collector, put the bus
TLS credentials in a [systemd](glossary.md#systemd) drop-in, and point the router at it. On the
router, set the export destination to the collector's address and the UDP port
in the table above.

## Templates and sampling

**Templates (NetFlow v9 and IPFIX).** The exporter sends a template that says
what fields a data record holds. Until the template arrives, a data record
cannot be decoded. The collector counts such a record as a **template miss**
and drops it. The exporter re-sends templates, so the gap closes by itself.
The collector keys template state by exporter address, **observation domain**
(the exporter's own sub-source number, such as a line card) and template ID, so
two engines in one box never mix templates. Entries expire after a [TTL](glossary.md#ttl), and a
size cap evicts the oldest entry when it is full. A template whose fields add
up to zero bytes is refused, so a data set cannot loop or multiply into
fabricated records ([`templates.go`](../internal/flow/templates.go)). The keys
are `PROBECTL_FLOW_TEMPLATE_TTL` and `PROBECTL_FLOW_MAX_TEMPLATES`
([Configuration](configuration.md#flow-collector-probectl-flow-agent)).

**Sampling.** A busy link exports one packet in every N, so a raw counter
undercounts by a factor of N, the way an exit poll that asks one voter in a
thousand must multiply up. Each `Record` keeps the raw counters, the sampling
rate, and two pre-scaled estimates, `bytes_scaled` (bytes times rate) and
`packets_scaled` (packets times rate). The analytics read the scaled fields. A
rate of 0 counts as 1, so scaling never multiplies by zero
([`model.go`](../internal/flow/model.go)). Each protocol declares the rate in
its own place:

The collector rejects a whole exporter datagram if summed raw counters or
sampling correction cannot fit in `uint64`. It counts the packet as a decode
error and records it in the bounded ingest-quality receipt instead of
publishing a wrapped, falsely small traffic value. The bus emitter also
rejects an invalid record made outside the UDP decoder before publishing.

| Protocol | Where the rate comes from | Code |
| --- | --- | --- |
| NetFlow v5 | The low 14 bits of the header's sampling field. 0 means unsampled. | [`netflow5.go`](../internal/flow/netflow5.go) |
| NetFlow v9, IPFIX | A sampler element in an options template sets a rate per (exporter, domain). Elements 34, 50 and 305 count. A sampler element on the record itself overrides it. | [`ie.go`](../internal/flow/ie.go), [`netflow9.go`](../internal/flow/netflow9.go), [`ipfix.go`](../internal/flow/ipfix.go) |
| sFlow v5 | Each sample carries its own rate. | [`sflow.go`](../internal/flow/sflow.go) |

The learned per-exporter rate map clears itself when it passes 65,536 entries,
so hostile options data cannot grow it without bound
([`templates.go`](../internal/flow/templates.go)).

## The normalized record and its OpenTelemetry names

All formats decode into one `Record`, sent on the bus as
`probectl.flow.v1.FlowRecord`. Its field names follow
[OpenTelemetry](glossary.md#opentelemetry) conventions where one exists: the
five-tuple uses `source.address`, `destination.port`, `network.transport` and
the other standard keys. Flow-specific detail with no OpenTelemetry home, such
as the exporter address, the protocol, the interfaces and the sampling rate,
uses the `probectl.flow.*` namespace. Enrichment uses the
Elastic Common Schema ([ECS](glossary.md#cef-and-ecs)) names for autonomous-system (AS) number and
country. [OpenTelemetry mapping](otel-mapping.md#device-and-cloud-flow--netflow--ipfix--sflow--cloud-flow-logs-probectlflowv1flowrecord)
owns the field-by-field table.

## Enrichment (opt-in)

A raw flow record often lacks the AS number and country of an IP address. An
[ASN](glossary.md#asn) is the number of an independently operated network, such
as "AS64496". The control plane's consumer can fill the AS number, the AS
organization name and the ISO country code through the open-data enricher.
Enrichment is off by default. `PROBECTL_FLOW_ENRICH_ASN=true` turns on the Team
Cymru lookup, which is outbound [DNS](glossary.md#dns), so probectl does not
make it unless an operator asks.

An air-gapped deployment can fill the country from local files with no egress
at all: an operator-supplied GeoLite2 database
(`PROBECTL_FLOW_ENRICH_GEOIP_DB`) or Regional Internet Registry delegated
stats (`PROBECTL_FLOW_ENRICH_RIR_DIR`). `GET /v1/opendata/enrichment?ip=` serves
the merged context for one address and needs `flow.read`. [Configuration](configuration.md)
lists every source and its key, including the IX prefix file
(`PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE`) and the PeeringDB switch
(`PROBECTL_FLOW_ENRICH_IXP`).

The consumer caches lookups. `PROBECTL_FLOW_ENRICH_CACHE_MAX` bounds the
cache ([Configuration](configuration.md)). Enrichment only fills blanks. An AS number the device exported (NetFlow v5, v9
and IPFIX can carry one) is never overridden. A failing lookup degrades
instead of blocking ingest ([`flow.go`](../internal/pipeline/flow.go)).

## Per-exporter ingest quality receipts

"No flows" is ambiguous. The exporter may be quiet, disconnected, sending the
wrong protocol, waiting for a template, or losing records on the collector.
Once per reporting window (one minute), the collector emits one receipt per
**admitted** exporter and protocol it has seen, on
`probectl.flow.ingest-quality`, under the contract
`probectl.flow-ingest-quality/v1`
([`quality.go`](../internal/flow/quality.go),
[`quality_collector.go`](../internal/flow/quality_collector.go)).

A receipt is small and closed:

- identity: agent, normalized exporter IP and an allowlisted protocol;
- time: the window, the last admitted packet and the last valid record;
- saturating counters: packets, decoded records, decode-error packets,
  template misses, local queue drops and local bus-emission drops;
- allowlisted template and sampling state; and
- a `healthy`, `degraded` or `stale` state with a fixed reason and a fixed
  next action.

The state comes from a fixed list that the code checks in this order, and the
first match wins ([`EvaluateQualityState`](../internal/flow/quality.go)):

| Order | Evidence | State | Next action |
| --- | --- | --- | --- |
| 1 | last admitted packet older than three minutes | `stale` | verify exporter delivery |
| 2 | records lost on bus emission | `degraded` | verify the local bus |
| 3 | records lost from the local queue | `degraded` | reduce local ingest pressure |
| 4 | decode-error packets | `degraded` | verify exporter protocol or version |
| 5 | template misses, or a template state of missing | `degraded` | verify exporter templates |
| 6 | no valid record yet and templates still learning | `degraded` | verify exporter templates |
| 7 | no valid record yet | `degraded` | verify exporter protocol or version |
| 8 | none of the above | `healthy` | continue monitoring |

The [API](glossary.md#api) recalculates the state at read time, so a stopped collector cannot
leave a receipt green.

Receipts hold no raw datagram, no decoded five-tuple, no credential and no
free-form error text. Unlisted-source addresses never reach the receipt table.
The collector keeps at most 1,024 exporter and protocol pairs and evicts the
oldest when full. The tenant store keeps at most 4,096 current receipts and
cleans up after 30 days. Counters stop at their maximum instead of wrapping
([`quality.go`](../internal/flow/quality.go)).

The bus message is keyed by tenant. A separate consumer verifies the tenant and
agent before it saves, and on a tenant's own lane it overwrites a forged
payload tenant ([`flowquality.go`](../internal/pipeline/flowquality.go)).
[PostgreSQL](glossary.md#postgres) stores each receipt under `tenant_id` with
`ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (that is, [RLS](glossary.md#rls), row-level security), and every query also
names the tenant ([`0068_flow_ingest_quality_receipts.sql`](../migrations/0068_flow_ingest_quality_receipts.sql)).
Privacy is structural: the protobuf, the Go model and the migration have no
field for a raw datagram, a decoded five-tuple, a credential or a free-form
error string ([`flow.proto`](../proto/probectl/flow/v1/flow.proto),
[`quality.go`](../internal/flow/quality.go)). This path is first-party and
self-hosted: it makes no outbound request.

The web console shows the receipt list under **Planes**, on the **Flow** tab,
and under **Admin**
([`PlanesPage.tsx`](../web/src/routes/PlanesPage.tsx),
[`AdminPage.tsx`](../web/src/routes/admin/AdminPage.tsx)).

## Optional exporter evidence channel

The evidence channel is off unless you configure it. It lets the collector
tell the control plane which exporter addresses it has seen, so the
[entity registry](entity-registry.md) can resolve an exporter to a device. It
is separate from the UDP source list, and nothing cross-checks the two
([`config.go`](../internal/flow/config.go)). An exporter that is in
`exporters` but not in `allowed_sources` is dropped before decode, so it can
never produce evidence. List it in both.

- **Needs.** All of `control_addr`, `rotate_url`, `cert_file`, `key_file`,
  `ca_file` and `exporters` together. Each exporter must be a literal unicast
  IP. A cloud import cannot enable it ([`config.go`](../internal/flow/config.go)).
- **Identity.** The channel uses an entity-plane mTLS certificate. At start,
  the collector refuses to run if that certificate's tenant and agent differ
  from its configured tenant and agent ([`main.go`](../cmd/probectl-flow-agent/main.go)).
  `server-ca.pem` verifies both the gRPC server and the HTTPS rotation endpoint, and the
  identity directory holds `cert.pem`, `key.pem` and `server-ca.pem`
  ([`identity.go`](../internal/agent/identity.go) lines 566-578; [`main.go`](../cmd/probectl-flow-agent/main.go) lines 127-145). The renewal loop runs in its
  own goroutine, so a failed renewal never delays raw flow batches
  ([`main.go`](../cmd/probectl-flow-agent/main.go) lines 144-151).
- **Trust.** The channel proves which collector submitted the observation. The
  UDP source address stays untrusted and does not prove the device's identity.
- **Source of evidence.** The collector queues evidence only after a raw batch
  reached the bus, and only for a record whose exporter is in `exporters`
  ([`collector.go`](../internal/flow/collector.go)).
- **Never blocks flow.** One worker handles one batch at a time and sends at
  most 64 claims per request. Queued records are bounded by the larger of
  `queue_size` and `batch_size`, and a full queue counts a drop. The worker
  releases a batch's queued count when it starts that batch, so the one batch
  in progress is held in addition to that bound. A slow or
  failing request is counted and logged, and raw flow still goes to the bus
  ([`entity_evidence.go`](../internal/flow/entity_evidence.go)).
- **Refresh.** A fully accepted exporter and domain is refreshed every 12
  hours. A failed request retries after one minute, and so does a batch the
  server resolved nothing from. A partly accepted batch retries after one hour.
  A record more than 11 hours old is not used for evidence. The worker discards
  stale records before it removes duplicate exporter and domain keys, so a
  fresh record later in the same batch can still refresh the identity.
- **Silent exporters.** The collector can also raise a `flow.exporter_silent`
  signal over this channel, from the `stale` state above. It fires only for an exporter listed in
  `exporters` when every protocol the collector has seen from it is stale. The
  collector suppresses the fault when a receipt window spans a quality-table
  eviction, or when a recovery packet arrived after the queued stale window. A
  later complete stale window can signal. The fault carries no tenant, agent,
  routing-context or entity selector. The verified evidence certificate
  supplies those on the server. The quality receipt and the raw bus never wait
  on the fault queue, which holds one batch and does not block
  ([`entity_evidence.go`](../internal/flow/entity_evidence.go)).

The entity registry owns how an observation resolves to a device and how long
it lives: [Entity registry](entity-registry.md).

## Storage

Records land in the ClickHouse table `probectl_flows`, which the flow store
creates idempotently ([`clickhouse.go`](../internal/store/flowstore/clickhouse.go)).

- **Tenant first.** The table uses `PARTITION BY (tenant_id, toYYYYMMDD(ts))`.
  A fresh install runs migration 1 and then migration 2, and ends on a
  deduplicating `ReplacingMergeTree` with
  `ORDER BY (tenant_id, ts, exporter, src_addr, dst_addr, src_port, dst_port, protocol, row_id)`
  ([`clickhouse.go`](../internal/store/flowstore/clickhouse.go)). Think of one
  labeled drawer per tenant and day. A read for one tenant opens only that
  tenant's drawers, so the isolation rule holds below the query layer.
- **The first copy stays.** The bus can deliver a flow twice. The second copy may
  know less than the first, for example when the service catalog was not loaded
  yet, so ClickHouse keeps the first one in the raw and the hourly table
  ([`first_write.go`](../internal/store/flowstore/first_write.go),
  `TestReplayedFlowKeepsTheFirstCopysLabels`).
- **Retention.** `PROBECTL_FLOW_RETENTION_DAYS` sets a ClickHouse delete TTL
  (a time-to-live: ClickHouse deletes expired rows itself). `0` keeps flows
  forever, and the control plane logs a loud warning at boot when you choose
  that ([`builders.go`](../cmd/probectl-control/builders.go)). [Configuration](configuration.md)
  owns the default.
- **Hourly rollups.** `probectl_flow_rollups_hour` keeps tenant-scoped hourly
  bytes, packets and flow counts, so cost and trend views outlive the raw rows.
  A materialized view writes each rollup as raw rows arrive, so a rollup exists
  before its raw rows age out. Its partition leads with the tenant, and each
  rollup row keeps its contributing exporter. A controlled backfill appends
  still-retained raw input for one tenant and window. Stable row identities
  deduplicate repeated input. A catch-up never deletes the destination window,
  so aged-out raw rows cannot rebuild retained history
  ([`clickhouse.go`](../internal/store/flowstore/clickhouse.go)).
- **Rollup coverage.** A rollup row carries `coverage_version`. `1` means the
  complete retained input is present. `0` means only the original hourly
  fields and the hour resolution exist. The added exact columns inherit
  `PROBECTL_FLOW_RETENTION_DAYS`, and a tighter per-tenant retention clock
  clears them before raw deletion, which sets the rows back to `0`
  ([`explorer_rollup.go`](../internal/store/flowstore/explorer_rollup.go),
  [`explorer_plan_sql.go`](../internal/store/flowstore/explorer_plan_sql.go),
  [Data retention](data-retention.md)).
- **Coverage errors.** A query that asks for raw input that has expired, or a
  dimension or resolution the retained data cannot supply, returns
  `flow_query_coverage_unavailable`, not zero rows. [Explorer](explorer.md)
  owns the query contract.
- **Export.** A tenant export includes raw `flows.jsonl` and, when the table
  exists, `flow_rollups.jsonl`. The manifest carries a `retained_flows` count
  and a coverage marker for the rollup file. The two files overlap, so do not
  add their counts ([`export.go`](../internal/tenantlife/export.go)).
  [Data retention](data-retention.md) covers what a redacted bundle omits.
- **Memory store.** The default `PROBECTL_FLOWSTORE_MODE=memory` implements the
  same store contract in the control plane's memory, for a lightweight
  single-node deployment. `clickhouse` (with `PROBECTL_FLOWSTORE_URL`) is the
  production backend. The two share one local anomaly model, so both flag the
  same way.

In siloed or hybrid isolation, a tenant's rows go to that tenant's own
ClickHouse database. The store routes each tenant to its target. A routing
error fails closed, so a siloed tenant's rows never land in the shared table
([`clickhouse.go`](../internal/store/flowstore/clickhouse.go)).

## Query API

Four read endpoints serve this page's questions. All need the `flow.read`
permission, and the tenant comes from the authenticated principal, never from a
query parameter ([`v1.go`](../internal/control/v1.go)).

```text
GET /v1/flows/top?by=<facet>&window=1h&bucket=3m&limit=10&filter=protocol:ipfix&filter=port:443
GET /v1/flows/capacity?exporter=&direction=in|out&window=1h&bucket=3m
GET /v1/flows/anomalies?window=1h&bucket=3m&k=3&min_bps=1000
GET /v1/flows/ingest-quality?agent_id=&exporter=&protocol=&state=&limit=100
```

| Endpoint | What it returns | Defaults and bounds |
| --- | --- | --- |
| `/v1/flows/top` | Sampling-corrected bytes, packets and flow counts, grouped by `by`, highest first. The first six rows also carry bucketed history. | `window` 1h, `bucket` 3m, `limit` 10, capped at 1,000. |
| `/v1/flows/capacity` | Throughput per (exporter, interface) in bits and packets per second over time. `direction` picks the ingress or egress interface. | `direction` `in`. `bucket` is `window/20` with a one-minute floor. |
| `/v1/flows/anomalies` | Interfaces whose latest bucket departs from their own earlier buckets. | `k` 3, `min_bps` 1,000. Needs at least three training buckets plus the one under test. |
| `/v1/flows/ingest-quality` | Current per-exporter receipts from PostgreSQL. | `limit` 100, capped at 500. |

[`flows.go`](../internal/control/flows.go) and
[`store.go`](../internal/store/flowstore/store.go) set these bounds.

**Top talkers.** `by` accepts `src`, `dst`, `pair`, `src_asn`, `dst_asn`,
`as_name`, `src_country`, `dst_country`, `port`, `protocol`, `exporter` and
`site`. `pair` groups source to destination. `site` adds up the routers that the
tenant put at one site ([Connect a router](#connect-a-router)); a router without a
site stands for itself. Narrowing `filter=field:value` values
repeat, match exactly and combine with AND. `src` and `dst` also take a network,
as in `filter=dst:192.0.2.0/24`. ClickHouse receives each filter
value as a bound parameter, and only the allowlisted field name becomes SQL
structure. Two groupings choose one end of a flow: `as_name` groups by the
destination AS organization, falling back to the source, and `port` groups by
the service, the lower of the two ports. A client picks a high port for itself,
so a request to port 443 and its answer both count as 443, and `detail` says what
usually has that port, such as `HTTPS`
([`clickhouse.go`](../internal/store/flowstore/clickhouse.go),
[`service_names.go`](../internal/flow/service_names.go)). The public
`as_name` and `port` filters match either endpoint. The `group_as_name` and
`group_port` filters match the grouping key, so a native row action can select
exactly the aggregate it shows ([`store.go`](../internal/store/flowstore/store.go)).
Every ranked row and every time bucket also carries `exporter_count`, the
number of distinct exporters that saw it. The totals count traffic once that several
of them reported ([Traffic that passes several routers](#traffic-that-passes-several-routers)).
**Planes → Flow** ranks the same answer over the last 15 minutes to 7 days, with
average rates and a chart in bits per second. What it shows is in its address, and a
saved view of it opens with the time it is opened at. An average is taken over the time
that was measured, not over the whole window: after a day of use, "the last 7 days" is
one day of traffic, and the page says so. `measured_seconds` in the answer is that time;
`/v1/flows/peering-candidates` has it too. A stretch without any record is a gap in the
chart. The page offers a **View exporter**
or **View N exporters** action on a positive count, which switches the same query to `by=exporter` and
changes no total ([`messages.ts`](../web/src/i18n/messages.ts)). When a chart
holds a single time bucket, the plot pads the axis by 30 seconds on each side
for display only and adds no sample
([`TimeSeries.tsx`](../web/src/components/TimeSeries.tsx)).
[Explorer](explorer.md) owns the full filter vocabulary, saved views and the
native workspace.

**Anomalies.** The default model is `local-zscore-v1`. It judges each
interface's latest bucket against that interface's own history, never against
other links. It runs in the control plane, makes no network call, and refuses
to learn from a feature whose tenant differs from the query's tenant. The
response names the model, the training window and the feature citations. Both
store backends run the same detector
([`anomaly.go`](../internal/store/flowstore/anomaly.go),
[`model.go`](../internal/anomaly/model.go)).

**Ingest quality.** State is recalculated at read time. `ingest_running:false`
means this deployment has no receipt ledger connected, and the field appears on
`/top`, `/capacity` and `/anomalies` too. [Ingest flags](verdict-coverage.md)
explains how the console reads this flag. An empty `items` list with
`ingest_running:true` means no admitted exporter has been seen yet
([`flows.go`](../internal/control/flows.go)).

The command-line interface (CLI) covers the same reads:

```sh
probectl flow top --query by=dst_country --query filter=protocol:ipfix --query filter=port:443
probectl flow quality --query state=degraded --query protocol=ipfix
```

Human output of `flow top` says "observed by N exporters", or "exporter
identity unavailable" when the count is zero
([`generic.go`](../internal/cli/generic.go)). `--json` carries the exact `exporter_count`
([`cli_test.go`](../internal/cli/cli_test.go)). Capacity agreements and
forecasts live under `/v1/flows/capacity/...`:
[Capacity agreements](flow-capacity-agreements.md).

## Operations

- **Agent tools.** The `flow_explorer_*` and `flow_filter_*` [MCP](glossary.md#mcp)
  tools query and manage flow under the same tenant checks. [MCP](mcp.md)
  lists them ([`native_tools.go`](../internal/ai/mcp/native_tools.go)).
- **Stats line.** Every 60 seconds the collector logs `flow: collector stats`
  with packets, records, decode errors, template misses, queue drops, emit
  errors, source drops, dropped records, quality counters, evidence counters,
  routing-witness receipts and errors, and cached templates. `dropped_records` counts records lost after the emit
  retries ran out. Loss is never silent ([`collector.go`](../internal/flow/collector.go)).
  `packets` counts every datagram read, including ones the source list drops.
- **Emit retries.** A failed publish retries twice with jittered backoff. After
  that the batch is dropped and counted in `dropped_records`.
- **High volume.** Raise `PROBECTL_FLOW_READ_BUFFER_BYTES` (the kernel socket
  buffer that absorbs bursts) and `PROBECTL_FLOW_WORKERS` (readers per socket)
  first. The collector counts queue overflow and does not push back, because
  UDP senders never wait: back-pressure on a UDP reader only moves the drop
  into the kernel, where it is invisible.
- **Throughput gate.** `make test-performance` runs `TestHighVolumeDecode`
  with a 50,000 records-per-second floor ([`volume_test.go`](../internal/flow/volume_test.go),
  [`Makefile`](../Makefile)).
- **Service files and placement.** [Deploying agents](deploying-agents.md#flow-collector-probectl-flow-agent)
  covers where the collector sits and how to run it as a service.
  [`probectl-flow-agent.example.yml`](../deploy/agent/probectl-flow-agent.example.yml)
  shows every YAML key.

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| The collector exits with `tenant_id is required` | No `PROBECTL_FLOW_TENANT`. | Set the tenant. |
| The collector exits with `allowed_sources is required for non-loopback UDP listener` | A listener binds a non-loopback address with no source list. | Set `allowed_sources` or the matching `PROBECTL_FLOW_*_ALLOWED_SOURCES`, or disable the listener. |
| The collector exits with `a networked bus without TLS is refused` | `kafka` or `nats` mode without bus TLS. | Enable bus TLS ([Deploying agents](deploying-agents.md#packages-and-systemd)). |
| You are tempted to set `PROBECTL_FLOW_BUS_ALLOW_PLAINTEXT=true` to clear the refusal above | It is a developer-only switch that lets the collector publish to a networked bus without TLS. | Leave it off. Enable bus TLS instead. |
| A warning that the bus is the volatile in-process memory bus | `memory` bus mode on a standalone collector. | Use `kafka` or `nats`. The collector delivers nothing to the control plane in `memory` mode. |
| A router shows as **Not allowed** under Planes > Flow, or `source_drops` rises | It sends from an address that nobody allowed: it is neither in `allowed_sources` nor on the console's list. | If it is yours, choose **Allow** next to it, or add the address to that listener's `allowed_sources` and restart the collector. Otherwise find the unexpected sender. |
| `template_misses` rises for a v9 or IPFIX exporter | Data arrived before its template. | Wait for the exporter's template refresh, or shorten its refresh interval. |
| `decode_errors` rises for a very large exporter counter or sampling rate | Summed or scaled flow counters exceed `uint64`; the whole datagram is refused. | Check the exporter's counter and sampling configuration. A wrapped value is not stored as a small traffic estimate. |
| `queue_drops` rises | The decode queue is full. | Raise `PROBECTL_FLOW_READ_BUFFER_BYTES`, `PROBECTL_FLOW_WORKERS` and `PROBECTL_FLOW_QUEUE_SIZE`. [Configuration](configuration.md#flow-collector-probectl-flow-agent) has the defaults. |
| `dropped_records` rises | The bus is unreachable. | Fix the bus, then check the receipts for `degraded` with a bus-delivery action. |
| The control plane logs `REJECTED flow batch: tenant verification failed` | The collector is not registered for that tenant, the batch is on the wrong lane, or strict lanes forbid the shared lane. | [Register the collector](deploying-agents.md#register-bus-collectors) and use its lane. |
| `/v1/flows/*` returns an empty list with `ingest_running:false` | This deployment has no receipt ledger connected. | This is a deployment state, not a tenant with no traffic. |

## Sections that moved

These sections moved to pages that own them. The headings stay here so old
links still land.

### Native flow Explorer (preview)

Moved to [Native flow Explorer (preview)](explorer.md#native-flow-explorer-preview).

### Tenant tags and routing contexts

Moved to [Tenant tags and routing contexts](tenant-tags.md#tenant-tags-and-routing-contexts).

### Fresh NetBox tag preview

Moved to [Fresh NetBox tag preview](tenant-tags.md#fresh-netbox-tag-preview).

### Tag value and page budgets

Moved to [Tag value and page budgets](tenant-tags.md#tag-value-and-page-budgets).

### Current tags on synthetic results

Moved to [Current tags on synthetic results](tenant-tags.md#current-tags-on-synthetic-results).

### Original routing capture references — implementation preview

Moved to [Original routing capture references — implementation preview](flow-routing-and-peering.md#original-routing-capture-references--implementation-preview).

### Local IX membership input

Moved to [Local IX membership input](flow-routing-and-peering.md#local-ix-membership-input).

### Recorded capacity agreements (preview)

Moved to [Recorded capacity agreements (preview)](flow-capacity-agreements.md#recorded-capacity-agreements-preview).

### Cloud flow logs

Moved to [Cloud flow logs](flow-cloud-logs.md#cloud-flow-logs).
