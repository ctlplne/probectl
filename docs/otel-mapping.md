# Canonical signal → OpenTelemetry mapping

> - **Kind:** Reference
> - **What it is:** The table of which [OpenTelemetry](glossary.md#opentelemetry) (OTel) attribute name each field of each probectl signal becomes, how the metric and label names in the time-series store derive from it, and which of these mappings a running code path uses today.
> - **Why it exists:** A signal is only portable if its field names are the standard ones. This page lets you check, signal by signal, that probectl uses an OpenTelemetry name where one exists and a `probectl.*` name where none does, so you can write queries, dashboards and collector rules against stable names.
> - **Use it when:** You build a query or [alert](glossary.md#alert) on probectl data, review what an exported or stored signal carries, add a field to a signal, or debug a label that is missing from a metric.
> - **Read before:** [Glossary](glossary.md), for the terms used below.
> - **Read after:** [OTLP](otlp.md), for the receiver, tokens, export and dead-letter topics that carry these attributes, and [Configuration](configuration.md), for every setting.

## What the page maps

Three words first.

- An **attribute** is one key and value on a signal, such as `server.address=www.example.com`.
- OpenTelemetry's **semantic conventions** are its published dictionary of standard attribute names. probectl pins version 1.27.0 of that dictionary
  (`SemConvVersion` in [`conventions.go`](../internal/otel/conventions.go)).
- A **resource** is the set of attributes that says who produced a signal (which [tenant](glossary.md#tenant), which agent) rather than what the signal says.

probectl models exported signal attributes on these conventions. The probe result retains legacy `voice.*` and `a2a.*` keys for its local UI and mesh checks; the [OTLP](glossary.md#otlp) resource maps those keys into the `probectl.*` namespace. The OTLP layer is in [OTLP](otlp.md); this page owns the exported names.

## How it works

Each signal has one mapping function in [`internal/otel`](../internal/otel/) that turns a protobuf message into a map of attribute names to string values. Three rules apply to every function:

1. **Name rule.** An attribute is an OpenTelemetry standard name, an [ECS](glossary.md#cef-and-ecs) (Elastic Common Schema) name where OpenTelemetry has none, or a name in the `probectl.*` namespace. OpenTelemetry defines no tenancy attribute, so tenant and agent identity are `probectl.tenant.id` and `probectl.agent.id`.
2. **Tenant rule.** Every mapping writes `probectl.tenant.id`. The tenant is the outermost scope ([tenant isolation](isolation.md)).
3. **Omit rule.** Typed optional fields are left out when empty or zero. A declared free-form probe attribute keeps its supplied value, including an empty string.

Each file registers its keys into the shared `KnownAttributes` set. The Result keys are in the set's literal in `conventions.go`; a separate frozen result-key set prevents a probe from emitting another plane's keys or arbitrary agent keys. Other files add their own keys from an `init` function. [`TestAllSignalMappingsConform`](../internal/otel/conformance_test.go) checks representative signals, and negative result tests inject an unregistered key, a forged tenant key, and the shipped voice/A2A aliases. A new field in another plane still needs its conformance example populated to be checked.

### Which mappings a running path uses

A mapping can exist and be tested without any running component calling it. At this commit:

| Signal | Mapping function | Called by a running path |
| --- | --- | --- |
| Result | `ResultAttributes` | Yes: time-series labels ([`pipeline/convert.go:40`](../internal/pipeline/convert.go)) and OTLP export ([`otlp/convert.go:41`](../internal/otel/otlp/convert.go)) |
| Device metric | `DeviceMetricAttributes` | Yes: [`pipeline/device.go:327`](../internal/pipeline/device.go) |
| Entity fault | `EntityFaultAttributes` | Yes: [`agenttransport/entity_fault.go:78`](../internal/agenttransport/entity_fault.go) |
| [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) flow | `FlowAttributes` | No. Only the unexported converter `flowResourceMetrics` ([`convert.go:47`](../internal/otel/otlp/convert.go)) calls it, and only tests call that |
| eBPF [L7](glossary.md#l4-and-l7) call | `L7CallAttributes` | No. Same: `l7CallResourceMetrics` ([`convert.go:56`](../internal/otel/otlp/convert.go)) |
| [BGP](glossary.md#bgp) (Border Gateway Protocol) event | `BGPEventAttributes` | No. Same: `bGPEventResourceMetrics` ([`convert.go:66`](../internal/otel/otlp/convert.go)) |
| Device and cloud flow | `netFlowAttributes` (unexported) | No. Only the conformance test calls it |
| Path | `pathAttributes` (unexported) | No. Only the conformance test calls it |

For the rows marked No, the names below are defined and tested, but no running path exports them. The conformance test ([`conformance_test.go`](../internal/otel/conformance_test.go)) calls `L7CallAttributes` only with a [gRPC](glossary.md#grpc) call; the [Kafka](glossary.md#kafka), [DNS](glossary.md#dns), [PostgreSQL](glossary.md#postgres) and MySQL rows are tested in [`l7_test.go`](../internal/otel/l7_test.go). Only probe results are converted by these mappings for export ([`pipeline/resultexport.go:129`](../internal/pipeline/resultexport.go)). Received OTLP metric requests are forwarded without these mappings ([`pipeline/otlpexport.go:123`](../internal/pipeline/otlpexport.go)); see [OTLP](otlp.md).

## A running example: one probe result

The commands below were run at this commit with a throwaway program, compiled through `go run -overlay` so no file was added to the repository. The input is one [HTTP](glossary.md#http) (Hypertext Transfer Protocol) probe result for tenant `11111111-1111-4111-8111-111111111111`, agent `agent-branch-1`, target `www.example.com:443` (`network_transport=tcp`, `network_protocol_name=https`), success, `duration_nano=120000000` (120 ms), one custom metric `rtt.avg.ms=12.5`, and the attributes `probectl.test.id=t-checkout`, `http.response.status_code=200` and a spoofed `probectl.tenant.id=spoof`.

What happens inside, in order:

1. `ResultAttributes` ([`conventions.go`](../internal/otel/conventions.go)) copies typed fields to their standard names, admits only declared result attributes, maps legacy voice/A2A keys to `probectl.*`, and writes the three identity keys from the Result's own fields.
2. `ResultToSeries` ([`pipeline/convert.go:39`](../internal/pipeline/convert.go)) turns the result into time series and keeps five attributes as labels.
3. `MetricsForResult` ([`otlp/convert.go:86`](../internal/otel/otlp/convert.go)) turns the same result into an OTLP metrics request.

What you see for step 1 (the spoofed tenant is ignored, because identity keys cannot be overridden by an attribute of the same name):

```text
http.response.status_code=200
network.protocol.name=https
network.transport=tcp
probectl.agent.id=agent-branch-1
probectl.canary.type=http
probectl.tenant.id=11111111-1111-4111-8111-111111111111
probectl.test.id=t-checkout
server.address=www.example.com
server.port=443
```

For step 2 (the label map is wrapped here for reading; the program printed one line per series):

```text
probectl_probe_success          value=1
probectl_probe_duration_seconds value=0.12
probectl_probe_rtt_avg_ms       value=12.5
  labels on each: agent_id=agent-branch-1 canary_type=http
                  server_address=www.example.com test_id=t-checkout
                  tenant_id=11111111-1111-4111-8111-111111111111
```

For step 3:

The first line is schema URL, scope name, scope version. Each later line is metric name, then unit (the `1` is the unit, not a value; `probectl.metric.rtt.avg.ms` has no unit):

```text
https://opentelemetry.io/schemas/1.27.0 probectl 1.27.0
probectl.probe.duration ns
probectl.probe.success 1
probectl.metric.rtt.avg.ms
```

Two things to notice. The time-series names (`probectl_probe_*`) and the OTLP names (`probectl.probe.*`, `probectl.metric.*`) are different spellings of the same data. And the `error_message` text (set to `none` in this input) appears in neither output, as the Result table below explains.

## Result (`probectl.result.v1.Result`)

The probe result: the active-testing signal from a [canary](glossary.md#canary). Mapping: `ResultAttributes` in [`conventions.go`](../internal/otel/conventions.go). Fields: [`result.proto`](../proto/probectl/result/v1/result.proto).

| Proto field | Attribute or role | Notes |
| --- | --- | --- |
| `tenant_id` | resource `probectl.tenant.id` | Always written. Has no OpenTelemetry equivalent |
| `agent_id` | resource `probectl.agent.id` | Always written |
| `canary_type` | `probectl.canary.type` | Always written. `icmp`, `tcp`, `udp`, `http`, `dns` and so on |
| `server_address` | `server.address` | The probed target. Omitted when empty |
| `server_port` | `server.port` | Omitted when 0 |
| `network_transport` | `network.transport` | `tcp`, `udp` or `icmp`. Omitted when empty |
| `network_protocol_name` | `network.protocol.name` | `http`, `dns` and so on. Omitted when empty |
| `attributes{}` | declared result keys only; voice/A2A aliases normalized | See below. Raw [API](glossary.md#api) results retain their original map |
| `start_time_unix_nano` | metric timestamp | Nanosecond epoch. Used on the OTLP side, not as an attribute |
| `duration_nano` | duration | Series `probectl_probe_duration_seconds`; OTLP `probectl.probe.duration` in `ns` |
| `success` | outcome | Series `probectl_probe_success` (1 or 0); OTLP `probectl.probe.success` |
| `metrics{}` | one data point per entry | Series `probectl_probe_<name>`; OTLP `probectl.metric.<name>` |
| `error_message` | none | The failure detail the [API](glossary.md#api) surfaces ([`resultview.go:269`](../internal/control/resultview.go), [`endpointview.go:100`](../internal/control/endpointview.go)); the conventions layer does not promote it to an `error.message` attribute |

**The `attributes{}` map.** `ResultAttributes` admits only the declared Result keys below. An unregistered key is omitted from the OTLP resource even when it starts with `probectl.` or names another [telemetry plane](glossary.md#telemetry-plane). The typed Result identity overwrites `probectl.tenant.id`, `probectl.agent.id` and `probectl.canary.type`; a canary cannot replace the tenant resource attribute. Raw result details retain their original keys for the local UI and A2A mesh verifier. Shipped `voice.*` and `a2a.*` keys become `probectl.voice.*` and `probectl.a2a.*` only in the mapped resource; a supplied canonical key takes precedence over its legacy alias. The conformance and negative tests cover declared keys, the aliases, unregistered keys and tenant identity.

| Family | Registered keys |
| --- | --- |
| Test definition | `probectl.test.id` (stable join to the test definition; also the `test_id` label), `probectl.test.interval_seconds` (effective interval on the agent; not a label) |
| Network peer | `network.peer.address`, `network.peer.port`, `network.protocol.version` |
| HTTP | `http.response.status_code`, `http.request.method`, `url.full` |
| [TLS](glossary.md#tls) (Transport Layer Security) | `tls.protocol.version`, `tls.cipher.suite`, `probectl.tls.resumed`, `probectl.tls.verification_disabled`, `probectl.tls.server.verified`, `.subject`, `.issuer`, `.not_before`, `.not_after`, `.san`, `.chain`, `.cert` (each under `probectl.tls.server.`) |
| [ICMP](glossary.md#icmp) (Internet Control Message Protocol) | `probectl.icmp.mode`, `probectl.icmp.dropped_seqs`, `probectl.icmp.drop_send_offsets_ms` |
| [DNS](glossary.md#dns) (Domain Name System) | `probectl.dns.rcode`, `.answer`, `.dnssec`, `.trace`, `.qtype`, `.transport`, `.mode`, `.server` (each under `probectl.dns.`) |
| Voice | `probectl.voice.codec`, `.model`, `.method`, `.one_way_estimate`, `.jitter_buffer_ms` (each under `probectl.voice.`) |
| Agent-to-agent | `probectl.a2a.role`, `.mode`, `.peer_agent_id` (each under `probectl.a2a.`) |

Source: [`conventions.go`](../internal/otel/conventions.go).

## Time-series metric and label schema

`ResultToSeries` ([`pipeline/convert.go`](../internal/pipeline/convert.go)) writes through [`internal/store/tsdb`](../internal/store/tsdb/). A time series is one metric name plus one exact label combination, tracked over time.

| Series | Value |
| --- | --- |
| `probectl_probe_success` | 1 on success, 0 on failure |
| `probectl_probe_duration_seconds` | `duration_nano` divided by 1e9 |
| `probectl_probe_<metric>` | one series per `metrics{}` entry; every character that is not a letter, digit or underscore becomes `_` (`rtt.avg.ms` becomes `rtt_avg_ms`) |

Five labels exist, from this map in [`convert.go:23-34`](../internal/pipeline/convert.go):

| Label | From attribute |
| --- | --- |
| `tenant_id` | `probectl.tenant.id` |
| `agent_id` | `probectl.agent.id` |
| `canary_type` | `probectl.canary.type` |
| `server_address` | `server.address` |
| `test_id` | `probectl.test.id`, when the result carries one |

The label set is deliberately small because of **cardinality**: the number of distinct values a label takes. Every new value creates a new series. `test_id` is bounded by the number of test definitions. It exists because `server.address` is the host, so two definitions against one host (for example `/checkout` and `/` on `example.com`) collapsed into one series whose values interleaved, so no rule could tell them apart. With `test_id` there is one series per agent and definition ([`convert.go:28-32`](../internal/pipeline/convert.go)). The effective interval stays an attribute, not a label, so it does not multiply series; the native cadence read model consumes it ([`control/coverage.go:356`](../internal/control/coverage.go), set by the agent at [`agent/host.go:282`](../internal/agent/host.go)). `tenant_id` is a label in pooled mode, and query-time tenant scoping enforces isolation at the time-series store (comment at [`convert.go:20-22`](../internal/pipeline/convert.go)).

## OTLP export of a result

`MetricsForResult` builds an OTLP metrics request. Every attribute from `ResultAttributes` becomes a resource attribute, and three kinds of metric carry the values. All are gauges ([`otlp/convert.go:31-42`](../internal/otel/otlp/convert.go)):

| OTLP metric | Unit | Value |
| --- | --- | --- |
| `probectl.probe.duration` | `ns` | `duration_nano` |
| `probectl.probe.success` | `1` | 1 or 0 |
| `probectl.metric.<name>` | none | the `metrics{}` entry, with the original dots kept |

The resource and the scope both carry the schema URL `https://opentelemetry.io/schemas/1.27.0`, and the scope is named `probectl` with version `1.27.0`, so a collector can tell which convention version the keys follow. When the project adopts a newer convention version, it changes the one `SemConvVersion` constant ([`conventions.go:23-32`](../internal/otel/conventions.go)); `TestExportedOTLPCarriesSchemaURL` ([`schemaurl_test.go`](../internal/otel/otlp/schemaurl_test.go)) fails if the emitted URL drifts from it. [OTLP](otlp.md) covers the exporter, endpoints and delivery.

## eBPF flow (`probectl.ebpf.v1.Flow`)

The host and layer-4 signal from the [eBPF](glossary.md#ebpf) agent. Mapping: `FlowAttributes` in [`flow.go`](../internal/otel/flow.go). Not exported today (see [the table above](#which-mappings-a-running-path-uses)). Empty strings and zero ports are omitted.

| Proto field | Attribute |
| --- | --- |
| `tenant_id`, `agent_id` | `probectl.tenant.id`, `probectl.agent.id` |
| `host` | `host.name` |
| `source_address`, `source_port` | `source.address`, `source.port` |
| `destination_address`, `destination_port` | `destination.address`, `destination.port` |
| `network_transport`, `network_type` | `network.transport`, `network.type` |
| `direction` | `network.io.direction` |
| `process_name`, `container_id` | `process.executable.name`, `container.id` |

The converter would also emit `probectl.flow.bytes` (unit `By`) and `probectl.flow.packets` as monotonic cumulative sums ([`convert.go:44-53`](../internal/otel/otlp/convert.go)). The fields `pid`, `workload` and `state` have no attribute.

## eBPF L7 call (`probectl.ebpf.v1.L7Call`)

One application-protocol call, captured before encryption. A **layer-7** ([L7](glossary.md#l4-and-l7)) call is one request and response at the application layer. Mapping: `L7CallAttributes` in [`l7.go`](../internal/otel/l7.go), chosen by the `protocol` field. Not exported today.

| `protocol` | Attributes written | Source field |
| --- | --- | --- |
| `http1`, `http2` | `http.request.method`, `url.path`, `http.response.status_code` | `method`, `resource`, `status` |
| `grpc` | `rpc.system=grpc`, `rpc.method`, `rpc.grpc.status_code` | `method`, `status` |
| `dns` | `dns.question.name`, `dns.response.code` | `resource`, `status` |
| `kafka` | `messaging.system=kafka`, `messaging.operation.name`, `messaging.destination.name` | `method`, `resource` |
| `postgresql`, `mysql` | `db.system.name` (the protocol), `db.operation.name`, `db.response.status_code`; `db.query.text` only when the resource is retained under explicit `full` capture | `method`, `resource`, `status` |

Every call also carries `probectl.tenant.id`, `probectl.agent.id` and `network.protocol.name` (the protocol itself). `probectl.l7.encrypted=true` is added when the call was captured through a library hook (a probe on a function of a userspace TLS library) that reads the plaintext before the library encrypts it. The converter would add `probectl.l7.duration` (`ns`) and `probectl.l7.error` as gauges.

## Device and cloud flow — NetFlow / IPFIX / sFlow / cloud flow logs (`probectl.flow.v1.FlowRecord`)

The passive flow-plane signal ([Flow](flow.md)): one record per flow that a router, switch or cloud flow-log export emitted, in [NetFlow, IPFIX or sFlow](glossary.md#netflow) format (IPFIX is [IP](glossary.md#ip) Flow Information Export). Mapping: `netFlowAttributes` in [`netflow.go`](../internal/otel/netflow.go). Not exported today. The five-tuple reuses the `source.*`, `destination.*` and `network.*` keys the eBPF mapping registers. Flow-export details have no OpenTelemetry name and use `probectl.flow.*`. Autonomous-system (AS) and geography enrichment use the ECS names, because ECS already names them. Empty strings and zero values are omitted.

| Proto field | Attribute | Notes |
| --- | --- | --- |
| `tenant_id`, `agent_id` | `probectl.tenant.id`, `probectl.agent.id` | |
| `exporter_address` | `probectl.flow.exporter.address` | the device that sent the datagram |
| `flow_protocol` | `probectl.flow.protocol` | `netflow5`, `netflow9`, `ipfix` or `sflow5` |
| `source_address`, `source_port` | `source.address`, `source.port` | |
| `destination_address`, `destination_port` | `destination.address`, `destination.port` | |
| `network_transport`, `network_type` | `network.transport`, `network.type` | |
| `input_interface`, `output_interface` | `probectl.flow.interface.in`, `probectl.flow.interface.out` | the exporter's interface index values |
| `sampling_rate` | `probectl.flow.sampling.rate` | 1 means unsampled |
| `source_asn`, `source_as_name`, `source_country` | `source.as.number`, `source.as.organization.name`, `source.geo.country.iso_code` | ECS names |
| `destination_asn`, `destination_as_name`, `destination_country` | `destination.as.number`, `destination.as.organization.name`, `destination.geo.country.iso_code` | ECS names |

## Device telemetry (`probectl.device.v1.DeviceMetric`)

The [SNMP](glossary.md#snmp) (Simple Network Management Protocol) and [gNMI](glossary.md#gnmi) (gRPC Network Management Interface) sample from the device plane ([Device telemetry](device-telemetry.md)). Mapping: `DeviceMetricAttributes` in [`device.go`](../internal/otel/device.go). OpenTelemetry has no convention for network-device telemetry, so identity uses `probectl.device.*`. The metric names (for example `probectl.device.if.in.octets`) are probectl-owned for the same reason.

| Proto field | Attribute | Notes |
| --- | --- | --- |
| `tenant_id` | `probectl.tenant.id` | always written |
| `agent_id` | `probectl.agent.id` | omitted when empty |
| `device_address` | `probectl.device.address` | |
| `device_name` | `probectl.device.name` | |
| `source` | `probectl.device.source` | `snmp` or `gnmi` |
| `if_index`, `if_name` | `probectl.device.interface.index`, `probectl.device.interface.name` | omitted for a device-wide sample |
| `component` | `probectl.device.component.name` | |
| `physical_channel` | `probectl.device.component.physical_channel` | |

The pipeline adds five more attributes when all three conditions hold: the sample carries an SNMP metric source, `source` is `snmp`, and `device.ValidSNMPMetricSource` accepts the name, unit, profile, system object ID, MIB object and OID: `probectl.device.snmp.profile`, `.system_object_id`, `.mib_object`, `.object_oid` and `.unit` ([`pipeline/device.go:327-335`](../internal/pipeline/device.go)).

## BGP event (`probectl.bgp.v1.BGPEvent`)

BGP ([Border Gateway Protocol](glossary.md#bgp)) has no OpenTelemetry convention, so the routing signal uses `probectl.bgp.*`. Mapping: `BGPEventAttributes` in [`bgp.go`](../internal/otel/bgp.go). Not exported today.

| Proto field | Attribute | Notes |
| --- | --- | --- |
| `tenant_id` | `probectl.tenant.id` | |
| `event_type` | `probectl.bgp.event_type` | enum name without its prefix, lower case |
| `severity` | `probectl.bgp.severity` | same rule |
| `confidence` | `probectl.bgp.confidence` | always written, shortest decimal form |
| `prefix` | `probectl.bgp.prefix` | |
| `new_origin_asn` | `probectl.bgp.origin_asn` | omitted when 0 |
| `peer_asn` | `probectl.bgp.peer_asn` | omitted when 0 |
| `rpki_status` | `probectl.bgp.rpki_status` | enum name, lower case; [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) is the registry of which AS may originate which prefix |
| `collector` | `probectl.bgp.collector` | |
| `peer_address` | `network.peer.address` | the one standard key the mapping reuses |

An enum whose value is `UNSPECIFIED` is omitted. The mapping does not write `probectl.agent.id`. The converter would add one gauge, `probectl.bgp.event`, with value 1.

## Sender-bound entity fault (`SubmitEntityEvidence`)

An evidence collector reports a fault it observed, such as a device that stopped answering polls. The [control plane](glossary.md#control-plane) maps the validated fault at its first emission into the [incident](glossary.md#incident) stream. Mapping: `EntityFaultAttributes` in [`entity_fault.go`](../internal/otel/entity_fault.go), called from [`agenttransport/entity_fault.go:78`](../internal/agenttransport/entity_fault.go).

| Source | Attribute | Notes |
| --- | --- | --- |
| the live [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) peer | `probectl.tenant.id`, `probectl.agent.id` | never from the payload |
| the validated observation | `probectl.entity.fault.observation_id`, `probectl.entity.fault.kind`, `probectl.entity.source.kind` | names in [`entity/fault.go:23-25`](../internal/entity/fault.go) |
| kind `device.poll_failed` | `probectl.device.address`, and `probectl.device.source=snmp` | |
| kind `flow.exporter_silent` | `probectl.flow.exporter.address` | |

The configured source reference stays in the tenant's receipt store and is not copied into the attribute map. These identifiers are incident evidence inside the tenant. They are never metric labels: the code comment on `EntityFaultAttributes` says so.

Two producers exist: devices ([`device/entity_evidence.go:164`](../internal/device/entity_evidence.go)) and flow exporters ([`flow/entity_evidence.go:245`](../internal/flow/entity_evidence.go)). Fault validation (`FaultObservation.Normalize`) accepts only those two kinds, and a [BMP](glossary.md#bmp) (BGP Monitoring Protocol) fault claim fails closed: the case "BMP without router-origin proof" in `TestFaultObservationRefusesCrossFamilyAndNonAddressTargets` ([`fault_test.go:27`](../internal/entity/fault_test.go)) shows that `bgp.peer_down` from a BMP source is refused. Flow and device fault producers exist; a BMP producer does not.

## Path / traceroute (`PathSummary`)

Mapping: `pathAttributes` in [`path.go`](../internal/otel/path.go), over the `PathSummary` input type. Not exported today.

| `PathSummary` field | Attribute | Notes |
| --- | --- | --- |
| `TenantID` | `probectl.tenant.id` | |
| `Target` | `probectl.path.target` | omitted when empty |
| `TargetIP` | `destination.address` | the standard key; omitted when empty |
| `Mode` | `probectl.path.mode` | omitted when empty |
| `HopCount` | `probectl.path.hop_count` | always written |
| `DestinationReached` | `probectl.path.destination_reached` | `true` or `false`, always written |

## Conformance

`TestAllSignalMappingsConform` ([`conformance_test.go`](../internal/otel/conformance_test.go)) holds these mappings to the name rule and the tenant rule: the Result (five variants, including the ICMP, DNS, HTTP with TLS and voice canary attribute sets), eBPF flow, L7, BGP, path, device, entity fault (both kinds) and device flow. It runs in the Go test job and passes at this commit (`go test ./internal/otel/`). It checks only the example inputs it builds. A new field is caught only when the example populates it.

The OTLP layer, [`internal/otel/otlp`](../internal/otel/otlp/), turns these attribute sets into OTLP `ResourceMetrics`. [OTLP](otlp.md) covers that side.

## Native flow explorer self-observability

The control plane measures its own flow-query services and exposes the result as [Prometheus](glossary.md#prometheus) text on `GET /metrics`, which needs the scrape token (`PROBECTL_METRICS_SCRAPE_TOKEN`, see [Configuration](configuration.md)). The code declares an OpenTelemetry name for each instrument ([`flow_explorer.go`](../internal/otel/flow_explorer.go)), and the control plane registers the Prometheus spelling ([`control/explorer_flow_metrics.go:30-48`](../internal/control/explorer_flow_metrics.go)). The metrics register on the control plane's existing metrics registry. These are service-level measurements of the application's own operations, not database client durations.

For each operation `<op>`, three instruments exist:

| OTel name | Instrument and unit | Prometheus series |
| --- | --- | --- |
| `probectl.flow.explorer.<op>.operations` | monotonic counter, `{operation}` | `probectl_flow_explorer_<op>_operations_total{outcome=...}` |
| `probectl.flow.explorer.<op>.duration` | histogram, `s` | `probectl_flow_explorer_<op>_duration_seconds` (`_bucket`, `_sum`, `_count`) |
| `probectl.flow.explorer.<op>.active` | gauge of in-flight work, `{operation}` | `probectl_flow_explorer_<op>_active` |

The `outcome` label is `probectl.flow.explorer.outcome` in OpenTelemetry naming ([`flow_explorer.go:24-25`](../internal/otel/flow_explorer.go)).

**Operations.** The registered operations are `plan`, `query`, `comparison`, `page`, `comparison_page`, `csv_prepare`, `peering_estimate`, `capacity_bill_check`, `capacity_forecast`, `topology_failure`, `routing_transfer_estimate`, `incident_impact`, `change_effects` and `carrier_sla_calculate`. Internal comparison and coverage passes add no logical queries ([`flow_explorer.go`](../internal/otel/flow_explorer.go), tested by `TestFlowExplorerMetricNamesStayBoundedAndDistinctFromDatabase`). Any other name does not map and cannot create a new metric name.

**Outcomes.** There are seven: `success`, `validation`, `budget`, `coverage`, `canceled`, `unavailable` and `authorization`. The control plane picks one from the error ([`explorer_flow_metrics.go:68-95`](../internal/control/explorer_flow_metrics.go)):

| Outcome | When |
| --- | --- |
| `success` | no error |
| `canceled` | the request context was canceled |
| `budget` | the deadline passed, the explorer or snapshot cost budget refused, or the error code is a flow query budget, quota or too-large code |
| `coverage` | the flow query coverage code |
| `validation` | validation, bad request, not found or conflict codes |
| `authorization` | unauthorized, forbidden, or a suspended, offboarded or quarantined tenant |
| `unavailable` | anything else |

`budget` counts service cost refusals; it is not a scanned-bytes measurement ([`explorer_flow_metrics.go:77-84`](../internal/control/explorer_flow_metrics.go), [`flow_explorer.go:9-10`](../internal/otel/flow_explorer.go)). If the context is canceled or past its deadline when the operation ends, the outcome is `canceled` or `budget` even if the public error was a different one.

**Buckets and series count.** The duration buckets are 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30 and 60 seconds, plus `+Inf` ([`flow_explorer.go:42-46`](../internal/otel/flow_explorer.go), [`histogram.go:83`](../internal/metrics/histogram.go)). Each operation therefore emits 22 series per process: 7 outcome counters, 12 buckets, the sum, the count and 1 gauge. Only counts are kept, not request samples ([`flow_explorer.go:42-43`](../internal/otel/flow_explorer.go)). The count does not depend on how many tenants or queries exist.

**Routing transfer estimates.** `routing_transfer_estimate` is recorded for REST ([`routing_transfer_api.go:73,101-102`](../internal/control/routing_transfer_api.go)), native [MCP](glossary.md#mcp) ([`mcp_routing_transfer.go:48`](../internal/control/mcp_routing_transfer.go)) and review preparation ([`routing_transfer_dryrun.go:85`](../internal/control/routing_transfer_dryrun.go)).

**What labels never carry.** The only label is `outcome`. `TestNativeFlowMetricsSharedServicesStayTenantFreeAndCountOnce` scrapes the endpoint after queries from two tenants and fails if a tenant identifier, a request value or `tenant_id=` appears.

## Limits and failure modes

- **A registered name is not an emitted name.** Rows marked "Not exported today" are defined and tested, but nothing running produces them as OTLP.
- **Unregistered canary keys stay in the raw result, not OTLP.** The mapping admits only declared Result keys. Add a new emitted key to the result registry and its negative/conformance tests before relying on it in an exported dashboard.
- **No `error.message`.** A failure text is on the Result but in no attribute.
- **Missing label.** A series has `test_id` only when the Result carries `probectl.test.id`.
- **Unknown operation names.** `beginFlowOperation` returns a no-op for an operation outside `FlowExplorerOperations()` so caller-supplied names cannot create unbounded metric series ([`explorer_flow_metrics.go`](../internal/control/explorer_flow_metrics.go)). The three incident, change and carrier services above are registered and counted.
