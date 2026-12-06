# Telemetry planes

> - **Kind:** Concept
> - **What it is:** The model behind probectl's five [telemetry planes](../glossary.md#telemetry-plane): active (synthetic) tests, [BGP](../glossary.md#bgp) routing, flow, device telemetry and [eBPF](../glossary.md#ebpf) host telemetry. For each plane it says what it measures, where its [sensor](../glossary.md#sensor) sits, what the sensor sends and what you get back.
> - **Why it exists:** A network can look healthy to one kind of measurement while another kind shows the fault. probectl collects five kinds on purpose, keeps each one's data bound to one [tenant](../glossary.md#tenant), and joins them into one [incident](../glossary.md#incident). You need the model before you choose sensors or read an incident.
> - **Use it when:** You are new to probectl, you are deciding which sensors a site needs, or you are asking why one incident shows evidence from several kinds of measurement.
> - **Read before:** [Architecture](../architecture.md), for the parts every plane shares: the [control plane](../glossary.md#control-plane), the stores and the [message bus](../glossary.md#message-bus).
> - **Read after:** [Deploying agents and collectors](../deploying-agents.md), to place the sensors, and the page for each plane: [Active testing](active-testing.md), [BGP](../bgp.md), [Flow](../flow.md), [Device telemetry](../device-telemetry.md) and [eBPF host agent](../ebpf-agent.md).

## What a telemetry plane is

A **telemetry plane** is one kind of measurement. Each plane has its own
sensors, its own data and its own questions it can answer. The product
contract lists five, and marks every one `delivered`
([`product-contract.json`](../contract/product-contract.json), the `planes`
list).

Think of five witnesses to the same traffic jam. One drives the road on a
schedule and times the trip. One reads the map the whole region agrees on.
One counts the cars that passed each junction. One reads each junction's own
gauges. One watches from inside each car. Each one is right about its own
view, and none of them sees the whole jam alone.

| Plane | Sensor | Transport to the control plane |
| --- | --- | --- |
| Active / synthetic | `probectl-agent` | [mTLS](../glossary.md#mtls) stream |
| BGP / routing | Python BGP analyzer, and `probectl-bmp-listener` for routers that export [BMP](../glossary.md#bmp) (BGP Monitoring Protocol) | Message bus |
| Flow | `probectl-flow-agent` | Message bus |
| Device telemetry | `probectl-device-agent` | Message bus |
| eBPF host / [L7](../glossary.md#l4-and-l7) | `probectl-ebpf-agent` | Message bus |

[Deploying agents](../deploying-agents.md#choose-the-sensors-for-a-site) has
the full sensor table with placement and privilege. For BGP and endpoint
sensors see [Deploying BGP monitoring](../bgp-deploy.md) and
[Endpoint deployment](../endpoint-deploy.md).

## How every plane reaches the control plane

The control plane never measures your network itself. It consumes what
sensors send, and a sensor ships in one of two ways
([Deploying agents](../deploying-agents.md#how-a-sensor-reaches-the-control-plane)
owns the detail):

1. **Streaming over [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls)).** The sensor holds a connection to the control plane's agent listener. Both ends present certificates, and the control plane reads the tenant from the certificate, never from the payload. `probectl-agent` ships this way. The control plane then publishes each result onto the bus itself ([`service.go`](../../internal/agenttransport/service.go)).
2. **Publishing to the message bus.** The sensor writes records to a topic on [Kafka](../glossary.md#kafka) or [NATS](../glossary.md#nats), and a control-plane consumer reads them. The flow, device and eBPF sensors, and the [BMP](../glossary.md#bmp) listener, ship this way. Every record carries a `tenant_id` and an `agent_id`. The flow, device and [NDR](../glossary.md#ndr) (network detection and response) consumers check each pair against the registry ([`flow.go`](../../internal/pipeline/flow.go), [`device.go`](../../internal/pipeline/device.go), [`ndr.go`](../../internal/control/ndr.go)). [Deploying agents](../deploying-agents.md#register-bus-collectors) owns registration. On a siloed tenant's own lane, the flow consumer overwrites the payload's tenant with the lane's ([`flow.go`](../../internal/pipeline/flow.go)).

Each plane has its own topic and its own consumers. The full topic table
is in [Deploying agents](../deploying-agents.md#bus-topics). Defaults for
the bus and the stores are in [Configuration](../configuration.md).

| Plane | Topic the data rides | What the control plane does with it |
| --- | --- | --- |
| Active / synthetic | `probectl.network.results` | The result consumer writes metrics to the time-series database ([`consumer.go`](../../internal/pipeline/consumer.go)). A result fan decodes each message once for the threat-intel, TLS-posture, NDR [DNS](../glossary.md#dns), outage and similar consumers ([`resultfan.go`](../../internal/control/resultfan.go)). The [SLO](../glossary.md#slo) (service level objective) consumer subscribes on its own ([`sloapi.go`](../../internal/control/sloapi.go)). The [alert](../glossary.md#alert) evaluator is not a topic subscriber: it queries the stored series. |
| BGP / routing | `probectl.bgp.events` | The incident correlator and the topology builder read it ([`incidents.go`](../../internal/control/incidents.go), [`topologyapi.go`](../../internal/control/topologyapi.go)). |
| Flow | `probectl.flow.events` | The flow consumer verifies the tenant, enriches once, and inserts rows into the flow store: [ClickHouse](../glossary.md#clickhouse) in production, memory by default ([`flow.go`](../../internal/pipeline/flow.go), [`store.go`](../../internal/store/flowstore/store.go)). |
| Device telemetry | `probectl.device.metrics`, plus counter, neighbor, collection-outcome and trap lanes | The device consumer writes `probectl_device_*` series to the time-series database ([`device.go`](../../internal/pipeline/device.go)). |
| eBPF host / L7 | `probectl.ebpf.flows` | Topology, compliance, NDR and TLS-posture code read it live ([`topologyapi.go`](../../internal/control/topologyapi.go), [`ndr.go`](../../internal/control/ndr.go)). |

Four rules hold for every plane:

- **The tenant boundary comes first.** A sensor is bound to one tenant. When the flow consumer cannot verify a batch's tenant, it fails closed and drops the batch, and it counts the drop ([`flow.go`](../../internal/pipeline/flow.go)).
- **Sensors are observe-only.** An eBPF program that could drop or change a packet cannot ship: a build-failing test checks it ([`observeonly_test.go`](../../internal/ebpf/observeonly_test.go)). A [canary](../glossary.md#canary) sends test traffic and records the answer. Detections are signals, never inline blocking.
- **Delivery has limits, and probectl does not guarantee more than they allow.** [Deploying agents](../deploying-agents.md#how-a-sensor-reaches-the-control-plane) lists which bus modes can carry a standalone sensor.
- **Dropped data is counted.** The eBPF agent counts events it drops when its ring buffer overflows (`dropped_total` in [`runtime.go`](../../internal/ebpf/runtime.go)), so a gap shows as a number.

## The five planes

### Active / synthetic

**What it measures.** Whether something works and how fast. A **canary** is a
scheduled test that sends real traffic (a ping, a connection, a web request, a
name lookup) and times the answer.

**Where the sensor sits.** `probectl-agent` runs at the vantage point you care
about: a branch, a cloud region, next to a customer. It carries its test types
compiled in. Its packaged unit grants no capabilities ([`probectl-agent.service`](../../deploy/packaging/systemd/probectl-agent.service)). [ICMP](../glossary.md#icmp) (Internet Control Message Protocol) probes prefer unprivileged datagram sockets and fall back to raw sockets, so ICMP works without privilege only where the host allows datagram ICMP ([`icmp.go`](../../internal/canary/icmp.go)).

**What it sends.** Results over the mTLS stream. The agent queues results on
disk while the control plane is unreachable and drains the queue on reconnect
([`probectl-agent.example.yml`](../../deploy/agent/probectl-agent.example.yml)).

**What you get.** A time series per test, alerts on it, and a failure that
joins an incident. A failed probe is a `success:false` result, not a crash.
Contract status: F1 (canary agent) delivered, F2 (network tests) partial,
F3 (path visualization) delivered. [Active testing](active-testing.md) covers
the test types.

### BGP / routing

**What it measures.** What the rest of the internet says about your address
blocks. [BGP](../glossary.md#bgp) (Border Gateway Protocol) is how
independent networks announce which addresses they can reach. A hijack or a
leak changes those announcements while your own dashboards stay green.

**Where the sensor sits.** The BGP analyzer (Python, in
[`analyzer/`](../../analyzer/probectl_analyzer/)) runs as an optional sidecar:
the `probectl-control bgp-analyzer` subcommand ([`main.go`](../../cmd/probectl-control/main.go)), or a [Helm](../glossary.md#helm) job
([`bgp-analyzer.yaml`](../../deploy/helm/probectl/templates/bgp-analyzer.yaml)). It reads
public route collectors, [RouteViews and RIS](../glossary.md#ris-and-routeviews) (RIPE Routing Information Service), and checks
origins against [RPKI](../glossary.md#rpki) (Resource Public Key Infrastructure). A Go process validates its output
and republishes it on the bus under the tenant
([`bgp_analyzer.go`](../../cmd/probectl-control/bgp_analyzer.go)). If you run routers that export BMP,
`probectl-bmp-listener` accepts their stream over mTLS. The listener
derives the tenant from the router's certificate.

**What it sends.** Events on `probectl.bgp.events`, for example a possible
hijack of one prefix.

**What you get.** Confidence-scored, suppressible events on the incident
timeline and in the topology. They are signals: probectl never announces,
withdraws or filters a route. Contract status: F6 delivered.
[BGP](../bgp.md) has the detections.

### Flow

**What it measures.** Who talked to whom, how much, on which ports. Routers
and switches summarize the packets they forward into **flow records**, in the
[NetFlow, IPFIX or sFlow](../glossary.md#netflow) export formats (the decoder reads NetFlow v5 and v9, IPFIX and sFlow v5). probectl also imports
cloud flow logs that you export (AWS, Azure and GCP).

**Where the sensor sits.** `probectl-flow-agent` sits next to the exporters.
Exporters send it [UDP](../glossary.md#tcp-and-udp) (User Datagram Protocol) datagrams, which have no
authentication by protocol design, so place the collector where datagrams do
not cross an untrusted segment ([Flow](../flow.md) states the rule).

**What it sends.** One normalized, tenant-bound record per flow, keeping both
the raw counters and the sampling rate, on `probectl.flow.events`. A second,
bounded receipt on `probectl.flow.ingest-quality` reports the collector's own
health.

**What you get.** Top talkers, capacity and anomaly queries (`/v1/flows/top`,
`/v1/flows/capacity`, `/v1/flows/anomalies`), read with sampling corrected.
Contract status: F17 delivered. [Flow](../flow.md) has the sources, ports and
queries.

### Device telemetry

**What it measures.** The health the gear reports about itself. One agent
polls [SNMP](../glossary.md#snmp) (Simple Network Management Protocol) and
subscribes over [gNMI](../glossary.md#gnmi) ([gRPC](../glossary.md#grpc) Network Management
Interface), where the device streams changes. It reads interface counters and
link state and, where the device supports it, central processing unit (CPU)
load and memory over SNMP ([`snmp.go`](../../internal/device/snmp.go)) and
temperature over gNMI ([`gnmi_optical.go`](../../internal/device/gnmi_optical.go)).

**Where the sensor sits.** `probectl-device-agent` runs on a host that can
reach the devices' management addresses. Credentials are referenced by name in
its config. A name that resolves to nothing is an error at start
([`runtime.go`](../../internal/device/runtime.go)).

**What it sends.** Metrics on `probectl.device.metrics`. Further lanes carry
[LLDP](../glossary.md#lldp-and-cdp)/CDP neighbor snapshots, collection outcomes and authenticated SNMP
traps. Neighbor reads and traps are opt-in per target or per config.

**What you get.** `probectl_device_*` series next to every other series, a
**Planes → Device** view, and device evidence on the topology. Contract
status: F18 partial. [Device telemetry](../device-telemetry.md) has the
targets, the metric names and the extra lanes.

### eBPF host / L7

**What it measures.** Every TCP connection a Linux host makes or accepts, with
the process and container behind it ([`flow.go`](../../internal/ebpf/flow.go)). TCP is the Transmission Control Protocol. [eBPF](../glossary.md#ebpf) (extended
Berkeley Packet Filter) lets the agent run a small, checked program inside
the kernel. The agent folds connections into a **service map**: the directed
graph of who talks to whom. With explicit consent, scoped to named workloads,
it also reads application ([L7](../glossary.md#l4-and-l7)) calls.

**Where the sensor sits.** `probectl-ebpf-agent` runs on every Linux host or
node you want to see. It needs `CAP_BPF` and `CAP_PERFMON` (see [Linux capabilities](../glossary.md#linux-capability)) and a kernel that
exposes [BTF](../glossary.md#btf) (BPF Type Format). The agent is observe-only: it loads no enforcing program.

**What it sends.** Flow and service-edge batches on `probectl.ebpf.flows`.

**What you get.** The service map (`/v1/ebpf/service-map`), topology edges and
inputs to the TLS-posture and NDR code. Contract status: F11 partial.
L7 capture is a preview: consented TLS-library capture only, with metadata
redaction by default, and no live socket-level fallback
([`product-contract.json`](../contract/product-contract.json), feature F11).
[eBPF host agent](../ebpf-agent.md) and
[eBPF L7 capture](../ebpf-l7-capture.md) have the kernel floor, the consent
rules and the Go TLS limit.

## OpenTelemetry and OTLP: a data model, not a sixth plane

probectl names its signals by [OpenTelemetry](../glossary.md#opentelemetry)
(OTel) conventions from their first field, so it can exchange them with other
tools without a translation layer. [OTLP](../glossary.md#otlp) (OpenTelemetry
Protocol) is the wire format. The control plane receives OTLP metrics, traces
and logs on a TLS-only, authenticated, tenant-scoped endpoint, and publishes
them on `probectl.otlp.metrics`, `.traces` and `.logs`. Device metrics use the
`probectl.device.*` namespace because OTel has no convention for them
([`device.go`](../../internal/otel/device.go)).

OTLP ingest exists to join evidence, not to replace your APM
(application performance monitoring) tool or your log store. Contract
status: F12 delivered. [OTLP](../otlp.md) and
[OTel mapping](../otel-mapping.md) own the detail.

## One fault, two planes: how they meet

The planes meet in the incident correlator
([`correlator.go`](../../internal/incident/correlator.go)). Each plane
reports findings as **signals**. A signal carries the tenant, the plane's
name, a kind, a severity, and a target (an address) or a prefix. The
correlator joins two signals into one incident when all of these hold
([`correlate.go`](../../internal/incident/correlate.go)):

1. the incident is still open;
2. the signal's time falls no earlier than one window before the incident's start and no later than one window after its last activity (`PROBECTL_INCIDENT_WINDOW`, see [Configuration](../configuration.md));
3. the signals concern the same target, one's address lies inside the other's prefix, or their prefixes overlap.

The tenant is not part of this function: the correlator reads only the
signal's own tenant's open incidents ([`correlator.go`](../../internal/incident/correlator.go)). One branch overrides step 3: if either side
attempted an identity lookup, both must have, and the tenant, context ID and
entity ID must match, so a reused private address cannot join by address alone.

The repository proves this with one fault injected into two planes. A routing
event flags the prefix `203.0.113.0/24` as a possible hijack. A synthetic ICMP
probe from the same tenant then reaches `203.0.113.10`, which a threat-intel
list names as a known-bad address. The address sits inside the prefix, so the
two signals join. The end-to-end test
[`TestCrossPlaneCorrelationE2E`](../../internal/control/crossplane_e2e_integration_test.go)
sends the BGP event and the probe result through a real Kafka bus and
reads the incident back from [PostgreSQL](../glossary.md#postgres). It expects exactly one incident with
the `bgp` and `threat` planes as evidence, and critical severity (the worst
plane's). A decoy signal for another tenant on the same address must open that
tenant's own incident.

That test needs Kafka and PostgreSQL. The fast unit version runs anywhere.
It feeds the correlator a threat detection and a BGP event on
`203.0.113.10` for tenant `t-a`, and the same detection for tenant
`t-other`:

```sh
go test ./internal/incident/ -run 'TestCrossPlaneCorrelationGate' -v -count=1
```

```text
=== RUN   TestCrossPlaneCorrelationGate
--- PASS: TestCrossPlaneCorrelationGate (0.00s)
=== RUN   TestCrossPlaneCorrelationGateRefusesKeylessPlane
--- PASS: TestCrossPlaneCorrelationGateRefusesKeylessPlane (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/incident	0.358s
```

The duration varies between runs.

The first test passes only if `t-a` ends with exactly one incident that holds
at least two planes, with critical severity, and `t-other` has its own
separate incident
([`correlation_gate_test.go`](../../internal/incident/correlation_gate_test.go)).
The second shows the failure mode: a signal with neither a target nor a prefix
can never correlate, so the correlator refuses it and names the plane. A new
plane must bring a correlation key. [Alerting and incidents](alerting-and-incidents.md)
covers what you do with the incident.

## What each plane cannot tell you

- **Active tests see only the paths you test.** A plane that is not running is a blind spot, not a clean bill of health.
- **Flow is sampled and unauthenticated.** Read the sampling-corrected values, and keep the collector close to its exporters.
- **Device telemetry is partial in the contract (F18).** A device that lacks a table, such as CPU, yields no samples for it while the rest still flow.
- **eBPF is Linux-only and L7 is a preview (F11).** On macOS or Windows, run the agent in a Linux virtual machine ([Deploying agents](../deploying-agents.md#ebpf-host-agent-probectl-ebpf-agent)).
- **Flow does not decode specialist fabric control.** The flow decoders handle NetFlow v5 and v9, IPFIX and sFlow v5 only ([`decode.go`](../../internal/flow/decode.go)). RoCE, InfiniBand and lossless-Ethernet fabric-control details are not decoded.
- **BGP sees the public view.** It reports what collectors and your BMP routers hear, not what happens inside a network you do not monitor.

[Limitations](../limitations.md) is the one list of what probectl does not do.
The statuses on this page come from the product contract. If a plane's page
and the contract differ, the contract wins.
