# Device / streaming telemetry — SNMP + gNMI

> - **Kind:** Reference
> - **What it is:** The reference for the device plane: how `probectl-device-agent` polls switches and routers over [SNMP](glossary.md#snmp), subscribes to them over [gNMI](glossary.md#gnmi), listens for their SNMP traps, and how the [control plane](glossary.md#control-plane) checks, stores and shows what arrives.
> - **Why it exists:** A network can look healthy from outside while one switch port drops packets or one router runs hot. This page states which protocols and versions the agent speaks, where device credentials live, how every record is bound to its [tenant](glossary.md#tenant), and what limits and failure behaviour apply.
> - **Use it when:** You deploy the device agent, read the Device page, wire an [alert](glossary.md#alert) to device data, or review the security of the collector path.
> - **Read before:** [Deploying agents](deploying-agents.md), which shows where the device agent sits among the collectors.
> - **Read after:** [Configuration](configuration.md#device-telemetry-agent-probectl-device-agent), which lists every device-agent key and its default.

## What it is

The **device plane** is probectl's "how are the switches and routers themselves
doing?" layer — the interface counters, link states, CPU, memory, and
temperatures that a tool like LibreNMS watches. A network can look healthy from
the *outside* (your synthetic probes pass) while a switch is quietly dropping
packets on one port or running hot. This plane reads that truth straight from
the gear.

One agent, `probectl-device-agent`, talks to network devices through four
operator-owned paths:

- **SNMP** (the Simple Network Management Protocol, v2c or v3) — the agent
  *polls*: every interval it asks the device a
  list of questions ("what's your uptime? how many bytes has port 7 sent?").
  The questions come from **MIBs** (Management Information Bases — the
  published catalogs of what a device can answer), and each question has an
  **OID** — its numeric address in that catalog (sysUpTime lives at
  `.1.3.6.1.2.1.1.3.0`). A configured SNMP target may separately opt in to
  bounded Link Layer Discovery Protocol ([LLDP](glossary.md#lldp-and-cdp)) and Cisco Discovery Protocol (CDP) physical-neighbor table walks.
- **gNMI / OpenConfig** (the [gRPC](glossary.md#grpc) Network Management Interface, speaking the
  vendor-neutral OpenConfig path schema) — the agent *subscribes*: it opens one
  gRPC stream per device and the device *streams* a sample of every subscribed
  path once per sample interval (a `SAMPLE`-mode subscription inside a
  `STREAM` subscription list, not an on-change subscription).
- **SNMP traps** — the agent *listens* for device-pushed events such as link
  up/down and cold start. Traps are off by default and accepted only from
  configured sources with a matching v2c community or authenticated v3 USM user.
  Each accepted trap is normalized into a tenant-scoped event, deduplicated by
  fingerprint against retransmits, and published once to the tenant's
  `probectl.device.trap-events` bus lane (tenant-keyed). The tenant comes from
  the agent's registered identity, never the trap payload. The control plane
  stores every accepted trap in the tenant's forced-RLS trap table, and the
  tenant reads it back through `GET /v1/device/traps`, `probectl device
  traps` and the **Traps** card on the Device page (see
  [SNMP traps — the read model](#snmp-traps--the-read-model)). Refused traps
  never get that far: the agent counts them in its payload-free `live
  ingestion record failed` log line and drops them.
- **Syslog and config archive** — authenticated control-plane [APIs](glossary.md#api) let an
  operator or owned collector submit device syslog lines and versioned network
  configs. Rows are tenant-bound at write/read time; configs are redacted before
  storage and versioned with a content hash so drift is explicit.

The shape difference is a nurse doing rounds versus a wearable monitor: SNMP
takes vitals when the agent asks on a schedule; gNMI keeps one stream open and
the device pushes a reading every sample interval.

Either way, both transports are normalized into a single `DeviceMetric` with the
**same metric names**, published to the bus, and landed in the time-series
database ([TSDB](glossary.md#tsdb)) by the control plane — where alerts, the AI query engine, and
dashboards see them exactly like every other series.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  D[switches / routers] -- "SNMP v2c/v3 (poll)" --> A[probectl-device-agent]
  D -- "SNMP traps (authenticated sources)" --> A
  D -- "gNMI Subscribe (stream, TLS)" --> A
  A -- "probectl.device.metrics (DeviceMetricBatch, tenant-keyed)" --> B[(bus)]
  A -- "probectl.device.neighbors (bounded LLDP/CDP snapshot)" --> B
  A -- "probectl.device.trap-events (DeviceTrapEventBatch, tenant-keyed; deduped)" --> B
  A -- "syslog + config snapshots (tenant-scoped)" --> O[(device ops store)]
  B --> P[control plane DeviceConsumer]
  P --> T[(TSDB: probectl_device_* series)]
  P --> N[(forced-RLS current-neighbor store)]
  B --> Q[control plane DeviceTrapConsumer]
  Q --> R[(forced-RLS trap store: GET /v1/device/traps)]
  P --> I[(tenant-local topology + identity conflicts)]
  A -- "interface inventory (ifIndex, ifName, addresses)" --> C[Correlator]
  C -. "hop IP -> device/interface" .-> PathPlane[path plane]
  C -. "exporter+ifIndex -> interface" .-> FlowPlane[flow plane]
```

## At a glance

| Question | Short answer | Detail |
| --- | --- | --- |
| Which protocols and versions? | SNMP v2c and v3 (poll), gNMI Subscribe (stream), SNMP v2c and v3 traps (listen). SNMPv1 is not accepted. | [Protocols and versions](#protocols-and-versions) |
| How does the agent get device credentials? | The config names a credential. The agent resolves the secret at run time from environment values or secret references. The control plane never stores device credentials. | [Credentials](#credentials--referenced-by-name-never-stored) |
| Is gNMI encrypted and verified? | Always. [TLS](glossary.md#tls) 1.2 or later with certificate verification. Plaintext is refused. | [gNMI transport security](#gnmi-transport-security) |
| How is a record bound to a tenant? | The agent stamps its configured tenant. The control plane re-checks it against the agent registry or the tenant lane before it stores anything. | [How a record reaches the right tenant](#how-a-record-reaches-the-right-tenant) |
| What are the polling limits and error rules? | Per-poll timeouts, per-record caps and retention bounds, listed in one table. | [Polling limits and error behaviour](#polling-limits-and-error-behaviour) |

## Protocols and versions

| Path | Versions and options | Direction | Default port | Default cadence |
| --- | --- | --- | --- | --- |
| SNMP poll (`snmpv2c`) | SNMPv2c with a community string | agent to device | port and cadence: see [Configuration](configuration.md#device-telemetry-agent-probectl-device-agent) | |
| SNMP poll (`snmpv3`) | SNMPv3 User-based Security Model (USM). Authentication `sha` (default), `sha256`, `sha512` or `md5`. Privacy `aes` (default), `aes256` or `des`. With neither passphrase the session is noAuthNoPriv; with an auth passphrase only, authNoPriv; with both, authPriv. A privacy passphrase without an auth passphrase is rejected at collector startup before a listener or poll loop starts (see [Polling limits and error behaviour](#polling-limits-and-error-behaviour)) | agent to device | as above | as above |
| gNMI | `Subscribe` remote procedure call (RPC), one `STREAM` list of `SAMPLE` subscriptions, protobuf encoding, OpenConfig paths | agent to device | see Configuration | see Configuration |
| SNMP traps | v2c community or v3 USM user, from configured sources only; off by default | device to agent | [UDP](glossary.md#tcp-and-udp), listen address in `traps.listen` | on arrival |
| Syslog and config archive | Authenticated control-plane API calls from an operator or an owned collector | caller to control plane | the control plane's listener | on submit |

Any other `transport` value fails configuration validation with `unknown
transport ... (want snmpv2c|snmpv3|gnmi)`. The code is in
[`snmp.go`](../internal/device/snmp.go) (`dialSNMP`),
[`gnmi.go`](../internal/device/gnmi.go) and
[`config.go`](../internal/device/config.go) (`Validate`, `TrapConfig.validate`).
Ports and intervals are configuration keys; their home is
[Configuration](configuration.md#device-telemetry-agent-probectl-device-agent).

## How a record reaches the right tenant

The agent never lets a payload choose its tenant, and the control plane does not
trust the agent's claim. Five steps keep a record in its tenant.

1. **The agent stamps one configured tenant.** `tenant_id` (or
   `PROBECTL_DEVICE_TENANT`) is required: the agent refuses to start without it
   ([`config.go`](../internal/device/config.go), `Validate`). Every metric,
   neighbor snapshot, collection receipt and trap event carries it. The agent
   publishes each record with a tenant-keyed bus key, on the tenant's own lane
   when `bus.namespace` is set ([`emit.go`](../internal/device/emit.go)).
2. **The agent-to-bus channel is authenticated and encrypted.** The agent reads
   its bus settings from `PROBECTL_DEVICE_BUS_*`. A networked bus without TLS is
   refused unless the explicit development flag `..._ALLOW_PLAINTEXT=true` is set
   ([`security.go`](../internal/bus/security.go), `Security.Validate`). The default
   bus mode is `memory`, which delivers nothing to a separate control plane; the
   agent logs a warning when you leave it. The keys are in
   [Agent to bus TLS and SASL](configuration.md#agentbus-tlssasl-ebpf-endpoint-flow-and-device-agents).
3. **An optional evidence channel adds a second identity.** When the `evidence`
   block is set, the agent opens a mutual-TLS ([mTLS](glossary.md#mtls)) gRPC connection with an
   evidence-only [SPIFFE](glossary.md#spiffe) identity. The agent refuses to start unless that
   certificate's tenant and agent equal its own configuration
   ([`main.go`](../cmd/probectl-device-agent/main.go)). Raw device metrics still
   publish to the bus when the evidence service is unavailable.
   For a networked bus or this evidence channel, set `tenant_id` and `agent_id`
   to the enrolled tenant and collector UUIDs. The hostname fallback is only
   useful for local memory-mode previews; `config-check` refuses it before a
   networked collector starts. The control plane still verifies registration.
4. **The control plane re-verifies every batch.** Each device consumer calls
   `VerifyBatchTenantStrict` in
   [`tenantverify.go`](../internal/pipeline/tenantverify.go): the metrics
   consumer ([`device.go`](../internal/pipeline/device.go)), the exact-counter
   consumer ([`device_counters.go`](../internal/pipeline/device_counters.go)), the
   trap consumer ([`devicetrap.go`](../internal/pipeline/devicetrap.go)) and the
   topology consumer, which reads neighbor snapshots and collection receipts
   ([`topologyapi.go`](../internal/control/topologyapi.go)). The rules are:
   - A batch with no tenant, or with records from more than one tenant or agent,
     is rejected.
   - On a tenant-namespaced lane, the lane names the tenant and the claimed
     agent must still be registered in that tenant. What happens when the
     payload tenant disagrees depends on the consumer:

     | Consumer | Payload tenant differs from the lane tenant |
     | --- | --- |
     | Metrics (`device.go`) | Overwrites it with the lane tenant and logs a warning |
     | Exact counters (`device_counters.go`) | Refuses the batch (its check fails when the tenant was overwritten) |
     | Traps (`devicetrap.go`) | Adopts the lane tenant silently |
     | Topology: neighbors and receipts ([`topologyapi.go`](../internal/control/topologyapi.go)) | Adopts the lane tenant silently |
   - On the shared pooled lane, the claimed (tenant, agent) pair must exist in
     the agent registry. The lookup runs inside the claimed tenant's own
     row-security scope. Both identifiers must be universally unique identifiers (UUIDs). A positive answer is
     cached for 60 seconds and a negative answer for 10 seconds. A lookup
     failure rejects the batch.
   - A tenant that is offboarding or deleted is refused at the pipeline edge.
5. **Strict tenant lanes remove the shared lane.** With
   `PROBECTL_INGEST_STRICT_TENANT_LANES=true` the control plane refuses every
   device batch that arrives on the shared pooled lane, so a forged payload
   tenant cannot be honored. The setting defaults on under the `multi-tenant` and
   `regulated` deployment profiles and off under `single`
   ([`config.go`](../internal/config/config.go), where `chScopeDefault` is set and
   `IngestStrictTenantLanes` is read). The control plane refuses to start under
   any profile other than `single` when strict lanes are off
   (`config.go` validation, `PROBECTL_DEPLOYMENT_PROFILE=... requires
   PROBECTL_INGEST_STRICT_TENANT_LANES=true`). The `DeviceConsumer`,
   `DeviceCounterConsumer`, `DeviceTrapConsumer` and `TopologyConsumer` all
   receive that setting in
   [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) and
   [`serve_device_counters.go`](../cmd/probectl-control/serve_device_counters.go).

A rejected batch is handled differently by each consumer:

| Consumer | Log | Counted in `probectl_pipeline_tenant_rejected_total` | Batch |
| --- | --- | --- | --- |
| Metrics ([`device.go`](../internal/pipeline/device.go)) | error, with claimed tenant and agent | yes | dropped and acknowledged |
| Traps ([`devicetrap.go`](../internal/pipeline/devicetrap.go)) | error, with claimed tenant and agent | yes | dropped and acknowledged |
| Exact counters ([`device_counters.go`](../internal/pipeline/device_counters.go)) | warning `counter poll refused`, with a reason only | yes | dropped and acknowledged; a registry lookup failure instead returns `ErrCounterHistoryUnavailable`, so the batch is retried |
| Topology (neighbors and receipts) | the consumer's rejection logger | no; only the consumer's own ledger | dropped |

The gauge is on `/metrics` ([`builders.go`](../cmd/probectl-control/builders.go)).
Alert on it to catch cross-tenant injection attempts, and read the topology
consumer's ledger for neighbor and receipt rejections.

The TSDB series carry `tenant_id` as a label, and the stores for traps,
neighbors and collection receipts enforce the tenant at the storage layer; see
[SNMP traps — the read model](#snmp-traps--the-read-model) and
[Physical adjacency](#physical-adjacency--direct-lldpcdp-evidence).

## Polling limits and error behaviour

| Situation | What the agent or control plane does | Where it is visible |
| --- | --- | --- |
| SNMP session | One new UDP session per cycle: timeout `5s`, one retry, at most 32 OIDs per request | [`snmp.go`](../internal/device/snmp.go) `dialSNMP` |
| Dial or credential content error (no community, no username, unknown auth or privacy protocol, or a privacy passphrase with no auth passphrase) | The cycle fails. `poll_errors` rises, a `snmp dial failed` warning is logged, and the next cycle runs on the normal interval | agent log and stats line |
| System group fails (device unreachable or mis-authenticated) | The whole poll fails. `poll_errors` rises and `snmp poll failed` is logged. No partial metrics are published | agent log and stats line |
| SNMP peer returns too many or oversized rows | A poll is limited to 32,768 response rows and 32 MiB of response names/values across all walks, with at most 64 KiB per value. Exhaustion stops the walk and fails the whole poll; partial inventory and metrics are discarded. `poll_errors` rises and `snmp poll failed` names the response budget | agent log, stats line and failed collection outcome |
| One table walk fails (no HOST-RESOURCES, no [sensor](glossary.md#sensor) table) | That table yields no samples. The rest of the poll still publishes | metrics absent for that table |
| Credential re-resolution fails | The agent skips the cycle, increments `cred_errors` and logs a warning. It never polls with stale material. Neighbor-enabled targets emit a `failed` receipt with reason `credential_unavailable` | agent log; [collection receipts](#physical-adjacency--direct-lldpcdp-evidence) |
| Counter decreases between polls (reboot or wrap) | The agent drops that cycle's counter samples from the TSDB stream and counts `counter_resets`. The exact-counter lane keeps the original words | [Device metrics](#how-it-works--one-model-two-transports) |
| Bus emit fails | The agent increments `emit_errors` and logs an error. It does not retry that batch in the same cycle | agent log |
| gNMI stream ends or fails to connect | The agent logs a warning and reconnects after 1, 2, 4, 8, 16, then at most 30 seconds. A stream that received a response resets the next wait to 1 second ([`gnmi.go`](../internal/device/gnmi.go) `run`). | agent log |
| gNMI response over 4 MiB, or an unmapped or non-numeric leaf | The oversized frame ends the stream. An unmapped leaf is skipped | [gNMI transport security](#gnmi-transport-security) |
| Trap from an unknown source, wrong community, or v3 without authentication | The agent counts and drops it. Nothing is published | `live ingestion record failed` log line |
| Control-plane batch fails tenant verification | The consumer drops and counts it | [How a record reaches the right tenant](#how-a-record-reaches-the-right-tenant) |

The agent logs a `device collector stats` line every 60 seconds with every
counter (`polls`, `poll_errors`, `metrics`, `emit_errors`, `cred_errors`,
`counter_resets`, `gnmi_streams` and the neighbor, receipt and evidence
counters). The code is in [`runtime.go`](../internal/device/runtime.go).

## How it works — one model, two transports

The trick that keeps everything downstream simple: **SNMP and gNMI emit the same
metric names**, so an alert rule or dashboard never has to care which transport
fed it. (Source of truth: `internal/device/model.go`.)

| Metric | Source (SNMP) | Source (gNMI/OpenConfig) | Unit |
| --- | --- | --- | --- |
| `probectl.device.uptime.seconds` | sysUpTime | — | seconds |
| `probectl.device.reachable` | 1 after a poll that answered, 0 after a failed dial or poll | — | 1 / 0 |
| `probectl.device.if.oper.status` | IF-MIB ifOperStatus | `state/oper-status` | 1 up / 0 not |
| `probectl.device.if.speed.mbps` | ifHighSpeed | — | Mbps |
| `probectl.device.if.{in,out}.octets` | ifHC{In,Out}Octets | `state/counters/{in,out}-octets` | octets (cumulative) |
| `probectl.device.if.{in,out}.{errors,discards}` | ifTable | `state/counters/...` | packets |
| `probectl.device.if.in.{fcs,alignment}.errors` | EtherLike-MIB dot3HCStats / dot3Stats | — | packets (cumulative) |
| `probectl.device.if.errors.increase` | Derived on the agent: input plus output errors since the previous poll; withheld on a first sample or a counter reset | — | packets |
| `probectl.device.if.{in,out}.bits.per.second` | Derived on the agent from the byte counters of two readings; withheld on a first reading, on a counter reset, and for an interface that is down and carried nothing | the same | bit/s |
| `probectl.device.if.utilization` | Derived on the agent: the busier direction as a share of the interface's speed | — (gNMI reports no speed) | percent |
| `probectl.device.cpu.utilization` | hrProcessorLoad (avg) | — | percent |
| `probectl.device.memory.{used,total}.bytes` | hrStorageTable (RAM row) | — | bytes |
| `probectl.device.sensor.temperature.celsius` | ENTITY-SENSOR (opt-in) | — | °C |
| `probectl.device.optical.{input,output}.power.dbm` | — | component transceiver / physical-channel / optical-channel `state/{input,output}-power/instant` | dBm |
| `probectl.device.optical.laser.bias.milliamperes` | — | transceiver physical-channel `state/laser-bias-current/instant` | mA |
| `probectl.device.optical.supply.voltage.volts` | — | transceiver `state/supply-voltage/instant` | V |

SNMP temperature uses the original sensor's type, scale and precision.
A sensor that reports 381 with one fractional digit in the base unit reads
38.1 °C. The original physical index stays attached. Missing metadata,
nonoperational status or a numeric overflow leaves that sample unavailable.
[RFC 3433](https://www.rfc-editor.org/rfc/rfc3433.html)

Optical collection is opt-in through the target's existing `gnmi.paths`.
For a device that exposes the OpenConfig platform/transceiver model, subscribe
to `/components/component/transceiver/state/input-power/instant`, its
`output-power` and `supply-voltage` siblings, and
`/components/component/transceiver/physical-channels/channel/state/input-power/instant`
with the corresponding output-power/laser-bias-current paths. Generic
`/components/component/state/temperature/instant` is also understood; a
temperature component is not assumed to be an optical module.

Both aggregate component readings and individual physical channels retain the
device's component key and optional channel index. Channel `0` is distinct from
an absent channel. No display-name match invents an ifIndex or canonical port.
Scalar double, integer, decimal and numeric-string readings normalize into the
existing float64 gauge store. Decimal mantissas are scaled once; a value in dBm
is not divided by 100 again. Nonfinite, unrepresentable or unsupported readings
stay absent, never a fabricated zero. Gauge values are approximations;
the separate original integer-counter lane retains exact counter words.
Only explicit OpenConfig state paths are mapped; vendor-private sensors and
SNMP watts named like optics are not silently reclassified as optical power.
Modeled device/TLS coverage does not qualify physical optical hardware.

EtherLike frame check sequence (FCS) and alignment errors prefer their original Counter64 column per
interface, with Counter32 fallback where that interface exposes no HC object.
Unsupported optional columns stay missing; a returned zero is an observation.
The same original width, poll clocks, uptime and discontinuity metadata reaches
the authenticated exact-counter history and path-interface health. Wrapped
error-counter deltas are lower bounds under continuity, never unqualified exact
rates. FCS/alignment are separate categories and are not added to IF-MIB total
errors or octet billing. The Device screen displays each category separately;
API, command-line interface (CLI) and native path health retain the original full-width decimal words.

### Which links fill up, and when

**Capacity → Links that fill up** lists the interfaces whose speed is known, the most
urgent first: how busy each is in its busiest hours, how much a week adds, and the day
it is full. You choose what counts as full, 80% of the speed at first. The same is at
`GET /v1/device/interface-outlook?threshold=80` and in `probectl device outlook`.

- **Busiest hours** are what the interface passes for only 5% of a day (the 95th
  percentile of `probectl.device.if.utilization`), so one short peak does not count.
- **The pace** is the straight line through those days, over the last 28 of them. It
  takes four days to say anything. A line that explains less than two fifths of what
  the days did, or that moves less than two points in all, counts as steady.
- **The date** is where the line passes the threshold, if that is within a year.

It is an estimate for planning and starts nothing
([`outlook.go`](../internal/device/outlook.go),
[`device_outlook.go`](../internal/control/device_outlook.go)). A control plane that
keeps its metrics in memory forgets them within hours and can give no date; the page
says so. [Alerting](alerting.md) can watch the same metric. The page's older check of
one link reads its [exact counters](#exact-counter-history) instead.

### Local error-rate baseline assessments (preview)

Path health also returns `error_trends` for each error/discard category. The
existing `local-zscore-v1` model compares the latest contiguous minimum rate
with earlier rates in the complete admitted health window. Three earlier rate
samples and one current sample are needed to score; fewer observations remain
explicitly untrained. No learned state is retained between reads. Duplicate
poll clocks, width changes, discontinuities and missing continuity reset
training; a stale latest poll cannot produce a current rising assessment.

Every assessment includes all contiguous original rate pairs, their counter
words/capture identities and its baseline window. Model mean, deviation and
score are approximate floating-point statistics over those minimum rates;
the original rational rates remain available. `rising_minimum_rate` does not
establish an exact true rate or a configuration-change cause. REST, generated
clients, CLI and native path health share the same current-authority reader;
the Path inspector displays the assessments and cited explanations include
their qualified evidence.

Choose **Create alert for this error counter** in a resolved path interface,
or **Create path-error alert** in Alerts. The source binds an owned path test,
one canonical interface and one original error/discard category. Each complete
current climb uses the existing durable alert episode and notification
channels. `renotify_seconds: 0` notifies once while firing, including across a
restart. Missing, stale, reset, ambiguous, untrained or unauthorized observations
hold evaluation; they never become a healthy zero. A complete current
non-breaching assessment can resolve an episode.

The source is configuration on the existing tenant-owned alert rule; the local
statistical model retains no learned state. Every evaluation intersects its
stored read-only ceiling with the owner's current user/context/source grants.
It retains no bearer or [MFA](glossary.md#mfa) assertion. A deployment requiring MFA for these
source reads currently holds unattended evaluation rather than bypassing that
policy. Source, native/served, physical sender, lifecycle and complete main CI
acceptance remain part of preview qualification.

The exact SNMP counter lane also retains optional `interface_speed_bps` from
that same poll, under its authenticated original-body receipt. Positive typed
`ifHighSpeed` (integer Mbps) takes precedence; `ifSpeed` supplies finer bps for
missing or zero high-speed values. Partial, duplicate, malformed or rounded
columns provide no speed observation. An explicitly returned zero stays distinct
from missing metadata; older agents and retained rows have unknown speed.
[ClickHouse](glossary.md#clickhouse) migration 9 expands the existing counter store without rewriting old
observations. Exported speed values are decimal strings. A speed snapshot does
not establish constant capacity between polls or identify a forwarding port.

These names live in the `probectl.device.*` namespace deliberately. probectl maps
its signals onto [OpenTelemetry](glossary.md#opentelemetry) semantic conventions wherever a standard exists,
but **no OTel convention covers network-device telemetry**, so this is one of the
few places probectl owns the names. In the TSDB they become `probectl_device_*`
with labels `tenant_id, agent_id, device, device_name, source, if_index,
if_name` (`source` is `snmp` or `gnmi`). SNMP interface samples also carry
their normalized interface addresses in the tenant-keyed protobuf bus payload.
SNMP polls join the complete IP-version-neutral IP-MIB address and address-type
columns by their exact address index for IPv4 and IPv6. Unicast and anycast
remain interface addresses; entries explicitly reported as broadcast destinations
do not become owned addresses, entity aliases or topology hops. Missing, duplicate,
unmatched or invalid type metadata makes the modern address epoch unavailable;
no prefix-bit guess supplies a type. Explicitly unsupported agents retain the
legacy IPv4 table. A failed or partial
modern address walk publishes no partial address inventory or complete role-prefix
epoch. Scoped addresses preserve their device-local zone IDs in raw interface
metrics and never become unscoped canonical address aliases.
An SNMP operational-state sample requires an actual INTEGER `ifOperStatus`
value from 1 through 7. A missing, inaccessible or invalid status row produces
no status sample; it does not become zero/down. The collector also keeps the
original IF-MIB enum, so testing, unknown, dormant, not-present and lower-layer
down remain distinguishable from an explicitly reported down state. See
[IF-MIB in RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html).
Discovery review JSON omits `oper_up` when state is unavailable and retains
the exact `oper_status` and `admin_status` when reported. Offline discovery
fixtures may still supply an explicit legacy `oper_up` boolean. That stays a
binary up/not-up observation; it does not invent a more specific IF-MIB enum.
Those addresses rebuild local topology/correlation evidence during replay; they
do not become high-cardinality TSDB labels.

The sender-bound entity evidence RPC also retains bounded SNMP `sysDescr`
metadata on the configured-target address observation. A hostname-configured
target uses the connected SNMP socket's observed peer address, so an empty
`sysName` does not require an invented name or a query-time [DNS](glossary.md#dns) lookup.
Descriptions are limited to 1,024 UTF-8 bytes. DisplayString tabs and CR/LF are
preserved; other controls and invalid text are rejected. The byte bound exceeds
the [standard sysDescr length](https://www.rfc-editor.org/rfc/rfc3418.html#section-2);
line breaks follow [DisplayString formatting](https://www.rfc-editor.org/rfc/rfc2579.html#section-2).
Malformed descriptions do not suppress the poll's other valid identity claims.
A changed description refreshes evidence immediately. The stored field is
tenant-scoped, replay-checked observational metadata; it does not identify an
entity, select a [routing context](glossary.md#routing-context) or add a TSDB label. Raw evidence read surfaces
do not add this field to their existing projections.

With the production TSDB (`PROBECTL_TSDB_MODE=prometheus`) the device
metrics API reads the tenant's latest samples back from the TSDB itself
(`source: "tsdb"` in the response; `last_seen` is the query time), so
**Planes › Device** shows the same telemetry as in memory mode.

**Planes › Device** reads the newest sample of every one of the tenant's
series back (`GET /v1/device/metrics`, also `probectl device metrics`) and
lays it out the way an operator reads a device, in its **Device telemetry**
card: one health row per device (source, uptime, CPU, memory used / total) and
one row per interface (link status, speed, octets in and out, errors and
discards in / out), with temperature sensors in their own table when the
target reports them. Component sensors retain separate aggregate/channel rows
and display optical power, laser bias, voltage and component temperature when
reported. Last seen reflects the stored sample's original time. Reopening the
view or repeating the query leaves that time unchanged until a new sample
arrives. These overview values use the TSDB's normalized numeric samples;
full-width original integer words and qualified rates are in original path
health. Alert rules and Explorer use the `probectl_device_*` series names.
The device screen requests the complete admitted latest population; neither
the old 500-series clamp nor the old 200-row table default trims this view.
Positive API/CLI `limit` values remain explicit caller maxima. Native query
memory, response bytes, execution admission and tenant query slots bound the
operation; an underfunded operation refuses the whole output. Configure
`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES` and
`PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` for the complete intended workload.
The native `device_metrics` [MCP](glossary.md#mcp) tool uses the same read and admission with
current tenant-user metric/AI grants and the original credential ceiling.
Device strings retain full redaction; gauges stay numeric. Component names
and a channel index do not establish a canonical interface.

The agent also keeps a tiny in-process correlation cache so a path hop or flow
exporter can be explained as "this device/interface." That cache is not the
source of metric history; it is a derived identity read model. Stale sysName and
interface labels age out via `PROBECTL_DEVICE_CORRELATION_RETENTION` (default
`2160h`, `0` disables) so old labels stop matching after the configured window.

**Why one model matters:** a counter like "interface 7 out-octets" should look
identical whether a 15-year-old switch coughed it up over SNMP or a modern box
streamed it over gNMI — two thermometers, one chart column. Unifying at the
*metric* layer means the rest of the
platform — alerting, AI, correlation — is written once.

### Graceful degradation over MIB variance

Not every device exposes every table. A cheap access switch may have no
HOST-RESOURCES MIB (so no CPU/memory), or no sensor table. probectl handles this
with **independent, best-effort table walks**: each walk fails on its own, so a
device that lacks HOST-RESOURCES yields no CPU/memory samples — the rest
still flow. Think of a survey whose sections are each optional: a skipped
section yields blanks, not a voided form — only an unreachable respondent
voids it. Only an unreachable or mis-authenticated device (the system group
itself fails) fails the whole poll. You get partial truth instead of an all-or-
nothing error. A response-budget failure also voids the poll so truncated
interface identity cannot be mistaken for a complete inventory.

## Built-in evidence-budget profiles

`collection_profile` is a tiny compiled vocabulary for choosing how much
read-only evidence the agent asks each already-configured device to provide. It
does not download a MIB catalog, load plugins, discover targets, try
credentials, or enable a new protocol. Think of it as three factory-set
flashlight brightness levels over collectors already in the binary:

| Profile | SNMP cadence and optional walks | gNMI cadence and paths |
| --- | --- | --- |
| `minimal` | 5m; base system/interface/address/CPU/memory walks; no sensors or neighbors | 2m; interface operational status |
| `standard` | 1m; base walks; no sensors or neighbors | 30s; interface counters + operational status |
| `topology-rich` | 1m; base walks + temperature sensors + bounded LLDP/CDP | 30s; interface counters + operational status |

All profiles are local, deterministic, and bounded. `topology-rich` adds
adjacency only for SNMP targets because the current gNMI collector does not own
a topology path. It does not manufacture equivalent evidence.

A target may change a profile value only under `collection_overrides`; mixing a
profile with the legacy top-level `interval`, `sensors`, `neighbors`,
`gnmi.sample_interval`, or `gnmi.paths` keys fails configuration validation.
This makes an override visible during review instead of silently winning by
parse order. SNMP interval overrides are bounded to 15s–24h. gNMI sample
overrides are bounded to 5s–1h, and profile-mode paths are limited to the two
compiled OpenConfig paths above. Existing configurations without
`collection_profile` keep their prior explicit behavior.

```yaml
apiVersion: probectl.io/device-agent/v1
tenant_id: t-acme
agent_id: device-agent-1
collection_profile: topology-rich
devices:
  - address: 192.0.2.10
    transport: snmpv3
    credential: core-ro
    collection_overrides:
      interval: 90s
      sensors: false
      neighbors: true
```

`apiVersion` and `tenant_id` are required; without `apiVersion` the file is
rejected with `device config: apiVersion is required`. Review the exact
effective plan before startup:

```bash
probectl-device-agent config-check -config /etc/probectl/device-agent.yaml
probectl device profiles
probectl device config-preview --config /etc/probectl/device-agent.yaml
```

`probectl device profiles` printed this at the commit this page describes:

```text
minimal	SNMP 5m	gNMI 2m	Lower-frequency base health with no optional sensor or neighbor walks.
  SNMP walks: system identity and uptime, interface identity and status, interface counters, interface addresses, host CPU and memory
  gNMI paths: /interfaces/interface/state/oper-status
standard	SNMP 1m	gNMI 30s	Balanced interface, host-health, and OpenConfig counter evidence.
  SNMP walks: system identity and uptime, interface identity and status, interface counters, interface addresses, host CPU and memory
  gNMI paths: /interfaces/interface/state/counters, /interfaces/interface/state/oper-status
topology-rich	SNMP 1m	gNMI 30s	Standard evidence plus SNMP temperature and bounded LLDP/CDP adjacency walks.
  SNMP walks: system identity and uptime, interface identity and status, interface counters, interface addresses, host CPU and memory, entity temperature sensors, LLDP neighbors, CDP neighbors
  gNMI paths: /interfaces/interface/state/counters, /interfaces/interface/state/oper-status
```

`config-check` and `config-preview` printed the same JSON for the file above. The
SNMP walk list shows that `sensors: false` removed the temperature walk and
`interval: 90s` became a `1m30s` cadence:

```json
{
  "profile": "topology-rich",
  "targets": [
    {
      "index": 0,
      "address": "192.0.2.10",
      "transport": "snmpv3",
      "cadence": "1m30s",
      "snmp_walks": [
        "system identity and uptime",
        "interface identity and status",
        "interface counters",
        "interface addresses",
        "host CPU and memory",
        "LLDP neighbors",
        "CDP neighbors"
      ],
      "neighbors": true,
      "description": "compiled local collectors only"
    }
  ],
  "trap_listener_enabled": false,
  "network_requests_performed": false,
  "safety": [
    "configured targets only",
    "read-only collection",
    "no subnet discovery",
    "no credential probing",
    "no device mutation",
    "no vendor cloud"
  ]
}
```

The preview validates and expands the file but constructs no secret resolver,
bus, runtime, or network client. It includes target addresses, cadence, and
walk/path names, but excludes tenant identity and credential names/material.
Admin → Register collector exposes the same three profiles and returns the
selected `PROBECTL_DEVICE_PROFILE` / `collection_profile` hint. That selection
is not centrally persisted; the deployed local config remains authoritative.

## Vendor SNMP object profiles

Set `snmp_vendor_profile: auto` on an SNMP target to read the applicable
vendor objects. A specific profile ID also verifies the currently observed
`sysObjectID` before it reads those objects. Ambiguous identities, missing
objects and mismatched SNMP wire types leave the existing standard readings
available. Profiles use the target's current SNMP credential and collection
cadence. They issue only read operations.

| Profile | First supported identity | Additional original readings |
| --- | --- | --- |
| `cisco-ios` | Catalyst 2960-X | CPU by processor index |
| `cisco-ios-xe` | ISR 4331 | CPU by processor index |
| `cisco-nx-os` | Nexus 9396PX | CPU by processor index |
| `arista-eos` | Documented Arista product subtree | HOST-RESOURCES-MIB per-processor CPU |
| `fortinet-forti-os` | FortiGate product subtree | System CPU and memory utilization |
| `juniper-junos` | Junos product subtree | CPU by chassis component and Tx/Rx optical power by reported interface index |
| `mikrotik-router-os` | RouterOS product subtree | Temperature, fan RPM and indexed Tx/Rx optical power |
| `palo-alto-pan-os` | PA-440 | Active sessions and HOST-RESOURCES-MIB CPU |
| `palo-alto-pa-5450` | PA-5450 | Active sessions and indexed power-supply capacity |
| `ubiquiti-unifi` | UniFi AP product subtree | Associated stations per virtual access point |
| `hpe-aruba-5406r` | 5406R zl2 J9850A chassis | Fan and power-supply state codes by original index |

The Device metrics view and API keep the selected profile, original system
object ID, MIB name, numeric read OID, unit and table instance. The catalogue
uses original vendor definitions and independently authored SNMP simulator
fixtures. Individual model and firmware support follows the actual wire
observations. The native MCP reader applies its existing full redaction
policy to sender-supplied metadata. [Configure local extensions](configuration.md#local-vendor-snmp-profiles)

## Physical hardware inventory

Set `physical_inventory: true` on an authorized SNMP target to collect its
ENTITY-MIB component tree, including manufacturer, model, serial number,
hardware and firmware revisions where the device supplies them. Select the
device and collector in **Planes → Device → Physical inventory** or read
the same observation through `GET /v1/device/physical-inventory` and
`probectl device physical-inventory`. Page continuations use the original
observation ID and require a fresh first page when inventory changes. The
response gives the measurement method and reports whether that poll
completed. Inventory access is recorded in the tenant audit stream.
If the required ENTITY-MIB class column is empty or unsupported, the poll is
reported unavailable and retries on the shorter failure schedule. Optional
columns may be absent without turning a valid component tree into a failure.

The collector walks the component tree again about every 12 hours after a
successful snapshot, and about one hour after a failed or unresolved one
([`snmp_physical_inventory_evidence.go`](../internal/device/snmp_physical_inventory_evidence.go)
lines 48-51 and 85; [`entity_evidence.go`](../internal/device/entity_evidence.go)
lines 30-31). Neither interval is configurable.

Optional [local reference files](configuration.md#local-device-inventory-reference-files)
add cited end-of-life notices and applicable Common Vulnerabilities and Exposures (CVE) entries from the National Vulnerability Database (NVD), including the Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) status.
Missing or stale references leave the affected coverage unknown. The
control plane keeps model and firmware matching local.

The read needs the `metrics.read` and `entities.read` permissions for the selected source
([`v1.go`](../internal/control/v1.go) line 314; [`device_config_policy.go`](../internal/control/device_config_policy.go)
line 204). The selection is four canonical values: `context_id` (the routing context),
`device_entity_id`, `agent_id` and `source_ref`
([`device_physical_inventory.go`](../internal/control/device_physical_inventory.go) lines 58-67).
When the evidence page does not list the source, the "enter source" option in the UI takes an
exact `agent_id` (at most 128 characters) and `source_ref` (at most 1024)
([`DevicePhysicalInventoryCard.tsx`](../web/src/routes/DevicePhysicalInventoryCard.tsx) lines 219-250).

### Local reference files for lifecycle and vulnerability data

The control process loads up to five operator-mounted files once at startup
([`device_inventory.go`](../cmd/probectl-control/device_inventory.go) lines 20-27).
[Configuration](configuration.md#local-device-inventory-reference-files) lists the keys.
The whole load has a 30-second limit (line 21). A file that is missing, unreadable or
invalid makes only its own source unavailable, and the control plane logs a warning that
names the source (lines 28-37). The warning's `source` is `lifecycle`, `kev`, `cpe_bindings`
or `nvd`, and its `reason` is `missing`, `invalid_or_unreadable` or `deadline_or_shutdown`.
An invalid CPE bindings file also disables the NVD source, and a failed NVD sidecar shows as
`nvd`
([`inventory_reference_files.go`](../internal/device/inventory_reference_files.go) lines 48-65, 77-79). Mount the files read-only and replace them through your
approved reference-data process. The shared indexes make no external lookup
([`inventory_reference_files.go`](../internal/device/inventory_reference_files.go) lines 32-39).

Each file must be a regular file under its size limit
([`inventory_reference_files.go`](../internal/device/inventory_reference_files.go) lines 113-139).

| File | Limit | Source |
| --- | --- | --- |
| Lifecycle | 16 MiB, 16,384 records | [`lifecycle_catalog.go`](../internal/device/lifecycle_catalog.go) lines 21-24 |
| CISA KEV | 16 MiB | [`kev_catalog.go`](../internal/device/kev_catalog.go) line 19 |
| CPE bindings | 1 MiB | [`inventory_reference_flags.go`](../internal/device/inventory_reference_flags.go) line 22 |
| NVD file on disk | 513 MiB (the 512 MiB feed limit plus 1 MiB), gzipped or not | [`inventory_reference_files.go`](../internal/device/inventory_reference_files.go) lines 94-95 |
| NVD feed after decompression | 512 MiB | [`nvd_catalog.go`](../internal/device/nvd_catalog.go) lines 20, 87 |
| NVD sidecar | 8 KiB | [`nvd_feed_metadata.go`](../internal/device/nvd_feed_metadata.go) line 21 |

The NVD file needs both the sidecar and a non-empty CPE (Common Platform Enumeration) bindings
file, or the NVD source is unavailable ([`inventory_reference_files.go`](../internal/device/inventory_reference_files.go) lines 60-65, 77-79).
A snapshot older than 30 days is unavailable for a new lookup
([`device_physical_inventory.go`](../internal/control/device_physical_inventory.go) line 32).
CVE coverage applies to the supplied snapshot and the reviewed product bindings. KEV status
is supplied for a CVE already matched to the exact observed component, so an absent flag can
reflect an unavailable reference or incomplete applicability. The authorized inventory stays
available while reference data is missing.

The lifecycle file preserves separate dates for end of sale, end of security fixes and end of
support. Each record needs an exact manufacturer and model, an `https://` notice URL, a
publication date that is not after `observed_at`, and at least one milestone date. A record
repeated with different content makes the whole file invalid
([`lifecycle_catalog.go`](../internal/device/lifecycle_catalog.go) lines 63-108). Include only
notices whose model and scope apply to your devices, and omit regional milestones whose
applicability you cannot establish.

```json
{
  "version": 1,
  "observed_at": "2026-11-21",
  "records": [{
    "manufacturer": "Example Networks",
    "model": "EX-100",
    "notice_url": "https://equipment.example.com/notices/ex-100",
    "notice_published_at": "2026-04-01",
    "end_of_sale": "2026-10-31",
    "end_of_security_fixes": "2027-10-31",
    "end_of_support": "2028-10-31"
  }]
}
```

The sidecar is the publisher's metadata file for the NVD snapshot. It must carry a modified
time, a size from 1 byte up to 512 MiB and a 32-byte digest
([`nvd_feed_metadata.go`](../internal/device/nvd_feed_metadata.go) line 75). A CPE binding records the exact observed manufacturer and
model. Set `version_field` to `firmware` or `software`, whichever field the published advisory
covers. Set `version_order` to `exact_only` for strings without a reviewed ordering rule.
`numeric_dot_equal_width` admits a range only when both values have the same number of numeric,
dot-separated components. One model can carry one binding per version field
([`inventory_reference_flags.go`](../internal/device/inventory_reference_flags.go) lines 55-82).

```json
{
  "version": 1,
  "bindings": [{
    "manufacturer": "Example Networks",
    "model": "EX-100",
    "version_field": "firmware",
    "cpe_part": "o",
    "cpe_vendor": "example_networks",
    "cpe_product": "ex_100_firmware",
    "version_order": "numeric_dot_equal_width"
  }]
}
```

## Physical adjacency — direct LLDP/CDP evidence

Metrics say how a port feels; LLDP/CDP says which port is plugged into which
neighbor. On an already-configured SNMP target, `neighbors: true` enables
read-only walks of the standard LLDP-MIB and CISCO-CDP-MIB through the same
authenticated session used for metrics. Each normalized row carries:

- tenant-bound agent and local device identity;
- local interface index and port;
- remote chassis/name, port, management address, platform, and capabilities
  when the device supplies them;
- protocol (`lldp` or `cdp`), observed time, fresh-until time, and confidence.

The row is an observation, not a guess. The control plane persists it before
acknowledging the bus message, then folds a `physical` edge into only that
tenant's topology. A remote management address is used as the remote node when
present; otherwise the protocol/chassis identity remains distinct. There is no
automatic identity merge and no invented [IP](glossary.md#ip).

Bounds keep one noisy device from becoming the product: 256 neighbors per
device snapshot, 16,384 retained rows per tenant, 500 rows per API read, and a
24-hour stale-evidence window. Each new source snapshot replaces the prior
current rows for that agent/device. Unsupported MIBs are an honest empty
snapshot, not an error and not synthetic topology.

Operators see the same evidence in **Planes → Device**, as `physical` edges and
coverage on **Topology**, through `GET /v1/device/neighbors`, or with
`probectl device neighbors`. Every surface distinguishes current, stale,
future/unknown, unavailable, empty, and truncated states.

Every neighbor-enabled target also emits a separate, versioned collection
receipt after each authoritative LLDP and CDP attempt on
`probectl.device.collection-outcomes`. The receipt is deliberately separate
from `probectl.device.neighbors`: a failed walk therefore cannot replace
last-known-good adjacency with an apparently healthy empty snapshot. Its stable
states are `ok_with_rows`, `healthy_empty`, `unsupported`, `failed`, and
`never_observed`; stable reason and next-action codes explain which one applies.
Only the configured target, agent, protocol, attempt/success times, row count,
and allowlisted codes are carried. Credentials, raw varbinds, discovered
neighbors, and free-form errors are excluded.

The forced-RLS current-receipt store keeps at most 4,096 target/protocol rows
per tenant for 30 days, and reads return at most 500. Operators see the same
tenant-audited contract in **Planes → Device**, **Admin → Device collection
readiness**, `GET /v1/device/collection-outcomes`, generated software development kits (SDKs), and
`probectl device outcomes`. The support bundle includes the same states using
bundle-local `agent-NNNN` and `target-NNNN` references, never raw identifiers.

This is intentionally narrow. It does not scan a subnet, probe discovered
addresses, open a CLI/[SSH](glossary.md#ssh) session, fetch from a vendor service, mutate a device,
or infer bridge FDB, ARP/ND, or STP relationships. Those later evidence types
would require a separately reviewed scope.

## Correlation — tying device interfaces to the other planes

A device interface is the join point between planes — the way a flight number
joins the departure board, the baggage belt, and the crew roster. Each SNMP
poll also builds
an **interface inventory**: for every interface, its `ifIndex` (the interface's
numeric slot on the device — the same number flow exports use), its `ifName`
(falling
back to `ifDescr`), and the IP addresses from `ipAddrTable`. The
`device.Correlator` then joins the other planes on it:

- **path hop → interface**: a traceroute responder IP matches an interface
  address (or the device's management address gives a device-level match) — so a
  slow hop in a path test becomes "this hop is `core-sw1`".
- **flow → interface**: a flow record's `(exporter address, ifIndex)` pair
  matches the exporting device's named interface — turning the opaque
  "ifIndex 7" in a flow export into "`core-sw1` eth7".

This is what lets a cross-plane [incident](glossary.md#incident) say *"the path test slowed at the same
interface where the flow plane sees a traffic spike and the device plane sees
rising discards"* — one interface, three views.

### When identity sources disagree

SNMP and gNMI do not always agree. A replacement device may reuse an address, an
interface may be renamed, or two inventories may claim the same interface
address. A normal graph-label upsert would keep only the newest string, making
the disagreement invisible. probectl therefore records the bounded normalized
claim **before** updating the display label.

The local identity index detects five conflict shapes:

- one device name claimed by competing management addresses;
- one management address claimed with competing device names;
- one interface address claimed by competing devices;
- one `(device address, ifIndex)` claimed with competing interface names;
- one `(device address, interface name)` claimed with competing indexes.

`GET /v1/device/identity-conflicts` exposes those records with the source,
tenant-bound agent, first/last observation time, age, evidence basis, competing
values, and the path/flow/topology correlations that could be wrong. The read is
bounded to 200 response rows; the tenant-local store is capped at 1,024 identity
keys, eight provenance claims per key, 64 interface addresses per observation,
and 512 Unicode characters per normalized identity field. Truncation is
explicit. Future-clock evidence is `unknown`, old disagreement is `stale`, and
two fresh distinct sources are an `active` high-confidence conflict.

The same native review card appears under **Planes → Device** and **Topology**,
and the CLI path is `probectl device conflicts`. It is intentionally
observe-only: the proposal says what a human should verify, while
`merge_supported:false` guarantees the API has no merge/remediation operation.
Correct the authoritative producer or inventory outside probectl, then let
retention remove the losing claim. No external identity service, geolocation,
or outbound lookup participates.

## Discovery and import review

### From the console: scan, review, add

**Planes → Device → Discover devices** runs discovery without touching a
file. An admin (`agent.write`) picks one of the tenant's registered device
collectors, the ranges, one of the SNMP credentials that the collector has, and
whether to repeat the scan (every 6, 12 or 24 hours, or weekly). The
collector pulls the scan, runs it with the credential only it holds, and
reports the devices that answered. The scan list shows how many addresses were
asked, how many answered and how many still wait for a decision, and a scan reads
**Reviewed** once none waits. The first and the last address of a [CIDR](glossary.md#prefix)
range stand for the network itself and are not asked: name such an address on a line of its own if a device
has it. The collector asks 32 addresses at a time and waits four seconds for a silent one, so a /24
takes about half a minute and the largest scan about two, for each credential. A device that sends data
already, for example because the collector's own configuration names it, reads **Already monitored**. The admin ticks
the ones to keep and chooses **Add selected to monitoring**; from its next pull the collector
polls them with its own defaults and collection profile, as if they were in
its `devices:` list. A device that is no longer approved (or whose scan is
deleted) stops being polled. Devices in the collector's own configuration are
never touched. The same is on the API (`/v1/device-discovery/...`) and the
command line (`probectl device-discovery collectors|list|create|get|run|review|delete`).

With each pull a collector says which credentials it has: their names and what each
can be used for, never a secret ([`creds.go`](../internal/device/creds.go)). The form
offers those. When the collector has none for the job, the form shows the lines to put
into `/etc/probectl/device-agent.env` where it runs, and offers the new name as soon as
the restarted collector has said it. A collector that has never asked for work is shown
with the settings it still needs, and the console makes its token.

The safety rules are the ones below: IPv4 that is on nobody's Internet only,
1,024 hosts at most a scan, credentials by name. The control plane keeps only
the credential names, the ranges and what answered; a reported address outside
the scan's ranges, or found with another credential, is dropped. Every step is
audited (`device.discovery_create`, `_claim`, `_result`, `_review`, `_run`,
`_delete`).

Turn it on in the collector's configuration:

```yaml
discovery:
  enabled: true
  api_url: https://probectl.example.com:8443   # the control plane's HTTPS origin
  ca_file: /etc/probectl/control-ca.pem         # optional; system roots otherwise
  token_file: /etc/probectl/discovery-token     # holds only device.discovery.collect
  # collector_id: defaults to agent_id
  # interval: 30s                               # minimum 10s
```

The token is an API token scoped to `device.discovery.collect` alone, so it
can pull this collector's scans and report results and do nothing else. A
tenant admin (the admin role holds the permission) mints it once:

```bash
probectl api-tokens create --body '{"name":"branch-collector discovery","scopes":["device.discovery.collect"],"expires_in_hours":8760}'
```

The collector re-reads the file on every pull, so you can rotate it in place.
A collector with discovery on may start with no static devices; each pull marks
it seen, so it shows online in the fleet before it polls anything.

### Stream a monitored device

Polling asks once a minute. A device that speaks [gNMI](#gnmi-transport-security) can
send its interface counters by itself, every 30 seconds. In **Planes → Device →
Devices**, open the menu of the device and choose **Turn on streaming**. Choose the
credential (a user name and a password on the collector; the form shows the lines that
add one) and the port; the form knows the usual port of the common makes. From its next
pull the collector subscribes to the interface counters and status besides polling, and each
interface keeps one row with the newest reading of each value. The device's row says
**Waiting for its stream** until the first reading arrives and **Streaming** from then on.

It works the same for a device that was added from a scan and for one that the collector's
own file lists: nobody has to edit that file. Only a collector with `discovery` off takes no
work from the console, and then the form shows the lines for its file. The control plane
turns streaming on only for an address that the collector already reports readings of, so
a collector never sends its login to an address that its operator did not give it.
The same from the command line:

```bash
probectl device-discovery devices
probectl device-discovery stream JOB_ID --body '{"address":"10.1.0.1","credential":"gnmi-ro","port":57400}'
probectl device-discovery stream JOB_ID --body '{"address":"10.1.0.1"}'   # stops it
# a device of the collector's own file; "device-discovery devices" then lists it with its JOB_ID
probectl device-discovery stream-own --body '{"collector_id":"COLLECTOR_ID","address":"10.1.0.2","credential":"gnmi-ro"}'
```

The stream is TLS with a verified certificate, like every gNMI stream. For devices
whose certificates come from your own authority, name it once on the collector:

```yaml
discovery:
  gnmi_ca_file: /etc/probectl/device-ca.pem
```

Turning it on or off needs `agent.write` and is audited as `device.stream`. A device
that the collector's own file already streams is left alone.

### From the command line

The device agent can also run a **review-only discovery job**:

```bash
./bin/probectl-device-agent discover -job discovery.json -out review.json
```

Discovery is intentionally shaped like a flashlight, not a bulldozer, from the
console or the command line. A job must
name one tenant, one or more **safe IPv4 ranges**, and one or more tenant-owned
credential references. Safe means private RFC 1918, loopback, link-local, the shared
space of carriers (`100.64.0.0/10`) or the range for test labs (`198.18.0.0/15`); a
public range such as `8.8.8.0/24` is rejected before any probe runs. Jobs also
have a `max_hosts` ceiling (default `1024`) so a typo cannot become a broad
scan.

Example job:

```json
{
  "id": "edge-rack-01",
  "tenant_id": "t-acme",
  "created_by": "netops@example.com",
  "ranges": ["10.10.40.0/28"],
  "max_hosts": 14,
  "credentials": [
    {"tenant_id": "t-acme", "name": "core-ro", "transport": "snmpv2c"}
  ],
  "classifier_rules": [
    {"role": "edge-router", "sys_name_contains": ["edge"], "confidence": 0.9},
    {"role": "access-switch", "sys_descr_contains": ["switch"], "min_interfaces": 8}
  ]
}
```

Credential entries are names only. The same `PROBECTL_DEVICE_CRED_<NAME>_*`
environment or secret-reference resolver used by normal polling resolves the
material at probe time. If a credential name is wrong or belongs to a different
tenant than the job, discovery fails closed.

Each answering device is classified from SNMP evidence: `sysName`, `sysDescr`,
and interface names/descriptions. Operator classifier rules run first; built-in
fallbacks label obvious routers, switches, and firewalls conservatively. The
output is a **review JSON** with `status: "review_required"` and each device in
`activation_state: "pending_review"`. In other words, discovery can suggest
targets, but it cannot activate monitoring by itself. An explicit review step
turns accepted candidates into ordinary device-agent `devices:` targets, and the
result carries audit events for job start, device discovery, review required,
and per-device approval.

For demos and tests, `-fixture fixture.json` drives the same workflow without
touching the network:

```json
{
  "devices": [
    {
      "address": "10.10.40.2",
      "sys_name": "edge-r1",
      "sys_descr": "router os",
      "interfaces": [
        {"index": 1, "name": "wan0", "oper_up": true, "addrs": ["10.10.40.2"]}
      ]
    }
  ]
}
```

## Credentials — referenced by name, never stored

Device credentials (SNMP communities, SNMPv3 passphrases, gNMI passwords) are
secrets, and probectl treats them like the guardrails demand: **config files
reference a credential by *name* only** — the secret material itself is resolved
at runtime through `device.CredentialSource` and is **never written to config or
git, and never logged** (the `Credential` type's `String()`/`GoString()` render
as `credential(redacted)`). Think coat check: the config holds only the
ticket; the cloakroom — the environment today, a secrets backend later — holds
the coat.

What happens inside, in order:

1. The config names a credential (`credential: core-ro`). The name is the only
   credential text in the YAML and in the quick-start environment. The
   configuration preview carries no credential name, and the bus carries none.
2. The agent builds its credential source in
   [`main.go`](../cmd/probectl-device-agent/main.go): `device.NewSecretsCredentials`
   over the secret resolver that `secrets.FromEnv` configures. It reads the
   `PROBECTL_DEVICE_CRED_<NAME>_*` environment values for that name. A value can
   be a literal, or a secret reference such as
   `vault:kv/netops/snmp#community`; a literal passes through and a reference is
   fetched from the backend ([`secretscreds.go`](../internal/device/secretscreds.go)).
   [Secrets](secrets.md) lists the backends.
3. Before it starts any loop, the agent resolves every device credential once. A
   name with no environment values at all stops the agent with an error.
4. Each SNMP cycle and each gNMI (re)connection resolves the credential again, so
   a secret rotated upstream applies without a restart. If resolution fails, the
   agent skips that cycle and never polls with stale material (see
   [Polling limits and error behaviour](#polling-limits-and-error-behaviour)).
5. The secret reaches the device and nowhere else. The SNMP library holds the
   community or USM passphrases for the session. A gNMI username and password
   travel as gRPC metadata only over the verified TLS channel. The protobuf
   messages for metrics, neighbors, collection receipts and trap events have no
   credential field; a stored trap names the matched source or USM user
   (`auth_principal`) and never the secret.

The control plane stores no device credentials: no migration defines a table for
them, and the agent resolves credentials locally, so the device agent path has
nothing to encrypt at rest on the server. The secret lives in the agent's environment or in the secret backend.

The default layout reads the environment. The deb and the rpm start the agent with the
values in `/etc/probectl/device-agent.env`, when that file exists: one `NAME=value` a line,
owned by root with mode 0600. For a credential named `core-ro`
(uppercased, with `-`/`.` mapped to `_`), the variables are
`PROBECTL_DEVICE_CRED_CORE_RO_COMMUNITY` for SNMP v2c, `..._USERNAME` for SNMP v3
and gNMI, `..._AUTH_PROTO` and `..._AUTH_PASS` and `..._PRIV_PROTO` and
`..._PRIV_PASS` for SNMP v3 and `..._PASSWORD` for gNMI. The meaning and
defaults of each variable are in the
[credential table in Configuration](configuration.md#device-telemetry-agent-probectl-device-agent).

A credential name that resolves to *nothing* **fails closed at startup** — a
typo can't silently downgrade you to an unauthenticated poll; the agent refuses
to start instead. This is the real output of the agent started with the
quick-start environment (below) and no `PROBECTL_DEVICE_CRED_CORE_RO_*`
variable set. The first line the agent printed, the warning that the default
in-process bus delivers nothing, is omitted here:

```text
{"time":"2026-12-05T22:57:45.953548+05:30","level":"INFO","msg":"secret backends configured","schemes":["env"]}
probectl-device-agent: device: credential "core-ro" not found (set PROBECTL_DEVICE_CRED_CORE_RO_* env vars; values may be secret references)
```

References already resolve through the configured secret backends; [Secrets](secrets.md) lists them and how rotation reaches the agent.

## SNMP trap authentication

The trap listener accepts a trap only from a configured source
([`trap.go`](../internal/device/trap.go) lines 250-294):

- **SNMPv2c.** The packet's community must equal the community of a configured
  `snmpv2c` source, and the sender's address must match that source. Both cross
  the network readable, so use SNMPv3 where the device supports it. The agent
  logs a warning for every SNMPv2c source.
- **SNMPv3.** The agent refuses a trap that does not carry the authentication
  flag, that uses a security model other than the user-based security model
  (USM), or that has an empty username or engine ID. The username must then
  equal the username of a configured `snmpv3` source whose address matches. A
  source needs both `USERNAME` and `AUTH_PASS` (line 376).
  If that source also has `PRIV_PASS`, the trap must carry authPriv; an
  authenticated but plaintext authNoPriv packet is refused.
- **Address.** A source `address` is one exact IP address. An empty `address`
  accepts any sender, so set it where the sender is fixed (lines 575-583).

Any other trap is refused and counted, and nothing is published.

## SNMP traps — the read model

An accepted trap travels agent → the tenant's `trap-events` lane → the control
plane's `DeviceTrapConsumer` → the `device_traps` table → the API, the CLI and
the Device page. Each hop keeps the tenant boundary:

- **The tenant is the lane's, never the payload's.** On a tenant-namespaced
  lane (every tenant has one, hybrid and siloed tenants included) the lane
  names the tenant and overwrites whatever the record claims; the claimed agent
  must still be registered in that tenant. On the shared pooled lane the
  claimed (tenant, agent) pair must be registered, and strict-lane mode
  (`PROBECTL_INGEST_STRICT_TENANT_LANES`) refuses the shared lane outright.
  A batch with no identity, mixed identities or an unregistered pair is
  dropped and counted, never stored.
- **Untrusted input is bounded before storage.** At most 64 events per bus
  record and 64 varbinds per trap (the first 64 are kept and the record is
  marked `varbinds_truncated`), values capped at 512 bytes, OIDs dotted-decimal
  only; a binary octet string (a MAC address, an engine id) is stored as
  `0x…` hex. A device clock in the future is clamped to the receive time.
- **Idempotent on redelivery.** The agent's dedup fingerprint is unique per
  (tenant, agent), so a redelivered bus record inserts nothing. A storage
  failure is not acknowledged, so the bus redelivers it.
- **Storage is the tenant boundary.** `device_traps` (migration 0126) carries
  a non-null `tenant_id`, FORCE ROW LEVEL SECURITY and the tenant write fence
  from its first migration. Pooled and hybrid tenants' rows live in the shared
  table under row security; a siloed tenant's live in its own schema.
- **Retention.** Rows older than 30 days, and rows past the newest 10,000 per
  tenant, are pruned on write. Tenant erasure removes them all; subject
  erasure removes the rows whose sender, device address or varbind values
  match the subject. Nothing here is a configuration key.
- **No credential material, anywhere.** A record names the matched source
  (`auth_principal`: the configured source name for SNMPv2c, the USM user name
  for SNMPv3) and never the community or a passphrase.

`GET /v1/device/traps` (permission `metrics.read`) returns the caller tenant's
traps newest first, with `device` (exact address), `since`/`until` (RFC 3339,
on the receive clock) and `limit` (default 100, hard cap 500) filters:

```bash
probectl device traps --query device=10.0.0.1 --query since=2026-10-22T00:00:00Z --json
```

```json
{
  "contract_version": "probectl.device-traps/v1",
  "items": [{
    "id": "…", "agent_id": "device-agent-1",
    "device_address": "10.0.0.1", "source_address": "10.0.0.1",
    "auth_principal": "core-ro", "version": "snmpv3",
    "kind": "snmp.trap.link_down", "severity": "warning",
    "trap_oid": ".1.3.6.1.6.3.1.1.5.3", "trap_name": "linkDown",
    "if_index": 2,
    "varbinds": [{"oid": ".1.3.6.1.2.1.2.2.1.1.2", "type": "Integer", "value": "2"}],
    "observed_at": "2026-10-22T12:00:00Z", "received_at": "2026-10-22T12:00:00Z"
  }],
  "collection_running": true, "effective_limit": 100, "truncated": false,
  "retention": {"max_per_tenant": 10000, "retention_days": 30, "max_varbinds": 64}
}
```

To be told when a trap arrives, create an alert rule of type `trap` (match a
trap OID, optionally a device and one varbind value, resolve on a clear trap or
after a hold time); it fires through the ordinary alert channels — see
[Trap rules](alerting.md#trap-rules).

`collection_running: false` means this deployment has no trap store wired;
the list is then empty and nothing is inferred. The Device page's **Traps**
card shows the same rows: time, device and agent, trap name and OID, the key
varbinds (the sysUpTime/snmpTrapOID header is skipped) and the SNMP version.

## Syslog and config archive

The Device page's **Syslog patterns** table groups an hour of original
observations. Each pattern retains its count and first and last receiver
clocks. The pattern ID identifies a versioned structure within the tenant.
The page reports older retained rows without indexed patterns. TLS syslog
sources with a configured family can recognize original interface,
adjacency and power-supply messages. The normal syslog view retains the
original lines.

`GET /v1/device/syslog/patterns`, the generated SDKs, `probectl device
syslog-patterns` and the `device_syslog_patterns` MCP tool take an explicit
half-open `from` to `to` observation interval and an optional exact device
filter. Use UTC timestamps. The output limit controls the number of groups,
and the coverage fields count the complete admitted source interval.

Select **Compare** for a pattern to compare its last completed UTC hour
with the same clock hour in the preceding six weeks. Use `pattern_id` and
`frequency=weekly` with an explicit completed hour on the endpoint or
tool. The comparison needs three usable weeks. It returns the exact count
band with links to the current, earliest and latest observations used.
Intervals without a matching indexed observation, with unindexed rows, or
that exceed input admission contribute no training point.

An authenticated syslog source can explicitly bind to a device with
`fault_device`. Recognized interface-down and power-supply fault messages
from that device become warning signals. [BGP](glossary.md#bgp) neighbor faults also need a
`fault_routing_instance` matching any instance in the original message.
Repeated faults from the same device and subject within the correlation
window appear in one incident. Each signal retains the original syslog
event ID and receiver clock. A source with a pattern family alone provides
pattern counts.

Each stored inbound syslog event records its provenance: `source.name`,
`source.address`, `auth.method` and the wire `format`, plus `tls.client_subject`
when the sender presented a client certificate
([`ingest.go`](../internal/siem/ingest.go) lines 241-251).

The device operations surface covers two basic network management system (NMS) and network configuration management (NCM) workflows without
turning probectl into a vendor-managed collector:

- `POST /v1/device/syslog` accepts one authenticated syslog line for the caller's
  tenant. The parser extracts PRI facility/severity and common host/app fields
  when present, but preserves the original line for investigation. `GET
  /v1/device/syslog` reads only the caller tenant's rows, with optional `device`
  and bounded `limit` filters.
- `POST /v1/device/configs` archives one device config version for the caller's
  tenant. Common secret-bearing lines (`password`, `secret`, `community`,
  `token`, keys) are redacted before storage; the stored content hash and
  previous hash produce an explicit drift flag on version 2+. `GET
  /v1/device/configs` lists the tenant's config versions, newest first.

On a PostgreSQL-backed control plane, each of these POSTs commits its tenant
audit event in the same transaction as the device row. If the audit append is
unavailable, the API returns `503` and rolls the device row back; a missing
transaction-capable device store also fails closed.

The native **Planes → Device → Config archive** can compare a changed version
with its exact archived predecessor. The action appears only when the selected
row's `previous_hash` matches the immediately preceding original version's
`content_hash` in the
already-authorized response and both redacted contents are present. The line
comparison is deterministic, dependency-free and computed in the browser over
the complete admitted snapshots. Every changed line remains available through
paging; distant unchanged context can be expanded in full. The edit search has
finite work: high churn uses a clearly labeled complete replacement, retaining
all original lines and complete replacement-operation counts. No character,
line-count or changed-row cutoff truncates the archived content. It never
contacts the device, sends content to a model
or external service, invents missing history, or offers a write/rollback action.
`probectl device configs` reaches the same tenant-scoped API and returns the
same redacted contents and hash linkage for CLI/export workflows; it does not
claim a separate unredacted or device-control path.

An optional `binding` on `POST /v1/device/configs` explicitly associates an
operator-submitted archive with `context_id`, `device_entity_id`, `agent_id`
and `source_ref`. The server verifies that exact tenant-owned device/source
assignment and records its original assignment clocks. This is an operator
assertion; it does not attest that an agent collected the configuration. Each
source incarnation has its own version stream across display-name changes;
name-only legacy rows remain separate. The Device screen displays the binding
and refuses comparison when the immediate original predecessor is missing.

Path interface health and path-bound explanations include complete admitted
archive references for the exact current source, with original IDs, hashes,
versions and clocks. They never join by a global device name or address and
never include configuration content. A missing predecessor is explicitly
unavailable. Current context grants, source assignment, original records and
the originating credential are rechecked before publishing linked evidence.
Configuration archives remain observe-only; no device write or rollback is added.

This is intentionally **customer/MSP-owned**: use a local device agent, collector
script, or automation runner to submit syslog/config rows over the authenticated
control-plane API. probectl does not offer managed-device custody and does not
bill by line, config, byte, or device volume.

A note for **[FIPS](glossary.md#fips) deployments**: the SNMPv3 USM (User-based Security Model —
SNMPv3's built-in authentication/encryption layer) algorithms run
inside the SNMP library — they are protocol-mandated, exactly like a TLS
handshake, not a probectl crypto path. SNMPv3's older MD5 and DES options are not
FIPS-approved, so prefer SHA-2 + AES, or use gNMI over TLS.

### Configuration policy

Open **Configuration policy** on a canonically bound archive under
**Planes → Device → Config archive**. Readers can inspect the archived
evaluation and download its CSV. Operators with current `metrics.write`
and `entities.read` for the device can publish a new revision. Each edit
includes the expected current revision, so a concurrent update leaves the
new draft uncommitted. An empty revision deactivates the policy.

Use literal required or forbidden text or choose a supported template.
Cisco IOS templates check NTP servers, SNMPv3, VTY input transports, the
default AAA login method and remote logging. FRRouting templates check
an explicit syslog or file destination. Chrony templates check a captured
server, pool or peer directive. Captures with missing or ambiguous
configuration can yield **Evidence unavailable**. A chrony include whose
content is absent can keep a missing time source unresolved.

New, canonically bound archives use the active revision when they are
stored. The result cites that revision, the exact original redacted
archive hash and the offending line positions. A forbidden line is read
back from the same redacted archive under current device authority. New
revisions apply to later archives and leave existing evaluations readable
with their original revision. A violation emits an operator-facing
incident signal referring to that archive. The signal has no device action.

`GET /v1/device/config-policy` and `PUT /v1/device/config-policy` read or
publish the rules for an explicitly supplied device binding.
`GET /v1/device/configs/{id}/policy-evaluation` returns the retained result.
Use `format=csv` for the complete authorized export. The corresponding CLI
operations are `probectl device config-policy`,
`probectl device set-config-policy` and `probectl device config-policy-evaluation`.

## gNMI transport security

gNMI always dials **TLS with certificate verification** — using the system root
store, or a private [CA](glossary.md#ca) via `ca_file` (a non-empty file replaces the system roots).
Verification is never disabled, and plaintext configuration is rejected before
dialing (a core guardrail: every outbound channel validates certificates): a
`gnmi.plaintext: true` key fails configuration validation with `gnmi.plaintext is
forbidden; verified TLS is required`. The channel uses the shared outbound policy
in `internal/crypto`: TLS 1.2 or later (1.3 when the device offers it) with
AEAD-only cipher suites ([`tls.go`](../internal/crypto/tls.go)). The agent presents no
client certificate to the device. When a credential sets a username/password, it
rides gRPC metadata only over that verified channel.

Each gNMI Subscribe response is capped at 4 MiB by an explicit client
`MaxCallRecvMsgSize`, matching the agent and [OTLP](glossary.md#otlp) gRPC safety ceiling. Hostile
or buggy devices that send an over-sized frame are rejected before normalization,
and the normalization path is covered by `FuzzGNMINormalize`.

gNMI collection supports only the OpenConfig leaves in the metric table above.
The agent subscribes to the configured paths in `SAMPLE` mode at the configured
interval and normalizes each notification; leaves it does not map are skipped.
It accepts unsigned, signed, double and boolean values, and the string `UP`
(case-insensitive) for `oper-status`. A reconnect re-subscribes with the same
paths. [`gnmi.go`](../internal/device/gnmi.go) is the source.

## Exact counter history

The metrics lane drops a counter sample that goes down, because a decrease looks
like a device reboot or a counter wrap
([`runtime.go`](../internal/device/runtime.go) lines 510-515). Capacity work
needs the original values, so an explicitly configured SNMP target also
publishes the original typed counters of each complete poll on the tenant's
`probectl.device.counters` lane ([`bus.go`](../internal/bus/bus.go) lines 63-67).
The lane keeps 32-bit and 64-bit values at their original width, and a
publishing failure never stops the metrics lane
([`counter_emit.go`](../internal/device/counter_emit.go) lines 11-13).

Publishing needs the evidence channel. The collector writes the complete poll
witness through the evidence connection before it publishes the original bytes
([`counter_bus.go`](../internal/device/counter_bus.go) lines 22-24). A collector
without an evidence connection (no `evidence:` block;
[`main.go`](../cmd/probectl-device-agent/main.go) line 180) keeps exact counter
history off: the emitter refuses with `ErrCounterWitnessNotConfigured` (line 68),
and the collector says so once as a warning and counts each skipped poll as
`exact_counter_unavailable`
([`counter_emit.go`](../internal/device/counter_emit.go) lines 54-64). A real
delivery failure is still an error with its cause, at every poll. The metrics
lane keeps working. The consumer checks the sender witness itself, so bus delivery
alone proves nothing
([`device_counters.go`](../internal/pipeline/device_counters.go) line 141).

On the control plane:

- **Storage.** Counter history uses the same backend as the flow store: ClickHouse
  or the in-process memory store. The memory store refuses a new whole poll when
  its byte budget is full and never evicts an older poll
  ([`counter_history_memory.go`](../internal/store/flowstore/counter_history_memory.go)
  lines 47-48).
- **Witness pool.** The consumer reads and writes witnesses through its own
  [PostgreSQL](glossary.md#postgres) pool: the main pool's credentials and TLS, at most four connections
  and no idle minimum. The leases then cannot starve a cold silo-router refresh
  of its main-pool connection
  ([`serve_device_counters.go`](../cmd/probectl-control/serve_device_counters.go)
  lines 28-36).
- **Retention.** The history follows the tenant's flow retention, which falls back
  to `PROBECTL_FLOW_RETENTION_DAYS`
  ([`serve_device_counters.go`](../cmd/probectl-control/serve_device_counters.go)
  line 38; [Data retention](data-retention.md)).
- **Export.** A tenant or subject export includes `device_counters.jsonl`, with
  integer words and nanosecond clocks as decimal strings so a JSON reader cannot
  round them ([`inventory.go`](../internal/govern/inventory.go) line 54;
  [`device_counters.go`](../internal/tenantlife/device_counters.go) line 52).
- **Source binding.** Raw publication needs an active operator-owned binding
  from the sender to the device target (an unexpired `entity_source_contexts`
  row with `source_kind` `device_target`) and a sender identity that is not
  revoked. A missing, revoked or rebound source refuses that poll
  ([`device_counter_capture.go`](../internal/store/device_counter_capture.go)
  lines 100-125 and 197-236). The metrics lane is independent, so legacy metrics
  continue ([`counter_emit.go`](../internal/device/counter_emit.go) lines 11-13).
  [Sender-bound evidence](entity-registry.md#sender-bound-evidence) describes the
  binding.
- **Complete polls only.** The control plane writes the points first. It counts
  them back, and only then writes the poll's commit marker, so a partial
  ClickHouse insert stays private until the complete poll is verified. An exact
  retry keeps the same point IDs
  ([`counter_history_clickhouse.go`](../internal/store/flowstore/counter_history_clickhouse.go)
  lines 110-155; [`counter_history_schema.go`](../internal/store/flowstore/counter_history_schema.go)
  lines 90-96; [`device_counter_publication.go`](../internal/store/device_counter_publication.go)
  lines 19-23; [`inventory.go`](../internal/govern/inventory.go) line 54).
- **Age and retention.** A poll that started before the retention window at
  publish time is refused ([`device_counter_publication.go`](../internal/store/device_counter_publication.go)
  lines 73-98). A retention of `0` deletes nothing
  ([`device_counters.go`](../internal/tenantlife/device_counters.go) lines 13-14
  and 70-75).
- **Erasure.** Erasure removes the stored payloads and keeps hash-only receipts,
  so an identical late poll cannot rebind its old bytes to a new source
  ([`0189_device_counter_captures.sql`](../migrations/0189_device_counter_captures.sql)
  lines 31-38). Only a data-erasure transition advances the poll replay cutoff; a
  report-cache generation change does not, and an erasure in progress cannot
  clear its marker early
  ([`0189_device_counter_captures.sql`](../migrations/0189_device_counter_captures.sql)
  lines 7-29; [`0190_counter_observation_erasure.sql`](../migrations/0190_counter_observation_erasure.sql)
  lines 30-65; [`device_counter_capture.go`](../internal/store/device_counter_capture.go)
  line 87).
- **Budgets.** [Configuration](configuration.md#exact-counter-history) lists the
  memory, work, time and witness-state keys.

## Configuration

See [`deploying-agents.md`](deploying-agents.md) for where the device agent
sits in the producer catalog (placement, service files, the full
producer-to-first-data path), `deploy/agent/probectl-device-agent.example.yml`
for the YAML form, and [`configuration.md`](configuration.md) for every key.
Quick start against one switch. The tenant and agent identifiers here are
placeholders. The control plane only accepts UUIDs that are registered; copy the
real values from the collector registration (`POST /v1/collectors/register`, also
**Admin → Register collector**), which returns a config hint with `tenant_id`, the
agent id and any bus namespace (see
[How a record reaches the right tenant](#how-a-record-reaches-the-right-tenant)).

```bash
export PROBECTL_DEVICE_TENANT=t-acme
export PROBECTL_DEVICE_TARGET=192.0.2.1 PROBECTL_DEVICE_TRANSPORT=snmpv2c
export PROBECTL_DEVICE_CREDENTIAL=core-ro
export PROBECTL_DEVICE_PROFILE=topology-rich
export PROBECTL_DEVICE_CRED_CORE_RO_COMMUNITY=public
./bin/probectl-device-agent config-check
./bin/probectl-device-agent
```

Discovery quick start against a bounded private range:

```bash
export PROBECTL_DEVICE_CRED_CORE_RO_COMMUNITY=public
./bin/probectl-device-agent discover -job discovery.json -out review.json
```

## Testing

- The poller/normalizer is table-driven against canned protocol-data-unit (PDU) fakes (a healthy
  device, degraded MIBs, an unreachable device), and the gNMI client runs against
  an in-process mock target over bufconn — both in `go test ./internal/device/...`.
- LLDP/CDP parser fixtures prove port/protocol/provenance normalization and the
  256-row cap. `TestDeviceNeighborEvidenceStorageIsTenantIsolatedAndBounded`
  exercises forced [RLS](glossary.md#rls) and cross-tenant write/read rejection against [Postgres](glossary.md#postgres);
  control/API tests prove persistence-before-ack, physical-edge folding,
  freshness, response bounds, and foreign-tenant invisibility.
- Discovery is pinned by fixture-network tests that classify devices, keep them
  pending review, build reviewed imports, and prove a tenant cannot list another
  tenant's discovery result.
- `TestSNMPIntegration` drives the **real** SNMP client against a live target
  when `PROBECTL_TEST_SNMP_TARGET` is set; CI starts a loopback `snmpd` target
  for it, exports `PROBECTL_TEST_REQUIRE_SERVICES=1`, and fails rather than
  skips if that target is absent. Local runs can point at lab gear or another
  simulator, or skip cleanly when the target is unset.
- `TestDeviceTrapStoreIsTenantIsolated`, `TestDeviceTrapStoreIsIdempotentFilteredAndBounded`
  and `TestDeviceTrapReadIsTenantIsolatedThroughAPIAndCLI` (`-tags isolation`,
  real Postgres) prove the trap table's row security for a pooled and a hybrid
  tenant whose devices share an address, idempotent redelivery, the retention
  and count bounds, and that the API and the CLI return each tenant only its
  own traps; the `DeviceTrapConsumer` unit tests prove the lane tenant
  overrides the payload, strict-lane and unregistered-pair rejection, and the
  bounds.
- `TestDeviceTelemetryRealStack` (the F18 real-stack receipt, CI's
  integration lane) runs two tenants' **shipped** device agents against their
  own net-snmp `snmpd` containers (SNMPv3 authPriv with secret-referenced
  passphrases, and v2c, both answering at 127.0.0.1), on the YAML their
  collector registrations return. It moves each device's eth0 counter between
  polls and requires the API, the CLI and the rendered Device page to show the
  rise for that tenant only; checks LLDP neighbors and collection receipts
  under forced RLS; sends authenticated and refused traps and requires each
  tenant's own trap — and neither refused one — on its lane, through `GET
  /v1/device/traps`, `probectl device traps` and the rendered Traps card,
  and each tenant's trap alert rule to fire to that tenant's own webhook
  receiver only (B's trap first, so a rule that lost its tenant scope would
  fire A's rule before A sent anything); and byte-searches logs, responses,
  the page, the webhook bodies and every lane record for the credentials. gNMI is not part of it: it stays proven
  against the in-process mock only.
  The same journey adds an evidence-only SVID for each registered collector,
  configures its restricted mTLS channel, and creates owned source anchors and
  `sys_descr` tag rules through public APIs. Both tag projections start empty;
  A's first live poll must populate only A, then B's poll must populate B.
  API and CLI reads require exact owned identities, values and provenance.
  A real target configuration reload must change the next poll's metadata;
  manual assignment/reset and source reanchoring must preserve current
  authority, and foreign contexts and subjects remain hidden. Private evidence
  keys join the existing secret scans. In both browser themes, each tenant's
  Admin form must show its real collected tag and then clear the result when
  a foreign subject is refused. These assertions target the effective-result
  card, independently of the rule configuration also visible on the page.
  This shared dev-service fixture does not replace the authenticated TLS/SASL
  release-image proof.
- The correlation contract (hop IP ↔ interface, flow exporter+ifIndex ↔
  interface) is pinned by `TestCorrelatorHopToInterface` and
  `TestCorrelatorFlowToInterface`. `TestPollSNMPHealthyDevice`,
  `TestBusEmitterTenantTaggedBatch`, and
  `TestIdentityConflictAPIIngestsCompetingSourcesAndIsTenantScoped` prove
  interface addresses survive poll → protobuf bus → tenant-local conflict
  detection.

## Canonical entity evidence

Moved to [Canonical entity evidence](entity-registry.md#canonical-entity-evidence).
