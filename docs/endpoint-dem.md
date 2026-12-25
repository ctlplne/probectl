# Endpoint agent — last-mile / WiFi DEM

> - **Kind:** Concept
> - **What it is:** How `probectl-endpoint`, the agent that runs on a person's own laptop, measures the last mile (Wi-Fi, home router, internet provider), names the closest layer at fault, and proves to the [control plane](glossary.md#control-plane) which [tenant](glossary.md#tenant) it belongs to.
> - **Why it exists:** Probes in your data center show that a service is up. They cannot show that one remote employee has a weak Wi-Fi link or a lossy provider line. This agent measures from where the user sits and answers "is it us, or the user's Wi-Fi or provider?".
> - **Use it when:** You plan to put the agent on user devices, you must explain a verdict on the Endpoints page, you review what the agent collects and sends, or you check which operating systems the repository supports.
> - **Read before:** [Digital experience](features/digital-experience.md), for where the endpoint agent sits next to browser synthetic tests, real user monitoring and voice.
> - **Read after:** [Deploying the endpoint agent](endpoint-deploy.md), to write the configuration, enroll devices and roll out packages.

## What the agent does

`probectl-endpoint` is a small program that runs on a user's own device. It
measures the **last mile**: the final stretch between that device and the wider
internet. The last mile is the Wi-Fi link, the home router (the **gateway**) and
the internet provider's access line. A probe in your data center cannot see any
of it.

Every interval, the agent takes one **sample** of four signals:

1. **Wi-Fi link health:** signal strength, noise, link rate, band and channel.
2. **The gateway:** whether the device's first router answers, how fast, and
   how many probes it drops.
3. **The path to your targets:** per-hop round-trip time (RTT) and loss, split
   into a local, a provider-edge and a beyond segment.
4. **Session timings:** how long the [DNS](glossary.md#dns) (Domain Name System)
   lookup, the connect, the [TLS](glossary.md#tls) (Transport Layer Security)
   handshake and the first byte take for a real HTTPS ([HTTP](glossary.md#http) over TLS) request to
   each target.

It then runs an **attribution** step. Attribution walks outward from the device
(Wi-Fi, then the local network, then the provider, then the rest of the
internet) and blames the closest layer that is impaired. That verdict is the
answer to the hybrid-work question: is the slowdown ours, or the user's?

This is [DEM](glossary.md#dem) (digital experience monitoring) done on the
device. The agent measures; it does not capture packets and it does not measure
real visitors of a website. Real visitors are the job of
[RUM](glossary.md#rum), which [RUM convergence](rum.md) covers.

## How one sample works

The agent runs this loop until you stop it
([`runtime.go`](../internal/endpoint/runtime.go), `Run` and `tick`):

1. **Start.** `probectl-endpoint -config FILE` loads the YAML file, applies
   `PROBECTL_ENDPOINT_*` environment overrides, and refuses to start without a
   `tenant_id` ([`config.go`](../internal/endpoint/config.go), `Load` and
   `validate`). It then picks a delivery route: if `control.address` is set it
   runs the enrolled route, otherwise it publishes to the [message bus](glossary.md#message-bus)
   ([`main.go`](../cmd/probectl-endpoint/main.go), lines 111 and 128-134).
2. **Disclose.** It logs one line per data class it collects, then logs that it
   is starting ([`runtime.go`](../internal/endpoint/runtime.go), lines 57-62 and
   90-96).
3. **Collect, at once and then every `interval`.** The collector reads Wi-Fi,
   traces the path to the host of the first target, derives the gateway from
   the first private hop, and times a session to every target
   ([`collect.go`](../internal/endpoint/collect.go), `Collect`, lines 78-117).
   Each reader is best effort. A reader that fails is recorded in the sample's
   `unavailable` list, and the rest of the sample still forms.
4. **Attribute.** The attribution engine reads the full, unredacted sample
   ([`collect.go`](../internal/endpoint/collect.go), line 119).
5. **Redact.** The privacy policy clears the identifiers you did not allow
   ([`collect.go`](../internal/endpoint/collect.go), line 120). Redaction runs after attribution so the verdict sees the
   whole path, and before the sample is mapped, so a cleared field never leaves
   the device.
6. **Emit.** The sample becomes one result per signal and goes to the control
   plane or the bus. One failed collection or send is logged and the loop
   continues ([`runtime.go`](../internal/endpoint/runtime.go), lines 79-88).

In the diagram, [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) means
the device and the control plane each prove their identity with a certificate.
[Kafka](glossary.md#kafka) and [NATS](glossary.md#nats) are the two supported
[message bus](glossary.md#message-bus) brokers, and [ClickHouse](glossary.md#clickhouse)
is the event database.

```mermaid
flowchart LR
  subgraph device[User device]
    W[Wi-Fi reader<br/>nmcli, CoreWLAN, netsh] --> C[Collector]
    T[traceroute / tracert] --> C
    H[HTTPS session<br/>DNS, connect, TLS, first byte] --> C
    C --> A[Attribution]
    A --> P[Privacy redaction]
  end
  P -->|enrolled: mTLS stream| CP[Control plane agent listener]
  P -->|direct-bus: Kafka or NATS| B[(probectl.endpoint.results)]
  CP --> B
  B --> V[Registry check, then time-series database, fleet cache and ClickHouse]
```

### Example: start an agent and read its first sample

The example follows one device, `laptop-001`, in one tenant, through the rest
of this page. This is its whole configuration. It sets no route and no target,
so it uses the in-process memory bus (a test mode) and probes nothing off the
device:

```yaml
apiVersion: probectl.io/endpoint/v1
tenant_id: 11111111-1111-4111-8111-111111111111
agent_id: laptop-001
interval: 60s
bus:
  mode: memory # try it out: nothing leaves the machine
```

The log below is real output from a development build (`go build ./cmd/probectl-endpoint`)
on macOS arm64, run with `PROBECTL_ENDPOINT_LOG_FORMAT=text` and stopped after
four seconds. This run used the macOS arm64 build only. The warning,
disclosure, start and sample lines come from code that every platform shares
([`runtime.go`](../internal/endpoint/runtime.go), [`main.go`](../cmd/probectl-endpoint/main.go)).

```text
time=2026-12-23T12:34:09.300+05:30 level=WARN msg="bus mode is the VOLATILE in-process memory bus: telemetry is DROPPED unless a consumer runs in THIS process — a standalone collector delivers nothing. Set a durable bus (PROBECTL_*_BUS_MODE=nats|kafka with brokers) for anything but an embedded single-process or test run." component=probectl-endpoint bus_mode=memory
time=2026-12-23T12:34:09.302+05:30 level=INFO msg="endpoint data-collection disclosure" collects="WiFi signal quality (RSSI, signal, noise, link rate, channel) — no identity"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="local gateway + last-mile RTT and packet loss per segment — no identity"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="browser-session timings (DNS/connect/TLS/TTFB/total) to the configured targets, whose addresses are reported without their query"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="whether a VPN is in use: its interface's name, and which of the configured targets go through it — no address"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="WiFi network name (SSID): collected"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="access-point MAC (BSSID): NOT collected"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="default-gateway address: collected"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint data-collection disclosure" collects="public last-mile hop addresses: NOT collected"
time=2026-12-23T12:34:09.303+05:30 level=INFO msg="endpoint agent starting" tenant=11111111-1111-4111-8111-111111111111 agent=laptop-001 interval=1m0s topic=probectl.endpoint.results targets=0
time=2026-12-23T12:34:09.328+05:30 level=INFO msg="endpoint sample" cause=none confidence=0.5 slow=false summary="no impairment detected in the measured layers; unmeasured: local, isp, sessions"
time=2026-12-23T12:34:12.448+05:30 level=INFO msg="endpoint agent stopping"
```

Read the `endpoint sample` line closely. The verdict is `none`, but the confidence is
0.5 and the summary lists three **unmeasured** layers. With no target there is
no path and no session to measure, so "nothing is wrong" only covers the layers
that were seen. [Attribution](#attribution--is-it-wi-fi-isp-or-the-network)
explains the rule. A bus-route agent can open a TLS metrics listener on loopback
(`127.0.0.1:9468` when both metrics TLS files are configured,
[`main.go`](../cmd/probectl-endpoint/main.go), lines 157-161, and
[`metrics.go`](../internal/agent/metrics/metrics.go), line 37); its keys are in
[Configuration](configuration.md).

## What it measures

| Signal | Fields | Source |
| --- | --- | --- |
| **Wi-Fi** | received signal strength (RSSI, in dBm), signal percentage, noise, link rate, band, channel | `nmcli`, then `/proc/net/wireless` (Linux); CoreWLAN (macOS); `netsh wlan show interfaces` (Windows) |
| **Gateway** | reachable, RTT, loss | the first private hop of the path trace |
| **Last mile** | per-hop RTT and loss, and three derived segments: local, provider edge, beyond | `traceroute -n` (Unix), or the agent's own tracer where that command is missing; `tracert -d` (Windows) |
| **Session** | DNS, connect, TLS, first byte (TTFB) and total time to each target | Go's `httptrace` hooks on a certificate-validating HTTP client |
| **VPN** | whether a tunnel is in use, its interface's name, and whether it carries everything or only some of your targets | the system's own routing decision ([`vpn.go`](../internal/endpoint/vpn.go)) |

Sources: [`wifi_linux.go`](../internal/endpoint/wifi_linux.go),
[`wifi_darwin.go`](../internal/endpoint/wifi_darwin.go),
[`wifi_windows.go`](../internal/endpoint/wifi_windows.go),
[`netprobe_unix.go`](../internal/endpoint/netprobe_unix.go),
[`netprobe_windows.go`](../internal/endpoint/netprobe_windows.go),
[`collect.go`](../internal/endpoint/collect.go).

`nmcli` is the Linux NetworkManager command-line tool; CoreWLAN is the macOS
framework that reads the wireless interface. RSSI is the received signal strength in decibels relative to one milliwatt.
The values are negative, and closer to zero is stronger: -50 is excellent and
-80 is weak. `traceroute` and `tracert` are the operating system's own
path-mapping tools. A Linux system without `traceroute`, such as the agent's
container image, is traced by the agent itself, which needs the `CAP_NET_RAW`
capability that the packaged service has
([`netprobe_unix.go`](../internal/endpoint/netprobe_unix.go)). Each asks every router along the way for a reply, hop by
hop. A hop that never answers (`* * *`) counts as silence, not as 100% loss at
the provider edge: the provider segment is the first public hop that answered,
or it is unmeasured ([`endpoint.go`](../internal/endpoint/endpoint.go), `classify`).

**The VPN reading sends nothing.** The agent asks the system which of its own
addresses it would use to reach each target, and to reach the internet in
general. If that address sits on a tunnel (a point-to-point interface, or one
with a VPN's usual name), the VPN is in use. So a laptop whose VPN is connected
but carries none of your targets reads as "not in use".

Three details decide how to read a number:

- **Absent is not zero.** A `Have` flag travels with each Wi-Fi metric, so the
  system can tell "the device did not report this" from "it reported zero". A
  device with no Wi-Fi interface reports no Wi-Fi result at all
  ([`map.go`](../internal/endpoint/map.go), lines 69-93).
- **Windows and `nmcli` report a percentage, not dBm.** The agent derives an
  approximate RSSI as `percent / 2 - 100` so attribution uses one scale
  ([`wifi_parse.go`](../internal/endpoint/wifi_parse.go), line 210).

The session probe is one HTTP `GET` with the user agent `probectl-endpoint-dem`.
It reads at most 1 MiB of the response and throws the body away, so no page
content is kept ([`collect.go`](../internal/endpoint/collect.go), lines 180 and
212). It dials afresh every sample so the DNS, connect and TLS times are real
(line 204). A target must be a full URL such as `https://app.example.com`: a
target the HTTP client cannot parse becomes a failed session with the error
text, not a collector fault (lines 175-179 and 205-209).

## Attribution — is it Wi-Fi, ISP or the network?

The attribution engine ([`attribution.go`](../internal/endpoint/attribution.go),
a pure function with no I/O) assesses each layer on its own. Then it blames the
**closest impaired layer**, walking outward from the device:

```text
wifi  ->  local (gateway and LAN)  ->  isp (provider access edge)  ->  network (beyond)
```

**Why closest first.** A weak Wi-Fi link inflates the gateway, provider and
session numbers, because the agent measures all of them through that link. If
the engine looked only at the slow session, it would blame the network, and it
would be wrong. It is like checking your own tap before you call the water
company: when the pressure is low at the tap, every reading downstream is low
too. The nearest fault owns the verdict
([`attribution.go`](../internal/endpoint/attribution.go), lines 88-111).

### The verdicts

Each verdict is a value of the result attribute `endpoint.cause`.

| Cause | The engine says it when | Default trigger |
| --- | --- | --- |
| `wifi` | the Wi-Fi link is associated and weak | RSSI at or below -75 dBm; or, with no RSSI, signal at or below 35% |
| `local` | the gateway is unreachable, lossy or slow | no answer; or loss at or above 2%; or RTT at or above 25 ms |
| `isp` | the first answering public hop is lossy or slow | loss at or above 2%; or RTT at or above 80 ms |
| `network` | the whole local path is healthy, a session is slow, and the path was measured | worst session at or above 1,500 ms |
| `none` | nothing is impaired | (see [coverage](#coverage-is-part-of-the-verdict)) |
| `unknown` | a slow session has no path to localize it, or a layer is impaired but the engine is not confident enough to name it | confidence below 0.80 |

A wired device (no Wi-Fi interface) can never get `wifi`. Noise is collected
but the engine does not use it: only RSSI or signal percentage decides the
Wi-Fi layer ([`attribution.go`](../internal/endpoint/attribution.go),
`assessWiFi`, lines 164-176).

### The confidence floor

Every verdict carries a confidence from 0 to 1 and a plain summary. The engine
names a fault domain only at confidence **0.80 or higher**
(`MinimumActionableConfidence`, line 31). Below the floor it emits `unknown`,
keeps every layer's score, and writes the layer it suspected into the summary
as "possible local attribution withheld: confidence 0.30 is below 0.80; ..."
(lines 135-142). It prefers saying nothing to naming the wrong culprit.

The impairment threshold and the naming floor are different numbers. A layer
is impaired at its threshold, but its score must also reach 0.80 before the
engine names it. With the default thresholds:

| Layer | Impaired from | Score | Named from (score 0.80) |
| --- | --- | --- | --- |
| Wi-Fi, by RSSI | -75 dBm | 0.5 + (-75 - RSSI) / 15 | -79.5 dBm |
| Wi-Fi, by signal percentage | 35% | 0.5 + (35 - pct) / 35 | 24.5% |
| Gateway unreachable | no answer | 1.0 | always |
| Gateway loss | 2% | loss / 20 | 16% |
| Gateway RTT | 25 ms | RTT / 100 | 80 ms |
| Provider-edge loss | 2% | loss / 20 | 16% |
| Provider-edge RTT | 80 ms | RTT / 240 | 192 ms |
| Network (slow session) | 1,500 ms | worst session / 4,500 | 3,600 ms |

The scores and the thresholds are in `assessWiFi`, `assessLocal`, `assessISP`
and `assessNetwork` ([`attribution.go`](../internal/endpoint/attribution.go),
lines 164-219). The last column is arithmetic on those formulas.

The result also carries `endpoint.calibration_status` and `confidence_floor`.
The status is `provisional-synthetic-corpus` (line 35): the 0.80 floor and the
formulas are tuned against a synthetic set of healthy, single-cause, ambiguous
and multi-cause fixtures, not against field data. The test that guards the
floor allows at most 1% wrong answers at high confidence on that synthetic set
(`TestAttributionCalibrationCorpus`,
[`attribution_test.go`](../internal/endpoint/attribution_test.go)). Treat it as
a regression guard, not as a measured field accuracy.

### Example: weak Wi-Fi, and an ambiguous gateway

These two cases come from the engine's own test fixtures. The first is the
headline case: the Wi-Fi is weak and every downstream number is inflated by it.

| Case | Wi-Fi | Gateway RTT | Provider-edge RTT | Slowest session | Verdict |
| --- | --- | --- | --- | --- | --- |
| Weak Wi-Fi inflating the path | -82 dBm | 40 ms | 100 ms | 2,200 ms | `wifi`, confidence 0.97 |
| Ambiguous gateway | -50 dBm | 30 ms | 24 ms | 1,800 ms | `unknown`, confidence 0.30 |

In the first case the gateway (40 ms) and the provider edge (100 ms) are also
past their thresholds, and the session is slow. The engine still answers `wifi`
and not `network`, because Wi-Fi is the closest impaired layer: 0.5 + (-75 -
(-82)) / 15 = 0.97. In the second case only the gateway is past its threshold
(30 ms against 25 ms), the score is 30 / 100 = 0.30, and the engine withholds
`local`. The fixtures are in `TestAttributeLayers` and
`TestAttributeWithholdsBelowConfidenceFloor`. Running them at this commit:

```sh
go test ./internal/endpoint/ -run 'TestAttributeLayers|TestAttributeWithholdsBelowConfidenceFloor|TestAttributionCalibrationCorpus' -v
```

The output below is abridged: it omits the `=== RUN` lines.

```text
--- PASS: TestAttributeLayers (0.00s)
    --- PASS: TestAttributeLayers/healthy_→_none (0.00s)
    --- PASS: TestAttributeLayers/weak_WiFi_inflating_the_whole_path_→_wifi_(not_network) (0.00s)
    --- PASS: TestAttributeLayers/WiFi_fine,_high_gateway_RTT_→_local (0.00s)
    --- PASS: TestAttributeLayers/gateway_unreachable_→_local (0.00s)
    --- PASS: TestAttributeLayers/local_fine,_high_ISP-edge_RTT_→_isp (0.00s)
    --- PASS: TestAttributeLayers/whole_local_path_healthy,_session_still_slow_→_network (0.00s)
    --- PASS: TestAttributeLayers/slow_session_but_no_path_visibility_→_unknown (0.00s)
    --- PASS: TestAttributeLayers/weak_WiFi_by_signal-%_(no_dBm)_→_wifi (0.00s)
--- PASS: TestAttributeWithholdsBelowConfidenceFloor (0.00s)
--- PASS: TestAttributionCalibrationCorpus (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/endpoint
```

The test asserts the cause only. The two confidence figures above are the
formulas applied by hand.

### Coverage is part of the verdict

A "no impairment" verdict is only as good as the layers the agent saw. When the
gateway, the provider edge or the sessions could not be measured, the engine
still answers `none`, but it lowers the confidence to 0.5 and lists the gaps in
`endpoint.unmeasured` (`local`, `isp`, `sessions`). The summary then reads "no
impairment detected in the measured layers; unmeasured: ...". Wi-Fi is never
counted as a gap, because no wireless link means a wired device
([`attribution.go`](../internal/endpoint/attribution.go), lines 124-129 and
148-160). The console shows the same gaps (see the end of
[Result schema](#result-schema--pipeline)), so a device that cannot trace its
path never looks healthy.

The sample also carries the reasons in `endpoint.unavailable`, for example
`last_mile: traceroute: exit status 2` ([`collect.go`](../internal/endpoint/collect.go),
lines 89, 101 and 104). The two attributes differ. `unmeasured` names the
layers. `unavailable` holds the error from a reader that failed. A device with
no target configured has unmeasured layers and an empty `unavailable`, as the
log above shows. The agent logs a warning when the set of unavailable signals
changes, and an info line when every layer is measured again
([`runtime.go`](../internal/endpoint/runtime.go), lines 102-113).

### Targets: none by default

**No probe target ships by default.** A built-in target such as a public DNS
host would make every freshly installed agent send traffic out on every
interval with no operator intent. That contradicts the no-phone-home rule
([guardrail G7-2](guardrails.md)) and the sovereign, air-gap deployment
posture. Targets are operator input
([`config.go`](../internal/endpoint/config.go), lines 78-86 and 227-230). An
agent with no `targets` still reads the local Wi-Fi link. It runs no path trace
and no session probe, and the gateway reading comes from the trace, so the
gateway is unmeasured too (the log above shows `local, isp, sessions`). Set
`targets:` in the file or `PROBECTL_ENDPOINT_TARGETS`
([`config.go`](../internal/endpoint/config.go), line 182) to your own key
destinations as absolute HTTPS URLs (at most 32, each at most 2048 bytes;
credentials and URL fragments are refused). The first target drives the path trace, reduced to its host (`https://portal.example.com` becomes `portal.example.com`); every
target gets a session probe ([`collect.go`](../internal/endpoint/collect.go),
lines 62-71 and 124-138).

### Tuning the thresholds

The cutoffs are the `thresholds:` block of the YAML file. There is no
environment override for them. The keys are `wifi_weak_rssi_dbm`,
`wifi_poor_signal_pct`, `gateway_high_rtt_ms`, `gateway_high_loss_pct`,
`isp_high_rtt_ms`, `isp_high_loss_pct` and `session_slow_ms`. Each one is the
cutoff named in the verdict table above, and their defaults are in
`DefaultThresholds` ([`attribution.go`](../internal/endpoint/attribution.go),
lines 65-86). [Configuration](configuration.md) does not list these keys yet.

## Privacy — it runs on someone's personal device

The agent lives on a personal device, so it minimizes by default. The
principle: keep the **measurements** that diagnose experience (signal, RTT,
loss, timings, none of which identify a person) and gate the **identifiers**.

| Field | Default | Why |
| --- | --- | --- |
| SSID (network name) | collected | low sensitivity: it is the user's own network, but it can hint at location |
| BSSID (access-point MAC address) | **not collected** | geolocatable: public wardriving databases (logs of access points with GPS positions) map a BSSID to a physical place |
| Gateway [IP](glossary.md#ip) address | collected | a private address (RFC 1918 ranges such as `192.168.x.x`, or the carrier's shared `100.64.0.0/10`), low sensitivity |
| Public last-mile hop IP addresses | **not collected** | they reveal the user's provider and region; the per-hop RTT and loss are kept and only the address is dropped |

The four switches are `PROBECTL_ENDPOINT_COLLECT_SSID`,
`PROBECTL_ENDPOINT_COLLECT_BSSID`, `PROBECTL_ENDPOINT_COLLECT_GATEWAY_IP` and
`PROBECTL_ENDPOINT_COLLECT_PUBLIC_HOPS`; their defaults are in
[Configuration](configuration.md) and in `DefaultPrivacy`
([`privacy.go`](../internal/endpoint/privacy.go), lines 38-40). Setting all four
to `false` collects no identifier. No separate "strict" switch exists: the
`strictPrivacy` preset is not exported and only tests use it
([`privacy.go`](../internal/endpoint/privacy.go), line 44). The shipped fleet
test sets all four to `false` and then asserts that no SSID reaches the [API](glossary.md#api)
([`shipped_fleet_integration_test.go`](../internal/endpoint/shipped_fleet_integration_test.go),
lines 48-51 and 103-109).

Two properties make this trustworthy:

- **Drop on collect.** The collector clears a gated field after attribution
  and before the sample is mapped, sent or logged, so it never leaves the
  device, not even in a log line ([`collect.go`](../internal/endpoint/collect.go),
  lines 119-120; [`privacy.go`](../internal/endpoint/privacy.go), `Apply`). The
  macOS reader goes further and does not ask CoreWLAN for an SSID or BSSID you
  did not allow ([`wifi_darwin.go`](../internal/endpoint/wifi_darwin.go),
  line 33). The Linux and Windows readers receive the BSSID from the OS tool
  and clear it in `Apply`.
- **Disclosure at startup.** The agent logs exactly what it collects every time
  it starts (the log in the example above). That is the transparency a user
  expects from software on their machine
  ([`runtime.go`](../internal/endpoint/runtime.go), lines 90-96).

The switches cover four fields. They do not cover everything an operator may
treat as sensitive:

- A result's **target** is copied to the wire and is not redacted. For the
  Wi-Fi result the target is the SSID, for the gateway result it is the gateway
  IP address, and for a session or attribution result it is your configured
  target URL without its query, which may hold a token ([`map.go`](../internal/endpoint/map.go), lines 44, 87, 98, 116
  and 125). The SSID and the gateway address are blank only when you turn their
  switches off.
- A failed session carries the HTTP client's reason in `error_message`, without
  the URL ([`collect.go`](../internal/endpoint/collect.go), `reportedError`).
  The path of a target is reported, so keep targets free of per-user paths.
- The control plane turns a result's target into the `server_address` label of
  its time series. The pipeline promotes five attributes to labels: `tenant_id`,
  `agent_id`, `canary_type`, `server_address` and `test_id`
  ([`convert.go`](../internal/pipeline/convert.go), lines 23-33 and 52-45). A
  [canary](glossary.md#canary) is one test type; here `canary_type` carries the
  result type, such as `endpoint.wifi`. Endpoint results never set a test ID, so
  their series carry no `test_id`. An SSID or a gateway address that you allow
  therefore also becomes a time-series label value. Other attributes stay out of
  the label set.

## Cross-OS collection matrix

| Capability | Linux | macOS | Windows | Fallback |
| --- | --- | --- | --- | --- |
| Wi-Fi RSSI, SSID, band | `nmcli`, then `/proc/net/wireless` | CoreWLAN | `netsh wlan` (signal percentage converted to dBm) | no Wi-Fi result (wired device) |
| Last-mile path | `traceroute -n`, or the agent's own tracer without it | `traceroute -n` | `tracert -d` | unmeasured |
| Session timings | `httptrace` | `httptrace` | `httptrace` | always available |
| VPN in use | routing table | routing table | routing table | no `vpn` metric |

The per-OS readers are **build-tag gated**. A build tag is Go's compile-time
switch: a file carries an operating-system constraint and compiles only on that
system. The files are `wifi_linux.go` (`linux`), `wifi_darwin.go` (`darwin &&
cgo`), `wifi_windows.go` (`windows`), `wifi_unsupported.go` (every other target,
and macOS without cgo), `netprobe_unix.go` (`!windows`) and `netprobe_windows.go`
(`windows`). Each defines `newPlatformWiFiCollector` or
`newPlatformLastMileCollector`, so the package compiles everywhere. A macOS
build needs cgo and the macOS SDK for CoreWLAN. Without cgo it builds, reports
no Wi-Fi, and keeps path and session collection. The Linux and Windows text
parsers are portable, so the Linux unit tests run them against fixtures
([`wifi_parse_test.go`](../internal/endpoint/wifi_parse_test.go)).

On macOS, CoreWLAN reads the associated link's signal, noise, transmit rate and
band. It reads the SSID and BSSID only if the privacy policy allows each one,
and macOS itself requires Location Services consent for the calling app to
return those identifiers
([Apple CoreWLAN](https://developer.apple.com/documentation/corewlan/cwinterface),
the vendor's behavior, *(unverified here)*). Signal measurements still work
when the names are unavailable.

### Which systems the repository supports

Only Linux is supported, and the evidence is specific. This table lists what
the repository proves for each system.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Compiles | yes, amd64 and arm64 | yes, amd64 and arm64 | yes, amd64 and arm64 |
| Compile check in CI | `make endpoint-build` | the same, plus a cgo build on `macos-15` and `macos-15-intel` | the same, plus a build on `windows-2025` |
| Release artifact | signed binary, `.deb`, `.rpm` and container image | none | signed binary, without a Windows publisher certificate |
| Tests run on that OS | the integration test below | the Wi-Fi proof below, which a person runs | none |
| One command per user | `join`, run on a [systemd](glossary.md#systemd) machine | `join`, run on a Mac | `join`, never run on Windows |
| Installer path | [Ansible](glossary.md#ansible) role and `probectl install` | a package built with stand-in certificates | an MSI built with a self-signed certificate |

Evidence, in order of the rows:

- **Compiles.** `make endpoint-build` builds linux, darwin and windows on amd64
  and arm64 with cgo off ([`Makefile`](../Makefile), lines 124-132), and `ci.yml`
  runs it ([`ci.yml`](../.github/workflows/ci.yml), lines 395-396). The
  [`endpoint-package-standins.yml`](../.github/workflows/endpoint-package-standins.yml)
  workflow builds the macOS binary with cgo on, and the Windows x64 and Arm64
  binaries (lines 43 and 52-74). The cgo-off macOS build has no Wi-Fi reader.
- **Release artifact.** The release scripts build the endpoint binary for
  Linux and for Windows
  ([`build-release-binaries.sh`](../scripts/build-release-binaries.sh)). They
  package the Linux one as `.deb` and `.rpm` for amd64 and arm64
  ([`release.yml`](../.github/workflows/release.yml), lines 683-705), and
  publish a container image (line 229). No release step builds a macOS binary: reading the Wi-Fi there needs Apple's
  toolchain, and macOS refuses a download that no registered developer signed.
  Nor is there an installer for either system. The installer says so in its own words: "no signed
  Windows MSI or macOS pkg is published yet"
  ([`install_sensors.go`](../internal/cli/install_sensors.go), line 65).
- **Tests on that OS.** The only workflow that uses a macOS or Windows runner
  is `endpoint-package-standins.yml`, and it runs no `go test`. The macOS
  CoreWLAN test (`darwin && cgo`) therefore does not run in CI.
- **The Wi-Fi proof.** No CI machine has a wireless interface. So a person runs
  `make wifi-receipt` on a Mac that is on Wi-Fi.
  [`TestMacEndpointsReportTheirOwnWiFi`](../internal/endpoint/shipped_darwin_integration_test.go)
  starts the agent for two tenants, reads the real link through CoreWLAN, and
  checks each reading in the API, the command line and the console. A passing
  run writes [`macos-wifi.json`](../test/hardware-proofs/macos-wifi.json). That file
  names what was measured, never a value, a network name or an address. It also
  holds a digest of every file that reads the radio. Change one of those files,
  and `make completeness-gate` fails until somebody runs the proof again.
- **One command per user.** [The console's command](endpoint-deploy.md#add-one-laptop-from-the-console)
  was run on 23 December 2026 in a Linux container with systemd and on a Mac.
  Both joined, started with the user's session and reported within a minute.
  For Windows only its steps are tested
  ([`join_test.go`](../cmd/probectl-endpoint/join_test.go)), on another system.
- **Installer path.** The stand-in workflow signs the macOS package and the
  Windows MSI with a throwaway certificate it creates
  ([`ci_endpoint_package_macos.sh`](../scripts/ci_endpoint_package_macos.sh),
  line 49; [`ci_endpoint_package_windows.ps1`](../scripts/ci_endpoint_package_windows.ps1),
  line 40). [Deploying the endpoint agent](endpoint-deploy.md) has the steps.
- **The Linux proof.** The product contract's row for this agent
  cites `TestLinuxEndpointsReachOnlyTheirOwnShippedFleet`
  ([`product-contract.json`](contract/product-contract.json), line 124). It
  starts two Linux collectors for two tenants, created with the `hybrid`
  isolation model, on the **direct-bus route**. Each collector publishes on its
  tenant's own lane (`bus.namespace: t-<slug>`, test lines 58 and 73), through
  Kafka. The run probes HTTPS targets, restarts the control plane, then reads
  each tenant's fleet through the API, the command line and the console, and
  checks that each sees only its own device
  ([`shipped_linux_integration_test.go`](../internal/endpoint/shipped_linux_integration_test.go),
  lines 25-57). So it proves the tenant-lane path. It does not exercise the
  shared lane or the registry-checked path, the enrolled route or a physical
  Wi-Fi radio. A second contract row states that no signed macOS or Windows build
  measuring its own executable identity has been exercised
  ([`product-contract.json`](contract/product-contract.json), line 220).

So: Linux has a released artifact and one real-stack proof, on the direct-bus
route. macOS builds in CI, has an installer stand-in and one proof on real
Wi-Fi, but no release. Windows has a released binary and an installer stand-in,
but nothing has been run on that system. The project as a whole is labelled alpha ([`README.md`](../README.md)); this page
claims no more than that.

## Who vouches for the device

The control plane must decide which tenant a result belongs to before it stores
anything. The agent has two routes to the control plane, and they offer
different proof. You choose the route in the configuration file, and the file
can hold only one: a `control:` block together with any `bus:` setting is
refused ([`config.go`](../internal/endpoint/config.go), lines 201-215).

| | Enrolled route | Direct-bus route |
| --- | --- | --- |
| Selected by | `control.address` is set | `control.address` is empty |
| Proof of identity | a short-lived client certificate whose [SPIFFE](glossary.md#spiffe) name carries the tenant and agent IDs | none: the device writes `tenant_id` and `agent_id` from its own YAML |
| Who sets the tenant on a result | the control plane, from the certificate | the device; the control plane then verifies it |
| Transport | [gRPC](glossary.md#grpc) over [mTLS](glossary.md#mtls) to the control plane's agent listener | Kafka or [NATS](glossary.md#nats), topic `probectl.endpoint.results`, with broker credentials on the device |
| Packages and rollouts | macOS and Windows only ([`stage_update.go`](../cmd/probectl-endpoint/stage_update.go), line 38) | none |

The threat model calls the direct-bus route a deliberately lower trust tier and
records the decision ([threat model, B9](security/threat-model.md)).

### The enrolled route

1. **Enroll once.** `probectl-endpoint enroll --config FILE --ca-file CA.pem`
   reads a one-time [enrollment token](glossary.md#enrollment-token) from
   standard input only, never from an argument, and redeems it over HTTPS at
   `control.enrollment_url`. It sends `tenant_id` as the expected tenant, and it
   rejects an issued certificate whose tenant differs
   ([`enroll.go`](../cmd/probectl-endpoint/enroll.go), lines 30-32, 62-68 and
   74-78; [`identity.go`](../internal/agent/identity.go), lines 230-241). The token rules, the certificate and its renewal are in
   [Agent enrollment](agent/enrollment.md).
2. **Load the identity.** At every start the agent reads the certificate from
   `control.identity_dir`, takes the tenant from its SPIFFE name, and refuses to
   run if that tenant differs from `tenant_id`
   ([`identity_unix.go`](../cmd/probectl-endpoint/identity_unix.go), lines
   42-45; Windows keeps the identity in one protected record,
   [`identity_windows.go`](../cmd/probectl-endpoint/identity_windows.go), lines
   25-54).
3. **Dial over mTLS.** The client presents its certificate and trusts only the
   control plane's [CA](glossary.md#ca) from the identity directory
   ([`client.go`](../internal/agent/client.go), lines 36-44;
   [`identity.go`](../internal/crypto/identity.go), lines 140-152). Both ends
   refuse any TLS version below 1.3, with session resumption off, so every connection
   repeats the certificate checks
   ([`tls.go`](../internal/crypto/tls.go), lines 59-69). The server requires
   and verifies the client certificate
   ([`mtls.go`](../internal/crypto/mtls.go), lines 111-127) and consults the
   registry's revocation list at the handshake
   ([`server.go`](../internal/agenttransport/server.go), line 131).
4. **Register and check the answer.** The agent calls `Register`, then stops
   with an error unless the reply names the same tenant and agent as the
   certificate and advertises the endpoint-results capability
   ([`enrolled.go`](../cmd/probectl-endpoint/enrolled.go), lines 66-76).
5. **Stream results.** Each batch opens a result stream that names the
   endpoint capability in its metadata, and the server confirms it before any
   frame flows. The call has a 15-second deadline
   ([`enrolled.go`](../cmd/probectl-endpoint/enrolled.go), lines 85-98;
   [`client.go`](../internal/agent/client.go), lines 116-157;
   [`service.go`](../internal/agenttransport/service.go), lines 466-478). The
   agent leaves the tenant and agent fields empty
   ([`emit.go`](../internal/endpoint/emit.go), lines 75-87).
6. **The server overwrites identity.** The control plane refuses a frame whose
   type is not one of the five endpoint types, whose start time is not
   positive, or that carries a screenshot key. It then stamps the tenant and
   agent from the certificate over whatever the payload said
   ([`service.go`](../internal/agenttransport/service.go), lines 544-551).
   It resolves the tenant's own endpoint lane from the database and publishes
   there (lines 564-566 and 609-637).
7. **Re-check on every call.** TLS checks a certificate once, at the
   handshake. The server also re-reads the certificate's expiry and the
   revocation list on every call, so a stream that outlives its certificate, or
   whose certificate is revoked, is refused instead of carried to the end
   ([`peer.go`](../internal/agenttransport/peer.go), lines 54-69 and 87-128).
8. **Renew.** The agent starts a rotation loop and a heartbeat loop
   ([`identity_unix.go`](../cmd/probectl-endpoint/identity_unix.go), line 52;
   [`enrolled.go`](../cmd/probectl-endpoint/enrolled.go), lines 83-84). The
   timings and the rotation rules are in [Rotation](agent/enrollment.md#rotation).

### The direct-bus route

Two terms first. A **lane** is one bus topic that carries one kind of record,
for endpoints `probectl.endpoint.results`. The **shared lane** carries every
pooled tenant's records on that one topic. A **tenant lane** (a namespaced lane)
is a topic of its own for one tenant, named from the device's `bus.namespace`
(`t-<slug>`), so the topic itself says which tenant a record belongs to.

A device on this route holds no certificate. Its `tenant_id` and `agent_id`
are local assertions, so the control plane never trusts them by themselves
([`emit.go`](../internal/endpoint/emit.go), lines 69-73). Three consumers read
`probectl.endpoint.results`: the time-series pipeline
([`consumer.go`](../internal/pipeline/consumer.go), line 272), the fleet cache
and the durable event writer
([`endpointview.go`](../internal/control/endpointview.go), lines 81-87 and
154-160). Each one applies the same rule:

- **No binding, no consumption.** A consumer started without the registry
  binding returns an error and does not subscribe
  ([`endpointview.go`](../internal/control/endpointview.go), lines 162-182).
  The shipped control plane wires the binding into both endpoint consumers
  ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go), lines
  816-830).
- **A tenant lane names the tenant.** A message on a tenant's own namespaced
  lane is stamped with that lane's tenant, and its agent must be registered in
  that tenant ([`tenantverify.go`](../internal/pipeline/tenantverify.go), lines
  399-411). A device sets the lane with `bus.namespace`.
- **The shared lane is checked, or refused.** Three refusals apply there. First,
  when `PROBECTL_INGEST_STRICT_TENANT_LANES` is on, every message on the shared
  lane is refused ([`tenantverify.go`](../internal/pipeline/tenantverify.go),
  lines 416-418). The deployment profile sets that key's default, and startup
  refuses a value of false under any profile other than `single`
  ([`config.go`](../internal/config/config.go), lines 1171-1172 and 1735-1736).
  Second, when it is off, the claimed `(tenant, agent)` pair must exist in the
  agent registry, as UUIDs, and the tenant must not be offboarding or deleted
  (lines 422-427; `Verify`, lines 193-272, and `gateTenantLifecycle`, line 274).
  Third, even with strict mode off, a shared-lane record whose tenant the router
  sends to its own lane is refused and counted, and a quarantined tenant's
  record is refused too
  ([`misrouted.go`](../internal/pipeline/misrouted.go), lines 35-59, applied in
  [`lanes.go`](../internal/pipeline/lanes.go), lines 40-56). The log line is
  `REJECTED record: its tenant is routed to its own bus lane but it arrived on the shared lane (fail closed)`. <!-- claim-exempt: quotes a literal log line; makes no claim -->
- **A refused message is dropped.** The consumer logs the claimed tenant, the
  agent and the lane, and discards the message
  ([`endpointview.go`](../internal/control/endpointview.go), lines 230-238).

Read the shared-lane rule with its limit. The registry check stops a device
from claiming a tenant or an agent that does not exist. It does not stop a
holder of broker credentials who knows a registered pair from claiming it; the
code comments name this residual
([`tenantverify.go`](../internal/pipeline/tenantverify.go), lines 419-421). The
residual exists only where the shared lane is accepted, which is the `single`
profile, where the deployment holds one tenant (see the refusal in the bullet
above). A tenant lane closes the gap in any case, because the lane, which the
broker's access control isolates, names the tenant and a forged payload cannot
override it (lines 375-383).

## Result schema → pipeline

A sample becomes one result per signal, in the canonical result envelope that
every probectl agent uses
([`map.go`](../internal/endpoint/map.go), `ToResults`). This is everything the
collector sends:

| `canary_type` | `server_address` (target) | Metrics (numbers) | Attributes (strings) |
| --- | --- | --- | --- |
| `endpoint.attribution` | your first target | `confidence`, `confidence_floor`, `slow`, `wifi_score`, `local_score`, `isp_score`, `network_score`, `vpn` (0 or 1) | `endpoint.cause`, `endpoint.summary`, `endpoint.calibration_status`, `endpoint.unmeasured`, `endpoint.unavailable`; with a VPN in use also `endpoint.vpn` (its interface) and `endpoint.vpn_carries` (`everything`, or the targets that go through it) |
| `endpoint.wifi` | the SSID, if collected | `associated`, `rssi_dbm`, `signal_pct`, `link_rate_mbps`, `noise_dbm`, `channel` (each only when reported) | `wifi.ssid`, `wifi.bssid`, `wifi.band` (when collected) |
| `endpoint.gateway` | the gateway IP, if collected | `rtt_ms`, `loss_pct`, `reachable` | `gateway.ip` |
| `endpoint.lastmile` | your first target | `local_rtt_ms`, `isp_rtt_ms`, `isp_loss_pct`, `beyond_rtt_ms`, `hops` | `lastmile.reached` |
| `endpoint.session` | each target URL | `dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`, `total_ms`, `status` | none; a failure puts its error text in `error_message` |

Each result also carries `success`, a start time, the agent version and, on the
direct-bus route only, the tenant and agent IDs
([`emit.go`](../internal/endpoint/emit.go), lines 69-101). The attribution
result's `success` is true only when the cause is `none`
([`map.go`](../internal/endpoint/map.go), line 45). The agent sends no packet
capture, no page content, no process list and no user name.

On the control plane, the result pipeline writes each metric as a series named
`probectl_probe_<metric>` and adds `probectl_probe_success` and
`probectl_probe_duration_seconds`
([`convert.go`](../internal/pipeline/convert.go), lines 34-48), so endpoint
data flows through the same path as every other probe. The control plane drains
`probectl.endpoint.results` on its own consumer group, apart from
`probectl.network.results` ([`consumer.go`](../internal/pipeline/consumer.go),
lines 262-277). A separate durable consumer writes the event-shaped fields
(SSID, gateway, session labels and the attribution) to [ClickHouse](glossary.md#clickhouse). After the
admission check above, it retries a failed write up to three times after the
first attempt, with growing, jittered waits. Then it publishes the original
message to the endpoint lane's dead-letter topic. If that publish also fails, the
consumer returns an error and does not commit the offset. A store failure
therefore cannot acknowledge and lose an endpoint event
([`endpointview.go`](../internal/control/endpointview.go), lines 125-130 and
184-228; test
[`endpoint_durable_test.go`](../internal/control/endpoint_durable_test.go),
line 105).

Both endpoint consumers park failed records on the topic that
`bus.DeadLetterTopicFor` returns:
`probectl.deadletter.results.endpoint`, or the tenant's namespaced topic for a
tenant lane ([`consumer.go`](../internal/pipeline/consumer.go), lines 708-716;
[`endpointview.go`](../internal/control/endpointview.go), lines 186-236). An
unknown source topic is refused without acknowledging the source offset; replay
therefore re-enters the same verified endpoint lane.

The console marks a no-impairment verdict that has unmeasured layers as
**partial coverage**, not as healthy. Its detail view labels those layers **not
measured** instead of showing their zero placeholder scores as observations
([`EndpointDetail.tsx`](../web/src/routes/EndpointDetail.tsx)).
The **No detected impairment** filter can include these partial observations,
so check coverage before you treat a device as fully measured.

## Deploy

Moved to [Deploy](endpoint-deploy.md#deploy).

## The fleet surface

The control plane serves endpoints from a tenant-scoped **read-through
snapshot**. A per-replica cache keeps the latest result per signal type for each
endpoint. It holds at most 2,000 endpoints per tenant and 10 session targets
per endpoint, and it evicts the stalest first
([`snapshot.go`](../internal/endpoint/snapshot.go), lines 63-66 and 92-128).
`PROBECTL_ENDPOINTSTORE_MODE` selects the durable store and defaults to
`memory`; `clickhouse` is the other value
([`config.go`](../internal/config/config.go), line 1345). The control plane
always builds the store and always starts both endpoint consumers, so in
memory mode the durable consumer writes to an in-process store
([`store.go`](../internal/store/endpointstore/store.go), lines 72-75;
[`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go), lines 320 and
823-831). That store lives in process memory, so a restart empties it. The ClickHouse table
`probectl_endpoint_events` is partitioned by `(tenant_id, day)` and ordered by
`tenant_id` first
([`clickhouse.go`](../internal/store/endpointstore/clickhouse.go), lines 30
and 59-60).

After a control-plane restart, the first `GET /v1/endpoints` for a tenant loads
only that tenant's latest rows into the cache
([`repository.go`](../internal/endpoint/repository.go), lines 62-101; the
ClickHouse query filters on `tenant_id`,
[`clickhouse.go`](../internal/store/endpointstore/clickhouse.go), line 326). It
never loads another tenant's rows to do so.

| Surface | What it is | Permission |
| --- | --- | --- |
| `GET /v1/endpoints` | the caller's tenant fleet, impaired endpoints first; `q` and `cause` query parameters filter it | `agent.read` |
| `probectl endpoint list` | the same call from the command line | `agent.read` |
| `/endpoints` in the console | a fleet list and a per-endpoint detail view | `agent.read` |
| `GET` and `POST /v1/inventory/views` | saved filter sets for the list | `agent.read`, and `agent.write` to create |

Sources: [`v1.go`](../internal/control/v1.go), lines 151-154;
[`endpointview.go`](../internal/control/endpointview.go), lines 257-313;
[`surfaces.go`](../internal/cli/surfaces.go), line 406. A saved view stores
filters, not endpoint rows, so opening one always re-queries the caller's own
tenant ([`inventoryviews.go`](../internal/control/inventoryviews.go), lines
14-18 and 44-70).

The response carries `collector_running`. It is `false` when no endpoint
store is wired, which tells an unwired consumer apart from a genuinely empty
fleet (`endpointview.go`, lines 289-292 and 309).

The fleet list shows the attribution verdict first (a slow endpoint reads as
"slow: Wi-Fi / ISP / network"), then Wi-Fi strength and gateway and
provider-edge RTT. **Details** goes from the laptop outward, in words: its
Wi-Fi, its local network, its internet provider and its VPN, each good, poor or
bad, then the sites it checks. A chart below looks back up to a day at the
Wi-Fi signal, the delays, the loss, the time to load each site, and when the
VPN was on. **For support** holds the agent's ID, its own reasoning and why a
part could not be measured. A laptop that has not reported for ten minutes reads
as **not reporting**, with what it saw last: it may be off, asleep or offline.

| State | Wi-Fi signal | Local network and provider |
| --- | --- | --- |
| good | -67 dBm or stronger, or 60% | less than 1% loss, and a delay under 30 ms (local) or 60 ms (provider) |
| poor | -75 dBm or stronger, or 40% | 1% loss or more, or a longer delay |
| bad | weaker | 5% loss or more, or a router that does not answer |

These states are a reading aid. The verdict comes from
[attribution](#attribution--is-it-wi-fi-isp-or-the-network), whose
[thresholds](#tuning-the-thresholds) you can set.

**Withheld identifiers stay withheld.** An identifier the agent did not send is
absent from the results, and the console renders it as "not reported (privacy)"
([`EndpointDetail.tsx`](../web/src/routes/EndpointDetail.tsx)). It never
re-derives or invents a value.

**Retention.** Numeric history lives in the time-series database. Event-shaped
history lives in the durable endpoint store. Two keys govern how long it
stays: `PROBECTL_ENDPOINT_RETENTION_DAYS` for the ClickHouse table, and
`PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS` for SSIDs, gateway addresses,
session targets and attribution labels. Both are in
[Configuration](configuration.md), and the retention model is in
[Data retention](data-retention.md). Each sweep that deletes entries leaves a
`lifecycle.retention_sweep` receipt
([`tenantlife.go`](../internal/tenantlife/tenantlife.go), line 2083).

## Limits and design notes

- **The gateway is derived, not pinged.** Its health comes from the first
  private hop of the path trace, so the agent needs no raw socket of its own
  ([`endpoint.go`](../internal/endpoint/endpoint.go), lines 142-151). A
  dedicated gateway probe is a possible refinement. Without a target there is
  no trace, so there is no gateway reading.
- **It is not real user monitoring and not packet capture.** Visitors'
  browsers are measured by [RUM](rum.md). The agent sends only the fields in
  the table above.
- **Roaming devices behind NAT.** Network address translation (NAT) is the
  router trick that hides many devices behind one shared public address, and so
  blocks connections inbound to them. Both routes need only outbound
  connections from the device: the enrolled route dials the control plane's
  agent listener ([`enrolled.go`](../cmd/probectl-endpoint/enrolled.go), line
  49), and the direct-bus route publishes to the brokers
  ([`main.go`](../cmd/probectl-endpoint/main.go), line 134). The enrolled route
  is the one that sends results over the tenant-bound mTLS stream instead of
  the bus.
- **It names a VPN by its interface.** `utun4` or `wg0` says which tunnel, not
  whose product. A VPN that runs in the browser, or a proxy, is not seen.
- **It does not measure cellular links.** A laptop on 5G reports its gateway,
  path and session timings, but no radio signal.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `endpoint: tenant_id is required` at start | `tenant_id` is missing from the file and from `PROBECTL_ENDPOINT_TENANT_ID` | Set it ([`config.go`](../internal/endpoint/config.go), line 199) |
| `endpoint: control transport requires identity_dir and no direct bus configuration` | the file mixes a `control:` block with `bus:` settings | Keep one route |
| `endpoint: enroll the device before starting its control transport` | `control.address` is set but the identity directory holds no certificate | Run `probectl-endpoint enroll` |
| `endpoint: enrolled identity does not match the configured tenant` | the certificate's tenant differs from `tenant_id` | Fix `tenant_id`, or enroll again in the right tenant |
| `endpoint: control plane did not accept enrolled endpoint results for this identity` | the `Register` reply named another tenant or agent, or did not advertise the endpoint-results capability (an older control plane) | Check the control-plane version and the agent identity |
| every sample says `none` with confidence 0.5 | layers are unmeasured: no `targets`, neither a `traceroute` command nor the `CAP_NET_RAW` capability, or the trace never left the LAN | Read `endpoint.unmeasured` and `endpoint.unavailable`; set `targets` |
| no Wi-Fi result from a laptop | a wired device, no `nmcli` and no `/proc/net/wireless`, or a macOS build without cgo | Expected on a wired device; on macOS use a cgo build |
| the endpoint list is empty and `collector_running` is `false` | the control plane has no endpoint consumer wired | Check the control plane's configuration |
| the endpoint list is empty and `collector_running` is `true` | no device has sent a result that passed the registry check | Look for `REJECTED endpoint result` in the control-plane log |
| a log line `REJECTED record: its tenant is routed to its own bus lane but it arrived on the shared lane (fail closed)` | a direct-bus device published on the shared lane, but its tenant has a lane of its own (or is quarantined) | Set `bus.namespace` to the tenant lane <!-- claim-exempt: quotes a literal log line; makes no claim --> |
| a log line `REJECTED endpoint result: tenant verification failed` | a direct-bus device claimed an unregistered tenant and agent pair, or the shared lane is refused in strict mode | Register the device, or set `bus.namespace` to its tenant lane |
