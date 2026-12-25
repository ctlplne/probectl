# Active / synthetic network testing

> - **Kind:** Concept
> - **What it is:** The active (synthetic) plane of probectl: tests that a [sensor](../glossary.md#sensor) runs on a schedule from the places your users sit, sending real probe traffic (an echo, a connection, a name lookup, a web request) and recording what comes back.
> - **Why it exists:** User complaints arrive after the damage. A scheduled test measures the same path all the time from each place you put a sensor, so you see a slow or broken path first and can tell which location it affects.
> - **Use it when:** You create, schedule, read or [alert](../glossary.md#alert) on a synthetic test, or you need to know what a test type measures, what a result field means, or why a test did not run.
> - **Read before:** [Telemetry planes](telemetry-planes.md), for how this plane sits beside the other four.
> - **Read after:** [Deploying agents and collectors](../deploying-agents.md), to place the sensors that run these tests; [Alerting](../alerting.md), to turn test metrics into alerts.

## What a test is

A **test** is the definition of one probe: a type, a target, an interval and a
timeout. The code, the agent configuration key and the metric labels all call
it a **[canary](../glossary.md#canary)** (a small scheduled probe). The program that runs it is `probectl-agent`, one static
binary with every test type compiled in. It runs each test on its interval
from wherever you install it, and each run produces one **result**: success or
failure, how long it took, numeric metrics and text attributes.

A test is observe-only. It sends its own probe traffic and records the answer.
It never changes your network or your users' traffic, and a failed test is a
signal for a person or an alert rule, not an action.

Definitions live in two places, and a sensor runs both side by side:

- **Central tests** are created in the web interface, the [API](../glossary.md#api) (application programming interface) or the CLI (command-line interface). The
  [control plane](../glossary.md#control-plane) stores them per [tenant](../glossary.md#tenant), and every sensor of that tenant pulls
  them.
- **Local tests** are the `canaries:` list in the sensor's own YAML (a plain-text configuration format) file. The
  control plane never reads or changes that file.

The product contract marks the plane delivered. It marks the agent (F1), the
[HTTP](../glossary.md#http) (Hypertext Transfer Protocol) and [DNS](../glossary.md#dns) (Domain Name System) tests (F4, F5) and the network tests,
agent-to-server and agent-to-agent (F2), delivered
([`product-contract.json`](../contract/product-contract.json)).

## How it works

A central test travels from your command to a chart in seven steps. Each step
names the code that does it.

| # | Step | What happens inside | Code |
| --- | --- | --- | --- |
| 1 | Define | `POST /v1/tests` normalizes and validates the definition, refuses privileged parameters you lack permission for, applies the tenant's test quota when metering is installed, stores the row inside the [tenant](../glossary.md#tenant)'s scope, writes a `test.create` audit event and raises the tenant's test-set version. The reply carries a `config.canary` receipt with the exact `test_id`. | [`internal/control/v1.go`](../../internal/control/v1.go), [`internal/testspec/spec.go`](../../internal/testspec/spec.go) |
| 2 | Sign | The control plane signs the tenant's enabled tests (at most 2000) with an Ed25519 key (a public-key signature algorithm). | [`internal/testsync/source.go`](../../internal/testsync/source.go) |
| 3 | Pull | Each sensor asks for the bundle over its existing [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls), Transport Layer Security) connection, on the `test_sync.interval` cadence, or sooner when a heartbeat reports a newer version. It checks the signature, that the version is newer than the one it runs, that the bundle names the tenant in its own certificate, and its local policy. | [`internal/agent/testsync.go`](../../internal/agent/testsync.go) |
| 4 | Schedule | Each test gets its own loop. The first probe runs after a short random delay (never more than the interval), then the loop probes every interval. When a test begins to fail, it is measured once more after ten seconds ([`host.go`](../../internal/agent/host.go)): an alert waits for a second bad measurement. A probe runs inline, so a test never overlaps itself. | [`internal/agent/host.go`](../../internal/agent/host.go) |
| 5 | Probe and buffer | The plugin's `Run` returns a result. The sensor stamps the tenant and sensor identity from its certificate, mints a result ID in the envelope, adds the `test_id` and interval attributes when the test has an ID, and appends the result to an on-disk buffer. | [`internal/agent/host.go`](../../internal/agent/host.go), [`internal/agent/buffer.go`](../../internal/agent/buffer.go) |
| 6 | Deliver | The buffer drains to the control plane over a [gRPC](../glossary.md#grpc) stream. The control plane overwrites the tenant and sensor identity from the certificate (lines 552-554 of the service file), then publishes the result to the `probectl.network.results` topic (a siloed tenant has its own lane). | [`internal/agenttransport/service.go`](../../internal/agenttransport/service.go) |
| 7 | Consume | One consumer writes the metrics to the time-series database. Another keeps the latest-result view. The alert evaluator reads the stored metrics through the query backend ([`cmd/probectl-control/serve_runtime.go`](../../cmd/probectl-control/serve_runtime.go)). | [`internal/pipeline/convert.go`](../../internal/pipeline/convert.go), [`internal/control/resultview.go`](../../internal/control/resultview.go) |

Three properties follow from that path.

**The tenant never comes from the payload.** The sensor's certificate names its
tenant, and the control plane stamps it on every result. A sensor cannot write
into another tenant's data. [Agent enrollment](../agent/enrollment.md) explains
how the certificate is issued, and [Deploying agents](../deploying-agents.md)
shows how to place the sensor.

**Every sensor in a tenant runs every enabled central test.** There is no
per-sensor assignment. To measure from more places, enroll more sensors. The
[central distribution decision](../adr/central-test-distribution.md) lists
per-sensor assignment as a future change.

**The sensor keeps its last verified set.** A bundle that fails any check is
refused whole or per test, and the sensor keeps running what it verified
before. It stores the last verified bundle on disk and re-verifies it at start,
so central tests survive a restart and a control-plane outage.
The sensor fails closed: no public key means no central tests. The keys and defaults are in
[Configuration: central tests](../configuration.md#central-tests-test_sync).

A sensor refuses a central test with one of these reasons, counted in
`probectl_agent_testsync_refused_total{reason}`:

| Reason | Meaning |
| --- | --- |
| `bad_signature`, `stale_version`, `malformed` | The whole bundle failed verification, or its version is not newer. |
| `foreign_tenant` | The bundle names a tenant other than the sensor's certificate. |
| `over_cap` | The bundle has more tests than `test_sync.max_tests`. |
| `type_not_allowed` | The type is not compiled in, or `test_sync.allowed_types` excludes it. |
| `interval_below_floor` | The interval is under `test_sync.min_interval`. |
| `private_target` | The target is a private, loopback or link-local address, and the sensor policy or the test lacks the audited override. |
| `peer_address_unknown` | The other agent of an agent-to-agent test has not reported an address. |
| `call_port_unavailable` | Other agents call this sensor in a voice test, and something else on its computer uses that [UDP](../glossary.md#tcp-and-udp) port. |
| `needs_browser` | The test renders its page, and this sensor has no browser. |
| `invalid_test` | The test ID is malformed or repeated, or the plugin rejected the parameters. |

## The test definition

Central tests have these fields. `probectl test create`, `POST /v1/tests` and
`PUT /v1/tests/{id}` take the same body
([`internal/control/openapi.json`](../../internal/control/openapi.json)).

| Field | Rule |
| --- | --- |
| `name` | Required, 1 to 200 characters, unique inside the tenant (a duplicate returns 409). |
| `type` | One of `icmp`, `tcp`, `udp`, `dns`, `http`, `browser`, `voice`, `sip`, `noop`. A2A uses brokered sessions. |
| `target` | Required for every type except `noop`. Its form depends on the type. A target no sensor could probe, such as two hosts joined by an arrow or a `tcp` target with no port, is refused with HTTP 422 and the reason when you save the test ([`target.go`](../../internal/testspec/target.go)). A test saved before this check can still be paused or renamed. |
| `interval_seconds` | 1 to 86400. Default 60. |
| `timeout_seconds` | 1 to 300. Default 3; 10 for `http`, 60 for `browser`. |
| `params` | String-to-string map of per-type parameters. |
| `enabled` | Default true. A disabled test is left out of the bundle, so sensors stop it. |

**Which agents run it.** Every agent of the tenant, those you add later included,
unless the test names some: **Run it on** in the form, or `params.run_on_agents`
with agent IDs separated by commas (at most 100). An agent that a test does not
name leaves it alone and does not report it as refused
([`run_on.go`](../../internal/testspec/run_on.go)). An agent older than v0.7.11
does not know the setting and runs the test anyway. An agent-to-agent test names
its agents itself.

Four rules decide what happens next:

- The API checks the common fields, the path-change parameters, the browser
  script and the reserved routing-probe keys (a set that is not fully valid
  returns 422). It does **not** check other per-type parameters. A bad `count`
  is accepted by the API and refused by the sensor as `invalid_test`. Read the sensor log
  when a new test never produces results.
- `PUT` replaces the whole definition and raises the test-set version, so the
  sensors apply it within one pull. `DELETE` does the same.
- Setting `allow_private_targets=true` needs the `test.allow_private`
  permission, is subject to attribute policies, and is recorded in the audit
  event. `insecure_skip_verify=true` is always refused with a 422: certificate
  checks cannot be turned off, and `ca_file` is the way to trust a private
  authority.
- A test created through the API always carries a timeout (the default of its
  type unless you set one). The plugin fallbacks below apply only to a local test whose YAML
  omits `timeout`.

A local test has the same shape in YAML: `type`, `target`, `interval`, `timeout`, `params` and an optional `test_id`. Copy the central test's
`test_id` into the local entry when you want the coverage view to attribute its
results exactly. [Configuration: scheduled canary identity](../configuration.md#scheduled-canary-identity-and-cadence-evidence)
has the rules and the defaults, including the per-type timeout used when
`timeout` is omitted.

## Test types

| Type | What it sends | Target | Succeeds when | Parameters the plugin validates |
| --- | --- | --- | --- | --- |
| `icmp` | Echo requests ([ICMP](../glossary.md#icmp), the Internet Control Message Protocol) | Host or [IP](../glossary.md#ip) (Internet Protocol) address | At least one reply arrives. Partial loss still succeeds. | `count` 1 to 100000, `payload_bytes` 8 to 65000, `read_buffer_bytes`, [DSCP](../glossary.md#dscp) `dscp` 0 to 63, `mode` `batch` or `continuous`, `privileged` |
| `tcp` | A [TCP](../glossary.md#tcp-and-udp) (Transmission Control Protocol) connection attempt per count | `host:port`, or a host plus `port` | At least one connect completes. | `count` 1 to 100000, `dscp` 0 to 63, `port` |
| `udp` | Token-tagged datagrams | `host:port`, or a host plus `port` | At least one echo returns. | `count` 1 to 100000, `payload_bytes` 10 to 65000, `dscp` 0 to 63, `port` |
| `dns` | A query, or a delegation walk | The name to resolve | In `resolver` mode, the answer is `NOERROR` with at least one record and [DNSSEC](../glossary.md#dnssec) (DNS Security Extensions) is not `bogus`. In `trace` mode, an authoritative reply is reached, even an `NXDOMAIN` or empty one. | `server`, `type`, `transport`, `mode`, `dnssec`, `trust_anchor`, `root_hints` |
| `http` | One HTTP(S) request | A URL | The status matches `expect_status`. | `method`, `expect_status`, `follow_redirects`, `ca_file`, `body`, `max_body_bytes` |
| `browser` | A scripted transaction | The start URL | Every step and assertion passes. | See [Browser / transaction synthetic](../browser-synthetic.md) |
| `voice` | A simulated [RTP](../glossary.md#rtp) (Real-time Transport Protocol) call | `host:port` | At least one echo returns. | See [Voice / RTP tests](../voice.md) |
| `sip` | An `OPTIONS` request to a phone server ([SIP](../glossary.md#sip)) | A host, with a port if it is not the usual one | The server answers with a status below 500. | `transport` `udp`, `tcp` or `tls`, `count` 1 to 100, `dscp` 0 to 63, `port`, `ca_file` |
| `noop` | Nothing | None | Always. It exercises the sensor's schedule, buffer and delivery. | None |
| `agent` | ICMP echo requests or a voice call to another of your agents, and its path | The target agent's ID, with the probing agents in `source_agents` | At least one reply arrives, as for `icmp`. | `source_agents`, `direction` (`one_way` or `both`), `measure` (`ping` or `voice`), and the parameters of `icmp` or `voice` |
| `a2a` | Brokered two-way probes | Not a scheduled test | See [Agent-to-agent](#network-tests-and-agent-to-agent) | None |

The defaults and meanings of each parameter are in
[Configuration](../configuration.md#icmp-test).

Every type that dials a target shares one private-target guard, a defense
against server-side request forgery (SSRF). It refuses loopback, private,
link-local, carrier-grade NAT, multicast and numeric-encoded targets unless the
test carries `allow_private_targets=true` (see
[Configuration](../configuration.md#central-tests-test_sync)). The guard checks the
**resolved** address at dial time, so a name that later re-resolves to an
internal address is caught ([`internal/canary/ssrf.go`](../../internal/canary/ssrf.go)).
For `dns`, the guard checks a resolver you name; the host's own default resolver
is exempt.

### What a result contains

A result has a type, target, success flag, error text, start time, duration in
nanoseconds, a map of numeric `metrics` and a map of text `attributes`
([`internal/canary/canary.go`](../../internal/canary/canary.go)). A probe
failure (unreachable, timed out, bad response) is a result with
`success: false`. A plugin returns a Go error only for an internal fault, such
as a socket that cannot open. The sensor logs that fault and sends no result.

`icmp`, `tcp` and `udp` share one latency family
([`internal/canary/stats.go`](../../internal/canary/stats.go)):

| Metric | Meaning |
| --- | --- |
| `loss.ratio` | (sent minus received) divided by sent, rounded to four places. |
| `packets.sent`, `packets.received` | Probe counts. |
| `rtt.{min,avg,max,stddev}.ms` | Round-trip time for `icmp` and `udp`. |
| `connect.{min,avg,max,stddev}.ms` | Connect time for `tcp`. |
| `jitter.ms` | Mean absolute difference between consecutive received samples. |

The latency fields are absent when nothing was received. `icmp` adds
`packets.requested`, `packets.attempted`, `packets.send_errors` and
`measurement.complete`, which separate a local send failure from a lost packet
([`icmp_measurement.go`](../../internal/canary/icmp_measurement.go)):

- `packets.sent` counts only requests the socket wrote in full. A failed or
  short write is a send error, not a sent packet.
- `measurement.complete` is 1 only when every requested packet was attempted
  and fully written, the reply window ran to its end or every reply arrived, no
  send or read error occurred, and the run was not canceled. Otherwise it is 0.
- When nothing was sent, the result has no `loss.ratio`. A local send or read
  error makes the measurement incomplete. It is not proof that the target is
  down. With no replies, the error reads `no ICMP request was transmitted` or
  `ICMP measurement incomplete because of local IO`, and only a complete
  measurement reports `100% packet loss`.
- A reply counts only when its data holds the whole original challenge and the
  configured payload, including a payload larger than an Ethernet frame. The
  sensor matches replies by token, sequence number and payload, not by source
  address, so an IPv6 anycast reply from a different unicast address still
  counts ([RFC 4443 §4.2](https://www.rfc-editor.org/rfc/rfc4443.html#section-4.2)).
- `socket.read_buffer.requested_bytes` reports the receive-buffer size the
  probe asked for. The kernel may grant less. The request touches only the
  probe socket and never a host-wide setting. A failure to set it is an
  internal error, not measured loss
  ([`icmp.go`](../../internal/canary/icmp.go)).
- In `continuous` mode the result carries `probectl.icmp.dropped_seqs` and
  `probectl.icmp.drop_send_offsets_ms`. They are [OpenTelemetry](../glossary.md#opentelemetry) attributes on
  the result, not [TSDB](../glossary.md#tsdb) labels, so they do not widen
  series cardinality.

The pipeline turns each metric name into a series by adding the prefix
`probectl_probe_` and replacing every character outside letters, digits and
`_` with `_`: `rtt.avg.ms` becomes `probectl_probe_rtt_avg_ms`. It always adds
`probectl_probe_success` (1 or 0) and `probectl_probe_duration_seconds`. Five
labels travel with each series: `tenant_id`, `agent_id`, `canary_type`,
`server_address` and `test_id`
([`internal/pipeline/convert.go`](../../internal/pipeline/convert.go)).
[OpenTelemetry mapping](../otel-mapping.md) covers the attribute names.

## Network tests and agent-to-agent

`icmp`, `tcp` and `udp` are **agent-to-server** tests: the sensor probes a
target you name. They are connect- or echo-based, so they need no special
privilege except one case. `icmp` opens an unprivileged datagram socket first
and falls back to a raw socket, and it returns an internal error rather than a
false loss if neither opens
([`internal/canary/icmp.go`](../../internal/canary/icmp.go)). A `udp` target must
echo what it receives: a UDP echo service or a probectl agent-to-agent
responder ([`internal/canary/udp.go`](../../internal/canary/udp.go)). A target that stays silent produces 100% loss and an
explicit "no echoes" failure, never an invented result.
[Configuration: ICMP test](../configuration.md#icmp-test) lists the privilege
setup and [path discovery](../path-discovery.md) covers hop-by-hop paths.

**Agent-to-agent** measurement runs between two enrolled sensors and the
control plane brokers it. The broker picks a responder and an initiator, relays
the responder's listen endpoint to the initiator, and hands each sensor its task
when the sensor polls. A2A is not a scheduled plugin: one sensor's timer cannot
safely sequence two tenant-bound peers, and no sensor registers an `a2a`
plugin. A central test of type `a2a` is rejected at creation because no
sensor can run it. Older stored definitions may still appear in lists; delete
those and start a pair or a site mesh instead:

| Action | Route | Permission | CLI |
| --- | --- | --- | --- |
| Start a pair | `POST /v1/a2a/sessions` | `agent.write` | `probectl a2a create-session` |
| Start a site mesh | `POST /v1/a2a/mesh` | `agent.write` | `probectl a2a start-mesh` |
| Read mesh edges | `GET /v1/a2a/mesh` | `agent.read` | `probectl a2a mesh-status` |

A sensor takes part only when its configuration sets `a2a.enabled: true`; the
default is off. The measurement is TWAMP-lite (a light form of the Two-Way
Active Measurement Protocol): four timestamps T1 to T4 give round-trip
`(T4-T1)-(T3-T2)`, forward delay `T2-T1` and reverse delay `T4-T3`
([`internal/canary/a2a.go`](../../internal/canary/a2a.go)). The one-way figures
assume the two hosts' clocks agree. Both ends sign every frame with a
per-session key that the control plane delivers over mTLS. A session is `udp`
or `tcp`, and its `count` defaults to 5 (maximum 10000)
([`internal/a2a/broker.go`](../../internal/a2a/broker.go)). The results carry
`forward.avg.ms`, `forward.max.ms`, `reverse.avg.ms` and `reverse.max.ms` next to
the round-trip family. The responder also reports forward-direction delivery
as `packets.received` and `loss.ratio`, so both agents and both directions are
observed ([`a2a.go`](../../internal/canary/a2a.go)). [Configuration: agent-to-agent tests](../configuration.md#agent-to-agent-tests)
has the keys and caveats, and the
[coordination decision](../adr/a2a-broker-coordination.md) records why the
broker exists.

**Scheduled agent tests.** A test of type `agent` runs on a schedule like any
other test, between two of your own agents: its target is one agent and
`params.source_agents` lists the agents that probe it. Each source pings the
target agent at the address that agent reported, and traces the route there.
With `params.direction: both` and one source, the target agent probes back, so
the Path page draws the route in both directions. The agents resolve each other
from the signed test set, not from the definition, and only the agents a test
names run it. With `params.measure: voice` the sources call the target agent in place
of pinging it, and the result says how a phone call would sound
([Voice](../voice.md#call-another-of-your-sensors)). [Agent-to-agent paths](../path-discovery.md#agent-to-agent-paths)
has the details and limits.

```bash
probectl test create --name branch-to-dc --type agent --target <target agent id> \
  --param source_agents=<source agent id> --param direction=both
```

**Mesh status.** A site mesh schedules every directed site pair and contributes
a site-to-site edge to the topology overlay. The control plane binds the tenant
from the authenticated caller and gives each role its own report-signing key
over mTLS. An edge is `healthy` only when both roles have returned a verified
measurement with zero loss. One verified loss marks the edge `degraded` and
raises a synthetic `a2a.mesh.degraded` [incident](../glossary.md#incident) signal. An edge stays `pending`
while a report is outstanding. An interrupted measurement can leave one
outstanding, and an agent that sends no verified report, such as an older
agent, leaves its part pending
([`mesh.go`](../../internal/a2a/mesh.go)). `GET /v1/a2a/mesh` returns only the
caller tenant's edges, and only for agents whose current registration matches
the one the session was started with
([`a2aapi.go`](../../internal/control/a2aapi.go)). Mesh state lives in the
memory of one control-plane replica for 15 minutes, so brokering, agent polls
and readback must reach the same replica, and a restart can end outstanding
sessions. An accepted loss signal survives in the incidents store.

The Topology page's **Site mesh measurements** card lists the caller's edges:
from and to site, status, packet loss, round trip and [jitter](../glossary.md#jitter), and when the edge
was observed. Round trip and jitter come from the initiator's echoes, so an
edge that lost every probe shows none
([`TopologyPage.tsx`](../../web/src/routes/TopologyPage.tsx)). A site whose
responder stops answering after the rendezvous, as one behind a firewall that
drops inbound probes would, reads `degraded` on every edge into it with every
probe lost, while its own probes out stay `healthy`, so the card points at the
direction that fails.

The proof is
[`TestShippedAgentMeshMeasuresEverySitePair`](../../internal/canary/agent_mesh_shipped_integration_test.go).
Shipped agents run at three sites of one tenant and two of another, which is on
its own bus lane. One tenant starts its mesh through the API, the other through
the CLI, five UDP echoes per pair. One site's responder closes right after the
rendezvous. Every directed pair is measured: the answered pairs read healthy
with a round trip and jitter, and the two pairs into the silent site read
degraded with all five probes lost. That loss is an incident in its own tenant
and nowhere else. Neither tenant sees, reads or starts anything of the other's,
and the Topology card shows the pairs in both themes.

## DNS tests

The `dns` test asks a resolver for a name and times the answer. The `target` is
the name. `transport` is `udp` (default), `tcp`, `dot` (DNS over TLS) or `doh`
(DNS over HTTPS, RFC 8484). `type` is any record type the DNS library knows,
default `A`. The `server` selection for each transport is in
[Configuration](../configuration.md#dns-tests). Encrypted DNS requires an
explicit server; UDP and TCP use the host resolver when one is configured.

`mode: resolver` sends one query and reports `dns.query.ms`, `dns.answers`, and
the attributes `probectl.dns.rcode` and `probectl.dns.answer`.
`mode: trace` walks the delegation yourself, from the root servers (or the
`root_hints` you name) through each referral to the authoritative server, and
reports `dns.query.ms`, `dns.trace.hops` and the chain in `probectl.dns.trace`.
A trace uses [UDP](../glossary.md#tcp-and-udp) (User Datagram Protocol), stops after 16 referrals and does not validate DNSSEC. It succeeds when it reaches an authoritative reply, so an `NXDOMAIN` or empty answer still counts as success. When a
referral carries no glue records, the trace resolves the name server's address
iteratively from the same configured or built-in roots. A second no-glue
referral fails closed without contacting an undeclared resolver
([`internal/canary/dnstrace.go`](../../internal/canary/dnstrace.go)).
`root_hints` lets a trace run on an isolated network with no route to the
public roots, or against a private root. Each hint passes the private-target
guard at dial time like every hop, so a loopback or private root also needs
`allow_private_targets`.

With `dnssec: "true"` the test requests signatures and checks them itself. It
does **not** trust the resolver's AD ("authenticated data") bit, which a
misbehaving resolver can set. It fetches the signing zone's keys with a
separate query to the signer zone, and never trusts a `DNSKEY` that arrives in
the response's own Answer or Additional section, because an attacker who forges
an answer would ship a matching key beside it. It verifies every answer record set, and then checks that the key
set chains to a trust anchor through a delegation signer (DS) record. The verdict lands in
`probectl.dns.dnssec`, and `dns.dnssec.secure` is 1 only for `secure`
([`internal/canary/dnssec.go`](../../internal/canary/dnssec.go)):

| Verdict | Meaning | Probe result |
| --- | --- | --- |
| `secure` | Signatures verify and the keys chain to a trust anchor (the built-in root anchor, or `trust_anchor`). | Succeeds |
| `indeterminate` | Signatures verify, but the keys do not chain to an anchor. | Succeeds |
| `insecure` | The zone is unsigned. | Succeeds |
| `bogus` | Signatures exist and do not verify (tampered, expired, wrong key), the signing zone's key set cannot be fetched, or no keys are found. | Fails |

[Configuration: DNS tests](../configuration.md#dns-tests) has the full parameter
table.

## HTTP server tests

The `http` test sends one request and reports availability plus where the time
went. The `target` is the URL (`http` or `https`). `expect_status` is a comma
list of exact codes, classes and ranges, such as `200`, `2xx` or `200-204`.
The default is in [Configuration](../configuration.md#http-server-tests). A status
outside the list fails the probe, and the error text names the status and the
accepted range (for example `want 200-399` for the default list).

The probe records these metrics, using Go's `httptrace` hooks to time each
phase ([`internal/canary/httptrace.go`](../../internal/canary/httptrace.go)):

| Metric | Meaning |
| --- | --- |
| `http.dns.ms`, `http.connect.ms`, `http.tls.ms`, `http.ttfb.ms` | Name lookup, connect, TLS handshake and time to first byte. A phase that did not happen is omitted, not zero. |
| `http.total.ms` | Whole request including the body read. |
| `http.status`, `http.content.bytes`, `http.throughput.kbps` | Status code, bytes read and throughput. |
| `http.tls.cert_expiry_days` | Days until the leaf certificate expires (negative once expired). |

The resolved peer address goes in the `network.peer.address` attribute. It is
the join key that links an HTTP result to path data for the same destination
without running a traceroute inside every probe.

On HTTPS the probe records the TLS version, cipher suite and certificate chain,
and it verifies the chain itself during the handshake, after capturing it. So an expired or untrusted certificate still fails the probe while its
details stay attached for the [TLS observability](../tls-observability.md)
plane. The request floors at TLS 1.2. When a handshake fails with nothing
captured, a record-only handshake that accepts older versions reads the
server's posture and never sends the request. Four more behaviors matter:

- **Credentials in the URL are masked.** `user:password@` becomes
  `REDACTED:REDACTED` in the stored result.
- **Proxy variables are ignored.** The probe connects directly.
- **`ca_file` is confined.** It must sit under the directory the sensor
  allows (`tls.canary_ca_dir`). With no directory set, the parameter is refused.
- **The body read is capped** at `max_body_bytes`, only to time the transfer.
  A body that ends early (a reset, fewer bytes than its declared length, or
  the timeout) fails the probe with `response body ended early`.

A followed redirect gets a fresh connection that verifies its own destination
host against the probe's trust bundle, so a certificate for the original host
cannot authorize a different destination. The same bundle applies when an
`http://` URL redirects to `https://`, which lets a private [CA](../glossary.md#ca) cover that hop.
The redirect keeps the test's configured identity, and the private-target guard
runs again on every connection
([`http.go`](../../internal/canary/http.go),
[`TestHTTPRedirectVerifiesEachDestinationAndKeepsProbeTrustIsolated`](../../internal/canary/http_redirect_test.go)).

[Configuration: HTTP server tests](../configuration.md#http-server-tests) has the
parameter table.

## Browser transaction tests

The `browser` test runs a scripted multi-step transaction through the same
result path. The ordinary sensor runs the script as HTTP requests with a cookie
jar and records per-step timings. The `probectl-browser-agent` image renders
real pages. A test names the driver it needs in `browser_driver`, and a sensor
with the other driver rejects it, so a rendered test never turns into a cheaper
HTTP check. [Browser / transaction synthetic](../browser-synthetic.md) owns the
script format, the drivers and the artifacts.

## Worked example: one HTTP check, from definition to alert

This example follows one test, `checkout-health`. It
checks `https://app.example/health` every 30 seconds with a 10 second timeout.

**1. Create the test.** The CLI sends `POST /v1/tests`. Set the API address and
token first (`--url`, `--token`, or `PROBECTL_API_URL` and
`PROBECTL_API_TOKEN`).

```sh
probectl test create --name checkout-health --type http \
  --target https://app.example/health --interval 30 --timeout 10 \
  --param expect_status=2xx
```

The CLI prints `created test <id> (<name>)`, using the format string in
[`commands.go`](../../internal/cli/commands.go). The block below is that format
applied to the CLI's unit-test fixture API, which returns a fixed ID
([`cli_test.go`](../../internal/cli/cli_test.go)). Recorded at commit `61b53e6`:

```text
created test 22222222-2222-2222-2222-222222222222 (checkout-health)
```

Without `--name` or `--type`, the CLI exits with status 2:
`test create: --name and --type are required`.

**2. Copy the test ID.** `probectl test list` prints each complete ID, ready to
use with `test get`, `test run` and other commands. The same fixture shows a
different row (not `checkout-health`):

```text
ID                                    NAME      TYPE  TARGET   INTERVAL  ENABLED
11111111-1111-1111-1111-111111111111  edge-dns  dns   1.1.1.1  30s       true
```

Use `probectl --json test list` when you need structured output.

**3. Let the sensors pull it.** Within one pull interval each sensor in the
tenant verifies the new bundle and starts the test. A sensor refuses a central
test aimed at a private address unless its `test_sync.allow_private_targets`
is true and the test carries the override.

**4. Read a result.** The result below is a local copy of the same test, pointed
at a stand-in server on loopback, so the target is `127.0.0.1`, the scheme is
`http` (no TLS attributes) and the test carried `allow_private_targets=true`.
The stand-in used the default `expect_status`. Durations are nanoseconds and the
port changes on every run. Recorded at commit `61b53e6` by running the HTTP
plugin (`canary.NewHTTP`, then `Run`) with `go test -overlay`:

```json
{
  "type": "http",
  "target": "http://127.0.0.1:51451/health",
  "success": true,
  "started_at": "2026-12-05T21:49:32.547113+05:30",
  "duration": 1339833,
  "metrics": {
    "http.connect.ms": 0.271,
    "http.content.bytes": 2,
    "http.status": 200,
    "http.throughput.kbps": 11.951,
    "http.total.ms": 1.339,
    "http.ttfb.ms": 1.297
  },
  "attributes": {
    "http.request.method": "GET",
    "http.response.status_code": "200",
    "network.peer.address": "127.0.0.1",
    "network.peer.port": "51451",
    "network.protocol.name": "http",
    "network.protocol.version": "HTTP/1.1",
    "network.transport": "tcp",
    "server.address": "127.0.0.1",
    "server.port": "51451",
    "url.full": "http://127.0.0.1:51451/health"
  }
}
```

`http.dns.ms` and `http.tls.ms` are absent because the target is an IP and the
scheme is plain. The stand-in answering `503` on another path produced
`"success": false`, `"error": "unexpected HTTP status 503 (want 200-399)"` and
`"http.status": 503`. Without the override, the plugin refused the target (SSRF, server-side request forgery):

```text
http: 127.0.0.1 is the agent's own computer, and this test may not ask those; an administrator can allow it on the test (allow_private_targets=true)
```

**5. Alert on it.** The test's series carry `test_id`, so a rule can watch one
test. This rule fires when the HTTP total time stays above 800 ms for three
evaluations. The control plane's rule validation (`alertRequest.toRule`) accepted
this body, checked at commit `61b53e6` with `go test -overlay`:

```json
{
  "name": "checkout-slow",
  "type": "threshold",
  "metric": "probectl_probe_http_total_ms",
  "match": {"test_id": "018f2d5e-7b3a-7aa2-8b8a-9c21b0c6d991"},
  "comparison": "gt",
  "threshold": 800,
  "for_n": 3,
  "severity": "warning"
}
```

Create it with `probectl alert create --body-file rule.json`.

## Synthetic result views

The time-series database holds history. To show each type's detail without a
history scan, the control plane keeps a **latest-result view**
([`internal/control/resultview.go`](../../internal/control/resultview.go)).
It records the newest full result per tenant, test, type, target and sensor. A
second ring keeps recent results for trend charts.

| Route | Returns | Permission |
| --- | --- | --- |
| `GET /v1/results/latest` | The newest result per series, with every metric and attribute. | `test.read` |
| `GET /v1/results/history?window=1h` | Recent results inside the window, oldest first. | `test.read` |

Both replies carry `collector_running`. It is `false` when the consumer is not
wired, which tells you "not running" apart from "no results". Both views are
in memory, per tenant, bounded (5000 latest series and 2000 recent results) and
empty after a control-plane restart. probectl does not guarantee that a row is
present for a test that has run, so an empty view is not proof that a test never
ran: check that the test is enabled and a sensor is connected, then wait one
interval. The Targets & Tests screen reads the same routes
([`pages.tsx`](../../web/src/routes/pages.tsx)) and draws a typed view: an HTTP waterfall, a DNS breakdown, a latency-and-loss view
for `icmp`, `tcp` and `udp`, voice, phone server and browser views, and a named-field fallback
so no type shows raw JSON ([`ResultDetail.tsx`](../../web/src/routes/ResultDetail.tsx)).

The coverage and cadence routes use a separate bounded [PostgreSQL](../glossary.md#postgres) projection
of authenticated exact-test results. That projection survives a restart and is
shared across replicas; a storage read failure returns 503. Full per-result
metrics and attributes in the two routes above remain process-local.

## Thresholds and alerts

A test has no latency or loss threshold of its own. The plugin alone decides
`success`: `icmp` succeeds on any reply, `tcp` and `udp` on any completed
connect or echo, `dns` and `http` by the rules in the type table. A path with 80%
loss still reports `success: true` if one reply arrives. To act on quality, write
an alert rule over the metrics.

A rule is a threshold or baseline over one metric name in the series above,
narrowed by `match` (label equals value). `test_id`, `agent_id`,
`canary_type` and `server_address` work as match keys, and `tenant_id` is
reserved and refused. A threshold rule takes `comparison` (`gt`, `lt`, `gte`,
`lte`, `eq` or `neq`) and `threshold`. `for_n` sets how many consecutive
evaluations must breach, `renotify_seconds` how often a firing alert repeats,
`severity` is `info`, `warning` (default) or `critical`, and `channels` are
`webhook` or `email`. To alert on availability, watch `probectl_probe_success`
with `lt` 1. [Alerting](../alerting.md) owns the evaluation loop, silences,
maintenance windows and [incident](../glossary.md#incident) handoff. [SLO engine](../slo.md) can bind an
objective to one test by `test_id`.

Two test parameters tune path-change alerts: `path_change_alerts` (`true` or
`false`) and `path_change_min_latency_ms` (1 to 60000). The API rejects any
other value. [Path discovery](../path-discovery.md) explains what a change is.
A third, `path_dscp` (0 to 63, or a name such as `EF`), marks the path probes
so the route shows where the network re-marks that traffic class.

## Change a test

In **Targets & Tests**, the menu of a test has **Change**: its name, its target, how often
it runs, how long it waits for an answer, and whether it runs at all. What belongs to its
type, such as the status it expects, stays as it is. The sensors take the change over with
their next test set, within a minute. Through the API, `PUT /v1/tests/{id}` takes the
whole test, so send every field you want to keep.

The same menu leads to the test's **Results** and to its **Path**, the way that its traffic
takes hop by hop ([Path discovery](../path-discovery.md)).

A test that stopped at a private address says so in the list. Somebody who holds
`test.allow_private` sees **Allow it** there, and allows it with one answer. A new test whose
target looks like a private address is asked about before it is created. When the target is one
of your own agents, choosing it is the answer, and the form says so. The sensor's own settings
must allow it too
([Configuration](../configuration.md#when-to-set-allow_private_targets-true)).

## Run a saved test now

Use this to run one saved test once, on chosen sensors, without waiting for the
schedule. On the Targets & Tests screen, **Run a test now** starts from a selected test
([`pages.tsx`](../../web/src/routes/pages.tsx)). Through the API or CLI:

```sh
probectl test run <test-id> --body-file run.json
probectl test run-status <run-id>
probectl test run-events <run-id>
```

`run.json` holds an `idempotency_key` (a fresh UUID) and a `selection` with
exactly one of `agent_ids` (distinct UUIDs), `site` (the exact `site` label) or
`tag` (a `context_id`, `tag_id` and exact `value`). The server refuses the run
with 503 until agent transport and the signing key for central distribution are
configured and the instant-test fairness rate is above zero.

Inside, the control plane resolves the selection and refuses the **whole** run
(404) if any selected sensor is not ready. A ready sensor has a live identity,
is not revoked, was seen within 5 minutes, has applied a central test set, and
advertises both the test's type and the instant-test capability. It then stores
the run with a 20 second dispatch window and records `test.instant.create` in
the audit trail. Each sensor polls for assignments every 2 seconds. A poll
inside the window returns a signed assignment, and the sensor verifies the
signature, records the lease ID on disk
before it runs (so a retry cannot run it twice), applies its normal
type and target policy, runs the probe and reports one result. A new run returns
202. Replaying the same key and body returns 200 with the original run. The same
key with a different body returns 409.

A run needs `test.read` and `test.write` on the test, `agent.read` on every
selected sensor, and `tags.read` on the context for a tag selection. It also
needs `test.allow_private` if the test sets that override. Reading needs
`test.read`, `agent.read` and `metrics.read`. The tenant's `instant_test_agents`
budget charges each selected sensor once, and the whole selection must fit or
the server returns 429. The rate is
`PROBECTL_FAIRNESS_INSTANT_TEST_AGENTS_PER_SEC`
([Configuration](../configuration.md)).

`GET /v1/test-runs/{id}` returns the run. `GET /v1/test-runs/{id}/events`
streams updated snapshots, and `--last-event-id` (the `Last-Event-ID` header)
resumes a stream. Each sensor row is `queued`, `leased`, `completed` or
`expired`. A completed row's outcome is `measured`, `policy_refused`,
`execution_failed` or `timed_out`. The stored result keeps only the start time, duration, success flag, outcome
and numeric metrics ([`instant_test_results.go`](../../internal/store/instant_test_results.go)). It never publishes on the scheduled-result bus, so it does
not feed the scheduled metrics, alert rules or [SLOs](../glossary.md#slo) (service level objectives). The `instant_test_status` [MCP](../glossary.md#mcp) (Model Context Protocol) tool reads the same
snapshot by run ID.

## Coverage and cadence

The coverage routes report which sites run which test and whether each test kept
producing rounds. The routes are `GET /v1/coverage/vantages` and
`GET /v1/coverage/debt` (both `test.read`), with `probectl coverage vantages` and
`probectl coverage debt`. Each row carries an `execution_cadence` receipt:
`on_cadence`, `gaps_observed`, `never_observed` or `unknown`.
[Outside-in monitoring](../outside-in.md#native-coverage-cockpit) owns the rules.

## What goes wrong

| Symptom | Cause | What to do |
| --- | --- | --- |
| A new central test never reports | No sensor is enrolled and running for the tenant, the sensor has no `testsync.pub`, or the sensor refused the test. | Check the sensor log for `test sync: refused a central test` and the reason code above. Confirm the control plane has `PROBECTL_TESTSYNC_SIGNING_KEY_FILE`. |
| `GET /v1/tests/bundle` returns 503 | Central distribution is off. | Set the signing key ([Configuration](../configuration.md#central-tests-test_sync)). |
| Test refused as `private_target` | The target is internal and the sensor policy forbids it. | Set `test_sync.allow_private_targets` only where you run both ends, and add the per-test override. |
| An HTTP test fails on a good page | The page needs longer than the timeout, the site refuses programs (403), or the certificate fails validation. | Set `timeout_seconds`; tests made before v0.7.15 wait 3 seconds. Set `user_agent`. Use `ca_file` for a private authority. |
| An `icmp` test shows no results and the sensor logs `canary fault` | Neither socket type can open. | Grant `CAP_NET_RAW` or widen `ping_group_range` ([Configuration](../configuration.md#icmp-test)). |
| A UDP test shows 100% loss | The target does not echo. | Point it at an echo service or an A2A responder. |
| Results stop during an outage, then resume with a gap | The on-disk buffer reached its record or byte cap and dropped the newest results. | Size `buffer.max_records` and `buffer.max_bytes` for the longest outage you accept ([Configuration](../configuration.md)). |

## Reference

| Item | Value |
| --- | --- |
| Tests | `GET`, `POST /v1/tests`; `GET`, `PUT`, `DELETE /v1/tests/{id}`; list takes `after` and `limit` and returns `next_cursor` |
| Test permissions | `test.read` for reads and the bundle; `test.write` for create, update, delete and run |
| Signed bundle | `GET /v1/tests/bundle` (`test.read`; 503 when distribution is off) |
| On-demand runs | `POST /v1/tests/{id}/runs`, `GET /v1/test-runs/{id}`, `GET /v1/test-runs/{id}/events` |
| Results | `GET /v1/results/latest`, `GET /v1/results/history` |
| Coverage | `GET /v1/coverage/vantages`, `GET /v1/coverage/debt` |
| CLI | `probectl test list\|get\|create\|update\|delete\|bundle\|path\|path-history\|run\|run-status\|run-events`; `probectl result latest\|history`; `probectl coverage vantages\|debt` |
| `test create` flags | `--name`, `--type`, `--target`, `--interval` (60), `--timeout` (3), `--param k=v` (repeatable), `--disabled` |
| Sensor | `probectl-agent -config /etc/probectl/agent.yml`; the agent keys are in [Configuration](../configuration.md) |
| Spec | [OpenAPI document](../../internal/control/openapi.json) |

**Covers:** F1, F2, F4, F5
