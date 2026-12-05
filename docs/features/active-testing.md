# Active / synthetic network testing

## What it is

A **synthetic test** is a robot that pretends to be one of your users. On a
schedule you set, it *sends real traffic* across the network — a ping, a
connection attempt, a web request, a name lookup — and times the answer. probectl
calls one of these scheduled tests a **canary**, after the caged birds miners
once carried underground: a small, expendable sentinel that shows trouble before
the people behind it get hurt.

The thing that actually runs the canaries is the **canary agent** — a single
small program you deploy out where your users (or your services) really sit: in a
branch office, a cloud region, a data center, next to a particular customer. The
agent carries its test types compiled in, runs them on their intervals, and ships
each result back to the control plane. Four test families are the subject of this
page:

- **Reachability and latency** — Internet Control Message Protocol (ICMP, the
  protocol behind `ping`), Transmission Control Protocol (TCP), and User Datagram
  Protocol (UDP) probes that measure whether a host answers and how long it takes.
- **Web / Hypertext Transfer Protocol (HTTP)** tests that measure availability and
  break a page fetch into its phases.
- **Name resolution** — Domain Name System (DNS) lookups, including Domain Name
  System Security Extensions (DNSSEC) validation.
- **Agent-to-agent (A2A)** two-way measurement, where a pair of agents probe each
  other to measure each direction of a path separately.

probectl is **observe-only**: a canary sends test traffic and records what came
back. It never blocks, reroutes, or modifies your real traffic, and it never
phones home — every result stays inside your own network. Terms of art (ICMP,
TCP, jitter, DNSSEC, and the rest) are defined in the [glossary](../glossary.md).

## Why it exists

Imagine waiting for a smoke detector that only beeps *after* the house has
burned down. A dashboard built solely from real user complaints works that way:
by the time tickets arrive, customers are already unhappy. Synthetic tests are
the smoke detector you place *before* the fire — they probe continuously, so you
learn a login page is slow at 2 a.m. when nobody is watching, not at 9 a.m. when
everybody is.

Two specific problems they solve:

- **Catch problems before users do.** A canary runs every 30 seconds whether or
  not a human is looking. A target that starts failing trips an incident long
  before a support queue fills up.
- **Measure from where your users actually are.** A service can be perfectly
  healthy from the data center and miserable from a branch office two countries
  away — the difference is the network *between* them. Because you place agents at
  the vantage points you care about, a canary measures the path your users take,
  not an idealized one. Put an agent in each region and the same test reveals
  *which* location is slow.

A canary failure is a **signal**, not an action. probectl raises it, correlates
it with other planes, and shows it to you — it does not take the target down,
open a firewall, or reroute anything. Acting on a signal is always a separate,
human-decided step.

For a full outside-in deployment pattern — owned vantages, site/region labels,
coverage-map review, probe-pack templates, and MSP resale guidance — use
[`../outside-in.md`](../outside-in.md). That guide is the replacement motion for
vendor-owned global probe fleets: the probes are yours, the custody boundary is
yours, and the coverage map says where you do and do not have eyes.

The map is native: Targets → **Owned-vantage coverage**, backed by
`GET /v1/coverage/vantages` and `probectl coverage vantages`. It needs no
Grafana/Perses runtime, IP-geolocation feed, or vendor probe fleet.

The same screen also contains **Cross-plane coverage debt**, backed by
`GET /v1/coverage/debt` and `probectl coverage debt`. The bounded response
flattens every known tenant-local site or topology entity across synthetic,
path, flow/eBPF, routing/BGP, and device planes. A row is `covered` only when
that exact entity has fresh persisted local evidence for that exact plane.
Registration and topology presence are readiness clues, not evidence; absent
correlation, an unwired producer, or a truncated scan stays explicitly
`unknown`. The response exposes evidence timestamps, age, basis, producer
registration/readiness, and every truncation reason. Its only actions navigate
to the native Targets or Topology read surfaces.

This debt map performs no IP geolocation, cloud/CMDB discovery, or outbound
lookup and adds no dashboard runtime or service dependency. The relational
agent/test and producer reads carry an explicit tenant predicate under RLS;
the topology read is obtained only from a tenant-bound store handle.

The owned-vantage matrix also shows an **Execution cadence** receipt. “Fresh”
only says the newest result is recent; cadence asks the stricter question:
“did the configured rounds actually keep arriving?” For each exact `test_id`,
the receipt compares the server definition interval with the effective interval
stamped by the local agent, deduplicates retries, and reports observed,
expected, and missed rounds plus the largest gap in a bounded window.

The states are intentionally closed and cautious:

- `on_cadence` — at least three exact rounds, matching intervals, no observed
  gap, and complete bounded local history;
- `gaps_observed` — positive evidence shows one or more expected rounds missing;
- `never_observed` — complete local history contains no exact result for this
  definition;
- `unknown` — evidence is unwired, legacy/unattributed, interval-mismatched,
  insufficient, future-dated, definition-mismatched, truncated, or the bounded
  window crosses the current control-plane process start.

Every receipt says the **current local assignment is unverified**. Agents run
their local YAML canaries plus the tenant's central test set, which they pull
and verify themselves
([central test distribution](../adr/central-test-distribution.md)); the
control plane neither reads nor pushes the YAML. This feature does not
schedule, assign, rebalance, update, disable, or retarget an agent.
Every non-healthy receipt provides a read-only **Inspect test** action. The
action carries the exact server `test_id` to Targets, where a tenant-scoped
`GET /v1/tests/{id}` selects one definition even when human-readable names are
duplicated; its existing Results and YAML actions remain available. A failed
exact lookup shows no fallback list. The independent coverage-repair action
remains separate, and `on_cadence` rows add no inspect prompt.

At narrow viewports the native UI renders each receipt as one bounded record
that keeps test name, probe type, target, coverage state, and cadence proof
together. The desktop surface remains a semantic table. Cadence state, reason,
counts, window, completeness, and assignment caveat use the `en`, `es`, `ar`,
and pseudo-locale catalogs; Arabic retains the shell's RTL direction.
Expected rounds begin with each agent's first exact observation in the bounded
window; probectl does not invent rounds before that point because it cannot know
when the local YAML assignment began. Interval validation uses every exact row
inside that window plus only the nearest exact row before its cutoff. Older
retained rows describe earlier windows and cannot poison current cadence truth.

## How it works

The control plane never goes out and measures the network itself; it
**consumes**. The measuring is done by the agent you deploy. The agent is a
courier, not a postal depot: it holds a direct, authenticated connection to the
control plane and hands its results straight over, so it needs nothing else
standing up — no message bus, no extra datastore, just the control plane
reachable.

**The transport is mutually authenticated and encrypted.** The agent talks to the
control plane over gRPC (a connection protocol built on HTTP/2) wrapped in mutual
Transport Layer Security (mTLS). "Mutual" is the important word: the server proves
its identity to the agent *and* the agent proves its identity to the server, each
presenting a certificate. Until an agent holds a valid identity certificate, the
connection is refused and nothing it sends lands anywhere. There is no plaintext
mode for this channel.

**Each agent is bound to exactly one tenant.** A *tenant* is one isolated
customer or organization. The agent's identity certificate names its tenant, every
result it sends is stamped with that tenant, and the control plane verifies the
pairing before accepting anything. The practical guarantee: a result an agent
produces can only ever land in its own tenant's view — it is structurally unable
to write into another tenant's data, and a query you run only ever returns your
own telemetry.

**The test types, in plain terms.** Each canary type sends a specific kind of
traffic and reports a specific kind of result:

| Type | What it sends | What you get back |
| --- | --- | --- |
| `icmp` | `ping` echo requests | loss, latency, and jitter (the variation between round-trips — what voice and video feel) |
| `tcp` | a connection attempt | reachability plus connect latency |
| `udp` | an echo datagram | round-trip time, or a clear failure if nothing echoes |
| `dns` | a name lookup | resolution time, the answer, DNSSEC validation result, and an optional delegation trace (walking root → top-level domain → authority instead of trusting a cached answer) |
| `http` | an HTTP(S) request | availability plus a phase breakdown: DNS, connect, TLS handshake, time-to-first-byte (TTFB), and total |

For `http` over HTTPS, the canary also captures the TLS handshake details, which
feed the certificate-posture view so you can spot an expiring certificate before
it bites.

**Agent-to-agent (A2A)** turns a *pair* of agents into a two-way measurement.
Both ends timestamp each probe and reply, so each direction's latency is measured
on its own rather than guessed from a single round-trip — useful when a path is
asymmetric (fast one way, slow the other). A2A is off by default; you opt in, and
every brokered frame is authenticated with a per-session key delivered over the
existing mTLS channel.

**Results flow through one pipeline.** Whatever the type, a result lands in the
same place: the control plane stores it, plots its numbers as metrics, and feeds
it into incident correlation. When a canary to a service starts failing and that
service also appears in another plane (say, a service map), both signals land in
**one** correlated, tenant-scoped incident instead of two unrelated alerts.

**The agent never loses data to a network blip.** If the control plane is briefly
unreachable, results buffer to a local on-disk queue and drain on reconnect.

## Use it

Here is the whole loop: define a test, run the agent, read the result. Probes run
straight from the agent's configuration file — you do not have to create anything
server-side first.

A minimal agent configuration with one inline HTTP test. The `tls:` block points
at the identity files the agent received when it enrolled; the `canaries:` block
defines what to probe:

```yaml
control_plane:
  grpc_addr: "control.example:9443"   # the control plane's agent listener

tls:
  cert_file: ./identity/cert.pem      # the agent's identity (proves the agent to the server)
  key_file:  ./identity/key.pem
  ca_file:   ./trust/ca.crt           # verifies the SERVER to the agent
  server_name: "control.example"      # must match the server certificate

agent:
  capabilities: ["http", "icmp", "dns"]
  heartbeat_interval: 30s

canaries:
  - type: http
    # Optional exact attribution: copy the id from `probectl test list`.
    test_id: "018f2d5e-7b3a-7aa2-8b8a-9c21b0c6d991"
    target: "https://app.example/health"
    interval: 30s
    timeout: 10s
    params:
      method: "GET"
      expect_status: "2xx,3xx"
  - type: dns
    target: "app.example"
    interval: 60s
    params:
      type: "A"
      dnssec: "true"
```

Start the agent:

```sh
probectl-agent -config /etc/probectl/agent.yml
```

Within one interval (30 seconds for the HTTP test above) the agent connects, runs
the probe, and streams the result. Read the latest result per target from the
API:

```sh
curl https://control.example/v1/results/latest
```

What you should observe: one entry per target. The `http` result carries
`success: true` plus the phase breakdown (DNS, connect, TLS, TTFB, total), so a
slow page tells you *which* phase was slow. The `dns` result carries the
resolution time, the answer, and whether DNSSEC validation passed. The same data
renders on the **Targets / synthetic results** screen in the web interface.

You can also create a test from the command-line tool — for example a scripted
browser-style transaction (which runs as an HTTP transaction by default):

```sh
probectl test create \
  --name login-check \
  --type browser \
  --target https://app.example/login \
  --param 'script={"name":"login","start_url":"https://app.example/login","steps":[{"action":"goto"},{"action":"assert_status","status":200}]}'
```

## Pitfalls & limits

- **No agent, no data.** A freshly installed control plane observes nothing — it
  is a healthy, empty database. The fix is always to attach an agent. If a probe
  shows no results, the most common cause is that no agent is enrolled or running
  for that tenant.
- **The agent must have an identity first.** The mTLS channel refuses an
  un-enrolled agent. If results never arrive, confirm the agent enrolled
  successfully and its certificate has not expired. Certificates auto-rotate at
  roughly two-thirds of their lifetime *only* when an identity server is
  configured; with operator-managed certificates you rotate them yourself.
- **A UDP or voice target must actually echo.** UDP and RTP-style probes need the
  far end to reflect the datagrams. A target that does not echo shows up honestly
  as 100% loss with an explicit "unmeasurable" failure — the canary never invents
  a result from a silent target.
- **A canary failure is a signal, not a verdict on the whole world.** A single
  agent's probe reflects the path *from that agent*. To distinguish "the service
  is down" from "this one location's path is bad," run the same test from more
  than one vantage point and compare.
- **probectl is observe-only.** It does not block, throttle, or reroute traffic,
  and it is not an intrusion-prevention system. A canary tells you something is
  wrong; a human decides what to do about it.
- **A2A is opt-in.** Two-way agent measurement is disabled by default; you must
  enable it and have agents at both ends. For site-to-site testing, start a
  tenant-scoped mesh with site-labeled agents so every directed site pair gets a
  brokered A2A session and topology edge.
- **Probes fail closed.** A probe with a missing credential, an unverifiable
  target identity, or an unreachable control plane stops or reports failure rather
  than guessing — silence is never reported as success.

## Reference

- **Test types:** `icmp`, `tcp`, `udp`, `dns` (with DNSSEC and delegation tracing),
  `http` (with DNS/connect/TLS/TTFB/total breakdown), `browser` (scripted
  transaction), `voice` (call-quality scoring), plus agent-to-agent (`a2a`)
  two-way measurement and a `noop` heartbeat.
- **Transport:** agent → control plane over gRPC wrapped in mutual TLS; the agent
  is bound to one tenant by its identity certificate; results buffer to local disk
  during an outage and drain on reconnect.
- **Read results:** `GET /v1/results/latest` (latest result per target), or the
  Targets / synthetic results screen in the web interface. This bounded,
  in-memory detail cache clears when the control plane restarts and fills again
  as agents report. An empty cache does not prove a test has never run. Check
  that the test is enabled and an agent is connected, then wait for its next
  scheduled run. Historical metrics are stored separately in the configured TSDB.
- **Create a test from the CLI:** `probectl test create --name … --type … --target …`.
- **Related capabilities (separate pages):** Digital experience (last-mile, voice,
  real-user monitoring); Topology & change (the correlated picture a failing
  canary feeds into); Owned outside-in monitoring (self-hosted vantages and
  probe packs). See also the deployment and getting-started guides for standing
  up an agent end to end.

**Covers:** F1, F2, F4, F5

## Run a saved test now

In an incident room, select **Run a test now**, choose a saved test, and
select enrolled agents, one exact site, or one tag within an agent's
entity context. On **Targets & Tests**, the same action starts with the
selected saved test. The site's name must match the agents' `site` labels.
For a tag, supply the context ID, tag definition ID, and exact assigned
value. The run needs every matching agent to have a current enrollment,
a recent heartbeat, the probe capability, and an agent version that
supports signed on-demand testing.

The deployment must configure signed central test distribution. To start a
run, the caller needs `test.read`, `test.write`, and `agent.read` on the
selected resources. Tag selections also require `tags.read` on the context.
Reading results requires `metrics.read` along with the current test and
agent grants. Agents apply their local test-type and target policies as for
scheduled tests. These executions write to their run's own receipt, keeping
scheduled metrics, alert inputs, and SLO history separate.

If a poll reply is lost, the same enrolled agent can retrieve its signed
assignment again while the dispatch window is open. The retry preserves the
original lease ID and deadline. The agent records that ID before running the
test so delivery retries do not trigger a second execution.
The agent polls for on-demand assignments independently of scheduled test
downloads and buffered result delivery.

Generate a UUID for the request and write it with exactly one selection.

```sh
python3 - <<'PY' > run.json
import json
import uuid

print(json.dumps({"idempotency_key": str(uuid.uuid4()), "selection": {"site": "London"}}))
PY
```

```sh
probectl test run <test-id> --body-file run.json
probectl test run-status <run-id>
probectl test run-events <run-id>
```

Reuse the same key and input to recover the original run if the request was
interrupted. A new execution uses a fresh key. The tenant's
`instant_test_agents` budget charges each selected agent once. HTTP returns
429 if the whole selection cannot fit. The rate is configured with
`PROBECTL_FAIRNESS_INSTANT_TEST_AGENTS_PER_SEC`.

The API returns an exact run snapshot through `GET /v1/test-runs/{id}`.
`GET /v1/test-runs/{id}/events` emits updated snapshots with one state per
agent. Reopen a stream with its last event ID in the `Last-Event-ID` header
to receive any changed state. The CLI accepts that cursor with `--last-event-id`. The first stream
event may contain queued agents. Agents can finish independently. If a signed
assignment expires without a result, its row shows **Expired**. The
`instant_test_status` MCP tool reads the authorized snapshot by run ID.

## Network tests and agent-to-agent

Probes are compiled-in `Canary` plugins (`internal/canary`): `icmp`
(loss/latency/jitter), `tcp` (connect latency) and `udp` (echo round-trip)
agent-to-server tests, `dns` (resolver/trace + DNSSEC), and `http` (availability +
timing breakdown + TLS capture), plus `browser` transaction tests that run a
scripted HTTP flow and emit per-step timings through the same result envelope.
They all share the result pipeline above; network probes also share one
latency-statistics core.

**Agent-to-agent** measurement runs between two registered agents but is
**brokered by the control plane** (`internal/a2a`) — the agents never need to
discover each other directly. The broker assigns roles, relays the responder's
listen endpoint to the initiator, and hands each agent its task when it polls
(`ReportEndpoint` and the polling API). All broker state is tenant-scoped: an
agent only ever receives its own tasks, and only a session's responder may report
an endpoint. A2A is deliberately not a locally scheduled `Canary` plugin: one
agent's timer cannot safely select and sequence both tenant-bound peers. Pair and
mesh sessions start through the audited A2A API/CLI, while `a2a.enabled` only
opts an agent into executing assigned roles. The rationale and alternatives are
recorded in the [A2A coordination ADR](../adr/a2a-broker-coordination.md).
The measurement itself is TWAMP-lite (a lightweight take on TWAMP,
the standard two-way active-measurement protocol; `internal/canary/a2a.go`):
four timestamps T1–T4 yield round-trip = (T4−T1)−(T3−T2), forward one-way = T2−T1,
and reverse one-way = T4−T3. The one-way figures assume the two hosts' clocks are
NTP-synced. Both agents' results flow through the same pipeline into the TSDB.

## DNS tests

The `dns` canary (`internal/canary/dns.go`) queries DNS over **UDP, TCP, DoT
(DNS-over-TLS), or DoH (DNS-over-HTTPS)** in two modes. In **resolver** mode it
sends one query and reports resolution time, answer count, response code, and an
answer summary. In **trace** mode it performs an **iterative delegation walk**
from the root hints (`dnstrace.go`) — starting at the root, following `NS`/glue
referrals down to the authoritative server, and recording the full delegation
chain (the same thing `dig +trace` does, but instrumented). DoT verifies the
resolver's certificate; DoH is RFC 8484 `application/dns-message` over HTTPS, with
outbound TLS validated and the response treated as untrusted input.

**DNSSEC validation (`dnssec.go`) verifies the zone's signature, not the AD bit.**
(**DNSSEC** signs DNS records so forgeries are detectable; the **AD bit** is
merely a resolver's own "I checked" flag — trusting it means trusting whoever
set it, which is exactly what a forger controls.)
`verifyRRSIG` is a pure check — given the answer RRset, its `RRSIG`s, and the zone
`DNSKEY`s it returns `secure` (a matching-keytag signature inside its validity
window that verifies), `insecure` (no RRSIG — the zone is unsigned), or `bogus`
(signatures present but none verify: tampered, expired, or wrong key). The network
wrapper fetches the signer zone's `DNSKEY` when it isn't already in the response;
chain-to-root anchoring is a later refinement. A bogus verdict fails the probe, so
forged answers are caught rather than trusted. The crypto lives entirely inside
`miekg/dns`, keeping the FIPS crypto-abstraction guard green (guardrail 3). The
pure validator is fixture-tested with locally signed RRsets (secure / expired /
tampered / no-key); in-process DNS servers cover the resolver, DoH, and DNSSEC
paths hermetically, with skip-safe live DoT + trace tests.

## HTTP server tests

The `http` canary (`internal/canary/http.go`) measures HTTP(S) availability and,
crucially, *where the time went*: a per-phase **response-time breakdown** captured
via Go's `net/http/httptrace` (`httptrace.go`) — callback hooks the HTTP client
fires as each connection phase begins and ends — DNS, TCP connect, TLS handshake,
time-to-first-byte, and total — plus status, content length, and throughput.
Availability is decided by an `expect_status` matcher (exact codes, `Nxx` classes
like `2xx`, or ranges). The resolved peer IP is recorded as
`network.peer.address`; that field is the **join key** that lets an HTTP result be
correlated to path/traceroute data for the same destination, without paying to
re-run a traceroute inside every HTTP probe.

On HTTPS the canary **captures the TLS handshake**: version, cipher, and the leaf
certificate's subject/issuer/validity/SANs, plus the chain shape and a
cert-expiry-days metric. This is captured now and analyzed later by the TLS-posture
plane (see [`tls-observability.md`](../tls-observability.md)). The subtle part:
to capture the certificate chain **even when it is invalid**, the canary sets
`InsecureSkipVerify` and then performs the standard chain + hostname verification
*itself* in `VerifyConnection` (honoring a `ca_file` trust anchor). So an expired
or untrusted cert still **fails the probe** — you are not silently trusting bad
certs — while its details are still attached for posture review. All crypto stays
in `crypto/tls` + `crypto/x509` (FIPS-swappable). Integration tests stand up a
local HTTPS server and walk the required cases — success, 5xx, slow/timeout, and
expired-cert (asserting the cert is captured despite the failure) — minting the
test CA and expired leaf with `internal/crypto`.

## Browser transaction tests

The `browser` canary (`internal/browsercanary`) adapts the transaction engine
(`internal/browser`) into the normal agent plugin interface. A test's `target`
becomes the default start URL; `params.script` can carry the full JSON script
when the operator wants multiple steps. The ordinary agent's Go-native
HTTPDriver follows the transaction with a cookie jar, records request waterfall
timings, emits `transaction.step.<n>.duration_ms`, and stores step metadata as
attributes without spawning Chromium.

The dedicated `probectl-browser-agent` image connects that same registry to the
Playwright `ExecDriver`. Agent config selects `browser.driver=http|browser`, and
the test's `browser_driver` parameter must match; mismatches fail instead of
changing test meaning. In rendered mode the tenant-bound Go process executes a
local worker and exchanges one JSON request/result over stdin/stdout. The worker
has no listener or Service, is killed with the run timeout, and adds DOM/paint
timings plus visual screenshots. Both drivers reject forbidden script hosts at
construction. HTTP enforces the resolved address in its dialer; Playwright
intercepts every navigation/redirect/subresource, resolves it through the same
deny-list, and fetches only via the checked address.

## Synthetic result views

The pipeline flattens results into TSDB series for trends, but each result's
*per-type detail* (a DNS response code/answers/DNSSEC verdict, an HTTP
DNS→connect→TLS→TTFB waterfall, an ICMP/TCP/UDP latency-and-loss family) lives in
its metrics and attributes. To show that detail without scanning history, a
latest-result read model (`internal/control.LatestResults`, fed by its own
consumer group on `probectl.network.results`) keeps the newest full result per
(tenant, type, target, agent) — tenant-partitioned, bounded, newest-wins — and
serves it at `GET /v1/results/latest` (requires the `test.read` permission, with a
`collector_running` honesty flag). The Targets & Tests screen renders that per
type: an HTTP waterfall, a DNS resolution breakdown, a shared latency/loss view
for ICMP/TCP/UDP, and a named-field fallback for future types — so **no test type
ever renders as raw JSON**. History stays in the TSDB; this is the latest-only
detail view.
