# Path discovery and visualization

> - **Kind:** Concept
> - **What it is:** How the [control plane](glossary.md#control-plane) discovers the hop-by-hop route to a [test](features/active-testing.md) target, stores each discovery as an immutable round, confirms route changes, and draws the result on the Path page.
> - **Why it exists:** Modern networks spread traffic over many equal-cost routes, so one traceroute gives a misleading picture. The path engine traces several fixed flows and merges them, so you can see every branch, where it loses packets, and when the route changes.
> - **Use it when:** You want to know what a path result means, where it was measured from, why a path change did or did not fire, or which route, command or permission reads it.
> - **Read before:** [Active testing](features/active-testing.md), for what a test is and how tests are scheduled.
> - **Read after:** [Topology graph](topology.md), where each discovery is folded into the dependency graph.

## Path discovery

A **traceroute** lists the routers between a source and a destination. It sends
probes with a small hop limit, called the **time to live** ([TTL](glossary.md#ttl)). A router that
drops a probe because its TTL ran out sends back an [ICMP](glossary.md#icmp) (Internet Control Message
Protocol) "Time Exceeded" message, and the sender learns that router's address. Raising the
TTL one step at a time reveals the route.

Three words recur below. A **round** is one stored discovery. A **vantage** is the
place a trace runs from. A **baseline** is the round that later rounds are
compared against, and a **candidate** is the first later round that differs from
it and waits for a second round to confirm it.

A plain traceroute breaks on networks that use [ECMP](glossary.md#ecmp)
(equal-cost multipath). An ECMP router hashes packet header fields to pick one
of several equal routes, and a traceroute changes those fields from probe to
probe. The probes then wander across routes and the answer is a smear.

`internal/path` is the path engine. The [API](glossary.md#api)'s ICMP mode uses the **Paris traceroute** technique:

1. Each trace holds one **flow identifier** constant for the whole trace, so a
   load-balancing router keeps the trace on one stable route.
2. The engine runs several traces, each with a different flow identifier, so
   each one can take a different branch.
3. It merges the traces into one multi-path `Path`.

Fixing the flow is choosing a motorway lane before setting off. Varying the
flow is then driving each lane once, instead of letting every probe drift
across lanes.

## How it works

### One trace

In ICMP mode the engine sends ICMP echo requests and forces the ICMP checksum
field to equal the flow identifier. Routers that hash on that field then see the
same value for every probe in the trace. The engine reaches the target value by
solving for a 2-byte payload word. The packet stays a valid echo request, so
routers and the destination accept it
([`paris.go`](../internal/path/paris.go), tested by
[`paris_test.go`](../internal/path/paris_test.go)). Flow identifiers are
distinct and non-zero ([`discover.go`](../internal/path/discover.go)).

A flow probes eight TTLs at a time, in rounds: each round sends one probe to
every TTL in the window. A router answers TTL-expired probes from one host only
about once a second after a short burst (Linux allows six, then one a second),
so a discovery sends its rounds at least a second apart across all its flows,
reading replies while it waits. Each router then sees one probe a second, and
the next discovery through the same routers still finds them answering. After
the last round a flow waits once for stragglers, so a three-flow discovery with
three probes per hop takes about ten seconds for a route of up to eight hops,
rather than one wait per unanswered probe
([`tracer.go`](../internal/path/tracer.go)). A reply counts only when it
answers one of this trace's probes to this target: an error must quote the
trace's own ICMP identifier, flow checksum and destination address, and an echo
reply must come from the target. Each trace gets its own identifier, so two
discoveries running at once never claim each other's replies. With a raw socket
a trace stops after eight unanswered TTLs in a row past the last hop that
answered (the **gap limit**), because beyond such a gap nothing further is
likely to answer. Without a raw socket only the destination can answer, so the
trace keeps going until it does or reaches the hop limit.

The engine also reads label stacks from [MPLS](glossary.md#mpls) (Multiprotocol Label
Switching) forwards packets by short labels inside a carrier network. A router
that supports RFC 4950 (the standard for carrying MPLS labels in ICMP replies) quotes the label stack in its Time Exceeded message, and
the engine copies each label, its traffic class, its bottom-of-stack bit and its
TTL into the hop ([`parse.go`](../internal/path/parse.go)).

The engine also has a [TCP](glossary.md#tcp-and-udp) (Transmission Control Protocol) mode. It detects the destination from the connect
result and learns intermediate hops from quoted Time Exceeded messages
([`tcp.go`](../internal/path/tcp.go)). The kernel selects one source port for
the first TTL and the tracer binds that port for the remaining TTLs in the
flow. A hop is attributed only when a TTL-expired ICMP message quotes an
initial IPv4/TCP fragment with the expected destination [IP](glossary.md#ip)
and both ports. On Linux, a failed socket TTL setting ends that probe before
connect; the tracer does not report a hop from a packet sent with the default
TTL.
ICMP does not authenticate the responding router, and a delayed quote for an
earlier TTL with the same flow tuple can still be misattributed. The control
plane never selects TCP mode, so the [API](glossary.md#api) (application programming interface) cannot produce a TCP trace.

### Merging traces

`mergeTraces` ([`merge.go`](../internal/path/merge.go)) combines the per-flow
traces:

- Each TTL becomes a **hop**. Each distinct responder at that TTL is a node, and
  two or more nodes at one TTL are ECMP branches.
- Each node carries probes sent and received, loss, and minimum, average and
  maximum round-trip time (RTT).
- Each node also carries **forwarding loss**: the share of its probes lost at
  or before it that is still lost at every later hop on the same flows. Loss
  that starts on the path reaches every hop after it, because those probes
  died first. A router that only limits how fast it answers for itself loses
  nothing downstream, so its response loss is not counted as forwarding loss.
  A hop with no later hop that answered keeps its own loss, since nothing can
  confirm or rule it out
  ([`TestMergeForwardingLoss`](../internal/path/window_test.go)).
- A **link** joins a node at one TTL to the node at the next TTL, and only when
  one flow saw both. A TTL where a flow got no answer (a `*`) creates no link
  across the gap. An honest gap stays a gap
  ([`TestMergeGapLeavesNoLink`](../internal/path/merge_test.go)).

### What the control plane asks for

The control plane builds every discovery with the same settings: ICMP mode,
three traces, three probes per hop paced a second apart, 30 hops at most, a
2-second wait per window of eight hops, and raw sockets preferred
([`pathDiscoveryConfig`](../internal/control/paths.go)). Agents trace with the
same settings. Three probes per hop on each of three traces give every hop
enough samples for its loss to mean something. A whole discovery has a
120-second budget. The engine itself accepts 1 to 16 traces and 1 to 64 hops
([`model.go`](../internal/path/model.go)), but the API exposes none of those
knobs. A test sets one thing about its probes: the test parameter `path_dscp`
(0 to 63, or a name such as `EF`, `AF41` or `CS3`; 0 by default) marks every
probe with that [DSCP](glossary.md#dscp), so the route shows whether the network keeps the marking
its traffic class gets. After the traces, one path-MTU probe follows when they
reached the target (see [Quotes and path MTU](#quotes-and-path-mtu)).

A complete per-hop trace needs a raw socket, which on Linux needs the
`CAP_NET_RAW` capability (see [Linux capability](glossary.md#linux-capability)).
The engine tries a raw socket first. Without the privilege it falls back to an
ICMP datagram socket. The fallback still finds the destination but not the
intermediate hops ([`tracer.go`](../internal/path/tracer.go)).

### Quotes and path MTU

A router that drops a probe for its TTL quotes the probe's IPv4 header in its
Time Exceeded reply, as the probe arrived there. On raw-socket traces the
engine keeps two fields of that quote per responder, each only while every
reply from that responder agrees ([`tracer.go`](../internal/path/tracer.go),
[`merge.go`](../internal/path/merge.go)):

| Field | What it shows |
| --- | --- |
| `quoted_tos` | The TOS byte the router received. Its top six bits are the DSCP; read against the path's `probe_dscp` (what the probes left with), a different DSCP means the network re-marked the probe before that router. ECN bits are ignored |
| `quoted_source` | The source address the router received. One that differs from what an earlier router received means the probe's source was translated in between |

Address translation shows up this way only when the NAT leaves the quote
translated. RFC 5508 asks a NAT to translate the quoted header back as the
error passes through it, and Linux NAT does, so a NAT that does so (most home
and office ones) cannot be seen in quotes at all; a stateless 1:1 NAT, and
some carrier equipment, can be. The quotes never claim there is no NAT.

The path-MTU probe sends ICMP echo requests with Don't Fragment set, starting
at 1500 bytes (or the vantage's own link MTU when that is smaller, recorded as
`link_mtu`) and stepping down to the next-hop MTU each router names in its
"fragmentation needed" reply, until the target answers
([`pmtu.go`](../internal/path/pmtu.go), [`pmtu_linux.go`](../internal/path/pmtu_linux.go)).
Each size is sent twice before a silence counts, since routers rate-limit
their ICMP errors. The result is the path's `mtu`: the largest size the
target answered (`bytes`, 0 when none did), and each router that refused a
larger probe with the MTU it named (`drops`; 0 when a router older than
RFC 1191 named none). It runs only after the traces reached the target, so a
target that answers small probes but no large one points to an MTU black hole
or a filter on large packets. It needs a raw socket on Linux; elsewhere, or
unprivileged, the path has no `mtu`. Another unreachable answer, such as a
firewall's "administratively prohibited", ends the probe without naming a
router as an MTU limit.

Agents report these fields in the path they send, and the control plane checks
them before storing the round: a quoted source must be an IPv4 address, the
probe DSCP at most 63, and the MTU result at most eight routers with MTUs an
IPv4 link can have ([`path_report.go`](../internal/agenttransport/path_report.go)).
The [ClickHouse](glossary.md#clickhouse) store keeps them in schema version 11, with `-1` for a value a
round did not carry, so rounds stored before it read back without them, not
as zero ([`clickhouse.go`](../internal/store/pathstore/clickhouse.go)). The
privileged CI lane proves all three on real Linux routers: one re-marks EF to
0 and translates the source statelessly, and the last link carries 1400 bytes
(`TestRunRawMultiHop` in [`tracer_integration_test.go`](../internal/path/tracer_integration_test.go)).

### Where traces run from

A path is traced from one of two places, and every path the API returns says
which in `vantage` ([`stampPathVantage`](../internal/control/paths.go)).

- **The control plane** (`vantage: control_plane`). `POST /v1/tests/{id}/path`
  traces from the control-plane host. The Path page reads "Traced from the
  control plane, not from an agent". That route can differ from the one a
  [sensor](glossary.md#sensor)'s probes take.
- **An agent** (`vantage: agent:<agent id>`). With `path.enabled: true` in its
  configuration, an agent traces the route from its own network to each of its
  tests' targets every `path.interval` (default five minutes) and reports each
  round over its [mTLS](glossary.md#mtls) connection ([`path_vantage.go`](../internal/agent/path_vantage.go)).
  The agent uses the same tracer and the test's own target guard: a private
  target needs the test's audited `allow_private_targets` exception. The
  control plane takes the [tenant](glossary.md#tenant) and agent from the agent's certificate, checks
  that the test belongs to that tenant and that the trace is toward that test's
  host, admits one round per agent and test every 30 seconds, and stores it
  apart from the control plane's history ([`path_report.go`](../internal/agenttransport/path_report.go)).
  An agent round has no trusted discovery clock, because the agent's clock never
  dates a stored round. Per-hop visibility needs `CAP_NET_RAW` on Linux (root on
  macOS); with `path.unprivileged: true` the agent sees only the destination.

Read an agent's rounds with `?vantage=agent:<agent id>` on `GET /v1/tests/{id}/path`
and `/path/history`, or `probectl test path <id> --query vantage=agent:<id>`.
`GET /v1/tests/{id}/path/vantages` (`probectl test path-vantages <id>`) lists the
control plane and every agent of your tenant that runs the test, with whether each
has a stored path yet (`has_path`) and when its newest one was traced
(`latest_at`); on the Path page this is **Traced from**, and the page opens on the
first vantage that has a path. Another tenant's agent is not found.
`GET /v1/tests/{id}/path/overlay` (`probectl test path-overlay <id>`) returns
each of those vantages' newest round in one response, so all of them can be
drawn on one graph; with `at` (an RFC 3339 time), each vantage contributes its
newest round at or before that time instead. A vantage with no round yet is
left out, and one overlay carries the control plane and at most 49 agents
(`truncated` says when it stopped short)
([`path_overlay.go`](../internal/control/path_overlay.go)). Agent rounds
feed [path changes](#path-changes-and-inferred-mpls). They do not yet feed the
[incident](glossary.md#incident) fault-domain verdict or
[routing context](glossary.md#routing-context), which read the control plane's
rounds.

### Agent-to-agent paths

An agent test (`type: agent`) measures between two of your own agents. Its
target is one agent and `params.source_agents` lists the agents that probe it,
up to 20. Each source agent pings the target agent and, with `path.enabled`,
traces the route to it. With `params.direction: both` (one source only) the
target agent also probes the source, so the route is traced in both
directions; between two sites it is often different each way. With
`params.measure: voice` the sources place a phone call in place of the pings, and
the target agent answers it ([Call another of your sensors](voice.md#call-another-of-your-sensors)).

The definition names agents, never addresses. When an agent registers, it
reports the address its peers should probe: `a2a.advertise_host` when set, else
the local address it reaches the control plane from
([`advertise.go`](../internal/agent/advertise.go)). The signed test set every
agent pulls carries the addresses of the agents its agent tests name, read in
the [tenant](glossary.md#tenant)'s own scope, so an agent resolves its peer
the way a hostname resolves in [DNS](glossary.md#dns) ([`source.go`](../internal/testsync/source.go)).
When a named agent's address changes, the tenant's test-set version moves and
the agents pull the new one. Only the agents a test names run it; the others
neither run nor refuse it. A probing agent refuses it as `peer_address_unknown`
while its peer has reported no address, and Targets & Tests shows that
refusal ([`testsync.go`](../internal/agent/testsync.go)).

The peer's address goes through the same target guard as any target: a private
address needs the test's audited `allow_private_targets` exception and the
probing agent's own `test_sync.allow_private_targets`. Agents that reach each
other over one private network, such as a site-to-site VPN, need both. In the
web form, choosing the agent gives the test its exception, when the person may
give one.

The control plane accepts an agent test's round only from the agents it names,
and only toward the address their peer advertises now. It keeps each round
under the test's target agent and the reporting agent's vantage, so history
carries on when an address changes
([`path_report.go`](../internal/agenttransport/path_report.go)). An agent test
has no control-plane vantage: `POST /v1/tests/{id}/path` refuses it,
`GET /v1/tests/{id}/path` reads its first probing agent by default, and its
vantages carry `direction` (`forward` from a source toward the target agent,
`reverse` back) with the agent each one traces toward
([`path_vantages.go`](../internal/control/path_vantages.go)).
`?direction=forward` or `?direction=reverse` on the overlay keeps one way, and
**Direction** on the Path page shows one way or both.

An agent test also runs on demand (`POST /v1/tests/{id}/runs`, or **Run a
test now**), but only on the agents it names: its sources, and its target when
it probes both ways. The selection must list only those agents; a site, a tag
or any other agent is refused ([`instant_test_runs.go`](../internal/control/instant_test_runs.go),
`agentTestSelection`). Each agent probes the peer address its last signed test
set advertised, exactly as on its schedule; an agent that has not yet applied
a test set knows no peer and refuses the run.

What this first version does not do:

- The probe is ICMP echo or a voice call, and the trace is ICMP as for every test.
  There is no other TCP or UDP agent test; brokered A2A sessions measure over UDP or TCP but do
  not trace the path ([Active testing](features/active-testing.md#network-tests-and-agent-to-agent)).
- Both directions need exactly one source agent.
- An agent older than this release refuses the type as `type_not_allowed`.

### Guards on the target

Because the control plane itself sends the probes, the handler applies the same
deny-by-default private-target guard as sensor probes. It resolves the target
once, checks the resolved address, and traces that checked address, so a [DNS](glossary.md#dns)
(Domain Name System) answer that changes later cannot slip a private address through. A refused
target returns [HTTP](glossary.md#http) 403 with code `private_target_denied`. A target that does not
resolve returns a validation error that names the host
([`paths.go`](../internal/control/paths.go)).

### Hop names

When a path is served, the control plane names its public responders. Who
holds each address (its [ASN](glossary.md#asn), network name, routed prefix
and any internet exchange) comes from the open-data sources the deployment
already configured for flows with the `PROBECTL_FLOW_ENRICH_*` keys: a local ASN
file or Team Cymru, PeeringDB and [RIR](glossary.md#rir) statistics
([Configuration](configuration.md)). Each name lists the datasets that
contributed. A location from those sources fills in only where the operator's
own `PROBECTL_HOP_GEO_FILE` table has none. With `PROBECTL_PATH_RDNS=true` the
control plane also asks the deployment's resolver for each public responder's
reverse-DNS name.

Only public addresses are named. Private, shared-space (`100.64.0.0/10`),
benchmarking and reserved addresses are a tenant's own and are never sent to an
outside source or a resolver. All lookups for one response share a two-second
budget; a hop whose lookup does not finish in time is served unnamed, and a
history of many rounds looks each address up once
([`path_identity.go`](../internal/control/path_identity.go)). Names are never
stored with a round.

### Measurement fidelity

Every new `Path` carries a versioned `measurement_fidelity` receipt
([`model.go`](../internal/path/model.go)). It records:

| Field | Values |
| --- | --- |
| `probe_transport` | `icmp`, `tcp`, `mixed` |
| `acquisition_mode` | `raw_icmp`, `icmp_datagram`, `tcp_connect_raw_icmp`, `tcp_connect`, `mixed` |
| `timing_source` | `application_monotonic` |
| `hop_visibility` | `full`, `destination_only`, `mixed` |
| `kernel_timestamping`, `hardware_timestamping` | `false` today |

RTTs come from Go's application monotonic clock, so both timestamping flags are
`false`. They are evidence, not goals: they change only when an implementation
obtains and tests those timestamps. Rounds stored before the receipt existed
omit it, and the page shows "Unknown · legacy snapshot" instead of guessing from
`mode` ([`TestMergeLegacyTraceLeavesFidelityUnknown`](../internal/path/merge_test.go)).
The tracer builds the receipt from its own socket choice and transport, in `tracer.go` and `tcp.go`. No external service, packet-capture process or hardware database participates.

A new [ClickHouse](glossary.md#clickhouse) round keeps the original `trace_count` (the number of flow traces, not packets sent) and `max_hops` (the configured hop limit), and the latest and history responses return them ([`clickhouse.go`](../internal/store/pathstore/clickhouse.go)). A round stored before those columns existed reads `trace_count: 0`, which means unknown, and its `max_hops` falls back to the highest hop observed. Rediscover the path to record exact values; a packet total cannot rebuild them, because a trace can send several probes. The Path page labels such a round "Flow count unknown" and tells you to discover the path again ([`PathPage.tsx`](../web/src/routes/PathPage.tsx)).

## Routing context

A [routing context](glossary.md#routing-context) is one site and one
[VRF](glossary.md#vrf) inside a [tenant](glossary.md#tenant). A hop address alone
cannot say which context it belongs to, because two contexts can hold the same
address. The path engine runs on the control plane, so a test cannot learn its
context from an agent. The migration comment says a test must therefore get its
routing context from an operator-owned binding, never from an API request or a
hop address ([`0136_entity_registry.sql`](../migrations/0136_entity_registry.sql)).

You bind a test with `PUT /v1/tests/{id}/entity-context` and a body of
`{"context_id": "..."}`. The CLI form is `probectl entities path-context-assign
<test-id> --body '{"context_id":"..."}'`. The call needs the `agent.write`
permission on that context and writes an audit entry. A destination can belong to
one context per tenant, so a second test with the same destination must use the
same context; otherwise the call returns HTTP 409
([`entityapi_admin.go`](../internal/control/entityapi_admin.go),
[`0200_path_target_context_membership.sql`](../migrations/0200_path_target_context_membership.sql)).

`GET /v1/tests/{id}/path/entities` joins the latest stored path to the identity
evidence for that context. Without a binding it returns `status: unbound`
([`pathentities.go`](../internal/control/pathentities.go)). The entity registry
page owns the model: see [Entity registry](entity-registry.md).

## Storage

Path data is high-cardinality time series. `internal/store/pathstore` holds it
in memory unless you select [ClickHouse](glossary.md#clickhouse) with
`PROBECTL_PATHSTORE_MODE` (`memory` or `clickhouse`; see
[Configuration](configuration.md)). The `clickhouse` adapter reads
and writes hop and link rows over ClickHouse's HTTP interface, with no native
driver. Tables partition by `(tenant_id, day)` and order with `tenant_id` first
([`clickhouse.go`](../internal/store/pathstore/clickhouse.go)). Retention is
`PROBECTL_PATH_RETENTION_DAYS`, documented in [Configuration](configuration.md).

Each discovery is one immutable round with a random, opaque `round_id`. The
operator-supplied hop location table is `PROBECTL_HOP_GEO_FILE`; see
[Configuration](configuration.md).

## Path changes and inferred MPLS

Probectl compares rounds to find route changes. A change needs confirmation, so
one odd round does not raise an alarm.

1. **Baseline.** A completed discovery that reached the destination with full hop
   visibility can become the baseline for its test and control-plane vantage.
   Two rounds are comparable only when they have the same destination [IP](glossary.md#ip), vantage,
   trace count and fidelity receipt
   ([`changes.go`](../internal/path/changes.go)). Each control-plane replica keeps
   its own baseline and candidate: the lineage key is a digest of the tenant, the
   vantage and that replica's hostname, with at most 16 lineages per test. The
   lineage resets when the test is edited or the vantage changes
   ([`path_changes.go`](../internal/control/path_changes.go)).
2. **Candidate.** A hop position counts as replaced only when the next round's
   responders do not overlap the baseline's. A responder already in the baseline
   is ordinary ECMP variation. A TTL with no responders is inconclusive.
3. **Confirmation.** A second round must agree with the candidate. When
   `PROBECTL_FLOW_ENRICH_ASN_FILE` is set (see [Configuration](configuration.md)),
   the comparison also uses its local prefix origins for hop positions where every
   responder has a known origin.
4. **Latency.** On an adjacency with one observed responder on each side, both
   later RTT-difference envelopes must move the same way by at least the floor and
   by at least 50% of the baseline envelope's magnitude. The floor is the test
   parameter `path_change_min_latency_ms`, an integer from 1 to 60000; its default
   is in [Configuration](configuration.md). The test parameter `path_change_alerts`
   takes `true` or `false`
   ([`spec.go`](../internal/testspec/spec.go)). These are differences between two
   round-trip measurements from the vantage, and the return paths can differ.

5. **Marking and size.** The same two-round confirmation covers what the
   routers' quotes and the path-MTU probe measured (see
   [Quotes and path MTU](#quotes-and-path-mtu)): the DSCP the route's routers
   receive (the probes' own marking, or the first re-marked value) and the path
   MTU (0 when no large probe got through). Both later rounds must agree with
   each other and differ from the baseline; a round without quotes, or without a
   path-MTU probe, confirms nothing about them
   ([`signals.go`](../internal/path/signals.go)).
6. **Routing loops.** A loop is confirmed on its own: the first round whose route
   comes back to an address (by the rule the graph uses, under **Routing loops**
   in [Path visualization](#path-visualization)) is a candidate, and the next
   round through a shared looping address confirms it, once. These rounds often
   stop short of the target, so any full-visibility round takes part; a round
   that no longer loops clears the watch.

One confirmation updates the baseline and, in one tenant database transaction,
writes the change-timeline event, the [incident](glossary.md#incident) and an
`path.change.confirmed` audit entry
([`path_changes.go`](../internal/control/path_changes.go)). One event names
everything a round confirmed, in words ("Probes sent as EF (46) now reach hop 2
as CS0 (0). Path MTU dropped from 1500 to 1400 bytes."), with its kind `route`
for a changed route or a loop and `config` for marking or size alone
([`path_change_events.go`](../internal/control/path_change_events.go)). It says
which host the path leads to, which agent traced it, which hops are new and how
long the whole way takes now and took before, and it is dated by the first of the
two rounds. Its incident is about that host. So a slow test of the same host and
the new route that slows it down are one incident, whichever shows first. Only a
change for the worse opens an incident: a re-marked or lost marking, a lower
path MTU, a route change or a loop. The marking kept again or a higher MTU goes
on the timeline and in the audit entry (`degraded: false`) without one. Setting the test
parameter `path_change_alerts` to `false` keeps the timeline event and the audit
entry but opens no incident. The event records the three discovery IDs.

**Rounds that agents report** go through the same rules, so a branch agent's
DSCP, MTU, loop and route changes open incidents too. Each agent is its own
lineage, keyed by the tenant and the agent, so its rounds build one history
whichever replica receives them. The control plane dates each report on
receipt and never by the agent's clock, and it compares an agent's rounds in
the order it received them. The tenant and the agent come from the agent's
certificate, the test must belong to that tenant, and the audit entry names the
agent (`agent:<id>`) as the actor ([`path_changes.go`](../internal/control/path_changes.go)
`ObserveAgentPathRound`). A test runs two of a tenant's agents over the same
test: the one whose route re-marks EF and loses MTU confirms the change and
opens an incident, the steady one records nothing, and a round claiming another
tenant for the test changes nothing
([`path_agent_changes_integration_test.go`](../internal/control/path_agent_changes_integration_test.go)). You can
read each one with `round_id` on the test's path history, including through the
native [MCP](glossary.md#mcp) `path_history` tool
([`path_health.go`](../internal/ai/mcp/path_health.go)). Notification connectors
receive the incident after the transaction commits.

**Inferred MPLS.** Some MPLS routers hide their labels but copy the packet's TTL
back in a way that shows the tunnel. The engine labels a link **Inferred MPLS**
only when all of these hold ([`mpls_inference.go`](../internal/path/mpls_inference.go)):

- the round used `raw_icmp` and has full hop visibility;
- exactly one responder answered at each of the two adjacent TTLs, and they
  differ;
- each answered at least once and quoted an IPv4 TTL greater than one and no
  greater than its own hop TTL;
- neither node carries an observed RFC 4950 label (nodes with labels are
  excluded, which keeps inference separate from observed labels);
- the second quoted TTL is exactly one more than the first.

The hypothesis reports the two measured values. It names no hidden router, label
value or tunnel length. The method follows the paper "Let There Be Light:
Revealing Hidden MPLS Tunnels with TNT" (TNT is the paper's tunnel-discovery
tool), as the code cites it.

## Routes and commands

| Route | CLI | Permission | Does |
| --- | --- | --- | --- |
| `GET /v1/tests/{id}/path` | `probectl test path <id>` | `test.read` | Returns the latest stored path. Returns 404 until a discovery has run. |
| `POST /v1/tests/{id}/path` | `probectl test path <id> --body '{}'` | `test.write` | Runs a discovery from the control plane, stores it and returns it. The handler ignores the body. Refuses an agent test, which only its agents trace. |
| `GET /v1/tests/{id}/path/history` | `probectl test path-history <id>` | `test.read` | Returns immutable rounds, newest first. |
| `GET /v1/tests/{id}/path/vantages` | `probectl test path-vantages <id>` | `test.read` | Lists where the test's path can be read from, and which of them have a path. |
| `GET /v1/tests/{id}/path/overlay` | `probectl test path-overlay <id>` | `test.read` | Returns every vantage's newest round (or its newest at or before `at`) at once; `direction` keeps one way of an agent test. |
| `GET /v1/tests/{id}/path/entities` | `probectl entities path-resolve <id>` | `test.read`, plus `entities.read` and each returned source's read permission | Joins the latest path to identity evidence. |
| `PUT /v1/tests/{id}/entity-context` | `probectl entities path-context-assign <id>` | `agent.write` | Binds a test to a routing context. |

Sources: [`v1.go`](../internal/control/v1.go) and
[`surfaces.go`](../internal/cli/surfaces.go). The permission names are the
`permTestRead`, `permTestWrite` and `permAgentWrite` constants in `v1.go`
(`entities.read` is `ai.PermEntitiesRead`). The entities route registers `test.read`; the handler then also requires `entities.read` globally and on the context ([`pathentities.go`](../internal/control/pathentities.go)), and the OpenAPI document lists the additional permissions.

History accepts `from` and `to` (RFC 3339 timestamps), `limit` and up to two
`round_id` values; `from` and `to` are ignored when `round_id` is supplied. `limit` is 1 to 100 and defaults to 50. A malformed ID or a
third ID returns a validation error
([`parsePathHistoryQuery`](../internal/control/paths.go)). Every history query
constrains `tenant_id` and the tenant-owned test target in the store before it
applies a round ID, so a round ID is a coat-check number, not a building key: the
session must already be inside the right tenant and test. Each route resolves the
test inside the caller's tenant first.

Running a discovery needs a control plane that can reach the target, so these
commands fail without one. With no control plane listening, the CLI reports:

```text
$ probectl test path 11111111-1111-1111-1111-111111111111
error: request failed: Get "https://localhost:8443/v1/tests/11111111-1111-1111-1111-111111111111/path": dial tcp [::1]:8443: connect: connection refused
$ probectl test path
test path: missing <id>
```

Those two lines come from running the CLI at this commit. A successful response
is the `Path` document in the OpenAPI schema
([`openapi.json`](../internal/control/openapi.json)); this page shows no sample
of it because no fixture in the repository holds one.

## Path visualization

The Path page's **Topology** view draws every vantage's route to the test's
target on one graph: the control plane and each agent that runs the test on
the left, the target on the right, and every hop they share drawn once
([`PathOverlayView.tsx`](../web/src/viz/PathOverlayView.tsx),
[`pathOverlay.ts`](../web/src/viz/pathOverlay.ts)). It reads
`GET /v1/tests/{id}/path/overlay`, and falls back to the page's own path when
the overlay has nothing to draw.

- **Layout.** Each hop sits in the column of the longest route that reaches
  it, the target always last, and a few sweeps reduce crossings
  ([`pathOverlayLayout.ts`](../web/src/viz/pathOverlayLayout.ts)). Columns are
  sized to fit the width; zooming widens the spacing instead of scaling the
  text, so labels stay readable. Equal-cost branches fan out and rejoin.
- **Silent hops.** Hops that never answered are a dotted link marked with how
  many there were, or `?` when that is unknown; a route that stopped before the
  target ends in a dotted link marked `✕`. The route stays one line instead of
  breaking at the first silent router.
- **Networks.** Each public hop is coloured by the network that holds it (four
  colours, in the order networks appear along the route, then "Other"), and a
  run of hops in one network sits inside a labelled band. **Group by network**
  collapses each network's stretch into one node with its hop count; **Show
  each hop** opens it again. The colours avoid the status hues and are
  validated for colour-vision separation in both themes, and every coloured
  network is also named, so colour never carries meaning alone.
- **Loss and delay.** A hop whose forwarding loss meets the **Loss ≥** threshold
  (default 5%) gets a red ring and a `!`; a router that only rate-limits its own
  replies does not. A link that adds at least the **Delay ≥** threshold
  (default 30 ms) turns amber with its `+ms`. The delay a link adds comes from the
  vantage that reaches its far end fastest: that vantage's response at the far
  end minus its response at the near end. **Delay** picks minimum (default),
  average or maximum responses. Thicker links are shared by more vantages.
- **Your devices.** When the test is bound to a routing context and a responder
  resolves to one of the tenant's own registered devices (`entities.read`), the
  graph draws that hop as a square instead of a circle and names it by its
  registry name. With `metrics.read` the page also reads the interface's polled
  counters over the page's time range: rising errors, or utilisation at 90% or
  more, put an amber ring around it and a line under **Where it breaks**, and
  its details list the device, interface, health and each direction's
  utilisation as the device reported it, never rounded
  ([`ownedInterfaces.ts`](../web/src/viz/ownedInterfaces.ts)). The join covers
  the control plane's latest path, so an agent test, which has no control-plane
  path, shows no devices.
- **Details.** Hovering or focusing a hop shows its address, hostname, network,
  prefix, where its block is registered (or its location, when one is known),
  response, probes answered and forwarding loss. Selecting it (click, or
  Enter on the keyboard) keeps those details under the graph with what each
  vantage measured there, dims every route that does not pass through it, and
  selects the same responder in the hop table and the page link. **Highlight**
  dims everything that does not match an address, network, AS number, prefix or
  city. With nothing selected, **Where it breaks** names the hop where loss
  starts, the biggest delay step, and any vantage whose trace stopped short.
- **Location check.** Where a geo source places two hops on one vantage's
  route, a later hop that answered faster than light in fibre could travel
  there from the earlier hop and back (about 1 ms per 100 km) cannot be where
  it is placed: the probe that reached it passed the earlier hop first,
  whatever that router's own reply time. **Where it breaks** names the two
  hops, the distance and the shortest possible round trip, and the hop's
  details say so; one of the two locations is wrong, and an anycast address
  often is. Distances under 300 km are left alone, as within a trace's noise
  ([`geoLatency.ts`](../web/src/viz/geoLatency.ts)).
- **Text.** **Text** shows each vantage's route as traceroute-style lines, one per
  TTL, silent ones as `*`.
- **Grouped vantages.** **Vantages** draws each vantage on its own (the
  default), or one source per network or country the vantages' routes first
  reach ("2 vantages starting in AS64501 EDGE-ISP-EXAMPLE"), so a test that
  many agents run stays readable; a vantage alone in its place keeps its own
  node, and the group's details list its vantages.
- **Collapse.** **Collapse first** and **Collapse last** fold the hops within
  that many hops of each vantage, or of where each route ends, into one node
  per run ("3 hops collapsed at the start of the route"). A hop two vantages
  share folds only when it is that close for both; the target and a selected
  responder always stay. **Show each hop** in its details, or a double-click,
  opens it again.
- **MPLS.** A hop that answered with an MPLS label stack carries an `M`; its
  labels are in the hover card and the details. A link the engine inferred
  hidden MPLS routers inside (its far end quoted a TTL one higher than its near
  end; see [Path changes and inferred MPLS](#path-changes-and-inferred-mpls)) carries a dashed `MPLS` label and a
  line under **Where it breaks**.
- **DSCP, NAT and MTU.** Where the quotes show a vantage's probes re-marked
  or their source translated, the link into the first router that received
  the change carries `DSCP` or `NAT`, the router's name says what changed, and
  **Where it breaks** says from what to what ("left as EF (46); 10.250.0.1
  still received EF (46), and 10.250.1.2 received CS0 (0)"). A router that refused a larger probe puts
  `MTU 1400` on its next link, and the path MTU is named when it is below
  1500 bytes, or when no large probe got through. A hop's details show the
  DSCP and source it received ([`pathQuotes.ts`](../web/src/viz/pathQuotes.ts)).
- **Routing loops.** An address a vantage's route reaches twice, with another
  hop between them and the observed links leading from the first to the later
  one, is a routing loop. The link returning to it curves below the route in
  red with `loop`, the hop's name and details say which hops it repeats at, and
  **Where it breaks** lists each. Unequal-length equal-cost branches can put one
  router at two distances, but their links do not join that way, so they are
  not counted; a router answering at two adjacent hops is not a loop either
  ([`pathOverlay.ts`](../web/src/viz/pathOverlay.ts)).
- **Time.** Above the graph, one tick per discovery round of the page's
  vantage, oldest on the left, coloured by what happened at the target (reached,
  stopped short, or lossy at the target) and named in words for the selected
  round. **Previous**, **Next** and **Latest** step through them, and every
  vantage on the graph shows its newest round at or before the selected time
  ([`PathTimeStrip.tsx`](../web/src/viz/PathTimeStrip.tsx)). A round whose
  route changed from the round before carries a dot, and its words say how:
  the networks it crosses changed, its hop count changed, or other routers
  answered at the same hops. Hops are compared only where both rounds got an
  answer, so a router that rate-limited its replies in one round is not a
  change ([`routeChanges.ts`](../web/src/viz/routeChanges.ts)).
- **Latency profile.** The **Latency profile** view plots each hop's average
  response on a plot of its own width, so a long route stays readable, and
  colours each hop by forwarding loss. The **Loss by hop** chart beside it shows
  forwarding loss too (on older rounds, the share of probes a hop did not
  answer), so a router that only rate-limits its replies is not drawn as loss.
- One line above the graph names the worst hop: the one with the most loss that
  carries on toward the target, then the one whose minimum response rose most
  over the hop before it. That is where the path got slow, not merely the
  slowest hop. The line offers **Inspect worst hop** and **Open in Topology**.
  When the target is reached, no hop loses packets and none adds 30 ms or more,
  the line says that nothing stands out, and names no hop. When another agent
  reaches the same target at least 10 ms and a fifth faster, it says that there is
  no fault but one way is longer: by how much, and which link on it takes the most
  ([`comparePlaces.ts`](../web/src/viz/comparePlaces.ts)).
  Below the graph, cards show the selected path, the tenant and time scope, and
  how precisely it was measured. Looking at a path never changes the network:
  this surface is observe-only.
- Dense paths use two layers. The graph draws at most 120 representative
  responders per vantage and at most six branches per hop, keeps any responder
  the reader selected, and a note states the represented and total counts
  ([`layout.ts`](../web/src/viz/layout.ts)). The hop table keeps every exact
  responder, searches before applying its 200-row display bound, and says when
  it truncates ([`Table.tsx`](../web/src/components/Table.tsx)). **Download
  CSV** saves the rows it shows, numbers as the API served them, never rounded;
  text a spreadsheet would run as a formula (a registry name that starts with
  `=`, say) is written as text ([`pathCsv.ts`](../web/src/viz/pathCsv.ts)).
- On the fidelity card, a badge is green for full hop visibility, a warning for
  destination-only or mixed, and neutral for a legacy round that says it is
  unknown ([`PathPage.tsx`](../web/src/routes/PathPage.tsx)).
- Animation respects `prefers-reduced-motion`.

The same page owns history. Its time range bounds the history, incident and
change reads. A range control moves between rounds, and the Topology view
follows the selected round: each vantage shows its newest round at or before
that time, and a side-by-side table
labels each responder as common, changed or unique to one round. A responder has
changed when its loss or its labels did, or its delay by at least 5 ms and a quarter
([`PathHistoryPanel.tsx`](../web/src/viz/PathHistoryPanel.tsx)). The selected
test, up to two round IDs and the time range serialize into the page link through
the shared pivot context. The rest of the view rides in the page's own
parameters, each left out while it has its default value
([`pathViewLink.ts`](../web/src/routes/pathViewLink.ts)):

| Parameter | What it keeps |
| --- | --- |
| `path_vantage` | The vantage the page reads its rounds from (`control_plane` or `agent:<agent id>`). |
| `path_panel` | `profile` or `geo` instead of the Topology view. |
| `path_show` | The one vantage, or direction, the graph draws. |
| `path_metric` | `avg` or `max` delay instead of the minimum. |
| `path_loss`, `path_delay` | The **Loss ≥** (percent) and **Delay ≥** (milliseconds) thresholds. |
| `path_highlight` | The **Highlight** text. |
| `path_group`, `path_open` | **Group by network**, and each network opened again with **Show each hop**. |
| `path_zoom` | The zoom step; absent means fitted to the width. |
| `path_near`, `path_far` | Hops collapsed after each vantage and before the target. |
| `path_vgroup` | `network` or `country`: vantages grouped by where their routes start. |
| `path_text` | The traceroute text instead of the graph. |
| `path_at` | Every vantage shows its newest round at or before this time. |

**Copy link** beside the graph's controls and **Copy stable path link** in the
history copy the same link. With no round chosen, it pins `path_at` to the
newest round on the graph, so a link opened later shows the same rounds, not
newer ones. A link carries no tenant selector, and the history endpoint
authorizes it again on replay. A vantage the tenant's own list does not have,
or an option that does not parse, falls back to the default and leaves the
link.

**Download snapshot**, beside **Copy link**, is for people with no sign-in, such
as a provider's support desk: it saves what the graph shows as one read-only
HTML file to attach to a ticket. The file holds the graph, **Where it breaks**,
the legend, each vantage's hops as a table and the traceroute text, with times
in UTC. **Hide private addresses and internal names**, on by default, turns
every private, carrier-NAT and local address into private-1, private-2 and so
on (one placeholder per address, wherever it appears), drops those hops'
reverse-DNS names, calls agents Vantage 1, Vantage 2, and leaves out the test's
name and the tenant's own devices; public hops, their networks and every
measurement stay ([`pathRedact.ts`](../web/src/viz/pathRedact.ts)). The
browser draws the file with the same components as the page and saves it:
nothing is uploaded, stored or shared by a link, so no tenant data is ever
served without a sign-in. The file carries its own styles in the light theme,
runs no script and fetches nothing (its Content-Security-Policy allows only its
inline styles), so it opens offline and prints to PDF
([`pathSnapshotFile.ts`](../web/src/viz/pathSnapshotFile.ts)). The topology
rendering of the same discovery is covered in [Topology graph](topology.md). Each stored trace also feeds
that graph under the name of the control plane or the agent that took it, with no second pass
([`paths.go`](../internal/control/paths.go)).

## Failure modes

| You see | Cause | Fix |
| --- | --- | --- |
| `GET .../path` returns 404 | No discovery has run for the test's target. | Run `POST .../path`. |
| 403 `private_target_denied` | The target is private or link-local and the test does not allow private targets. | Use a public target, or have an administrator allow private targets on the test. |
| 422 "does not resolve from the control plane" | The control plane's resolver cannot resolve the target. | Fix the name, or test from where the name resolves. |
| Path stops at the destination, no hops | The control plane lacks `CAP_NET_RAW`, so it used the datagram fallback. `hop_visibility` is `destination_only`. | Grant the capability to the control-plane process. |
| No path change fires | Rounds were destination-only, differed in vantage or trace count, or the only new responders were already in the baseline. | Check `measurement_fidelity` on both rounds. |
| Hops differ from your agent's route | The trace ran from the control plane. | See [Where traces run from](#where-traces-run-from). |
