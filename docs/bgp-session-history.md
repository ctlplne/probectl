# BMP session history

> - **Kind:** Reference
> - **What it is:** The reference for the read view of one router's [BMP](glossary.md#bmp) ([BGP](glossary.md#bgp) Monitoring Protocol) sessions: peer up and down transitions, the router connection's lifecycle, counts of observed route updates and the routing-table size gauges the router reports, plus the session-loss and flap findings probectl derives from them.
> - **Why it exists:** A route change often starts with a [BGP](glossary.md#bgp) neighbor that went down. The history shows, with the original evidence, which neighbor changed state, when probectl saw it, and whether the router was still reporting. It also separates a real session loss from a gap in what probectl could see.
> - **Use it when:** A router neighbor flapped or a table size looks wrong, you need the route, parameter or permission behind this view, or you want to tune the loss and flap findings.
> - **Read before:** [BGP and routing monitoring](bgp.md), for the BMP listener and how probectl authenticates a router, and [BGP routing bindings](bgp-routing-bindings.md), for the source assignment this view requires.
> - **Read after:** [AS-path history](bgp-as-path-history.md), for the path changes that follow a session change, and [Configuration](configuration.md#control-plane-probectl-control), for the three signal settings.

## What the history holds

The BMP listener receives one stream per router. For one assigned router source
it hands the [control plane](glossary.md#control-plane) evidence in six kinds. Each retained point has a
`kind` ([`migrations/0245_bmp_session_evidence.sql:21`](../migrations/0245_bmp_session_evidence.sql)):

| `kind` | What it records |
| --- | --- |
| `neighbor` | A peer transition. `state` is `up`, `down` or `monitoring_withdrawn`, with the BMP down reason, the BGP state-machine event and any notification code |
| `statistics` | A statistics report from the router: counters and routing-table size gauges, for one peer |
| `update_churn` | The number of route updates observed for one peer and view in a window shorter than 30 seconds, with the first and last observation times |
| `initiation`, `termination` | The start and end of the router's BMP connection, and the termination reason code |
| `transport_closed` | The connection closed without a termination message |

([`physical_peer_session.go:30-92`](../internal/bgp/physical_peer_session.go),
[`bmp_connection_event.go:29-33`](../internal/bgp/bmp_connection_event.go),
[`bmp_session_evidence.go:75-100`](../internal/bgp/bmp_session_evidence.go).)

The view covers only global physical peers: BMP peer type 0 with a nonzero [ASN](glossary.md#asn) (autonomous system number)
and an address that is valid and not multicast or unspecified ([`physical_peer_down.go:26-28`](../internal/bgp/physical_peer_down.go)).
The selected-route views (Loc-RIB) keep their own path, described in
[BGP routing bindings](bgp-routing-bindings.md). The projection keeps no
router-written description or free text. A neighbor transition omits the opaque
OPEN and NOTIFICATION payloads, and a connection event holds only a terminated
flag and a reason code (`physical_peer_session.go:80-81`,
`bmp_connection_event.go:29-33`).

### Ordering and numbers

Each point has the listener's observation clock (`observed_at`). A peer record
can also carry the router's own clock (`original_clock`). Two points can share
a clock, so each also has a connection UUID and an exact sequence number that
fix the order. Counters are 64-bit unsigned integers, which a browser cannot
hold exactly, so the [API](glossary.md#api) (application programming interface) sends them as decimal strings
([`bmp_session_evidence_read.go:43-59`](../internal/store/bmp_session_evidence_read.go),
[`bmp_statistic_range.go:13-14`](../internal/bgp/bmp_statistic_range.go)).
Gauges for the whole router and gauges for one address family (AFI, address
family identifier, and SAFI, subsequent address family identifier) are
separate samples.

### What probectl lets you read

A point is readable only while all of these still hold. The query joins each
point to the current source assignment, and then checks the original
credential again for every returned point
([`bmp_session_evidence_read.go:128-193`](../internal/store/bmp_session_evidence_read.go)):

- the router, collector and source reference are still assigned to the routing
  context (`entity_source_contexts`, not expired);
- the point was observed after that assignment, and under the same routing
  epoch. A reassignment therefore fences the old source;
- the credential that sent the point has not been revoked.

Revoking a router's credential removes read access to its history. The test
that revokes a credential and expects 404 is cited under
[Tenant isolation](#tenant-isolation).

## Read the history

### From the console

Open **Planes**, then **BGP**, then **BMP session history**. Supply the console fields **Router ID**, **Routing context ID** (a [routing context](glossary.md#routing-context)), **Listener agent ID** and **Router source reference** from
the existing source assignment. A neighbor address narrows the list to that
peer and still shows the connection's lifecycle
([`BMPSessionHistory.tsx`](../web/src/routes/BMPSessionHistory.tsx)).

### Over the API

The route is `GET /v1/bgp/sessions/{router_id}`, in the `preview` lifecycle
stage, with the `events.read` permission
([`v1.go:129`](../internal/control/v1.go),
[`openapi.json:12534`](../internal/control/openapi.json)):

```sh
probectl bgp session-history "$ROUTER_ID" \
  --query "context_id=$CONTEXT_ID" \
  --query "collector_agent_id=$LISTENER_AGENT_ID" \
  --query "source_ref=$ROUTER_SOURCE_REF" \
  --query "peer=192.0.2.1" \
  --query "statistic=18" \
  --query "expected_min=0" \
  --query "expected_max=50000"
```

In this repository, statistic type 18 maps to an 8-byte gauge in the pre-policy Adj-RIB-In (the routes received from a neighbor before policy), so the example sets no `afi` or `safi`
([`bmp_statistics.go:170-171`](../internal/bgp/bmp_statistics.go)). See the [IANA BMP parameters](https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml) for the other statistic type numbers and the peer-down reason meanings. This page
shows no output, because a real result needs a router. The fixtures that
record real results are in
[`bmp_session_history_integration_test.go`](../internal/control/bmp_session_history_integration_test.go).

| Parameter | Rule |
| --- | --- |
| `router_id` (path) | The router's device ID, a UUID |
| `context_id` | Required UUID of the routing context |
| `collector_agent_id`, `source_ref` | Required. 1 to 1024 characters, no leading or trailing space |
| `from`, `to` | RFC 3339. Default: the previous 24 hours up to now. `to` must be after `from` |
| `peer` | One neighbor address in canonical form: not multicast or unspecified, no zone. Points with no peer, such as connection events, are kept |
| `limit` | Default 100, at least 1. There is no fixed maximum: a page too large for the [tenant](glossary.md#tenant)'s query budget returns 429 |
| `cursor` | The previous `next_cursor`, up to 4096 characters. Repeat the four source identifiers unchanged, or the control plane returns 422. `limit` is allowed. Do not send `from`, `to`, `peer` or the range parameters |
| `statistic`, `afi`, `safi`, `expected_min`, `expected_max` | The gauge range check, below |

([`bmp_session_history.go:62-125`](../internal/control/bmp_session_history.go),
[`bmp_session_evidence_read.go:63-126`](../internal/store/bmp_session_evidence_read.go).)
The response is newest first. It holds `source`, `items`, `coverage`
(`retained_points` or `no_retained_points`), `effective_limit`, an
`expected_range` echo and `next_cursor`. The cursor carries the original
window, source and range, so a continuation cannot widen them: the control
plane returns 422 if you send `from`, `to`, `peer` or any range parameter with
a cursor (`bmp_session_history.go:88-97`). The cursor position is the clock,
connection and sequence of the last point.

The Go and TypeScript SDKs expose the same typed query ([`sdk.gen.go`](../pkg/sdk/sdk.gen.go), [`sdk.gen.ts`](../web/src/api/sdk.gen.ts)).

Other errors: 404 when the source is not currently assigned, or its credential
was revoked; 403 when a permission is missing or multi-factor authentication
is required; 429 when the page exceeds the query budget
([`bmp_session_history.go:148-277`](../internal/control/bmp_session_history.go)).

### Permissions

| What | Permission |
| --- | --- |
| The route | `events.read` and `entities.read`, checked against the router's context, source and, for each point, the peer address |
| The native [MCP](glossary.md#mcp) tool | Those two, plus `ai.query` |

([`bmp_session_history.go:175-247`](../internal/control/bmp_session_history.go).)
The check uses the current user in the same snapshot as the read.

### From an assistant

The native [MCP](glossary.md#mcp) (Model Context Protocol) tool `bgp_session_history` needs `events.read`,
`entities.read` and `ai.query`
([`bmp_session_history.go:42`](../internal/ai/mcp/bmp_session_history.go)).
Its arguments are `router_id`, `context_id`, `collector_agent_id`, `source_ref` and the
same filters as above; all four identifiers are required
([`ai/mcp/bmp_session_history.go:17-20`](../internal/ai/mcp/bmp_session_history.go)). It reads the page a
second time before it returns, and refuses with 409 if the page changed
([`mcp_bmp_session_history.go:66-107`](../internal/control/mcp_bmp_session_history.go)).
The native result drops the peer address from each record and sends counters
as exact decimal strings (`mcp_bmp_session_history.go:112-191`). It also omits the source strings (`mcp_bmp_session_history.go:169-171`). The MCP
server also redacts the result with the tenant's egress redaction policy
([`server.go:522`](../internal/ai/mcp/server.go)). Repeat your original scope
and filters when you continue with its cursor. The native cursor holds the
window and position, is capped at 1024 characters (`mcp_bmp_session_history.go:54`), and the tool returns an error if you also send `from` or
`to` (`mcp_bmp_session_history.go:42-64`).

## Check a gauge against a range

A statistics report holds gauges. RIB-stage and policy-stage gauges are distinct statistic types ([`bmp_statistics.go:150-180`](../internal/bgp/bmp_statistics.go)). To ask "was this table size inside the range
I expect?", choose a neighbor (`peer`), a published BMP statistic type
(`statistic`) and an inclusive `expected_min` and `expected_max`. For a gauge
that is per address family, also give a full `afi` and `safi` pair, and give
neither for a gauge that covers the whole peer. Counters and unknown types
are refused with 422 ([`bmp_statistic_range.go:17-21`](../internal/bgp/bmp_statistic_range.go),
[`bmp_statistics.go:150-180`](../internal/bgp/bmp_statistics.go),
`bmp_session_history.go:62-86`). A range needs a `peer` and needs `expected_min`
not above `expected_max`.

Each statistics point then carries `range_status`
([`bmp_statistic_range.go:25-43`](../internal/bgp/bmp_statistic_range.go)):

| `range_status` | Meaning |
| --- | --- |
| `within_range` | The sample is between the minimum and maximum |
| `below_range`, `above_range` | The sample is outside the range |
| `missing` | The report holds no sample of that type and family |
| `coverage_gap` | The point is flagged as a gap, or the peer is filtered. probectl does not read it as a value |

A sample of zero is a measurement, so `0` is `within_range` when the range
includes 0. An observation gap leaves the peer state unknown until a fresh
supported observation restores coverage.

## Session signals

The control plane derives two findings from the stored evidence, and passes
them to the normal [incident](glossary.md#incident) and notification paths
([`bmp_session_detection.go:86-119`](../internal/store/bmp_session_detection.go),
[`bmp_session_signals.go:23-64`](../internal/control/bmp_session_signals.go)).

| Finding | Raised when |
| --- | --- |
| `bgp.session_loss` (severity warning, confidence 90) | A `down` transition arrives for a peer that the same router connection last reported `up`, with no coverage gap in between |
| `bgp.session_flap` | The loss is exactly the Nth confirmed loss of the same peer on the same connection inside the window, counting only losses after the most recent coverage gap on that connection, where N is the threshold. It is raised in addition to the loss finding |

A Peer Up is the BMP message that reports a neighbor session established, and a Peer Down reports it ended. A `monitoring_withdrawn` transition (BMP reason 5), a transport closure and a
coverage gap never confirm a loss. Each finding keeps the original connection,
sequence, down reason, frame digest and observation digest, and the control
plane writes the audit record `bgp.session.signal` in the same transaction
([`bmp_session_detection.go:38-84`](../internal/store/bmp_session_detection.go),
[`physical_peer_down.go:10-15`](../internal/bgp/physical_peer_down.go), `physical_peer_session.go:46`,
`bmp_session_signals.go:43-55`). The findings are signals for you to review.
probectl takes no action on the router or network. The flap finding is active only for a threshold of 2 to 100 and a window of at most 24 hours ([`bmp_session_detection.go:29-31`, `:44-51`, `:77-82`, `:108-117`](../internal/store/bmp_session_detection.go)); [Configuration](configuration.md#control-plane-probectl-control) owns the ranges.

Three settings control them. [Configuration](configuration.md#control-plane-probectl-control)
owns their defaults and ranges:

| Key | Effect |
| --- | --- |
| `PROBECTL_BMP_SESSION_SIGNALS_ENABLED` | Turns both findings on or off. Off registers no signal policy ([`builders.go:1031-1034`](../cmd/probectl-control/builders.go)) |
| `PROBECTL_BMP_SESSION_FLAP_THRESHOLD` | Confirmed losses needed for a flap finding |
| `PROBECTL_BMP_SESSION_FLAP_WINDOW_MINUTES` | The window for those losses |

An **update window** counts the route-monitoring UPDATE messages the listener
framed for one peer and view on one connection, in windows shorter than 30
seconds. It excludes End-of-RIB markers (the marker that ends a router's initial table dump). The first and last update times bound
the sample. A peer that sent nothing has no sample, so a quiet peer shows no
`update_churn` point. The router's own cumulative duplicate-update counters
stay in the separate statistics reports
([`bmp_session_evidence.go:75-153`](../internal/bgp/bmp_session_evidence.go)).
Only a listener bound to one tenant's lane records session evidence
(`bmp_session_evidence.go:33`); [BGP and routing monitoring](bgp.md#what-the-bmp-listener-accepts-and-who-it-trusts)
describes the listener.

## Tenant isolation

- `bmp_session_evidence` enables and forces a [Postgres](glossary.md#postgres) row policy
  (`tenant_isolation`) on `tenant_id`
  ([`migrations/0245_bmp_session_evidence.sql:49-54`](../migrations/0245_bmp_session_evidence.sql)).
  The session sets `probectl.tenant_id` for each transaction
  ([`tenancy.go:192`](../internal/tenancy/tenancy.go)).
- The read query names the tenant: `WHERE point.tenant_id=$1 ...` and joins the
  current assignment on `tenant_id`
  ([`bmp_session_evidence_read.go:132-139`](../internal/store/bmp_session_evidence_read.go)).
  The source check does the same (`:82-88`).
- The read needs a repeatable-read, read-only tenant snapshot, and the store
  refuses to run without it (`bmp_session_evidence_read.go:63-69`,
  [`tenancy.go:130-134`](../internal/tenancy/tenancy.go)).
- No grant in a cursor is trusted. Every returned point is rechecked against
  its original credential (`bmp_session_evidence_read.go:96-98`, `:186-193`).
- Tests (integration build tag, real stack, not run for this page):
  `TestBMPSessionHistoryServesPairedExactCountersAndNativeRedaction` reads two
  tenants, checks that REST and MCP never cross gauges, and revokes tenant A's
  router credential: the owned read then returns 404 while tenant B still
  returns 200 (lines 91-159 of
  [`bmp_session_history_integration_test.go`](../internal/control/bmp_session_history_integration_test.go)).
  `TestFRRBMPSessionHistoryKeepsTransitionsAndTenantSignals` runs real
  FRRouting through two issued credentials
  ([`bmp_session_realstack_integration_test.go:41`](../internal/bgp/bmp_session_realstack_integration_test.go)).
  `TestBMPSessionEvidenceKeepsOrderedScopedOriginals` covers the store
  ([`bmp_session_evidence_integration_test.go:25`](../internal/store/bmp_session_evidence_integration_test.go)).
- No age-based deletion exists for this table in `internal/`
  *(unverified: found by searching for `DELETE FROM bmp_session_evidence`, no
  test asserts it)*.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| 404 | The router, collector and source reference are not a current assignment, or the credential was revoked | Check the assignment in [BGP routing bindings](bgp-routing-bindings.md) and re-register the router |
| 422 | Missing identifier, bad time or peer address, `to` not after `from`, a range without a `peer`, or a cursor with changed source identifiers, `from`, `to`, `peer` or range parameters | Fix the query |
| 429 | The page is larger than the tenant's query budget | Lower `limit` |
| Empty list | No point in the window, or points from before the current assignment | Widen the window |
| `coverage_gap` in a range | The listener dropped a window, or the peer is filtered | Treat the size as unknown |
| No loss finding after a peer went down | The transition was `monitoring_withdrawn`, a gap preceded it, or no earlier `up` was seen on this connection | Read the `neighbor` points around it |

## See also

[BGP and routing monitoring](bgp.md) · [AS-path history](bgp-as-path-history.md) ·
[BGP prefix visibility](bgp-prefix-visibility.md)
