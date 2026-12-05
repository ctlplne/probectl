# Path discovery and visualization

## Path discovery

`internal/path` is the ECMP/MPLS-aware path engine, and the substrate for the
hero path visualization. The problem it solves: modern networks load-balance
across many equal-cost paths (ECMP), so a naive traceroute gives you a smeared,
incoherent picture. The engine runs **Paris-style traceroutes** — each trace
*fixes a flow identifier* so that a load-balancing router keeps that one trace on
a single stable path, and varying the identifier deliberately explores the
different ECMP branches. Fixing the flow is choosing your motorway lane before
setting off — and then deliberately driving each lane once, instead of letting
every packet drift across lanes at random.

The clever bit is how the flow is fixed in ICMP mode: a **forced ICMP checksum**.
The engine solves for a 2-byte payload "balance" word so that the checksum field
comes out equal to a chosen value while the packet stays valid — which keeps ECMP
hashing stable per flow. In TCP mode the flow is just the fixed 5-tuple. The
engine also detects **MPLS label stacks** (**MPLS** — label-switched forwarding
used inside carrier networks; the labels expose the carrier's internal pathing)
(RFC 4884/4950) quoted back on Time
Exceeded responses, and merges several per-flow traces into one multi-path `Path`:
each TTL becomes a hop whose multiple responders are ECMP branches, with per-node
RTT/loss and MPLS, and the **links** observed *within* individual flows. It never
infers an adjacency across an unresponsive `*` hop — an honest gap stays a gap.

A complete per-hop trace needs **raw sockets** (`CAP_NET_RAW`) to read the
intermediate Time Exceeded messages; without that privilege, the datagram-ICMP
fallback still finds the destination but not every hop. The checksum trick, the
MPLS parsing, and the multi-path merge are fixture-tested; a loopback trace is the
live test.

**Where traces run from.** Path discovery runs in the control-plane process:
`POST /v1/tests/{id}/path` traces from the control-plane host, not from the
test's agents. Every path the API returns says so (`vantage: control_plane`),
and the Path page reads "Traced from the control plane, not from an agent".
The route from the control plane can differ from the route an agent's probes
take, so a hop the path shows is a hop on the control plane's route.

Every newly discovered `Path` also carries a versioned
`measurement_fidelity` receipt. It records the probe transport, the acquisition
mode actually used (`raw_icmp`, `icmp_datagram`, `tcp_connect_raw_icmp`, or
`tcp_connect`), whether hop visibility was full or destination-only, and the
timestamp capabilities. Current RTTs use Go's application monotonic clock;
`kernel_timestamping` and `hardware_timestamping` are therefore both `false`.
Those booleans are evidence, not aspirations: they change only when a future
implementation actually obtains and tests those timestamps. Older stored rounds
omit the receipt and the UI says **unknown — legacy snapshot**; it never guesses
precision from `mode`.

### Path changes and inferred MPLS

Completed discoveries that reached the destination with full hop visibility
can establish a baseline for their test and control-plane vantage. Two later
rounds using the same destination IP and measurement method must confirm a
replacement. A responding branch already in the reference round is ordinary
ECMP variation. Missing responders leave that hop inconclusive. When the
existing `PROBECTL_FLOW_ENRICH_ASN_FILE` is available, the comparison also
uses its local prefix origins for wholly attributable hop positions.

On the same observed single-branch adjacency, both later RTT-difference
envelopes must move in one direction by at least 10 ms and 50% of the reference
envelope magnitude. These are differences between two round-trip measurements
from the vantage. The references can include different return paths.

One confirmation updates the baseline and writes the change, enabled incident
and audit event in one tenant transaction. The change timeline records the three
original discovery IDs. Each ID can be used with `round_id` on the authorized
test path history, including the native MCP `path_history` tool. Notification
connectors receive the incident after commit. The configured SIEM audit export
can forward the same durable path-change record.

If two adjacent raw-ICMP hops on one observed link return a rising sequence of
quoted IPv4 TTLs greater than one, the path can label their link **Inferred
MPLS**. The hypothesis reports the two measured values and leaves observed
RFC 4950 labels separate. Coverage is limited to this quoted-TTL signature.
[TNT research](https://orbi.uliege.be/handle/2268/246054)

Path data is high-cardinality time-series, so it lives in **ClickHouse**
(`internal/store/pathstore`): a `memory` store for the lightweight mode and tests,
and a `clickhouse` adapter that reads/writes hop and link rows over ClickHouse's
**HTTP interface** (no native-driver dependency), partitioned by `tenant_id` so
path data never crosses a tenant boundary.

Endpoint/DEM results split by shape: numeric measurements flow into the TSDB,
while privacy-minimized event attributes are durably stored in
`internal/store/endpointstore`. Its ClickHouse table partitions and orders with
`tenant_id` first. `GET /v1/endpoints` uses a bounded in-memory latest-state
cache, but after restart its first read hydrates only the caller's tenant from
that durable table. The bus-to-store consumer validates the authoritative
tenant lane/agent binding before persistence and preserves exhausted writes in
the result DLQ.

## Path visualization

The data API has three routes: `GET /v1/tests/{id}/path` returns the latest stored
path for a test, `POST /v1/tests/{id}/path` runs and stores a discovery, and
`GET /v1/tests/{id}/path/history` returns at most 100 immutable, newest-first
rounds for an RFC3339 window or up to two opaque `round_id` selectors. Every
history query constrains `tenant_id` **and** the tenant-owned test target in the
memory/ClickHouse store before applying a round ID. In ELI5 terms, the copied ID
is a coat-check number, not a building key: the session must already be inside
the right tenant and test. All three routes are tenant-scoped through the test
lookup, and the discoverer is injectable (default `path.Run`) so handlers are
testable without touching the network. Discovery currently runs from the control
plane (operator-triggered); an agent-vantage scheduler is a future refinement.

The **hero UI** (`web/src/viz`) renders the merged multi-path on the design
system: a pure `layoutPath` function places hops in TTL columns with ECMP branches
stacked and links drawn from observed adjacencies, and an SVG `PathGraph` colors
nodes by loss (so the lossy hop visually jumps out). Stable ECMP branch identity,
average RTT, loss, destination state, and complete MPLS label values are printed
on the graph; they are not hidden behind hover. The graph, interactive
**loss-by-hop** chart, and visible searchable hop table share one keyboard-
operable branch selection and per-hop drill-down.

Dense paths have an explicit two-layer contract. The SVG is capped at 120
representative responders and prioritizes destination, selected, lossiest, and
highest-latency branches; a coverage note always states the represented and exact
counts. The table retains every exact responder, searches before applying its
200-row DOM safety bound, and states any truncation rather than silently clipping
data. A compact summary before the graph keeps the path and tenant/time scope,
measurement fidelity, worst branch, and observe-only next action visible at the
1440×900 desktop baseline. A destination-only or mixed fallback is a warning;
a legacy round remains neutral and explicitly unknown. Layout remains linear
in nodes + links and animation respects `prefers-reduced-motion`.

The same Path page owns the historical workflow. Its X3 clock bounds history,
incident, and change reads; a range control scrubs selected rounds and a
side-by-side table labels common, measurement-changed, and unique responders.
The selected test, two round IDs, branch, filters, and absolute time serialize
through the shared X3 pivot contract. Stable path links contain no tenant
selector and are re-authorized by the history endpoint on replay. Incident and
change links preserve that context while opening the exact evidence object.
