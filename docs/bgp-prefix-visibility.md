# BGP prefix visibility preview

> - **Kind:** How-to
> - **What it is:** The steps to measure how many well-connected peers of a public route collector currently see one of your address blocks, and which origin networks they see announcing it, using archives you fetch and store yourself.
> - **Why it exists:** Your own routers cannot tell you whether the rest of the internet still carries your route. A drop in the number of public peers that see your prefix is an early sign of a withdrawal, a filter or a hijack, so probectl counts the peers and keeps the evidence for every count.
> - **Use it when:** You want to watch a prefix from outside your network, you need to supply the public archives to the [control plane](glossary.md#control-plane), or you need the route, command or limit behind a visibility reading.
> - **Read before:** [BGP and routing monitoring](bgp.md), for the routing plane, its event types, how it checks the [tenant](glossary.md#tenant) of every event and where public data fits.
> - **Read after:** [AS-path history](bgp-as-path-history.md), to see the full paths behind the same monitor, and [Configuration](configuration.md#control-plane-probectl-control), for the two settings below.

## What it measures

A public route collector is a router that many networks peer with, and it
records what each peer tells it. [RouteViews](glossary.md#ris-and-routeviews)
runs such collectors and publishes their recordings as files in
[MRT](glossary.md#mrt) (Multi-threaded Routing Toolkit) format. This page covers only those files. The control
plane never queries a collector live.

For one exact prefix, such as `203.0.113.0/24`, probectl reports three numbers
at each point in time:

| Number | Meaning | Source |
| --- | --- | --- |
| Eligible peers | Collector peers whose full table was large enough to count | [`public_visibility_baseline.go:222-229`](../internal/bgp/public_visibility_baseline.go) |
| Visible peers | Eligible peers that hold at least one route for the prefix | [`public_prefix_visibility.go:113-121`](../internal/bgp/public_prefix_visibility.go) |
| Origins | For each [origin AS](glossary.md#origin-as), the number of visible peers that see it | [`public_prefix_visibility.go:134-140`](../internal/bgp/public_prefix_visibility.go) |

A peer counts once, even when it sends several paths for the prefix over
ADD-PATH (a [BGP](glossary.md#bgp) extension that lets one session carry several paths). A peer
whose paths name more than one origin, or whose origin is an AS set, counts in
`ambiguous_origin_peers` and in the count of each origin it could mean
(`public_prefix_visibility.go:122-133`).

The size test is the eligibility policy. The control plane counts the distinct
routes each peer sends in a complete baseline (a full table dump). It admits a
peer for an address family when the peer sent at least 800,000 IPv4 routes or
150,000 IPv6 routes ([`bgp_visibility_supervisor.go:36-38`](../internal/control/bgp_visibility_supervisor.go);
policy name `routeviews-full-table-v1`, line 29). A peer that sends a partial
table is not in the denominator, so it cannot make a prefix look hidden. The
measured proportion therefore describes the collector's eligible sample, not
every peer ([`public_visibility_baseline.go:222-229`](../internal/bgp/public_visibility_baseline.go)).

## How it works

Two processes cooperate through a directory of files. They share no network
connection. The fetch process has no access to any tenant's prefixes or watch
set; only the supervisor reads them
([`bgp_visibility_supervisor.go:41-43`](../internal/control/bgp_visibility_supervisor.go), `:255-288`).

| Step | Who | What happens | Evidence |
| --- | --- | --- | --- |
| 1. Fetch | `probectl-control public-mrt-fetch`, run by you | Downloads one archive over [HTTPS](glossary.md#tls) ([HTTP](glossary.md#http) over [TLS](glossary.md#tls)) from `archive.routeviews.org`, hashes the compressed bytes while writing them, and seals the file and a `receipt.json` in the cache directory. A file already in the cache is verified and reused. | [`public_mrt.go:20-45`](../cmd/probectl-control/public_mrt.go), [`public_mrt_cache.go:53-111`](../internal/opendata/public_mrt_cache.go) |
| 2. Read | The visibility supervisor inside `probectl-control serve` | Wakes every minute, collects the exact prefixes that every active tenant monitors, and reads each sealed archive once for that whole set. | [`bgp_visibility_supervisor.go:95-113`](../internal/control/bgp_visibility_supervisor.go), `:255-288` |
| 3. Publish | The same supervisor | Writes each result to each monitoring tenant in that tenant's own database transaction, under a [Postgres](glossary.md#postgres) row policy ([RLS](glossary.md#rls)) keyed on `tenant_id`. An exact retry changes nothing. | `bgp_visibility_supervisor.go:325-339`, [`bgp_visibility_publish.go:24-88`](../internal/control/bgp_visibility_publish.go) |
| 4. Alert | The same transaction | Compares the new point with the previous one and opens or joins an [incident](glossary.md#incident) when visibility fell. | `bgp_visibility_publish.go:54-87` |

The request URL carries only the collector name and the archive clock. It has
no query string, credential, tenant or prefix
([`public_mrt_archive.go:46-91`](../internal/opendata/public_mrt_archive.go)).
The fetch client refuses redirects and partial responses
(`public_mrt_archive.go:96-117`). Each receipt also records the attribution
"University of Oregon RouteViews Project" (`public_mrt_archive.go:86`).

The supervisor is registered as the singleton lease job
`bgp-public-prefix-visibility`
([`serve_runtime.go:912-914`](../cmd/probectl-control/serve_runtime.go);
[`singleton.go:120`](../internal/cluster/singleton.go)). The code comment says
one replica owns the job (`bgp_visibility_supervisor.go:43`).

## Walk through: watch `203.0.113.0/24`

This example uses one tenant, one collector (`route-views.eqix`) and the
reserved example prefix `203.0.113.0/24` throughout. The commands are the ones
the code defines. This page shows no command output, because a real result
needs the public archive and a running control plane. The integration test
that records real results is
[`bgp_visibility_integration_test.go`](../internal/control/bgp_visibility_integration_test.go).

### 1. Fetch a baseline and its updates

On a host that can reach the archive, fetch one baseline (the full table at a
two-hour boundary in UTC, Coordinated Universal Time) and the update files that follow it:

```sh
probectl-control public-mrt-fetch -cache-dir /var/lib/probectl/public-mrt \
  -collector route-views.eqix -kind baseline -at 2026-10-01T00:00:00Z
probectl-control public-mrt-fetch -cache-dir /var/lib/probectl/public-mrt \
  -collector route-views.eqix -kind updates -at 2026-10-01T00:00:00Z
```

On success the command prints the receipt as one line of JSON. The command
exits with an error when the clock is not exact, the collector is not on the
list below, the archive is larger than `-max-bytes`, or the download is
incomplete.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-cache-dir` | none, required | Absolute path of the archive directory |
| `-source` | `routeviews` | The only accepted value |
| `-collector` | none, required | One of `route-views2`, `route-views.eqix`, `route-views.linx`, `route-views.sg`, `route-views.sydney`, `route-views3`, `route-views4`, `route-views5`, `route-views6` |
| `-kind` | none, required | `baseline` or `updates` |
| `-at` | none, required | The archive clock as an RFC 3339 timestamp (the internet date-time format): a multiple of 2 hours for `baseline`, of 15 minutes for `updates` |
| `-max-bytes` | `536870912` (512 MiB) | Largest compressed archive accepted |

Sources: [`public_mrt.go:21-27`](../cmd/probectl-control/public_mrt.go),
[`public_mrt_archive.go:46-91`](../internal/opendata/public_mrt_archive.go).

Fetch every baseline at each two-hour UTC boundary and every update file every
15 minutes. The supervisor waits five minutes past the nominal end of each file
before it reads it (`bgp_visibility_supervisor.go:27`, `:181`). Run the fetch on
a schedule you control. probectl never fetches by itself.

Keep each baseline together with all of its update files. If an update file is
missing or invalid, the supervisor marks a gap for that collector and stops
extending the series until the next baseline (`bgp_visibility_supervisor.go:184-191`).
The series also resets and replays from the sealed archives whenever the
monitored prefix set changes (`bgp_visibility_supervisor.go:160-166`).
If you move the cache between hosts, move each original file with its
`receipt.json`. The reader checks every file against the digest in its receipt
([`public_mrt_cache.go:158-194`](../internal/opendata/public_mrt_cache.go)).
Manage the disk space yourself: the cache code removes only its own
temporary staging directory (`public_mrt_cache.go:89`).

### 2. Turn on the supervisor

Set `PROBECTL_BGP_VISIBILITY_CACHE_DIR` to the directory used in step 1 and
`PROBECTL_BGP_VISIBILITY_COLLECTORS` to one to three of the collector names
above. [Configuration](configuration.md#control-plane-probectl-control) owns
both keys, their defaults and their syntax.

The control plane starts the supervisor when either key is set. It then returns
a startup error if the directory is not absolute or the collector list does not hold
one to three distinct, listed names
([`serve_runtime.go:903-908`](../cmd/probectl-control/serve_runtime.go),
[`bgp_visibility_supervisor.go:72-92`](../internal/control/bgp_visibility_supervisor.go),
[`public_mrt_cache.go:46-48`](../internal/opendata/public_mrt_cache.go)).
Leave both empty to run without the feature. The analyzer, the
[BMP](glossary.md#bmp) listener and the MRT evidence uploader have their own
configuration, described in [Deploying BGP monitoring](bgp-deploy.md).

### 3. Save a monitor

A monitor names one exact prefix and the [alert](glossary.md#alert) rules for it. Saving needs the
`alert.write` permission:

```sh
probectl bgp visibility-set --body '{"prefix":"203.0.113.0/24","minimum_visible_basis_points":9000,"alert_on_partial":true,"alert_on_loss":true}'
```

| Field | Rule |
| --- | --- |
| `prefix` | An exact [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) block in canonical form (no host bits set), IPv4 or IPv6, not an IPv4-mapped IPv6 address |
| `minimum_visible_basis_points` | 1 to 10000. A basis point is 0.01 percent, so 9000 means 90 percent |
| `alert_on_partial` | Alert when visibility falls from at or above the threshold to below it |
| `alert_on_loss` | Alert when visibility falls from some peers to zero peers |

Saving the same prefix again updates its rules. A tenant holds at most 128
monitors, and the control plane serves at most 2048 distinct prefixes across
all tenants together
([`bgp_visibility.go:23`](../internal/store/bgp_visibility.go) and `:93-110`,
`shareWatchList` in `bgp_visibility_supervisor.go`). When that list is full,
tenants take turns adding a prefix, so one tenant with many cannot push out
another with few; the prefixes that did not fit are not watched, and the log
names the tenant and how many. A prefix two tenants watch counts once. The Planes page, under BGP,
holds the same controls in its **Public prefix visibility** card
([`BGPVisibilityPanel.tsx`](../web/src/routes/BGPVisibilityPanel.tsx)).
Delete a monitor with `probectl bgp visibility-remove MONITOR_ID`
(permission `alert.write`). Deleting it also deletes its visibility history
and its AS-path history, because both tables reference the monitor with
`ON DELETE CASCADE` (`migrations/0243_bgp_prefix_visibility.sql:38`,
`migrations/0244_bgp_as_path_history.sql:33`).

### 4. Read the history

Reading needs `events.read`:

```sh
probectl --json bgp visibility-list
probectl --json bgp visibility MONITOR_ID
```

You should see one item per observation, newest first. A monitor with no
retained point returns `"coverage": "no_retained_points"` and an empty list. A
monitor that is newer than the last archive stays empty until the supervisor
has read an archive that covers it. The supervisor replays the sealed baseline
and the updates after it, so a new monitor on a prefix some tenant already
watches gets points without waiting for the next baseline
(`bgp_visibility_supervisor.go:158-168`).

## Reference

### Routes and permissions

The operations are `preview` in the OpenAPI lifecycle
([`openapi.json`](../internal/control/openapi.json), line 7144 onward). The
routes are registered in [`v1.go:126-132`](../internal/control/v1.go).

| Route | CLI | Permission | Notes |
| --- | --- | --- | --- |
| `GET /v1/bgp/visibility` | `bgp visibility-list` | `events.read` | At most 128 monitors, ordered by prefix |
| `PUT /v1/bgp/visibility` | `bgp visibility-set` | `alert.write` | Body limit 4096 bytes |
| `GET /v1/bgp/visibility/{id}` | `bgp visibility MONITOR_ID` | `events.read` | Observation history, below |
| `DELETE /v1/bgp/visibility/{id}` | `bgp visibility-remove MONITOR_ID` | `alert.write` | Returns 204 |

The Go and TypeScript SDKs (software development kits) are generated from the same OpenAPI document
([`sdk.gen.go`](../pkg/sdk/sdk.gen.go), [`sdk.gen.ts`](../web/src/api/sdk.gen.ts)).

### History query

| Parameter | Default | Meaning |
| --- | --- | --- |
| `before` | now | Return observations strictly before this RFC 3339 time |
| `limit` | 100 | 1 to 200. A non-integer or a value of 0 or less returns 400; a value over 200 returns 422 |
| `cursor` | none | The `next_cursor` of the previous page, up to 512 characters. Do not send `before` with it: the control plane returns 422 |

([`bgp_visibility.go:48-69`](../internal/control/bgp_visibility.go),
[`bgp_visibility_history.go:22`](../internal/store/bgp_visibility_history.go),
`:95-138`.) The order is newest first, then by source and collector, so two
collectors that share one clock page without skipping a point (the SQL (Structured Query Language) on
`bgp_visibility_history.go:114-118`). A response carries `monitor`, `items`,
`coverage` (`retained_points` or `no_retained_points`), `effective_limit` and,
when more points remain, `next_cursor`
([`bgp_visibility.go:34-40`, `:137-164`](../internal/control/bgp_visibility.go)).
The console's **Load earlier observations** button sends that cursor.

### One observation

| Field | Meaning |
| --- | --- |
| `source`, `collector` | `routeviews` and the collector name |
| `observed_at` | The end of the data the point covers |
| `baseline_clock`, `archive_clock` | Clock of the baseline file and of the latest file used |
| `baseline_sha256`, `archive_sha256` | [SHA-256](glossary.md#sha-256) of each original compressed file |
| `policy_version`, `minimum_peer_routes` | The eligibility policy and the minimum route count applied |
| `availability` | One of the four values below |
| `counts` | `eligible_peers`, `visible_peers`, `ambiguous_origin_peers` and `origins` ([ASN](glossary.md#asn), the autonomous system number, and the peer count, sorted by ASN). Present only when `availability` is `available` |

| `availability` | What it means |
| --- | --- |
| `available` | A continuous series with at least one eligible peer. `visible_peers` can be 0 here, and only here |
| `empty_cohort` | No peer was eligible, so there is no denominator |
| `archive_gap` | A needed archive was missing or invalid |
| `session_change` | A peer's session changed inside the series |

([`bgp_visibility.go:49-61`](../internal/store/bgp_visibility.go),
[`public_prefix_visibility.go:103-113`](../internal/bgp/public_prefix_visibility.go),
`migrations/0243_bgp_prefix_visibility.sql:36-46`.) The database refuses a row
that has counts when the point is unavailable, or lacks them when it is
available. A point with no count is never read as zero.

### Alert rules

A point opens or joins an incident only when all of these hold
([`bgp_visibility_publish.go:54-105`](../internal/control/bgp_visibility_publish.go),
[`bgp_visibility_supervisor.go:330`](../internal/control/bgp_visibility_supervisor.go)):

- the point is new, so a replay of an accepted clock changes nothing;
- the point ended within the last 30 minutes, so replaying old archives fills
  history without alerting;
- the point has counts, was observed after the monitor was created, and has a
  previous point from the same collector;
- the previous point used the same baseline, policy and number of eligible
  peers, and had strictly more visible peers.

`alert_on_loss` then raises `bgp.visibility_lost` (severity `critical`) when
the new count is 0. `alert_on_partial` raises `bgp.visibility_partial`
(severity `warning`) when the previous count was at or above the threshold and
the new count is above 0 and below it. The test is
`visible × 10000 < minimum_visible_basis_points × eligible`. For example, with
40 eligible peers and a 9000 basis point threshold, 36 visible peers pass and
35 do not, because 35 × 10000 = 350000 is less than 9000 × 40 = 360000.

The signal carries the prefix, monitor ID, collector, both digests, both
counts and the policy. A matching audit record `bgp.visibility.alert` is
written in the same transaction
([`bgp_visibility_publish.go:108-126`](../internal/control/bgp_visibility_publish.go)).
The incident joins the tenant's normal correlation and notification paths. The
code takes no action on the network.

### MCP tool

The native [MCP](glossary.md#mcp) (Model Context Protocol) tool `bgp_visibility_history` reads one
monitor. It needs `events.read` and `ai.query`, checked again for the current
user and credential on each call and again before the result is published
([`mcp_bgp_visibility.go:70-134`](../internal/control/mcp_bgp_visibility.go),
[`bgp_visibility.go:27-49`](../internal/ai/mcp/bgp_visibility.go)). Its
arguments are the `id`, `before`, `cursor` and `limit` above. The MCP server
redacts the result with the tenant's egress redaction policy before it leaves
the process ([`server.go:522`, `:613-630`](../internal/ai/mcp/server.go)).

## Tenant isolation

Each read and write is scoped by tenant in the database, not in the handler.

- Both tables enable and force a Postgres row policy named `tenant_isolation`
  on `tenant_id` ([`migrations/0243_bgp_prefix_visibility.sql:52-64`](../migrations/0243_bgp_prefix_visibility.sql)).
  The session sets `probectl.tenant_id` for each transaction
  ([`tenancy.go:192`](../internal/tenancy/tenancy.go)).
- Every query also names the tenant: `WHERE tenant_id=$1 AND ...`
  ([`bgp_visibility.go:70`, `:104`, `:128`, `:143`](../internal/store/bgp_visibility.go),
  [`bgp_visibility_history.go:35`](../internal/store/bgp_visibility_history.go)).
  Every store call first checks that the tenant in the context matches the
  scope (`bgp_visibility.go:160-166`).
- The shared archive holds no tenant data. Only the set of monitored prefixes
  and the derived history are private to a tenant, including unavailable
  points (comment at `migrations/0243_bgp_prefix_visibility.sql:18-19`).
- The test `TestBGPVisibilitySignalsAndHistoryStayTenantScoped` (integration
  build tag, needs the real stack, not run for this page) saves one monitor in
  each of two tenants. It asserts that tenant A reading tenant B's monitor ID
  gets 404 over REST (line 172) and a refusal over MCP (lines 95-96), that a
  sibling tenant gets no signal (line 151), and that `cursor` plus `before` returns 422
  (line 171). It sits in
  [`bgp_visibility_integration_test.go:36`](../internal/control/bgp_visibility_integration_test.go).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| `coverage` is `no_retained_points` | No archive covers the monitor yet | Fetch the baseline and updates, then wait one minute |
| Points show `archive_gap` | A needed update file is missing, invalid or was not sealed | Fetch it again with the same `-at`. The series restarts at the next baseline |
| Points show `empty_cohort` | No peer sent a full table | Pick another collector |
| No alert after a real loss | The loss is older than 30 minutes, or the baseline or eligible-peer count changed | Read the history. Alerts need a comparable previous point |
| `public-mrt-fetch` exits with an error | Wrong clock, unknown collector, archive over `-max-bytes`, or incomplete download | Check the flags in the table above |
| Control plane refuses to start | Relative cache path, or collector list not one to three distinct names | Fix the two keys |
| 400 on a read | `limit` is not a positive integer | Fix the query |
| 422 on a read | `limit` over 200, malformed `before`, or `cursor` with `before` | Fix the query |
| 404 on a read | The monitor ID does not exist in your tenant | List your monitors |

## Help and further reading

For help with probectl, use probectl's own support channel, not the RouteViews
Project. See the [RouteViews archive reference](https://api.routeviews.org/docs/)
for the collectors and their files.

## What this page does not cover

[BGP and routing monitoring](bgp.md) owns the analyzer, the BMP listener, the
event types, the tenant re-check and the public routing fallback for flow.
[AS-path history](bgp-as-path-history.md) owns the paths behind a monitor.
[BMP session history](bgp-session-history.md) owns router session evidence.
