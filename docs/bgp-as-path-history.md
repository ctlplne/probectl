# AS-path history for monitored prefixes

> - **Kind:** Reference
> - **What it is:** The reference for three read views of one monitored prefix: its retained AS-path (autonomous system path) history, the [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) posture of the paths your own routers select for it, and the comparison of those paths with registered route objects.
> - **Why it exists:** An [alert](glossary.md#alert) that says "the origin changed" is not enough to act on. You need the earlier path, the later path, who observed each, and the original evidence. These views keep every observation with its source, so you can check a change instead of trusting a summary.
> - **Use it when:** You are investigating a change for a prefix you monitor, you need the route, command, permission or limit behind a path reading, or you want to know what a path field means.
> - **Read before:** [BGP prefix visibility](bgp-prefix-visibility.md), which creates the monitor these views read and supplies the public archives, and [BGP and routing monitoring](bgp.md), for how probectl treats the data sources.
> - **Read after:** [BMP session history](bgp-session-history.md), for the router sessions that feed the owned paths, and [Configuration](configuration.md#control-plane-probectl-control), for the validator and registry settings.

## What a monitor records

A **monitor** is one exact prefix that you saved on the
[BGP prefix visibility](bgp-prefix-visibility.md) page. The monitor owns
every path record for its prefix. Records come from three sources.

| Source (`source_kind`) | Where it comes from | Evidence kept with each record |
| --- | --- | --- |
| `public_mrt` | A public collector archive in the local cache, read by the visibility supervisor | Collector, peer address and [ASN](glossary.md#asn) (autonomous system number), baseline and archive clocks, both [SHA-256](glossary.md#sha-256) digests, record number and operation index in the archive. A record taken from a baseline RIB (routing information base) also keeps its peer index, sequence and original time |
| `router` | Your own routers, through the agent beside them ([Your own BGP routers](bgp-own-routers.md)). It also has the paths to parts of the prefix | Router, neighbor, view (`heard`, `accepted` after its rules, or `chosen`), the prefix, since when, and why a session ended |
| `router_bmp` | Your own routers, by the listener for [BMP](glossary.md#bmp) ([BGP](glossary.md#bgp) Monitoring Protocol) | Routing context, router, collector and source reference, the view the router reported, the generation, the original clock, and the change event that the route created |

([`bgp_as_path_history.go:24-40`](../internal/store/bgp_as_path_history.go),
[`migrations/0244_bgp_as_path_history.sql:9-44`](../migrations/0244_bgp_as_path_history.sql).)
A record's **vantage** is a SHA-256 key. For a public record it covers
`source/collector/peer address/peer ASN` (`bgp_as_path_history.go:159-160`). For
an owned record it covers the [routing context](glossary.md#routing-context), router and view
([`bgp_as_path_history_owned.go:69-71`](../internal/store/bgp_as_path_history_owned.go)).
A public record's **source epoch** is its baseline's SHA-256, so a new
baseline starts a new epoch. An owned record's epoch is the routing generation.

The paths differ in when they start. The visibility supervisor replays the
sealed baseline and updates for a new monitor, so public history can begin
before you saved the monitor
([`bgp_visibility_supervisor.go:232-245`](../internal/control/bgp_visibility_supervisor.go)).
Owned history starts only at the monitor's creation: the write selects monitors
with `created_at <= observation time`
([`routing_change_writes.go:101`](../internal/store/routing_change_writes.go), [`bgp_as_path_history_owned.go:51`](../internal/store/bgp_as_path_history_owned.go)).

[BGP and routing monitoring](bgp.md) owns the BMP listener, the event types
and the [tenant](glossary.md#tenant) re-check. [BGP prefix visibility](bgp-prefix-visibility.md)
owns the public archive fetch and its two settings. This page does not repeat
them.

## Read the history

### In the console

Open **Planes**, then **[BGP](glossary.md#bgp)** (Border Gateway Protocol), look up a prefix or open one from
**Watched prefixes**, and open **Every recorded path** below the answer. The timeline lists
observed paths. Filter by **Path source**, **History range** (last 24 hours,
7 days, 30 days, which is the default, or all retained observations) or
**Vantage**, then select an event to see its previous and current paths and
their original evidence
([`RouteLookupCard.tsx`](../web/src/routes/RouteLookupCard.tsx),
[`BGPASPathHistory.tsx`](../web/src/routes/BGPASPathHistory.tsx)).

### Over the API

The route is `GET /v1/bgp/visibility/{id}/paths`, in the `preview` lifecycle
stage. It needs `events.read` ([`v1.go:130`](../internal/control/v1.go),
[`openapi.json:13360`](../internal/control/openapi.json)). Replace `MONITOR_ID`
with the monitor's UUID (universally unique identifier):

```sh
probectl --json bgp path-history MONITOR_ID --query source=router_bmp
probectl --json bgp path-history MONITOR_ID --query from=2026-10-01T00:00:00Z
probectl --json bgp path-history MONITOR_ID --query cursor=NEXT_CURSOR
```

| Parameter | Default | Meaning |
| --- | --- | --- |
| `from`, `to` | the last 30 days, up to now | Bounds as RFC 3339 timestamps (the internet date-time format). `from` must be before `to`. An explicit range can reach any retained record |
| `source` | all, see below | `router`, `router_bmp` or `public_mrt` |
| `vantage` | all | One vantage key, matched exactly, up to 256 characters |
| `limit` | 100 | At least 1. There is no fixed maximum: a page that is too large for the tenant's query budget returns 429 |
| `cursor` | none | The previous `next_cursor`, up to 2048 characters. Do not send `from`, `to`, `source` or `vantage` with it; `limit` is allowed |

([`bgp_as_path_history.go:40-71`](../internal/control/bgp_as_path_history.go),
[`bgp_as_path_history_read.go:55-69`](../internal/store/bgp_as_path_history_read.go).)

The cursor carries the original time range and filters, so a continuation
cannot widen them: a cursor sent together with `from`, `to`, `source` or
`vantage` returns 422, while `limit` may accompany it (`bgp_as_path_history.go:43`, `:51`). Results are newest first. Within one observation clock
the order is vantage, source sequence, source operation and record ID, so two
sources that share a clock page without skipping a record (the SQL (Structured Query Language) at
`bgp_as_path_history_read.go:96-113`). For a public record the sequence comes
from the archive clock and the record number
(`bgp_as_path_history.go:130-138`).

The response holds `monitor`, `items`, `coverage` (`retained_points` or
`no_retained_points`), `effective_limit`, `withheld` and `next_cursor`
([`bgp_as_path_history.go:84-101`, `:212-223`](../internal/control/bgp_as_path_history.go)).

### Permissions

| What you read | Permission |
| --- | --- |
| Public records, and those of `router` | `events.read` |
| Records of `router_bmp` | `events.read` and `entities.read`, checked for each router and prefix against its context |
| The change link on an owned record | `change.read` as well. Without it the link is dropped and the record stays |
| Incident links | `incident.read` |

A caller without `entities.read` gets no record of `router_bmp`. One that fails its
check is left out, and `withheld` counts it: that happens to the records of a router
whose certificate was revoked, or that is bound to another routing context since. The
others are still shown. The checks run against the current user in the same snapshot as the
read, and no permission is cached across requests
([`routing_change_authority.go:20-52`](../internal/control/routing_change_authority.go)).
An [incident](glossary.md#incident) link joins a public record to a visibility incident for the same
monitor, collector and archive. It joins an owned record to an incident on the
same router and prefix that started within `PROBECTL_CHANGE_CORRELATION_WINDOW` before or after the observation (a baseline record gets no incident link)
([`bgp_as_path_incidents.go:54-62`](../internal/store/bgp_as_path_incidents.go),
[`bgp_as_path_history.go:185-186`](../internal/control/bgp_as_path_history.go)).

### From an assistant

The native [MCP](glossary.md#mcp) (Model Context Protocol) tool `bgp_as_path_history` has seven
properties in total, including the monitor `id`. It needs `events.read`, `ai.query` and,
for owned records, the same checks as the [API](glossary.md#api). Before it returns, it reads the
page a second time and refuses with 409 if the page changed, and the MCP
server redacts the result with the tenant's egress redaction policy
([`mcp_bgp_as_path_history.go:31-81`](../internal/control/mcp_bgp_as_path_history.go),
[`bgp_as_path_history.go:27-49`](../internal/ai/mcp/bgp_as_path_history.go),
[`server.go:541`](../internal/ai/mcp/server.go)).

## Interpret a path

A path is a list of **segments**. Each segment has a kind and a list of ASNs.
probectl keeps the original order and the repeats that prepending causes
([`as_path_segments.go:17-31`](../internal/bgp/as_path_segments.go)).

| Kind | Meaning |
| --- | --- |
| Sequence | Ordered ASNs. The last is the origin |
| Set | Unordered ASNs. They stand for "one of these" |
| Confederation sequence, confederation set | The RFC 4271 and RFC 5065 distinction: confederation segments are kept as the router sent them |

Each stage of an event (`previous`, `current`) carries `facts`
([`as_path_history.go:11-57`](../internal/bgp/as_path_history.go)):

| Field | Meaning |
| --- | --- |
| `selection_length` | Every member of a sequence counts one. A set counts one in all. Confederation segments count zero |
| `possible_origins` | The origin ASNs, sorted. AS 0 and AS 23456 are never listed |
| `origin_ambiguous` | True when the path ends in a set or has no usable origin |
| `upstream_asn` | The neighbor of the origin. Present only when the origin is not ambiguous and the neighbor sits in an ordered sequence |

When an event has a previous and a current path, `changes` lists five flags
(`as_path_history.go:61-80`): `segments_changed`, `origin_changed`,
`origin_evidence_changed`, `upstream_changed` and `length_changed`. A change
between two definite origins sets `origin_changed`. A change that involves an
ambiguous origin sets `origin_evidence_changed` instead, so a set never
reads as a hijack. Two sets with the same members in any order count as equal.

### Event kinds and coverage

`kind` is one of `baseline`, `announcement`, `withdrawal`, `path_change` or
`coverage_gap` ([`0244_bgp_as_path_history.sql:27,39-43`](../migrations/0244_bgp_as_path_history.sql)).
A baseline opens a source epoch. A `baseline` event whose `original.coverage`
is `complete_baseline` has no path and records that the exact prefix had no
announcement ([`bgp_as_path_history.go:108-112`](../internal/store/bgp_as_path_history.go)).
A `coverage_gap` event marks where continuous history stops. Its
`original.coverage` is `archive_gap`, `session_change` or `path_unavailable`
(`bgp_as_path_history.go:74-82`, `:113-114`). For public data the supervisor
then stops extending that collector's series until the next baseline
(`bgp_visibility_supervisor.go:247-249`, `:184-191`).
An owned baseline is recorded only when the authenticated source reaches
End-of-RIB, the marker that ends a router's initial table dump
([`bgp_as_path_history_owned.go:24`](../internal/store/bgp_as_path_history_owned.go)).

## Supply the public archives

`public_mrt` records come from the same sealed, whole [RouteViews](glossary.md#ris-and-routeviews) archives that
feed prefix visibility. Both read the same two settings and the same cache.
[Fetch a baseline and its updates](bgp-prefix-visibility.md#1-fetch-a-baseline-and-its-updates)
has the fetch command, cadence and limits.

## RPKI posture for an owned prefix

Open **Signed origins, as your own routers see them** below the answer and select the routing context that
owns the same network in your inventory. The view reads only complete, current, owned,
router-selected routes (the Loc-RIB views). Per-neighbor routes stay in the
path history above
([`bgp_rpki_posture_current.go:52-54`, `:108-113`](../internal/control/bgp_rpki_posture_current.go); a partial source population is reported as `incomplete_source_population`).

The route is `GET /v1/bgp/visibility/{id}/rpki-posture`. The handler requires
`context_id` and `prefix_id` and returns 422 without them
([`bgp_rpki_posture.go:55-57`](../internal/control/bgp_rpki_posture.go)):

```sh
probectl --json bgp rpki-posture MONITOR_ID \
  --query context_id=CONTEXT_ID --query prefix_id=PREFIX_ID --query intended_asn=64496
```

| Parameter | Meaning |
| --- | --- |
| `context_id` | The routing context (UUID) that owns the prefix |
| `prefix_id` | The inventory entity (UUID) of that prefix. Its network must equal the monitor's prefix, or the call returns 404 |
| `intended_asn` | Optional origin you intend. 1 to 4294967295, not 23456 |

The call needs `events.read` and `entities.read` for that context and prefix.
The MCP tool `bgp_rpki_posture` adds `ai.query` and takes the same three
arguments ([`bgp_rpki_posture_target.go:30-67`](../internal/control/bgp_rpki_posture_target.go),
[`bgp_rpki_posture.go:30-103`](../internal/ai/mcp/bgp_rpki_posture.go)).

For each selected path the response gives a verdict from the local validator:

| `rpki.status` | Reason (`rpki.reason`) |
| --- | --- |
| `valid` | `matching_prefix_and_origin` |
| `invalid` | `prefix_length_exceeds_origin_authorization`, `origin_mismatch`, `as0_denial_or_insufficient_length` or `origin_and_length_mismatch` |
| `not_found` | `no_covering_assertion` |
| `unknown` | `validator_unavailable` or `origin_unavailable` |

([`rpki_posture.go:37-95`](../internal/opendata/rpki_posture.go).) `unknown`
means probectl could not decide: the validator export is missing or expired,
or the path origin is ambiguous. It does not mean the route is safe. The
validator is the operator-supplied export set by
`PROBECTL_FLOW_ENRICH_RPKI_FILE`
([Configuration](configuration.md#control-plane-probectl-control)).

The `trend` list holds the validation that was captured when each owned route
was recorded, including the original validator generation (`validator_version`, [`rpki_posture.go:21`](../internal/opendata/rpki_posture.go)), for the last 30 days and up to 128 records
([`bgp_rpki_posture.go:96`](../internal/control/bgp_rpki_posture.go)). It
never re-validates an old route with today's validator. A record without a
captured result shows `unknown` with reason `historical_validator_unavailable`
([`bgp_rpki_history.go:194`](../internal/store/bgp_rpki_history.go)). The
view links an incident to an invalid path only when the context, prefix,
origin and time (within one minute) match and you hold `incident.read`
([`bgp_rpki_posture_current.go:153-186`](../internal/control/bgp_rpki_posture_current.go)).

With `intended_asn`, the view can suggest one exact [ROA](glossary.md#roa) (Route Origin Authorization) for an origin that a
selected path really shows. The suggestion holds the prefix and the origin
and leaves out `maxLength`, which gives the ROA the length of the prefix
itself (the code comment cites RFC 9582, `rpki_posture.go:27-28`; see the
[ROA profile](https://www.rfc-editor.org/rfc/rfc9582.html#section-4.3.2.2)). probectl
makes a suggestion only for an `invalid` or `not_found` verdict, makes none when
an AS 0 assertion covers the prefix, and withholds every suggestion when the
source population is incomplete (`rpki_posture.go:57-59`, `bgp_rpki_posture_current.go:108-113`).
Review the suggestion before you change any authorization. It is evidence, not
an action.

## Compare an owned route with IRR registrations

An IRR (Internet Routing Registry) records which network may announce a
prefix, in RPSL (Routing Policy Specification Language) `route` and `route6`
objects (see [RPSL route objects](https://www.rfc-editor.org/rfc/rfc2622.html#section-5.2) and [route6 objects](https://www.rfc-editor.org/rfc/rfc4012.html#section-3)). When you supply operator-authorized registry exports, each owned path
in the RPKI posture response carries an `irr` list that sets the registry's
objects beside the observed origin. The match is exact: a parent prefix is a
different object ([`irr_posture.go:30-90`](../internal/opendata/irr_posture.go)).

| `irr[].status` | Meaning |
| --- | --- |
| `match` | A registered object names the observed origin |
| `origin_mismatch` | Objects exist for the exact prefix and none names the origin |
| `not_found` | No object for the exact prefix |
| `unknown_origin` | The path origin is missing, AS 0 or AS 23456 |
| `unavailable` | The snapshot is missing, not yet valid or expired |

Each result keeps the snapshot clock, digest and terms URL. Each object's
`review` is `current`, `past_review_age` (its last modification is older than
`PROBECTL_FLOW_ENRICH_IRR_REVIEW_AGE`) or `clock_unavailable`. `rpki_filtered`
echoes the flag you set when the export was already filtered by RPKI, so you
can see how far the two sources depend on each other.

Supply a JSON manifest through `PROBECTL_FLOW_ENRICH_IRR_MANIFEST`. The
manifest has `version` 1 and one to 16 `sources`. Each source has these fields,
and an unknown field refuses the whole manifest
([`irr_manifest.go:20-77`](../internal/opendata/irr_manifest.go),
[`irr_local.go:21-58`](../internal/opendata/irr_local.go)):

| Field | Rule |
| --- | --- |
| `source` | Name matching `^[A-Z][A-Z0-9_-]{0,31}$`, unique in the manifest |
| `generated_at` | RFC 3339 time of the export, not in the future |
| `sha256` | 64 hex characters: the SHA-256 of the original file, plain or gzip |
| `terms` | An `https` URL to the registry's terms, up to 512 characters, no user, no query |
| `rpki_filtered` | `true` or `false` |
| `file` | A path inside the manifest's directory |

The manifest is at most 64 KiB. The [control plane](glossary.md#control-plane) verifies each file against
its digest and loads an index at startup. A bad file makes that one source `unavailable`.
A bad manifest publishes no source. The age and memory settings are in
[Configuration](configuration.md#control-plane-probectl-control). Obtain each
export under its publisher's terms.

## Tenant isolation

- `bgp_as_path_history` enables and forces a [Postgres](glossary.md#postgres) row policy
  (`tenant_isolation`) on `tenant_id`
  ([`migrations/0244_bgp_as_path_history.sql:49-54`](../migrations/0244_bgp_as_path_history.sql)).
  The session sets `probectl.tenant_id` for each transaction
  ([`tenancy.go:222`](../internal/tenancy/tenancy.go)).
- The read query names the tenant and monitor
  (`WHERE tenant_id=$1 AND monitor_id=$2`,
  [`bgp_as_path_history_read.go:105`](../internal/store/bgp_as_path_history_read.go)).
  The handler first resolves the monitor in the same scope
  (`bgp_as_path_history.go:168`), so a monitor from another tenant returns 404.
- The read runs in a repeatable-read, read-only tenant snapshot, and the
  current user's permissions are loaded in that snapshot
  ([`tenancy.go:160-164`](../internal/tenancy/tenancy.go),
  `bgp_as_path_history.go:149-151`).
- Deleting a monitor deletes its records (`ON DELETE CASCADE`,
  `0244_bgp_as_path_history.sql:33`). The code has no age-based deletion for
  the table *(unverified: found by searching `internal/` for `DELETE FROM`, no
  test asserts it)*.
- Tests (integration build tag, real stack, not run for this page):
  `TestBGPASPathHistoryServesScopedPrivateAndPublicSources` checks that tenant
  A gets 404 for tenant B's monitor (line 127), that MCP refuses it (line 169),
  that a revoked router credential turns the owned read into 404 while the
  sibling tenant still gets 200 (lines 172-177)
  ([`bgp_as_path_history_integration_test.go:96`](../internal/control/bgp_as_path_history_integration_test.go)).
  `TestFRRMonitoredASPathHistoryKeepsOriginalTenantSources` calls
  `proveFRRSelectedRIB` against FRRouting ([`bgp_routing_realstack_integration_test.go:45`](../internal/bgp/bgp_routing_realstack_integration_test.go)).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| 404 on the read | The monitor is not in your tenant, or an owned source's credential was revoked or reassigned | List monitors. Check the router's source assignment |
| 403 | Missing permission, or multi-factor authentication required | Grant `events.read` (and `entities.read` for owned records) |
| 422 | Bad time, `from` not before `to`, `source` not one of the two values, or a cursor sent with `from`, `to`, `source` or `vantage` | Fix the query |
| 429 | The page exceeds the tenant's query budget | Lower `limit` |
| Empty list with `no_retained_points` | No record in range, or owned history before the monitor existed | Widen `from`, or wait for the next change |
| `unknown` RPKI posture | No current validator export, or ambiguous origin | Supply or refresh the validator export |

## See also

[BGP and routing monitoring](bgp.md) · [BGP prefix visibility](bgp-prefix-visibility.md) ·
[BMP session history](bgp-session-history.md)
