# RUM convergence

> - **Kind:** Concept
> - **What it is:** How probectl measures what real visitors' browsers experience ([RUM](glossary.md#rum), real user monitoring), accepts those measurements through a public beacon endpoint, and compares them with its synthetic tests to give one verdict per application and host.
> - **Why it exists:** A synthetic test tells you a robot cannot reach a page. It does not tell you whether people are hurt. RUM tells you what people saw, but a RUM key sits in public page source, so RUM alone is weak evidence. Joining the two planes answers the question an on-call engineer has: are real users affected?
> - **Use it when:** You instrument a website with the probectl script, you enable the beacon endpoint on a [control plane](glossary.md#control-plane), you review what the endpoint accepts and refuses, or you need to explain a verdict.
> - **Read before:** [Digital experience](features/digital-experience.md), for where RUM sits next to synthetic, endpoint and voice monitoring.
> - **Read after:** [Browser synthetic](browser-synthetic.md), the synthetic half of the join, and [Configuration](configuration.md#rum-convergence), for the three `PROBECTL_RUM_*` keys and their defaults.

## What RUM is, and what the verdict means

**RUM** measures page loads and errors in the browsers of the people who visit
your site. A **synthetic** test is a scheduled probe that fetches the same page
from a probectl [sensor](glossary.md#sensor) on a timer. The two see different
things. The probe sees reachability from one place. The visitors see the page
that reached them.

probectl joins the two on the **host name**: a RUM beacon reports the host of
the page, and an `http`, `https` or `browser` synthetic result reports the host
it tested. For each (application, host) pair the engine in
[`internal/rum/engine.go`](../internal/rum/engine.go) produces one
**convergence verdict**:

| Verdict | RUM plane | Synthetic plane | What it means |
| --- | --- | --- | --- |
| `healthy` | not degraded | not degraded, or not observed | Nothing to report. |
| `user_impact_confirmed` | degraded | degraded | Both planes see trouble. This is the only verdict that raises a signal. |
| `synthetic_only_no_user_impact` | not degraded | degraded | The probe fails and no real-user impact was observed: only the synthetic path is failing. |
| `user_only_synthetic_blind` | degraded | not degraded, or not observed | Users are hurt and no probe covers it. The RUM view shows it. It does not page. |

The wording is deliberate. The verdicts describe what probectl observed, not
the state of the world.

When a pair moves into `user_impact_confirmed`, the engine raises one warning
[incident](glossary.md#incident) signal of kind `rum.user_impact_correlated`
(plane `rum`). The signal is **latched**: the pair raises it once, and raises it
again only after the pair has returned to `healthy`. The engine raises nothing
for the other three verdicts. A RUM app key is public, so anyone can replay
beacons with it. RUM alone is therefore a blind-spot indicator, not proof, and
the endpoint labels it `evidence_trust: "rum_only_low_trust"`. A confirmed pair
is labelled `synthetic_corroborated`. The tests that pin this behaviour are
`TestUserImpactConfirmedCorrelation`, `TestUserOnlyBlindSpotIsVisibleButNotPaged`
and `TestRecoveryReArms` in
[`engine_test.go`](../internal/rum/engine_test.go).

## How it works

A **beacon** is one small [HTTP](glossary.md#http) (Hypertext Transfer Protocol) POST that the page's script sends once per page
view, as the visitor leaves the page. It carries timings, an error count and the
page path. The script needs no reply.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  B[browser script<br/>consent-gated, path-only] -->|POST /ingest/rum| H[beacon ingest<br/>key to tenant, redact, cap, rate-limit]
  H -->|canonical Result| T[(probectl.rum.events)]
  T --> P[result pipeline to time-series database<br/>rum.* metrics]
  T --> C[RUM consumer]
  N[(probectl.network.results)] -->|http/https/browser outcomes| C
  C --> E[rum.Engine<br/>per-tenant verdicts]
  E -->|latched signals| I[incidents]
  E -->|snapshot per caller| API[GET /v1/rum]
  API --> UI[Endpoints page, RUM card]
```

The path of one beacon, in order:

1. **The script sends it.** [`web/public/probectl-rum.js`](../web/public/probectl-rum.js)
   posts the beacon with `navigator.sendBeacon` when the page is hidden or
   unloaded. It only sends after your page calls `window.probectlRUM.consent()`.
2. **The control plane checks it.** `POST /ingest/rum`
   ([`rumapi.go`](../internal/control/rumapi.go)) runs the checks in
   [Ingest hardening](#ingest-hardening-guardrail-12) in a fixed order and stops
   at the first failure. Nothing it refuses reaches the
   [message bus](glossary.md#message-bus).
3. **It becomes a canonical result.** `rum.ToResult`
   ([`beacon.go`](../internal/rum/beacon.go)) turns the beacon into probectl's
   one result format, with `canary_type: "rum"`. The [tenant](glossary.md#tenant) comes from the app
   key's registry entry. The timestamp is the server's receive time.
4. **It is published.** `publishRUMEvent`
   ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go)) looks up the
   tenant's bus namespace and publishes on `probectl.rum.events`
   ([`bus.go`](../internal/bus/bus.go)). If the namespace lookup fails, the
   publish fails and the endpoint answers `503`.
5. **Two consumers read it.** The result pipeline drains the topic into the
   time-series database, which is where the `rum.*` metrics come from
   ([`pipeline/consumer.go`](../internal/pipeline/consumer.go)). The RUM
   consumer feeds the engine.
6. **The engine joins the planes.** The same consumer also receives every
   `http`, `https` and `browser` synthetic result and files it under the
   result's server address. The engine keeps all of this in memory, per tenant,
   with no database of its own. A control-plane restart empties it.
7. **You read it.** `GET /v1/rum` returns the calling tenant's snapshot. The
   [Endpoints page](../web/src/routes/EndpointsPage.tsx) shows it as the RUM
   card, and `probectl rum summary` prints it
   ([`surfaces.go`](../internal/cli/surfaces.go)).

## Turn it on: one example, start to finish

The example uses a shop at `shop.example.com`, an application named
`storefront`, and the app key `pk_storefront`. `<tenant-id>` stands for the ID of
the tenant that owns the shop.

**1. Register the key on the control plane.** Set these two variables in the
control plane's environment. On the [trial](getting-started.md) that is the file
`deploy/compose/trial.env`, and the second one starts with the entry of the sample
shop from `trial-defaults.env` if you want to keep it:

```sh
PROBECTL_RUM_ENABLED=true
PROBECTL_RUM_APPS='pk_storefront=<tenant-id>/storefront;origins=https://shop.example.com;hosts=shop.example.com'
```

Each entry reads `key=tenant/app`, followed by optional `;name=value` options.
Separate several entries with commas, and separate several values inside one
option with `|`. [Configuration](configuration.md#rum-convergence) lists the
keys and their defaults. Startup stops with an error in these cases, among
others (`BuildRUM`, [`rumapi.go`](../internal/control/rumapi.go), and the
config loader, [`config.go`](../internal/config/config.go)):

- `PROBECTL_RUM_ENABLED` is set and `PROBECTL_RUM_APPS` is empty;
- an entry is not `key=value` (the config loader refuses it), has no tenant, has
  an option that is not `name=value`, or has an option other than `origins` and
  `hosts`;
- an `origins=` or `hosts=` value is invalid (for example an `http` origin that
  is not loopback, or a host with a port);
- the deployment profile is `multi-tenant` or `regulated` and an entry has no
  `origins=`.

Startup refuses a bad registry because a wrongly bound key could file beacons
under the wrong tenant. The `single` profile allows an entry without `origins=`.

**2. Host the script and add it to your pages.** The repository holds the script
at `web/public/probectl-rum.js`. You serve it from an origin you choose
(`assets.example.com` below), or from the control plane:

- **Release image.** The image build runs `npm run build`, which copies
  `web/public/probectl-rum.js` into `web/dist`, and copies `web/dist` into
  `internal/webui/dist`
  ([`Dockerfile`](../deploy/docker/Dockerfile)). The `GET /ui/` handler serves
  any real file in that bundle
  ([`embed.go`](../internal/webui/embed.go), [`server.go`](../internal/control/server.go)),
  so the script is at `https://<control-plane>/ui/probectl-rum.js`.
- **Binary built from source without the UI bundle.** The bundle holds only a
  placeholder `index.html`, and the handler answers that path with
  `index.html`, not the script.

Hosting the file on your own site is an option. Then visitors load nothing from
the control plane except the beacon `POST`.

```html
<script src="https://assets.example.com/probectl-rum.js"
        data-key="pk_storefront"
        data-endpoint="https://probectl.example.com/ingest/rum" defer></script>
<script>
  // run this after your consent banner accepts:
  window.probectlRUM.consent()
</script>
```

The file is not minified: `web/public/probectl-rum.js` is 5,683 bytes, or 2,342
bytes gzip-compressed (measured with `wc -c` and `gzip -c`). No test or build
step enforces a size budget. The script reads `data-key` and `data-endpoint` from its own tag. If either is
missing it does nothing.

The SDK does not wrap application `fetch` or XHR. In an application's existing
failure handler, call `window.probectlRUM.reportFailedRequest()` after consent
to count a failed [API](glossary.md#api) call in this page view. The method accepts no URL, status,
headers or response body, counts nothing before consent or after the page
beacon, and caps the count at 10000. Browsers that do not expose navigation
`responseStatus` cannot contribute a navigation failure automatically.

**3. See what the endpoint accepts.** A visitor who consented leaves a checkout
page. The script sends this body (it is the shape in
[`probectl-rum.js`](../web/public/probectl-rum.js); the values are
illustrative):

```json
{"v": 1, "id": "5f0c2a9e8d7b41c6a3e2b1d0c9f8e7a6", "key": "pk_storefront", "consent": true,
 "host": "shop.example.com", "page": "/checkout/12345", "browser": "chrome",
 "vitals": {"ttfb_ms": 120, "fcp_ms": 900, "lcp_ms": 1800, "cls": 0.02, "inp_ms": 180, "load_ms": 2400},
 "errors": 0, "failed_requests": 0, "sdk": "0.1.1"}
```

The endpoint answers `202` with `{"accepted":true}`. It publishes a result whose
tenant is the key's tenant, whose `url.path` is `/checkout/:id`, and whose
`rum.lcp_ms` metric is `1800`
(`TestToResultCanonicalMapping`, `TestRUMBeaconIngestPublishesUnderVerifiedTenant`).
`id`, `key` and `consent` are not stored.

**4. Read the verdict.** Run `probectl rum summary`, or open `GET /v1/rum` with
a session or token that holds the `metrics.read` permission
([`v1.go`](../internal/control/v1.go)). Until a pair has at least 20 views in
the 15-minute window, its verdict stays `healthy`
([Degradation](#degradation-semantics)). The response has the fields in
[The view](#the-view-get-v1rum).

If the endpoint is off, `POST /ingest/rum` answers `503`, and `GET /v1/rum`
answers `{"rum_running": false}`.

## The beacon contract (schema v1)

The server decodes the body strictly. These are all the fields it accepts.
Any other field refuses the whole beacon. The **Required** column states what
`ParseBeacon` enforces. The OpenAPI schema is stricter: it marks `v`, `key`,
`consent`, `host` and `page` required, while the code turns an absent `page`
into `/`.

| Field | Type | Required | What the server does with it |
| --- | --- | --- | --- |
| `v` | integer | yes (checked) | Must be `1`. Anything else is refused as `invalid_field`. |
| `key` | string | no (but an absent key is unknown, so `401`) | The public app key. It selects the tenant and application, then is dropped. The lookup uses its first 128 characters. |
| `consent` | boolean | yes (checked) | Must be `true`. `false` or absent is refused as `no_consent`. |
| `host` | string | yes (checked) | The page host, lowercased. It is the join key to synthetic results. It may not contain `: / @ ?` `#` or a space, and may not exceed 253 characters. |
| `page` | string | no | The path; absent becomes `/`. The server redacts it again (see [Privacy](#privacy-enforced-server-side-fail-closed)). |
| `id` | string | no | A random per-page-view ID, used only for duplicate detection. It is cut to 128 characters and not stored. |
| `app` | string | no | A fallback application name, used only when the registry entry has none. It is cut to 64 characters. |
| `browser` | string | no | Mapped to `chrome`, `firefox`, `safari`, `edge` or `other`. An empty value becomes `unknown`. |
| `vitals` | object | no | Optional numbers `ttfb_ms`, `fcp_ms`, `lcp_ms`, `inp_ms`, `load_ms` (0 to 600000) and `cls` (0 to 100). A vital that is `0` or absent is not stored. |
| `errors` | integer | no | Absent is `0`. JavaScript errors in the view, 0 to 10000. |
| `failed_requests` | integer | no | Absent is `0`. The shipped SDK counts a failed main navigation when the browser exposes `responseStatus`, plus failed API calls that the host explicitly reports after consent. It does not intercept fetch or XHR. Capped at 10000. |
| `sdk` | string | no | The script version, cut to 32 characters. |

(`Beacon` and `ParseBeacon` in [`beacon.go`](../internal/rum/beacon.go); the
OpenAPI description is under `/ingest/rum` in
[`openapi.json`](../internal/control/openapi.json).)

The vitals use the web-vitals names:
`ttfb_ms` is time to first byte, `fcp_ms` and `lcp_ms` are first and largest
contentful paint, `cls` is cumulative layout shift (a unitless score of how much
the page moved while loading), `inp_ms` is interaction to next paint, and
`load_ms` is the full page load.

A view counts as **failed** in the engine when `errors` or `failed_requests` is
above zero (`Success: b.Errors == 0 && b.Failed == 0` in `ToResult`).

The stored result carries these attributes: `rum.app`, `url.path`,
`browser.name`, `rum.sdk` and `rum.signal_trust` (always
`public_beacon_low_trust`). The metrics are `rum.errors`, `rum.failed_requests`
and the `rum.*` vitals. The names follow the [OpenTelemetry](glossary.md#opentelemetry)
conventions where one exists (`url.path`, `browser.name`)
([`otel-mapping.md`](otel-mapping.md) lists probectl's signal names).

## Privacy (enforced server-side, fail closed)

The script limits what it sends, but the server is the trust boundary and
assumes a hostile client. The server enforces these rules in
[`beacon.go`](../internal/rum/beacon.go) and
[`rumapi.go`](../internal/control/rumapi.go):

- **No consent, no ingest.** `consent: true` must be present.
- **Unknown fields are refused.** The decoder is strict, so a body that carries
  `user_id`, `email` or `ip` fails as `malformed` (`TestRUMBeaconIngestRejections`).
- **URLs are redacted again.** `RedactPath` cuts everything from the first `?`
  or `#`, truncates the path to 256 characters, and replaces any segment that
  looks like an identifier with `:id`. The rule covers numbers, hex tokens of 16
  or more characters, segments with `@`, long segments that contain digits, and
  mixed-case tokens of 12 or more characters. The replacement also bounds the
  number of distinct pages, because a time-series database keeps one series per
  distinct value. The test table shows the result
  (`TestRedactPath`):

  | Path in | Path stored |
  | --- | --- |
  | `/checkout?token=abc` | `/checkout` |
  | `/order/12345` | `/order/:id` |
  | `/u/550e8400-e29b-41d4-a716-446655440000` | `/u/:id` |
  | `/users/alice@example.com/orders` | `/users/:id/orders` |
  | `/reset/AbCdEfGhIjKlMnOpQrSt` | `/reset/:id` |
  | `/docs/getting-started` | `/docs/getting-started` |

- **No client address, no user agent.** The result has no field for either. The
  browser family is the only trace of the user agent.
- **Client clocks are ignored.** The stored time is the server's receive time.
- **Rejections are counted and served.** `GET /v1/rum` returns this replica's
  per-tenant counters `rejected_no_consent`, `rejected_malformed`,
  `rejected_invalid_field`, `rejected_origin`, `rejected_host` and
  `rejected_rate_limited`, plus `suppressed_duplicates` for replayed beacon IDs
  acknowledged without a second publish. Unknown app keys and oversized or
  unreadable bodies cannot be bound to a tenant; `/metrics` reports those as
  fixed-reason `probectl_rum_beacon_refusals_total` series without a tenant or
  key label. These counters are process-local and reset on restart; a replica's
  view does not sum sibling replicas. A public key holder can generate attempts,
  so refusal counts are request counts, not proof of real visitor activity.
  The API also returns a coverage note: absence of RUM data
  is not proof of health, because visitors who did not consent and pages without
  the script are invisible.

The script adds its own limits
([`probectl-rum.js`](../web/public/probectl-rum.js),
`web/src/test/rum-sdk-gpc.test.ts`):

- It does not arm when `navigator.doNotTrack` is `"1"`, or when
  `navigator.globalPrivacyControl` (or the legacy `window.globalPrivacyControl`)
  is `true`. The server cannot see these signals, so only the script can honor
  them.
- It sends nothing until `window.probectlRUM.consent()` runs.
  `window.probectlRUM.revoke()` stops later sends.
- It sends the path only, once per page view, when the page is hidden or
  unloaded. It reads no cookies and uses no storage.
- It reads the user agent in the browser to pick one of five family names, and
  does not send the user agent itself.

## Ingest hardening (guardrail 12)

Guardrail 12 ([`guardrails.md`](guardrails.md#g7-12--tls-everywhere-fail-closed))
requires every ingest surface to be authenticated, tenant-scoped and untrusted.
`POST /ingest/rum` is a special case: it is mounted outside the
session-authenticated [API](glossary.md#api) (application programming interface) and declares no security scheme in
[`openapi.json`](../internal/control/openapi.json), because a browser cannot
hold a secret. The **app key is a public routing key, not a credential.** It
ships in page source. The server uses it to pick the tenant and application from
its own registry, to choose a rate-limit bucket, and to apply allow-lists. The
payload never names its own tenant, and the key grants no read access.

The checks run in this order. The first failure ends the request
(`handleRUMBeacon`):

| # | Check | Failure | Counted as |
| --- | --- | --- | --- |
| 1 | The endpoint is enabled and wired. | `503` | none |
| 2 | The body is at most 16 KiB (`MaxBeaconBytes`). | `413` | none |
| 3 | The key is in the registry. A missing key is unknown. | `401` | none |
| 4 | If the entry has `origins=`, the request `Origin` header matches one. A missing `Origin` fails. | `403` | `invalid_field` |
| 5 | The key's token bucket has a token. | `429`, header `Retry-After: 60` | none |
| 6 | The strict parse succeeds (consent, schema, bounds). | `400` | `no_consent`, `malformed` or `invalid_field` |
| 7 | If the entry has `hosts=`, the beacon host matches one. | `403` | `invalid_field` |
| 8 | The `id` is not a duplicate. | `202` with `"duplicate":true`, not published | none |
| 9 | The bus accepts the publish. | `503` | none |

The table lists the ordered checks. Two more failures can occur: a `400`
(`cannot read request body`) when reading the body fails, and a `500`
(`cannot encode beacon`) when the result cannot be encoded.

A success is `202` with `{"accepted":true}`. Error bodies use the standard
[error envelope](configuration.md#error-envelope). Counters for refused
beacons attach to the tenant that owns the key, because check 3 reads the key
before the strict parse does.

- **Origin allow-list.** `origins=https://shop.example.com|https://www.shop.example.com`
  accepts beacons only from those origins. Each origin must be `https`, with no
  path, query or fragment. Plain `http` is accepted only for `localhost` and
  loopback addresses. The `multi-tenant` and `regulated` deployment profiles
  require `origins=` for every key. Without `origins=`, the `single` profile
  accepts any origin.
- **Host allow-list.** `hosts=shop.example.com|www.shop.example.com` accepts
  beacons only for those hosts. Each entry is a bare host: no scheme, port, path
  or `@`. It binds a leaked key to your real sites, so the key cannot file
  beacons for other hosts. Without `hosts=`, the engine still protects the real
  host: it holds at most 64 (application, host) slots per tenant, and it
  reclaims a slot whose 15-minute window has emptied. A flood of forged hosts
  therefore stops hiding the real host once the flood stops
  (`TestForgedHostFloodDoesNotPermanentlyHideRealHost`).
- **Duplicate detection.** The server remembers `tenant|app|id` for 10 minutes,
  up to 65,536 entries per control-plane process. It accepts a repeat and does
  not publish it. When the table is full, the server drops expired entries first.
  If it is still full, it clears the table. A duplicate still spends a
  rate-limit token, because the rate limit runs first. The cache is per process,
  so two control-plane replicas do not share it
  (`TestRUMBeaconDedupeIDDropsReplay`).
- **Rate limit.** Each key has a **token bucket**: a bucket that holds the
  per-minute limit in tokens, refills at that rate, and spends one token per
  beacon. An empty bucket answers `429`. The bucket is per key and per process.
  A limit of `0` turns the limit off. The key sets
  `PROBECTL_RUM_RATE_PER_MIN`
  ([Configuration](configuration.md#rum-convergence)).
- **Cross-origin permission.** Browsers apply **CORS** (cross-origin resource
  sharing) rules to a page that calls another site. With no `origins=` list, the
  endpoint answers `Access-Control-Allow-Origin: *`. With a list, it echoes only
  an allowed origin and sends no header for others. The script sends a
  `text/plain` body, which a browser does not preflight. `OPTIONS /ingest/rum`
  still answers the preflight for other callers. It always allows `*`, because
  the key is inside the body and is not available yet. The per-key list is
  enforced on the `POST` (`TestRUMBeaconCORSAllowList`).

The endpoint is write-only. No beacon response echoes payload content, and the
endpoint reads no cookie or credential.

## Degradation semantics

The engine keeps a 15-minute window per (application, host). It judges each
plane separately, then combines them with the table at the top.

| Plane | Degraded when |
| --- | --- |
| RUM | At least 20 views in the window **and** (the share of failed views is at least 10% **or** the 75th-percentile LCP is at least 4000 ms) |
| Synthetic | At least 2 results for the host in the window, and at least half failed |

The **75th percentile** (p75) is the value at the three-quarter position of
the views sorted from fastest to slowest (`sorted[len*3/4]`), so about three
quarters of the views are at or below it. 4000 ms is the web-vitals "poor" line for LCP. A trickle of views never
counts as degraded (`TestMinViewsGateNoVerdictFromTrickle`). A host counts as
*synthetic observed* when any result for it is in the window. Only `http`,
`https` and `browser` results count (`webFacing` in
[`rumapi.go`](../internal/control/rumapi.go)). Every other type is ignored.

The engine bounds its memory per tenant
([`engine.go`](../internal/rum/engine.go)):

| Limit | Value | When it is reached |
| --- | --- | --- |
| Application and host pairs | 64 | A new pair is dropped until an aged-out pair frees a slot. |
| Pages per pair | 256 | Further pages count under `(other)`. |
| Views kept per page | 128 | The oldest views drop first. |
| Synthetic hosts | 256 | Results for further hosts are dropped. |
| Synthetic results kept per host | 64 | The oldest drop first. |

## The view: `GET /v1/rum`

The response is the calling tenant's snapshot only. It holds:

- `rum_running`, and the three below when it is `true`;
- `apps`: one entry per pair with at least one view in the window, with
  `window_views`, `error_rate`, `p75_lcp_ms`, `p75_ttfb_ms`, `rum_degraded`,
  `synthetic_observed`, `synthetic_degraded`, `verdict`, `evidence_trust` and a
  `pages` list;
- `privacy`: `consent_required`, `url_redaction`, `ip_stored`, the six
  tenant-attributed rejection counters, `suppressed_duplicates` and
  `accepted_page_views`;
- `coverage_notes`.

`evidence_trust` is `observed` for `healthy`, `synthetic_only_annotation` for
`synthetic_only_no_user_impact`, `rum_only_low_trust` for
`user_only_synthetic_blind` and `synthetic_corroborated` for
`user_impact_confirmed` (`evidenceTrust` in `engine.go`).

## Configuration

Three keys control RUM. [Configuration](configuration.md#rum-convergence) is
their home and lists the defaults.

| Key | What it does |
| --- | --- |
| `PROBECTL_RUM_ENABLED` | Opens `POST /ingest/rum` and starts the engine. RUM is an inbound surface, so it is off until you turn it on. |
| `PROBECTL_RUM_APPS` | The key registry. The grammar is in [Turn it on](#turn-it-on-one-example-start-to-finish). |
| `PROBECTL_RUM_RATE_PER_MIN` | The per-key limit in beacons per minute. |

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| Control plane exits at startup naming `PROBECTL_RUM_APPS` | The registry is empty, malformed or lacks `origins=` under `multi-tenant` or `regulated`. | Fix the entry. The message quotes it. |
| Beacons return `401` | The key is not in the registry. | Match `data-key` to a registry key. |
| Beacons return `403` | The page origin or host is not on the key's list. | Add the origin or host, or check for a forged key. |
| Beacons return `400` | No consent, an unknown field or a value out of bounds. | Read `rejected_*` in `GET /v1/rum`. |
| Beacons return `429` | The key exceeded its rate. | Wait the `Retry-After` seconds, or raise the limit. |
| A key is accepted but no pair appears | The pair has no views in the last 15 minutes, or the engine's table is full. | Send traffic, and set `hosts=` on the key. |
| A pair shows `user_only_synthetic_blind` and no incident | By design: RUM alone raises no signal. | Add an `http`, `https` or `browser` test for the same host. |
| `rum_running` is `false` | RUM is not enabled on this control plane. | Set `PROBECTL_RUM_ENABLED` and `PROBECTL_RUM_APPS`. |

## What RUM does not do

RUM here is page-level vitals and errors, joined with synthetic results. It
has no traces, no session replay and no user-journey reconstruction. The strict
beacon schema is what lets the server enforce the privacy rules above, and a
richer payload would weaken them.
