# Change intelligence and change-to-incident correlation

> - **Kind:** Reference
> - **What it is:** The contract for how probectl receives change events (deploys, commits, configuration and route changes), ranks them as candidate causes of an [incident](glossary.md#incident), and compares measurements before and after one change.
> - **Why it exists:** Most outages follow a human change, so an operator needs the change next to the incident. The inbound webhook that carries those changes is open to the internet, so its security checks must be written down where a reviewer can check them.
> - **Use it when:** You connect a continuous-integration (CI) system, Git host or automation tool (such as an infrastructure-as-code, IaC, apply) to probectl, review the webhook's security, or ask what changed before an incident.
> - **Read before:** [Topology and change](features/topology-and-change.md) — the overview that explains where change intelligence sits next to the topology graph.
> - **Read after:** [AI root cause](ai-rca.md) — how the root-cause analysis uses the change evidence.

Most outages have a human cause: someone deployed, edited a configuration or
applied infrastructure code. probectl receives those *change events* from the
systems that already record them, normalizes them into one shape and keeps a
per-tenant **change timeline**. It then answers the question that resolves most
outages: "what changed?"

A change is **context, not an alarm**. A deploy is a candidate cause. probectl
shows it, scores it and cites it when an incident opens nearby. The [API](glossary.md#api)
contract states that change events are context and never automatic remediation
([`openapi.json`](../internal/control/openapi.json) line 1294). Alerts are a
separate path: see [Alerting](alerting.md) for what raises an
[alert](glossary.md#alert).

The pure logic (normalizers, scoring) lives in
[`internal/change`](../internal/change/model.go), which has no datastore, bus or
HTTP-server dependency. The Hypertext Transfer Protocol ([HTTP](glossary.md#http)) receiver and the readers live in
[`internal/control/change.go`](../internal/control/change.go).

## How it works

```mermaid
flowchart LR
  subgraph senders["Change senders (each delivery is signed)"]
    GH["GitHub\nX-Hub-Signature-256"]
    GL["GitLab\nX-Gitlab-Token"]
    CI["CI / IaC / automation\nX-Probectl-Signature"]
  end
  senders -->|"POST /ingest/changes/{provider}/{id}"| WH["Webhook handler"]
  WH -->|"unknown id, bad signature"| X["401, nothing stored"]
  WH -->|"verified"| STORE[("change_events\ntenant-scoped")]
  STORE --> TL["GET /v1/changes\nchange timeline"]
  STORE --> RANK["GET /v1/incidents/{id}/changes\nscored ranking"]
  STORE --> RCA["Incident RCA\nyes/no subject match"]
  STORE --> FX["GET /v1/changes/{id}/effects\nbefore and after"]
```

The handler runs these steps in order
([`change.go`](../internal/control/change.go)):

1. Read the body, capped at 1 MiB, for every credential ID.
2. Look up the credential named by `{id}` and check the URL `{provider}` against it.
3. Verify the signature or token and required delivery ID.
4. Refuse an authenticated delivery if the credential's [tenant](glossary.md#tenant) is suspended or offboarded.
5. Compute a fingerprint of the exact authenticated bytes and normalize the body into change events.
6. In one tenant transaction, record the delivery, store each event and append an audit event.
7. Reply `202 Accepted`.

## Security model (the webhook is an inbound attack surface)

A **webhook** is a request that a sender (GitHub, your CI) makes to a URL you
gave it, whenever something happens. Anyone on the internet can send a request
to that URL, and what is stored there feeds the root-cause analysis ([RCA](glossary.md#rca)). So
probectl treats every delivery as untrusted until it passes the checks below.
Guardrail [G7-12](guardrails.md) requires every ingest surface to be
authenticated, tenant-scoped, signature-verified where senders sign, and to
treat its input as untrusted. Guardrail
[G7-1](guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) puts
tenant isolation outermost, and guardrail
[G7-7](guardrails.md#g7-7--audit-everything) requires an audit record.

| Check | What the code does | Evidence |
| --- | --- | --- |
| Route is not session-authenticated | The route is mounted outside `/v1`. Cookie sessions and application programming interface ([API](glossary.md#api)) bearer tokens do not authorize it. Each delivery authenticates itself. | [`openapi.json`](../internal/control/openapi.json) line 1294; [`server.go`](../internal/control/server.go) lines 719-724; OpenAPI description of `/ingest/changes/{provider}/{id}` |
| Rate limit | A per-client-IP key and a per-credential-ID key throttle the route. A rejected authentication counts against both keys. A throttled request gets `429` with `Retry-After`. | [`authlimit.go`](../internal/control/authlimit.go) lines 112-150 |
| Credential lookup | `{id}` must be a configured credential and `{provider}` must match its provider. | [`change.go`](../internal/control/change.go) |
| One identical `401` | An unknown ID, a provider mismatch, an unknown provider, a bad or missing signature and a missing delivery ID all return the same `401` with the same message, `webhook authentication failed`. The response cannot tell a valid ID from an invalid one, including when its tenant is suspended. | [`change.go`](../internal/control/change.go), [`webhook_lifecycle_oracle_test.go`](../internal/control/webhook_lifecycle_oracle_test.go) |
| Tenant state | An authenticated delivery for a suspended or offboarded tenant gets `403` before normalization or storage. The check uses the credential's tenant, never the payload's. | [`change.go`](../internal/control/change.go); [`tenantstatus.go`](../internal/control/tenantstatus.go) |
| Body cap | The handler reads at most `changeWebhookMaxBody` bytes, 1 MiB, for known and unknown IDs alike. A larger body gets `413` in both cases. | [`change.go`](../internal/control/change.go) |
| Signature before parsing | `Verify` runs on the raw bytes before `Normalize` parses them. A forged delivery is never parsed, stored or shown to the RCA. | [`change.go`](../internal/control/change.go) |
| Constant-time compare | The comparison time does not depend on content. For equal-length values it is independent of the bytes; for the GitLab token, Go's `subtle.ConstantTimeCompare` returns at once when the lengths differ, so a caller can learn the token's length, not its content. [HMAC](glossary.md#hmac): `crypto.Verify` ends in `hmac.Equal`. GitLab token: `crypto.ConstantTimeEqual` ends in `hmac.Equal`. Handlers never call `crypto/hmac` directly (guardrail G7-3). | [`provider.go`](../internal/change/provider.go) lines 88-97; [`gitlab.go`](../internal/change/gitlab.go) lines 34-40; [`crypto.go`](../internal/crypto/crypto.go) lines 101-103, 159, 161-166; Go standard library `crypto/subtle/constant_time.go` (`ConstantTimeCompare` doc comment) |
| Minimum secret length | A configured secret shorter than 32 bytes is a configuration error, because a short secret on an open route can be guessed online. | [`config.go`](../internal/config/config.go) lines 1062-1067, 2992-2996 |
| Tenant from the credential | The tenant comes from the credential that matched. The generic wire schema has no `tenant_id` field. The store binds each event to the credential's tenant. | [`provider.go`](../internal/change/provider.go) lines 157-170; [`change.go`](../internal/control/change.go) |
| Storage-layer isolation | `change_events` and `webhook_deliveries` carry a per-tenant [RLS](glossary.md#rls) policy that the database applies even when handler code is wrong. | [`0017_change_events.sql`](../migrations/0017_change_events.sql) lines 36-39; [`0051_webhook_deliveries.sql`](../migrations/0051_webhook_deliveries.sql) lines 25-26 |
| Replay | Two keys mark a delivery as seen. See [Replay handling](#replay-handling). | [`changes.go`](../internal/store/changes.go) lines 41-48 |
| Audit | The first sighting of a delivery appends the tenant audit event `change.ingest`. A duplicate appends nothing. | [`change.go`](../internal/control/change.go) |

Details that matter when you review the table:

- **The body is read before it is verified.** The cap bounds what an
  unauthenticated caller can make the server buffer. The 401 comes before any
  JSON parsing.
- **The `403` for a suspended tenant follows authentication.** An unsigned
  request to a known inactive credential returns the same `401` as an unknown
  ID. The lifecycle state is revealed only to a sender that proves the
  credential's signature or token.
- **Transport security.** Guardrail G7-12 requires Transport Layer Security ([TLS](glossary.md#tls)) on every listener. This
  page does not restate listener settings. [Configuration](configuration.md)
  owns them.
- **FIPS-swappable crypto.** Every comparison goes through `internal/crypto`,
  so a Federal Information Processing Standards ([FIPS](glossary.md#fips)) 140 module can replace the primitives without touching the handler.

### Replay handling

A captured delivery can be sent again. probectl stops that in two ways.

1. **Dedupe ledger.** Before it writes any change or audit row, the handler
   records the delivery in `webhook_deliveries`. The ledger uses two keys, both
   scoped to tenant, credential and provider: the provider's delivery ID, and a
   Secure Hash Algorithm 256 ([SHA-256](glossary.md#sha-256)) fingerprint the server computes from the exact signed body
   ([`change.go`](../internal/control/change.go) lines 93-97;
   [`changes.go`](../internal/store/changes.go) lines 41-48, 101-158). Because the
   fingerprint covers the bytes the signature covered, a replay that only changes
   the delivery-ID header is still caught. A replay returns `202` with
   `"duplicate": true`. The ledger only bumps `duplicate_count` and `last_seen_at`; no change row or audit row is written ([`changes.go`](../internal/store/changes.go) lines 121-125, 147-150).
2. **Freshness window (generic only).** A generic delivery carries a timestamp
   inside the signed bytes. The timestamp must be within five minutes of the
   server clock, in either direction
   ([`provider.go`](../internal/change/provider.go) lines 115, 119-147).

GitHub and GitLab deliveries carry no signed timestamp, so only the ledger stops
their replay. The ledger records a delivery only when it produced at least one
event ([`change.go`](../internal/control/change.go) line 106).

### Known gaps

- A GitLab token is a shared secret in a header. It is not bound to the body, so
  anyone who captures one delivery can send a different body with the same token.
  The ledger does not stop that, because the fingerprint of a new body is new.
  Treat the token as a credential and keep it off logs and proxies you do not trust.

## Providers & signatures

| Provider | `provider` in the URL | Delivery ID header | Signature header | Scheme | Events normalized |
| --- | --- | --- | --- | --- | --- |
| probectl, CI, IaC | `generic` | `X-Probectl-Delivery` | `X-Probectl-Signature: sha256=<hex>` and `X-Probectl-Timestamp` | HMAC-SHA256 over `<timestamp>.<body>`; timestamp within five minutes | probectl schema: one object, an array, or `{"events":[...]}` |
| GitHub | `github` | `X-GitHub-Delivery` | `X-Hub-Signature-256: sha256=<hex>` | HMAC-SHA256 over the body | `push` becomes `commit`; `deployment` and `deployment_status` become `deploy` |
| GitLab | `gitlab` | `X-Gitlab-Event-UUID`, then `X-Gitlab-Webhook-UUID` | `X-Gitlab-Token: <token>` | shared token compared in constant time; **not** an HMAC | `Push Hook` becomes `commit`; `Deployment Hook` becomes `deploy` |

GitHub and GitLab choose the event type from a second header: `X-GitHub-Event` for GitHub and `X-Gitlab-Event` for GitLab. Without it, a verified delivery yields zero events and returns `202` with `accepted: 0` ([`github.go`](../internal/change/github.go) lines 39-50; [`gitlab.go`](../internal/change/gitlab.go) lines 46-55).

Evidence: generic [`provider.go`](../internal/change/provider.go) lines 108-130;
GitHub [`github.go`](../internal/change/github.go) lines 18-50; GitLab
[`gitlab.go`](../internal/change/gitlab.go) lines 19-55.

**HMAC** (hash-based message authentication code) is a signature computed over
the body with a shared secret. Only a holder of the secret can produce it, so
the handler checks it the way you check a wax seal before opening an envelope.
**GitLab is different.** GitLab sends the secret itself in `X-Gitlab-Token`.
probectl compares it with the configured secret in constant time. It does not
verify an HMAC for GitLab ([`gitlab.go`](../internal/change/gitlab.go) lines 18-40).

Rules common to all providers:

- An empty secret or an empty signature header fails verification
  ([`provider.go`](../internal/change/provider.go) lines 88-97; `gitlab.go` line 36).
- The signature header is hex after an optional `sha256=` prefix. A value that
  does not decode as hex fails ([`provider.go`](../internal/change/provider.go) lines 92-95).
- A delivery ID is at most 256 bytes and contains no carriage return or line
  feed. A longer or malformed ID is a `401` ([`provider.go`](../internal/change/provider.go) lines 67-84).
- A verified delivery whose event type probectl does not model (a GitHub `ping`,
  a GitLab event other than push or deployment) yields zero events. It is not an
  error ([`github.go`](../internal/change/github.go) lines 39-50).
- A verified delivery whose body cannot be parsed returns `400`
  ([`change.go`](../internal/control/change.go) lines 99-102).

What each provider fills in:

| Source | `kind` | `target` (correlation anchor) | `occurred_at` |
| --- | --- | --- | --- |
| GitHub push | `commit` | repository full name | head commit timestamp |
| GitHub deployment | `deploy` | host of `environment_url` | deployment `created_at` |
| GitLab push | `commit` | project path | time of receipt (the payload has no push timestamp) |
| GitLab deployment | `deploy` | host of `deployable_url` | time of receipt |
| generic | the sender's `kind`, or `other` if it is not in the declared list | the sender's `target` | the sender's `occurred_at`, or time of receipt |

Evidence: [`github.go`](../internal/change/github.go) lines 72-128,
[`gitlab.go`](../internal/change/gitlab.go) lines 71-127,
[`provider.go`](../internal/change/provider.go) lines 172-180,
[`model.go`](../internal/change/model.go) lines 91-120.
An `occurred_at` more than 15 minutes in the future is replaced by the receipt
time, and the event gets the attributes `occurred_at_clamped=true` and
`original_occurred_at`, so a bad sender clock cannot distort later windows.

### Sending a generic change

The generic provider is the path for network automation, CI, infrastructure as code (IaC), [Terraform](glossary.md#terraform) and
Atlantis. It carries an explicit `target` or `prefix`, so a deploy can be tied
to the host or netblock it touched. This example uses one tenant, one webhook
ID (`deploys`) and one change all the way through.

1. **Configure the credential.** Set `PROBECTL_CHANGE_WEBHOOKS` to
   `deploys:<tenant-id>:generic:<secret>`. The secret must be at least 32 bytes.
   [Configuration](configuration.md#change-intelligence) owns the key, its
   format and its defaults.
2. **Sign the body.** The signature covers the timestamp, a dot, and the exact
   bytes you send. With fixed worked values:

   ```sh
   SECRET='example-webhook-secret-do-not-reuse-0001'
   TS=1790000000
   BODY='{"kind":"deploy","title":"deploy payments-api to prod","target":"api.example.com","actor":"ci","ref":"abc123"}'
   printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.*= /sha256=/'
   ```

   Output of that command at this commit:

   ```text
   sha256=ad5a6585b6945132fe5ec8803315025feee38b4011d549c33e0293fe159e5094
   ```

3. **Send it.** For a real delivery use `TS=$(date +%s)`, because the server
   rejects a timestamp more than five minutes from its clock. Send the same
   bytes you signed:

   ```text
   POST /ingest/changes/generic/deploys
   X-Probectl-Delivery: <stable-delivery-id>
   X-Probectl-Timestamp: <unix-seconds>
   X-Probectl-Signature: sha256=<hmac-sha256(secret, timestamp + "." + body)>

   {"kind":"deploy","title":"deploy payments-api to prod",
    "target":"api.example.com","actor":"ci","ref":"abc123"}
   ```

4. **Read the reply.** A verified delivery returns `202 Accepted` with a JavaScript Object Notation (JSON)
   object that has the keys `accepted` (events stored), `provider` and
   `duplicate` ([`change.go`](../internal/control/change.go) line 141). A
   replay returns `202` with `"duplicate": true` and `"accepted": 0`. A verified
   delivery with no events (for example a GitHub `ping`) returns `"accepted": 0`.

A generic body needs a `title` on each event. An entry without one is skipped.
A single object without one is a `400`
([`provider.go`](../internal/change/provider.go) lines 182-213).

If a request fails, use this table.

| You see | Cause |
| --- | --- |
| `401` `webhook authentication failed` | Unknown ID, wrong provider in the URL, wrong secret or token, stale timestamp (generic), or a missing or malformed delivery ID. The reply never says which. |
| `400` `cannot parse change payload` | The signature was valid but the body did not parse. |
| `403` | The credential's tenant is suspended or offboarded. |
| `503` | The tenant's lifecycle state could not be read, or the tenant is quarantined ([`tenantstatus.go`](../internal/control/tenantstatus.go) lines 154-167; [`errors.go`](../internal/control/errors.go) lines 133-139). |
| `413` | The body is over 1 MiB. |
| `429` with `Retry-After` | The throttle tripped. Wait, then resend. A resend of the same body is a duplicate and writes nothing new (see [Replay handling](#replay-handling)). |
| `500` `change ingestion requires a database` | The [control plane](glossary.md#control-plane) runs without its database ([`change.go`](../internal/control/change.go) lines 107-109). |

Generated software development kit (SDK) clients must supply the provider's authentication and delivery
headers, and must sign the exact serialized bytes the transport sends.

## The change event

Every source is normalized onto one record, `change.Event`
([`model.go`](../internal/change/model.go) lines 60-81):

| Field | Meaning |
| --- | --- |
| `id`, `tenant_id` | Assigned by the store; the tenant is always the credential's. |
| `source` | `generic`, `github`, `gitlab`, `probectl-device-config`, `probectl-path` or `probectl-owned-bgp`. |
| `kind` | `deploy`, `config`, `route`, `iac`, `commit`, `release` or `other`. |
| `title`, `summary` | What happened, in words. |
| `target` | The host, service or Internet Protocol ([IP](glossary.md#ip)) address the change touched. A correlation anchor. |
| `prefix` | The address range, written in [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) notation, that the change touched, such as `203.0.113.0/24`. A correlation anchor. |
| `actor`, `ref`, `url` | Who, which commit or deploy ID, and a link back to the source. |
| `attributes` | Free-form string map. |
| `config` | A read-time pointer to a pair of redacted device configuration snapshots. Never persisted on the event. |
| `routing` | An original owned-router reference. See below. |
| `occurred_at`, `received_at` | When it happened, and when probectl stored it. |

`target` and `prefix` tie a change to an incident. A change with neither anchor
appears on the timeline, but it correlates only to an incident that has no
target and no prefix ([Correlation](#correlation-avoid-drowning-in-changes)).

## Owned routing observations (preview)

probectl's own [BMP](glossary.md#bmp) receiver (Border Gateway Protocol ([BGP](glossary.md#bgp)) Monitoring Protocol, the
router-to-collector stream) writes change events for routes it observes. This
section covers how those events are stored and read. The receiver itself is in
[BGP and routing monitoring](bgp.md).

- **What is appended.** The routing writer appends one change event per
  accepted announcement, withdrawal and selected-route update, in the same
  transaction as the routing update. A batch with no route updates appends
  nothing ([`routing_change_writes.go`](../internal/store/routing_change_writes.go) lines 19-29).
- **Replay appends nothing.** A repeated batch with the same sequence and digest
  returns `replayed` before the append runs
  ([`bgp_routing_updates.go`](../internal/store/bgp_routing_updates.go) lines 336-340, 367).
- **History survives coalescing.** Repeated updates to one prefix in a batch keep
  their zero-based `update_index`. The routing table's final-state coalescing
  does not erase them
  ([`routing_change_writes.go`](../internal/store/routing_change_writes.go) lines 55-57).
- **What a record keeps.** The `routing` reference holds the canonical and
  original context and router, the view, generation, a decimal `sequence`, the
  batch digest, the source observation time, the address family, whether a path
  ID was present, and the prior-route, path-changed and attributes-changed flags
  ([`route.go`](../internal/change/route.go) lines 24-45). A decimal string keeps
  JavaScript from rounding a large sequence.
- **Selected routes.** Only the `loc_rib` view and the `operator_loc_rib` view
  can produce `selected_route_update`, and only when the prior route was present
  and the path or attributes changed
  ([`route.go`](../internal/change/route.go) lines 76-79). Each event's summary says
  `no forwarding-state claim`: an observed update is not proof of the router's
  forwarding table ([`routing_change_writes.go`](../internal/store/routing_change_writes.go) line 96).
  A prior route that was never observed stays unknown (`prior_present=false`).
- **Generic webhooks cannot forge it.** The store refuses a create call whose
  source is `probectl-owned-bgp`, and the generic provider always stamps its own
  source ([`changes.go`](../internal/store/changes.go) lines 79-84;
  [`provider.go`](../internal/change/provider.go) lines 172-180).
- **Private source detail stays private.** The original source envelope lives in a
  separate column. The timeline query selects only the public `routing`
  reference ([`changes.go`](../internal/store/changes.go) lines 50-51;
  [`routing_change_sources.go`](../internal/store/routing_change_sources.go) lines 24-35).
- **Reads re-check authority.** A read or final publication checks the exact
  retained record, the current source assignment and selector, the active
  identities, and the user's or credential's current grants. Names and prefixes
  never grant access across contexts
  ([`routing_change_sources.go`](../internal/store/routing_change_sources.go) lines 98-113;
  [`routing_change_authority.go`](../internal/control/routing_change_authority.go) lines 23-50).
- **Historical certificate policy.** A retained record checks the original
  sender and router credentials as of the original observation and the view's
  birth. It also requires currently live, purpose-bound identities and unchanged
  source assignments ([`bgp_routing_authority.go`](../internal/store/bgp_routing_authority.go) lines 87-98). An
  original certificate that has since expired does not erase a valid record; a
  later revocation, a lost current identity, a source rebind or an erasure still
  refuses publication
  ([`routing_change_historical_integration_test.go`](../internal/store/routing_change_historical_integration_test.go)
  line 23, `TestHistoricalRoutingOriginalExpiryKeepsCurrentIdentityRevocationAndSourceBoundary`).
  The policy does not change live routing or write-credential checks.

The product contract marks the owned-router readers as a preview that is still
pending full real-router qualification
([`product-contract.json`](contract/product-contract.json) line 308, entry F39).

## Reading the timeline

`GET /v1/changes` returns the tenant's change timeline. It needs the
`change.read` permission ([`v1.go`](../internal/control/v1.go) line 88). It merges
stored change events with read-time, content-free projections of device
configuration changes, newest first, with ties broken by ID
([`change_timeline.go`](../internal/store/change_timeline.go) lines 26-56).

| Query parameter | Meaning |
| --- | --- |
| `from`, `to` | Internet date-time timestamps in RFC 3339 form, for example `2026-06-22T14:00:00Z`. The window is half-open: `from` is included, `to` is not. The default window is from 1970-01-01 to now. |
| `limit` | One page size. The default is 200. A page above the resource admission budget gets `413`. |
| `cursor` | The `next_cursor` of the previous page. The cursor fixes the first page's window and grants no access. |

([`change_timeline.go`](../internal/control/change_timeline.go) lines 94-121;
[`change.go`](../internal/control/change.go) line 147.)

The response holds `items`, `change_ingest_configured`, `config_archive_running`,
`effective_limit`, `truncated` and `next_cursor`
([`change_timeline.go`](../internal/control/change_timeline.go) lines 156-159).
`truncated` is true when another page exists. Follow `next_cursor` until it is
empty. A page size bounds one response, never the retained history.

`change_ingest_configured` exists because an empty timeline reads as "nothing
changed". It tells you whether any webhook credential is configured for the
tenant ([`change.go`](../internal/control/change.go) lines 153-171). If it is
`false`, the timeline is empty because nothing can feed it.

The command-line interface (CLI) reads the same route:
`probectl oncall changes --json --query cursor=<next_cursor>`
([`surfaces.go`](../internal/cli/surfaces.go) line 511). A configuration
change carries the identifiers of its exact, already-redacted predecessor pair.
The configuration content itself needs the separate device archive read.

### Web: Incidents → Change timeline

In the web console, open **Incidents**, then **Change timeline**
([`ChangeTimelinePage.tsx`](../web/src/routes/ChangeTimelinePage.tsx)).

1. The window defaults to the last 24 hours (lines 49-52). Set **From** and **To**
   and apply them to choose an explicit observation window (lines 118-141).
2. The page requests 200 rows at a time. **Previous** and **Next** page through
   every retained row using `next_cursor` (lines 60, 166-185).
3. Select a row to see its summary, its target or prefix and, for an owned
   routing change, its original route reference (line 192).
4. A configuration change shows a link to its exact redacted predecessor pair in
   the device plane, with the selected window and a return link back to this page
   (lines 220-240).
5. Changing the tenant, the user, the permissions or the window clears the
   selection ([`ChangeTimelinePage.tsx`](../web/src/routes/ChangeTimelinePage.tsx) lines 32-43).
   If the timeline source is unavailable, the page shows an error and does not
   show a partial history as complete (lines 148-152).

## Correlation (avoid drowning in changes)

The hard part of "what changed?" is not collecting changes. It is not burying the
operator under every deploy of the day. `change.Candidates`
([`correlate.go`](../internal/change/correlate.go) lines 37-71) scores each
recent change the way a detective questions a suspect: were you near the scene
(topology), and were you there right before it happened (time)?

- **Topology proximity.** Exact target match, compared without regard to case,
  scores `1.0`. The change's target IP inside the incident's prefix scores `0.8`,
  and so does the incident's target IP inside the change's prefix. Overlapping
  prefixes score `0.7` (lines 84-98).
- **Time proximity.** A change at the incident's start scores `1.0`. A change a
  full window earlier scores `0` (lines 102-108).
- **Blend.** `score = 0.6 * topology + 0.4 * recency`, rounded to two decimals
  (lines 59-61).

The rules that decide what is dropped (lines 41-58):

- A change must fall within the window before the incident, plus a **five-minute
  skew grace** (`correlationSkew`, line 28). The grace lets a deploy that was
  logged a moment after the incident start, because clocks differ across
  sources, still correlate.
- If the incident has a target or a prefix, a change with no topology match is
  dropped.
- If the incident has neither, every change inside the window passes. Its score
  is `0.4 * recency` and its reason is `recent change`.
- Candidates sort by score, then newest first.
- A change bound to a device configuration or an owned routing reference is
  skipped here. `CandidatesForIdentity` handles it (below).

A change that carries a device-configuration binding or an owned routing
reference joins the ranking through **`change.CandidatesForIdentity`**
([`correlate.go`](../internal/change/correlate.go) lines 159-203). It does this
only when the incident carries both a canonical context ID and a device ID. The
change must match that exact context and device. Display names and addresses
carry no join authority, even when another context reuses them. A routing
change must also overlap the incident's prefix if the incident has one. These
candidates score `0.6 + 0.4 * recency`.

The window comes from `PROBECTL_CHANGE_CORRELATION_WINDOW`.
[Configuration](configuration.md#change-intelligence) owns the key, its format
and its default.

### Two readers use the change timeline

Two parts of probectl read the timeline, and they answer different questions.

| Reader | Question | Test | Evidence |
| --- | --- | --- | --- |
| `GET /v1/incidents/{id}/changes` | Which changes are the likeliest causes, in order? | A **scored ranking**: `change.CandidatesForIdentity` scores each change by topology and recency | [`change.go`](../internal/control/change.go) line 199 |
| The incident RCA's changes source | Which changes concern this incident's subject? | A **yes/no match**: `change.Relevant` keeps a change when it has any topology match with the subject, and gives it no score | [`change.go`](../internal/control/change.go) line 425; [`correlate.go`](../internal/change/correlate.go) lines 77-80 |

**The ranking endpoint.** `GET /v1/incidents/{id}/changes` loads the incident,
reads at most 500 stored changes between `started_at - window` and
`started_at + five minutes` (the clock-skew grace) before merging configuration
projections and ranking them. Later changes cannot use up the stored candidate
limit for an earlier incident
([`change.go`](../internal/control/change.go) lines 177-226;
[`changes.go`](../internal/store/changes.go) lines 160-166). The route needs
`incident.read` ([`v1.go`](../internal/control/v1.go) line 71). Candidates bound
to configuration or routing evidence also need the current grants for that
evidence, including `change.read`, `metrics.read` and `entities.read`
([`config_event_authority.go`](../internal/control/config_event_authority.go) lines
109-150). The reply holds `items`, `correlation_running`, `effective_limit` (500)
and `truncated`. `truncated: true` also means more than 500 stored changes were
inside the eligible window before ranking. Even an empty candidate list can be
incomplete in that case; inspect the tenant's full change timeline.

**The RCA's changes source.** When the incident RCA gathers evidence, it asks
the events source for changes. That source
([`changeEventsSource`](../internal/control/change.go), lines 228-318) reads
stored changes between the question's start and end, which for an incident are
its `started_at` and `last_seen_at`
([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 70-76;
[`changes.go`](../internal/store/changes.go) lines 168-182). It then keeps a
change only if `changeMatches` accepts it. That function calls `change.Relevant`,
a yes/no test that returns true when the topology score is above zero. When the
subject has no target and no prefix, it keeps every change in the window
([`change.go`](../internal/control/change.go) lines 419-426). The source
never reads a tenant from the query. The engine passes the principal's tenant,
and the source opens a tenant-scoped transaction
([`change.go`](../internal/control/change.go) lines 246-247). The incident
evidence export requires `ai.query`, and the events domain requires
`events.read` ([`incidentevidence.go`](../internal/control/incidentevidence.go)
lines 49-58; [`permissions.go`](../internal/ai/permissions.go) lines 14-24).

Because the RCA reads its changes from the incident's own start-to-last-seen
window, it does not apply the ranking endpoint's lookback before `started_at`.
See [Known gaps in the readers](#known-gaps-in-the-readers).

**Topology is the current graph.** The incident RCA reads the topology graph as it
is now, not as it was at the incident. The incident question sets only a start
and an end. It never sets `At`
([`incidentevidence.go`](../internal/control/incidentevidence.go) line 75), and a
zero `At` means "latest" ([`query.go`](../internal/ai/query.go) line 24). The
topology source then reads the latest snapshot for a neighbor query and uses the
current time for a path query
([`source.go`](../internal/ai/source.go) lines 53-66). For a historical graph,
use the `at` parameter that [Topology graph](topology.md) documents.

### Known gaps in the readers

- The ranking endpoint reads at most the newest 500 changes since the window
  start before it scores. On a very busy tenant, older changes inside the window
  may not be scored.
- The RCA's changes source filters by the incident's start-to-last-seen window.
  A deploy that landed before `started_at` is not in that evidence even when the
  ranking endpoint would score it.

## Before and after a change (preview)

`GET /v1/changes/{id}/effects` compares the retained measurements on either side
of one exact change. It exists so you can ask "did latency or loss move when this
change landed?" and get an answer built only from original measurements.

### Request

| Part | Detail |
| --- | --- |
| Route | `GET /v1/changes/{id}/effects` ([`v1.go`](../internal/control/v1.go) line 89) |
| `from`, `to` | Required RFC 3339 timestamps (for example `2026-06-22T14:00:00Z`). Missing or malformed values get `400`. The window must contain the change's own time strictly between them, or the call fails validation ([`change_effects_api.go`](../internal/control/change_effects_api.go) lines 20-26; [`change_effects_service.go`](../internal/control/change_effects_service.go) lines 105-107). |
| `dataseries` | Optional: `auto` (default), `raw` or `rollup` ([`query_plan.go`](../internal/flow/query_plan.go) lines 108-112). |
| Permissions | `change.read`, `flow.read`, `entities.read`, `metrics.read`, `events.read` and `test.read`, all required ([`change_effects_service.go`](../internal/control/change_effects_service.go) lines 56-63). |
| CLI | `probectl oncall change-effects <id> --query from=<time> --query to=<time>`; both bounds are required ([`surfaces.go`](../internal/cli/surfaces.go) line 512). |
| Model Context Protocol ([MCP](glossary.md#mcp)) | The native MCP tool `change_effects` ([`change_effects.go`](../internal/ai/mcp/change_effects.go) line 34). The timeline tool is `changes_list` ([`change_timeline.go`](../internal/ai/mcp/change_timeline.go) line 32). |
| SDK | The generated Go client has `ListChanges` ([`sdk.gen.go`](../pkg/sdk/sdk.gen.go) line 7095) and `GetChangeEffects` ([`sdk.gen.go`](../pkg/sdk/sdk.gen.go) line 7125). |

### How the comparison is built

1. The reader loads the original change in one tenant snapshot. The change time
   `at` is the routing observation time for an owned-router change, otherwise
   the event's `occurred_at` ([`effects.go`](../internal/change/effects.go) lines 11-19).
2. The **before** period is `[from, at)` and the **after** period is `[at, to)`
   ([`change_effects_measurements.go`](../internal/control/change_effects_measurements.go) lines 40-51, 126-134).
3. It finds the tests to compare from the change's own source binding and the
   current explicit source bindings. A shared name or address never becomes
   entity membership ([`effects.go`](../internal/change/effects.go) lines 21-22).
4. It reads the retained Internet Control Message Protocol ([ICMP](glossary.md#icmp)) (ping) measurements for those
   tests and assigns each to the before or after period by its original clock.
5. It sums original packet counts and original round-trip times (RTTs) per
   period and reports them as exact text, not floating point.
6. Before it publishes, it re-reads the source and authority snapshot. If
   membership or the original sources changed, it returns `503` and asks you to
   retry ([`change_effects_service.go`](../internal/control/change_effects_service.go) lines 253-259, 281-313).

### What the measurements are

The agent records one ICMP measurement per execution. Version 3 of that evidence
added the original round-trip times: one monotonic nanosecond value for each
validated reply, plus the execution's duration on the same clock
([`agent.proto`](../proto/probectl/agent/v1/agent.proto) lines 372-382).
The control plane enforces it:

- Version 3 and later must carry `round_trips`, and the count of samples must
  equal the count of replies. A present but empty sample list attests zero
  replies. Every sample must be at most the execution duration, and values must
  fit a signed 64-bit integer
  ([`icmp_measurement.go`](../internal/entity/icmp_measurement.go) lines 45-50, 103-120).
- A version before 3 that carries `round_trips` is rejected (line 121).
- Versions 1 to 4 are accepted. Version 4 adds the egress witness
  ([`icmp_evidence_wire.go`](../internal/agenttransport/icmp_evidence_wire.go) lines 27-33;
  [`icmp_measurement.go`](../internal/entity/icmp_measurement.go) line 19).
- Version 3 and later keep the original execution start and end times with full
  precision. Older versions are truncated to microseconds, the precision of the
  database index ([`icmp_measurement.go`](../internal/entity/icmp_measurement.go) lines 76-84).

**The evidence arrives over mutual TLS ([mTLS](glossary.md#mtls)).** An agent sends measurements to the
agent-transport [gRPC](glossary.md#grpc) (remote procedure call) service. Every connection to that service is
mTLS, and non-mTLS clients are rejected at the TLS layer
([`server.go`](../internal/agenttransport/server.go) lines 98-100). The
service then authenticates the issued certificate's identity, serial number and
revocation state before it accepts the batch
([`entity_evidence.go`](../internal/agenttransport/entity_evidence.go) lines 255-281), and
the tenant comes from the identity parsed out of that certificate ([`peer.go`](../internal/agenttransport/peer.go) lines 53-71, 100-101; [`entity_evidence.go`](../internal/agenttransport/entity_evidence.go) lines 255-271), not from the batch contents.

**Absent means unknown.** On older receipt versions, a missing RTT is unknown
latency. Ordinary bus metrics and timestamps never fill it in
([`icmp_measurement.go`](../internal/entity/icmp_measurement.go) lines 45-46).
The collector's measurement is untrusted metadata attached to sender-bound
evidence. It grants no tenant, agent, test, context or identity authority
(same file, lines 23-25).

### How each execution is counted

An execution is **complete** when the agent requested probes, attempted and
transmitted all of them, had no send errors, finished reading, and was neither
canceled nor failed on I/O
([`change_effects_measurements.go`](../internal/control/change_effects_measurements.go) lines 192-195).

| Case | What happens |
| --- | --- |
| The execution lies wholly inside one period and is complete | It adds to that period's packet counts and loss ratio. |
| The execution is incomplete | It counts as unavailable. Its RTT samples, if it carries any, still count toward latency. |
| The execution **straddles a boundary** (it started before the period's start or finished after its end) | It keeps its citation but is marked `execution_straddles_comparison_boundary`. It counts as unavailable, and neither its packets nor its RTTs go to either side. |
| An older receipt's microsecond-truncated time falls in the boundary's microsecond | The citation is kept, marked `ambiguous_quantized_window_boundary` or `ambiguous_quantized_change_boundary`, and counted as unavailable. |
| No original receipt is retained | The observation is marked `unavailable_original_icmp_observation`. |

Evidence: [`change_effects_measurements.go`](../internal/control/change_effects_measurements.go)
lines 117-134, 207-304. The clock used to place an execution is the original
completion time for version 3 and later, and the indexed time otherwise
(lines 153-162).

### What the response holds

The body is a JSON object with `contract_version` (`probectl.change-effects.v1`),
`preview` (`true`), `original` (the change), `evaluated_at`, `valid_until`,
`before`, `after`, `members`, `tests`, `unresolved_root` and `interpretation`
([`change_effects_service.go`](../internal/control/change_effects_service.go)
lines 32-44, 271-273). The top-level `before` and `after` fields are flow-traffic periods, which is why the route needs `flow.read` ([`change_effects_service.go`](../internal/control/change_effects_service.go) lines 249, 272). Each entry in `tests` has a `before` and an `after`
period with these fields
([`effects.go`](../internal/change/effects.go) lines 32-74):

| Field | Meaning |
| --- | --- |
| `observations` | Every cited execution, with its evidence ID, observation ID, capture digest, original time, packet counts and original RTTs. |
| `packets` | `transmitted`, `replies` and `lost` as decimal strings, summed over complete executions only. |
| `loss_ratio` | Lost over transmitted, an **exact rational string**, present only when at least one packet was transmitted ([`change_effects_measurements.go`](../internal/control/change_effects_measurements.go) lines 164-171). |
| `latency` | `samples`, `sum_nanos`, `minimum_nanos`, `maximum_nanos` and `mean_nanos`. The mean is an exact rational string, never a rounded floating-point value. `timing_source` is `application_monotonic` (lines 178-181). |
| `round_trips` (per observation) | `nanos`, an array of decimal strings, and `execution_nanos`. Nanoseconds are **exact strings** so JavaScript cannot round them (lines 242-245). |
| `loss_coverage`, `latency_coverage` | How much of the period the numbers cover. |
| `complete_executions`, `unavailable_executions` | Counts of the two kinds of execution. |

Coverage values (lines 79-80, 164-189):

| Field | Values and meaning |
| --- | --- |
| `loss_coverage` | `no_retained_observations`; `observed_complete_executions_only`; `partial_observed_execution_coverage` (some executions were unavailable); `unavailable_complete_packet_population` (observations exist, none complete). |
| `latency_coverage` | `no_retained_observations`; `observed_original_round_trips_only`; `partial_original_round_trip_coverage` (some executions had no original RTTs); `no_successful_replies`; `unavailable_original_round_trips`. |

A missing observation, or a missing original RTT, is **unknown, not zero**. The
`interpretation` text in every response says so, and adds that current topology
membership is not historical topology and that an observed difference does not
establish causation.

The reader never truncates a response. The server either returns the whole body
or refuses with an error when it exceeds the response budget
([`change_effects_service.go`](../internal/control/change_effects_service.go)
lines 306-312). A response over the budget returns a validation error (`422`) with the code for a flow query budget
([`explorer_flow.go`](../internal/control/explorer_flow.go) lines 140-141). A snapshot over the admission budget returns `413`
(`change_effects_service.go` lines 193-194). A tenant over its query allowance gets `429` with `Retry-After: 1` in
[`change_effects_api.go`](../internal/control/change_effects_api.go) lines 31-34).

### Web: compare and download

In **Incidents → Change timeline**, select a change and use **Compare original measurements** on the
change's panel. The comparison uses the timeline's `From` and `To`. The page
needs the same six permissions as the route. It shows loss ratio and mean
latency before and after for each test, and shows `Unknown` when a value is
absent. **Download** saves the complete response object as
`probectl-change-<id>-observations.json`
([`ChangeEffects.tsx`](../web/src/routes/ChangeEffects.tsx) lines 44-51, 116-128).
The download is disabled while a request runs, after an error and after
`valid_until` has passed (lines 74-86, 116-117).

## Feeding the RCA

The change timeline is wired in as the AI engine's events evidence source. The
planner sends questions about changes, deploys, releases, rollouts, configuration,
commits or pushes to the events domain
([`planner.go`](../internal/ai/planner.go) lines 257-259), so the RCA retrieves the
relevant changes for the question's subject and cites them. The rules for which
changes it keeps, and the permissions it needs, are in
[Two readers use the change timeline](#two-readers-use-the-change-timeline).

## Configuration

Two keys control change intelligence. [Configuration](configuration.md#change-intelligence)
is their home and lists their format and default.

| Key | What it does here |
| --- | --- |
| `PROBECTL_CHANGE_WEBHOOKS` | Maps each public webhook ID to one tenant, one provider and one secret. The ID is a non-secret URL selector. The secret is the HMAC key or the shared token. Use a different ID and secret for each tenant. |
| `PROBECTL_CHANGE_CORRELATION_WINDOW` | How far before an incident a change counts as a candidate cause. |

Every secret must be at least 32 bytes. A shorter secret is reported as a
configuration error ([`config.go`](../internal/config/config.go) lines
1062-1067, 2992-2996). [Configuration](configuration.md#change-intelligence)
owns the entry format and the advice to use URL-safe (hex or base64) secrets.
Inject secrets from a secret manager and never commit them ([Secrets](secrets.md)).

## Out of scope

- Self-service webhook registration with database-backed, envelope-encrypted
  secrets, for the multi-tenant and managed service provider ([MSP](glossary.md#msp)) case.
- Publishing `probectl.change.events` on the [message bus](glossary.md#message-bus) for cross-plane replay.
- Non-webhook collectors beyond the owned BMP receiver, such as a configuration
  diff collector. The `Provider` interface in
  [`provider.go`](../internal/change/provider.go) is the extension seam.
- Topology what-if, which is in [Topology graph](topology.md#what-if--impact-simulation).
