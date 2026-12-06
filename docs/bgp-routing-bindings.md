# Router-local selected-RIB bindings

> - **Kind:** Reference
> - **What it is:** The operator-owned configuration, called a binding manifest, that tells the [control plane](glossary.md#control-plane) which [routing context](glossary.md#routing-context) and router each route stream from one authenticated [BMP](glossary.md#bmp) ([BGP](glossary.md#bgp) Monitoring Protocol) source belongs to, with the REST (representational state transfer) route, the CLI (command-line interface) commands, the [MCP](glossary.md#mcp) tools and the Admin screen that edit it.
> - **Why it exists:** A router's BMP stream carries routes in packets. A packet must never decide which [tenant](glossary.md#tenant), router, context or wire format it belongs to, so an operator states that mapping once, in storage the tenant owns, and the receiver checks every stream against it.
> - **Use it when:** You connect a router that exports its selected routes (its Loc-RIB, the routing information base the router chose its best routes from), you map a [VRF](glossary.md#vrf) (virtual routing and forwarding instance) to a context, or you need the exact rules, limits and error codes of the binding [API](glossary.md#api) (application programming interface).
> - **Read before:** [BGP and routing monitoring](bgp.md), for the BMP listener and the routing plane, and [Entity registry](entity-registry.md#set-up-a-routing-context), for the context and the source assignment this page builds on.
> - **Read after:** [BMP session history](bgp-session-history.md), for peer transitions, reported route counts and loss findings, and [Flow routing and peering](flow-routing-and-peering.md), for how stored routing context joins flow records.

## What a binding does

A BGP (Border Gateway Protocol) router has a **Loc-RIB**, the local routing
information base: the table of routes the router selected for use *(a glossary
entry is proposed; the repository's own wording is "selected-RIB")*.
BMP can stream that selected view to probectl. This page calls it the
**selected RIB**. It describes what the router chose. It does not prove that
traffic took that path. The API schema says the same: a read grants no route or forwarding state
([`openapi.json:8502`](../internal/control/openapi.json)).

Terms used on this page, defined once (glossary entries are proposed):
**FRR** (FRRouting) is an open-source router. A **Peer Up** is the BMP message that
announces a monitored session, and it carries the **OPEN** messages (the BGP
session-setup message) of both ends. The **per-peer header** is the fixed BMP
header that precedes each message and names the peer. **NLRI** (network layer
reachability information) is the list of prefixes in an UPDATE. A **TLV**
(type-length-value) is a typed data field. **End-of-RIB** marks the end of the
initial route dump for one address family. A **UUID** (universally unique
identifier) is a 128-bit identifier.

Three records fit together:

1. **The source assignment.** An operator ties one registered BMP collector and
   one router identity (the `source_ref`) to a **base context** and a router
   device. [Entity registry](entity-registry.md#set-up-a-routing-context)
   explains how. The base context is where the stream lands when no binding
   says otherwise ([`0136_entity_registry.sql:79-104`](../migrations/0136_entity_registry.sql)).
2. **The binding manifest.** A list of selectors stored on that source
   assignment. Each selector is a pair, a BMP **distinguisher** and a BGP
   identifier, mapped to a target context and a router device in that context
   ([`bgp_routing_bindings.go:34-48`](../internal/store/bgp_routing_bindings.go),
   [`0178_bgp_source_selector_manifest.sql:11-14`](../migrations/0178_bgp_source_selector_manifest.sql)).
3. **The epoch.** A server-generated identifier of the whole manifest. A write
   must quote the epoch it read, so two operators cannot silently overwrite
   each other ([`bgp_routing_bindings.go:95-97`](../internal/store/bgp_routing_bindings.go)).

The mapping runs in one direction only. The router authenticates over
[mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls), Transport Layer Security), and the current source assignment finds
its base context. Packet fields (the distinguisher or the BGP identifier) can
only be matched against the stored selectors. They cannot choose a tenant, a
canonical router, a context or a serializer
([`bgp_routing_stream_selector.go:17-19`](../internal/store/bgp_routing_stream_selector.go),
[`agent.proto:438-440`](../proto/probectl/agent/v1/agent.proto)).
[Deploying BGP monitoring](bgp-deploy.md) shows how the router's certificate
reaches the listener.

The manifest has three states:

| State | What the API returns | What it means |
| --- | --- | --- |
| No manifest | `"manifest": null` | The strict global-source default. Only the global view (distinguisher all zeros) can stage ([`bgp_routing_stage.go:217-221`](../internal/store/bgp_routing_stage.go), [`bgp_routing_binding_lookup.go:88-92`](../internal/store/bgp_routing_binding_lookup.go)). |
| Manifest with bindings | `epoch`, `assigned_at`, `bindings` | Only the listed selectors resolve. |
| Manifest with an empty `bindings` array | `bindings: []` | Every selector is withdrawn. The strict default does **not** come back ([`bgp_routing_configuration.go:23-26`](../internal/store/bgp_routing_configuration.go), [`0178_bgp_source_selector_manifest.sql:6-10`](../migrations/0178_bgp_source_selector_manifest.sql)). |

## How a replacement works

`PUT` replaces the whole manifest in one database transaction. The handler is
[`bgp_routing_api.go`](../internal/control/bgp_routing_api.go). In order:

1. **Admission.** The control plane takes the tenant from the authenticated
   principal, checks the global permission and the base context's permission,
   applies the tenant query-fairness gate, and sets the Explorer execution
   deadline ([`interface_role_api.go:56-100`](../internal/control/interface_role_api.go)).
   The request body has no tenant field, and the JSON decoder refuses unknown
   fields ([`bgp_routing_api.go:26-31`](../internal/control/bgp_routing_api.go),
   [`httpbody/body.go:116-120`](../internal/httpbody/body.go)).
2. **Audit lock first.** The writer takes the tenant audit-stream lock before
   any routing lock, the same order source publication and erasure use
   ([`bgp_routing_api.go:67-73`](../internal/control/bgp_routing_api.go)).
3. **Current authority.** It re-reads the user's current roles and checks the
   global `agent.write` permission again
   ([`bgp_routing_api.go:76-84`](../internal/control/bgp_routing_api.go)).
4. **Validate.** The store normalizes every binding before it locks anything
   (see [Validation rules](#validation-rules))
   ([`bgp_routing_configuration.go:61-69`](../internal/store/bgp_routing_configuration.go)).
5. **Lock, load, authorize.** It locks the routing state, loads the source,
   checks that the path context is the source's base context, and authorizes
   `agent.write` against the base context, every context the stored manifest
   points to and every context the new manifest names
   ([`bgp_routing_configuration.go:70-82`](../internal/store/bgp_routing_configuration.go),
   [`bgp_routing_configuration.go:105-139`](../internal/store/bgp_routing_configuration.go)).
6. **Compare and write.** It locks the source row and compares
   `expected_epoch` with the stored epoch. It confirms each target router is a
   `device` entity in its context, generates a new epoch and new binding IDs,
   checks the retained-state budget and stores the manifest
   ([`bgp_routing_bindings.go:53-134`](../internal/store/bgp_routing_bindings.go)).
7. **Retire old routes.** In the same transaction it marks every stored
   router-BMP routing view of that collector and source `invalid`, so no old
   route outlives the old mapping
   ([`bgp_routing_bindings.go:135-141`](../internal/store/bgp_routing_bindings.go)).
8. **Re-check, encode, audit.** After the locks, it re-reads authority and
   every approved context, encodes the full response, and appends the audit
   record `bgp.routing_bindings.replaced`
   ([`bgp_routing_api.go:99-122`](../internal/control/bgp_routing_api.go)).

If any step fails, including the audit append or the response size check, the
transaction rolls back and the old manifest stays
([`bgp_routing_api.go:99-102`](../internal/control/bgp_routing_api.go); test:
[`bgp_routing_api_integration_test.go:208-213`](../internal/control/bgp_routing_api_integration_test.go)).

## Example: bind one router's global selected RIB

This example follows one source. The names are placeholders from the
reserved example ranges: collector `bmp-listener-1`, router identity
`edge-router-1`, BGP identifier `192.0.2.1`. Replace the two UUIDs with the
context and the router device you created in the registry. The page shows no
response output, because producing it needs a running control plane. The
response fields are in [Response fields](#response-fields).

**1. Read the current configuration.** The path holds the base context. Both
query parameters are required.

```sh
probectl routing-bindings read 11111111-1111-4111-8111-111111111111 \
  --query collector_agent_id=bmp-listener-1 \
  --query source_ref=edge-router-1 --json
```

A new source returns `"manifest": null`. Keep the `epoch` of any manifest it
does return.

**2. Write the bindings.** Save this body as `bindings.json`. For a first
write, `expected_epoch` is the empty string. For every later write, it is the
epoch from step 1.

```json
{
  "collector_agent_id": "bmp-listener-1",
  "source_ref": "edge-router-1",
  "expected_epoch": "",
  "bindings": [
    {
      "context_id": "11111111-1111-4111-8111-111111111111",
      "router_id": "22222222-2222-4222-8222-222222222222",
      "distinguisher": "0000000000000000",
      "bgp_identifier": "192.0.2.1",
      "families": [1, 2],
      "source_format": "frr_loc_rib_v1"
    }
  ]
}
```

The CLI reads a `--body-file` only if the file's mode is exactly `0600`
([`audit.go:191`](../internal/cli/audit.go)). Set the mode first, or the command stops before it sends anything
([`generic.go:425`](../internal/cli/generic.go)):

```sh
chmod 600 bindings.json
probectl routing-bindings replace 11111111-1111-4111-8111-111111111111 \
  --body-file bindings.json --json
```

A file with mode `0644` gives this error, recorded from this commit:

```text
invalid --body-file: file permissions are 0644, want 0600
```

The usage text the CLI prints for both commands, recorded from this commit:

```text
$ probectl routing-bindings read -h
usage: GET /v1/entity-contexts/{context_id}/bgp-routing-bindings [--query k=v] [--body JSON | --body-file <0600-file|->]
read complete configuration; use --query collector_agent_id=... --query source_ref=...
$ probectl routing-bindings replace -h
usage: PUT /v1/entity-contexts/{context_id}/bgp-routing-bindings [--query k=v] [--body JSON | --body-file <0600-file|->]
replace complete bindings with exact expected_epoch; use --body-file - for stdin
```

**3. Check the result.** A `200` response carries the stored configuration with
a new `epoch`, a new `id` on every binding and `assigned_at`. A second `PUT`
with the old epoch returns `409` ([test:
`bgp_routing_api_integration_test.go:169`](../internal/control/bgp_routing_api_integration_test.go)).
The fixture that exercises the same flow against a real FRR router is
[`putFRRSelectedRIBBinding`](../internal/bgp/bgp_routing_realstack_integration_test.go).

To withdraw every selector, send `"bindings": []` with the current epoch.

## API reference

### Routes

| Method and path | Permission | Handler |
| --- | --- | --- |
| `GET /v1/entity-contexts/{context_id}/bgp-routing-bindings?collector_agent_id=&source_ref=` | `entities.read` | [`v1.go:120`](../internal/control/v1.go) |
| `PUT /v1/entity-contexts/{context_id}/bgp-routing-bindings` | `agent.write` | [`v1.go:121`](../internal/control/v1.go) |

The OpenAPI document describes both
([`openapi.json:8498-8620`](../internal/control/openapi.json)).

A request needs the permission three ways. The user needs it globally. The
user needs it on the base context. The user needs it on every context in the
manifest. For `GET`, that is every current target. For `PUT`, it is every
current target and every proposed target
([`bgp_routing_api.go:59-62`](../internal/control/bgp_routing_api.go),
[`bgp_routing_configuration.go:105-139`](../internal/store/bgp_routing_configuration.go)).
"On a context" means the check also evaluates the context's
attribute policies ([`entityapi.go:242`](../internal/control/entityapi.go),
test: a deny policy on a mapped context returns `403` and writes an
`abac.denied` audit event, [`bgp_routing_api_integration_test.go:186-196`](../internal/control/bgp_routing_api_integration_test.go)).
When the deployment requires multi-factor authentication, a session without it
is refused ([`interface_role_api.go:64-66`](../internal/control/interface_role_api.go)).

A target context that was deleted after it was bound has no policy
attributes. A `PUT` may still withdraw that reference, because the base owner
is authorized. A `GET` returns `404` while the manifest still points at it. The
readback never invents attributes for the deleted context
([`bgp_routing_configuration.go:125-130`](../internal/store/bgp_routing_configuration.go)).
A `PUT` that names a target `context_id` that does not exist in the tenant also
returns `404`, because a proposed target must be a current owned context
([`bgp_routing_configuration.go:120-122`](../internal/store/bgp_routing_configuration.go),
[`entityregistry.go:118-124`](../internal/store/entityregistry.go),
[`bgp_routing_api.go:153-154`](../internal/control/bgp_routing_api.go)).

### Request fields (`PUT`)

| Field | Type | Rule |
| --- | --- | --- |
| `collector_agent_id` | string | Required. The registered BMP collector identity. |
| `source_ref` | string | Required. The router's authenticated identity, as the listener sends it. |
| `expected_epoch` | string | Required. Empty only for the first write. Otherwise the exact epoch from the last read. |
| `bindings` | array | Required, never `null`. The complete replacement. `[]` withdraws everything. |

A missing `expected_epoch` or `bindings`, or `null`, returns `400`
([`bgp_routing_api.go:55-57`](../internal/control/bgp_routing_api.go)). The
`collector_agent_id` and `source_ref` must be in canonical form for a BMP
source key ([`bgp_routing_bindings.go:58-62`](../internal/store/bgp_routing_bindings.go)).
The OpenAPI schema marks `additionalProperties: false`
([`openapi.json:35231-35264`](../internal/control/openapi.json)).

### Binding fields

| Field | Type | Rule |
| --- | --- | --- |
| `id` | UUID | Read-only. The server generates a new one on every write, so any value you send is ignored ([`bgp_routing_bindings.go:169-173`](../internal/store/bgp_routing_bindings.go)). |
| `context_id` | UUID | The target routing context. Lower-case canonical form, not the nil UUID. |
| `router_id` | UUID | A `device` entity inside `context_id` ([`bgp_routing_bindings.go:98-107`](../internal/store/bgp_routing_bindings.go)). |
| `distinguisher` | string | Exactly 16 hexadecimal digits, the opaque 8-byte BMP value. Upper case is accepted and stored in lower case. It is never a context ID. |
| `bgp_identifier` | string | A dotted IPv4 address in canonical form, matched against the identifier in the BMP **per-peer header**. `0.0.0.0` is allowed. |
| `families` | array of integer | Required, not empty, no repeats, only `1` (IPv4 unicast) and `2` (IPv6 unicast). Stored in ascending order. The array declares the complete set the source supports. |
| `source_format` | string | `""` (strict negotiated capabilities) or `frr_loc_rib_v1`. See [Source formats](#source-formats). |

Sources: [`bgp_routing_bindings.go:188-222`](../internal/store/bgp_routing_bindings.go)
and [`openapi.json:35112-35170`](../internal/control/openapi.json).

### Validation rules

The store refuses a bad binding before it writes anything. Each case below
returns `400` (`invalid entity registry input`), except where noted
([`bgp_routing_bindings.go:145-222`](../internal/store/bgp_routing_bindings.go),
[`entityapi_admin.go:204-211`](../internal/control/entityapi_admin.go);
unit test [`TestRoutingBindingManifestKeepsExactSelectorsAndRefusesAmbiguity`](../internal/store/bgp_routing_bindings_test.go)).

| Rule | Example that is refused |
| --- | --- |
| `context_id` and `router_id` are canonical UUIDs | `foreign-context`, an empty `router_id` |
| `distinguisher` is 16 hex digits | `gggggggggggggggg`, `0000` |
| `bgp_identifier` is a canonical IPv4 address | `::ffff:192.0.2.1` |
| `families` is non-empty, unique, in `{1, 2}` | `[]`, `[1, 1]`, `[3]` |
| `source_format` is empty or `frr_loc_rib_v1` | `future-unknown` |
| Each `(distinguisher, bgp_identifier)` pair appears once | two bindings with the same pair, even for different contexts |
| Every `router_id` is a device in its `context_id` | a device from another context returns `409` |
| Every `context_id` is a current context of this tenant | an unknown context returns `404`, not `400` |

One bad binding rejects the whole request, so a partial manifest is never
stored. The store sorts the stored array by distinguisher, then by identifier
([`bgp_routing_bindings.go:176-181`](../internal/store/bgp_routing_bindings.go)).

### Response fields

`GET` and `PUT` return the same object
([`bgp_routing_configuration.go:31-37`](../internal/store/bgp_routing_configuration.go),
[`openapi.json:35195-35230`](../internal/control/openapi.json)):

| Field | Meaning |
| --- | --- |
| `collector_agent_id`, `source_ref` | The source you asked about. |
| `context_id`, `router_id` | The base context and the anchored router of the source assignment. |
| `manifest` | `null`, or an object with `epoch`, `assigned_at` and `bindings` (each with the fields above plus `id`). |

### Status codes

| Code | Cause | Source |
| --- | --- | --- |
| `200` | Read, or replacement stored. | [`bgp_routing_api.go:38`](../internal/control/bgp_routing_api.go) |
| `400` | A body that is not valid JSON, has unknown fields, or misses required fields. A binding that breaks a validation rule. | [`v1.go:831-844`](../internal/control/v1.go), [`entityapi_admin.go:208-211`](../internal/control/entityapi_admin.go) |
| `403` | Missing permission, a context policy denial, or no multi-factor session where required. | [`bgp_routing_api.go:76-84`](../internal/control/bgp_routing_api.go) |
| `404` | The collector and `source_ref` have no current, anchored `bmp_peer` assignment: it expired, or (on `PUT`) its collector identity is revoked. A `PUT` naming a target context that does not exist. On `GET`, also: the manifest still points at a deleted context. | [`bgp_routing_bindings.go:78-91`](../internal/store/bgp_routing_bindings.go), [`bgp_routing_api.go:153-154`](../internal/control/bgp_routing_api.go) |
| `409` | A stale epoch, or an empty epoch when a manifest exists, or a non-empty epoch when none exists. Also: the path context is not the source's base context, or a target router is not a device in its context. | [`bgp_routing_bindings.go:95-97`](../internal/store/bgp_routing_bindings.go), [`bgp_routing_configuration.go:77-79`](../internal/store/bgp_routing_configuration.go), [`entityapi_admin.go:212-213`](../internal/control/entityapi_admin.go) |
| `413` | The request body exceeds the size cap. | [`v1.go:836-840`](../internal/control/v1.go) |
| `415` | The `Content-Type` is a form type instead of JSON. | [`v1.go:832-835`](../internal/control/v1.go) |
| `429` | Tenant query concurrency or budget reached, or the complete configuration exceeds the operation budget. No partial replacement is written. | [`tag_query_errors.go:17-22`](../internal/control/tag_query_errors.go), [`bgp_routing_api.go:151-152`](../internal/control/bgp_routing_api.go) |
| `503` | The stored configuration cannot be read back, or the store or admission budget is unavailable. | [`bgp_routing_api.go:155-156`](../internal/control/bgp_routing_api.go), [`interface_role_api.go:60-80`](../internal/control/interface_role_api.go) |

### Limits

There is no cap on the number of bindings. Five finite budgets bound the work
instead.

| Budget | Value | Source |
| --- | --- | --- |
| Request body | The smaller of the Explorer response-bytes setting and one sixteenth of the Explorer memory setting. A larger body returns `413`. | [`interface_role_api.go:104-106`](../internal/control/interface_role_api.go) |
| Response body | The smaller of the Explorer response-bytes setting and one quarter of the Explorer memory setting. A response over it rolls the write back. The handler does not translate that refusal, so the caller sees `500`, not the `429` that OpenAPI lists. | [`interface_role_api.go:115-123`](../internal/control/interface_role_api.go) |
| Memory and work for one operation | Three quarters of the Explorer memory setting for memory, half of it for work units. Each binding costs 2,048 bytes and 512 work units, after a fixed 4,096 and 512. The count is limited only by those two budgets. | [`bgp_routing_api.go:85`](../internal/control/bgp_routing_api.go), [`bgp_routing_bindings.go:149-152`](../internal/store/bgp_routing_bindings.go), [`bgp_routing_updates.go:115-120`](../internal/store/bgp_routing_updates.go) |
| Readable manifest size | The stored manifest can be read only while its JSON is at most (M − 4096) / 128 bytes, where M is three quarters of the Explorer memory setting and 4096 bytes are charged first. A larger manifest returns `429` on `GET`, and `PUT` reads the current manifest before it replaces it. Keep a manifest below that size. | [`bgp_routing_binding_lookup.go:59,70-80`](../internal/store/bgp_routing_binding_lookup.go), [`bgp_routing_binding_lookup.go:112-114`](../internal/store/bgp_routing_binding_lookup.go), [`bgp_routing_configuration.go:73-76`](../internal/store/bgp_routing_configuration.go) |
| Retained routing state per tenant | 1 GiB, fixed in code. It counts routing views, public snapshots, every source's manifest (plus 128 bytes each) and the flow-capture tables. | [`bgp_routing_api.go:85`](../internal/control/bgp_routing_api.go), [`bgp_routing_bindings.go:224-236`](../internal/store/bgp_routing_bindings.go) |

The three Explorer settings are `PROBECTL_FLOW_QUERY_TIMEOUT` (execution
deadline), `PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` and
`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`. Their meaning and defaults are in
[Configuration](configuration.md#flow-collector-probectl-flow-agent)
([`config/flow_query.go:13-18`](../internal/config/flow_query.go)). The tenant
query-fairness gate is described under
[Tenant fairness](configuration.md#tenant-fairness-core). The CLI refuses a
`replace` body above 64 MiB before it sends anything
([`surfaces.go:112`](../internal/cli/surfaces.go)). A test keeps a manifest of
8,193 bindings, larger than 1 MiB, intact through the CLI
([`bgp_routing_bindings_test.go:22-27`](../internal/cli/bgp_routing_bindings_test.go)).

## Source formats

An empty `source_format` means **strict negotiated capabilities**. The decoder
checks the router's BMP Peer Up message the way the BGP standards require. A
real FRR selected-RIB feed fails that check: the fabricated OPEN message it
sends advertises ADD-PATH (the extension that numbers several paths for one
prefix) with zero entries. The strict decoder refuses it, and a test pins that
with a frame captured from an FRR 10.3.1 lab
([`peer_up_real_source_test.go:16-20`](../internal/bgp/peer_up_real_source_test.go),
[`routing_source_profile_test.go:23-30`](../internal/bgp/routing_source_profile_test.go),
test `TestFRRRoutingProfileKeepsOriginalMetadataFamiliesAndStrictDefault`).

`frr_loc_rib_v1` is the operator-selected profile for that feed. It treats the
declared `families` as complete, decodes the known wire grammar (ordinary
IPv4 NLRI, or multiprotocol IPv6 NLRI, with no ADD-PATH and no extended
next hop), and keeps both original OPEN messages and every information TLV
unchanged ([`routing_source_profile.go:8-12`](../internal/bgp/routing_source_profile.go),
[`routing_source_profile_test.go:36-44`](../internal/bgp/routing_source_profile_test.go)).
An unknown value is refused, and a packet cannot turn the profile on.
Unknown formats fail closed; senders cannot enable a profile. The format
that was stored must still match the current binding on every stream update and
route read ([`bgp_routing_bound_authority.go:168-186`](../internal/store/bgp_routing_bound_authority.go),
[`bgp_routing_lookup.go:175-189`](../internal/store/bgp_routing_lookup.go)). A source
with no manifest refuses any view that carries a format
([`bgp_routing_bound_authority.go:168-172`](../internal/store/bgp_routing_bound_authority.go)).

### The BGP identifier trap

`bgp_identifier` is the identifier in the BMP **per-peer header**. It is not
the identifier inside the fabricated BGP OPEN message. The captured FRR 10.3.1 frame
shows both: the per-peer header carries `10.231.32.31`, and the OPEN carries
`0.0.0.0` (decoded from
[`peer_up_real_source_test.go:20`](../internal/bgp/peer_up_real_source_test.go)).
If you copy the OPEN value, the stored view's identifier (read from the
header) differs from the selector, and the store refuses the view
([`bgp_routing_bound_authority.go:184`](../internal/store/bgp_routing_bound_authority.go),
[`bgp_routing_stage.go:96`](../internal/agenttransport/bgp_routing_stage.go)). A zero identifier is valid when the source really reports it
([`openapi.json:35141-35146`](../internal/control/openapi.json)). For FRR, take the
value from the BMP header. The lab sets `bgp router-id` to each router's lab
address ([`realstack_integration_test.go:1087-1093`](../internal/bgp/realstack_integration_test.go)),
and its bindings pass that same address. The rule that the header carries the
configured `bgp router-id` is *(unverified: the repository does not state it)*.

### FRR version

Older FRR builds can prepend the local AS number while they encode BMP
updates, so the reported path differs from the router's stored selected path.
FRR 10.7.1 contains the upstream fix, commit `231e91a7b043`: outbound local-AS
and confederation rewriting must not alter the selected stored path
([`realstack_integration_test.go:44-46`](../internal/bgp/realstack_integration_test.go)).
probectl keeps the reported path segments as they arrive. It does not remove
an [ASN](glossary.md#asn) (autonomous system number) or guess whether a prepend was legitimate. Check a source's BMP output
against its own routing table before you rely on a source format as proof of
equivalence. The lab pins FRR 10.7.1 by digest
([`frr_image.go:17`](../internal/testsupport/frr_image.go)).

### Keep a quiet source alive

The receiver treats a route stream as current only while the source keeps a
lease. A new, ordered heartbeat is the only thing that renews it, and the lease
is one minute on the routing-message path
([`bgp_routing_views.go:34-36`](../internal/store/bgp_routing_views.go),
[`bgp_routing_message.go:50`](../internal/agenttransport/bgp_routing_message.go)).
The listener turns each BMP Statistics Report into that heartbeat. A connected
socket alone renews nothing, and silence expires the source
([`bmp_routing_stream.go:54`](../internal/bgp/bmp_routing_stream.go),
[`bmp_routing_stream.go:181-184`](../internal/bgp/bmp_routing_stream.go),
[`bmp_statistics.go:15`](../internal/bgp/bmp_statistics.go)).
So on a quiet FRR source, turn on periodic statistics under its BMP target.
The lab sends these commands through `vtysh`; the block below is adapted from them
([`bgp_routing_realstack_integration_test.go:64-66`](../internal/bgp/bgp_routing_realstack_integration_test.go)).
Its router uses AS 64601
([`realstack_integration_test.go:53`](../internal/bgp/realstack_integration_test.go)).

```text
router bgp 64601
 bmp targets probectl
  bmp monitor ipv4 unicast loc-rib
  bmp stats interval 1000
```

The lab uses `1000`. FRR counts that interval in milliseconds, as
[FRR's BMP documentation](https://docs.frrouting.org/en/latest/bmp.html) says
*(unverified here: the page is outside the repository)*. Pick an interval well
under the one-minute lease.

## Other interfaces

### CLI

`probectl routing-bindings read|replace` and the raw form `probectl api GET|PUT
<path>` both send the complete array and the exact epoch. The CLI keeps large
integers exact (the test round-trips `9007199254740993`) and sends no tenant
identity or source format taken from packet metadata
([`bgp_routing_bindings_test.go:35-40`](../internal/cli/bgp_routing_bindings_test.go))
([`surfaces.go:110-112`](../internal/cli/surfaces.go),
[`generic.go:90-96`](../internal/cli/generic.go); test
`TestBGPRoutingBindingsNamedAndRawCLIKeepWholeTenantConfiguration`). The
body comes from `--body-file` (an owner-only file, or `-` for standard input) or `--body`.
Global flags such as `--json`, `--tenant` and `--url` and their environment
variables are in [Configuration](configuration.md#cli-environment).

### MCP tools

When the control plane enables its native MCP tools, two tools expose the same
operations ([`mcp.go:240`](../internal/control/mcp.go),
[`bgp_routing_bindings.go:51-74`](../internal/ai/mcp/bgp_routing_bindings.go)):

| Tool | Permission | Does |
| --- | --- | --- |
| `bgp_routing_bindings` | `entities.read` | Reads the configuration. Refuses `expected_epoch` and `bindings`. |
| `bgp_routing_bindings_replace` | `agent.write` | Replaces it with the same epoch rule. Requires `expected_epoch` and a `bindings` array, and refuses a `null` or a non-array. |

Both tools need an authenticated tenant **user** (the tool is registered as
user-only, and the backend refuses a caller without a user ID) and the same
current context permissions. The tool calls the same function as the REST
handler, so it shares admission, validation and the audit record
([`mcp_bgp_routing_bindings.go:27-65`](../internal/control/mcp_bgp_routing_bindings.go),
[`bgp_routing_bindings.go:29-49`](../internal/ai/mcp/bgp_routing_bindings.go)).
The tool input has no tenant field. The tenant comes from the caller, and the
parser refuses a body that carries one (tests
`TestBGPRoutingNativeToolsKeepCompleteInputAndTenantUserBoundary` and
`TestBGPRoutingNativeParserRefusesAuthorityHintsAndIncompleteReplacement`). The
existing MCP egress consent and redaction apply to sender-supplied and
operator-supplied values. Canonical stored UUIDs keep their structure
([`mcp_bgp_routing_bindings.go:116-117`](../internal/control/mcp_bgp_routing_bindings.go)).
A configuration read is not proof that the source is fresh: the tool
description says it does not assert a live router or forwarding state
([`bgp_routing_bindings.go:64`](../internal/ai/mcp/bgp_routing_bindings.go)).
[MCP](mcp.md) covers the server itself.

### Admin screen

**Admin → Routing source bindings** shows only to a user with `entities.read`
([`BGPRoutingBindingsCard.tsx:30-40`](../web/src/routes/admin/BGPRoutingBindingsCard.tsx)).
Choose an owned base context, type the collector identity and the router
origin identity, and select **Read current routing bindings**. The screen
shows the current base router, the epoch (or the strict global default) and
the whole binding array as editable JSON. **Replace complete routing
bindings** sends the array with the epoch it displayed
([`bgpRoutingBindings.ts:21-44`](../web/src/api/bgpRoutingBindings.ts)).

- Withdrawing everything (an empty array) asks for confirmation first
  ([`BGPRoutingBindingsCard.tsx:114-130`](../web/src/routes/admin/BGPRoutingBindingsCard.tsx),
  [`:228-251`](../web/src/routes/admin/BGPRoutingBindingsCard.tsx)).
- Changing the tenant, context, collector or origin clears the draft, and a
  late reply for a former source cannot fill the new editor
  ([`BGPRoutingBindingsCard.tsx:42-70`](../web/src/routes/admin/BGPRoutingBindingsCard.tsx);
  test: `routing source change rejects a late former-source reply`,
  [`bgp-routing-bindings-admin.test.tsx:170`](../web/src/test/bgp-routing-bindings-admin.test.tsx)).
- A user without `agent.write` can read but sees no write control
  ([`BGPRoutingBindingsCard.tsx:217-225`](../web/src/routes/admin/BGPRoutingBindingsCard.tsx),
  [`bgp-routing-bindings-admin.test.tsx:205`](../web/src/test/bgp-routing-bindings-admin.test.tsx)).

## Tenant scope and audit

The tenant boundary holds in storage, not only in the handler.

- **Storage.** Source assignments and the manifest live in
  `entity_source_contexts`. Routing views live in `bgp_routing_views`. Both
  tables carry a `tenant_id` column and a `tenant_isolation` policy that
  compares it with the session's tenant
  ([`0136_entity_registry.sql:258-272`](../migrations/0136_entity_registry.sql),
  [`0176_bgp_routing_generations.sql:105-109`](../migrations/0176_bgp_routing_generations.sql)).
  The source and manifest queries also filter by `tenant_id`
  ([`bgp_routing_bindings.go:78-88`](../internal/store/bgp_routing_bindings.go),
  [`bgp_routing_binding_lookup.go:70-81`](../internal/store/bgp_routing_binding_lookup.go)).
  [Tenant isolation](security/tenant-isolation.md) explains the model.
- **Identical keys in two tenants stay separate.** Two tenants can use the same
  collector name, source reference and target IDs. Each gets its own epoch, and
  one cannot borrow the other's manifest. The control-plane test
  [`TestBGPRoutingConfigurationAPIKeepsTenantCurrentActorEpochAndAtomicAudit`](../internal/control/bgp_routing_api_integration_test.go)
  and the store test
  [`TestRoutingBindingManifestKeepsTenantEpochTargetsAndWholeAdmission`](../internal/store/bgp_routing_bindings_integration_test.go)
  prove it; both need a database and run in the integration lane (the store
  test also runs under the `isolation` build tag). A replacement in one tenant
  does not invalidate another tenant's routing views
  ([`bgp_routing_bindings_integration_test.go:74-92`](../internal/store/bgp_routing_bindings_integration_test.go)).
- **Audit.** A `PUT` appends `bgp.routing_bindings.replaced`, with the source
  reference as the target and the collector, base context, epoch and binding
  count as details. A `GET` is classed as a sensitive read
  ([`audit_policy.go:286-287`](../internal/control/audit_policy.go),
  [`bgp_routing_api.go:121-122`](../internal/control/bgp_routing_api.go)).

## Qualification status

The product contract still lists physical joined senders and
served, UI, managed and lifecycle acceptance as incomplete, and says component
availability is not completed joined-flow qualification
([`product-contract.json:132`](contract/product-contract.json)). Read this page's
preview sections with that limit in mind.

## Routing source staging (preview)

Staging is the step where a router's BMP Peer Up message creates private,
not-yet-published route views. The control plane runs it when the listener
calls the existing mTLS `AgentService.SubmitEntityEvidence` call with a
`routing_peer_up` observation
([`agent.proto:441-447`](../proto/probectl/agent/v1/agent.proto),
[`agent.proto:613-616`](../proto/probectl/agent/v1/agent.proto)).

A Peer Up or routing message for a non-global view that has no complete operator-bound source key is refused with `InvalidArgument` ([`bgp_routing_stage.go:36-39`](../internal/agenttransport/bgp_routing_stage.go), [`bgp_routing_message.go:41-44`](../internal/agenttransport/bgp_routing_message.go)). The listener sends no Peer Up evidence for such a view ([`bmp_peer_up_evidence.go:36-39`](../internal/bgp/bmp_peer_up_evidence.go)).

What the call carries: the complete original Peer Up message, a retry UUID
(`observation_id`), the operator-configured source reference, the router's
certificate serial and the collector's observation time. It carries no tenant,
context or canonical router. The sender's current certificate and the
operator assignment select those under tenant storage isolation
([`bgp_routing_stage.go:28-41`](../internal/agenttransport/bgp_routing_stage.go)).
Only a sender with a verified, issued entity-evidence certificate can call it
([`entity_evidence.go:50-53`](../internal/agenttransport/entity_evidence.go)).

What the control plane does, in order
([`bgp_routing_stage.go:28-77`](../internal/agenttransport/bgp_routing_stage.go),
[`bgp_routing_stage.go:46-111`](../internal/store/bgp_routing_stage.go)):

1. It admits the request against the tenant's evidence count and byte meters,
   with a 30-second deadline
   ([`entity_evidence.go:32-36`](../internal/agenttransport/entity_evidence.go)).
   If the meters refuse, it still retires the prior known state of the source
   before it replies `ResourceExhausted`.
2. It decodes the Peer Up with the grammar the **stored** binding selects, not
   the one the packet implies
   ([`bgp_routing_stage.go:79-80`](../internal/agenttransport/bgp_routing_stage.go),
   [`bgp_routing_decode.go:22-26`](../internal/store/bgp_routing_decode.go)).
3. It drops an old message: if a newer observation for the same slot exists,
   the reply is `invalidated` and nothing else changes
   ([`bgp_routing_stage.go:80-86`](../internal/store/bgp_routing_stage.go)).
4. It stages one private view per family, at most two, in one savepoint: both
   families stage together or neither does. The lease is one minute and
   admission is 128 MiB of memory and work
   ([`bgp_routing_stage.go:40`](../internal/agenttransport/bgp_routing_stage.go)). Retained state uses the
   transport's configured limit; the default is 64 GiB, which differs from the
   1 GiB of the binding API above
   ([`routing_options.go:39-40`](../internal/agenttransport/routing_options.go),
   [`routing_options.go:75-80`](../internal/agenttransport/routing_options.go)).
5. It replies `staged` (new), `replayed` (the same observation again) or
   `invalidated`. The receipt lists one view reference per family: ID,
   generation, address family and sub-family ([`agent.proto:470-480`](../proto/probectl/agent/v1/agent.proto)).

A `staged` or `replayed` receipt does **not** publish routes, complete a dump
or make flow attribution available. A view stays private until its ordered
updates and its End-of-RIB marker arrive for that family
([`bgp_routing_stage.go:49`](../internal/store/bgp_routing_stage.go)). A
replayed observation does not renew the lease
([`bgp_routing_stage.go:80-81`](../internal/store/bgp_routing_stage.go)). A
retired observation UUID cannot revive its view or reset a newer one
([`bgp_routing_stage.go:292-300`](../internal/store/bgp_routing_stage.go)).
Stream updates must match the generation selector stored with their view,
refusals included, and an unknown selector cannot reset a sibling selector's
view: a packet selector can only reject the stored selection
([`bgp_routing_stream_selector.go:17-70`](../internal/store/bgp_routing_stream_selector.go)).
The original-frame digest of the Peer Up binds exact retries
([`bgp_routing_stage.go:43`](../internal/agenttransport/bgp_routing_stage.go),
[`bgp_routing_stage.go:122`](../internal/store/bgp_routing_stage.go)).
The memory, work and state numbers above are resource profiles, not route-count
limits or measured allocations
([`bgp_routing_views.go:30-31`](../internal/store/bgp_routing_views.go)).
Malformed metadata or a failed replacement admission invalidates the current
owned source first, and only then reports the refusal
([`bgp_routing_stage.go:45-67`](../internal/agenttransport/bgp_routing_stage.go),
[`bgp_routing_stage.go:303-314`](../internal/store/bgp_routing_stage.go)).

Which Peer Up messages stage:

- With no manifest, only the global view (distinguisher all zeros). A non-zero
  distinguisher needs a stored selector; without one the call fails
  ([`bgp_routing_stage.go:217-221`](../internal/store/bgp_routing_stage.go)).
  The payload's distinguisher or name never chooses a context.
- With the strict format and the global distinguisher, a global inbound
  neighbour's post-policy view can stage as well
  ([`bgp_routing_stage.go:91-92`](../internal/agenttransport/bgp_routing_stage.go)).
- With the strict format, a Peer Up whose OPEN capabilities are malformed
  stays unavailable. probectl does not repair or replace bytes to make a view
  valid ([`routing_source_profile.go:8-12`](../internal/bgp/routing_source_profile.go)).
- Ordered route messages follow on the `routing_message` field of the same
  call, including the heartbeat and the reset
  ([`agent.proto:452-468`](../proto/probectl/agent/v1/agent.proto),
  [`bgp_routing_message.go:25-30`](../internal/agenttransport/bgp_routing_message.go)).
  The BMP listener sends both calls
  ([`bmp_routing_staging.go:60-69`](../internal/bgp/bmp_routing_staging.go),
  [`main.go:376-377`](../cmd/probectl-bmp-listener/main.go)).

The captured-source proof reads a pinned FRR 10.7.1 daemon's own BMP feed and
states what it does not claim: an authenticated control-plane call, a stored
RIB or a flow join
([`route_source_realstack_integration_test.go:22-24`](../internal/bgp/route_source_realstack_integration_test.go)).
For the flow join, read [Flow routing and peering](flow-routing-and-peering.md).

## Original-flow witnesses (preview transport)

A flow collector can tell the control plane which original flow records it
saw, so the control plane can pin the routing view that was current at first
sight. The call is `SubmitEntityEvidence` with a `flow_routing` batch whose
`contract_version` is `flow_capture_v1`
([`agent.proto:529-532`](../proto/probectl/agent/v1/agent.proto)).

Each witness holds a 32-byte digest of the complete original protobuf record,
the exporter address, the observation domain, the flow protocol, and the
source and destination addresses. The digest covers the record before
enrichment and before any exporter-clock clamping, and it includes retained
unknown future fields ([`routing_capture.go:22-27`](../internal/flow/routing_capture.go),
test [`routing_capture_test.go:87-96`](../internal/flow/routing_capture_test.go))
([`flow_routing_capture.go:46-67`](../internal/agenttransport/flow_routing_capture.go),
[`routing_evidence.go:25-62`](../internal/flow/routing_evidence.go)). The
sender's certificate supplies the tenant and the sender. An empty batch, an
unknown contract version, mixed content or an oversized batch is refused
([`flow_routing_capture.go:33-45`](../internal/agenttransport/flow_routing_capture.go)).

The response is one capture entry per witness, in request order: a key and the
first processing clock. It carries no routes and grants no read permission
([`agent.proto:536-543`](../proto/probectl/agent/v1/agent.proto),
[`flow_routing_capture.go:84-95`](../internal/agenttransport/flow_routing_capture.go)).
The sender must own the unique current exporter before the service reads its
router's selected RIB ([`bgp_routing_flow.go:76-84`](../internal/store/bgp_routing_flow.go)).
A retry finds the stored receipt and reuses the original observation
([`bgp_routing_capture_service.go:39-65`](../internal/store/bgp_routing_capture_service.go)).

The flow collector sends witnesses for configured exporters only, on its
asynchronous evidence queue; a failure is counted in the collector's
statistics (`RoutingWitnessReceipts`, `RoutingWitnessErrors`) and does not delay
raw publication ([`routing_evidence.go:66-91`](../internal/flow/routing_evidence.go),
[`collector.go:55-56`](../internal/flow/collector.go)). The `probectl-flow-agent`
runtime passes the witness emitter through to the collector
([`main.go:154-174`](../cmd/probectl-flow-agent/main.go); test
`TestObservedFlowEvidenceKeepsCompleteRoutingWitnessChannel`).

An unavailable first observation, or an erased payload, is never back-filled by
later routing data. The raw bus consumer resolves an independently authenticated
witness or seals the record unavailable, and a claimed bus agent ID cannot create
positive evidence
([`bgp_routing_capture_service.go:96-100,139-143`](../internal/store/bgp_routing_capture_service.go),
[`bgp_routing_capture_raw.go:26-29`](../internal/store/bgp_routing_capture_raw.go)).
These capture-side rules belong with [Flow routing and peering](flow-routing-and-peering.md).

What the control plane stores for a capture, who may read it, and what the flow
join does with it belong to
[Flow routing and peering](flow-routing-and-peering.md).

## Failure modes

| You see | Likely cause | Do this |
| --- | --- | --- |
| `404` on read or replace | No current `bmp_peer` assignment for that collector and `source_ref`, or it is expired or its collector revoked; or a `PUT` names a target `context_id` that does not exist in the tenant. | Create or renew the assignment in [Entity registry](entity-registry.md#set-up-a-routing-context), or fix the `context_id`. |
| `409` on replace | The epoch is stale. | Read again, merge your change into the current array, retry. |
| `409` on replace or read with a good epoch | The path context is not the source's base context, or a `router_id` is not a device in its `context_id`. | Use the base context from a read, and check the device. |
| `400` | A binding breaks a [validation rule](#validation-rules), or the body is incomplete. | Fix the field; the whole request is rejected. |
| `403` | Missing permission on a context, or a policy denies the user. | The user needs the permission on the base and every target. |
| `429` | The tenant query budget is spent, or the manifest exceeds the operation budget. | Retry later, or raise the Explorer settings listed under [Limits](#limits). |
| Routes never appear after a good write | `bgp_identifier` copied from the OPEN message, or `source_format` empty for an FRR selected-RIB feed. | See [The BGP identifier trap](#the-bgp-identifier-trap) and [Source formats](#source-formats). |
| A source goes stale between route changes | No Statistics Reports, or an interval close to the one-minute lease. | See [Keep a quiet source alive](#keep-a-quiet-source-alive). |

## Related pages

- [BGP and routing monitoring](bgp.md) owns the analyzer, the BMP listener,
  the event types and the public-routing fallback summary.
- [Deploying BGP monitoring](bgp-deploy.md) shows how a router's BMP stream
  reaches the listener.
- [Flow routing and peering](flow-routing-and-peering.md) owns how stored
  routing context joins flow records.
- [BMP session history](bgp-session-history.md) covers authenticated peer
  transitions, reported route-table gauges and observe-only loss and flap
  findings.
