# Canonical entity registry (FX-2)

> - **Kind:** Reference
> - **What it is:** The reference for the canonical entity registry: one tenant-owned ID for a device, interface, address, prefix, service, site or customer, kept beside the source identifiers and observation times that support it.
> - **Why it exists:** Each telemetry source names the same thing differently, and private addresses repeat across [VRFs](glossary.md#vrf) and [tenants](glossary.md#tenant). The registry joins them only where an authenticated sender and an operator assignment both agree, and leaves everything else unresolved.
> - **Use it when:** You set up a [routing context](glossary.md#routing-context), assign a collector to it, read a canonical identity, or need the exact rules for what counts as current evidence.
> - **Read before:** [Glossary](glossary.md), for tenant, routing context and VRF, and [Deploying agents](deploying-agents.md), for how a collector enrolls.
> - **Read after:** [Tenant-defined tags](tenant-tags.md), for the tags that attach to entities, and [Interface roles](features/interface-roles.md), for roles built on interface evidence.

The registry gives a device, interface, address, prefix, service, site or
customer one tenant-owned ID within one routing context. It keeps the original
source identifiers and observation times beside that ID. A missing, stale or
conflicting observation stays unresolved; the registry never guesses a merge.

## How it works

A **routing context** is one site plus one VRF (virtual routing and
forwarding table) in one tenant. The same private address can exist in two
contexts, so every entity, evidence row and link carries its context.

Five steps take an address from raw telemetry to a canonical ID:

| Step | Who acts | What happens inside | What you can read afterwards |
| --- | --- | --- | --- |
| 1. Create a context | Operator | `POST /v1/entity-contexts` derives the site and VRF IDs and mints the context ID ([`v1.go:99`](../internal/control/v1.go)). | `GET /v1/entity-contexts` ([`v1.go:100`](../internal/control/v1.go)). |
| 2. Create an anchor | Operator | `POST /v1/entities` creates an operator-managed entity, such as a device ([`v1.go:92`](../internal/control/v1.go)). | `GET /v1/entities` and `GET /v1/entities/{id}` ([`v1.go:91`](../internal/control/v1.go)). |
| 3. Assign a source | Operator | `PUT /v1/entity-source-contexts` binds one registered collector's source reference to the context and, for a device target, to its anchor ([`v1.go:120`](../internal/control/v1.go)). | The assignment, and its tenant audit record. |
| 4. Send evidence | Collector | The collector calls `SubmitEntityEvidence` on the agent [mTLS](glossary.md#mtls) listener with an evidence-only certificate ([`agent.proto:67`](../proto/probectl/agent/v1/agent.proto)). The packet names no tenant, context or entity; the certificate and the assignment select them. | `GET /v1/entities/{id}/evidence` ([`v1.go:95`](../internal/control/v1.go)). |
| 5. Resolve | Reader | `GET /v1/entities/resolve` looks an alias up in one context ([`v1.go:94`](../internal/control/v1.go)). A unique current match returns its ID; no match or several matches stay unresolved. | The ID, or an explicit `unresolved` or `conflict` state. |

Reads need the `entities.read` permission. Writes need `agent.write`
([`v1.go:91-100`](../internal/control/v1.go)).

### Tenant isolation proof

Every statement below about storage isolation points at the code that
enforces it.

| Statement | Where the repository enforces it |
| --- | --- |
| The seven core registry tables (`entity_contexts`, `entity_path_test_contexts`, `entity_agent_contexts`, `entity_source_contexts`, `entities`, `entity_evidence`, `entity_links`) force [row-level security](glossary.md#rls) on `tenant_id`. | [`0136_entity_registry.sql:261-274`](../migrations/0136_entity_registry.sql) enables and forces it and creates the `tenant_isolation` policy. |
| Children reference their parent by `(tenant_id, context_id, ...)`, so a row cannot point into another tenant or context. | [`0136_entity_registry.sql:122-124`](../migrations/0136_entity_registry.sql) and `:188-190`, `:241-245`. |
| The [BMP](glossary.md#bmp) session table and the fault receipt table force the same policy. | [`0245_bmp_session_evidence.sql:49-54`](../migrations/0245_bmp_session_evidence.sql), [`0140_entity_fault_receipts.sql:27-32`](../migrations/0140_entity_fault_receipts.sql). |
| A path destination binding keeps one context per tenant and destination. | [`0200_path_target_context_membership.sql:73,93-98,119`](../migrations/0200_path_target_context_membership.sql): the `entity_path_targets` primary key and unique key, the forced policy and the compound per-test foreign key. |
| The managed-silo repair plan forces [RLS](glossary.md#rls) and recreates the tenant policy on each tenant-owned table. | [`planner.go:602`](../ee/silo/planner.go). |
| Only a prefix can hold `network_prefix`. | [`0164_entity_network_prefix.sql:11-17`](../migrations/0164_entity_network_prefix.sql), repeated for managed silos in [`entity_network_plan.go:14-22`](../ee/silo/entity_network_plan.go). |

## A worked example

The example follows tenant `example` and one site. It creates the context
`West DC` / `Customer A`, a prefix `192.0.2.0/24`, and then reads it back.
The commands call the REST (representational state transfer) routes in the table above through the CLI (command-line interface)
([`surfaces.go:230-264`](../internal/cli/surfaces.go)). Replace the upper-case
IDs with the IDs the previous command returns.

```sh
probectl --json entities contexts-create --body '{"site_label":"West DC","vrf_label":"Customer A"}'
probectl --json entities create --body '{"context_id":"CONTEXT_ID","kind":"prefix","label":"West DC customer range"}'
probectl --json entities network-set PREFIX_ID --body '{"context_id":"CONTEXT_ID","network_prefix":"192.0.2.0/24"}'
probectl --json entities get PREFIX_ID --query context_id=CONTEXT_ID
```

These commands change a live [control plane](glossary.md#control-plane), so this page shows no sample
output for them. The CLI prints its own usage offline; this is the real output
of `go run ./cmd/probectl entities network-set -h` at this commit:

```text
usage: PUT /v1/entities/{id}/network-prefix [--query k=v] [--body JSON | --body-file <0600-file|->]
set or clear an explicit prefix network without changing its ID; body with context_id and network_prefix (empty clears)
```

The next sections give the detail: [prefix metadata](#explicit-prefix-network-metadata-preview),
[contexts and sources](#set-up-a-routing-context), [sender-bound
evidence](#sender-bound-evidence), [reading results](#read-the-result) and
[incident grouping](#incident-identity-and-human-overrides).

## Explicit prefix network metadata (preview)

A canonical `prefix` entity can carry an optional `network_prefix`, a
[CIDR](glossary.md#prefix) (classless inter-domain routing) range. You set it when you create the entity
(`POST /v1/entities`), or later in **Admin → Canonical entity registry** with
the prefix's Network range field
([`EntityRegistryCard.tsx:361`](../web/src/routes/admin/EntityRegistryCard.tsx)).
A display label never supplies a range, and an entity with no range stays
unset ([`network_prefix.go:11`](../internal/entity/network_prefix.go),
[`0164_entity_network_prefix.sql:5-9`](../migrations/0164_entity_network_prefix.sql)).

### What happens on `PUT /v1/entities/{id}/network-prefix`

1. The handler reads a body of at most 8 KiB with `context_id` and
   `network_prefix`. It refuses a missing or `null` `network_prefix`; an empty
   string is the way to clear it
   ([`entityapi_admin.go:99-108`](../internal/control/entityapi_admin.go)).
2. It checks `agent.write` against the routing context
   ([`entityapi_admin.go:109`](../internal/control/entityapi_admin.go),
   [`v1.go:93`](../internal/control/v1.go)).
3. `NormalizeNetworkPrefix` refuses a value over 128 bytes, treats a blank
   value as a clear for any kind, refuses a non-blank value on a non-prefix
   kind, and masks the host bits, so `192.0.2.7/24` becomes `192.0.2.0/24`
   ([`network_prefix.go:13-27`](../internal/entity/network_prefix.go),
   [`resolve.go:119-124`](../internal/entity/resolve.go)).
4. One tenant transaction updates the row, which keeps its ID and tag
   assignments, and appends the audit record `entity.network_prefix.updated`.
   The record holds the context ID and whether a range is configured, never the
   range itself ([`entity_network_prefix.go:36-41`](../internal/store/entity_network_prefix.go),
   [`entityapi_admin.go:113-120`](../internal/control/entityapi_admin.go)).
5. The database accepts a range only on a `prefix` entity. The check is `NOT VALID`, so
   it tests new and updated rows only, not rows that existed before
   ([`0164_entity_network_prefix.sql:11-17`](../migrations/0164_entity_network_prefix.sql)).
   Managed silos get the same constraint
   ([`entity_network_plan.go:14-22`](../ee/silo/entity_network_plan.go)).

The same operation from the CLI:

```sh
probectl --json entities network-set PREFIX_ID --body '{"context_id":"CONTEXT_ID","network_prefix":"192.0.2.0/24"}'
probectl --json entities network-set PREFIX_ID --body '{"context_id":"CONTEXT_ID","network_prefix":""}'
```

The [MCP](glossary.md#mcp) (Model Context Protocol) tool `entity_network_prefix_set` takes `context_id`,
`id` and a required `network_prefix` of at most 128 characters. It needs
`agent.write` and a signed-in user, and an empty string clears the range
([`entity_tools.go:225-228`](../internal/ai/mcp/entity_tools.go)). Creates use
`entity_create` ([`entity_tools.go:254`](../internal/ai/mcp/entity_tools.go)).
Reads through `GET /v1/entities` and the `entity_list` and `entity_get` tools
need `entities.read`
([`v1.go:91,98`](../internal/control/v1.go),
[`entity_tools.go:256-259`](../internal/ai/mcp/entity_tools.go)).

Tag rules read this range in the same tenant snapshot as the rules. The range
is operator metadata and does not claim a routing collector observed it. If an
observed prefix differs from the explicit one, the tag read refuses the
subject as ambiguous
([`tag_prefix_metadata.go:15-29`](../internal/store/tag_prefix_metadata.go)).
Two conflicting current observations fail closed. Tag rule semantics live in
[Tenant-defined tags](tenant-tags.md#explicit-prefix-network-metadata).

## Complete observed interface prefixes (preview)

The evidence RPC (remote procedure call) accepts an optional complete list of interface prefixes on the
configured device's address observation. Each row holds a positive `ifIndex`
(the [SNMP](glossary.md#snmp) number for an interface), a masked IPv4 or IPv6 network and an
`on_link` flag ([`snmp_interface_prefixes.go:20-54`](../internal/entity/snmp_interface_prefixes.go)).

| Case | What the receiver does | Evidence |
| --- | --- | --- |
| The field is absent | Treats it as unavailable or legacy metadata. | [`snmp_interface_prefixes.go:32-34`](../internal/entity/snmp_interface_prefixes.go) |
| The list is empty | Refuses it. An empty walk cannot clear an earlier set. | [`snmp_interface_prefixes.go:35-37`](../internal/entity/snmp_interface_prefixes.go) |
| A row has `ifIndex` 0 or above 2147483647, is unmasked, or is a duplicate | Refuses the whole set. | [`snmp_interface_prefixes.go:46-48,64-67`](../internal/entity/snmp_interface_prefixes.go) |
| A request that carries a snapshot is over 1 MiB | Refuses it. Nothing is truncated. | [`entity_evidence.go:117-126`](../internal/agenttransport/entity_evidence.go) |
| The stored JSONB (binary JSON in [PostgreSQL](glossary.md#postgres)) document is over 8 MiB | The database refuses it. | [`0174_snmp_interface_prefix_snapshot.sql:15`](../migrations/0174_snmp_interface_prefix_snapshot.sql) |

An `ifIndex` or a prefix never selects a tenant, routing context or canonical
interface. The certificate and the operator's assignment do
([`snmp_interface_prefixes.go:19-21`](../internal/entity/snmp_interface_prefixes.go)).

The [role explanation preview](features/interface-roles.md) reads this
snapshot, its IX (internet exchange) prefix input and Explorer flow role
dimensions
([`interface_role_explanation_api.go:45-46`](../internal/control/interface_role_explanation_api.go),
[`explorer_flow_roles.go:95`](../internal/control/explorer_flow_roles.go)).
Complete real-router qualification remains unfinished
([`product-contract.json:140`](contract/product-contract.json); see the
[status section](features/interface-roles.md#status)).

## Original physical BMP session observations (preview)

The evidence channel can carry the original [BMP](glossary.md#bmp) ([BGP](glossary.md#bgp) Monitoring Protocol) Peer Up and
Peer Down frames for a physical neighbor. The record holds the raw frame, its
[SHA-256](glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) digest, the peer address, the 32-bit [ASN](glossary.md#asn) (autonomous system number), flags and,
for a down event, the reason, an optional finite-state-machine event and an
optional notification code and subcode
([`bmp_peer_session.go:20-76`](../internal/entity/bmp_peer_session.go)).

| Rule | Evidence |
| --- | --- |
| The digest must equal the hash of the raw frame. | [`bmp_peer_session.go:42-44`](../internal/entity/bmp_peer_session.go) |
| An `up` record carries no reason fields. | [`bmp_peer_session.go:45-50`](../internal/entity/bmp_peer_session.go) |
| A down reason is 1 to 6. State `monitoring_withdrawn` is reason 5 and no other. | [`bmp_peer_session.go:51-56`](../internal/entity/bmp_peer_session.go) |
| A notification code and subcode (at most 255) appear exactly for reasons 1 and 3. | [`bmp_peer_session.go:57-63`](../internal/entity/bmp_peer_session.go) |
| An FSM (finite state machine) event (1 to 65535) appears only with reason 2. | [`bmp_peer_session.go:64-66`](../internal/entity/bmp_peer_session.go) |
| The alias must be `<peer address>/as<ASN>` on a `bmp_peer` source. | [`bmp_peer_session.go:78`](../internal/entity/bmp_peer_session.go) |
| The stored document is validated in the database too. | [`0206_bmp_peer_session.sql:9-30`](../migrations/0206_bmp_peer_session.sql) |

The type's own comment says session loss alone never attributes a carrier
failure ([`bmp_peer_session.go:18-20`](../internal/entity/bmp_peer_session.go)).
The document lives in `entity_evidence`, which forces tenant isolation
(see the [proof table](#tenant-isolation-proof)). See [BGP](bgp.md) for the
listener that produces the frames.

## Set up a routing context

A routing context is one site name plus one VRF name. Create it in **Admin →
Canonical entity registry** or with `entities contexts-create`.

1. The control plane checks the labels (1 to 128 bytes, no control characters)
   and derives the site ID and VRF ID from a hash of the tenant ID, the kind
   and the label. The same site name in the same tenant always gives the same
   site ID. Another tenant with the same names gets different IDs
   ([`entityregistry_admin.go:43-62`](../internal/store/entityregistry_admin.go)).
2. It mints a fresh random context ID and inserts the row. The database refuses
   a second row with the same site and VRF label pair
   ([`entityregistry_admin.go:106-130`](../internal/store/entityregistry_admin.go),
   [`0136_entity_registry.sql:17-18`](../migrations/0136_entity_registry.sql)).
3. It checks `agent.write` against the derived labels before it writes, then
   appends the audit record `entity.context.created` in the same transaction
   ([`entityapi_admin.go:40-58`](../internal/control/entityapi_admin.go)).

The names are for display. No packet or collector selects a context by name.

Next, create or choose a canonical device in the context. Then bind a
**registered** collector's source reference to the context with
`entities sources-assign`
([`entityapi_admin.go:129-158`](../internal/control/entityapi_admin.go)).
Inside the transaction `AssignEntitySource`:

- refuses an agent that is not registered or whose identity is revoked, and an
  anchor of the wrong kind (a device for most sources, a site for `agent_site`);
- refuses an anchor on a `public_bgp` source, and a `dns_resolver` source
  without one ([`entityregistry_admin.go:182-186`](../internal/store/entityregistry_admin.go));
- pins the agent to one context. A second context for the same agent returns a
  scope mismatch, so a collector serving another VRF needs another registered
  identity;
- inserts the source row. Re-sending an unchanged assignment keeps its
  timestamp. Changing the anchor or reactivating an expired binding starts a
  new interval
  ([`entityregistry_admin.go:173-275`](../internal/store/entityregistry_admin.go)).

The handler appends `entity.source.assigned` to the tenant audit in the same
transaction ([`entityapi_admin.go:143-152`](../internal/control/entityapi_admin.go)).
The source kinds are `device_target`, `flow_exporter`, `path_agent`,
`bmp_peer`, `public_bgp`, `dns_resolver` and `agent_site`
([`source.go:23-29`](../internal/entity/source.go)).

### Bind a path test

`entities path-context-assign` (`PUT /v1/tests/{id}/entity-context`) binds a
test to a context ([`v1.go:123`](../internal/control/v1.go)). The current
identity view `GET /v1/tests/{id}/path/entities` then works as follows:

| Situation | Response | Evidence |
| --- | --- | --- |
| The test has no binding. | `status: unbound`, `coverage: no_bound_context`. | [`pathentities.go:79-85`](../internal/control/pathentities.go) |
| No round was discovered after the binding. | `status: awaiting_trace`, `coverage: no_post_binding_trace`. | [`pathentities.go:102-108`](../internal/control/pathentities.go) |
| A later round exists. | `status: current`, `coverage: registered_sources_only`. | [`pathentities.go:154-158`](../internal/control/pathentities.go) |

`registered_sources_only` means an empty result says nothing about devices that
are not registered. The view checks `entities.read` globally and again against
the bound context ([`pathentities.go:68-98`](../internal/control/pathentities.go)).
The route itself needs `test.read` ([`v1.go:124`](../internal/control/v1.go)).
With `include_health=true` the handler checks `test.read`, `entities.read` and
`metrics.read` ([`path_health.go:275`](../internal/control/path_health.go)).

A round counts only if its discovery time is trusted and its start is strictly
later than the binding time
([`pathentities.go:36-51`](../internal/control/pathentities.go)).
The control plane reads its start time from [PostgreSQL](glossary.md#postgres)'s `clock_timestamp()`,
the same clock family that dates the assignment, before it runs the trace
([`paths.go:184-189`](../internal/control/paths.go), completion at `212-218`). Earlier rounds keep their
raw history and never join current identity.

One context per destination holds in storage: `entity_path_targets` is keyed by
tenant and destination, and each per-test binding has a compound foreign key to
it ([`0200_path_target_context_membership.sql:73,119`](../migrations/0200_path_target_context_membership.sql)).
A test in another context cannot borrow the shared trace.

Three more path-binding rules:

- Discovery takes a row lock on the test before it starts, so a concurrent
  retarget cannot slip through
  ([`paths.go:186`](../internal/control/paths.go)).
- Editing a test's target releases its old binding in the same transaction
  ([`0136_entity_registry.sql:44-60`](../migrations/0136_entity_registry.sql)).
- A `noop` test with no target gets a metadata context only, with no path
  destination binding
  ([`entityapi_admin.go:160-161`](../internal/control/entityapi_admin.go),
  [`entityregistry_path.go:32,57`](../internal/store/entityregistry_path.go),
  test file `entityregistry_noop_test_context_integration_test.go`).

## Sender-bound evidence

Raw device, flow, BMP and agent telemetry keeps its existing transport.
Canonical claims use a separate RPC, `SubmitEntityEvidence`, on the agent
[gRPC](glossary.md#grpc) mutual [TLS](glossary.md#tls) listener ([`agent.proto:67`](../proto/probectl/agent/v1/agent.proto)).

**Credential.** A collector gets an extra `plane=entity` certificate from an
operator-minted one-time token pinned to an existing registered agent ID. The
collector generates its own key and sends a [CSR](glossary.md#csr) (certificate signing request); the server
never sees the private key
([`enrollapi.go`](../internal/control/enrollapi.go) `handleRegisterCollector`,
[`spiffe.go:57`](../internal/crypto/spiffe.go)). The server refuses a token that
is not pinned to an existing agent
([`enroll.go`](../internal/enroll/enroll.go) `ErrEvidencePinRequired`). The RPC
authenticates the issued evidence certificate before it reads the request
([`entity_evidence.go:50-53`](../internal/agenttransport/entity_evidence.go)),
and the protocol file says an entity-plane credential can call only this RPC
([`agent.proto:7`](../proto/probectl/agent/v1/agent.proto)).

**Request.** The request names no tenant, context or entity. The verified
certificate and the current operator assignment select them. Each request carries exactly one operation: observations plus faults, or one of
several typed operations such as flow routing
([`entity_envelope.go:13-25`](../internal/agenttransport/entity_envelope.go)). An observation-and-fault batch holds 1 to
64 items combined
([`entity_evidence.go:117-118`](../internal/agenttransport/entity_evidence.go)).
Each tenant has its own record and byte admission budgets
([`entity_evidence.go:30-36,132`](../internal/agenttransport/entity_evidence.go)).
The client gives each call a finite deadline; see
[Configuration](configuration.md#probectl-agent).

**Time checks.** An observation is canonical only if its time is inside the
sender certificate's validity (and, for BMP, the router certificate's). The
store compares `observed_at` with the certificate's issue and expiry
([`entityregistry_write.go:72-116,178-192`](../internal/store/entityregistry_write.go)).
Independently, the entity package refuses an observation more than five minutes
in the future or seven days old
([`observation.go:137-139`](../internal/entity/observation.go)).

**Alias families.** The receiver accepts only aliases that fit the
authenticated source kind:

| Source kind | Aliases accepted | Evidence |
| --- | --- | --- |
| `device_target` | address, prefix, SNMP device, SNMP interface, physical neighbor | [`observation.go:189-193`](../internal/entity/observation.go) |
| `flow_exporter` | address, flow exporter | [`observation.go:194-195,214-216`](../internal/entity/observation.go) |
| `bmp_peer` | BMP validation rules | [`observation.go:196-197`](../internal/entity/observation.go) |
| `path_agent` | address, path hop, configured test (with an outcome) | [`observation.go:198-204`](../internal/entity/observation.go) |
| `agent_site` | the agent's own site label | [`observation.go:205-210`](../internal/entity/observation.go) |

Any other pairing returns `ErrInvalidClaim`
([`observation.go:211`](../internal/entity/observation.go)). A `public_bgp`
assignment has no anchor and authorizes no entity alias
([`entityregistry_admin.go:182-186`](../internal/store/entityregistry_admin.go),
[`entityregistry_write.go:247-251`](../internal/store/entityregistry_write.go)).

More rules on the evidence path:

- Agent, [eBPF](glossary.md#ebpf) and BMP-router certificates cannot call this RPC; only the
  entity-plane certificate can
  ([`peer.go:98-101`](../internal/agenttransport/peer.go)).
- A flow address alias must name the exact configured exporter
  ([`observation.go:214-227`](../internal/entity/observation.go)).
- A BMP claim pins the verified router certificate serial. A revoked router
  certificate makes its evidence historical
  ([`entityregistry_write.go:180-195,466`](../internal/store/entityregistry_write.go)).
- Rebinding or revoking a source stops its current joins and keeps the evidence
  history ([`entityregistry_write.go:97-101`](../internal/store/entityregistry_write.go)).
  The current-evidence query checks assignment and expiry times and revoked
  identities ([`entityregistry_current.go:48-90`](../internal/store/entityregistry_current.go)).
- An unanchored flow or BMP source resolves to a device only when unique,
  current, same-context SNMP evidence supports it. The row stores that
  evidence as `support_evidence_id`
  ([`entity_evidence.go:38-42`](../internal/agenttransport/entity_evidence.go),
  [`0136_entity_registry.sql:190-191`](../migrations/0136_entity_registry.sql),
  [`entityregistry_write.go:247-262,453`](../internal/store/entityregistry_write.go)).

**Agent addresses.** A site observation can carry the agent's complete local
address list, at most 1 MiB, for agent CIDR tags. An absent list differs from a complete empty one, which clears
([`agent_addresses.go:20-25,48-49`](../internal/entity/agent_addresses.go)). The list skips unspecified
and multicast addresses
([`agent_addresses.go:16-60`](../internal/entity/agent_addresses.go),
[`entity_site.go:32-56`](../internal/agent/entity_site.go)). It keeps loopback, private and
link-local addresses, because the addresses are observations only: never dial targets and
never identity aliases. Each entry is the host's own address, never a network or a hostname
([`agent_addresses.go:20-22`](../internal/entity/agent_addresses.go),
[`entity_site.go:29-30`](../internal/agent/entity_site.go)). The tag read takes
only the latest site epoch's currently authorized rows. Same-epoch contradictory current sets fail closed
([`tag_agent_addresses.go:19-68`](../internal/store/tag_agent_addresses.go)).

### ICMP collector facts (preview)

A `path_agent` source can attach typed [ICMP](glossary.md#icmp) (Internet Control Message Protocol) measurement
metadata to its address observation. Its source reference is the enabled test's
UUID (universally unique identifier), and the digest is a 64-hex-character definition hash
([`icmp_measurement.go:52-65`](../internal/entity/icmp_measurement.go)).

The counts must nest: `requested` at least `attempted`, at least
`transmitted`, at least `replies`; `send_errors` equals `attempted` minus
`transmitted`; responders are unique, unicast, in the target's address family
and no more than `replies`; the completion time equals the observation time
([`icmp_measurement.go:66-90`](../internal/entity/icmp_measurement.go)).
The record also keeps `read_complete`, `canceled` and `io_failed`.

Versions 1 to 4 exist
([`icmp_measurement.go:18-21,42`](../internal/entity/icmp_measurement.go)):

| Version | Adds | Evidence |
| --- | --- | --- |
| 1 | The counts and responders above. | [`icmp_measurement.go:66-75`](../internal/entity/icmp_measurement.go) |
| 2 | Network errors: per probe sequence, the responder, ICMP type and code, receipt time, a 32-byte packet digest and a `conflicting` flag. Type 3 for IPv4 and type 1 for IPv6 only. | [`icmp_network_error.go:23-31,54-56`](../internal/entity/icmp_network_error.go) |
| 3 | Round-trip times in nanoseconds, one per reply, and the execution time. | [`icmp_measurement.go:76-84,103-123`](../internal/entity/icmp_measurement.go) |
| 4 | An egress witness. It requires `requested` of at most 32, every requested probe transmitted, a complete read, and no cancellation or IO failure. | [`icmp_egress.go:32-46`](../internal/entity/icmp_egress.go) |

A network error is packet provenance. The code comment says it is never an
ASN, tenant or identity grant
([`icmp_network_error.go:20-22`](../internal/entity/icmp_network_error.go)).
The optional agent `evidence` section, its queue bounds and the delivery
deadline are documented in
[Configuration](configuration.md#optional-site-and-icmp-evidence).

### Configured-test outcomes (preview)

The same RPC accepts a non-ICMP outcome from a `path_agent` source. The alias
`configured_test_id` is the test UUID, and the source reference must equal it
([`probe_outcome.go:56-62`](../internal/entity/probe_outcome.go)).

| Field | Rule | Evidence |
| --- | --- | --- |
| `version` | 1 or 2. Any other value is refused. | [`probe_outcome.go:74-96`](../internal/entity/probe_outcome.go) |
| `definition_hash` | 64 hex characters. | [`probe_outcome.go:65`](../internal/entity/probe_outcome.go) |
| `canary_type` | Lower-case letters, digits, `_` and `-`, at most 128 bytes, never `icmp`. | [`probe_outcome.go:65-73`](../internal/entity/probe_outcome.go) |
| times | Completion is not before start and equals the observation time. | [`probe_outcome.go:98`](../internal/entity/probe_outcome.go) |
| `http_response` | Version 2 only, `http` [canary](glossary.md#canary) only: status 100 to 999, `tls_verified`, `same_origin`. | [`probe_outcome.go:30-35,81-87`](../internal/entity/probe_outcome.go) |

Raw errors, response bodies, targets and secret-bearing parameters are not in
the document ([`probe_outcome.go:19-21`](../internal/entity/probe_outcome.go)).
Wrong versions, unknown fields and malformed values fail closed
([`probe_outcome_wire_test.go`](../internal/agenttransport/probe_outcome_wire_test.go),
test `TestProbeOutcomeWireRefusesUnknownMetadataFields`). The type's comment
says an outcome is never proof of packet loss or an upstream cause.

### SNMP identity evidence (preview)

After a successful [SNMP](glossary.md#snmp) (Simple Network Management Protocol) poll and raw metric publish, the
device collector sends the configured target address, `sysName`, each
interface's `ifIndex`, `ifName`, `ifDescr` and interface addresses, in batches
of at most 64 ([`entity_client.go:127`](../internal/agent/entity_client.go),
[`entity_evidence.go:213`](../internal/device/entity_evidence.go)).
`sysName` is at most 1024 bytes, valid UTF-8 with no control characters
([`observation.go:173-178`](../internal/entity/observation.go)). `sysDescr` has the same 1024-byte bound
([`observation.go:162-179`](../internal/entity/observation.go)). Neither
`sysName` nor `sysDescr` selects identity or context. An empty `sysName` is an
explicit clear, not an omission
([`observation.go:172-173`](../internal/entity/observation.go)).

An interface can also carry its IF-MIB operational state (1 to 7) and
administrative state (1 to 3), each optional
([`0205_snmp_interface_state.sql:20-26`](../migrations/0205_snmp_interface_state.sql)).
These facts come from the sender-authenticated channel, not an ordinary bus
metric.

[LLDP](glossary.md#lldp-and-cdp) (Link Layer Discovery Protocol) and CDP (Cisco Discovery Protocol) neighbor claims from the same poll use the same channel. A
`physical` link joins two entities through compound `(tenant_id, context_id, ...)`
foreign keys, so both ends sit in the same tenant and context
([`0136_entity_registry.sql:230-245`](../migrations/0136_entity_registry.sql)).
The database allows one physical link per signed observation
([`0136_entity_registry.sql:256-258`](../migrations/0136_entity_registry.sql)),
and deleting an entity cascades to its links
([`0136_entity_registry.sql:241-245`](../migrations/0136_entity_registry.sql)).

### When the collector resends

The snapshot cadence (12 hours, 1 hour, next poll) and the 24-hour server window
are in [Canonical entity evidence](#canonical-entity-evidence). The other timers are:

| Case | Interval | Evidence |
| --- | --- | --- |
| Sustained fault | At most once per 5 minutes | [`entity_evidence.go:32,143`](../internal/device/entity_evidence.go), [`flow/entity_evidence.go:35,225`](../internal/flow/entity_evidence.go) |
| Pending fault older than 6 days | The next failure gets a fresh fault UUID, so a continuing outage is a new event | [`entity_evidence.go:33,147-151`](../internal/device/entity_evidence.go), [`flow/entity_evidence.go:229`](../internal/flow/entity_evidence.go) |

The certificate renews at two thirds of its lifetime
([`identity.go:620`](../internal/agent/identity.go)). A renewal failure leaves
raw telemetry running and the canonical joins expire.

### Faults

A failed SNMP poll can submit `device.poll_failed`. The flow collector can
submit `flow.exporter_silent` when every protocol window for a configured
exporter is stale with reason `no_recent_packets`
([`fault.go:21-22`](../internal/entity/fault.go),
[`flow/entity_evidence.go:150-168`](../internal/flow/entity_evidence.go)). A
fault carries a UUID, a configured source and an observed [IP](glossary.md#ip), but no tenant,
agent, context or entity. The live certificate and the assignment select
those.

The receiver records one receipt per tenant, agent and UUID, with forced
[RLS](glossary.md#rls)
([`0140_entity_fault_receipts.sql:9-30`](../migrations/0140_entity_fault_receipts.sql)).
See [Flow](flow.md) for exporter configuration. The agent counts faults in
`probectl_agent_entity_faults_accepted_total` and `_errors_total`
([`metrics.go:136-137`](../internal/agent/metrics/metrics.go)).

### Metrics

The control plane exposes `probectl_entity_evidence_batches_total` with
outcomes `accepted`, `partial`, `unresolved` and `rejected`, and
`probectl_entity_evidence_observations_total` with `accepted` and
`unresolved`. They have no tenant, address, agent or entity labels
([`server.go:219-227`](../internal/agenttransport/server.go)). The agent
counters are `probectl_agent_entity_evidence_accepted_total`, `_unresolved_total`,
`_errors_total` and `_queue_drops_total`
([`metrics.go:132-135`](../internal/agent/metrics/metrics.go)).

## Read the result

Admin lists entity records, evidence and typed links. REST and MCP check
`entities.read` against the resolved routing context, and writes check
`agent.write` ([`v1.go:91-100,120-123`](../internal/control/v1.go),
[`entityapi_admin.go:109,140`](../internal/control/entityapi_admin.go)).
`GET /v1/topology?context_id=...` adds a current annotation; see
[Topology](topology.md). Interface roles are in
[Interface roles](features/interface-roles.md), and the flow exporter binding
is in [Flow](flow.md). Authoritative storage isolation is in the
[proof table](#tenant-isolation-proof) above; that table, not this section,
lists which tables it covers.

## Incident identity and human overrides

The correlator stores a verified tenant, context and entity triple beside each
[incident](glossary.md#incident) and each signal. A null context marks a legacy signal. A context with
a null entity is a deletion tombstone that never returns to raw private-address
correlation
([`0137_incident_entity_identity.sql:6-45`](../migrations/0137_incident_entity_identity.sql)).
The same columns exist on the ungroup overrides, so an override for one VRF
cannot match another VRF with the same raw address
([`0137_incident_entity_identity.sql:19-22`](../migrations/0137_incident_entity_identity.sql),
[`0138_incident_override_identity_index.sql`](../migrations/0138_incident_override_identity_index.sql)).
The pivot is a read-time view and never rewrites a historical signal.

The incident-impact option `include_tests` is documented in
[Incident evidence](incident-evidence.md).

## Original polled hop health (preview)

`GET /v1/tests/{id}/path/entities?include_health=true` adds original counter
history to each resolved, polled interface. It needs `test.read`,
`entities.read` and `metrics.read`
([`path_health.go:275`](../internal/control/path_health.go)).

```sh
probectl --json entities path-resolve TEST_ID --query include_health=true
probectl --json entities path-resolve TEST_ID --query include_health=true --query health_max_bps=10000000000
```

The counters are in and out octets, errors and discards, plus inbound-only FCS
(frame check sequence) and alignment errors
([`path_health_projection.go:46-51`](../internal/control/path_health_projection.go)).

| Query parameter | Meaning | Default | Evidence |
| --- | --- | --- | --- |
| `health_from`, `health_to` | RFC 3339 window bounds. The window must end after it starts and not after now. | Last 15 minutes | [`path_health.go:80-117`](../internal/control/path_health.go) |
| `health_poll_gap` | Positive Go duration. | `5m` | [`path_health.go:82,97-106`](../internal/control/path_health.go) |
| `health_max_bps` | Positive integer upper bound on bits per second. | Unset | [`path_health.go:107-117`](../internal/control/path_health.go) |

A counter delta is only a minimum unless `health_max_bps` rules out a hidden
wrap
([`path_health_projection.go:58-61,148`](../internal/control/path_health_projection.go)).
Each counter keeps its capture keys, raw values and digests as strings, its poll
times as timestamps and its width as a number
([`path_health_projection.go:20-40`](../internal/control/path_health_projection.go)).
Configuration coverage is `unavailable_no_context_bound_archive` when the
archive reader is unavailable `no_bound_archive_in_window` when it found
none, and `operator_bound_archives` when operator-bound archives exist ([`path_health.go:137`](../internal/control/path_health.go),
[`path_health_configs.go:41-43`](../internal/control/path_health_configs.go)). See
[device archives](device-telemetry.md#syslog-and-config-archive).

The MCP tools `path_interface_health` and `path_interface_health_explain`
expose the same reader
([`path_health.go:82`](../internal/ai/mcp/path_health.go); see
[MCP](mcp.md)). `POST /v1/ai/ask` with `subject.path_test_id` explains the
same document; see [AI RCA](ai-rca.md).

```sh
probectl --json ai ask --body '{"question":"Explain original path interface observations without assuming causation","subject":{"path_test_id":"00000000-0000-4000-8000-000000000001"}}'
```

## Canonical entity evidence

This section owns the SNMP identity snapshot cadence. A collector sends an
unchanged identity snapshot at most once every 12 hours after an all-resolved
response, and the server treats evidence as current for 24 hours from the
observation ([`entity_evidence.go:30,200`](../internal/device/entity_evidence.go),
[`entityregistry_write.go:29,465`](../internal/store/entityregistry_write.go)).
A changed interface, address or neighbor goes out on the next poll. A transport
failure retries on the next poll. If every claim is unresolved, the same
snapshot retries on the next poll. A partly accepted snapshot retries after one
hour ([`entity_evidence.go:195-210`](../internal/device/entity_evidence.go)).

To enable it, issue the device collector an evidence certificate (see
[Sender-bound evidence](#sender-bound-evidence)), then set its `evidence`
section ([Configuration](configuration.md#probectl-agent)). The certificate's
tenant and agent must match the collector's config. A missing or partial
credential refuses the evidence channel, and no private key is sent to the
server. If the channel fails, raw metrics continue on the bus and the canonical
joins stay unresolved. The agent stats `entity_evidence_accepted`,
`entity_evidence_unresolved` and `entity_evidence_errors` and the matching
`probectl_agent_entity_evidence_*_total` counters report the outcome without
address labels ([`metrics.go:132-135`](../internal/agent/metrics/metrics.go)).

`GET /v1/device/configs` accepts repeated `id` query parameters to compare two
archived configurations; see
[device archives](device-telemetry.md#syslog-and-config-archive).
