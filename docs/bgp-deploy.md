# Deploying BGP monitoring: analyzer and BMP listener

## Use it

Declare your prefixes, then ask the assistant in plain language — the natural-language
query surface is `POST /v1/ai/ask`:

```sh
curl --cacert ./ca.crt -H "Authorization: Bearer $TOKEN" \
  -d '{"question":"any routing anomalies for my prefixes in the last 6 hours?"}' \
  https://probectl.example.com/v1/ai/ask
```

A clean result reads like:

> No origin changes or ROA-invalid announcements for `203.0.113.0/24` or
> `198.51.100.0/24` in the last 6h. Last collector update 41s ago (RouteViews, RIS).

When something is wrong, probectl emits a routing event you'll also see on the incident
timeline. `GET /v1/bgp/events` (filters `prefix`, `asn`, `limit`) lists them in the
shape the API really returns — the event is an incident signal, so it carries its
incident id and the correlation verdict next to the detection context (DPR-057):

```json
{
  "id": "4031a404-aca0-4e8a-b2c9-12a215dba519",
  "incident_id": "4031a404-aca0-4e8a-b2c9-12a215dba519",
  "kind": "bgp.possible_hijack",
  "severity": "critical",
  "title": "203.0.113.0/24 announced by unexpected AS65021 (expected [64500])",
  "prefix": "203.0.113.0/24",
  "attributes": {
    "collector": "rrc00",
    "confidence": "0.85",
    "expected_origins": "64500",
    "new_origin_asn": "65021",
    "new_as_path": "64511,65021",
    "peer_asn": "64511",
    "rpki_status": "RPKI_STATUS_INVALID",
    "correlation.state": "grouped"
  },
  "occurred_at": "2026-06-22T14:03:11Z"
}
```

You see the prefix, the AS that *should* originate it versus the one that *did*, and
the RPKI verdict — enough to act in seconds.

The console shows the same list: **Planes > BGP > Routing anomalies** gives each
event's detection, prefix, announcing AS (and the origin it replaced), expected
origin, AS path, the collector that saw it and the RPKI verdict, newest first,
above the routing graph (DPR-293). `probectl bgp events` prints it for scripts.

Run the public-collector analyzer through its shipped tenant-bound bridge (the
sidecar is opt-in and needs the same TLS Kafka or NATS settings as the control plane):

```sh
PROBECTL_BGP_ANALYZER_CONFIG=/etc/probectl/bgp/analyzer.json \
PROBECTL_BGP_ANALYZER_SOURCE=mrt \
PROBECTL_BGP_ANALYZER_SOURCE_FILE=/var/lib/probectl/routes.mrt \
PROBECTL_BGP_ANALYZER_BUS_NAMESPACE=t-<tenant-slug> \
PROBECTL_BUS_MODE=kafka \
PROBECTL_BUS_BROKERS=kafka-1:9093 \
PROBECTL_BUS_TLS_ENABLED=true \
  probectl-control bgp-analyzer
```

For a durable lightweight deployment, set `PROBECTL_BUS_MODE=nats` and
`PROBECTL_BUS_BROKERS=tls://nats:4222`, with the deployment's bus CA and
authentication settings. The bridge uses the existing JetStream transport;
`memory` is refused because separate processes cannot share an in-process bus.
The tenant lane is required in strict-lane deployments with either transport.

The Go supervisor treats the JSON config's `tenant_id` as the trusted binding,
rejects a Python payload that claims any other tenant, and only then publishes
the canonical protobuf — on that tenant's own lane, `probectl.t-<slug>.bgp.events`,
when `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE` names it. The multi-tenant and
regulated profiles turn strict tenant lanes on and refuse BGP events on the
shared lane, so there the lane is required (DPR-049, WIRE-001). A Python crash backs off and restarts without affecting
the API or other telemetry planes. For a deterministic local proof, run the
Compose `bgp-analyzer` profile documented in `deploy/compose/eval.yml`.
The source must be selected explicitly. The stock sidecar image supports all
three: MRT, recorded RIS replay, and live RIS streaming — the image installs
the hash-locked runtime (`analyzer/requirements.lock`), which pins the
`websockets` package live mode needs (RTP-26/ING-38). Only a source install of
the analyzer outside the image needs it added: `pip install -e '.[rislive]'`
from `analyzer/`.

To ingest direct router BMP streams, run the listener with a server certificate and
the CA that signs router/client certificates:

From the product surface, go to **Admin & Settings > Agents > Register
collector**, choose **BGP**, and enter a source label such as `rrc00`. The
control plane mints and consumes a one-time tenant token without the browser
sending `tenant_id`, then returns the BMP env/YAML hints, `source_type: bmp`,
and the startup command. Automation can call the same surface with:

```sh
probectl bgp setup --body '{"token":"pjt_...","plane":"bgp","hostname":"rrc00"}'
```

```sh
PROBECTL_BMP_LISTEN_ADDR=:1179 \
PROBECTL_BMP_AGENT_ID=<collector id from register-collector> \
PROBECTL_BMP_TENANT_ID=<tenant id> \
PROBECTL_BMP_BUS_NAMESPACE=t-<tenant-slug> \
PROBECTL_BMP_TLS_CERT_FILE=/etc/probectl/bmp/tls.crt \
PROBECTL_BMP_TLS_KEY_FILE=/etc/probectl/bmp/tls.key \
PROBECTL_BMP_TLS_CA_FILE=/etc/probectl/agent-ca.crt \
PROBECTL_BMP_DATABASE_URL='postgres://bmp_registry@postgres:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_REVOCATION_DATABASE_URL='postgres://bmp_revocation@postgres:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_BUS_MODE=kafka \
PROBECTL_BMP_BUS_BROKERS=kafka-1:9093 \
PROBECTL_BMP_BUS_TLS_ENABLED=true \
  probectl-bmp-listener
```

`PROBECTL_BMP_BUS_NAMESPACE` (printed by the registration above) binds the
listener to its tenant's lane: it publishes on `probectl.t-<slug>.bgp.events`
and refuses a router registered to any other tenant. The multi-tenant and
regulated profiles refuse BGP events on the shared lane, so there you run one
listener per tenant; a single-profile deployment may leave it empty and serve
every tenant's routers from one listener on the shared lane.

FX-2 canonical peer evidence is optional and requires the tenant-lane form:
register the listener itself, enroll a separate `entity`-plane mTLS certificate
for that exact tenant/listener ID, and set `PROBECTL_BMP_EVIDENCE_CONTROL_ADDR`,
`_CERT_FILE`, `_KEY_FILE` and `_CA_FILE` (plus optional `_SERVER_NAME`). The
listener sends bounded peer address/ASN observations only after a route event
publishes. Its source reference is the router ID from the verified router
certificate and each claim pins that certificate's serial, never a BMP header
claim. Revoking or replacing that serial makes its prior evidence historical;
the peer address/ASN remain untrusted
observations. An operator assignment binds that authenticated router source
to the listener's context. It may name an explicit canonical device; otherwise
only one current independent SNMP observation of the peer address in that same
tenant/context can support an inferred device. The exact SNMP evidence row is
stored and rechecked for expiry, rebind and conflict on every current read.
A slow or unavailable evidence
RPC cannot delay raw BGP publishing; a bounded queue drops only optional joins.
An unchanged accepted peer refreshes its current evidence after 12 hours;
partially unresolved claims retry hourly; wholly unresolved claims and
transport failures retry after one minute. This bounds durable evidence growth when a router sends frequent
route updates. Delayed observations older than 11 hours never refresh current
identity.
Multi-tenant shared-lane listeners cannot enable canonical evidence.

The two PostgreSQL logins the listener needs — `bmp_registry`, a member of
`probectl_app` so the tenant-scoped identity lookup can assume that role, and
`bmp_revocation`, granted only the execute-only revocation role — are created
by the operator as shown in
[`configuration.md`](configuration.md#bgp-routing-intelligence) (DPR-058).

Register each router through the existing collector enrollment surface with a
router-owned CSR:

```sh
probectl collector register --body '{"token":"pjt_...","plane":"bmp","hostname":"edge-router-1","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"}'
```

The private key stays on the router. The response returns a registry-issued
`spiffe://probectl/tenant/<tenant>/bmp/<router-id>` SVID, its serial and expiry,
and the operator-owned CA bundle. The listener accepts only that BMP plane and
checks the exact tenant/router/SPIFFE/serial tuple in the existing identity
registry before reading a BMP frame. A CA-valid self-issued SVID and an
agent-plane SVID both fail closed. Rotation uses the existing
`/enroll/agent/rotate` proof path; `probectl agent revoke <router-id>` or
`POST /v1/agents/{id}/revoke` uses the existing identity/serial revocation
lifecycle. There is no separate BMP identity system.

**Routers without native BMP-over-TLS.** Most BMP exporters — FRR among them —
speak BMP over plain TCP, and the listener refuses plaintext by design. Run a
TLS client sidecar next to the router that presents the router's registry-issued
SVID and forwards to the listener; the router's BMP target is the sidecar's
loopback port. Verified with FRR 8.4 and [ghostunnel](https://github.com/ghostunnel/ghostunnel)
(DPR-058):

```text
! frr.conf (the router that exports BMP; bgpd started with -M bmp)
router bgp 65010
 bmp targets probectl
  bmp connect 127.0.0.1 port 11790 min-retry 1000 max-retry 5000
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
 exit-bmp
```

```sh
# sidecar: plaintext on loopback only, mTLS to the listener with the router SVID
ghostunnel client --listen 127.0.0.1:11790 \
  --target bmp.probectl.example:1179 \
  --cert /etc/probectl/bmp/router.crt --key /etc/probectl/bmp/router.key \
  --cacert /etc/probectl/bmp/listener-ca.crt
```

`router.crt` is the `cert_pem` returned by the registration above (its private
key never left the router), and `listener-ca.crt` is whatever CA issued the
listener's server certificate. The listener still derives the tenant from the
router SVID, so the sidecar adds no trust: a sidecar without a registered SVID,
or with another tenant's, is refused exactly like a direct plaintext peer.

The standalone listener loads the existing registry's authoritative revocation
snapshot before it binds and refreshes it every 30 seconds. The revocation DSN
must use PostgreSQL `sslmode=verify-full` and a login granted only the
`probectl_bmp_revocation_reader` NOLOGIN role. If the initial read fails,
startup fails closed; if a later bounded refresh fails, the last valid list is
retained. This is a local intra-deployment connection and never phones home.

The listener bounds peer-controlled resources by default: an mTLS handshake has
10 seconds, a BMP frame in progress (header and payload, once its first byte
arrived) has 2 minutes, and at most 256 sessions are admitted concurrently. An
authenticated session may stay quiet indefinitely — BGP tables are quiet most
of the time, and TCP keepalive (30 s) detects a dead router — unless
`PROBECTL_BMP_IDLE_TIMEOUT` bounds it; an unchanged route from the same peer
is published at most once per `PROBECTL_BMP_EVENT_SUPPRESSION` (5 minutes), so
a reconnecting router that re-dumps its table does not re-emit every route
(DPR-060). Override these limits with `PROBECTL_BMP_HANDSHAKE_TIMEOUT`,
`PROBECTL_BMP_READ_TIMEOUT`, `PROBECTL_BMP_IDLE_TIMEOUT`,
`PROBECTL_BMP_EVENT_SUPPRESSION` and `PROBECTL_BMP_MAX_SESSIONS` (or the
matching command-line flags). Timeouts must be positive; the idle timeout and
the suppression window may be `0`. Every admitted session is logged with its
tenant, router id and SPIFFE id, and every session end with the routes it
published and suppressed. A full listener refuses excess sockets immediately and exports
`probectl_agent_active_sessions`,
`probectl_agent_session_timeouts_total`, and
`probectl_agent_session_rejections_total` without tenant or peer labels.

Each embedded BGP UPDATE also has fixed, non-configurable parser safety limits:
at most 512 AS-path entries, 4,096 announced prefixes, and 262,144 aggregate
AS-path-entry × announcement work units. The listener checks these limits before
constructing route announcements and shares one immutable decoded AS path across
the update instead of copying it for every prefix. An UPDATE over any limit is
logged and skipped without publishing or adding it to peer inventory; the
authenticated session can continue with its next valid BMP frame.
