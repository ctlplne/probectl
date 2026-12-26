# Deploying BGP monitoring: analyzer and BMP listener

> - **Kind:** How-to
> - **What it is:** The steps to run the two producers of [BGP](glossary.md#bgp) (Border Gateway Protocol) routing events for one [tenant](glossary.md#tenant): the Python analyzer with its Go bridge, which reads public route collectors, and `probectl-bmp-listener`, which receives BGP Monitoring Protocol ([BMP](glossary.md#bmp)) streams from your own routers.
> - **Why it exists:** BGP monitoring has no agent to install. Each producer is its own process with its own identity, [message bus](glossary.md#message-bus) connection and refusals, and each must be bound to exactly one tenant. This page walks through both and shows what a refusal looks like.
> - **Use it when:** You are turning on BGP monitoring for a tenant, adding router feeds, or finding out why routing events do not arrive.
> - **Read before:** [BGP and routing monitoring](bgp.md), for what the events mean, and [Agent enrollment](agent/enrollment.md), for how router certificates are issued.
> - **Read after:** [Configuration](configuration.md#bgp-routing-intelligence), for every key and default, and [Deploying agents](deploying-agents.md), for the bus topics and the other [sensors](glossary.md#sensor).

## What you are deploying

BGP monitoring has two producers.
Both publish routing events to the bus topic `probectl.bgp.events`, and the
[control plane](glossary.md#control-plane) turns them into
[incident](glossary.md#incident) signals and topology evidence
([`incidents.go`](../internal/control/incidents.go),
[`topologyapi.go`](../internal/control/topologyapi.go)). Neither producer
changes routing: they carry detections as signals
([`bridge.go`](../internal/bgp/bridge.go)).

| | Public collectors (the analyzer) | Your routers (the BMP listener) |
| --- | --- | --- |
| What it reads | [MRT](glossary.md#mrt) files from [RouteViews and RIS](glossary.md#ris-and-routeviews) (RIPE NCC's Routing Information Service), the RIS Live stream, and an export from [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) | BMP streams that your routers export |
| Program | `probectl-control bgp-analyzer`, which starts the Python analyzer as a child process | `probectl-bmp-listener` |
| Where the tenant comes from | `tenant_id` in the analyzer's JSON (JavaScript Object Notation) config | the router's [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework For Everyone) certificate |
| Network exposure | no listener | one [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls), Transport Layer Security) listener |
| Ships as | container image `probectl-bgp-analyzer`, [Helm](glossary.md#helm) values `bgpAnalyzer`, Compose profile `bgp-analyzer` | release binary and container image; no Helm chart and no Compose service |

The shipping column comes from [`Dockerfile.bgp-analyzer`](../deploy/docker/Dockerfile.bgp-analyzer),
[`values.yaml`](../deploy/helm/probectl/values.yaml),
[`eval.yml`](../deploy/compose/eval.yml), the [`Makefile`](../Makefile) binary
list and the [release workflow](../.github/workflows/release.yml).

**Each tenant gets its own analyzer.** The analyzer's config must name a
`tenant_id` ([`config.py`](../analyzer/probectl_analyzer/config.py)), and the
Go supervisor refuses to start without one
([`runner.go`](../internal/bgp/runner.go)). So N monitored tenants run N
analyzer processes, and each live process holds its own RIS Live connection. The
[decision record](adr/bgp-ingest-model.md) explains the choice: the tenant is
bound by the process boundary, so the analyzer holds no cross-tenant state. It
also records the trigger for building a shared consumer instead: more than
about 25 concurrently monitored tenants, or RIS Live connection pressure
observed in practice. That trigger is a decision, not behaviour you can
configure.

## What you need

- A running control plane with its agent [CA](glossary.md#ca) (certificate authority) created, and a
  tenant [API](glossary.md#api) (application programming interface) token with the `agent.write` permission. The registration routes
  require it ([`v1.go`](../internal/control/v1.go)). [Agent enrollment](agent/enrollment.md)
  covers the CA.
- A message bus that both producers can reach over
  TLS: [Kafka](glossary.md#kafka), or [NATS](glossary.md#nats) with JetStream (NATS's persistence layer). The
  analyzer bridge refuses the in-process `memory` bus, because two processes
  cannot share it. The BMP listener starts on `memory` but logs a warning that it
  delivers nothing.
- For the BMP listener: a server certificate and key, the CA that signed your
  router certificates, and two [PostgreSQL](glossary.md#postgres) logins
  ([step 2 of part 2](#step-2-create-the-two-database-logins)).
- For the analyzer from source instead of the image: Python 3.11 or later
  ([`pyproject.toml`](../analyzer/pyproject.toml)).

The running example uses tenant `00000000-0000-0000-0000-000000000001`, the
prefix `192.0.2.0/24` whose expected origin is AS64496 (an autonomous system
number, or [ASN](glossary.md#asn)), Kafka at
`kafka-1.example:9093`, PostgreSQL at `postgres.example`, and one router,
`edge-router-1`.

## Part 1: public collectors through the analyzer

### Step 1: write the tenant's analyzer config

The config names the tenant, the prefixes to watch and the collector label.
This is the file the Compose evaluation profile uses
([`bgp-analyzer-eval.json`](../deploy/compose/bgp-analyzer-eval.json)):

```json
{
  "tenant_id": "00000000-0000-0000-0000-000000000001",
  "collector": "rrc00",
  "monitored_prefixes": [
    {"prefix": "192.0.2.0/24", "expected_origins": [64496]}
  ],
  "log_level": "INFO"
}
```

[Configuration](configuration.md#bgp-routing-intelligence) documents
`tenant_id`, `monitored_prefixes`, `collector`, `ris_message_memory_bytes`,
`rpki_vrp_file` and `rpki_vrp_url`. Three more keys are read by
[`config.py`](../analyzer/probectl_analyzer/config.py) and are documented only here:

| Key | Default | Meaning |
| --- | --- | --- |
| `log_level` | `INFO` | Log level of the Python process. |
| `event_suppression_seconds` | `300` | The analyzer emits one event per prefix, kind and origin in this window. `0` turns suppression off; a negative value is refused. |
| `rpki_vrp_allow_insecure` | `false` | By default `rpki_vrp_url` must be `https`. Only the JSON boolean `true` permits `http` and `file` URLs for local development; strings are rejected. Redirects are refused even when this flag is true. |

With no RPKI source, every event carries `rpki_status` `unknown`. A VRP
(a validated prefix-to-origin record, the form an RPKI validator exports) source that cannot be read gives the same result and a
warning, and analysis continues
([`pipeline.py`](../analyzer/probectl_analyzer/pipeline.py)).

### Step 2: prove the analyzer on a recorded update

Run the analyzer by itself before you connect it to a bus. It reads a recorded
RIS Live update from the repository's test data and writes events to standard
output as JSON Lines. Install it from `analyzer/` using the hash-locked runtime
and build dependencies:

```sh
cd analyzer
python3 -m pip install --require-hashes -r requirements-build.lock
python3 -m pip install --require-hashes -r requirements.lock
python3 -m pip install --no-build-isolation --no-deps -e .
python3 -m probectl_analyzer \
  --config ../deploy/compose/bgp-analyzer-eval.json \
  --replay ../internal/control/testdata/bgp/ris-hijack.jsonl 2>/dev/null |
  python3 -m json.tool
```

The input is [`ris-hijack.jsonl`](../internal/control/testdata/bgp/ris-hijack.jsonl).
This is the real output at this commit (the `2>/dev/null` hides the analyzer's
own log lines, which go to standard error):

```json
{
    "collector": "rrc00",
    "confidence": 0.85,
    "detected_at_unix_nano": 1700000000000000000,
    "event_type": "possible_hijack",
    "expected_origins": [
        64496
    ],
    "message": "192.0.2.0/24 announced by unexpected AS65551 (expected [64496])",
    "new_as_path": [
        64511,
        64500,
        65551
    ],
    "new_origin_asn": 65551,
    "old_as_path": [],
    "old_origin_asn": 0,
    "peer_address": "192.0.2.1",
    "peer_asn": 64511,
    "prefix": "192.0.2.0/24",
    "rpki_status": "unknown",
    "severity": "critical",
    "tenant_id": "00000000-0000-0000-0000-000000000001"
}
```

Read it like this. The recorded update announced `192.0.2.0/24` with origin
AS65551, but the config expects AS64496, so the analyzer raised a
`possible_hijack`. The AS numbers are the fixture's own values. `rpki_status` is
`unknown` because this config has no RPKI source. The confidence and severity
make this a signal for a person to judge, not a verdict
([`events.py`](../analyzer/probectl_analyzer/events.py)).

The analyzer has three inputs, chosen by exactly one flag
([`__main__.py`](../analyzer/probectl_analyzer/__main__.py)):

| Flag | Input | Notes |
| --- | --- | --- |
| `--mrt FILE` | An MRT dump from RouteViews or RIS | Plain MRT bytes. The analyzer does not decompress `.bz2` or `.gz`, so decompress the dump first. |
| `--replay FILE` | A recorded RIS Live capture in JSON Lines | The input above. |
| `--ris-live` | The live RIS Live stream at `wss://ris-live.ripe.net/v1/ws/` | Needs the `websockets` package. It reconnects with a backoff that doubles up to 30 seconds. `collector` in the config becomes the RIS host filter. |

### Step 3: run the bridge that publishes to the bus

`probectl-control bgp-analyzer` is the supported way to run the analyzer. It
starts the Python process, reads its JSON Lines, and publishes each event to the
bus. The sidecar is off unless you run it. This example reads one MRT dump and
publishes to Kafka, on the tenant's own bus lane:

```sh
PROBECTL_BGP_ANALYZER_CONFIG=/etc/probectl/bgp/analyzer.json \
PROBECTL_BGP_ANALYZER_SOURCE=mrt \
PROBECTL_BGP_ANALYZER_SOURCE_FILE=/var/lib/probectl/routes.mrt \
PROBECTL_BGP_ANALYZER_BUS_NAMESPACE=<lane printed by collector registration> \
PROBECTL_BUS_MODE=kafka \
PROBECTL_BUS_BROKERS=kafka-1.example:9093 \
PROBECTL_BUS_TLS_ENABLED=true \
  probectl-control bgp-analyzer
```

**What happens inside**
([`bgp_analyzer.go`](../cmd/probectl-control/bgp_analyzer.go),
[`runner.go`](../internal/bgp/runner.go),
[`bridge.go`](../internal/bgp/bridge.go)):

1. The bridge reads the config file, at most 1 MiB, and takes only `tenant_id`
   from it. That value is the trusted tenant for everything this process
   publishes.
2. It builds the Python command from `PROBECTL_BGP_ANALYZER_SOURCE`: `ris-live`,
   `mrt` or `replay`. The last two need `PROBECTL_BGP_ANALYZER_SOURCE_FILE`.
3. It opens the bus. Kafka and NATS are the only modes, and each needs TLS
   unless you set the explicit development-only plaintext flag.
4. It starts the Python process with an allow-listed environment: `PATH`,
   `PYTHONPATH`, locale, the TLS certificate and proxy variables. The child
   never receives your bus credentials.
5. For each JSON line, the bridge validates the event. It rejects a line that is
   malformed, has no tenant, or names a tenant other than the config's, and it
   logs the rejection. It publishes every other line as the Protocol Buffers
   (a binary message format) message `probectl.bgp.v1.BGPEvent`, keyed by tenant plus collector and peer.
6. With `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE` set, the topic is
   `probectl.<namespace>.bgp.events`. The namespace is the tenant lane that
   collector registration prints for every plane. A malformed namespace stops the
   start; it never falls back to the shared lane.
7. A live source that exits is restarted with a backoff that doubles up to 30
   seconds. A finite `mrt` or `replay` run exits after one clean pass unless you
   turn restart on.

The bridge accepts one JSON line of up to 16 MiB, so a complete old and new AS
path fits. A longer line ends the stream with an error and publishes nothing
partial.

**What you should see.** The bridge logs `starting tenant-bound bgp analyzer
bridge` with the tenant, the source and the restart setting. It logs
`bgp event bridged` for each published event, and `bgp analyzer completed` with
the published and skipped counts when a finite run ends. Read the events through
[the API](#use-it).

**What refusal looks like.** These are real outputs of a binary built at this
commit:

| You did | The bridge prints |
| --- | --- |
| Set no config | `probectl-control: PROBECTL_BGP_ANALYZER_CONFIG is required` |
| Set no source | `probectl-control: PROBECTL_BGP_ANALYZER_SOURCE is required` |
| Used `PROBECTL_BUS_MODE=memory` | `probectl-control: PROBECTL_BUS_MODE must be kafka or nats for the out-of-process analyzer bridge (got "memory")` |
| Used Kafka without TLS | `probectl-control: bgp analyzer bus: bus: a networked bus without TLS is refused — enable TLS (PROBECTL_BUS_TLS_ENABLED=true, optionally PROBECTL_BUS_TLS_CA_FILE / client cert + credentials) or set the explicit dev-only PROBECTL_BUS_ALLOW_PLAINTEXT=true flag` |
| Set the namespace `bad ns` | `probectl-control: PROBECTL_BGP_ANALYZER_BUS_NAMESPACE: bus: invalid topic namespace "bad ns" (must match ^[a-z0-9][a-z0-9-]{0,62}$) — refusing shared-lane fallback` |

**Which lane.** The multi-tenant and regulated profiles turn
`PROBECTL_INGEST_STRICT_TENANT_LANES` on, and then the control plane refuses BGP
events on the shared lane, so the namespace is required there. The `single`
profile may leave it empty
([Configuration](configuration.md#bgp-routing-intelligence) has both keys).

**A small deployment.** For a durable lightweight deployment, set
`PROBECTL_BUS_MODE=nats` and `PROBECTL_BUS_BROKERS=tls://nats:4222`, with the
broker CA and a separate `tenant-t-<tenant-slug>` credential matching
`PROBECTL_BGP_ANALYZER_BUS_NAMESPACE=t-<tenant-slug>`. The bridge refuses the
global `probectl-control` broker login and publishes only in its tenant lane.
On Helm, put the tenant credential in `bgpAnalyzer.busSecret`; the actual
username is verified at process startup because Helm cannot read Secret data.

### Run the analyzer on Kubernetes or Compose

The Helm chart renders the analyzer only when you turn it on. These
`bgpAnalyzer` values matter
([`values.yaml`](../deploy/helm/probectl/values.yaml),
[`bgp-analyzer.yaml`](../deploy/helm/probectl/templates/bgp-analyzer.yaml)):

| Value | What it does |
| --- | --- |
| `enabled` | `false` by default: no Python runtime and no outbound BGP connection exist. |
| `image.digest` | Required: an immutable `sha256:` digest of the `probectl-bgp-analyzer` image. |
| `configSecret`, `configKey` | A Secret that holds one tenant's analyzer JSON, mounted as `analyzer.json`. |
| `source`, `sourceFile` | The source; `sourceFile` is required for `mrt` and `replay`, and you mount the file with `extraVolumes`. |
| `restart` | `auto` (default) restarts `ris-live` and stops `mrt`/`replay` after one pass. `true` is refused for finite Jobs; `false` is allowed for all sources. |
| `extraEnv`, `busSecret` | Non-secret `PROBECTL_BUS_*` settings, and a Secret that holds only bus credentials. Put `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE` in `extraEnv`. |
| `networkPolicy.egressTo` | When `networkPolicy.enabled` is `true` (the default), required and non-empty: the Kafka brokers, and any RPKI or RIS Live destination. The chart adds [DNS](glossary.md#dns) and allows no ingress. |

The chart renders a one-replica Deployment for `ris-live`. For `mrt` and
`replay` it renders a Job whose name carries a digest of the image digest, source, source file, config
Secret name (not its content), bus Secret name, `extraEnv`, effective restart setting and the chart version.
An upgrade that changes none of these keeps the finished Job; a chart version
bump renames the Job and runs the artifact again. Delete the Job to run the same artifact again. The pod has no Service
and no [Kubernetes](glossary.md#kubernetes) API token.

For `mrt` and `replay`, leave `bgpAnalyzer.restart: auto` or set `false`.
The chart refuses `true`, because the bridge would otherwise re-read and
re-publish the artifact after every clean exit. If an earlier installation
stored `true`, change it to `auto` or `false` for the upgrade. This changes
the Job name once and runs the artifact once more; check the prior event
stream before applying the change.

For a local evaluation, run the Compose profile (Docker Compose, which runs a set of containers from one file). It replays the recorded update
from step 2 into a plaintext Kafka, which is the evaluation's explicit
exception to TLS:

```sh
docker compose -f deploy/compose/eval.yml --profile bgp-analyzer up --build -d
```

[`eval.yml`](../deploy/compose/eval.yml) explains how to read the event back and
how to run it next to the synthetic overlay.

## Part 2: your own routers through the BMP listener

If the router is a Linux computer, do not start here. An agent beside it does the same
with two commands, and also raises the alarm when somebody else announces your
addresses: [Your own BGP routers](bgp-own-routers.md). The listener is for routers that
cannot run an agent and speak BMP over TLS, and for flow records that need the route
that was in use at that moment.

### Step 1: register the listener

The listener is itself a registered collector, so the fleet view can show it
online or offline. In the console, open **Admin & Settings** and use the **Register
collector** action, choose **BGP** and enter a label. The console mints a one-time
token for your tenant and redeems it in the same step, so the browser never
sends a tenant ID. Automation does the same in two commands:

```sh
probectl agent enroll-token --body '{"name":"bmp-1","ttl_seconds":300}'
probectl bgp setup --body '{"token":"pjt_...","plane":"bgp","hostname":"bmp-1"}'
```

`bgp setup` is `POST /v1/collectors/register`
([`surfaces.go`](../internal/cli/surfaces.go),
[`enrollapi.go`](../internal/control/enrollapi.go)). The control plane consumes
the token inside your tenant, so another tenant's token is refused and stays
unspent. It answers `201` with `tenant_id`, `agent_id`, capabilities
`collector` and `bgp`, and a `config` block. The block carries `PROBECTL_BMP_*`
environment hints, the same hints as configuration-file keys, with `source_type: bmp`, and the startup command
`probectl-bmp-listener`. When the tenant has a bus lane, it also carries
`PROBECTL_BMP_BUS_NAMESPACE`. The database and broker values in the hints are
placeholders: replace them with yours. Registration is audited as
`collector.registered`. [Deploying agents](deploying-agents.md#register-bus-collectors)
explains registration for every plane.

### Step 2: create the two database logins

The listener reads the identity registry directly, so it needs two logins in your
PostgreSQL: `bmp_registry`, a member of `probectl_app`, and `bmp_revocation`,
granted only the `probectl_bmp_revocation_reader` role. Create them as shown in
[Configuration](configuration.md#bgp-routing-intelligence). Both URLs must use
`sslmode=verify-full` and the host in the URL authority; a `host=` query
parameter is rejected.

### Step 3: start the listener

```sh
PROBECTL_BMP_LISTEN_ADDR=:1179 \
PROBECTL_BMP_AGENT_ID=<agent_id from step 1> \
PROBECTL_BMP_TENANT_ID=00000000-0000-0000-0000-000000000001 \
PROBECTL_BMP_BUS_NAMESPACE=<lane from step 1> \
PROBECTL_BMP_TLS_CERT_FILE=/etc/probectl/bmp/tls.crt \
PROBECTL_BMP_TLS_KEY_FILE=/etc/probectl/bmp/tls.key \
PROBECTL_BMP_TLS_CA_FILE=/etc/probectl/agent-ca.crt \
PROBECTL_BMP_DATABASE_URL='postgres://bmp_registry@postgres.example:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_REVOCATION_DATABASE_URL='postgres://bmp_revocation@postgres.example:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_BUS_MODE=kafka \
PROBECTL_BMP_BUS_BROKERS=kafka-1.example:9093 \
PROBECTL_BMP_BUS_TLS_ENABLED=true \
  probectl-bmp-listener
```

`-listen`, `-tls-cert`, `-tls-key`, `-tls-ca`, `-database-url` and
`-revocation-database-url` are required. Every limit and identity setting has a flag and a
`PROBECTL_BMP_*` variable. The log level and format, the metrics address and TLS,
and all `PROBECTL_BMP_BUS_*` settings (TLS, SASL, plaintext flag, buffer bound)
are environment-only; `probectl-bmp-listener -h` lists them, and
[Configuration](configuration.md#bgp-routing-intelligence) documents the
variables and their defaults.

**What happens inside**
([`main.go`](../cmd/probectl-bmp-listener/main.go),
[`revocations.go`](../cmd/probectl-bmp-listener/revocations.go)):

1. It validates the flags, and both database URLs: the scheme must be
   `postgres` or `postgresql`, the URL needs a host, and `sslmode` must be
   exactly `verify-full`.
2. It opens the identity registry and pings it, then opens the revocation
   source and pings it.
3. It loads one complete revocation snapshot before it binds. If that read
   fails, startup fails closed with `refusing to listen without revocation
   state`. Afterwards it refreshes the snapshot on an interval. A failed
   refresh keeps known revocations, but the authority expires after three
   refresh intervals plus one read timeout (95 seconds at the defaults). Once
   stale, every new router handshake and each existing session's next frame
   or liveness check is refused until a complete refresh succeeds. The
   failure is logged. The connection stays inside your deployment.
4. It builds the mTLS configuration and listens. It serves TLS only, so a
   plaintext peer cannot complete a handshake.
5. It opens the bus. With `PROBECTL_BMP_BUS_NAMESPACE` set it publishes only on
   `probectl.<namespace>.bgp.events` and serves only the tenant in
   `PROBECTL_BMP_TENANT_ID`.
6. `PROBECTL_BMP_AGENT_ID` and `PROBECTL_BMP_TENANT_ID` together turn on a
   once-a-minute heartbeat to the listener's own fleet entry. Set both or
   neither.

**Which lane.** In the multi-tenant and regulated profiles, run one listener per
tenant, each with its lane. A `single`-profile deployment may leave the
namespace empty: one listener then serves every tenant's routers on the shared
lane.

**What you should see.** The listener logs `bmp listener starting` with its
address, its limits and `revocations_loaded`. Each admitted router logs `bmp peer
session admitted` with `tenant_id`, `agent_id` and `spiffe_id`. Each session end
logs `bmp peer session ended` with `routes_published` and `routes_suppressed`.

**What refusal looks like.** Real outputs of a binary built at this commit:

| You did | The listener prints |
| --- | --- |
| Set nothing | `probectl-bmp-listener: PROBECTL_BMP_LISTEN_ADDR or --listen is required` |
| Gave the registry URL `sslmode=require` | `probectl-bmp-listener: BMP identity registry database URL requires sslmode=verify-full` |
| Left `sslmode` off the revocation URL | `probectl-bmp-listener: BMP revocation database URL requires sslmode=verify-full` |
| Set a namespace but no tenant | `probectl-bmp-listener: PROBECTL_BMP_BUS_NAMESPACE binds the listener to one tenant's lane; PROBECTL_BMP_TENANT_ID (--tenant-id) is required with it` |

### Step 4: register each router

Each router needs its own certificate, issued through the same registration
route with plane `bmp` and a certificate signing request
([CSR](glossary.md#csr)) that the router made. The private key stays on the
router.

```sh
probectl collector register --body '{"token":"pjt_...","plane":"bmp","hostname":"edge-router-1","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"}'
```

The registration returns an `svid` object. It holds `cert_pem` (the router
certificate and the intermediate), `ca_bundle`, `spiffe_id`, `serial` and
`not_after`. The certificate's name has this shape
([`spiffe.go`](../internal/crypto/spiffe.go)):

```text
spiffe://probectl/tenant/<tenant>/bmp/<router-id>
```

The control plane writes that name from the token's tenant. The CSR cannot
choose it. A `bmp` or `entity` registration without a CSR is refused
([`enroll.go`](../internal/enroll/enroll.go)). [Agent enrollment](agent/enrollment.md#four-identity-planes)
explains the identity planes and why a certificate of one plane is refused by
the other listener; the lifetime defaults to 24 hours, so a router that stays
connected needs [rotation](agent/enrollment.md#rotation).

**What the listener checks.** For every connection, in order
([`bmp.go`](../internal/bgp/bmp.go), [`mtls.go`](../internal/crypto/mtls.go)):

1. The handshake must finish within the handshake timeout. The client
   certificate must chain to `PROBECTL_BMP_TLS_CA_FILE` and carry a BMP-plane
   SPIFFE name.
2. The serial and SPIFFE name must not be on the revocation list.
3. The exact tenant, router, SPIFFE name and serial must exist in the identity
   registry. A certificate the CA signed but the registry never recorded is
   refused, and so is an agent-plane certificate.
4. With a tenant lane set, the router's tenant must be the lane's tenant.
5. Only then does the session take a slot, and the listener reads its first BMP
   frame. The tenant comes from the certificate, never from the BMP payload.

Revocation also reaches live sessions. The listener re-checks the list on every
frame and, once per refresh interval, for every admitted session, so a revoked or
expired router is disconnected even when it is quiet. The log line is `bmp live
session terminated`. Revoke a router with `probectl agent revoke <router-id>` or
`POST /v1/agents/{id}/revoke`; there is no separate BMP identity system.

### Routers without native BMP-over-TLS

FRRouting (FRR), the software in the repository's real-stack lab, exports BMP
over plain [TCP](glossary.md#tcp-and-udp), and the listener refuses plaintext. Put a TLS client sidecar
next to the router. The sidecar connects to the router's BMP port, connects to
the listener with the router's certificate chain (`cert_pem`) and private key,
trusts the CA that issued the listener's server certificate, copies bytes both
ways, and reconnects. The lab's Go stand-in does exactly this
([`realstack_integration_test.go`](../internal/bgp/realstack_integration_test.go),
`bridgeBMP`). The sidecar adds no trust: the listener still derives the tenant
from the router certificate, and a sidecar without a registered certificate is
refused like any plaintext peer.

The lab starts `bgpd` with `-M bmp` and configures this on the router. FRR
listens, and the sidecar dials it. The lab binds all addresses of an isolated
container network; on a real router, restrict who can reach that port, because
the stream is plaintext:

```text
router bgp 64496
 bmp targets probectl
  bmp listener 0.0.0.0 port 5000
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
 exit
exit
```

Without `soft-reconfiguration inbound`, FRR keeps no pre-policy copy of
received routes, so routes arrive on the post-policy monitor
([lab config](../internal/bgp/realstack_integration_test.go)).

An off-the-shelf TLS proxy can fill the sidecar role *(unverified: the
repository holds no proxy configuration, and the lab uses the Go stand-in)*. This
form has FRR connect out to a proxy that listens on loopback:

```text
! frr.conf
router bgp 64496
 bmp targets probectl
  bmp connect 127.0.0.1 port 11790 min-retry 1000 max-retry 5000
  bmp monitor ipv4 unicast post-policy
 exit-bmp
```

```sh
ghostunnel client --listen 127.0.0.1:11790 \
  --target bmp.example:1179 \
  --cert /etc/probectl/bmp/router.crt --key /etc/probectl/bmp/router.key \
  --cacert /etc/probectl/bmp/listener-ca.crt
```

### Limits the listener enforces

A peer that is faulty or hostile cannot exhaust the listener. These limits all
have flags and `PROBECTL_BMP_*` variables with defaults in
[Configuration](configuration.md#bgp-routing-intelligence):

| Limit | Flag | What it bounds |
| --- | --- | --- |
| `PROBECTL_BMP_HANDSHAKE_TIMEOUT` | `-handshake-timeout` | An unauthenticated mTLS handshake. |
| `PROBECTL_BMP_READ_TIMEOUT` | `-read-timeout` | A BMP frame in progress, from its first byte. |
| `PROBECTL_BMP_IDLE_TIMEOUT` | `-idle-timeout` | An authenticated session's quiet time between frames. The default never closes a quiet session; TCP keepalive every 30 seconds finds a dead router. `0` is allowed. |
| `PROBECTL_BMP_EVENT_SUPPRESSION` | `-event-suppression` | How often an unchanged route from one peer is published, so a router that reconnects and re-sends its table does not re-emit every route. `0` publishes every observation. |
| `PROBECTL_BMP_MAX_SESSIONS` | `-max-sessions` | Concurrent authenticated sessions. |
| `PROBECTL_BMP_MAX_PREAUTH_HANDSHAKES` | `-max-preauth-handshakes` | Concurrent unauthenticated handshakes, a smaller pool, so idle sockets never take an authenticated slot. |
| `PROBECTL_BMP_MAX_SESSIONS_PER_SOURCE` | `-max-sessions-per-source` | Connections from one remote [IP](glossary.md#ip) address. |
| `PROBECTL_BMP_MAX_SESSIONS_PER_IDENTITY` | `-max-sessions-per-identity` | Sessions for one router identity. |

Timeouts must be positive, except the idle timeout and the suppression window,
which may be `0`. A listener at a limit closes excess sockets at once. It
exports `probectl_agent_active_sessions`,
`probectl_agent_session_timeouts_total` and
`probectl_agent_session_rejections_total`, with no labels, on the metrics
address ([Configuration](configuration.md) lists `PROBECTL_BMP_METRICS_ADDR`).

One BMP update also has fixed limits that you cannot configure
([`bmp.go`](../internal/bgp/bmp.go)): at most 512 AS-path entries, at most 4,096
announced prefixes, and at most 262,144 for the number of AS-path entries multiplied
by the number of announced prefixes.
An update over a limit is logged and skipped; it publishes nothing and does not
enter the peer inventory, and the session continues with its next frame.

### Optional: canonical peer evidence

The listener can also tell the control plane which peer address and AS number
each router reported, so the entity registry can join a BMP peer to a device. It
is off while none of the `PROBECTL_BMP_EVIDENCE_*` variables is set, and it
needs the tenant-lane form above. Setting any one of them requires the rest,
except `_SERVER_NAME`, which is optional: `PROBECTL_BMP_EVIDENCE_CONTROL_ADDR`,
`_ROTATE_URL` (an HTTPS control-plane URL), `_CERT_FILE`, `_KEY_FILE` and
`_CA_FILE`. A listener with a partial set refuses to start. The
certificate files must be named `cert.pem`, `key.pem` and `server-ca.pem`, in a
directory that differs from the listener's own
([`identity.go`](../internal/agent/identity.go),
[`main.go`](../cmd/probectl-bmp-listener/main.go)).

The certificate is a separate `entity`-plane identity for the exact tenant and
listener ID, from a token pinned to the listener's agent ID
([`enroll.go`](../internal/enroll/enroll.go)).

What the listener sends, and when
([`bmp_entity_evidence.go`](../internal/bgp/bmp_entity_evidence.go)):

- It queues a peer observation after a route update, and the claim names the
  router from its verified certificate and pins that certificate's serial.
- A slow or unavailable evidence service never delays raw publishing. The queue
  is bounded, and when it is full the listener drops the optional claim, keeps
  the raw route event and logs a warning.
- An unchanged accepted peer is sent again after 12 hours. A partly resolved
  claim retries after one hour. A claim the service did not resolve at all, or a
  send that failed, retries after one minute. An observation older than 11 hours
  never refreshes current identity.

How the control plane resolves a claim, and why a revoked router certificate
makes its evidence historical, is in [Entity registry](entity-registry.md#sender-bound-evidence).
[Router-local selected-RIB bindings](bgp-routing-bindings.md) cover the
operator assignment.

## Use it

Once events flow, read them from the API, the command line or the console.

```sh
probectl bgp events --query prefix=192.0.2.0/24 --query limit=20
```

`GET /v1/bgp/events` returns the tenant's routing events, newest first
([`bgpapi.go`](../internal/control/bgpapi.go)). It takes `prefix`, `asn` (with or
without an `AS` prefix) and `limit`. The limit defaults to 100 and is capped at
200. Each item is also an incident signal, so it names its incident:

| Field | Meaning |
| --- | --- |
| `id`, `incident_id` | The same value: the incident the event belongs to. |
| `kind` | The detection, for example `bgp.possible_hijack`, `bgp.origin_change`, `bgp.rpki_invalid` or `bgp.possible_leak`. |
| `severity`, `title` | How serious the detection is, and its message. |
| `prefix`, `target` | The prefix the event is about. The incident record stores it as both. |
| `attributes` | Detection context as strings: the collector, confidence, expected and new origin, AS path, peer, and RPKI status. |
| `occurred_at` | When the route was seen. |

The console lists the same events under **Planes > BGP > Routing anomalies**,
with the detection, the announcing AS, the expected origin, the AS path, the
collector that saw it and the RPKI verdict. [BGP and routing monitoring](bgp.md)
explains how to read them.

## When something is wrong

| Symptom | Likely cause | Check |
| --- | --- | --- |
| The bridge or listener exits at start | A missing setting or a refused bus or database setting | The message in the tables above names it. |
| `bmp peer session closed` with `unregistered router identity refused` | The certificate was signed by the CA but never registered, or the tenant, router, name or serial differs from the registry | Register the router through plane `bmp`, and use the returned `cert_pem`. |
| `bmp peer session closed` with `registry-revoked router identity refused` | The router was revoked | Register the router again with a new token; no command un-revokes an identity ([Agent enrollment](agent/enrollment.md#revoking-an-agent)). |
| `bmp peer session closed` with `refused by the listener bound to tenant` | A router of another tenant reached a lane-bound listener | Point the router at its own tenant's listener. |
| `bmp live session terminated` with `expired mid-session` | The router's certificate reached `not_after` | Rotate the certificate before it expires. |
| `bmp peer session rejected` with a `reason` | `source_limit`, `preauth_limit`, `session_limit` or `identity_limit` | Raise the matching limit, or find the noisy source. |
| Events arrive from the analyzer but a tenant sees none | The config's tenant and the lane's tenant differ, or strict lanes refuse the shared lane | Set `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE`; the bridge logs `rejecting bgp event with mismatched tenant binding` for a wrong tenant. |
| A Helm `mrt` or `replay` chart refuses to render | A retained `bgpAnalyzer.restart: true` value from an older installation | Set it to `auto` or `false`; review prior events because the corrected Job runs the artifact once. |
