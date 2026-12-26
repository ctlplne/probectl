# Agent enrollment: how a sensor gets its identity

> - **Kind:** How-to
> - **What it is:** The procedure that gives a [sensor](../glossary.md#sensor) its identity: you create a one-time [enrollment token](../glossary.md#enrollment-token), the sensor redeems it for a short-lived certificate that names its [tenant](../glossary.md#tenant), and the certificate renews and can be revoked.
> - **Why it exists:** The [control plane](../glossary.md#control-plane) must know which [tenant](../glossary.md#tenant) every measurement belongs to, and it must not take a sensor's word for it. A certificate that the control plane's own certificate authority signed answers that question with math instead of trust.
> - **Use it when:** You enroll a sensor, run first-boot enrollment in a container, force a certificate renewal, revoke a sensor, renew the issuing certificate authority once a year, or review how the identity boundary works.
> - **Read before:** [Architecture](../architecture.md), for what the control plane and sensors are, and [Tenant isolation](../isolation.md), for why the tenant comes first.
> - **Read after:** [Deploying agents and collectors](../deploying-agents.md), to run each sensor type once it has an identity, and [Audit](../audit.md), to read the records that enrollment and revocation write.

## What a sensor gets from enrollment

A sensor is useless until it has an identity. The control plane's agent
listener refuses a connection that carries no client certificate, so a sensor
without one cannot send anything
([`mtls.go`](../../internal/crypto/mtls.go)). In this repository the sensors
are called *agents*: `probectl-agent`, `probectl-ebpf-agent` and the others
that [Deploying agents](../deploying-agents.md) lists. This page uses
"sensor" for the idea and "agent" for the programs and commands.

Think of a company badge office. The control plane runs the office. A new
hire shows an invitation letter that HR printed once and that names their
department. The office makes a badge that names the department, the badge
expires after a day, and the badge renews itself by proving that the old one
is still in hand. Each piece has a name here:

| Piece | Plain meaning | In probectl |
| --- | --- | --- |
| Badge office | The signer everybody trusts | The agent [CA](../glossary.md#ca) (certificate authority), stored in the control plane's [Postgres](../glossary.md#postgres) database |
| Invitation letter | One-time proof that HR approved this hire | The [enrollment token](../glossary.md#enrollment-token), `pjt_` followed by 64 hexadecimal characters |
| Badge | Proof of who you are, with an expiry | An SVID ([SPIFFE](../glossary.md#spiffe), the Secure Production Identity Framework for Everyone, Verifiable Identity Document): an X.509 client certificate whose [SPIFFE](../glossary.md#spiffe) name carries the tenant and agent |
| Badge reader | Checks the badge at every door | [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls)): both ends present certificates in one handshake |

The name inside the badge is the whole point. It has this form
([`spiffe.go`](../../internal/crypto/spiffe.go)):

```text
spiffe://probectl/tenant/<tenant>/<plane>/<agent>
```

`<tenant>` is the tenant's UUID (universally unique identifier), `<agent>` is
the registry ID of the sensor, and `<plane>` is one of `agent`, `bmp`,
`ebpf` or `entity`. The control plane writes this name into the certificate.
It reads the tenant from the certificate on every request and never from
anything the sensor sends in a message.

## How it works

Enrollment has five moments. Each row names the code that does the work.

| Moment | What happens inside | Where |
| --- | --- | --- |
| 1. Set up the CA, once | `agent-ca init` creates a root certificate (10 years) and an issuing intermediate (1 year). It prints the root key once and never stores it. It seals the intermediate key with the deployment's envelope key and stores it in the `agent_ca` table. | [`enroll.go`](../../internal/enroll/enroll.go) `InitCA` |
| 2. Mint a token | The control plane draws 32 random bytes, shows `pjt_` plus their hexadecimal form once, and stores only the [SHA-256](../glossary.md#sha-256) hash of it in `agent_enroll_tokens`, with the tenant, an expiry and an optional agent pin. | `MintToken`; [`enrollment.go`](../../internal/store/enrollment.go) `Create` |
| 3. Redeem it | The agent makes an ECDSA (Elliptic Curve Digital Signature Algorithm) P-256 key pair on its own host and builds a [CSR](../glossary.md#csr) (certificate signing request) that carries only the public key. It sends the token and the CSR to `POST /enroll/agent` over HTTPS. | [`identity.go`](../../internal/agent/identity.go) `Enroll`; [`agentca.go`](../../internal/crypto/agentca.go) `CreateCSR` |
| 4. Sign | The control plane hashes the token, resolves the token's tenant with a pre-tenant lookup, builds the SPIFFE name from the token's tenant, and signs. It takes the public key and the subject common name (the hostname) out of the CSR. It sets the SPIFFE URI, the client-authentication-only key usage and the 24-hour lifetime itself. One transaction then burns the token with a guarded `UPDATE`, records the serial number and writes the audit entry. If any of the three fails, no certificate is returned and the token stays good. | `Enroll`, `issue`; `SpendScoped`; `SignCSR` |
| 5. Renew or revoke | At two thirds of its lifetime the agent proves it still holds the old key and receives a new certificate with the same name. An operator can revoke the identity at any time. | `Rotate`, `RevokeWithAudit` |

The signed certificate comes back with the trust bundle, and the agent writes
both to disk as one unit ([Identity files on disk](#identity-files-on-disk)).
The control plane also registers the agent in its tenant's registry in the
same transaction, so the transport vouches for it at once.

From then on, every connection to the agent listener goes through the same
checks, and every call repeats the last two
([`peer.go`](../../internal/agenttransport/peer.go)):

1. The handshake verifies the certificate chain against the agent CA file
   (`PROBECTL_AGENT_TLS_CA_FILE`).
2. The handshake requires one canonical SPIFFE name in the `probectl` trust
   domain and an accepted plane.
3. The handshake refuses a serial number or SPIFFE name on the revocation
   list.
4. Each call re-reads the certificate's expiry. A certificate that expires
   while a long stream is open stops working at the next call.
5. Each call re-reads the revocation list, so a revocation cuts a stream that
   was already open.

### Why the tenant comes from the certificate

A sensor's messages are untrusted input. The transport therefore stamps the
tenant and agent onto every result from the verified certificate, and it
overwrites whatever the payload said
([`service.go`](../../internal/agenttransport/service.go) lines 549-551). The certificate can be trusted because of three facts:

- The token, not the agent, names the tenant. The agent cannot ask for one.
- The control plane sets the name. `SignCSR` copies the CSR's subject common
  name into the leaf (the agent sends its hostname, and rotation reuses the
  old one) and fixes the organization to `probectl`. It ignores every
  subject alternative name and extension the CSR asks for and writes the
  SPIFFE URI itself. Tenant, plane and agent ID come only from that URI
  ([`agentca.go`](../../internal/crypto/agentca.go) lines 141-143 and 154-185).
- The signature is checkable offline against a CA that only the control plane
  can use to sign.

### Four identity planes

The `<plane>` in the SPIFFE name limits where a certificate works. Each
listener and each call accepts only the planes it names.

| Plane | Who holds it | Where it is accepted |
| --- | --- | --- |
| `agent` | `probectl-agent` and the endpoint agent | The agent listener, for every agent call |
| `ebpf` | An [eBPF](../glossary.md#ebpf) collector that registers with a CSR | The agent listener, for the layer 7 policy calls only |
| `entity` | An extra certificate for an already enrolled collector, for site evidence | The agent listener, for the one `SubmitEntityEvidence` call only |
| `bmp` | A router that sends [BGP](../glossary.md#bgp) Monitoring Protocol data | The [BMP](../glossary.md#bmp) listener only, which also requires that the exact tenant, SPIFFE name and serial exist in the registry |

The agent listener's handshake rejects a `bmp` certificate, and the BMP
listener rejects an `agent` certificate
([`mtls.go`](../../internal/crypto/mtls.go) lines 22-34 and 137-149). The
flow, device and BGP collectors, and the [API](../glossary.md#api) plane named `endpoint` on
`POST /v1/collectors/register`, register with a token too, but they
receive a registry ID to stamp on records and no certificate: they publish to
the [message bus](../glossary.md#message-bus) under the bus's own credentials
([`enroll.go`](../../internal/enroll/enroll.go) lines 786-813). The
`probectl-endpoint enroll` program is different: it calls the same
`agent.Enroll` and receives an agent-plane certificate
([`enroll.go`](../../cmd/probectl-endpoint/enroll.go) lines 75-82). So does
`probectl-endpoint join`, which also writes the configuration and starts the
agent ([Add one laptop from the console](../endpoint-deploy.md#add-one-laptop-from-the-console)).

## What you need

- A running control plane with a database and an envelope key. Without the
  envelope key, `agent-ca init` refuses to store the intermediate key as
  plaintext.
- `probectl-control` on a host that can reach the database
  (`PROBECTL_DATABASE_URL`). The `agent-ca`, `enroll-token`, `revoke-agent`
  and `revoke-enroll-token` commands talk to the database directly, so they
  work while the [API](../glossary.md#api) is down.
- The control plane's agent [gRPC](../glossary.md#grpc) (remote procedure call) listener turned on.
  [Configuration](../configuration.md) lists its keys.
- On the sensor host: `probectl-agent`, and a way to reach the control plane's
  HTTPS API port (8443 in the examples).

## One-time deployment setup

Run this once per deployment:

```sh
probectl-control agent-ca init -key-out ./agent-root.key
```

The command refuses to run twice: re-running it fails with `agent CA already
initialized (refusing to overwrite the trust root)`
([`enroll.go`](../../internal/enroll/enroll.go) line 253). A repeatable
bootstrap job can pass `-if-missing`, which succeeds and changes nothing when
the CA exists
([`enroll.go`](../../cmd/probectl-control/enroll.go) lines 37-59). `-years 10` gives the
issuing intermediate ten years instead of one, for an installation where nobody
will be there to renew it with the root key ([one server](../server-install.md) uses it).

The hierarchy has three tiers:

| Tier | Lifetime | Holds a key where |
| --- | --- | --- |
| Root | 10 years | Offline, in your custody. The control plane never stores it. |
| Issuing intermediate | 1 year | Sealed by the envelope key in the `agent_ca` table |
| Leaf (the sensor's SVID) | 24 hours | On the sensor host |

Three tiers are deliberate. The root key signs once and goes into a vault.
The intermediate is the working stamp. If the working stamp is ever
compromised, the vault stamp can mint a replacement without re-keying the
deployment.

**Where the root key goes.** To a terminal, the command prints the key once.
To anything else it refuses, because a Job's pod log or a continuous integration artifact would
keep the key. Choose `-key-out <file>`, which creates the file with mode 0600 (an existing file keeps its mode),
or `-print-key` when you pipe into a vault
([`enroll.go`](../../cmd/probectl-control/enroll.go) lines 60-120). Move the
key to offline custody (a hardware security module, a sealed envelope or an
offline vault) and delete the file. With `-seal`, that file is encrypted with the
envelope key, for a place that is not offline yet: `probectl-control backup-open`
opens it. [One server](../server-install.md#backup-and-restore) keeps it so until
you have printed the key and let it be removed. The control plane needs the root key for
one thing only: issuing a new intermediate (see
[Renewing the issuing CA](#renewing-the-issuing-ca-once-a-year-with-the-offline-root)).

The command also appends an `agent_ca.initialized` record to the provider
audit stream. It never records the key.

**Give the listener the public bundle.** The agent listener verifies each
connecting certificate against a file you point
`PROBECTL_AGENT_TLS_CA_FILE` at. Write that file from the database:

```sh
probectl-control agent-ca export /etc/probectl/agent-ca.crt   # "-" writes to standard output
```

`export` copies only public certificates (the root, the intermediate and a
superseded intermediate while one is still valid), so it needs no envelope
key. It writes a world-readable file (mode 0644) and does not create parent
directories
([`enroll.go`](../../cmd/probectl-control/enroll.go) lines 237-255).

## Enrolling an agent

### The short way: one command

For a test agent, **Admin & Settings → Agents → Add a test agent** makes the whole
command. Say what the agent is called and where it will run, paste the command
there, and the dialog says when the agent is online. The token in it works once
and expires within the hour. Its line starts with a space, which keeps it out of
the history of most shells, and no process list shows it.

- **With Docker** the command starts the agent's image with environment
  variables alone. An agent without a configuration file enrolls with the control
  plane that `PROBECTL_AGENT_ENROLL_SERVER` names, and has the defaults that a test
  agent needs ([`config_join.go`](../../internal/agent/config_join.go)).
- **With a package** it installs the package and runs `probectl-agent join`, which
  you can also run yourself:

  ```sh
  printf '%s\n' "$TOKEN" | sudo probectl-agent join \
    --server https://control.example:8443 --ca-pin <hex sha256> \
    --expected-tenant 11111111-1111-4111-8111-111111111111 --name branch-office
  ```

  `join` writes `/etc/probectl/agent.yaml` (and keeps the old file beside it), hands
  the token to the service, starts it and waits until it has joined. It also gives
  the service the raw-socket permission that tracing the way to a target needs;
  `--path-tracing=false` leaves that out ([`join.go`](../../cmd/probectl-agent/join.go)).
  Leave out `--ca-pin` when the host already trusts the certificate. `--routes` lets the
  agent take the routes of a BGP router on the same computer
  ([Your own BGP routers](../bgp-own-routers.md)).

`--allow-private-targets`, or the check box in the dialog, lets tests from the
console reach private addresses from that agent. It is off unless you ask for it,
and the dialog offers it only where one operator owns both ends.

The rest of this section is the same thing step by step, for other sensors and for
your own tooling.

### Step 1: mint an enrollment token

Pick one of two ways. They share one code path, `MintToken`.

```sh
# On the control host. Talks to the database, not the API.
probectl-control enroll-token -tenant 11111111-1111-4111-8111-111111111111 \
  -name branch-1 -ttl 1h
```

```sh
# Through the API. Needs the agent.write permission; the token lands in the
# caller's own tenant.
curl --fail --cacert ca.pem -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name": "branch-1", "ttl_seconds": 3600}' \
  https://control.example:8443/v1/agents/enroll-tokens
```

Both ways show the token once. The command-line interface (CLI) prints the token, the token's ID (you
need it to revoke an unused token) and the expiry. The API answers `201` with
`token`, `id`, `tenant_id` and `expires_at`
([`enrollapi.go`](../../internal/control/enrollapi.go) lines 130-179).

Both ways add the server certificate pin to the output, but only when
`PROBECTL_TLS_CERT_FILE` points at the certificate the control plane serves
(`server_cert_pin` in the API response). The pin is the SHA-256 fingerprint of
that certificate. A sensor uses it in step 2 to recognize the right server
before it holds any CA. Without `PROBECTL_TLS_CERT_FILE`, no pin prints, and
you use `--ca-file` in step 2.

**The token rules.** This table is the home for the token's lifetime and
use-once rules.

| Rule | What the code does | Evidence |
| --- | --- | --- |
| Format | `pjt_` followed by 64 lowercase hexadecimal characters (32 random bytes). The `enroll --token-stdin` CLI checks this shape before contacting the server; it refuses `--token` in process arguments. First-boot `PROBECTL_AGENT_JOIN_TOKEN` and `enroll.token_file` send any non-empty string; the server checks only the `pjt_` prefix, and a bad value then fails the hash lookup with the same 401. | `MintToken`; `ReadEnrollmentToken`; `Enroll` (server) |
| Shown once | The database stores the SHA-256 hash only (`token_hash`, unique). A database read cannot recover a usable token. | `MintToken`; migration `0041` |
| Names the tenant | The tenant is a column of the token row. The API mints into the caller's tenant. The CLI requires `-tenant`. | `Create`; `handleMintEnrollToken`; `runEnrollToken` |
| Lifetime | Default 1 hour; maximum 24 hours. `-ttl` (a duration) on the CLI and `ttl_seconds` in the API change it. Zero or negative selects the default. Longer values are refused before the token is generated or stored. The API checks seconds before converting to a duration, so an oversized integer cannot wrap into a shorter lifetime. | `DefaultTokenTTL`; `MaxTokenTTL`; `MintToken` |
| Single use | Redemption is one `UPDATE ... WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > now()`. Of two simultaneous redemptions, one wins. It commits with the identity and the audit entry, so a failed redemption leaves the token unused. | `SpendScoped` |
| Optional pin | `-agent` (CLI) or `agent_id` (API) fixes the agent ID the token will create. Without it, the control plane assigns a random version 4 UUID. A pinned ID that was revoked cannot enroll. | `Enroll`; `newAgentID` |
| One refusal for every failure | An unknown, used, expired, revoked or wrong-tenant token all return `401 invalid enrollment token`. The caller cannot tell which check failed. | `ErrEnrollTokenInvalid`; `handleAgentEnroll` |
| Void early | `probectl-control revoke-enroll-token -id <token-id>` ends an unused token. A redeemed token cannot be revoked; revoke its agent instead. No API route does this. | `RevokeReturningTenant` |
| Audited | The mint writes `agent.enroll_token_minted`, in the tenant's audit stream and, for the CLI, the provider stream too. A redemption writes `agent.enrolled`; if that entry cannot be saved, nothing is issued. | `handleMintEnrollToken`; `runEnrollToken`; `enrollforensics.go` |

The token authenticates exactly one enrollment, and the CLI mint records
`cli` as the creator on the row.

### Step 2: redeem the token on the sensor host

```sh
probectl-agent enroll \
  --server https://control.example:8443 \
  --token-stdin \
  --expected-tenant 11111111-1111-4111-8111-111111111111 \
  --dir /var/lib/probectl-agent/identity \
  --ca-pin <hex sha256>        # or: --ca-file ca.crt
```

For an interactive enrollment, paste the token on standard input, press
Enter, then Ctrl-D. For automation, pipe it from the job's secret store. Both
keep the token out of the process list. The CLI refuses `--token` and requires
`--token-stdin` for a new enrollment. `--if-needed` can return before reading
stdin when a valid identity for the expected tenant already exists.

What the command does, in order
([`enroll.go`](../../cmd/probectl-agent/enroll.go) and
[`identity.go`](../../internal/agent/identity.go) `Enroll`):

1. It reads at most 128 bytes from standard input and checks the token's
   shape.
2. It builds the enrollment URL. It refuses `http://` unless you pass
   `--allow-plaintext-loopback` and the host is `localhost` or a loopback
   address.
3. It makes the ECDSA key pair and the CSR in memory.
4. It chooses how to trust the server: the pin, else `--ca-file`, else the
   system roots.
5. It creates the identity directory with mode 0700 and proves a file can be
   created there. This happens before the token is spent, so a read-only
   volume or a wrong `--dir` costs an error and not a burned token.
6. It posts the token, the CSR, the hostname and the agent version. With
   `--expected-tenant` it also sends the expected tenant, which makes the
   control plane compare it with the token's tenant before it consumes the
   token.
7. It checks that the returned certificate's SPIFFE name carries the expected
   tenant, then writes the files.

**Trust in the server on first contact.** A pin is the SHA-256 of the server's
leaf certificate. A pin that does not match stops the connection. There is no
trust-on-first-use fallback ("accept whoever answers first and remember
them"). Under a pin, the agent saves the authority behind that certificate as
`server-ca.pem`: the root that this computer's own trust store leads the chain
to, or else the last certificate that the server sent
([`anchor.go`](../../internal/crypto/anchor.go)). So a renewed certificate from
the same authority still verifies. An agent from before v0.7.15 may have saved
the server's own certificate alone. It replaces that by the authority at its
next daily rotation, once the server sends its authority along. With neither `--ca-pin` nor `--ca-file`, the
system trust roots verify the server, which is right when the control plane
serves a publicly issued certificate.

**Tenant assertion.** `--expected-tenant` is a veto, never authority. It can
only make a token fail. It cannot change where the identity lands. Both the
control plane and the agent must support this mode. Add `--if-needed` to keep
a current identity for the same tenant on a repeat deployment: the command
exits with `existing identity matches the expected tenant` and spends no
token. A partial, expired or foreign identity ends in an error that needs an
operator
([`identity.go`](../../internal/agent/identity.go) lines 103-137). For
fleet use, see [MSP deployment from an RMM](../ops/rmm-deployment.md#msp-deployment-from-rmm).

**What you should see.** On success the command prints `enrolled:` with the
SPIFFE name, the `svid expires:` time and a configuration snippet. The
repository tests this path against a stand-in server in
[`identity_test.go`](../../internal/agent/identity_test.go). These three
failures are real, recorded by running the built binary at this commit (the
first needs no network because the URL check runs first):

```text
$ printf %s "$TOKEN" | probectl-agent enroll --server http://control.example:8443 --token-stdin --expected-tenant 11111111-1111-4111-8111-111111111111 --dir /var/lib/probectl-agent/identity
probectl-agent enroll: enroll: plaintext http:// enrollment is refused; use https:// or the explicit loopback-only dev override

$ echo not-a-token | probectl-agent enroll --server https://control.example:8443 --token-stdin --expected-tenant 11111111-1111-4111-8111-111111111111 --dir /var/lib/probectl-agent/identity
probectl-agent enroll: enroll: standard input did not contain one valid join token

$ printf %s "$TOKEN" | probectl-agent enroll --server https://127.0.0.1:1 --token-stdin --expected-tenant 11111111-1111-4111-8111-111111111111 --dir <scratch>/idx
probectl-agent enroll: Post "https://127.0.0.1:1/enroll/agent": dial tcp 127.0.0.1:1: connect: connection refused
```

`$TOKEN` was a well-formed but unissued token (`pjt_` plus 64 hexadecimal
characters). After the third run the identity directory existed with mode
`drwx------` and held no files, and no token was spent. The control-plane
side of enrollment needs a database. This page shows no output for it,
because none could be recorded here. The integration tests exercise it:
[`enroll_integration_test.go`](../../internal/enroll/enroll_integration_test.go).

### Step 3: point the agent configuration at the identity

```yaml
tls:
  cert_file: /var/lib/probectl-agent/identity/cert.pem
  key_file:  /var/lib/probectl-agent/identity/key.pem
  ca_file:   /var/lib/probectl-agent/identity/server-ca.pem
identity:
  server: https://control.example:8443   # with identity.auto_rotate not false, turns on automatic renewal
```

Automatic renewal runs only when `identity.server` is set and `identity.auto_rotate` is not `false`
([`config.go`](../../internal/agent/config.go) line 132; [Configuration](../configuration.md) does not document `auto_rotate` yet).

Two trust checks use two different CAs:

- `tls.ca_file` is what the **agent** uses to verify the **control plane**:
  the gRPC listener, and the HTTPS endpoint that renewal calls.
- `PROBECTL_AGENT_TLS_CA_FILE` is what the **control plane** uses to verify the
  **agent**.

`enroll` writes the first one for you. `server-ca.pem` holds the trust the
enrollment itself verified the server against: the `--ca-file` bundle, or the
certificate a `--ca-pin` matched. The other bundle, `ca.pem`, is the agent CA
bundle. It vouches for agents. It verifies the control plane only in
deployments that issue the server certificates from the agent CA. If you
enrolled with neither flag, the command writes no `server-ca.pem` and prints
the system bundle path for `ca_file` instead. The worked laptop example is in
[Getting started](../getting-started.md#step-3-enroll-the-first-sensor).

**When the control plane gets a certificate from another authority**, for example
your company's in place of its own, agents stay connected. The control plane also
holds a certificate that the agent CA has signed, made in memory each day, and
shows it to whoever asks for the name `agents.probectl.internal`. An agent that
does not trust the certificate that everybody gets asks for that one, and checks
it against its `ca.pem`: on its stream, and when it renews its identity
([`agentdoor.go`](../../internal/crypto/agentdoor.go)). It logs that it does so.
An agent that trusts neither does not connect. Behind an ingress that ends TLS
itself, that name leads nowhere, so there update `ca_file` to the new authority. Do
the same where another authority than probectl issues the identities of your agents.

With central test distribution on, the enrollment response also carries the
deployment's test-bundle public key, and the agent saves it as `testsync.pub`.
That is all the agent needs to pull and verify the tests you define. The key
is validated as an Ed25519 public key before it is stored. Renewal delivers
the same key, so an agent enrolled before the key existed gets it at its next
renewal. [Configuration](../configuration.md#central-tests-test_sync) owns the
settings.

### Enroll on first boot (token-on-boot)

Steps 2 and 3 can run on their own at start-up, which suits containers and
[DaemonSets](../glossary.md#daemonset). Ship a token instead of a prepared
identity:

```yaml
control_plane:
  grpc_addr: control.example:9443
tls:
  cert_file: /var/lib/probectl-agent/identity/cert.pem   # enrollment writes here
  key_file:  /var/lib/probectl-agent/identity/key.pem
  ca_file:   /etc/probectl/control-ca.crt   # must exist at first boot
identity:
  server: https://control.example:8443
enroll:
  token_file: /var/run/secrets/probectl/join-token
  # ca_pin: <hex sha256>   # alternative first-contact trust
```

```sh
# Or, with the token in the environment (for example from a Kubernetes Secret):
PROBECTL_AGENT_JOIN_TOKEN=pjt_...  probectl-agent -config agent.yml
```

On start, the agent looks at the directory of `tls.cert_file`
([`main.go`](../../cmd/probectl-agent/main.go) lines 118-143, `EnsureIdentity`).

| Situation | What happens |
| --- | --- |
| `cert.pem` and `key.pem` both exist | Nothing. A present identity is never overwritten, and an expired one is left to renewal. |
| No identity and no token | The agent exits at once and tells you to mint a token. There is no token-less agent transport. |
| No identity, a token, and no server | The agent exits and asks for `identity.server` or `enroll.server`. |
| No identity, a token and a server | It enrolls. A transient failure (control plane not up, a 5xx, a network error) retries with a delay that starts at 1 second and doubles until it reaches 32 seconds, for about five minutes, and then exits with an error. A 4xx (a used, expired, invalid or revoked token, or a bad CSR) exits at once. |

The environment variable beats `enroll.token_file`. The enrollment target is
`identity.server` unless `enroll.server` overrides it. The configuration keys
are in [Configuration](../configuration.md). With `enroll.expected_tenant` a
token of another tenant is refused before it is spent. The agent never logs the
token.

First-contact trust still applies. The boot enrollment verifies the server
with `enroll.ca_pin` if set, else with the file at `tls.ca_file`, else with the
system roots. A missing `ca_file` is a transient failure: the agent retries and
gives up after the window, and it never connects unverified.

### Other planes

BMP routers, eBPF collectors that want an agent-channel certificate, and
evidence certificates use the same CA, the same issuance code, the same
tables, the same renewal proof and the same revocation. They register through
`POST /v1/collectors/register` (permission `agent.write`) or
`probectl-control register-collector`, with a token, a `plane` and, for `bmp`
and `entity`, a CSR made on the device. An `entity` registration needs a token
pinned to an existing agent, so it adds a credential to that agent and cannot
make a new one. A `bmp` or `ebpf` registration counts against the tenant's
agent quota
([`enrollapi.go`](../../internal/control/enrollapi.go) lines 204-259).

## Identity files on disk

Enrollment and every renewal write the files as one unit. The agent creates a
fresh version directory, writes each file with `fsync`, then swaps one
`current` link with an atomic rename. A kill, a power loss or a full disk
leaves the old identity or the new one, never a certificate beside a key that
is not its own. The agent also refuses to write a pair whose key does not
match the certificate. The previous version stays until the next renewal
([`identitystore.go`](../../internal/crypto/identitystore.go)).

| Path in `--dir` | What it holds | Mode |
| --- | --- | --- |
| `cert.pem` (link to `current/cert.pem`) | The leaf SVID followed by the issuing intermediate | 0600 |
| `key.pem` (link to `current/key.pem`) | The agent's ECDSA P-256 private key | 0600 |
| `ca.pem` (link to `current/ca.pem`) | The agent CA bundle: root, intermediate, and a superseded intermediate during a renewal overlap | 0600 |
| `server-ca.pem` | The trust that verified the control plane at enrollment. Absent when the system roots were used. | 0600 |
| `testsync.pub` | The test-bundle public key. Present only with central test distribution. | 0600 |
| `current`, `v-<n>/` | The link and the version directories behind the three links above | directories 0700 |

The identity directory itself is created with mode 0700. The private key is
made on the agent host and never leaves it: only the CSR travels. The test
[`identity_test.go`](../../internal/agent/identity_test.go) lines 138-160
checks the 0600 modes.

## Rotation

**Rotation** replaces a certificate before it expires, like the daily badge
renewal. The runtime handles it when `identity.server` is set. The agent
checks once a minute. When more than two thirds of the certificate's
lifetime has passed (about 16 hours into a 24-hour certificate), it:

1. Makes a fresh key and CSR.
2. Signs the CSR's bytes with the current key. Only the holder of the current
   private key can produce that proof.
3. Posts the current certificate, the CSR and the proof to
   `POST /enroll/agent/rotate`.
4. Checks that the answer has the same tenant, agent and plane, then replaces
   the files atomically.

The server checks, in this order
([`enroll.go`](../../internal/enroll/enroll.go) `Rotate`): the presented chain
verifies against its own hierarchy at the current time with the
client-authentication key usage; the certificate carries a registered SPIFFE
name; the proof verifies; the identity is not revoked; and the serial number
is one this deployment recorded for that tenant and agent. Then it signs. The
source serial must not have issued a successor already; a row lock and the
successor insert share one tenant-scoped database transaction, so concurrent
rotation requests cannot both succeed. A replay returns `401 rotation refused`.
If the response is lost after the server records a successor, the operator must
mint a fresh enrollment token for that agent; the server cannot replay the
certificate response. The identity can never change on rotation: the server
builds the new name from the proven one. A failed check or a bad CSR returns
`401 rotation refused`; a database or internal error returns `500 rotation
failed`; malformed JSON returns 400, a throttled caller 429 and an unconfigured
CA 503
([`enrollapi.go`](../../internal/control/enrollapi.go) lines 391-430).

The mTLS client checks the certificate file at most every 10 seconds (the
only place this page gives that figure), at a handshake, and loads a changed pair, so there is no restart and no gap in
ingest
([`identity.go`](../../internal/crypto/identity.go)). If a replacement
certificate carries the wrong SPIFFE prefix, the agent keeps the old pair.

The rotation request rides the HTTPS bootstrap API, not the mTLS data channel.
It authenticates itself with the chain and the possession proof. It verifies
the server against `tls.ca_file`. The first-contact pin applies only to
enrollment. The same per-IP limiter that protects sign-in throttles
`/enroll/agent` and `/enroll/agent/rotate`, and no signing happens before the
token or proof check ([`authlimit.go`](../../internal/control/authlimit.go)).

A failed rotation retries every minute while the current certificate is still
valid and logs an error. Rotating at two thirds leaves about eight hours of
slack for a control plane that is down.

To force the same rotation by hand, for example during a drill:

```sh
probectl-agent rotate \
  --server https://control.example:8443 \
  --dir /var/lib/probectl-agent/identity \
  --ca-file /etc/probectl/control-plane-ca.crt
```

Without `--ca-file`, the command verifies HTTPS with `<dir>/server-ca.pem`,
and only when that file is absent with `<dir>/ca.pem`.

### What retries cannot save you from

Rotation is a network call, so it is also a reachability problem. If an
agent cannot reach `identity.server` for a whole lifetime (a network policy
that admits only telemetry ports, a firewall rule, a [DNS](../glossary.md#dns) change), the retries
expire with the certificate. An expired certificate cannot rotate itself: the
server verifies the chain at the current time and refuses it, exactly as it
refuses a stranger. The agent must enroll again with a fresh token. In
[Kubernetes](../glossary.md#kubernetes), this is why the [Helm](../glossary.md#helm)
chart opens the API port to agent pods. It scopes the rule to the namespace
where agents run plus their pod label, never to a label alone
(`networkPolicy.agentNamespace` and `networkPolicy.agentEnrollmentFrom` in
[`values.yaml`](../../deploy/helm/probectl/values.yaml)).

The failure is quiet, so the product shows it in three places:

| Where | What it shows |
| --- | --- |
| `GET /v1/agents` | `identity_state`, `identity_expires_at` and a sentence in `identity_reason` |
| Admin & Settings → Agents & collectors in the web console | An **Agent identity** column, and a fleet verdict of *Identity expired* whose next action is re-enrollment |
| `probectl agent list` and `probectl agent get` | An `IDENTITY` column and an `identity:` line |

`identity_state` takes one of four values
([`agentfleet.go`](../../internal/control/agentfleet.go) lines 293-316):

| Value | Meaning |
| --- | --- |
| `current` | The certificate is valid and less than 75% of its lifetime has passed. |
| `renewal_overdue` | 75% of the lifetime has passed with no rotation recorded. The agent sits in this state for hours before it stops, so it is the state to watch. |
| `expired` | The certificate's end time has passed. The agent must enroll again. |
| `unknown` | No issuance is recorded for the agent, so the lifetime cannot be read. It is never reported as healthy. |

## Renewing the issuing CA (once a year, with the offline root)

The intermediate that signs every SVID lives one year. The root that can
replace it is offline by design, so the deployment cannot renew itself. When
the intermediate expires, enrollment and rotation refuse, and the fleet stops
within one SVID lifetime. This is the one dated maintenance task in the
product. Renew with the root key retrieved from custody for this one command:

```sh
probectl-control agent-ca renew -root-key ./root.key        # -years 1 by default; 1 to 10
probectl-control agent-ca export /etc/probectl/agent-ca.crt # re-export wherever it is pinned
# then put root.key back in offline custody and delete the copy
```

The command checks that the key opens the deployment's root certificate
before it writes anything. It then signs a new intermediate, keeps the old
certificate under a second name until the old one expires, and appends an
`agent_ca.renewed` record to the provider audit stream
([`enroll.go`](../../internal/enroll/enroll.go) `RenewIntermediate`).

**On Kubernetes, pipe the key in.** The control image has no shell and no
`tar`, so `kubectl cp` into it fails. `-root-key -` reads the key from
standard input, the same way `agent-ca export -` writes to standard output:

```sh
kubectl -n probectl exec -i deploy/probectl -c control -- \
  probectl-control agent-ca renew -root-key - < ./root.key
kubectl -n probectl exec deploy/probectl -c control -- \
  probectl-control agent-ca export - > ./agent-ca.crt
```

`exec -i` is required: without it the command gets a closed standard input
and refuses. The command reads at most 64 KiB. Do not mount the root key as a
Secret to get around this. That writes the offline root into the cluster
store and onto every replica, which is what keeping it offline prevents
([`enroll.go`](../../cmd/probectl-control/enroll.go) lines 124-220).

**Renewal is safe at any time.** The superseded intermediate stays valid in
the trust bundle until its own expiry, so every agent that holds a leaf it
signed keeps verifying and moves to the new chain at its next rotation.
Nothing is re-enrolled and no agent restarts.

**Confirm it took.** The renewal writes the database. Every running control
plane replica adopts the new intermediate on its next periodic re-read, the
same 30-second cycle that installs revocations. Check `GET /v1/diagnostics`:
`checks[agent_ca].detail` names the issuing expiry and changes to the new date
within that window. A replica that cannot read the new certificate logs the
failure and keeps signing with the working one
([`builders.go`](../../cmd/probectl-control/builders.go) lines 1133-1166).

**You do not have to remember the date.** `GET /v1/diagnostics` (admin)
reports the `agent_ca` check as degraded once the intermediate has passed 75%
of its life (about 91 days of warning for the shipped one-year lifetime), and
it names the command to run. It is not part of `/readyz`: a CA that expires in
three months needs scheduling, not removal of a healthy replica from the load
balancer ([`diagnostics.go`](../../internal/control/diagnostics.go) lines
70-110 and 561-571).

## Revoking an agent

**Revocation** tells the deployment to stop trusting an identity before its
certificate expires, like the badge office's deny list.

```sh
probectl-control revoke-agent -tenant 11111111-1111-4111-8111-111111111111 -agent <id>   # database-direct
POST /v1/agents/{id}/revoke                                                              # needs agent.write
```

The API answers with `agent_id`, `spiffe_id` and `live_serials_revoked`.
`DELETE /v1/agents/{id}` still exists but is deprecated in favor of this route
([`apilifecycle.go`](../../internal/control/apilifecycle.go)).

What happens inside
([`enrollment.go`](../../internal/store/enrollment.go) `RevokeAgent`):

1. In one tenant-scoped transaction, the database stamps every identity row
   of that tenant and agent as revoked.
2. It returns the serial numbers that have not expired and the SPIFFE name.
3. The API pushes both into the live deny list at once. The CLI cannot reach
   a running process, so every control plane replica reloads the persisted
   list on that 30-second cycle.
4. From the next call, handshakes with those serials or that SPIFFE name are
   refused. Denying the name means a re-issued certificate for the same
   identity is refused too. An already-open results stream is refused before
   its next frame reaches the bus.
5. Enrollment with a token pinned to that agent, and rotation, refuse the
   identity.

A control plane that cannot load the persisted list at start-up (five
attempts, two seconds apart) refuses to serve agent traffic. It fails closed
rather than serve with an empty list
([`builders.go`](../../cmd/probectl-control/builders.go) lines 967-1049).
Both commands append `agent.revoked` to the tenant's audit stream.

No command un-revokes an identity. To bring the host back, mint a new token
without an agent pin: it creates a new agent ID. An unused token that
leaked has its own smaller revoke:

```sh
probectl-control revoke-enroll-token -id <token-id>
```

It voids the invitation, not the badge. It reports `no unredeemed token with
id ...` and changes nothing when the token is already redeemed, already
revoked or unknown.

## Security properties (what to rely on)

| Property | Mechanism | Evidence |
| --- | --- | --- |
| Replay-proof bootstrap | A single-use token consumed by a guarded update inside one transaction; only a hash stored; one hour by default; an unused token can be voided | `SpendScoped`; migration `0041` |
| Tenant binding | The SPIFFE name is written by the server from the token's tenant; the CSR cannot name one; the transport reads the tenant from the certificate | `SignCSR`; `service.go` |
| Tenant isolation in storage | The token and identity tables carry table-level tenant policies, enabled and forced for the table owner too, on `tenant_id` (migration `0041` lines 34-35 and 60-61) with tenant policies (migration `0070`); every write with a known tenant runs inside a tenant transaction | migrations `0041`, `0070`; `store/enrollment.go` |
| Key custody | Agent keys are made on the agent; the root key is offline; the intermediate key is sealed at rest, and `agent-ca init` refuses to store it unsealed | `CreateCSR`; `sealCAKey` |
| Bounded theft | A 24-hour leaf; every serial is recorded and feeds the revocation list | `DefaultLeafTTL`; `Record` |
| Plane separation | Four SPIFFE planes, parsed separately; each listener and call admits only its own | `spiffe.go`; `mtls.go` |
| Foreign identities refused | The trust domain is pinned to `probectl`; the certificate must hold exactly one canonical SPIFFE URI | `ParseSPIFFEID`; `spiffeIDFromCert` |
| Throttled bootstrap | `/enroll/agent` and `/enroll/agent/rotate` ride the per-IP limiter; failures count against it | `server.go` 717-718 |
| Uniform refusals | Token failures return one message; a tenant found while refusing goes to audit and never into the error text | `refuseTenant`; `RefusalTenant` |
| Transport | Enrollment and rotation require HTTPS (enrollment alone has the loopback-only `--allow-plaintext-loopback` exception), with a TLS 1.3 floor on probectl-to-probectl connections | `enrollmentEndpoint`; `hardenedServerTLS` |

The threat model and the stated residuals are in the
[decision record](../adr/agent-enrollment.md).

## Failure modes

| You see (agent output) | Cause | What to do | Server's own text (curl or server logs) |
| --- | --- | --- | --- |
| `plaintext http:// enrollment is refused` | The URL is `http://` | Use `https://`. For local development only, `--allow-plaintext-loopback` with a loopback host. | - |
| `standard input did not contain one valid join token` | The input is not `pjt_` plus 64 hexadecimal characters | Pipe the exact token and nothing else. | - |
| `could not read one enrollment token from standard input` | More than 128 bytes arrived on standard input | Pipe the token alone. | - |
| `server certificate pin mismatch (refusing; ...)` | The server presents a different certificate than the pin names | Check that you have the right server. Do not remove the pin to make it pass. | - |
| `enroll: server answered HTTP 401` | The token is unknown, used, expired, revoked, or belongs to another tenant than `--expected-tenant` | Mint a new token. The server will not say which. | `invalid enrollment token` |
| `enroll: server answered HTTP 401` | The token pins an agent ID that was revoked | Mint a token without a pin. | `enrollment refused` |
| `enroll: server answered HTTP 400` | The CSR does not parse or its signature fails | Run the current `probectl-agent enroll`. | `invalid CSR` |
| `enroll: server answered HTTP 503` | `agent-ca init` has not run | Run it ([One-time deployment setup](#one-time-deployment-setup)). | `agent enrollment is not configured (run: probectl-control agent-ca init)` |
| `enroll: server answered HTTP 429` | Your [IP](../glossary.md#ip) failed enrollment or sign-in too often | Wait for `Retry-After`. | `too many authentication attempts — retry later` |
| `identity dir ... is not writable (nothing was redeemed ...)` | A read-only volume or a wrong `--dir` | Fix the mount and reuse the same token. | - |
| `enroll-on-boot: no agent identity in <dir> and no join token` | A first-boot agent with neither | Set `PROBECTL_AGENT_JOIN_TOKEN` or `enroll.token_file`. | - |
| `enroll-on-boot: control plane refused the join token (enroll: server answered HTTP 4xx)` | A 4xx answer | Mint a fresh single-use token. | - |
| `agent identity expired at <time>` in a gRPC `Unauthenticated` answer | The certificate expired without renewing | Enroll again with a new token ([What retries cannot save you from](#what-retries-cannot-save-you-from)). | - |
| `agent CA already initialized (refusing to overwrite the trust root)` | A second `agent-ca init` | Use `-if-missing` in automation. | - |
| `refusing to print the root CA private key to a non-terminal` | Standard output is a pipe or a log | Use `-key-out` or `-print-key`. | - |
| `the supplied root key does not open this deployment's root CA` | Wrong file given to `agent-ca renew` | Fetch the right key from custody. | - |
