# Getting started from source

> - **Kind:** How-to
> - **What it is:** The steps to build probectl from this repository, start its dependency stack, run one [control plane](glossary.md#control-plane) from source, and feed it data from a synthetic-probe agent and an [eBPF](glossary.md#ebpf) agent.
> - **Why it exists:** The evaluation stack in [Getting started](getting-started.md) hides every moving part behind one command. This page shows each part, so a developer or evaluator can see how the pieces connect and can change them.
> - **Use it when:** You want to build the binaries yourself, run the control plane against real [Postgres](glossary.md#postgres), [Kafka](glossary.md#kafka) and [ClickHouse](glossary.md#clickhouse) on your own machine, or learn what the evaluation stack does for you.
> - **Read before:** [Getting started](getting-started.md) — it explains the consumer and producer idea this page relies on, and the one-command evaluation stack.
> - **Read after:** [Install probectl: start here](ops/install-front-door.md) — the supported way to deploy a real control plane and its sites.

## Building it yourself from source (the ground truth under the eval stack)

You will build the binaries, start the backing services in containers, and run
the control plane as a normal process on your machine. One control plane then
serves all three paths on this page.

### How the pieces fit

There are three ways to run probectl locally. They differ in what runs for you.

| Way | What runs | What it lacks | Home |
| --- | --- | --- | --- |
| Shipped all-in-one ([`deploy/compose/probectl.yml`](../deploy/compose/probectl.yml)) | The control plane ([HTTPS](glossary.md#tls) on 8443) and one [Postgres](glossary.md#postgres) | It does not publish the agent [gRPC](glossary.md#grpc) port, does not set any `PROBECTL_AGENT_*` variable (the file has no agent address or agent transport files), and runs a release image, which has no evaluation auth. You cannot attach an agent or call the [API](glossary.md#api) without an identity provider unless you add wiring. | [Install](install.md) |
| Evaluation stack ([`deploy/compose/eval.yml`](../deploy/compose/eval.yml)) | A control plane that Compose builds locally from the repository `Dockerfile` with the `devauth` build tag, plus sample data | It hides the wiring on purpose | [Getting started](getting-started.md#the-fastest-way-to-first-data-the-evaluation-stack) |
| Dependency stack ([`deploy/compose/dev.yml`](../deploy/compose/dev.yml)) plus a control plane from source (this page) | Postgres, [Kafka](glossary.md#kafka), [NATS](glossary.md#nats), [ClickHouse](glossary.md#clickhouse) and [Prometheus](glossary.md#prometheus), in containers. You run the control plane yourself. | Nothing: you supply every setting | This page |

The header of `dev.yml` names four services. The file also defines a NATS
server, which this page does not use.

> **Everything below assumes one [tenant](glossary.md#tenant)**, the built-in
> default tenant `00000000-0000-0000-0000-000000000001`
> ([`tenancy.go`](../internal/tenancy/tenancy.go)). A tenant is one isolated
> customer or organization in a deployment. In a multi-tenant or provider
> deployment you create tenants first: see [Administration](admin.md).
> Single-tenant is the one-tenant case of the same code.

### Before you start

| You need | Version or detail | Where the repository says so |
| --- | --- | --- |
| Go | 1.26.12 (the `go` line is exact on purpose) | [`go.mod`](../go.mod) |
| Docker with Compose | A release whose `docker compose` command accepts `up -d --wait` | [`Makefile`](../Makefile) target `compose-up` |
| Free local ports | 5432 (Postgres), 9092 (Kafka), 8123 (ClickHouse [HTTP](glossary.md#http)), 9090 (Prometheus), 8443 (control plane HTTPS), 9443 (agent gRPC) | [`dev.yml`](../deploy/compose/dev.yml) `ports`, and the commands below |
| Node and npm, only to build the web UI | Node `>=26 <27`, npm `>=11 <12` | [`web/package.json`](../web/package.json) `engines` |
| `psql`, or the dev stack's Postgres container | any | `make dev-bootstrap` uses the host's `psql` when there is one, and otherwise the `postgres` container that `make compose-up` starts |
| `clang`, `bpftool` and a kernel with [BTF](glossary.md#btf), only for the live eBPF build | Linux host | [`Makefile`](../Makefile) target `ebpf-agent` |

[Development](development.md#install-the-toolchain) lists the full toolchain, and [Where the pin is written](build/toolchain.md#where-the-pin-is-written) shows where the Go version is pinned. Run `go version` to check yours.

`make help` lists every target. The ones this page uses are `build`, `ui`,
`build-devauth`, `compose-up`, `dev-bootstrap`, `compose-down` and `ebpf-agent`.

### Shared setup: one control plane for all three paths

#### 1. Build the binaries

```sh
make build           # ./bin/probectl-control, probectl-agent, probectl-ebpf-agent, ...
make ui              # the web UI, embedded by the next control-plane build (needs Node and npm)
make build-devauth   # ./bin/probectl-control-devauth  (LOCAL EVALUATION ONLY)
```

Run `make ui` before `make build-devauth`, or the control plane serves a
placeholder page at `/ui/` and logs `web UI is not bundled in this binary` at
start. [Build the web UI into the binary](#build-the-web-ui-into-the-binary)
explains what the target does.

`make build` compiles every binary in the `BINARIES` list of the
[`Makefile`](../Makefile) into `./bin` with `CGO_ENABLED=0`.
`make build-devauth` compiles only the control plane, with the `devauth` build
tag, into `./bin/probectl-control-devauth`. A binary without that tag contains
no dev-auth code (`devModeHook` is nil, see
[`auth.go`](../internal/control/auth.go)).

You should see one `>> building <name>` line per binary, then `./bin` holds the
files. A Go build error here usually means a Go version older than `go.mod`
asks for.

#### 2. Start the backing services

```sh
make compose-up      # docker compose -f deploy/compose/dev.yml up -d --wait
```

The target starts the [`dev.yml`](../deploy/compose/dev.yml) stack and waits for
every health check. Postgres holds durable state. Kafka is the
[message bus](glossary.md#message-bus). ClickHouse holds high-volume events.
Prometheus holds metrics. `dev.yml` creates the Postgres user, password and
database all named `probectl`, which is why the URLs below use
`probectl:probectl@localhost:5432/probectl`.

This stack is for local work only. Its listeners are plaintext and its
credentials are defaults. Stop it with `make compose-down`, which also removes
its volumes (`down -v`).

#### 3. Bootstrap the database, keys and certificates

```sh
make dev-bootstrap
```

The control plane checks its own safety before it serves anything, and two of
those checks need setup that a fresh Postgres does not have. It refuses to store
the agent [CA](glossary.md#ca)'s private key unless an envelope key seals it, and it refuses to
serve as a database superuser, because a superuser bypasses the row-level
security that keeps tenants apart. `make dev-bootstrap`
([`dev_bootstrap.sh`](../scripts/dev_bootstrap.sh)) does every step those checks
need, in order, and keeps what already exists when you run it again:

| Step | What happens | Why |
| --- | --- | --- |
| Envelope key | Generates `.probectl-dev/envelope.key`, owner-only. | Secrets at rest, including the agent CA's intermediate key, are sealed with it. Without it `agent-ca init` refuses (`refusing to persist the agent-CA intermediate key as plaintext`). Back it up like any key. |
| Schema | Runs `migrate` as the database owner (`probectl`, a superuser in `dev.yml`). | Migrations create tables and roles, so they need the owner. |
| Runtime login | Creates `probectl_runtime`, a login with no superuser or `BYPASSRLS`, using [`provision-app-login.sql`](../deploy/compose/provision-app-login.sql) and a generated password. | The control plane refuses to serve as a superuser (`the control plane's Postgres LOGIN role "probectl" is a SUPERUSER`). |
| Agent CA | Runs `agent-ca init -if-missing` and writes the root private key to `.probectl-dev/agent-ca-root.key`. | Agents enroll against it over [mTLS](glossary.md#mtls). Move the root key offline: runtime never needs it. |
| Certificates | Runs `gen-cert` (HTTPS certificate for `localhost` and `127.0.0.1`) and `agent-ca export` (the agents' trust bundle) into `.probectl-dev/certs/`. | The control plane serves HTTPS only. |
| Environment | Writes `.probectl-dev/env`, owner-only. | Every setting step 4 needs. |

`.probectl-dev/` is in `.gitignore`. The script reads these optional settings:

| Variable | Default | Use |
| --- | --- | --- |
| `PROBECTL_DEV_OWNER_DATABASE_URL` | `postgres://probectl:probectl@localhost:5432/probectl?sslmode=disable` | Your own Postgres instead of `dev.yml`. The user must be able to create roles. |
| `PROBECTL_DEV_POSTGRES_PORT`, `PROBECTL_DEV_HTTP_PORT`, `PROBECTL_DEV_AGENT_GRPC_PORT` | `5432`, `8443`, `9443` | Ports, when the defaults are taken. |
| `PROBECTL_DEV_STREAMS` | `kafka` | `none` leaves out the Kafka bus and ClickHouse settings (Path 1 does not need them). |
| `PROBECTL_DEV_PSQL` | host `psql`, else the `dev.yml` container | A different command to run SQL as the owner, for example `docker exec -i my-postgres psql -U probectl -d probectl`. |
| `PROBECTL_DEV_DIR` | `.probectl-dev` | Where the files go. |

Keep the root key somewhere offline. The rotation procedure that uses it is in
[Agent enrollment](agent/enrollment.md#renewing-the-issuing-ca-once-a-year-with-the-offline-root).

#### 4. Run the control plane

Run this in its own terminal. It stays in the foreground.

Load the environment that `make dev-bootstrap` wrote, then start the server:

```sh
. .probectl-dev/env
./bin/probectl-control-devauth
```

This environment turns on what every path needs. [Configuration](configuration.md)
is the home for each key and its default. Here is why each group is set:

| Setting | Why this page sets it |
| --- | --- |
| `PROBECTL_AUTH_MODE=dev`, `PROBECTL_DEV_AUTH_ACK`, `PROBECTL_HTTP_ADDR=127.0.0.1:8443` | Dev auth: the three locks in the box below. |
| `PROBECTL_TLS_CERT_FILE`, `PROBECTL_TLS_KEY_FILE` | Set as a pair (config load rejects one without the other). The HTTPS listener serves the certificate from `gen-cert`. |
| `PROBECTL_DATABASE_URL`, `PROBECTL_MIGRATE_ON_BOOT=false` | The Postgres from `dev.yml`, as the `probectl_runtime` login. That login cannot change the schema, so migrations run only from `make dev-bootstrap`. |
| `PROBECTL_ENVELOPE_KEY_FILE` | Seals secrets at rest. Without an envelope key the control plane refuses to start ([`builders.go`](../cmd/probectl-control/builders.go) `no envelope key is resolvable`). |
| `PROBECTL_BUS_MODE=kafka`, `PROBECTL_BUS_BROKERS`, `PROBECTL_BUS_ALLOW_PLAINTEXT=true` | Path 2 needs the Kafka bus. The dev broker has no TLS, and Kafka mode refuses a plaintext broker unless you opt in ([`security.go`](../internal/bus/security.go) line 66). |
| `PROBECTL_FLOWSTORE_MODE=clickhouse`, `PROBECTL_FLOWSTORE_URL`, `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE` | The ClickHouse event store for the bus-based producers. The URL carries no credentials: the control plane authenticates to ClickHouse with the JSON login file that `make dev-bootstrap` writes ([`builders.go`](../cmd/probectl-control/builders.go) `datastoreBasicAuthFactory`), which must be owner-only. |
| `PROBECTL_AGENT_GRPC_ADDR` and the three `PROBECTL_AGENT_TLS_*` files | The agent gRPC listener with [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)). The control plane refuses to start with the address but without all three files ([`config.go`](../internal/config/config.go) line 1646). It reads the cert files at startup, so `gen-cert` and `agent-ca export` must run first. |
| `PROBECTL_TESTSYNC_SIGNING_KEY_FILE` | Turns on central test distribution. The control plane loads the Ed25519 key from this file, or generates it on first start ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) line 547). Every agent you enroll receives the public half, so tests you create in the console, the API or the CLI reach your agents without editing their config. |

The process now serves **HTTPS on loopback** (`https://127.0.0.1:8443`), the agent
**gRPC/mTLS listener** on `127.0.0.1:9443` (Path 1 needs it), and has the Kafka
bus and ClickHouse wired (Path 2 needs them). gRPC is the HTTP/2-based
remote-procedure-call protocol the agents stream over.

> ### `PROBECTL_AUTH_MODE=dev` is evaluation-only, and it is strict
>
> Dev auth gives **every** request an all-permissions principal with **no
> authentication** (it ignores the `Authorization` header). It exists so you can
> call the API on a laptop without an identity provider. The control plane
> refuses to start unless all three locks are open
> ([`validateDevAuthMode`](../cmd/probectl-control/builders.go)):
>
> 1. the binary was built with dev auth (`make build-devauth`). The shipped
>    release image does not contain it, so `PROBECTL_AUTH_MODE=dev` on the
>    shipped compose stack stops with an error;
> 2. `PROBECTL_DEV_AUTH_ACK=i-understand` is set; and
> 3. the listener binds loopback only (`127.0.0.1:...`), never a network interface.
>
> For anything beyond a laptop, use `PROBECTL_AUTH_MODE=session` with an
> [OIDC](glossary.md#sso) (OpenID Connect) identity provider such as Okta,
> Entra ID or Keycloak. See
> [Install](install.md) and [Administration](admin.md). The control plane has
> no plaintext or no-auth mode for production.

Dev auth and TLS are independent: the listener binds loopback (dev auth needs
that) and also serves HTTPS from the certificate you generated. Check that it
is up. Pass the generated CA so `curl` trusts the self-signed certificate:

```sh
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/readyz
```

A ready control plane answers HTTP 200 with `{"status":"ready"}`
([`handlers.go`](../internal/control/handlers.go) line 62). If Postgres is not
reachable it answers 503 with `"status":"not_ready"`. If the command prints a
certificate error, you left out `--cacert`.

You now have a consumer, ready and empty. Pick a path. All the `curl` calls
below omit auth headers because dev auth does not need them. To send a tenant
other than the default, add `-H "X-Probectl-Tenant: <uuid>"`: dev auth accepts
the header, and rejects a value that is not a UUID with HTTP 400
([`devauth.go`](../internal/control/devauth.go)).

### Optional: call the API with a bearer token (session mode)

Skip this unless you run `PROBECTL_AUTH_MODE=session`. Dev auth ignores tokens.

A brand-new deployment has no administrator: every SSO login lands with no
roles. Grant the first admin from the control host. The command is idempotent
and audited, and it creates the user row if the person has not logged in yet
([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go)):

```sh
./bin/probectl-control-devauth bootstrap-admin -tenant 00000000-0000-0000-0000-000000000001 -email operator@example.com
```

Then mint a bearer token for that user. The token uses the same hash-only
`mcp_tokens` store as the [MCP](glossary.md#mcp) server and also works for `/v1` API and CLI calls
([`auth.go`](../internal/control/auth.go) `resolveBearerPrincipal`):

```sh
export TENANT_ID=00000000-0000-0000-0000-000000000001
export USER_ID="$(
  psql 'postgres://probectl:probectl@localhost:5432/probectl?sslmode=disable' -At \
    -v tenant="$TENANT_ID" -v email=operator@example.com \
    -c "SELECT id FROM users WHERE tenant_id = :'tenant'::uuid AND email = :'email' LIMIT 1;"
)"
test -n "$USER_ID"

# The secret prints once. PROBECTL_LOG_LEVEL=error keeps stdout token-only.
PROBECTL_LOG_LEVEL=error ./bin/probectl-control-devauth mcp-token \
  -tenant "$TENANT_ID" -user "$USER_ID" -name first-api-smoke > .probectl-api-token
export PROBECTL_API_TOKEN="$(cat .probectl-api-token)"
```

The token's lifetime is set by `-expires-days`; the flag table is in [Getting started](getting-started.md). The token carries the
user's tenant and [RBAC](glossary.md#rbac-and-abac) permissions. Make a read:

```sh
curl --cacert .probectl-dev/certs/ca.crt \
  -H "Authorization: Bearer $PROBECTL_API_TOKEN" \
  -H "X-Probectl-Tenant: $TENANT_ID" \
  https://127.0.0.1:8443/v1/me
```

`Authorization` proves the user. `X-Probectl-Tenant` is an assertion that must
match the token's tenant, or the request fails closed with an invalid-token
error ([`auth.go`](../internal/control/auth.go) line 506).

The [API](glossary.md#api) is also reachable through the `probectl` CLI, which
reads `PROBECTL_API_URL`, `PROBECTL_API_TOKEN` and `PROBECTL_TENANT`
([`cli.go`](../internal/cli/cli.go) lines 68-70):

```sh
PROBECTL_API_URL=https://127.0.0.1:8443 \
PROBECTL_CA_FILE=.probectl-dev/certs/ca.crt \
PROBECTL_API_TOKEN="$PROBECTL_API_TOKEN" \
PROBECTL_TENANT="$TENANT_ID" \
  probectl --json result latest
```

By default the CLI trusts the operating system's certificate store.
`PROBECTL_CA_FILE` (or `--ca-file`) points it at the self-signed certificate
from `gen-cert`, whose names include `127.0.0.1`, so the URL above verifies. The
CLI's default URL is `https://localhost:8443`
([`cli.go`](../internal/cli/cli.go) line 68).

### Build the web UI into the binary

The control plane serves the web UI from inside its own binary at `/ui/`
(`/` redirects there), behind the same TLS and content-security policy as the
API ([`embed.go`](../internal/webui/embed.go)). A from-source build embeds only a
placeholder page that says the UI is not bundled. The API at `/v1` works either
way.

Build it in before the control plane:

```sh
make ui
make build-devauth
```

`make ui` runs `npm ci` and `npm run build` in `web/`, then copies `web/dist/`
into `internal/webui/dist/`, the directory the control plane embeds. The
release image does the same ([`Dockerfile`](../deploy/docker/Dockerfile) lines
24-54 and 100). The `npm run build` script type-checks, runs a rendered-browser
self-test (`prebuild`), then runs `vite build`
([`package.json`](../web/package.json) `scripts.build`). `PROBECTL_WEB_EDITION`
picks the `core` or `ee` bundle and defaults to `ee` in
[`vite.config.ts`](../web/vite.config.ts) (the release image passes `core`).

The placeholder `internal/webui/dist/index.html` is tracked in git, and `make ui`
overwrites it. Run `make ui-clean` to put it back before you commit.

---

## Path 1 — Synthetic probes (the canary agent)

**Any OS, unprivileged, no Kafka.** The [canary](glossary.md#canary) agent sends traffic on a schedule
(an HTTP GET, an [ICMP](glossary.md#icmp) ping, a [DNS](glossary.md#dns) lookup) and
times the answer. It streams results straight to the control plane over
gRPC/mTLS, so it needs nothing on the bus. This is the lightest way to first
data.

### Why this needs the agent CA

The agent connection is mutually authenticated: the control plane verifies the
agent, and the agent verifies the control plane. The agent proves itself with a
short-lived certificate whose identity names its tenant, an
[SVID](glossary.md#spiffe) of the form
`spiffe://probectl/tenant/<tenantID>/<plane>/<agentID>`
([`spiffe.go`](../internal/crypto/spiffe.go)). The agent CA you created in the
shared setup issues those certificates. `agent-ca export` wrote its public trust
bundle to `.probectl-dev/certs/agent-ca.crt`, the file `PROBECTL_AGENT_TLS_CA_FILE` points
at. The trust wiring is done. All that is left is to give one agent an identity.

### 1. Mint a one-time join token

The token, not the agent, names the tenant, so `-tenant` is required. This
operator command works directly against the control plane's database. Setting
`PROBECTL_TLS_CERT_FILE` and `PROBECTL_TLS_KEY_FILE` (the pair is required)
also makes it print the pin of the serving certificate.

```sh
PROBECTL_TLS_CERT_FILE=.probectl-dev/certs/tls.crt \
PROBECTL_TLS_KEY_FILE=.probectl-dev/certs/tls.key \
  ./bin/probectl-control-devauth enroll-token \
  -tenant 00000000-0000-0000-0000-000000000001 \
  -name laptop
```

The command prints a `pjt_...` [enrollment token](glossary.md#enrollment-token)
once, its token id, and the server certificate pin. The token is single-use and
expires after one hour unless you pass `-ttl`
([`enroll.go`](../internal/enroll/enroll.go) line 51,
[`enroll.go`](../cmd/probectl-control/enroll.go) `runEnrollToken`, which prints the pin from the certificate file). Keep it
private, and pass it to the agent on standard input, not in shell history or the
process command line.

### 2. Enroll the agent

```sh
./bin/probectl-agent enroll \
  --server https://localhost:8443 \
  --token-stdin \
  --expected-tenant 00000000-0000-0000-0000-000000000001 \
  --dir ./identity \
  --ca-file .probectl-dev/certs/ca.crt
```

Paste the token at standard input, press Enter, then Ctrl-D. In automation,
pipe the token from your secret store to `--token-stdin`.

`enroll` generates the agent's private key locally (it never leaves the host),
redeems the token over HTTPS, and writes these files into `--dir`
([`identity.go`](../internal/agent/identity.go)):

| File | What it is |
| --- | --- |
| `cert.pem` | The agent's SVID. |
| `key.pem` | The agent's private key. |
| `ca.pem` | The agent CA trust bundle, the same public bundle `agent-ca export` wrote. |
| `server-ca.pem` | The trust the agent used to verify the control plane, here a copy of `.probectl-dev/certs/ca.crt`. |
| `testsync.pub` | The deployment's test-bundle public key. |

On success it prints `enrolled: <spiffe id>`, the SVID expiry, and an agent
config snippet ([`enroll.go`](../cmd/probectl-agent/enroll.go)). `--ca-file`
tells the agent how to trust the self-signed server certificate on first
contact. Instead, pass `--ca-pin <hex-sha256>` with the pin the mint step
printed. You do not restart the control plane: its gRPC listener has trusted the
agent CA since you started it.

> **Two CAs, two jobs.** Two trust checks happen on the gRPC handshake. The
> agent verifies the control plane's server certificate against its
> `tls.ca_file`, here `server-ca.pem`, a copy of `.probectl-dev/certs/ca.crt`. The control
> plane verifies the agent's client certificate against
> `PROBECTL_AGENT_TLS_CA_FILE`, the agent CA bundle. `ca.pem` verifies the
> server only in a deployment that issues the gRPC server certificate from the
> agent CA itself. In a real deployment you mint a proper gRPC server
> certificate and distribute the agent CA bundle through config management.

### 3. Write a minimal agent config

Point the agent at the gRPC listener and the identity files, and give it one
inline probe, an `http` check. Save this as `agent.yml`:

```yaml
apiVersion: probectl.io/agent/v1   # required: the agent refuses a config without it

control_plane:
  grpc_addr: "localhost:9443"      # the control plane's PROBECTL_AGENT_GRPC_ADDR

tls:
  cert_file: ./identity/cert.pem
  key_file:  ./identity/key.pem
  ca_file:   ./identity/server-ca.pem   # verifies the SERVER, not ca.pem
  server_name: "localhost"              # must match a name on the server cert

agent:
  capabilities: ["http"]
  heartbeat_interval: 30s

buffer:
  # Results wait here while the control plane is unreachable. The default,
  # /var/lib/probectl-agent/buffer, is for the packaged agent and needs root.
  dir: ./agent-buffer

test_sync:
  # Single-tenant quickstart: you own both ends, so the agent may run central
  # tests whose audited per-test exception targets a private or loopback
  # address. The agent default is false.
  allow_private_targets: true

canaries:
  - type: http
    target: "https://example.com/"
    interval: 30s
    timeout: 10s
    params:
      method: "GET"
      expect_status: "2xx,3xx"
```

The keys come from [`config.go`](../internal/agent/config.go) (`control_plane`,
`tls`, `agent`, `test_sync`, `canaries`). The full set of probe types and
per-probe parameters is in
[`probectl-agent.example.yml`](../deploy/agent/probectl-agent.example.yml) and
[Configuration](configuration.md).

Probes run straight from this file. You create nothing on the server first. The
reverse also holds: a test you create later in the console, the API or the CLI
reaches this agent without an edit here. The agent pulls its tenant's tests over
the same mTLS connection, verifies their signature with `testsync.pub`, and runs
them next to the canaries above. See
[Central tests](configuration.md#central-tests-test_sync) in Configuration.
Leave `allow_private_targets: true` out on an agent of a control plane someone
else operates, such as an [MSP](glossary.md#msp)-hosted one. See "When to set
`allow_private_targets: true`" in [Configuration](configuration.md).

### 4. Run the agent

```sh
./bin/probectl-agent -config agent.yml
```

The agent connects to the control plane, then runs the `http` probe every
`interval` (30 seconds) and streams each result.

### 5. See the result

```sh
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/results/latest
```

The response is the latest synthetic result per target: your
`https://example.com/` probe with its DNS, connect, TLS and time-to-first-byte
breakdown ([`resultview.go`](../internal/control/resultview.go)). In the UI the
same data is on the **Targets / synthetic results** screen. If the response has
no result yet, wait one `interval` and run the command again. If it stays empty,
look at the agent's log: an mTLS error there points at the wrong `ca_file` or
`server_name`.

The `probectl` CLI reads the same `/v1` API. Give it the same certificate with
`PROBECTL_CA_FILE=.probectl-dev/certs/ca.crt` (see the optional token section above).

For the full enrollment lifecycle (rotation, revocation, the bootstrap threat
model), see [Agent enrollment](agent/enrollment.md).

---

## Path 2 — Real host flows (the eBPF agent)

**Linux with `CAP_BPF`** for live capture (the [Linux capability](glossary.md#linux-capability)
that lets a process load [eBPF](glossary.md#ebpf) programs without full root).
**Any OS**, including macOS, for the recorded-sample path. The eBPF agent loads
small, sandboxed observation programs into the Linux kernel and watches every
[TCP](glossary.md#tcp-and-udp) connection the host makes or accepts, with the process and container behind
it. It rolls those into a live **service map**, the directed "who talks to whom"
graph. The agent is observe-only: it loads no program that drops or changes a
packet.

### Why this needs the bus

Unlike the canary, the eBPF agent does not stream over gRPC. It is a separate
process from the control plane, so the two meet on the message bus. The agent
publishes flow and service-edge batches to the topic `probectl.ebpf.flows`
([`bus.go`](../internal/bus/bus.go) line 32). A control-plane consumer drains
that topic and folds the edges into the topology graph
([`topologyapi.go`](../internal/control/topologyapi.go) line 489). That bus is
Kafka, which is why the shared setup runs `dev.yml` and sets
`PROBECTL_BUS_MODE=kafka`.

> **Where eBPF data shows up.** The eBPF agent feeds the **topology and service
> map** plane (`GET /v1/topology`). The `/v1/flows/*` analytics views (top
> talkers, capacity, anomalies) come from a different producer: the
> [NetFlow, IPFIX and sFlow](glossary.md#netflow) collector `probectl-flow-agent`,
> or the cloud-flow import path. They land in ClickHouse and are covered in
> [Flow](flow.md). This path is the eBPF service map.

### Option A: recorded sample flows (no kernel, works on a Mac)

The repository ships a recorded flow fixture,
[`internal/ebpf/testdata/flows.json`](../internal/ebpf/testdata/flows.json).
Point the agent at it and at the dev Kafka to light up the service map from
recorded data on any OS, with no privileges. The control plane verifies every
batch against its agent registry first: see the registration step below.

Register the collector first. The agent stamps its own id on every batch, and
the control plane rejects batches whose (tenant, agent) pair it has not
registered. Mint a one-time token, then redeem it for a collector identity
([`enrollapi.go`](../internal/control/enrollapi.go)):

```sh
export PROBECTL_API_URL=https://127.0.0.1:8443 PROBECTL_CA_FILE=.probectl-dev/certs/ca.crt
TOKEN="$(probectl --json agent enroll-token --body '{"name":"sample-ebpf"}' | jq -r .token)"
probectl --json collector register \
  --body "{\"token\":\"$TOKEN\",\"plane\":\"ebpf\",\"hostname\":\"sample-node\"}"
```

The answer carries the new `agent_id` and a `config` block with the exact
environment (`PROBECTL_EBPF_AGENT_ID`, `PROBECTL_EBPF_TENANT_ID`,
`PROBECTL_EBPF_BUS_NAMESPACE`) and the same settings as YAML. Every bus-based
agent names its tenant `PROBECTL_<AGENT>_TENANT_ID`. Then run the agent with
those values:

```sh
PROBECTL_EBPF_AGENT_ID=<agent_id from the answer> \
PROBECTL_EBPF_TENANT_ID=00000000-0000-0000-0000-000000000001 \
PROBECTL_EBPF_BUS_NAMESPACE=t-default \
PROBECTL_EBPF_FIXTURE_PATH=internal/ebpf/testdata/flows.json \
PROBECTL_EBPF_BUS_MODE=kafka \
PROBECTL_EBPF_BUS_BROKERS=localhost:9092 \
PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true \
  ./bin/probectl-ebpf-agent
```

The eBPF agent also runs on the NATS bus (`PROBECTL_EBPF_BUS_MODE=nats`), as the
flow, device and endpoint agents do.

The fixture holds a few recorded connections, not traffic on your machine. It
is enough to see the pipeline work end to end.

`PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true` is needed only because the dev Kafka
broker is plaintext. Like the control plane, the agent refuses a plaintext
broker unless you opt in. A production broker uses TLS
(`PROBECTL_EBPF_BUS_TLS_ENABLED=true`).

### Option B: live flows (Linux and `CAP_BPF`)

The live kernel loader is compiled in only with `-tags ebpf`. It needs a Linux
host, `clang`, `bpftool`, and a kernel that publishes [BTF](glossary.md#btf)
type information, which lets one compiled agent adapt to any kernel
([`Makefile`](../Makefile) target `ebpf-agent`). [`go.mod`](../go.mod) already
requires `github.com/cilium/ebpf`, so the `go get` hint in the target's help
text is not needed on a fresh checkout. The shipped
`probectl-ebpf-agent` container image is this live build.

```sh
make ebpf-agent      # builds ./bin/probectl-ebpf-agent WITH the live CO-RE loader
# needs CAP_BPF (+CAP_PERFMON); the plaintext-bus opt-in is env-only:
sudo PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true ./bin/probectl-ebpf-agent -config ebpf.yml
```

[CO-RE](glossary.md#co-re) means compile once, run everywhere: the compiled program carries
relocation information and adapts to the running kernel at load time. The
target dumps the kernel's BTF into a header, generates the BPF objects, writes a
[SHA-256](glossary.md#sha-256) manifest of them that the agent verifies before
it loads them, then builds the binary. Capability details are in
[eBPF agent](ebpf-agent.md).

A minimal `ebpf.yml` for the dev stack (compare
[`probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml)):

```yaml
tenant_id: "00000000-0000-0000-0000-000000000001"
bus:
  mode: kafka
  brokers: ["localhost:9092"]
```

The plaintext-bus escape hatch is not a config-file field. Pass it as the
`PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true` environment variable, as above.

Either option emits batches every `flush_interval`; the value is in
[`probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml).

### See the service map

```sh
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/topology
```

The response is the dependency graph: nodes for the hosts and services seen,
and flow edges between them, built from the agent's batches. In the UI this is
the **Topology** view. See [Topology](topology.md) for the model.

---

## Path 3 — Combine both (the actual payoff)

Each path on its own is one [telemetry plane](glossary.md#telemetry-plane).
probectl's reason to exist is cross-plane correlation: when something breaks you
get one [incident](glossary.md#incident) with evidence from every plane, not five dashboards to join in
your head.

The control plane from the shared setup already runs the gRPC listener and the
Kafka bus. Run both producers at once:

```sh
# terminal 1 — the control plane from the shared setup (gRPC listener + Kafka bus on)
# terminal 2 — the canary
./bin/probectl-agent -config agent.yml
# terminal 3 — the eBPF agent (sample flows, any OS; registered as in Path 2)
PROBECTL_EBPF_AGENT_ID=00000000-0000-0000-0000-000000000101 \
PROBECTL_EBPF_TENANT_ID=00000000-0000-0000-0000-000000000001 \
PROBECTL_EBPF_FIXTURE_PATH=internal/ebpf/testdata/flows.json \
PROBECTL_EBPF_BUS_MODE=kafka PROBECTL_EBPF_BUS_BROKERS=localhost:9092 \
PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true \
  ./bin/probectl-ebpf-agent
```

You now have synthetic results (Path 1) and a service map (Path 2) behind one
tenant on one control plane. Check that both are populated:

```sh
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/results/latest   # synthetic plane
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/topology         # eBPF service map
```

### See a correlated incident

The control plane groups related signals across planes into one tenant-scoped
incident. List what it has correlated, then open one:

```sh
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/incidents
curl --cacert .probectl-dev/certs/ca.crt https://127.0.0.1:8443/v1/incidents/<id>
```

When a synthetic probe to a service fails and that service is a node in the
eBPF map, the two signals land in one incident with evidence from both planes.
The cross-plane correlation gate in the test suite proves this against an
injected multi-plane fault; this page shows the same machinery in miniature. The
UI shows it in the **Incidents** view.

## What goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| The control plane exits at start naming `PROBECTL_AUTH_MODE=dev refused` | One of the three dev-auth locks is open the wrong way: a binary built without `-tags devauth`, a missing `PROBECTL_DEV_AUTH_ACK`, or a non-loopback `PROBECTL_HTTP_ADDR` | Run `./bin/probectl-control-devauth` with all three set ([`builders.go`](../cmd/probectl-control/builders.go) `validateDevAuthMode`) |
| The control plane exits naming `PROBECTL_AGENT_GRPC_ADDR requires mTLS` | The gRPC address is set without all three `PROBECTL_AGENT_TLS_*` files | Set all three, after `gen-cert` and `agent-ca export` ([`config.go`](../internal/config/config.go) line 1646) |
| A Kafka-mode process refuses to start with a plaintext-broker error | The dev broker has no TLS and you did not opt in | Set `PROBECTL_BUS_ALLOW_PLAINTEXT=true` (control plane) or `PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true` (eBPF agent) |
| `curl` reports a certificate error | You left out `--cacert .probectl-dev/certs/ca.crt` | Add it |
| `/v1/results/latest` stays empty | The agent has not run a probe yet, or its mTLS handshake fails | Wait one `interval`, then read the agent log |
| `make compose-up` fails | A port from "Before you start" is taken | Free the port, or set one of the `PROBECTL_DEV_*_PORT` variables that `dev.yml` reads |
| A user-owned feature (capacity agreements, for one) answers 403 *this action belongs to a tenant directory user* | The dev sign-in is a synthetic principal, not a user in the tenant's directory, and these features record and re-check the owning user | Run in session mode, grant yourself admin with `bootstrap-admin` and sign in as that user (above) ([`current_user_authority.go`](../internal/control/current_user_authority.go)) |

## Where to go next

- [Getting started](getting-started.md) for the evaluation stack and what to do with data.
- [Development](development.md) for the contributor workflow: tests, linting and the conventions this repository enforces.
- [Configuration](configuration.md) for every key used above.
- [Install probectl: start here](ops/install-front-door.md) for a production deployment.
