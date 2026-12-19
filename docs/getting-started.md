# Getting started: from zero to first real data

> - **Kind:** How-to
> - **What it is:** The shortest path from a running [control plane](glossary.md#control-plane) to your first real measurement: a first admin, a first [API](glossary.md#api) (application programming interface) token, a first [sensor](glossary.md#sensor), a first test and a first result.
> - **Why it exists:** A control plane that answers `/readyz` has no data behind it. The data comes from sensors, and each sensor needs an identity, a [tenant](glossary.md#tenant) and a test before it measures anything. This page walks that chain once, in order, and says what you should see at each step.
> - **Use it when:** You want the quickest local stack to learn on, or you have a control plane and need to reach a first measurement by hand and understand each link in the chain.
> - **Read before:** [Install probectl: start here](ops/install-front-door.md), the supported way to install the control plane and sensors at scale, and the [Glossary](glossary.md) for any term below you do not know.
> - **Read after:** [Deploying agents](deploying-agents.md), the catalog of every kind of sensor, and [Admin](admin.md), for tenants, roles and sign-in.

> **Installing for real? Start with the [install front door](ops/install-front-door.md).**
> One signed bundle and `probectl install` deploy the control plane and the
> sensors and prove every site measured. The evaluation stack and hand-run
> enrollment below are for learning and troubleshooting the data path; they
> are not prerequisites for a customer install. To build the binaries
> yourself, read [Getting started from source](getting-started-from-source.md).

## How it works

probectl has two kinds of moving part. Almost every "why do I see nothing?"
question comes from mixing them up.

- The **control plane** is a **consumer**. It receives data, stores it,
  correlates it and serves the API and web UI. It observes nothing itself.
- **Sensors** are the **producers**. A synthetic sensor sends traffic and times
  the answer. An [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) sensor reads the kernel's view of real
  connections. Each one sends what it sees to the control plane. The code and
  commands call a sensor an *agent*, for example `probectl-agent`.

**No producers means no data.** A new control plane is a healthy database with
nothing writing to it. `/readyz` answers and the dashboards are empty. That is
expected, not a bug. The fix is always the same: attach a sensor.

```mermaid
flowchart LR
  A["synthetic sensor<br/>(probectl-agent)"] -- "gRPC over mTLS" --> CP["control plane<br/>(consumer)"]
  E["eBPF sensor"] -- "message bus" --> CP
  CP --> UI["API and web UI"]
```

A synthetic test result travels sensor, then [mTLS](glossary.md#mtls) (mutual
[TLS](glossary.md#tls)) over [gRPC](glossary.md#grpc) (a remote-procedure-call framework; see [Deploying agents](deploying-agents.md)), then the
[message bus](glossary.md#message-bus), then a consumer, then the
tenant-scoped [API](glossary.md#api) ([`scripts/first_data.sh`](../scripts/first_data.sh), header
comment). The hand-run path below has five steps. Each one is a command, does
one thing inside, and leaves a state you can check.

| Step | Command | What happens inside | What you should see |
| --- | --- | --- | --- |
| 1. First admin | `probectl-control bootstrap-admin` | Creates the user row if the person has never logged in, seeds the three system roles, binds the role at tenant scope and writes an `rbac.bind` audit event in the same transaction ([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go)). | A line that names the role, the email, the tenant and the user ID (the second line of output unless you lower the log level). |
| 2. First API token | `probectl-control mcp-token` | Stores only a hash of a random token, with an expiry, and writes an `mcp.token_create` audit event ([`mcp.go`](../cmd/probectl-control/mcp.go)). | The token, once, on standard output. |
| 3. First sensor | `enroll-token`, then `probectl-agent enroll` | The control plane mints a single-use [enrollment token](glossary.md#enrollment-token). The sensor redeems it over HTTPS and receives a short-lived certificate (a [SPIFFE](glossary.md#spiffe) identity in an SVID, the certificate type) whose identity names its tenant ([`enroll.go`](../cmd/probectl-control/enroll.go)). | `enrolled: spiffe://probectl/tenant/<tenant>/agent/<agent>` and the identity files. |
| 4. First test | `probectl test create` | `POST /v1/tests` stores the test. Each sensor pulls its tenant's signed test set over its existing mTLS connection and runs what its local policy admits ([Central tests](configuration.md#central-tests-test_sync)). | A test ID, and the sensor running it within its pull interval. |
| 5. First result | `probectl result latest` | `GET /v1/results/latest` returns the newest result per test, type, target and sensor for your tenant ([`resultview.go`](../internal/control/resultview.go)). | A result with `"success": true` and the target you tested. |

Two things shape every step.

- **The tenant is named by the credential, not by the request.** The
  enrollment token names the sensor's tenant. The API token names the user's
  tenant. A request that asserts a different tenant in `X-Probectl-Tenant`
  is refused ([`auth.go`](../internal/control/auth.go)).
- **A new person has no role.** Single sign-on ([SSO](glossary.md#sso)) users are created with
  no roles, so a new deployment has nobody who can grant the first role. Step 1
  exists for that reason ([Admin](admin.md)).

## Choose a path

| You have | Do this |
| --- | --- |
| Docker and a clean checkout, and want data in one command | [Path A: the evaluation stack](#the-fastest-way-to-first-data-the-evaluation-stack) |
| A control plane running in session auth (the production-shaped stack, [Helm](glossary.md#helm) or a bundle install) | [Path B: against a running control plane](#path-b-against-a-running-control-plane) |
| Many sites to install | [Install probectl: start here](ops/install-front-door.md) |
| The release binaries and an existing [PostgreSQL](glossary.md#postgres), but no Docker, [Kubernetes](glossary.md#kubernetes) or Go toolchain | [The native quickstart](#the-native-quickstart-one-binary-and-an-existing-postgresql) |
| A Go toolchain and no containers | [Getting started from source](getting-started-from-source.md) |

## The native quickstart: one binary and an existing PostgreSQL

For a host where you cannot run Docker or Kubernetes and have no Go toolchain,
`probectl-control quickstart` takes a PostgreSQL you already run (version 16 or
later, as a login that owns the database) to a control plane that starts. It
needs nothing else: no `psql`, no `openssl`, no source checkout
([`quickstart.go`](../cmd/probectl-control/quickstart.go)).

```sh
probectl-control quickstart \
  -database-url 'postgres://owner:<password>@127.0.0.1:5432/probectl' \
  -dir ./probectl-quickstart -admin-email you@example.com
. ./probectl-quickstart/control.env && probectl-control serve
probectl-agent -config ./probectl-quickstart/agent.yml
```

It writes everything into the directory, owner-only (`0700`/`0600`), and a
rerun keeps what exists: an envelope key file, a session key and a random
password for the least-privilege `probectl_runtime` login it creates; the
schema; the agent [CA](glossary.md#ca) (the root key goes to `agent-ca-root.key`, move it
offline); a self-signed HTTPS certificate; the first administrator; an API token
for the CLI (`api-token`, 30 days); a one-time join token; an `agent.yml` that
enrolls itself on first start; and `control.env`, the settings the server
starts with. The server serves as the runtime login, never as the owner.

Sign-in is never weakened. A release binary serves real sessions: the CLI and
API work at once with the token (`export PROBECTL_API_TOKEN=$(cat
./probectl-quickstart/api-token)`), and the web UI needs an OIDC provider, either
for the deployment (`-oidc-issuer`, `-oidc-client-id`, `-oidc-client-secret`) or
set for the tenant afterwards ([Identity providers](auth/self-hosted-idp.md)).
Only a from-source dev build (`make build-devauth`) uses the loopback dev
sign-in. Results are held in memory (`PROBECTL_ALLOW_VOLATILE` is set) until you
point the stores at [ClickHouse](glossary.md#clickhouse) and a bus ([Configuration](configuration.md)).
From an empty PostgreSQL to an enrolled agent and a failing test that fires the
default **Test failing** [alert](glossary.md#alert) takes about a minute.

## The fastest way to first data: the evaluation stack

The evaluation stack is [`deploy/compose/eval.yml`](../deploy/compose/eval.yml).
It is evaluation-only, and it needs no Go toolchain. It is built from three
deliberate weaknesses, each named at the top of the file:

- The API runs in `dev` auth, where every request is an unauthenticated,
  all-powerful admin. The control plane refuses to boot in `dev` auth unless the
  image is a `devauth` build, an acknowledgement is set and the listener binds
  loopback only. The stack builds that image locally
  ([`eval.yml`](../deploy/compose/eval.yml) lines 21 to 30 and 41).
- The bus ([Kafka](glossary.md#kafka)) and [Postgres](glossary.md#postgres)
  connections are plaintext.
- The server certificate is self-signed.

So the control plane binds loopback only and is never published to your
network. Loopback (`127.0.0.1`) is the interface whose packets never leave
their host, so nothing outside the container network can reach that API. You
read it through a helper container called `viewer` that shares the control
plane's network namespace (the container is started with `network_mode: service:control`, so it sees the control plane's loopback address; [`eval.yml`](../deploy/compose/eval.yml) line 341). Use this stack on a laptop. For anything real, use
[`deploy/compose/probectl.yml`](../deploy/compose/probectl.yml) and
[Install](install.md).

### One command: `make first-data`

```sh
make first-data
```

`make first-data` runs [`scripts/first_data.sh`](../scripts/first_data.sh). The
script needs Docker and `openssl`. In order, it:

1. Generates one secret, `PROBECTL_EVAL_ENVELOPE_KEY`, into
   `deploy/compose/.env.eval` (mode 0600, git-ignored) and reuses it on later
   runs. The agent certificate authority ([CA](glossary.md#ca)) seals its key
   with it, and the control plane must unseal with the same value.
2. If the control plane is not already running, first runs `down -v` on both
   profiles. That **deletes the stack's volumes**, including the database and
   any enrolled identity, so a run always starts from a clean identity
   ([`first_data.sh`](../scripts/first_data.sh), startup cleanup step).
   Then it starts the evaluation stack plus its synthetic overlay with `docker compose
   up --build -d`: Postgres, Kafka, the control plane, the agent CA and the
   agent gRPC listener.
3. Waits for `/readyz` through the `viewer`.
4. Creates a first test through the API: an HTTPS check, every 10 seconds, of
   the control plane's own `/readyz` on loopback. The test carries the audited
   per-test exception `allow_private_targets`, because the target is a loopback
   address. `PROBECTL_FIRST_DATA_TARGET` can select another HTTPS URL using
   URL-safe characters; invalid values are refused before Docker starts.
5. Mints a single-use join token with `enroll-token` and starts the `canary`
   container (the synthetic sensor of this stack) with it. The [canary](glossary.md#canary) enrolls itself on boot.
6. Polls `/v1/results/latest` every 5 seconds, at most 60 times, until a result
   with a `result_id` arrives.

It waits on readiness and on a real result, not on a clock. It then prints
`first data in <N>s`, the first 900 bytes of the result, and one line that says
whether the result came from the test created in step 4 or from the probe in
the canary's own configuration. If no result arrives, it prints the `docker
compose logs` command to run and exits non-zero. The script needs Docker, so
this page shows no recorded output for it. The lines above come from the
script's source.

The measurement ends at the API, not the web UI. `dev` auth is refused on any
bind except loopback, so nothing on this stack is reachable from a browser.
[To evaluate the interface](#see-the-web-ui), add one overlay.

The same path by hand follows. It is worth reading once.

### See first data

This brings up Postgres, Kafka and the control plane, plus an eBPF sensor in
fixture mode. In fixture mode the sensor replays a recorded **sample** flow
file onto the bus. No kernel capture is involved, so it works on any OS. The
control plane consumes the flows and folds them into the service-map
(topology) graph.

```sh
# Builds the local eval images on first run; duration depends on host and cache.
docker compose -f deploy/compose/eval.yml up --build -d

# The viewer waits for control-plane readiness and sample topology data:
docker compose -f deploy/compose/eval.yml --profile tools run --rm --no-deps viewer
```

What happens inside: the `viewer` is a `curl` container that shares the control
plane's network namespace, which is the only way to reach a loopback-only API.
It polls `/readyz` every 2 seconds, then polls `/v1/topology` until the JSON
reports a non-zero `flow_edges`, and prints that graph
([`eval.yml`](../deploy/compose/eval.yml) lines 338 to 380). If either wait
runs out, it exits with an error instead of printing an empty graph as success.

What you should see: nodes and flow edges built from the sample connections in
[`flows.json`](../internal/ebpf/testdata/flows.json), for example
`10.0.1.5` to `10.0.2.9:443`. It is real data through the real pipeline (sensor,
Kafka, consumer, topology), and it is sample input, not traffic on your
machine.

If the viewer gives up, read the control plane's log:
`docker compose -f deploy/compose/eval.yml logs control`. A healthy start logs
`tenant isolation posture verified` followed by `starting probectl-control`
([`builders.go`](../cmd/probectl-control/builders.go) line 187,
[`main.go`](../cmd/probectl-control/main.go) line 160). The `--no-deps` flag is
deliberate. The earlier `up` already started the stack, and `--no-deps` stops
Compose from re-running the one-shot certificate generator under the live
control plane.

To tear down this stack alone: `docker compose -f deploy/compose/eval.yml down -v`.
If you also layered the synthetic overlay below, name it and its profiles, or
`down` leaves the canary container and its identity volume behind. The next run
then reuses an agent certificate signed by a CA that no longer exists, and the
agent loops on `tls: unknown certificate authority`:

```sh
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml \
  --profile synthetic --profile browser-synthetic down -v
```

### Add synthetic probes

Active probes need an enrolled, mutually authenticated sensor. They layer on
[`deploy/compose/eval-synthetic.yml`](../deploy/compose/eval-synthetic.yml),
which provisions the agent CA and turns on the control plane's agent gRPC
listener. Generate the envelope key once and pass it with `--env-file` on
**every** command. Then mint a join token, hand it to the canary, which enrolls
itself on boot, and read its results:

```sh
# 0. the one secret this overlay needs, generated once and reused:
[ -s deploy/compose/.env.eval ] || (umask 077; printf 'PROBECTL_EVAL_ENVELOPE_KEY=%s\n' \
  "$(openssl rand -base64 32)" > deploy/compose/.env.eval)

docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml up --build -d

# 1. mint a one-time join token (prints pjt_…):
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml \
  exec control /usr/local/bin/app enroll-token \
  -tenant 00000000-0000-0000-0000-000000000001 -name laptop

# 2. hand the token to the canary — it enrolls itself on boot, then probes.
# Paste the token from step 1 at the hidden prompt; the literal secret stays
# out of shell history. This evaluation overlay passes it to one container.
printf 'Paste one-time join token, then press Enter: ' >&2
read -rs PROBECTL_JOIN_TOKEN
printf '\n'
export PROBECTL_JOIN_TOKEN
docker compose --env-file deploy/compose/.env.eval \
  -f deploy/compose/eval.yml -f deploy/compose/eval-synthetic.yml \
  --profile synthetic up --build -d --no-deps canary
unset PROBECTL_JOIN_TOKEN

# 3. read its synthetic results:
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml --profile tools run --rm --no-deps \
  -e URL=/v1/results/latest viewer
```

Keep the same `--env-file` and `-f` set, and `--no-deps`, on every command
against a running overlay stack. A command that names fewer files, or no env
file, describes a different `control` service. Compose then recreates the
running one to match it: the agent listener or the envelope key disappears, the
certificate one-shot runs again under the live stack, and the canary stops
reporting ([`eval-synthetic.yml`](../deploy/compose/eval-synthetic.yml), header).

The canary's configuration is
[`eval-agent.yml`](../deploy/compose/eval-agent.yml). It carries one inline
[HTTP](glossary.md#http) (Hypertext Transfer Protocol) probe of `https://example.com/`, so a result appears without creating
anything on the server, and it sets `test_sync.allow_private_targets: true`
because you own both ends of this install. The reason is in
[Configuration](configuration.md#when-to-set-allow_private_targets-true).

### See the web UI

The `eval-sso.yml` overlay turns `dev` auth off and puts the same demo identity
provider in front, so the stack runs real OpenID Connect ([OIDC](glossary.md#sso)) sessions and
real role checks. The loopback rule governs `dev` auth only, so with it off the
UI is reachable on `127.0.0.1`. The overlay's header lists the exact commands:

```sh
export DEX_CLIENT_SECRET="$(openssl rand -hex 32)"
export DEX_DEMO_PASSWORD_HASH="$(htpasswd -bnBC 12 demo 'choose-a-password' | cut -d: -f2)"
export PROBECTL_SESSION_HMAC_KEY="$(openssl rand -hex 32)"
[ -s deploy/compose/.env.eval ] || (umask 077; printf 'PROBECTL_EVAL_ENVELOPE_KEY=%s\n' \
  "$(openssl rand -base64 32)" > deploy/compose/.env.eval)
docker compose --env-file deploy/compose/.env.eval \
  -f deploy/compose/eval.yml -f deploy/compose/eval-sso.yml up --build -d
open https://localhost:8443/ui/     # then sign in as demo@probectl.local
```

Reuse the `.env.eval` that `make first-data` created, and never regenerate its
key while you keep the database. `make first-data` deletes the database
when the control plane is not running, so run it before this overlay, not
between runs of it, if you want to keep what you built. The key unlocks the agent CA already stored
there. If port 8443 or 5556 is taken, set `PROBECTL_EVAL_UI_PORT` and
`PROBECTL_EVAL_DEX_PORT` first
([`eval-sso.yml`](../deploy/compose/eval-sso.yml), header).

The demo user signs in with no role, like every new SSO user. Grant it the
admin role with step 1 of Path B, using `exec control /usr/local/bin/app
bootstrap-admin -email demo@probectl.local` and the same `--env-file` and `-f`
set as the `up` command. The command binds the role in the built-in tenant,
which this single-tenant stack serves. This is the real OIDC, real session and real role
check, on a stack whose bus and certificate are still the evaluation ones. For
the full production shape, use the production-shaped stack
([Install](install.md) plus `deploy/compose/dex-demo.yml`).

If you added synthetic probes, keep them under the UI: name all three files
on every command, and recreate the canary after the overlay's `up`. The canary
shares the control plane's network, so it has to follow a recreated control
plane. It keeps its enrolled identity and needs no new token:

```sh
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml up --build -d
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml \
  --profile synthetic up -d --no-deps --force-recreate canary
```

Then create a test that fails in **Targets & Tests → New test** (for example
`tcp` to `127.0.0.1:1`, with private addresses allowed). The default **Test
failing** [alert](glossary.md#alert) fires within about a minute, and
[Alerting](alerting.md#channels) shows how to send it to Slack, Teams,
PagerDuty, Opsgenie or your own webhook.

## Path B: against a running control plane

This path uses the commands you need on any production-shaped control plane. The
worked example uses the built-in tenant `00000000-0000-0000-0000-000000000001`,
a control plane at `https://control.example:8443` with its sensor listener at
`control.example:9443`, and the person `operator@example.com`. Substitute your
own values.

You need:

- A control plane in session auth, with the [OIDC](glossary.md#sso) settings
  filled in. Install it with [Install](install.md) (Compose or
  Helm) or the [install front door](ops/install-front-door.md).
- The agent listener turned on and the agent CA created. The production-shaped
  Compose stack ships with the listener off. [Install](install.md#deploy-your-first-agent--see-data)
  has the three commands that turn it on (`agent-ca init`, `agent-ca export`
  and the `agents.yml` overlay).
- The control plane's CA certificate, `ca.crt`, copied to the machines that run
  the command-line interface (CLI) and the sensor. In Compose,
  `docker compose -f deploy/compose/probectl.yml cp control:/certs/ca.crt ./ca.crt`
  copies it ([Install](install.md), Option A, step 3).
- A shell on the control host. The examples use a shell function so the
  Compose flags stay in one place. Use the same `-f` files you started the
  stack with:

```sh
dc() { docker compose --env-file deploy/compose/.env \
  -f deploy/compose/probectl.yml -f deploy/compose/agents.yml "$@"; }
export T=00000000-0000-0000-0000-000000000001
```

On [Kubernetes](glossary.md#kubernetes), run the same commands through `kubectl exec` into the control
pod. [Install](install.md#first-run-checklist) shows the exact `kubectl`
form.

`probectl-control` has no `--help` flag. Run with an unknown word and it
prints its command list. This is the real output of `probectl-control --help`
at this commit:

```text
probectl-control: unknown command "--help" (want: serve | migrate | mcp-stdio | mcp-token | scim-token | bootstrap-admin | agent-ca | enroll-token | revoke-agent | revoke-enroll-token | register-collector | replay-deadletter | envelope-rewrap | bgp-analyzer | public-mrt-fetch | testsync | gen-cert | stage-binary | stage-credentials | ir-key-install | support-bundle | preflight | backup-seal | backup-open | backup-rewrap | backup-control-state | restore-control-state | sync-cloud-topology | version)
```

The database commands (`bootstrap-admin`, `mcp-token`, `enroll-token`) also
read the whole control-plane configuration first. Outside the container, without
`PROBECTL_DATABASE_URL` and `PROBECTL_SESSION_HMAC_KEY`, they stop with
a message that begins `load config: PROBECTL_SESSION_HMAC_KEY is required` before they parse a flag.
That is why the examples run them inside the `control` container, where the
environment is already set.

### Step 1: grant the first admin

```sh
dc exec -T -e PROBECTL_LOG_LEVEL=error control /usr/local/bin/app bootstrap-admin \
  -tenant "$T" -email operator@example.com
```

What it does: `bootstrap-admin` lowercases the email, checks that `-tenant` is a
universally unique identifier (UUID), then in one tenant-scoped transaction finds or creates the user row,
seeds the system roles if the tenant lacks them, binds the role and appends the
`rbac.bind` audit event with actor `system:bootstrap-admin`
([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go) lines 51 to
108). It needs database access and runs from the control host, the same trust as
`migrate`. It is idempotent: running it again for a person who already holds the
role changes nothing.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-tenant` | the built-in tenant `00000000-0000-0000-0000-000000000001` | the tenant UUID to bind in |
| `-email` | none, required | the person's SSO email. The user row is created if they have not logged in yet. |
| `-role` | `admin` | `admin`, `editor`, `viewer` or a custom role slug |
| `-display-name` | the email | used only when the user row is created |

Log lines go to standard output, and the command logs a JSON line
`bootstrap-admin: role bound` before its own result line
([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go) lines 107
and 108, [`main.go`](../cmd/probectl-control/main.go) lines 101 to 105).
`PROBECTL_LOG_LEVEL=error` (a real key,
[Configuration](configuration.md)) leaves only the result line.

What you should see: that one line. It names the role, the email, the tenant and
the user ID, and says `created` when the command made the user row.
Copy the user ID. Step 2 needs it. Because the grant is by email, the person
gets this role the first time they sign in through your identity provider with
that same address.

### Step 2: mint the first API token

```sh
USER_ID=<the user ID from step 1>
( umask 077; dc exec -T -e PROBECTL_LOG_LEVEL=error control \
    /usr/local/bin/app mcp-token -tenant "$T" -user "$USER_ID" \
    -name first-token > .probectl-api-token )
export PROBECTL_API_TOKEN="$(cat .probectl-api-token)"
```

What it does: `mcp-token` generates a random token, stores only its hash with
the tenant, the user, a label and an expiry, writes tenant and provider
`mcp.token_create` audit events (the token ID, never the secret) in the same
database transaction, and prints the token once only after commit
([`mcp.go`](../cmd/probectl-control/mcp.go) lines 154 to 190). The token is a
bearer credential for the user. It carries that user's tenant and
role-based access control ([RBAC](glossary.md#rbac-and-abac)) permissions. The same tokens authenticate the
[MCP](glossary.md#mcp) server, the REST API and the CLI
([`auth.go`](../internal/control/auth.go) lines 495 to 525).

| Flag | Default | Meaning |
| --- | --- | --- |
| `-tenant` | the built-in tenant | the tenant UUID |
| `-user` | none, required | the user UUID the token acts as |
| `-name` | `mcp` | a label |
| `-expires-days` | a finite default, set in [`mcp.go`](../cmd/probectl-control/mcp.go) line 159 | lifetime in days. `0` means it never expires, which is discouraged. |
| `-scope` | empty, the user's full permissions | `read` for read-only, or a comma-separated list of permission keys |

Log lines go to standard output, so `PROBECTL_LOG_LEVEL=error` keeps the token
alone on standard output
([`main.go`](../cmd/probectl-control/main.go) lines 99 to 105). Keep the file
private. Once an admin can sign in, `POST /v1/api-tokens` (permission
`security.keys`) mints the same kind of token from the API
([`apitokensapi.go`](../internal/control/apitokensapi.go)).

Check the token with the CLI. The CLI reads `PROBECTL_API_URL`,
`PROBECTL_API_TOKEN`, `PROBECTL_TENANT` and `PROBECTL_CA_FILE`
([Configuration](configuration.md#cli-environment) lists them):

```sh
export PROBECTL_API_URL=https://control.example:8443
export PROBECTL_TENANT="$T"
export PROBECTL_CA_FILE=./ca.crt
probectl me show
```

`me show` calls `GET /v1/me`, which returns the tenant ID, user ID, email,
locale and time zone settings, and the sorted list of permission keys
([`auth.go`](../internal/control/auth.go) lines 1081 to 1130). If it fails, see [Failure modes](#failure-modes).

### Step 3: enroll the first sensor

Get `probectl-agent` onto the sensor host. The v0.7.10 release carries signed
binaries (`probectl-agent_v0.7.10_linux_amd64` and `..._arm64`) and `.deb` and
`.rpm` packages. The [install front door](ops/install-front-door.md#step-1-download-and-verify-the-bundle)
shows how to verify a release download with
[cosign](glossary.md#sigstore). To compile it yourself, see
[Getting started from source](getting-started-from-source.md).

First, on the control host, mint a single-use enrollment token:

```sh
dc exec -T control /usr/local/bin/app enroll-token -tenant "$T" -name first-sensor
```

What it does: `enroll-token` requires `-tenant`, because the token, not the
sensor, names the tenant. It stores a hash of a `pjt_` token that expires after
`-ttl` ([default in Agent enrollment](agent/enrollment.md)) and prints the token once
([`enroll.go`](../cmd/probectl-control/enroll.go)). It commits the token hash,
pre-tenant locator, and tenant/provider `agent.enroll_token_minted` audit events
in one database transaction before showing the secret. With `PROBECTL_TLS_CERT_FILE`
set it prints the server certificate pin as well. The API route is
`POST /v1/agents/enroll-tokens` (permission `agent.write`), and
`probectl agent enroll-token --body '{"name":"first-sensor","ttl_seconds":3600}'`
calls it for your tenant.

Then, on the sensor host, paste the token at a hidden prompt and enroll:

```sh
printf 'Paste one-time enrollment token, then press Enter: ' >&2
read -rs ENROLL_TOKEN; printf '\n'
printf '%s' "$ENROLL_TOKEN" | probectl-agent enroll \
  --server https://control.example:8443 --token-stdin \
  --expected-tenant 00000000-0000-0000-0000-000000000001 \
  --dir ./identity --ca-file ./ca.crt
unset ENROLL_TOKEN
```

What it does: `enroll` reads exactly one token from standard input (`pjt_` and 64
hex characters, at most 128 bytes), refuses to redeem it if the token's tenant
differs from `--expected-tenant`, generates the private key locally and sends
only a signing request, then writes `cert.pem`, `key.pem`, `ca.pem`,
`server-ca.pem` and `testsync.pub` into `--dir`
([`enroll.go`](../cmd/probectl-agent/enroll.go),
[`identity.go`](../internal/agent/identity.go) line 146). The sensor verifies the
control plane with `--ca-file`, or with `--ca-pin` if you use the pin from the
mint step. There is no trust on first use. Plain `http://` is refused unless you
add `--allow-plaintext-loopback`, which is for development only.

What you should see: `enrolled: spiffe://probectl/tenant/<tenant>/agent/<agent>`,
the certificate expiry, and an `agent config snippet` with the `tls` and
`identity` keys to copy. A token works once. If the input is not a valid token,
`enroll` stops before it contacts the server. This is real output for a
malformed token on standard input:

```text
probectl-agent enroll: enroll: standard input did not contain one valid join token
```

Now write the sensor's configuration. The `tls` and `identity` keys come from
the snippet that `enroll` printed. `apiVersion` is required, and the sensor
refuses to start without it:

```yaml
apiVersion: probectl.io/agent/v1

control_plane:
  grpc_addr: "control.example:9443"   # the sensor listener, not the API port

tls:
  cert_file: ./identity/cert.pem
  key_file: ./identity/key.pem
  ca_file: ./identity/server-ca.pem   # verifies the control plane, not ca.pem
  server_name: "control.example"      # must match a name on the server certificate

identity:
  server: https://control.example:8443   # enables automatic certificate renewal

agent:
  capabilities: ["http"]
  heartbeat_interval: 30s
```

Save it as `agent.yml` and run `probectl-agent -config agent.yml`. This exact
file parses. With no identity files in place, the agent gets past the parse and
stops with this real message:

```text
probectl-agent: enroll-on-boot: no agent identity in identity and no join token — mint one with `probectl-control enroll-token -tenant <uuid>` and pass it as PROBECTL_AGENT_JOIN_TOKEN (or enroll.token_file), or provision the SVID out of band
```

With the identity files present, the sensor connects over mTLS, sends a
heartbeat (a short periodic message that says the sensor is alive) every 30 seconds and waits for tests. Two CAs are in play, and they do
different jobs. The sensor verifies the *control plane* against `server-ca.pem`.
The control plane verifies the *sensor* against the agent CA bundle in
`PROBECTL_AGENT_TLS_CA_FILE`
([Agent enrollment](agent/enrollment.md)). A sensor that comes up by itself
enrolls on boot when you set `PROBECTL_AGENT_JOIN_TOKEN` instead (see "Enroll
on first boot" in [Agent enrollment](agent/enrollment.md)). Rotation,
revocation and the security properties are also in that page.

### Step 4: create the first test

```sh
probectl test create --name first-http --type http \
  --target https://example.com/ --interval 60
```

What it does: the CLI sends `POST /v1/tests` for your tenant. The control plane
validates the test against the shared test schema and stores it. It needs the
`test.write` permission, which the admin role holds
([`v1.go`](../internal/control/v1.go) lines 45 and 411 to 436). Each sensor then
pulls its tenant's enabled tests as a signed bundle and runs the ones its local
policy admits, next to any inline `canaries:` in its file
([Central tests](configuration.md#central-tests-test_sync)). Pull interval,
the private-target rule and the caps are all in that section. A sensor needs the
test's `type` among its `capabilities`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--name` | none, required | test name |
| `--type` | none, required | `icmp`, `tcp`, `udp`, `dns`, `http`, `browser`, `a2a`, `noop` or `voice` |
| `--target` | none | host, `host:port` or URL. Required except for `noop`. |
| `--interval` | `60` | seconds between runs |
| `--timeout` | `3` | seconds before a run counts as failed |
| `--param k=v` | none | a parameter, repeatable |
| `--disabled` | off | create the test disabled |

What you should see: the created test, with its ID. The sensor logs the test
within one pull interval, because a heartbeat that reports a newer set pulls
sooner. A target on a private, loopback or link-local address is refused with
`private_target` unless the sensor sets `test_sync.allow_private_targets: true`
and the test carries the audited per-test override
([Configuration](configuration.md#when-to-set-allow_private_targets-true)).

### Step 5: read the first result

```sh
probectl --json result latest
```

What it does: `GET /v1/results/latest` returns the newest result per test, type,
target and sensor for your tenant, built from what the consumer read off the bus
([`resultview.go`](../internal/control/resultview.go) lines 34 to 45 and 56 to
59).

What you should see: an object with `items`, a list of results, and
`collector_running`, which is `false` when no result consumer is wired
([`resultview.go`](../internal/control/resultview.go) lines 320 to 335). Each
item has `result_id`, `agent_id`, `type`, `target`, `success`, `duration_ms`,
`metrics`, `attributes` and `observed_at`. A successful HTTP check
shows `"success": true`. A failed probe is a result too, with `"success":
false` and an `error`. It is data, not a fault in probectl. A result for a
central test carries that test's ID in `attributes` as `probectl.test.id`
([`conventions.go`](../internal/otel/conventions.go) line 41). `ResultView` has
no separate `test_id` field.

Two more places show the same progress:

- **First-run setup** in the web UI, at `/ui/onboarding`. It reads
  `GET /v1/onboarding/progress` (CLI: `probectl onboarding progress`) and counts
  four operational milestones: an authenticated sensor connection, a fresh
  producer heartbeat, the first tenant-scoped result and a
  named first-finding receipt. Creating a token or a test does not advance the
  count ([`onboardingapi.go`](../internal/control/onboardingapi.go) lines 24,
  261 to 273 and the test `TestOnboardingProgressMilestonesExcludeToken`). The
  page suggests an Internet Control Message Protocol ([ICMP](glossary.md#icmp)) check of `127.0.0.1` as the first test
  ([`OnboardingPage.tsx`](../web/src/routes/OnboardingPage.tsx) lines 176 to
  177).
- **The journey budget.** The web journey test for this path asserts at most
  seven pointer interactions and at most 15 minutes of active time on a healthy
  reference Compose stack. It records four pointer interactions plus the shell
  enrollment handoff
  ([`install-insight.test.tsx`](../web/src/test/journeys/install-insight.test.tsx)
  lines 160 to 173).

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `error: request failed: Get "https://localhost:8443/v1/results/latest": dial tcp [::1]:8443: connect: connection refused` (real CLI output with no control plane listening) | The CLI uses `PROBECTL_API_URL`, default `https://localhost:8443`, and nothing answers there. | Set `PROBECTL_API_URL` or `--url`. Check the stack with `curl --cacert ./ca.crt https://control.example:8443/readyz`. |
| `probectl-agent: parse config: agent config: apiVersion is required (want "probectl.io/agent/v1"; schema_version: 1 is accepted as a compatibility alias)` (real output) | The sensor configuration has no `apiVersion` line. | Add `apiVersion: probectl.io/agent/v1` as the first key. |
| The API rejects a token that is correct | `X-Probectl-Tenant` names a different tenant than the token's tenant, and the control plane rejects the token ([`auth.go`](../internal/control/auth.go) line 506). | Remove the header or set it to the token's tenant. |
| Dashboards are empty and `/readyz` is green | No sensor has connected. | Check step 3. In the web UI, open First-run setup to see which milestone is missing. |
| A test never produces a result | The sensor refuses the test with `type_not_allowed` or `private_target`, or it has no `testsync.pub`. | Check the sensor's `test_sync` policy and that `testsync.pub` sits beside `cert.pem` ([Central tests](configuration.md#central-tests-test_sync)). |
| `tls: unknown certificate authority` after a rebuild of the evaluation stack | The identity volume holds a certificate from a CA the new database does not have. | Tear down with the profiles named, as shown above, and start again. |

## You have data — where to go next

You have proven the loop end to end: sensors observe, the control plane
consumes and correlates, and the API and UI show it. From here:

- **Add more sensors.** [Deploying agents](deploying-agents.md) is the catalog of
  every sensor and which infrastructure each needs (gRPC to the control plane,
  or the [message bus](glossary.md#message-bus)). The depth pages per plane:
  - synthetic: [`agent/enrollment.md`](agent/enrollment.md), [`configuration.md`](configuration.md)
  - flow, from devices and cloud flow logs: [`flow.md`](flow.md)
  - eBPF host and layer 7 ([L7](glossary.md#l4-and-l7), application-layer) traffic: [`ebpf-agent.md`](ebpf-agent.md)
  - device and streaming telemetry: [`device-telemetry.md`](device-telemetry.md)
- **Install at scale.** The [install front door](ops/install-front-door.md)
  deploys sensors to many sites in approved waves and proves each one measured.
- **Make it production-shaped.** Swap `dev` auth for OIDC sign-in and run behind
  real TLS. Start with [`install.md`](install.md) and [`admin.md`](admin.md)
  (tenants, roles, audit, sign-in).
- **Tune every knob.** [`configuration.md`](configuration.md) documents every
  `PROBECTL_*` control-plane variable and every sensor configuration key.

## Moved sections

These sections now live in [Getting started from source](getting-started-from-source.md).
The headings stay here so old links land somewhere useful.

### Building it yourself from source (the ground truth under the eval stack)

Moved to [Building it yourself from source (the ground truth under the eval stack)](getting-started-from-source.md#building-it-yourself-from-source-the-ground-truth-under-the-eval-stack).

### Path 1 — Synthetic probes (the canary agent)

Moved to [Path 1 — Synthetic probes (the canary agent)](getting-started-from-source.md#path-1--synthetic-probes-the-canary-agent).

### Path 2 — Real host flows (the eBPF agent)

Moved to [Path 2 — Real host flows (the eBPF agent)](getting-started-from-source.md#path-2--real-host-flows-the-ebpf-agent).

### Path 3 — Combine both (the actual payoff)

Moved to [Path 3 — Combine both (the actual payoff)](getting-started-from-source.md#path-3--combine-both-the-actual-payoff).
