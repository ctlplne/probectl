# Getting started: from zero to first real data

> - **Kind:** How-to
> - **What it is:** The shortest path from a running [control plane](glossary.md#control-plane) to your first real measurement: a first admin, a first [API](glossary.md#api) (application programming interface) token, a first [sensor](glossary.md#sensor), a first test and a first result.
> - **Why it exists:** A control plane that answers `/readyz` has no data behind it. The data comes from sensors, and each sensor needs an identity, a [tenant](glossary.md#tenant) and a test before it measures anything. This page walks that chain once, in order, and says what you should see at each step.
> - **Use it when:** You want the quickest local stack to learn on, or you have a control plane and need to reach a first measurement by hand and understand each link in the chain.
> - **Read before:** [Install across many sites](ops/install-front-door.md), the supported way to install the control plane and sensors at scale, and the [Glossary](glossary.md) for any term below you do not know.
> - **Read after:** [Deploying agents](deploying-agents.md), the catalog of every kind of sensor, and [Admin](admin.md), for tenants, roles and sign-in.

> **Installing for real?** For your own company on one server, take [two commands and four
> questions](server-install.md). For many sites, [Kubernetes](glossary.md#kubernetes) or a network without internet, start with
> the [install front door](ops/install-front-door.md): one signed bundle and `probectl install` deploy the
> control plane and the sensors and prove every site measured. The trial and the hand-run
> enrollment below are for learning and troubleshooting the data path; they
> are not needed to install a release. To build the binaries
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
| Docker, and want to see it working | [Path A: try it on your computer](#path-a-try-it-on-your-computer) |
| A server with Docker, and want to use it for good | [Install on one server](server-install.md) |
| A control plane running in session auth (the production-shaped stack, [Helm](glossary.md#helm) or a bundle install) | [Path B: against a running control plane](#path-b-against-a-running-control-plane) |
| Many sites to install | [Install across many sites](ops/install-front-door.md) |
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

## Path A: try it on your computer

You need Docker with Compose v2, `openssl`, 1 GB of memory and about 3 GB of free disk. It works
on macOS and Linux, and on Windows inside WSL 2. No Go toolchain, no accounts and
nothing to edit:

```sh
curl -fsSL https://github.com/ctlplne/probectl/releases/latest/download/probectl-trial.tar.gz | tar xz
./probectl-trial/trial.sh
```

The first start downloads about 600 MB of finished images. After that it takes less
than a minute. The trial is evaluation-only: the console listens on `127.0.0.1` and is
never published to your network.

To move to a newer release, run both commands again in the same folder: the new files go
over the old ones, and your data stays. The download is signed like every other file of a release
([Verify what you install](ops/verify-artifacts.md)).

**In a checkout of the source**, the same script is `./scripts/trial.sh`. It builds the
code in front of it, which can take 10 minutes or more the first time and needs about
10 GB of free disk. Later runs reuse the build. At the tag of a release it fetches that
release's images instead. It takes every command below.

The script waits until each part is ready, then prints where to go:

```text
probectl is running.

  Open       https://localhost:8443/ui/
  Sign in    demo@probectl.local
  Password   (made for this trial and shown here)
```

When its output goes to a file, the script says where it keeps the password and
does not show it.

**Your browser will warn you about the certificate**, once for the console and
once for the sign-in page on port 5556. The trial makes its own certificate
authority, and no browser knows it. Continue past the warning for `localhost`
only.

What is running:

| Part | What it is for |
| --- | --- |
| The control plane | The API and the console, on this computer only |
| Two test agents, `hq` and `branch` | They sit at two made-up sites joined by two routers, and measure each other and `example.com` |
| A sample eBPF sensor | It replays recorded connections, so the service map has something to draw. That is sample data, not your traffic |
| Postgres, [Prometheus](glossary.md#prometheus), [Kafka](glossary.md#kafka) and Dex | The database, the measurements of the last 30 days, the message bus and the sign-in service |

**Fill the other pages.** Flow, devices, laptops, cost and page visits stay empty
until something sends them. To see them at work, add the samples:

```sh
./probectl-trial/trial.sh samples
```

The two routers then answer [SNMP](glossary.md#snmp) and export flow records of the traffic between the
two sites. An endpoint agent reports from a laptop at the branch site. A shop that
does not exist sends page visits, [traces](otlp.md), a metric, logs and one release. All of it
goes through the same collectors and listeners that your own routers, laptops and
apps would use, and every name says `sample`. Within two minutes look at **Planes →
Flow** and **Device**, **Endpoints**, **Cost** and **Incidents → Changes**.

The sample flow collector takes your own routers too. On Linux, open it to your
network, with this computer's address in place of `192.0.2.50`:

```sh
PROBECTL_TRIAL_FLOW_BIND=0.0.0.0 PROBECTL_TRIAL_FLOW_ADDRESS=192.0.2.50 ./probectl-trial/trial.sh samples
```

Then choose **Planes → Flow → Connect a router**. Flow records travel unencrypted, so
do this only on a network you trust. Docker Desktop on a Mac or on Windows gives every
sender the same address, so allow that one.

What to try first:

1. **Path**, then the test **Branch to HQ**: the route between the two sites,
   through both routers, in both directions.
2. **Targets & Tests → New test**: type **Voice call**, and `hq` as the agent to call. A
   minute later its results say how a phone call between the two sites would sound.
3. **New test** again: type **Web address**, target `https://example.com/checkout`. That page
   does not exist, so the test fails. After two failed runs, about two minutes, the default
   **Test failing** [alert](glossary.md#alert) fires and opens an
   [incident](glossary.md#incident). Open it and choose **Explain this incident**. With the
   samples added, it names their release as a suspect. [Alerting](alerting.md#channels)
   shows how to send alerts to Slack, Teams, PagerDuty, Opsgenie or your own webhook.
4. **Ask**, with "What is wrong right now?" and then "What caused the latest incident?":
   the built-in assistant answers with its evidence, and sends nothing anywhere.
5. **Admin → Data & retention → AI outside probectl**, then connect your own AI
   app over [MCP](glossary.md#mcp): the command that it starts is `probectl-trial/trial.sh mcp`
   ([how](ai-quickstart.md#step-5-connect-your-own-ai-app-through-mcp)).

The other commands:

| Command | What it does |
| --- | --- |
| `./probectl-trial/trial.sh` | Starts it, and starts it again after an update; your data stays. In a checkout, `PROBECTL_TRIAL_RELEASE=0.7.12` before the command fetches the finished images of that release instead of building |
| `./probectl-trial/trial.sh token` | Prints an API token, valid for 7 days, for the CLI, the API or an MCP client |
| `./probectl-trial/trial.sh cli test list` | Runs the CLI on the trial, with nothing to install. `cli help` lists its commands. In a checkout it is compiled the first time, which takes a minute or two |
| `./probectl-trial/trial.sh mcp` | Connects an AI app over MCP. You do not run it yourself: the app does |
| `./probectl-trial/trial.sh samples` | Adds the sample routers, laptop and shop. They come back with every later start |
| `./probectl-trial/trial.sh browser` | Adds an agent that renders pages in Chromium, for page and login tests (a 4 GB image) |
| `./probectl-trial/trial.sh stop` | Stops it and keeps the data |
| `./probectl-trial/trial.sh down` | Removes it with everything it stored. `down --images` also removes what it downloaded |
| `docker compose -p probectl-eval logs control` | Shows the control plane's log. `ps` in place of `logs control` lists every part |

**Change a setting of the server.** Some features, such as a security event collector
([SIEM](siem.md)) or page visits of your own site ([RUM](rum.md)), are set up on the
server. For the trial that is the file `deploy/compose/trial.env` in its folder: write one
`NAME=value` a line, then run `./probectl-trial/trial.sh` again. [Configuration](configuration.md)
lists every name. A file that a setting names, such as the certificate of your own
authority, goes into `deploy/compose/trial-files/`; the server sees it under `/trial/`. In
a checkout Git ignores both, so a token never ends up in a commit. If the server refuses a
setting, the script ends with what it said.

When your computer or Docker restarts, the trial comes back by itself within a minute or two,
unless you had stopped it. `./probectl-trial/trial.sh` starts a stopped one again, and your data stays.

If port 8443, 5556 or 4318 is taken, the script says so. Choose others with
`PROBECTL_EVAL_UI_PORT=8444 PROBECTL_EVAL_DEX_PORT=5557 PROBECTL_EVAL_OTLP_PORT=4319 ./probectl-trial/trial.sh`.
The trial keeps them, so later commands need only the script's name.

**Add an agent of your own.** In **Admin → Agents & collectors**, **Add a test agent** writes the command for it.
Beside the trial, on the same computer, it works as it stands: the trial also listens for agents there, on port
9443 of `localhost`, or on the next free one if something else has that port. Nothing outside your computer reaches
the trial. To watch from other computers, [install probectl on one server](server-install.md).

**Send your own app's [OpenTelemetry](glossary.md#opentelemetry) data.** The trial listens on
`https://localhost:4318`. In **Admin → Fleet**, the OpenTelemetry card makes a
token and shows the settings to start your app with. Your app must also trust the
trial's own certificate authority:

```sh
docker compose -p probectl-eval cp control:/certs/ca.crt .
export OTEL_EXPORTER_OTLP_CERTIFICATE=$PWD/ca.crt
```

The card lists the newest spans within seconds of the first one.

**This is for trying, not for running.** The console and the API answer on this
computer only. Inside the stack, the bus and the database are plaintext and the
certificate is self-signed; the top of
[`eval.yml`](../deploy/compose/eval.yml) lists each shortcut and why it is there.
The secrets are made on first use and kept in `deploy/compose/.env.eval`,
readable by you only and ignored by git. For anything real, use
[Install](install.md).

### One command to the API only: `make first-data`

`make first-data` runs [`scripts/first_data.sh`](../scripts/first_data.sh), the
smaller stack that CI starts from a clean checkout on every change. It has no
console: it runs `dev` auth, where every request is an all-powerful admin, and
the control plane refuses that on anything but a loopback address inside its own
container. It creates an HTTPS test of the control plane's own `/readyz`, mints a
single-use join token, starts the `canary` (a [canary](glossary.md#canary) is one synthetic sensor), and waits for
a real result to come back through the sensor, the bus, the consumer and the API.
Then it prints `first data in <N>s` and the result.

`PROBECTL_FIRST_DATA_TARGET` selects another HTTPS URL; a value that is not one
is refused before Docker starts. When the control plane is not already running,
the script first removes the previous stack **with its volumes**, so run it before
the trial, not after, if you want to keep what you built.

### See first data

The smallest stack of all: Postgres, Kafka, the control plane and an eBPF sensor
in fixture mode, which replays a recorded **sample** flow file onto the bus. No
kernel capture is involved, so it works on any OS.

```sh
docker compose -f deploy/compose/eval.yml up --build -d

# The viewer waits for control-plane readiness and sample topology data:
docker compose -f deploy/compose/eval.yml --profile tools run --rm --no-deps viewer
```

The `viewer` is a `curl` container that shares the control plane's network
namespace, which is the only way to reach a loopback-only API. It polls
`/readyz`, then `/v1/topology` until the JSON reports a non-zero `flow_edges`,
and prints that graph, or exits with an error if either wait runs out.

What you should see: nodes and flow edges built from the sample connections in
[`flows.json`](../internal/ebpf/testdata/flows.json), for example `10.0.1.5` to
`10.0.2.9:443`. It is real data through the real pipeline (sensor, Kafka,
consumer, topology), and it is sample input, not traffic on your machine.

If the viewer gives up, read the control plane's log:
`docker compose -p probectl-eval logs control`. A healthy start logs
`tenant isolation posture verified` followed by `starting probectl-control`.

### Add synthetic probes

[`eval-synthetic.yml`](../deploy/compose/eval-synthetic.yml) adds the agent
[CA](glossary.md#ca), the control plane's agent listener and one canary. Pass the
same `--env-file` and `-f` files to **every** command against a running stack: a
command that names fewer describes a different `control` service, and Compose
recreates the running one to match it.

```sh
# 0. the one secret this overlay needs, made once and reused:
[ -s deploy/compose/.env.eval ] || (umask 077; printf 'PROBECTL_EVAL_ENVELOPE_KEY=%s\n' \
  "$(openssl rand -base64 32)" > deploy/compose/.env.eval)

docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml up --build -d

# 1. mint a one-time join token (prints pjt_…):
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml \
  exec control /usr/local/bin/app enroll-token \
  -tenant 00000000-0000-0000-0000-000000000001 -name laptop

# 2. hand the token to the canary, which enrolls itself on boot, then probes.
# Paste it at the hidden prompt, so it stays out of your shell history.
printf 'Paste one-time join token, then press Enter: ' >&2
read -rs PROBECTL_JOIN_TOKEN
printf '\n'
export PROBECTL_JOIN_TOKEN
docker compose --env-file deploy/compose/.env.eval \
  -f deploy/compose/eval.yml -f deploy/compose/eval-synthetic.yml \
  --profile synthetic up --build -d --no-deps canary
unset PROBECTL_JOIN_TOKEN

# 3. read its results:
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml --profile tools run --rm --no-deps \
  -e URL=/v1/results/latest viewer
```

The canary's configuration is
[`eval-agent.yml`](../deploy/compose/eval-agent.yml). It carries one inline
[HTTP](glossary.md#http) (Hypertext Transfer Protocol) probe of
`https://example.com/`, so a result appears without creating anything on the
server, and it sets `test_sync.allow_private_targets: true` because you own both
ends of this install. The reason is in
[Configuration](configuration.md#when-to-set-allow_private_targets-true).

### See the web UI

The trial script does all of this. By hand,
[`eval-sso.yml`](../deploy/compose/eval-sso.yml) turns `dev` auth off and puts a
demo identity provider in front, so the stack runs real OpenID Connect
([OIDC](glossary.md#sso)) sessions and real role checks, and the console can be
published to `127.0.0.1`.

Keep its three secrets in the same file as the envelope key, so every later
command finds them in any terminal. `htpasswd` asks for the password you will
sign in with; it comes with macOS, and with the `apache2-utils` package on Debian
and Ubuntu or `httpd-tools` on Fedora. The single quotes matter, because the hash
contains `$`:

```sh
umask 077
printf "PROBECTL_SESSION_HMAC_KEY='%s'\nDEX_CLIENT_SECRET='%s'\nDEX_DEMO_PASSWORD_HASH='%s'\n" \
  "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" \
  "$(htpasswd -nBC 12 demo | cut -d: -f2)" >> deploy/compose/.env.eval
```

Then bring up all three files together. If you added the canary, recreate it
afterwards: it shares the control plane's network, so it has to follow a
recreated control plane. It keeps its identity and needs no new token.

```sh
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml up --build -d
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml \
  --profile synthetic up -d --no-deps --force-recreate canary
docker compose -p probectl-eval exec control /usr/local/bin/app \
  bootstrap-admin -email demo@probectl.local
```

Open `https://localhost:8443/ui/`, continue past the certificate warning, and
sign in as `demo@probectl.local`. The last command gave that person the admin
role; like every new single sign-on user, they start with none.

Never regenerate `PROBECTL_EVAL_ENVELOPE_KEY` while you keep the database: it
unlocks the agent CA stored there.

### Remove an evaluation stack

This removes every part of it, whichever files started it, and **deletes its
data**:

```sh
docker compose -p probectl-eval down -v --remove-orphans
```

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
  `docker compose -f deploy/compose/probectl.yml cp control:/front/ca.crt ./ca.crt`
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
([`auth.go`](../internal/control/auth.go) lines 496 to 526).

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
([`auth.go`](../internal/control/auth.go) lines 1082 to 1131). If it fails, see [Failure modes](#failure-modes).

### Step 3: enroll the first sensor

**The short way:** **Admin & Settings → Agents → Add a test agent** makes one command
that installs, enrolls and starts a test agent on any Linux host, and says when it
is online ([Agent enrollment](agent/enrollment.md#the-short-way-one-command)). Then
go on with step 4. The rest of this step does the same by hand.

Get `probectl-agent` onto the sensor host. The v0.7.12 release carries signed
binaries (`probectl-agent_v0.7.12_linux_amd64` and `..._arm64`) and `.deb` and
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
([`v1.go`](../internal/control/v1.go) lines 47 and 463 to 492). Each sensor then
pulls its tenant's enabled tests as a signed bundle and runs the ones its local
policy admits, next to any inline `canaries:` in its file
([Central tests](configuration.md#central-tests-test_sync)). Pull interval,
the private-target rule and the caps are all in that section. A sensor needs the
test's `type` among its `capabilities`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--name` | none, required | test name |
| `--type` | none, required | `icmp`, `tcp`, `udp`, `dns`, `http`, `browser`, `a2a`, `noop`, `voice` or `sip` |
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
([`resultview.go`](../internal/control/resultview.go) lines 36 to 47 and 58 to
61).

What you should see: an object with `items`, a list of results, and
`collector_running`, which is `false` when no result consumer is wired
([`resultview.go`](../internal/control/resultview.go) lines 380 to 395). Each
item has `result_id`, `agent_id`, `type`, `target`, `success`, `duration_ms`,
`metrics`, `attributes` and `observed_at`. A successful HTTP check
shows `"success": true`. A failed probe is a result too, with `"success":
false` and an `error`. It is data, not a fault in probectl. A result for a
central test carries that test's ID in `attributes` as `probectl.test.id`
([`conventions.go`](../internal/otel/conventions.go) line 41). `ResultView` has
no separate `test_id` field.

Two more places show the same progress:

- **Get started** in the web UI, at `/ui/onboarding`. It reads
  `GET /v1/onboarding/progress` (CLI: `probectl onboarding progress`) and counts
  four operational milestones: an authenticated sensor connection, a fresh
  producer heartbeat, the first tenant-scoped result and a
  named first-finding receipt. Creating a token or a test does not advance the
  count ([`onboardingapi.go`](../internal/control/onboardingapi.go) lines 25,
  262 to 274 and the test `TestOnboardingProgressMilestonesExcludeToken`). The
  page suggests an Internet Control Message Protocol ([ICMP](glossary.md#icmp)) check of `127.0.0.1` as the first test
  ([`OnboardingPage.tsx`](../web/src/routes/OnboardingPage.tsx) lines 164 to
  165).
- **The journey budget.** The web journey test for this path asserts at most
  seven pointer interactions and at most 15 minutes of active time on a healthy
  reference Compose stack. It records four pointer interactions plus the shell
  enrollment handoff
  ([`install-insight.test.tsx`](../web/src/test/journeys/install-insight.test.tsx)
  lines 162 to 175).

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `error: request failed: Get "https://localhost:8443/v1/results/latest": dial tcp [::1]:8443: connect: connection refused` (real CLI output with no control plane listening) | The CLI uses `PROBECTL_API_URL`, default `https://localhost:8443`, and nothing answers there. | Set `PROBECTL_API_URL` or `--url`. Check the stack with `curl --cacert ./ca.crt https://control.example:8443/readyz`. |
| `probectl-agent: parse config: agent config: apiVersion is required (want "probectl.io/agent/v1"; schema_version: 1 is accepted as a compatibility alias)` (real output) | The sensor configuration has no `apiVersion` line. | Add `apiVersion: probectl.io/agent/v1` as the first key. |
| The API rejects a token that is correct | `X-Probectl-Tenant` names a different tenant than the token's tenant, and the control plane rejects the token ([`auth.go`](../internal/control/auth.go) line 507). | Remove the header or set it to the token's tenant. |
| Dashboards are empty and `/readyz` is green | No sensor has connected. | Check step 3. In the web UI, open Get started to see which step is missing. |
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
