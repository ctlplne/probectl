# deploy/compose/

Docker Compose stacks for running probectl. Three distinct shapes live here —
one **production-shaped** all-in-one deploy, one **evaluation** stack for seeing
first data on a laptop, and one **dev dependency** stack for developing the
control plane from source. Pick by what you are trying to do; they are not
interchangeable: think the road car (`probectl.yml`), a fenced-off test track
with a crash dummy (`eval.yml` — sample data, never public roads), and the
garage with the engine out (`dev.yml` — backing services, no control plane).

**Production is `probectl.yml` + `probectl.prod.yml`** (`make
compose-prod-durable-up`). The road car on its own still keeps its telemetry in
memory — fine for evaluating the production shape, but a restart erases every
result, metric, flow and trace. The durable overlay gives it a real fuel tank:
NATS JetStream, ClickHouse and Prometheus on named volumes, over verified TLS,
under the `multi-tenant` profile ([below](#durable-production-profile-probectlprodyml)).

One rule applies to all of them: the control plane is a **consumer** — it stores
and serves, but observes nothing on its own. A stack with no producer (agent /
collector) attached answers `/readyz` and shows empty dashboards. Only the eval
stack bundles a producer; for the others, attach one next
([`docs/deploying-agents.md`](../../docs/deploying-agents.md)).

| File                             | Purpose                                                                                                                                                                            |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `probectl.yml`                   | **Shipped all-in-one deploy** — control plane (HTTPS-only) + Postgres, with a one-shot self-signed-cert generator                                                                  |
| `probectl.prod.yml` + `prod/`    | **Durable production overlay (the production path)** — NATS JetStream, ClickHouse and Prometheus on named volumes over verified TLS, `multi-tenant` profile, `secrets-init` + `clickhouse-init` one-shots; `make compose-prod-durable-up` |
| `.env.example`                   | template for the `.env` `probectl.yml` reads (Postgres password, envelope key, session-HMAC key, TLS hosts, OIDC)                                                                  |
| `dex-demo.yml` + `dex-demo.yaml` | **Local demo-only OIDC overlay** — digest-pinned Dex, HTTPS-only, one generated-password user; never use as a production directory                                                 |
| `control.env.example`            | template for the optional `control.env` the control service loads when present — any other `PROBECTL_*` key from `docs/configuration.md` (provider bootstrap token, deployment profile, log level, …); never committed |
| `agents.yml`                     | **Agent listener overlay** — enables the gRPC/mTLS agent transport on 9443 with the API's server certificate and the exported agent CA (`agent-ca init` + `agent-ca export` first); without it no producer can attach to the production stack |
| `provider.yml`                   | **MSP / provider-plane overlay** — signed WORM audit export + IR public keyring on the persistent volume, so a licensed MSP evaluation starts on one host; layer after `license.yml`                    |
| `license.yml`                    | **Enterprise / MSP license overlay** — mounts the offline-signed file at `PROBECTL_LICENSE_PATH` and points `PROBECTL_LICENSE_FILE` at it; `make compose-prod-up PROBECTL_COMPOSE_OVERLAYS='-f deploy/compose/license.yml'` |
| `mcp.yml`                        | **AI application overlay** — serves MCP over HTTPS on 9444 with the certificate that browsers see; `./server.sh mcp on` adds it ([`docs/mcp.md`](../../docs/mcp.md)) |
| `own.yml`                        | not in git: services of your own, which `./server.sh` starts with the rest ([`docs/server-install.md`](../../docs/server-install.md)) |
| `eval.yml`                       | **Evaluation stack (local only, never production)** — control plane + Postgres + Kafka + an eBPF agent replaying SAMPLE flows, so one command shows real data end-to-end           |
| `eval-synthetic.yml`             | overlay on `eval.yml` that adds the agent CA + gRPC listener + a self-enrolling canary (synthetic probes)                                                                          |
| `eval-agent.yml`                 | the canary config the `eval-synthetic.yml` overlay mounts (one inline HTTP probe)                                                                                                  |
| `eval-browser-agent.yml`         | rendered-browser agent config used by the opt-in `browser-synthetic` profile (Playwright + explicit `browser_driver: browser`)                                                     |
| `trial.yml`                      | overlay `./scripts/trial.sh` adds to the three eval files: two test agents at two made-up sites joined by two routers, and an optional page-rendering agent |
| `trial-agent-*.yml`              | the configs of those three agents                                                                                                                                                 |
| `trial-samples.yml`              | overlay `./scripts/trial.sh samples` adds to the trial: the two routers answer SNMP and export flow records, a laptop agent reports, and a made-up shop sends page visits, traces, a metric, logs and one change. Every name says `sample` |
| `trial-device-agent.yml`         | the config of the sample device collector |
| `trial-sample-shop.sh`           | what the made-up shop sends |
| `dev.yml`                        | Local dev **dependency** stack: Postgres, Kafka, ClickHouse, Prometheus — no control plane (you run that from source)                                                              |
| `prometheus.yml`                 | Prometheus config used by the `dev.yml` stack                                                                                                                                      |
| `clickhouse-backups.xml`         | ClickHouse server config that whitelists `/backups` as a server-side `BACKUP`/`RESTORE` path (used by `dev.yml`)                                                                   |
| `dr-drill.yml`                   | overlay that adds a streaming Postgres replica (a standby continuously replaying the primary's writes) so `scripts/failover_drill.sh` can time a real promote-the-standby failover |

## Shipped all-in-one (`probectl.yml`) — HTTPS-by-default

Runs the control plane behind TLS with a Postgres backing store. The API is
exposed **only over HTTPS** (port 8443); there is no plaintext listener,
deliberately — the shipped deploys never expose an unencrypted API. A
**self-signed** certificate (one the server signs for itself: traffic is
encrypted, but clients must be told to trust it — which is what `--cacert
ca.crt` does below) is generated on first boot (`probectl-control gen-cert`)
with `--if-missing` so later boots preserve the complete bundle — production
replaces it with a CA-issued cert.

```sh
cp deploy/compose/.env.example deploy/compose/.env     # set POSTGRES_PASSWORD + envelope/session-HMAC keys
# Set PROBECTL_IMAGE in .env to a digest-pinned release image, for example:
# ghcr.io/ctlplne/probectl-control:0.7.15@sha256:<release-digest>
# Public core images should pull anonymously. A 401 means package visibility or
# mirror configuration needs repair; private mirrors need their own credentials.
# Tag-only local
# or mirror refs require PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable.
# The preflights fail before Compose starts and print exact repair commands:
# compose_env_preflight.sh checks the .env shapes (URL-safe POSTGRES_PASSWORD,
# 64-hex session key, 32-byte envelope key); compose_image_preflight.sh checks
# the image reference. make compose-prod-up runs both.
bash scripts/compose_env_preflight.sh
bash scripts/compose_image_preflight.sh
make compose-prod-up
docker compose -f deploy/compose/probectl.yml cp control:/front/ca.crt ./ca.crt
curl --cacert ./ca.crt https://localhost:8443/readyz
```

See [`docs/install.md`](../../docs/install.md) for the full guide (env keys,
real certificates, switching to SSO). This stack runs **no producer**: once
`/readyz` is green, deploy an agent to see data
([`docs/deploying-agents.md`](../../docs/deploying-agents.md)).

### Container hardening & host exposure (RTO-03)

Every service ships hardened (`docs/guardrails.md` G7-12). The control plane and
the `certgen`/`migrate` one-shots run the distroless control image with a
**read-only root filesystem** (a small in-memory `/tmp`, plus the `controldata`
volume at `/var/lib/probectl` for keys and the tenant object store), **all Linux
capabilities dropped**, and **`no-new-privileges`**. The upstream Postgres image
keeps its own root filesystem and capabilities (its entrypoint chowns its data
dir and drops to the `postgres` user) but still runs with `no-new-privileges`.
All services carry conservative, tunable memory/PID ceilings.

The HTTPS API is published on **`127.0.0.1` by default** — the shipped stack does
not expose the API on every interface. Set `PROBECTL_BIND_ADDR` in `.env` to a
specific LAN address, or to `0.0.0.0` to publish on all interfaces (only behind a
firewall/load balancer). Resource ceilings are tunable via
`PROBECTL_CONTROL_MEM_LIMIT` (default `2g`), `PROBECTL_CONTROL_PIDS_LIMIT`
(default `512`) and `PROBECTL_POSTGRES_MEM_LIMIT` (default `1g`); raise them for
larger deployments. All four are documented in `.env.example` and
[`docs/configuration.md`](../../docs/configuration.md).

### Durable production profile (`probectl.prod.yml`)

`probectl.yml` alone runs the bus, the TSDB and every telemetry store in
process memory — the control plane says so loudly (boot `WARN`, `/readyz`
`volatile_stores`, `/v1/diagnostics` degraded) — so use it to evaluate, not to
keep history. The production path layers the durable overlay:

```sh
# deploy/compose/.env: the base keys above, plus the durable-profile section —
# NATS_PASSWORD, optional NATS_TENANT_CREDENTIALS for direct collectors,
# CLICKHOUSE_ADMIN_PASSWORD, CLICKHOUSE_CONTROL_PASSWORD,
# CLICKHOUSE_READER_PASSWORD, PROMETHEUS_CONTROL_PASSWORD,
# POSTGRES_KEY_PASSWORD, POSTGRES_AUDIT_MAINTENANCE_PASSWORD,
# POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD (each: openssl rand -hex 24)
# and PROBECTL_SIEM_ENDPOINT (your SIEM's HTTPS ingest URL).
make compose-prod-durable-up
# = the same preflights, then
# docker compose --env-file deploy/compose/.env \
#   -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml up -d
```

| Service | Role | Data | Listener |
| --- | --- | --- | --- |
| `nats` | durable bus (JetStream) | `natsdata` | TLS client port 4222, scoped user/password ACLs; health endpoint on in-container loopback only |
| `clickhouse` | path, flow, OTLP, eBPF and endpoint stores | `chdata` | HTTPS 8443 + secure native 9440; every plaintext port removed |
| `prometheus` | TSDB (remote-write receiver) | `promdata` | HTTPS 9090 with bcrypt basic auth |
| `secrets-init` | one-shot (root, `CHOWN`/`DAC_OVERRIDE`/`FOWNER` only): per-service TLS key copies, NATS ACLs, Prometheus web config, the control plane's 0600 credential files, WORM volume ownership | — | — |
| `clickhouse-init` | one-shot: the `probectl` service login and SELECT-only `probectl_reader`, plus a fail-closed tenant-setting proof | — | — |
| `pg-audituser` | one-shot: provision an audit-only database login after migration | — | — |
| `pg-envelopeuser` | one-shot: provision a separate managed-key rewrap login after migration | — | — |
| `audit-key-init` | one-shot: load or generate the persistent WORM signing key on `auditkeys` | `auditkeys` | — |
| `audit-retention` | separate login and worker; prunes only below signed WORM/SIEM watermarks and reports a heartbeat | `auditworm` read-only | no listener |

The request-serving control gets no audit-maintenance password. Its login cannot
execute the tenant prefix-delete function or delete provider audit rows. A
failed worker tick stops its heartbeat; the control refuses startup when
retention is enabled and the heartbeat is missing or stale. On upgrade,
`secrets-init` copies the old WORM key and IR public keys from `controldata`
to `auditkeys`, rejecting mismatches so the audit signing identity cannot
change silently. Back up `auditkeys` alongside the WORM volume.

None of the backing services publishes a host port. The control plane runs
`PROBECTL_DEPLOYMENT_PROFILE=multi-tenant`: strict tenant lanes, a ClickHouse
reader row policy on every lane with every tenant read sent as the
policy-bound `probectl_reader` login (DPR-285), verified TLS to every datastore, and audit
retention that prunes only below the signed WORM (`auditworm` volume) and SIEM
watermarks — which is why `PROBECTL_SIEM_ENDPOINT` is required. A certificate
minted by `certgen` before this overlay lacks the `nats`, `clickhouse` and
`prometheus` SANs: remove the `certs` volume once so it is re-issued. Your own
certificate in `PROBECTL_TLS_DIR` needs none of them. The structural gate
`internal/cipolicy/compose_prod_durable_test.go` fails the build if the merged
stack ever regains a memory mode, a non-TLS backing-service URL, a backing
service without a named data volume or with a host port, or the volatile
acknowledgment. Full walkthrough:
[`docs/install.md`](../../docs/install.md#production-the-durable-profile).

### Rotate NATS tenant credentials

Each direct NATS collector has a `tenant-t-<tenant-slug>` broker user. Generate
its password with `openssl rand -hex 24`, update only that tenant's entry in
`NATS_TENANT_CREDENTIALS` in `deploy/compose/.env`, and stage the new password
in the collector's secret store. Run `make compose-prod-nats-rotate` from the
repository root. The target runs a fresh `secrets-init` job so it reads the **current**
`.env`, waits for it to finish, validates the generated NATS config, then
recreates NATS and the control plane and waits for their health checks. It
stops before changing the broker if validation fails. Restart the affected
collector with its new credential; the old login password is rejected after
the broker restarts. There is a short bus and collector reconnect window.
Removing a tenant entry follows the same procedure and revokes that login.
Do not use `docker compose restart secrets-init` for rotation: restart keeps
the container's old environment and can leave a revoked credential active.

### Local demo login (Dex overlay)

When a laptop demo needs an interactive login but has no real IdP, layer the
demo-only Dex service over the production-shaped stack. Dex shares the control
container's network namespace and quickstart certificate: the browser and
control plane therefore use the same verified issuer,
`https://localhost:5556/dex`, with no plaintext listener and no skipped TLS
validation. Its image is digest-pinned and its local password/client secret are
runtime inputs, never repository defaults.

```sh
export DEX_CLIENT_SECRET="$(openssl rand -hex 32)"
export DEX_DEMO_PASSWORD='<generate a demo-only password>'
export DEX_DEMO_PASSWORD_HASH="$(htpasswd -bnBC 12 demo "$DEX_DEMO_PASSWORD" | cut -d: -f2)"

docker compose -f deploy/compose/probectl.yml \
  -f deploy/compose/dex-demo.yml up -d
```

Open `https://localhost:8443/ui/dashboards?demo=1`, then log in as
`demo@probectl.local` with the generated password. The account is intentionally
local/demo-only. Every tenant menu renders a populated, route-specific sample
surface, the `demo=1` marker follows navigation, and the click-through workspace
remains isolated from live tenant API calls. Replace this overlay with the
deployment's real OIDC/SCIM configuration for any production use.

## Evaluation stack (`eval.yml` + overlays) — local only, never production

To try probectl, run the script. It starts these files together, makes the
secrets, enrolls two agents and prints the console's address, user and password:

```sh
./scripts/trial.sh
```

[Getting started](../../docs/getting-started.md#path-a-try-it-on-your-computer)
explains it. The rest of this section is for working on the stack itself.

`eval.yml` alone brings up Postgres, Kafka, the control plane and **a producer**:
an eBPF agent in fixture mode, replaying a recorded, clearly labeled SAMPLE flow
file (no kernel needed; works on macOS, Windows and Linux). The control plane
folds those flows into the `/v1/topology` service map:

```sh
docker compose -f deploy/compose/eval.yml up --build -d
# The viewer waits for control-plane readiness and sample topology data:
docker compose -f deploy/compose/eval.yml --profile tools run --rm --no-deps viewer
```

It is fenced as evaluation-only on purpose: the API runs **dev auth** (every
request is an unauthenticated admin), so it **binds loopback inside the
container and publishes no port**. Loopback is `127.0.0.1`, the interface whose
traffic never leaves its host, so the no-auth API cannot be reached from your
network; you read it through the in-namespace `viewer` helper. The bus is
plaintext and the certificate self-signed. The release image refuses dev auth
outright, so this stack builds its own local dev-auth image.

`eval-synthetic.yml` adds the agent CA, the agent listener and an enrolled canary
that runs synthetic probes. Its `browser-synthetic` profile runs the page-rendering
agent instead: a combined agent and Playwright image that opens no listener, talks
to its worker over stdin and stdout, and sends results over mTLS.

`eval-sso.yml` turns dev auth off and adds a demo identity provider, so the
console can be published to `127.0.0.1`. Its header has the steps by hand. It
needs the same `.env.eval` as the rest of the stack, because
`PROBECTL_EVAL_ENVELOPE_KEY` unlocks the agent CA in the database. If startup
reports `unseal intermediate key`, restore the original file and bring the stack
up again. Do not replace the key or delete the database to hide the error, and
keep the file out of Git.

The console and Dex each need a free port on this computer. To move them, set
`PROBECTL_EVAL_UI_PORT=18443` and `PROBECTL_EVAL_DEX_PORT=19556` before starting,
then open `https://localhost:18443/ui/`. Compose keeps the issuer, the Dex
listener and the allowed callback in agreement. Recreate the whole stack when you
change them, because each of the two has to know both ports.

Whichever files started it, this removes all of it and its data:

```sh
docker compose -p probectl-eval down -v --remove-orphans
```

## Local dev dependency stack (`dev.yml`)

Backing services only — Postgres, Kafka, ClickHouse, Prometheus — for running
`probectl-control` from source against them:

```sh
make compose-up      # docker compose -f deploy/compose/dev.yml up -d --wait
make compose-down    # tear it down
```

Service names, ports, and credentials are documented in
[`docs/configuration.md`](../../docs/configuration.md).

> `dev.yml` is a **local, non-production** dependency stack (plaintext, dev
> creds). The shipped deploys (`probectl.yml` + Helm) are **HTTPS-by-default** —
> TLS, HSTS, no plaintext API exposure.
