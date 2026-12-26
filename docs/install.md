# Install the control plane by hand

> - **Kind:** How-to
> - **What it is:** The manual procedure for running a production-shaped probectl [control plane](glossary.md#control-plane): the [HTTPS](glossary.md#tls) Docker Compose stack in `deploy/compose`, a real certificate, and the [Kubernetes](glossary.md#kubernetes) [Helm](glossary.md#helm) chart in `deploy/helm`.
> - **Why it exists:** [Install on one server](server-install.md) does all of the Compose part with one command for one organization, and the [installer](ops/install-front-door.md) deploys to Kubernetes. This page is for what neither does: a Compose stack that you put together and run with tools of your own, and what the chart needs, so you can inspect, repair or script an install.
> - **Use it when:** You host customers as an [MSP](glossary.md#msp) on a Docker host, you want to know what `server.sh` does for you, you hand-install on Kubernetes, or you need to know what the installer's values file must supply.
> - **Read before:** [Install across many sites](ops/install-front-door.md), the supported way to install, and [Architecture](architecture.md), for what the control plane is.
> - **Read after:** [Getting started](getting-started.md), to grant the first admin and see first data, and [Deploying agents](deploying-agents.md), to attach [sensors](glossary.md#sensor).

## How it works

probectl serves its [API](glossary.md#api) over HTTPS only. Every shipped deploy serves
[TLS](glossary.md#tls) on the API port and sends the HSTS header ([HTTP](glossary.md#http)
Strict Transport Security: it tells a browser to never retry the host over
plain HTTP). No plaintext listener exists, so every example below uses
`https://` and a plaintext request does not connect. The [hardening
guide](hardening.md) has the full transport posture.

Both paths start the same program in the same order.

1. **Certificate.** A certificate must exist before anything listens. In
   Compose, a one-shot service named `certgen` runs
   `probectl-control gen-cert --if-missing /certs`. In Helm, you supply the
   Secret.
2. **Migrations.** The database schema is created by a privileged login.
   In Compose this is the `migrate` one-shot. In Helm it is an init
   container, which is a container Kubernetes runs to completion before the
   main one starts.
3. **Runtime login.** The control plane then serves as a second, unprivileged
   database login. It refuses to start on a superuser login
   ([`builders.go`](../cmd/probectl-control/builders.go)), because a
   superuser bypasses the per-tenant row policies that keep
   [tenants](glossary.md#tenant) apart. In Compose the `pg-appuser` one-shot
   creates that login.
   The `pg-keyuser` one-shot creates a separate online key login for licensed
   per-tenant keys. For a hand-installed Helm deployment, provision that login
   with `deploy/compose/provision-key-online-login.sql` after migrations, then
   set `database.keyOnline.url` to a passwordless `verify-full` writer URL and
   `database.keyOnline.passwordExistingSecret` to a Secret containing
   `PROBECTL_KEY_DATABASE_PASSWORD`. A licensed control process refuses to
   start without the login and credential.
4. **Control plane.** It serves HTTPS on port 8443 (Compose) with the
   runtime login.

The Compose stack runs these services in this order
([`probectl.yml`](../deploy/compose/probectl.yml)):

| Service | Kind | What it does |
| --- | --- | --- |
| `certgen` | one-shot | Writes `tls.crt`, `tls.key` and `ca.crt` into the `certs` volume if the bundle is missing. Always adds `postgres` to the certificate names. |
| `postgres` | long-running | The bundled [Postgres](glossary.md#postgres) 16, serving TLS with the `certgen` certificate. Publishes no host port. |
| `migrate` | one-shot | Applies migrations as the privileged `probectl` login over `sslmode=verify-full`. |
| `pg-appuser` | one-shot | Creates the `probectl_runtime` login (no superuser, no policy bypass) from `provision-app-login.sql`. |
| `pg-keyuser` | one-shot | Creates the separate `probectl_key_online_login` with assume-only app and key roles from `provision-key-online-login.sql`. |
| `control` | long-running | Serves the API on `:8443`. Runs with `PROBECTL_MIGRATE_ON_BOOT=false`, a read-only root filesystem and every [Linux capability](glossary.md#linux-capability) dropped. |

Because the control plane connects with `sslmode=verify-full`, the
certificate of the database must carry the name `postgres`. `certgen` makes one
that does. A certificate that you bring is for browsers and agents alone, so it
needs no name but your own.

## What you need

- **Compose path:** Docker with Compose v2, and the files under `deploy/` and `scripts/`
  of the release you install:
  `git clone --depth 1 --branch v0.7.15 https://github.com/ctlplne/probectl.git`.
  Every command below starts in that folder. The `make` targets are short forms of the
  `docker compose` commands beside them, for hosts that have `make`.
- **Helm path:** a Kubernetes cluster with a front door for HTTP, which leads
  outside traffic to the services inside: a Gateway (Gateway API 1.4 or later),
  or ingress-nginx, whose project ended in March 2026. Also a way to
  supply a TLS certificate (cert-manager, the in-cluster operator that
  obtains and renews certificates, or a Secret you create first), and a
  Postgres you manage.
- **A released image.** Production Compose has no mutable image default. Set
  `PROBECTL_IMAGE` in `deploy/compose/.env` to a
  digest-pinned control-plane image such as
  `ghcr.io/ctlplne/probectl-control:0.7.15@sha256:<release-digest>` for
  both `certgen` and `control`. This prints the whole line for a release:

  ```sh
  IMG=ghcr.io/ctlplne/probectl-control:0.7.15
  docker pull -q "$IMG"
  echo "PROBECTL_IMAGE=$IMG@$(docker image inspect "$IMG" --format '{{index .RepoDigests 0}}' | cut -d@ -f2)"
  ```

  [Verify artifacts](ops/verify-artifacts.md) shows how to check the signature
  of that digest before you trust it. Public core images should pull anonymously;
  a `401 Unauthorized` on one is a package visibility or mirror problem to
  investigate, not a reason to require every customer to log in. An intentionally
  private mirror or partner-only package needs its own registry credentials.
  A tag-only local/mirror ref is allowed only with
  `PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable`. Be aware of what the
  mutable tags point at today:
  `ghcr.io/ctlplne/probectl-*:latest` follows the newest release, so what it
  resolves to changes with every release. That is why the digest pin above is
  the default rather than a recommendation. The compose preflight
  below checks this before the stack starts, so a mutable or private registry
  failure stops with exact repair commands instead of halfway through first boot:

  ```sh
  PROBECTL_IMAGE='registry.internal/probectl-control:0.7.15@sha256:<release-digest>'
  # or build from this checkout (it trusts the committed license public keys
  # under internal/license/trusted_keys/, so a vendor license file works —
  # docs/editions.md, "Trust anchor"):
  docker build -f deploy/docker/Dockerfile --build-arg COMPONENT=probectl-control \
    --build-arg COMMIT=$(git rev-parse --short HEAD) -t probectl-control:local .
  # The image stamps the checkout's VERSION file (as <version>-local) and the build
  # time by itself; only the commit needs passing, because .git is not in the build
  # context. `probectl-control version` (or an authenticated GET /version; anonymous
  # callers get only the service name) then identifies the build.
  PROBECTL_IMAGE=probectl-control:local
  PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
  ```

## Option A: Docker Compose

> **Production = `probectl.yml` + `probectl.prod.yml`
> (`make compose-prod-durable-up`).** On its own, `probectl.yml` is the
> **evaluation** shape: it keeps the bus, the [TSDB](glossary.md#tsdb) and every telemetry store in
> memory, so a restart erases all telemetry (see the warning below). The
> durable production overlay
> [`deploy/compose/probectl.prod.yml`](../deploy/compose/probectl.prod.yml)
> adds [NATS](glossary.md#nats) JetStream, [ClickHouse](glossary.md#clickhouse) and [Prometheus](glossary.md#prometheus) (a metrics database) on named volumes, over verified
> TLS, under the `multi-tenant` profile; see
> [Production: the durable profile](#production-the-durable-profile) below. The
> steps that follow apply to both; production adds one `.env` section and swaps
> the start command.

The example uses one host name, `probectl.example.com`, from here to the end
of the page.

### Step 1: write `.env`

```sh
cp deploy/compose/.env.example deploy/compose/.env
```

Edit `deploy/compose/.env`. The keys below are required
([`.env.example`](../deploy/compose/.env.example) documents every key):

| Key | Value | Why |
| --- | --- | --- |
| `PROBECTL_IMAGE` | a digest-pinned ref (see [What you need](#what-you-need)) | Compose refuses to start without it. |
| `POSTGRES_PASSWORD` | `openssl rand -hex 24` | The privileged login that runs migrations. It is spliced into a database URL, so it must be URL-safe: letters, digits, `.`, `_`, `~`, `-`. |
| `POSTGRES_APP_PASSWORD` | `openssl rand -hex 24` | The `probectl_runtime` login the control plane serves as. It must be URL-safe because Compose splices it into the database URL, and no script checks it (see Step 2). |
| `POSTGRES_KEY_PASSWORD` | `openssl rand -hex 24` | Separate online key login for licensed per-tenant keys. Required by the shipped Compose stack, even before a license is attached; do not reuse either other database password. |
| `PROBECTL_ENVELOPE_KEY` | `openssl rand -base64 32` | The at-rest encryption key (a [KEK](glossary.md#envelope-encryption), explained below). |
| `PROBECTL_SESSION_HMAC_KEY` | `openssl rand -hex 32` | Keys the hash of each session token before it is stored. |
| `PROBECTL_TLS_HOSTS` | `probectl.example.com,localhost,127.0.0.1` | The names the self-signed certificate covers. [`.env.example`](../deploy/compose/.env.example) holds the default. |
| `PROBECTL_OIDC_ISSUER`, `PROBECTL_OIDC_CLIENT_ID`, `PROBECTL_OIDC_CLIENT_SECRET`, `PROBECTL_OIDC_REDIRECT_URL` | from your identity provider | [SSO](glossary.md#sso) through [OIDC](glossary.md#sso). Set `PROBECTL_OIDC_REDIRECT_URL` to `https://probectl.example.com:8443/auth/callback` here; [Configuration](configuration.md) describes the key and `.env.example` holds the template value. |

`PROBECTL_AUTH_MODE` ([Configuration](configuration.md)) takes `session` or `dev`. The value `dev` (everyone is an
administrator, with no login) is not a runtime switch on the release image:
that code path compiles only into a binary built with `-tags devauth`, so
setting it here stops the control plane at startup with an error. For a
no-identity-provider trial, use the evaluation stack in
[Getting started](getting-started.md).

The envelope key is a **KEK**, a key-encryption key used for [envelope
encryption](glossary.md#envelope-encryption). Each stored secret is sealed
with its own data key, and those data keys are sealed with this one. Think of
a hotel key cabinet: the KEK does not open every room, it opens the cabinet
that holds the keys. Losing it makes every sealed value unreadable, so back
it up like key material. The production stack requires you to supply it from
your KMS (key management system) or secret manager, and the preflight below refuses an empty value.
The one override is `PROBECTL_ALLOW_GENERATED_ENVELOPE_KEY=true` in `.env`,
for a throwaway trial: the control plane then writes a key to
`PROBECTL_ENVELOPE_KEY_FILE` on the `controldata` volume, next to the data it
protects. Only the preflight reads that acknowledgment. If no key resolves,
the control plane **fails closed** and writes no plaintext.

### Step 2: preflight, then start

```sh
bash scripts/compose_env_preflight.sh
bash scripts/compose_image_preflight.sh
make compose-prod-up
```

`make compose-prod-up` runs both preflights, then
`docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml up -d`
([`Makefile`](../Makefile)). The env preflight checks the `.env` before the
control plane can crash-loop on it. It reads the file; it does not start
Docker. The image preflight checks the image reference and then asks Docker
whether the image is local or pullable.

A valid `.env` prints:

```text
compose env preflight: OK (<absolute path>/deploy/compose/.env)
```

The script prints the absolute path of the file it read; `<absolute path>` is a placeholder for your checkout. An empty
envelope key prints this instead and exits with status 2:

```text
compose env preflight: PROBECTL_ENVELOPE_KEY is empty — the production stack will not generate a KEK beside the data (SUP-12). Set it to a base64 32-byte key from your KMS / secret manager (openssl rand -base64 32), or set PROBECTL_ALLOW_GENERATED_ENVELOPE_KEY=true for a THROWAWAY evaluation that mints one on first boot.
```

A tag-only `PROBECTL_IMAGE` without the acknowledgment prints this from the
image preflight and exits with status 2:

```text
compose preflight: PROBECTL_IMAGE must be digest-pinned for production Compose:
  registry.internal/probectl-control:0.7.15

Use an immutable ref such as:
  ghcr.io/ctlplne/probectl-control:0.7.15@sha256:<release-digest>

For a local or mirrored tag-only image, set:
  PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
```

The env preflight does not check `POSTGRES_APP_PASSWORD`. If it is empty,
Compose itself stops and prints the message in
[`probectl.yml`](../deploy/compose/probectl.yml). A `control.env` file beside
`.env` may hold only `PROBECTL_*` assignments, and the preflight rejects any
other line.

On first start, `certgen` writes the certificate and logs
`wrote tls.crt, tls.key, ca.crt to <dir> (SANs: <names>; valid 365d)`. On
every later start it logs `kept existing tls.crt, tls.key, ca.crt in <dir>`
(`<dir>` and `<names>` are placeholders: the directory is `/certs` in the container) and changes nothing. A self-signed certificate lasts 365 days, and
`--if-missing` never renews it. The database serves it too, so the stack stops when it
expires: put `PROBECTL_CERT_DAYS: "3650"` under `certgen` in an overlay of your own for a stack that
nobody looks after, as [`server.yml`](../deploy/compose/server.yml) does.

### Step 3: trust the certificate and check it

A self-signed certificate means the server vouches for itself instead of a
[CA](glossary.md#ca), a certificate authority your clients already trust. Traffic is encrypted
either way, but your client must be told to trust this server. Copy the CA
out of the container, then call the API with it:

```sh
docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml \
  cp control:/front/ca.crt ./ca.crt
curl --cacert ./ca.crt https://probectl.example.com:8443/readyz
curl --cacert ./ca.crt https://probectl.example.com:8443/.well-known/security.txt
```

An anonymous `/readyz` call returns `{"status":"ready"}` with status 200 when
the control plane can reach its database, and `{"status":"not_ready"}` with
status 503 when it cannot
([`handlers.go`](../internal/control/handlers.go)). The second call returns your disclosure contact (an
[RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) `security.txt`); set
`PROBECTL_SECURITY_CONTACT` to change it. The API is published on one host interface, so `probectl.example.com` must
resolve to this host from where you run `curl`. `PROBECTL_BIND_ADDR` in `.env` picks the interface ([Configuration](configuration.md#shipped-all-in-one-stack-deploycomposeprobectlyml)).

There is **no** plaintext port: `http://localhost:8443` will not connect.

### Bring your own (CA-issued) certificate

Put three files in a directory on
the host: `tls.crt` (the server certificate with intermediates appended),
`tls.key` (its private key, readable by the container user: `chown 65532
tls.key && chmod 600 tls.key`), and `ca.crt` (the issuing chain). Set
`PROBECTL_TLS_DIR=/absolute/path` in `.env`. The control plane then shows that
certificate to browsers and agents. Leave `PROBECTL_TLS_DIR` empty to keep the self-signed
quickstart certificate. The env preflight checks that the directory
holds a non-empty `tls.crt` and `tls.key`.

The certificate needs no name but that of the server: between its parts the stack
goes on using certificates that `certgen` made. When you renew yours, put the new
files in place of the old ones. The control plane takes them up within half a
minute, without a restart.

The control plane also trusts the authority in `ca.crt` when it calls out, for
example to a sign-in service whose certificate comes from the same authority.

### Install your license

**Install your license (Enterprise / MSP).** Core needs no signed license
file. Production use is subject to the [Additional Use Grant](../LICENSE),
which requires preserving the probectl name, logos, and “Powered by probectl”
attribution.
To unlock commercial features, set `PROBECTL_LICENSE_PATH=/absolute/path/to/license.json`
in `.env` (the offline-signed file your vendor issued) and layer the license
overlay:

```sh
make compose-prod-up PROBECTL_COMPOSE_OVERLAYS='-f deploy/compose/license.yml'
# equivalent:
docker compose --env-file deploy/compose/.env \
  -f deploy/compose/probectl.yml -f deploy/compose/license.yml up -d
```

For an [MSP](glossary.md#msp) license, also layer `deploy/compose/provider.yml`.
The [provider plane](glossary.md#provider-plane) refuses admission until it
has a signed write-once audit export and an incident-response public keyring,
and that overlay wires both onto the persistent volume
([`provider.yml`](../deploy/compose/provider.yml); see
[`provider-plane.md`](provider-plane.md)). The first operator's bootstrap
token goes in `deploy/compose/control.env`. Verification is local math against
the trust anchors compiled into the binary. A forged or corrupt file stops the
control plane at startup; an expired one loads and degrades per the grace
ladder. **Admin → Editions** (`GET /v1/editions`) shows the loaded tier,
customer and expiry. [Editions](editions.md) owns the license model.

### Any other control-plane key

`probectl.yml` sets the security-critical
keys explicitly and forwards nothing else from `.env`. For every other
`PROBECTL_*` key in [`configuration.md`](configuration.md) (the provider
bootstrap token, the deployment profile, log level, bus and store settings),
copy `deploy/compose/control.env.example` to `deploy/compose/control.env` and
put the keys there. The control service loads that file when it exists
(`env_file`, `required: false`) and never commits it. The explicit keys in
`probectl.yml` always win over it, so the file cannot downgrade TLS, auth, or
encryption.

### Stop the stack

```sh
docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml down
```

Add `-v` to also drop the database, the certificates and the `controldata`
volume (which holds the generated keys).

> **Warning: telemetry is volatile by default, and it is lost on every restart.**
> The shipped Compose stack runs the bus, the time-series database (TSDB) and
> every telemetry store in process **memory**, so a `docker compose restart`,
> upgrade, out-of-memory kill or host reboot erases **all** synthetic results,
> metrics, paths, flows, [OTLP](glossary.md#otlp) traces and logs, [eBPF](glossary.md#ebpf) edges and endpoint events.
> Postgres-backed state (tenants, tokens, config) survives; telemetry history
> does not. This is a zero-dependency quickstart posture, not a durable one.
> The control plane logs a boot `WARN`, an authenticated `/readyz` reports `volatile_stores`,
> `/v1/diagnostics` is `degraded`, and `probectl-control preflight --strict`
> exits non-zero until you either configure durable stores (a `nats` or `kafka`
> bus, a `prometheus` TSDB and ClickHouse stores; see
> [`configuration.md`](configuration.md)) or set
> `PROBECTL_ALLOW_VOLATILE=i-understand-data-is-not-durable` to acknowledge the
> tradeoff. Production-like `PROBECTL_DEPLOYMENT_PROFILE`s refuse memory modes
> outright. The durable production profile below configures all of it.

### Production: the durable profile

`deploy/compose/probectl.prod.yml` is an overlay on `probectl.yml`. It
replaces every volatile plane with a service on a named volume
([`configuration.md`](configuration.md#durable-production-profile-deploycomposeprobectlprodyml)
lists the keys it sets):

| Plane | Service | Data volume | Transport |
| --- | --- | --- | --- |
| [Message bus](glossary.md#message-bus) | [NATS](glossary.md#nats) with JetStream (its persistent-stream feature) | `natsdata` | `tls://nats:4222`, user and password |
| Time-series metrics | Prometheus ([remote-write](glossary.md#remote-write) receiver: it accepts pushed metrics) | `promdata` | `https://prometheus:9090`, basic auth with a bcrypt hash (a salted one-way password hash) |
| Path, flow, OTLP, eBPF and endpoint stores | [ClickHouse](glossary.md#clickhouse) | `chdata` | `https://clickhouse:8443`, service login plus a tenant-scoped reader |

The control plane runs `PROBECTL_DEPLOYMENT_PROFILE=multi-tenant` (the MSP
persona): strict tenant lanes, a ClickHouse row policy on every telemetry
lane, certificate-verified TLS to every datastore, and finite audit retention
backed by signed export to the `auditworm` volume and to your
[SIEM](glossary.md#siem). The backing services publish no host port; only the
HTTPS API does.

```sh
# 1. Fill in the durable-profile section of deploy/compose/.env as well as the
#    base keys above. Each password is required and URL/SQL-safe — generate
#    each one separately:
#      NATS_PASSWORD, CLICKHOUSE_ADMIN_PASSWORD, CLICKHOUSE_CONTROL_PASSWORD,
#      CLICKHOUSE_READER_PASSWORD, PROMETHEUS_CONTROL_PASSWORD
#        openssl rand -hex 24
#    For each direct NATS collector, optionally add
#      NATS_TENANT_CREDENTIALS=t-<tenant-slug>:<separate-random-password>
#    and give that collector only its own tenant-scoped broker login.
#    and PROBECTL_SIEM_ENDPOINT — your SIEM's HTTPS ingest URL; the multi-tenant
#    profile prunes tenant audit rows only below the SIEM delivery watermark
#    (plus PROBECTL_SIEM_PRESET / PROBECTL_SIEM_TOKEN as your SIEM needs).
# 2. Preflight + start (same preflights as compose-prod-up).
make compose-prod-durable-up
# Equivalent after the preflight passes:
# docker compose --env-file deploy/compose/.env \
#   -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml up -d
# Layer license.yml / provider.yml / agents.yml after it exactly as above:
# make compose-prod-durable-up PROBECTL_COMPOSE_OVERLAYS='-f deploy/compose/license.yml -f deploy/compose/provider.yml'
```

Two one-shots run before the control plane on every `up`. `secrets-init`
installs a copy of the TLS bundle per service that only that service's user can
read, the Prometheus web config (TLS plus a bcrypt hash) and the control
plane's owner-only (mode 0600) ClickHouse and Prometheus credential files.
`clickhouse-init` creates the control plane's `probectl` login and the
SELECT-only `probectl_reader`, then checks that the tenant setting defaults to
empty so an unscoped read fails closed. Both refuse a missing or unsafe
password before any service starts
([`secrets-init.sh`](../deploy/compose/prod/secrets-init.sh),
[`clickhouse-init.sh`](../deploy/compose/prod/clickhouse-init.sh)).

Things to know:

- **Upgrading from the plain stack:** `certgen` keeps an existing certificate,
  and one minted without this overlay lacks the `nats`, `clickhouse` and
  `prometheus` names. Remove the `certs` volume once
  (`docker volume rm probectl_certs`) so it is re-issued. A certificate of your
  own in `PROBECTL_TLS_DIR` needs none of these names.
- **First sign-in:** under `multi-tenant`, a first-time SSO user is created
  automatically only when they sign in through their tenant's own identity
  provider. A user of the deployment-wide provider must be pre-provisioned
  ([SCIM](glossary.md#scim), or the `bootstrap-admin` command in the
  [first-run checklist](#first-run-checklist) with `-tenant <tenant-uuid>`).
- **Back up** `chdata`, `promdata`, `natsdata` and `auditworm` with `pgdata`
  and `controldata`. A plain Docker volume is durable, not immutable: for true
  write-once audit segments, back `auditworm` with object-lock storage.
- **Booted in CI.** [`server.sh`](../scripts/server.sh) runs on these same files, and every
  change to them starts it on an empty machine, signs in, measures, restarts it, backs it up and
  restores it (the `one-server` job of [`ci.yml`](../.github/workflows/ci.yml)). What that job does not
  run is the `multi-tenant` profile's export to your SIEM. A structural gate
  ([`compose_prod_durable_test.go`](../internal/cipolicy/compose_prod_durable_test.go)) covers the rest.

## Option B: Kubernetes (Helm)

The chart in [`deploy/helm/probectl`](../deploy/helm/probectl) serves TLS on the
control pod and at the ingress, force-redirects HTTP to HTTPS, and emits HSTS.
The Service, probes, ingress backend, and optional ServiceMonitor all target the
same HTTPS listener, so the ingress-to-pod hop is not plaintext.
Migrations run as an init container (a one-shot container Kubernetes runs to
completion before the main one starts, so the schema is always in place before
the server boots), and the pod runs as non-root user 65532 with a read-only
root filesystem ([`values.yaml`](../deploy/helm/probectl/values.yaml)).

Keep the runtime database login restricted. Supply the schema owner's DSN in a
separate Secret with key `PROBECTL_DATABASE_URL`, and reference it with
`database.migrationExistingSecret`; only the migration init container receives
that override. The runtime login must also be able to assume two roles that the
migrations create, so create them once before the first install. The
[Helm credential setup](../deploy/helm/README.md#install-single-tenant--sovereign)
has the SQL.
If you apply migrations outside Helm, finish them first and set
`migrateOnBoot=false`. Do not grant the API login schema-writing privileges to
work around an init-container permission error.

Create the `probectl-runtime` Secret from private files or a secret manager as
shown in the [Helm credential setup](../deploy/helm/README.md#install-single-tenant--sovereign).
It holds the restricted runtime `PROBECTL_DATABASE_URL` with
`sslmode=verify-full` and a trusted `sslrootcert` path, the envelope and session
keys, and the OIDC client secret. Keep these values out of Helm arguments and
values files: Helm stores supplied values in its release metadata.

Create `./private/probectl-egress.yaml` from the
[Helm egress example](../deploy/helm/README.md#install-single-tenant--sovereign)
and replace its CIDRs and ports with this cluster's database, bus, store,
[IdP](glossary.md#idp) and feed proxy peers. Helm refuses to render with an empty control egress
list.

```sh
helm install probectl deploy/helm/probectl \
  --namespace probectl --create-namespace \
  -f ./private/probectl-egress.yaml \
  --set database.migrationExistingSecret=probectl-migrations \
  --set ingress.host=probectl.example.com \
  --set ingress.tlsSecretName=probectl-tls \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=probectl.example.com \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set control.tls.existingSecret=probectl-tls \
  --set-string image.digest='sha256:<release-digest>' \
  --set secrets.existingSecret=probectl-runtime \
  --set control.authMode=session \
  --set oidc.issuer=https://idp.example.com \
  --set oidc.clientId=probectl \
  --set oidc.redirectUrl=https://probectl.example.com/auth/callback
```

`<release-digest>` is the digest of the control-plane image; [What you need](#what-you-need)
shows the command that prints it.

**With a Gateway instead of ingress-nginx,** put these values in place of the four
`ingress` ones, and `ca.crt`, which issued the certificate of the control listener, into the
ConfigMap `probectl-control-ca`. [Behind a Gateway](../deploy/helm/README.md#behind-a-gateway-gateway-api)
explains each:

```sh
  --set ingress.enabled=false --set gateway.enabled=true \
  --set gateway.name=public --set gateway.namespace=gateways --set gateway.listener=https \
  --set gateway.host=probectl.example.com \
  --set gateway.backendTLS.caConfigMap=probectl-control-ca \
  --set gateway.backendTLS.serverName=probectl.example.com \
```

Use a runtime login that is not a superuser and cannot bypass row policies (for
example `probectl_runtime`), not the schema owner. The [Helm README](../deploy/helm/README.md#install-single-tenant--sovereign)
shows how to create it.

Each required value maps to one failure at render time. Helm checks your
values against [`values.schema.json`](../deploy/helm/probectl/values.schema.json)
first, so a missing value usually fails the schema before any template runs.
The right-hand column is the text Helm prints (captured with `helm template`,
which renders and installs nothing):

| Value | What it is | What Helm prints when it is missing or empty |
| --- | --- | --- |
| `image.digest` | `sha256:` digest of the signed `probectl-control` image, or of the same image in your approved mirror. A tag such as `latest` fails too. | `at '/image/digest': '' does not match pattern '^sha256:[0-9a-f]{64}$'` |
| `control.tls.existingSecret` | A Secret with `tls.crt` and `tls.key` for the control listener. | `at '/control/tls/existingSecret': minLength: got 0, want 1` |
| `ingress.backendTLS.trustSecret` | A same-namespace ingress-nginx `proxy-ssl` Secret with `tls.crt`, `tls.key` and `ca.crt`. The ingress controller uses it to verify the control listener. | `at '/ingress/backendTLS/trustSecret': minLength: got 0, want 1` |
| `ingress.backendTLS.serverName` | A [DNS](glossary.md#dns) name on the control listener's certificate. | `at '/ingress/backendTLS/serverName': minLength: got 0, want 1` |
| `database.url` | The runtime DSN. No default credential ships. The schema requires it only when `secrets.existingSecret` is unset (its `$comment` on `database` explains why). | `at '/database/url': minLength: got 0, want 1` |
| `control.trustedProxies` | The ingress controller's pod range, as a list. Required when the ingress is enabled. | `control.trustedProxies must be set when ingress.enabled=true (the ingress controller's pod CIDR, e.g. --set 'control.trustedProxies={10.244.0.0/16}'); otherwise the per-IP auth throttle keys every user on the ingress IP and one client can lock out all logins (AUTHZ-04)` |
| `gateway.name` | The Gateway of your cluster that takes HTTPS for `gateway.host`, when `gateway.enabled` is true. | `gateway.name is required: the Gateway of your cluster that takes HTTPS for gateway.host` |
| `gateway.backendTLS.caConfigMap`, `gateway.backendTLS.serverName` | With which the Gateway checks the certificate of the control listener. | `gateway.backendTLS.serverName is required when control TLS is enabled: a name that the certificate of the control listener carries` |
| `networkPolicy.egressTo` | An operator-owned allow-list of destination peers and ports, loaded from `./private/probectl-egress.yaml`. Required when NetworkPolicy is enabled. | `networkPolicy.egressTo must name at least one explicit destination when networkPolicy.enabled=true` |
| `ingress.tlsSecretName` | The Secret the ingress serves publicly (cert-manager can create it: add the issuer to `ingress.annotations`). It defaults to `probectl-tls`, so it fails only when you set it empty. | `ingress.tlsSecretName is required (HTTPS-by-default): provide a TLS secret or use cert-manager` |
| `secrets.envelopeKey` | Base64 of 32 bytes: the KEK, supplied by the external runtime Secret in this recipe. | `secrets.envelopeKey is required (base64 32-byte KEK) unless secrets.existingSecret is set` |
| `secrets.sessionHMACKey` | Hex of 32 bytes, supplied by the external runtime Secret in this recipe. | `secrets.sessionHMACKey is required (hex 32-byte session HMAC key) unless secrets.existingSecret is set` |

(Template messages: [`ingress.yaml`](../deploy/helm/probectl/templates/ingress.yaml),
[`gateway.yaml`](../deploy/helm/probectl/templates/gateway.yaml),
[`secret.yaml`](../deploy/helm/probectl/templates/secret.yaml),
[`configmap.yaml`](../deploy/helm/probectl/templates/configmap.yaml) for `control.trustedProxies`,
and [`deployment.yaml`](../deploy/helm/probectl/templates/deployment.yaml).)
The example reuses the same host certificate for `ingress.tlsSecretName` and
`control.tls.existingSecret`. The Helm README shows how to create the
`proxy-ssl` Secret
([`deploy/helm/README.md`](../deploy/helm/README.md#install-single-tenant--sovereign)).
`control.trustedProxies` names the ingress controller's pod range, so the login
limiters read the real client address from `X-Forwarded-For` and not the
ingress pod's address.

`secrets.testSyncSigningKey` turns on central test distribution: tests created
in the console, API or CLI reach every enrolled agent of the tenant, signed with
this one key and verified by the agent. Every replica reads it from the same
Secret, and the chart refuses a per-pod key file once more than one replica can
run. Generate it once and keep it (back it up with the other Secret values); a
new key means every agent needs the new public key (`probectl-control testsync
public-key`). Without it the chart renders with central tests off.

For the MSP / provider reference sizing, add
`-f deploy/helm/probectl/values-multitenant.yaml`, pre-create the referenced
`probectl-provider-objects-rwx` shared PVC (persistent volume claim) and
`probectl-provider-runtime` Secret, and set the SIEM watermark values shown in
[`deploy/helm/README.md`](../deploy/helm/README.md#install-multi-tenant--provider-msp). The PVC must be
`ReadWriteMany` and backed by object-lock/compliance-mode storage. The Secret
must carry one shared `PROBECTL_WORM_SIGNING_KEY` ([WORM](glossary.md#worm) means write once, read many: audit segments that cannot be rewritten) plus the normal runtime
credentials. Provider profiles reject pod-local `emptyDir` WORM storage and
per-replica key files, so raw audit rows cannot silently prune against missing
or split-brain evidence. Then verify:

```sh
curl https://probectl.example.com/readyz
```

If your ingress certificate comes from a private CA, add `--cacert` with that
CA. See [`../deploy/helm/README.md`](../deploy/helm/README.md) for every value and
sizing profile (small / medium / large / multitenant / multi-region / strict).

## Deploy your first agent / see data

To deploy sensors to one site or a hundred, use the
[install front door](ops/install-front-door.md). It verifies both a fresh
connection and a real measurement before a wave is done. The steps below are
the hand-run equivalent.

Your control plane is up, but it is a **consumer**, and a consumer with nothing
feeding it stores nothing. `/readyz` is green and every dashboard is empty,
because the things that actually watch the network (synthetic probes, the eBPF
host agent, flow collectors) are separate **producers** you deploy next. No
producers, no data; that is expected, not a bug.

**Turn on the agent listener of this stack first.** The production stack ships
with the agent [gRPC](glossary.md#grpc)/[mTLS](glossary.md#mtls) listener off,
because it needs the deployment's agent certificate authority. Create that CA
once (the root key is printed exactly
once; put it in offline custody), export its public trust bundle onto the
persistent volume, then restart with the `agents.yml` overlay, which enables
the listener on port 9443 with the same server certificate the API serves:

```sh
docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml \
  exec control /usr/local/bin/app agent-ca init
docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml \
  exec control /usr/local/bin/app agent-ca export /var/lib/probectl/agent-ca.crt
make compose-prod-up PROBECTL_COMPOSE_OVERLAYS='-f deploy/compose/agents.yml'
```

`agent-ca init` refuses to print the root key to anything but a terminal.
Pass `-key-out <file>` to write it to a mode-0600 file instead (in the container, only
`/var/lib/probectl` keeps a file: `-key-out /var/lib/probectl/agent-ca-root.key`, then copy it out with
`docker compose … cp control:/var/lib/probectl/agent-ca-root.key .` and delete it there), or
`-print-key` to print it anyway
([`enroll.go`](../cmd/probectl-control/enroll.go)). The overlay reads the
exported bundle at startup, so without it the control plane does not start;
that is why `init` and `export` run first. The overlay publishes port 9443 on
every host interface, unlike the API port, which `PROBECTL_BIND_ADDR` binds
([`agents.yml`](../deploy/compose/agents.yml)). Agents present an mTLS
identity (a [SPIFFE](glossary.md#spiffe) SVID, a short-lived signed certificate); there is no plaintext or
token-only agent transport. With the durable profile, run
`make compose-prod-durable-up` and add `agents.yml` to
`PROBECTL_COMPOSE_OVERLAYS` instead.

> **Restarting or upgrading later:** re-run `make compose-prod-up` with the same
> overlays.

Then add an agent: **Admin & Settings → Agents → Add a test agent** gives one command
to paste on its host. The host must reach `https://probectl.example.com:8443` and
`probectl.example.com:9443`. For your own tooling, mint a join token with
`exec control /usr/local/bin/app enroll-token -tenant <uuid>`.
[Agent enrollment](agent/enrollment.md) owns the
agent side, and [Deploying agents](deploying-agents.md) lists every producer.

On **Kubernetes** the chart ships the same listener off. Run `agent-ca init`
once through `kubectl exec` (interactively, so the root key reaches your
terminal and not a pod log; a Job or hook is refused unless you pass
`-key-out`), then `helm upgrade --set
control.agentListener.enabled=true` (plus a `NodePort` or `LoadBalancer`
service type for probe hosts outside the cluster). The chart exports the
public trust bundle itself on every start. See the
[Helm README](../deploy/helm/README.md#the-agent-listener-producers-attach-here).

To see data without any of this, use the evaluation stack:

- **Try the console on one computer (no Go toolchain, any OS):** two commands
  download the trial and start a console you can sign in to, with two test agents
  already measuring ([Getting started](getting-started.md#path-a-try-it-on-your-computer)).
- **See data through the API only:** the **evaluation stack** under it,
  [`deploy/compose/eval.yml`](../deploy/compose/eval.yml), brings up a control plane
  plus a sample producer so you can watch real data flow end to end:

  ```sh
  docker compose -f deploy/compose/eval.yml up --build -d
  # The viewer waits for control-plane readiness and sample topology data:
  docker compose -f deploy/compose/eval.yml --profile tools run --rm --no-deps viewer
  ```

  The `viewer` prints the `/v1/topology` service map built from the sample flows,
  proof the agent → bus → consumer → API loop works. It is **local-evaluation
  only** (no-auth, loopback-bound, plaintext bus); the full walkthrough, including
  attaching a real [canary](glossary.md#canary) and combining planes into one correlated [incident](glossary.md#incident), is in
  [`getting-started.md`](getting-started.md).
- **Attach producers to *this* stack:** [`deploying-agents.md`](deploying-agents.md)
  is the catalog of every producer (synthetic canary, eBPF, flow, device telemetry)
  and which channel each uses: gRPC with mTLS straight to the control plane, or the
  [message bus](glossary.md#message-bus).

## First-run checklist

1. **Authentication.** Outside evaluation, run with `authMode=session` and a real
   OIDC [IdP](glossary.md#idp) (the IdP is
   your identity provider: Okta, Entra ID, Keycloak, and others). A brand-new SSO user
   is provisioned with **no roles**, so an admin must
   grant access (see [`admin.md`](admin.md)). This is intentional: access is
   default-deny, not default-allow. On a fresh deployment there is no admin
   yet, so grant the first one from the control host (the same trust as
   `migrate`); the person does not need to have logged in first:

   ```sh
   # Compose (the control image is distroless; its entrypoint is the binary):
   docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml \
     exec control /usr/local/bin/app bootstrap-admin -email you@example.com
   # Helm:
   # select a control-plane pod by component: the chart's browser-agent and
   # analyzer pods share the release's name/instance labels
   kubectl -n probectl exec -c control \
     "$(kubectl -n probectl get pod -l app.kubernetes.io/component=control -o jsonpath='{.items[0].metadata.name}')" \
     -- /usr/local/bin/app bootstrap-admin -email you@example.com
   ```

   The grant is tenant-scoped (`-tenant`, default the built-in tenant),
   idempotent, and recorded in the audit trail as `rbac.bind`; `-role` accepts
   `admin`, `editor`, `viewer`, or a custom role slug
   ([`bootstrap_admin.go`](../cmd/probectl-control/bootstrap_admin.go)). From
   then on, roles come from SCIM group sync or from an admin.
   [Getting started](getting-started.md#step-1-grant-the-first-admin) shows the
   output.
2. **Envelope key.** Set `PROBECTL_ENVELOPE_KEY` to a real 32-byte base64 key
   (KEK) and keep it safe; secrets at rest are sealed with it. probectl encrypts
   the values *it* manages. Encrypting the bulk telemetry volumes (Postgres,
   ClickHouse, object store) at rest is the operator's job (dm-crypt/LUKS, ZFS, or
   encrypted cloud volumes).
3. **Session [HMAC](glossary.md#hmac) key.** Set `PROBECTL_SESSION_HMAC_KEY` to a real 32-byte hex
   key (`openssl rand -hex 32`) and keep it safe. probectl stores only HMACed
   session-token digests, so a database snapshot cannot verify token guesses
   without this app secret.
4. **Disclosure contact.** Set `PROBECTL_SECURITY_CONTACT` so
   `/.well-known/security.txt` advertises your security mailbox (RFC 9116).
5. **Database TLS.** Point `PROBECTL_DATABASE_URL` at a Postgres reachable over
   TLS with `sslmode=verify-full` and an `sslrootcert` trust anchor in
   production. This verifies the server's certificate and hostname;
   `sslmode=require` encrypts the connection without verifying the server.
   The Compose stack already uses `sslmode=verify-full`. The `multi-tenant` and
   `regulated` profiles refuse weaker modes at startup. The `single` profile
   accepts weaker modes, but reserve them for local development.
6. **Audit.** Confirm the audit trail is recording and intact:
   `GET /v1/audit` and `GET /v1/audit/verify` (admin / `audit.read`). The audit
   log is tamper-evident, so `verify` proves the chain hasn't been altered.

## When it fails

| You see | Cause | Fix |
| --- | --- | --- |
| `compose env preflight: POSTGRES_PASSWORD contains characters that are not URL-safe` | The password is spliced into a database URL. | Use `openssl rand -hex 24`. |
| `compose env preflight: PROBECTL_SESSION_HMAC_KEY must be exactly 64 hex characters (openssl rand -hex 32)` | A malformed session key. | Regenerate it with the command in the message. |
| `compose env preflight: PROBECTL_TLS_DIR=<dir> must be a directory containing tls.crt and tls.key` | The bring-your-own directory is missing a file. | Add the files (see [Bring your own certificate](#bring-your-own-ca-issued-certificate)). |
| Compose stops and prints the `POSTGRES_APP_PASSWORD must be set in .env` text | The runtime login has no password, and the env preflight does not check it. | Set it in `.env`. |
| The control plane exits at boot, and the error names the database login's superuser or policy-bypass rights | Such a login would bypass tenant isolation ([`posture.go`](../internal/tenancy/posture.go)). | Point it at the `probectl_runtime` login (Compose does this for you). |
| The control plane exits at boot with `PROBECTL_AUTH_MODE=dev` set | The release image has no dev-auth code. | Use `session`, or the evaluation stack. |
| `curl` reports an unknown certificate authority | The client does not trust the self-signed CA. | Pass `--cacert ./ca.crt`. |
| `docker pull` answers `401 Unauthorized` on a public core image | A package visibility or mirror problem. | See [What you need](#what-you-need). |
| Every login answers "tenant SSO provider is unavailable" after `up -d control` | The demo Dex lost its shared network namespace. | Run `make compose-prod-up` again. |
| `helm install` stops with one of the messages in the Helm table | A required value is missing. | Set the value named in the message. |
