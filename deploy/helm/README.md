# deploy/helm/

Helm charts for deploying probectl on Kubernetes / OpenShift. **Helm** is
Kubernetes' package manager: a **chart** is a parameterized bundle of
Kubernetes manifests, **values** are the parameters, and `helm install`
renders chart templates + your values into live cluster objects. In these
charts the security hardening is welded into the templates and the values
choose size and wiring — the way trim levels configure the same car without
touching its safety cage. Two charts ship here:

- [`probectl/`](probectl/) — the **control plane**: the TLS-serving API/UI
  Deployment (the controller that keeps N identical pods running), the HTTPS
  ingress (the public front door object), the migration init
  container (a container that must run to completion before the app starts),
  NetworkPolicy (a pod-level firewall object) / PDB (PodDisruptionBudget — a
  floor on how many replicas voluntary disruptions may take down) /
  HPA (HorizontalPodAutoscaler — scales replicas with load), and the sizing
  profiles below.
- [`probectl-agent/`](probectl-agent/) — the **eBPF host agent** DaemonSet
  (the controller that runs exactly one copy per node — right for a per-host
  capture agent; see [its section](#the-agent-chart-probectl-agent)).

The control-plane chart serves **HTTPS on every hop by default**. The control
process terminates TLS directly; the Service, probes, ingress backend, and
optional ServiceMonitor all target that HTTPS listener. The public ingress also
terminates TLS, emits HSTS, and force-redirects HTTP → HTTPS. Supply an
operator-managed Secret through `control.tls.existingSecret`; Helm refuses to
render without it. Browsers come in through a Gateway or through an Ingress. The
built-in Ingress supports only ingress-nginx:
`ingress.className` must be `nginx`, and blank or unsupported classes fail
rendering. This restriction keeps the controller and its security controls on
one contract—the ingress controller authenticates the backend certificate with
`ingress.backendTLS.trustSecret` (a same-namespace ingress-nginx proxy-ssl Secret
containing `tls.crt`, `tls.key`, and `ca.crt`) and
`ingress.backendTLS.serverName` (a DNS SAN on the control listener certificate);
Helm also refuses to render if either is missing. The backend hop is pinned to
TLS 1.3, the only version the control listener accepts (DPR-032). `probectl/values-strict.yaml`
keeps that transport posture and
additionally closes the default egress hole. The database migration runs as an
init container; the pod runs non-root with a read-only root filesystem.

On **OpenShift**, layer `probectl/values-openshift.yaml` on top of your other
values: the default chart pins explicit non-root uids (for vanilla restricted
PSS), which the `restricted-v2` SCC rejects, so this profile drops every numeric
uid/gid and lets the SCC assign them from the namespace range while keeping the
pods non-root and hardened. See [docs/hardening.md](../../docs/hardening.md)
(OpenShift restricted-v2 SCC).

ingress-nginx is no longer maintained: its project ended it in March 2026. On a new
cluster, use the Gateway API instead (next section).

For another ingress controller, set `ingress.enabled=false` and provide an
operator-owned Ingress that independently enforces HTTPS redirect plus complete
backend certificate chain and hostname verification. The chart does not guess
controller-specific annotations because a guessed control can silently do
nothing.

## Behind a Gateway (Gateway API)

The [Gateway API](https://gateway-api.sigs.k8s.io/) followed Ingress. Somebody runs a
Gateway for the whole cluster, with the certificate that browsers see. The chart adds
three things to it:

- a route for your hostname (`HTTPRoute`), with room for the 90 seconds that a question
  to the AI may take;
- a policy (`BackendTLSPolicy`) with which the Gateway checks the certificate of the
  control plane. The way from the Gateway to the pod is encrypted too, and a wrong
  server there gets no request;
- if the Gateway has a plain HTTP listener and you name it, a route that sends those
  requests on to HTTPS.

It needs the Gateway API 1.4 or later in the cluster, and a Gateway that knows
`BackendTLSPolicy` v1. Every change to probectl is tried behind Envoy Gateway 1.10 on
a real cluster ([`gateway_test.go`](../../test/e2e/gateway_test.go)).

```sh
kubectl -n probectl create configmap probectl-control-ca --from-file=ca.crt=./issuer-of-the-control-certificate.pem
```

```yaml
ingress:
  enabled: false
gateway:
  enabled: true
  name: public              # the Gateway, and its namespace
  namespace: gateways
  listener: https           # its listener for HTTPS
  httpListener: http        # its plain HTTP listener, if it has one
  host: probectl.example.com
  backendTLS:
    caConfigMap: probectl-control-ca
    serverName: probectl.example.com   # a name on the certificate in control.tls.existingSecret
control:
  trustedProxies: ["10.244.0.0/16"]    # the pods of the Gateway
networkPolicy:
  ingressFrom:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: envoy-gateway-system } }
```

The Gateway has to allow routes from the namespace of this release
(`allowedRoutes`). `kubectl -n probectl describe httproute` says whether it took the
route, and why not. More hostnames go into `gateway.additionalHosts`; the listener's
certificate has to name them.

## Additional HTTPS console hosts

Keep `ingress.host` and `ingress.tlsSecretName` for the primary hostname. For
each additional hostname, point DNS at the same ingress and supply a TLS
Secret for that hostname in the release namespace.

```yaml
ingress:
  additionalHosts:
    - host: portal.customer.example
      tlsSecretName: customer-portal-tls
```

Each hostname has its own ingress rule and certificate binding. All rules
retain the original `Host` header and use the same verified HTTPS backend.

## Install (single-tenant / sovereign)

Use separate PostgreSQL logins for schema migrations and normal runtime queries.
The runtime login must remain non-superuser and must not have `BYPASSRLS`; do not
grant it schema-writing privileges to make the migration init container pass.
Create a Secret containing the migration owner's verified-TLS DSN under the key
`PROBECTL_DATABASE_URL`, then set `database.migrationExistingSecret` to its name.
For example, prepare a private file named `migration-database-url` and run:

```sh
kubectl -n probectl create secret generic probectl-migrations \
  --from-file=PROBECTL_DATABASE_URL=./migration-database-url
```

The runtime login must be able to assume two roles that the migrations create:
`probectl_app` (assumed per transaction, so row-level security applies) and
`probectl_provider` (assumed, never inherited, for the provider plane, audit
and enrollment). On a fresh database those roles do not exist until the first
migration runs, and the control process refuses to boot without the grants. So
create them first, with the same attributes the migrations use; the migrations
then find them and leave them as they are. Run this interactively once as the
schema owner. The connection URL contains no password, so `psql` prompts for
the schema-owner password when needed; `\password` prompts separately for
the new runtime password and avoids putting it in shell argv, SQL or logs:
PostgreSQL documents the local encryption and prompt behavior in its
[psql reference](https://www.postgresql.org/docs/current/app-psql.html).

```sh
psql 'postgresql://schema_owner@db.example:5432/probectl?sslmode=verify-full&sslrootcert=./private/postgres-ca.pem' \
  -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE probectl_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE probectl_provider NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE probectl_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
\password probectl_runtime
GRANT probectl_app TO probectl_runtime;
GRANT probectl_provider TO probectl_runtime WITH INHERIT FALSE, SET TRUE;
SQL
```

Put the same new runtime password into the protected
`PROBECTL_DATABASE_URL` file used to create `probectl-runtime`; prepare the
schema-owner DSN separately for `probectl-migrations`. The two logins must
select the same database. The interactive command requires a terminal.

The compose deployment does the same in `deploy/compose/provision-app-login.sql`,
after its migrations. Use `probectl_runtime` in the runtime DSN.

Pre-create the namespace before this command. Only the `migrate` init container
receives that Secret reference; the control process and other init containers
retain the runtime DSN from `database.url` or `secrets.existingSecret`. Both DSNs
must select the same database. The migration container uses the configured trust
bundle and staged credential files. With an empty `database.migrationExistingSecret`,
the chart preserves its existing shared-DSN behavior. If migrations are managed
separately, run them before installation or upgrade and set `migrateOnBoot=false`.

Create a separate `probectl-runtime` Secret from protected files or a secret
manager controller. It must contain `PROBECTL_DATABASE_URL` (the restricted
runtime login with `sslmode=verify-full` and a trusted `sslrootcert` path),
`PROBECTL_ENVELOPE_KEY` (base64 of 32 random bytes),
`PROBECTL_SESSION_HMAC_KEY` (64 hex characters), and
`PROBECTL_OIDC_CLIENT_SECRET` when OIDC uses one. If test-set distribution is
enabled, also include `PROBECTL_TESTSYNC_SIGNING_KEY` (base64 of one shared
PKCS#8 PEM Ed25519 private key). Keep source files private (`0600`) and out of
the repo; generate keys into those files or have your secret manager populate
them. For file-backed setup, use paths rather than secret values in the command:

```sh
kubectl -n probectl create secret generic probectl-runtime \
  --from-file=PROBECTL_DATABASE_URL=./private/PROBECTL_DATABASE_URL \
  --from-file=PROBECTL_ENVELOPE_KEY=./private/PROBECTL_ENVELOPE_KEY \
  --from-file=PROBECTL_SESSION_HMAC_KEY=./private/PROBECTL_SESSION_HMAC_KEY \
  --from-file=PROBECTL_OIDC_CLIENT_SECRET=./private/PROBECTL_OIDC_CLIENT_SECRET \
  --from-file=PROBECTL_TESTSYNC_SIGNING_KEY=./private/PROBECTL_TESTSYNC_SIGNING_KEY
```

Omit the OIDC and test-set lines when those integrations are unused.
The Secret contents remain outside Helm release values. Grant Kubernetes
Secret read access only to the required runtime and migration identities.

Create an operator-owned `./private/probectl-egress.yaml` before installing.
Replace the example CIDRs with your actual database, bus, store, IdP and feed
proxy peers, and include only the ports those peers serve. The chart refuses
to render an empty list. DNS is added separately by the chart. For example:

```yaml
networkPolicy:
  egressTo:
    - to:
        - ipBlock: { cidr: 10.20.0.0/16 } # replace with store/bus peers
      ports:
        - { protocol: TCP, port: 5432 } # PostgreSQL
        - { protocol: TCP, port: 8443 } # ClickHouse HTTPS
        - { protocol: TCP, port: 9093 } # Kafka TLS
    - to:
        - ipBlock: { cidr: 203.0.113.0/24 } # replace with IdP/feed proxy
      ports:
        - { protocol: TCP, port: 443 }
```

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

Provide public/listener TLS material via cert-manager (add the issuer annotation
in `ingress.annotations`) or a pre-created Secret containing `tls.crt` and
`tls.key`. Separately, ingress-nginx's `proxy-ssl-secret` contract requires a
client certificate/key plus the backend trust chain. Create it in the release
namespace from reviewed PEM files:

```sh
kubectl -n probectl create secret generic probectl-backend-ca \
  --from-file=tls.crt=ingress-client.crt \
  --from-file=tls.key=ingress-client.key \
  --from-file=ca.crt=control-listener-ca.crt
```

That Secret is ingress-nginx's outbound TLS identity and trust input; it is not
the public ingress Secret or `control.tls.existingSecret`. The control
certificate must include `probectl.example.com` in its SANs. The example
deliberately reuses the public certificate for the pod listener while keeping
the ingress controller's outbound credentials and trust explicit.
Set `image.digest` to the signed `probectl-control` release digest (or the exact
digest of an approved mirror); the chart rejects ordinary tags.

When upgrading from a chart that used `image.tag`, remove that key from the
operator-owned values file and do not use `--reuse-values`: it would carry the
obsolete key into schema validation. Use `helm upgrade --reset-values`, reapply
the complete reviewed values/Secret references, and set the digest as shown
above. A release that still supplies `image.tag` fails closed even when it also
supplies a digest.

> A green `/readyz` is not "done" — **data on screen is**. A control plane with
> no agents shows empty dashboards. Continue with
> [`docs/getting-started.md`](../../docs/getting-started.md) (the zero →
> first-real-data path) and
> [`docs/deploying-agents.md`](../../docs/deploying-agents.md) (which agent or
> collector produces which data plane).

## Install (multi-tenant / provider, MSP)

Use the separate `probectl-migrations` Secret described above and pass
`--set database.migrationExistingSecret=probectl-migrations`. The provider runtime
Secret below carries only the restricted runtime database login.

Before installing, pre-create the shared PVCs, runtime and maintenance Secrets,
the private-CA ConfigMap, and the license Secret when licensed,
and have your SIEM endpoint ready — the multi-tenant profile refuses to render
without `PROBECTL_SIEM_ENABLED=true` and `PROBECTL_SIEM_ENDPOINT` (PRIVACY-001:
tenant audit rows are pruned only below the SIEM delivery watermark):

- `probectl-license`: a Secret holding the offline-signed MSP license file
  (`kubectl -n probectl create secret generic probectl-license
  --from-file=license.json=./license.json`), referenced below as
  `license.existingSecret`. The control plane verifies it locally — never
  phone-home — and Admin → Editions shows the result ([`docs/editions.md`](../../docs/editions.md)).

- `probectl-provider-objects-rwx`: a `ReadWriteMany` PVC backed by encrypted,
  shared storage whose WORM prefix is protected by S3 Object Lock, MinIO
  compliance mode, or an equivalent retention policy. A PVC/CSI mount provides
  the shared filesystem; the backing object store provides immutability. The
  mount must be **writable by uid/gid 65532** (the non-root runtime user):
  not every RWX driver applies the pod's `fsGroup`, and an NFS export or a
  pre-created directory that stays root-owned fails startup with
  `audit worm store: … mkdir …/audit-worm: permission denied`.
- `probectl-provider-audit-worm`: a PVC for the signed audit segments, backed by
  an Object-Lock / WORM volume separate from the tenant object store
  (`values-multitenant.yaml` sets `audit.worm.existingClaim` to this name and
  mounts it at `/var/lib/probectl/audit-worm`; the chart derives
  `PROBECTL_AUDIT_WORM_DIR` from that mount, so never pass it through
  `control.extraEnv`). Like the object store it must be writable by uid/gid
  65532.
- `probectl-provider-runtime`: an externally managed Secret containing
  `PROBECTL_ENVELOPE_KEY`, `PROBECTL_SESSION_HMAC_KEY`,
  `PROBECTL_DATABASE_URL`, `PROBECTL_OIDC_CLIENT_SECRET` when OIDC needs one,
  and `PROBECTL_WORM_SIGNING_KEY`. The last value is the base64-encoded PKCS#8
  PEM signing key. Every replica must receive the same value.
- `probectl-audit-maintenance`: a separate Secret containing only
  `PROBECTL_AUDIT_MAINTENANCE_PASSWORD`. The control Deployment never mounts
  this Secret. The worker receives the WORM signing key through one
  `secretKeyRef`, not the full runtime Secret.
- `probectl-private-ca`: a ConfigMap with `ca-bundle.crt` for the verified
  PostgreSQL connection and other private TLS peers. The maintenance URL in
  `values-multitenant.yaml` uses this exact mounted path.

Provision the separate `probectl_audit_maintenance` PostgreSQL LOGIN through
your database secret manager after migration 0303. Set
`NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`; grant it
`probectl_audit_pruner` with `INHERIT FALSE, SET TRUE` and no other role. Give
the API login no pruner membership. Set
`audit.maintenance.databaseURL` to a **passwordless** `verify-full` URL and
`audit.maintenance.passwordExistingSecret` to the dedicated Secret. The
reference `irPublicKeySubPath` mounts only `ir-keys` from the tenant-object
claim, read-only. Change the reference PostgreSQL host, CIDR and CA name for
your cluster. Readiness returns 503 until the worker completes a verified tick
and writes its heartbeat.

The names are the reference defaults below; override
`objectStore.existingClaim` and `secrets.existingSecret` when your operators
create different names.

The profile also **requires durable stores** — the control plane refuses to
start the multi-tenant profile on the in-memory bus/TSDB/event stores
("requires durable bus/store modes; volatile lightweight modes are not
allowed", DPR-029). Note which word does the work there: *volatile*. The
durable lightweight bus (`PROBECTL_BUS_MODE=nats`, one NATS server with
JetStream) is a supported production transport and passes this check; the
in-process `memory` bus is the one that does not (DPR-119). Have these ready and wire them through `control.extraEnv`
(URLs and modes), `secrets.existingSecret` (the SASL password) and
`control.credentialFiles` (the basic-auth files; see below). Every hop is TLS
and verified through `control.trustBundle`:

| Store | Keys |
|---|---|
| Kafka (SASL_SSL) | `PROBECTL_BUS_MODE=kafka`, `PROBECTL_BUS_BROKERS`, `PROBECTL_BUS_TLS_ENABLED=true`, `PROBECTL_BUS_TLS_CA_FILE=<trust bundle path>`, `PROBECTL_BUS_SASL_MECHANISM`, `PROBECTL_BUS_SASL_USER`, `PROBECTL_BUS_SASL_PASSWORD` (Secret) |
| NATS (JetStream) | `PROBECTL_BUS_MODE=nats`, `PROBECTL_BUS_BROKERS=tls://...`, `PROBECTL_BUS_TLS_ENABLED=true`, `PROBECTL_BUS_TLS_CA_FILE=<trust bundle path>`, `PROBECTL_BUS_SASL_MECHANISM=plain`, `PROBECTL_BUS_SASL_USER=probectl-control`, `PROBECTL_BUS_SASL_PASSWORD` (Secret). Give each direct collector a different `tenant-<namespace>` login restricted by the broker to its own lane. |
| Prometheus / VictoriaMetrics | `PROBECTL_TSDB_MODE=prometheus`, `PROBECTL_TSDB_URL=https://…`, `PROBECTL_TSDB_BASIC_AUTH_FILE=<staged credential>` |
| ClickHouse (HTTPS) | `PROBECTL_{PATHSTORE,FLOWSTORE,OTELSTORE,EBPFSTORE,ENDPOINTSTORE}_MODE=clickhouse`, the matching `…_URL=https://…`, `…_TENANT_SCOPING=true`, `…_READER_USER` (the profile file sets `probectl_reader`), `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE=<staged credential>`, `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE=<staged credential of probectl_reader>` (every tenant read runs as that SELECT-only login, the one the row policy binds; DPR-285) |
| Postgres | `PROBECTL_DATABASE_URL` with `sslmode=verify-full&sslrootcert=<trust bundle path>` in `secrets.existingSecret` |

For the eBPF agent chart in NATS mode, set `bus.namespace=t-<tenant-slug>`,
`bus.sasl.mechanism=plain`, and `bus.sasl.existingSecret` to a Secret whose
`username` is exactly `tenant-<namespace>`. Helm can check the Secret name but
cannot inspect its data during an offline render. The agent refuses startup if
the username is wrong or is `probectl-control`; verify the Secret before
rollout. The BGP analyzer uses its separate `bgpAnalyzer.busSecret` under the
same tenant principal rule.

```sh
helm install probectl deploy/helm/probectl \
  -f deploy/helm/probectl/values-multitenant.yaml \
  -f ./private/probectl-egress.yaml \
  --set ingress.host=probectl.msp.example.com \
  --set ingress.tlsSecretName=probectl-msp-tls \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=probectl.msp.example.com \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set control.tls.existingSecret=probectl-msp-tls \
  --set-string image.digest='sha256:<release-digest>' \
  --set database.migrationExistingSecret=probectl-migrations \
  --set secrets.existingSecret=probectl-provider-runtime \
  --set license.existingSecret=probectl-license \
  --set objectStore.existingClaim=probectl-provider-objects-rwx \
  --set oidc.issuer=... --set oidc.clientId=... \
  --set-string control.extraEnv.PROBECTL_SIEM_ENABLED=true \
  --set-string control.extraEnv.PROBECTL_SIEM_ENDPOINT=https://siem.example/ingest
```

`control.trustedProxies` names the ingress controller's pod CIDR (or the load
balancer addresses) so the tenant SSO and provider login limiters key on the
real client from `X-Forwarded-For` instead of the ingress pod: without it every
user shares one limiter key and five failed logins by anyone lock out the whole
deployment (DPR-039). Forwarded headers from any peer outside that set are
ignored, and ingress-nginx sets the header itself (it does not need
`use-forwarded-headers`).

Siloed or residency-pinned tenants need a credential for each ClickHouse data
plane: put one `{"username","password"}` file per plane in the
`control.credentialFiles` Secret (it is staged mode-0600 like the pooled
`ch-basic-auth.json`) and name them with
`control.extraEnv.PROBECTL_DATAPLANE_BASIC_AUTH_FILES=eu=/etc/probectl/credentials/ch-eu.json`
next to `PROBECTL_DATAPLANES=eu=https://ch-eu:8443`. A plane that shares the
pooled ClickHouse names the pooled file (DPR-044). With tenant scoping on (the
multi-tenant and strict profiles), a siloed or hybrid tenant's reads run as the
reader login on its plane too (DPR-323), so each plane off the pooled origin
also needs the reader's credential for that plane, named with
`control.extraEnv.PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES=eu=/etc/probectl/credentials/ch-eu-reader.json`
once a siloed or hybrid tenant lives on that plane; without it startup and
provisioning on that plane refuse, naming the entry (a plane with no tenant on
it needs nothing). On every ClickHouse
server that hosts per-tenant databases, give the control login
`GRANT SELECT ON *.* TO <control login> WITH GRANT OPTION` (it grants the
reader each per-tenant table after installing that table's row policy), and on
each residency plane create the same SQL reader user as on the default server.

Tenant isolation is enforced by the control plane (pooled RLS scoping) regardless
of deployment shape; the multi-tenant values only size the runtime and spread
replicas. Provider profiles also need audit-retention watermarks at install time:
tenant audit rows prune only below the SIEM cursor, and provider/break-glass rows
prune only below the signed WORM segment watermark.

The control plane creates its Kafka topics itself at startup (and a siloed
tenant's lanes when that tenant appears); give the bus user `CREATE` on
`probectl.*`, or pre-create the list in
[`docs/deploying-agents.md`](../../docs/deploying-agents.md#bus-topics) and set
`PROBECTL_BUS_CREATE_TOPICS=false` (DPR-047).

Each tenant also needs its IR public key in the shared keyring
(`PROBECTL_IR_PUBLIC_KEY_DIR/<tenant-uuid>.pem`) before an operator can request
break-glass into it; until then the request is refused with
`409 ir_key_unavailable`. Mint the pair offline and pipe the public half over
stdin — the image has no shell, so `kubectl cp` cannot place it:

```sh
probectl audit ir-keygen "$TENANT_ID" \
  --public-key-dir "$PWD/ir-public" --private-key-file "/operator/escrow/$TENANT_ID.pem"
kubectl -n probectl exec -i deploy/probectl -- /usr/local/bin/app ir-key-install "$TENANT_ID" \
  < "$PWD/ir-public/$TENANT_ID.pem"
```

The keyring lives on the RWX object-store claim, so one install serves every
replica; pass `-replace` only for a deliberate rotation and keep the previous
sealed private artifact so historical records stay revealable.

`database.url` remains a render-time TLS-posture declaration for the
multi-tenant profile; the actual credential is read from
`PROBECTL_DATABASE_URL` in `secrets.existingSecret`. Keep their endpoint and
`sslmode` consistent. Helm cannot inspect an already-created Secret, and the
control process independently fails closed if the runtime DSN violates the
production TLS policy.

The chart requires a dedicated durable `audit.worm.existingClaim` whenever
WORM export is on. It also rejects
`PROBECTL_WORM_SIGNING_KEY_FILE` whenever more than one replica can run: a file
generated independently by each pod would create competing signing identities.
For a one-replica sovereign install, a stable key file remains supported when
both the WORM directory and key file live on the persistent claim.

### Private CA for the identity provider, database, SIEM or CMDB

Most enterprise IdPs (Keycloak, ADFS, an internal Okta gateway), managed
Postgres endpoints reached with `sslmode=verify-full`, SIEM
collectors and CMDBs sit behind a private PKI. Give the control plane that
trust as a typed value (DPR-026): put the PEM bundle in a ConfigMap and name it.
The chart mounts it read-only into the migrate init container and the control
container and points `SSL_CERT_FILE` at it; Go keeps loading the image's system
roots from `/etc/ssl/certs`, so public endpoints stay verifiable. There is no
skip-verify anywhere.

```sh
kubectl -n probectl create configmap probectl-trust-bundle --from-file=ca-bundle.crt=./corp-ca.pem
helm upgrade --install probectl deploy/helm/probectl ... \
  --set control.trustBundle.existingConfigMap=probectl-trust-bundle
# then, e.g. in probectl-provider-runtime:
#   PROBECTL_DATABASE_URL=postgres://...?sslmode=verify-full&sslrootcert=/etc/probectl/trust/ca-bundle.crt
```

### Credential files (Prometheus / ClickHouse basic auth, broker client keys)

The control plane reads datastore credentials from **private, regular,
mode-0600 files** (`PROBECTL_TSDB_BASIC_AUTH_FILE`,
`PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE`, `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE`,
`PROBECTL_BUS_TLS_KEY_FILE`); it refuses
symlinks and group-readable modes, which is exactly what a Kubernetes Secret
volume looks like from inside a non-root pod. `control.credentialFiles` names a
Secret whose keys the chart stages into a memory-backed volume with
`probectl-control stage-credentials` (a shell-free init container, the image
has no `cp`) before `migrate` and `control` start; point the file settings at
`<mountPath>/<key>` (DPR-030):

```sh
kubectl -n probectl create secret generic probectl-store-credentials \
  --from-file=prom-basic-auth.json=./prom-basic-auth.json \
  --from-file=ch-basic-auth.json=./ch-basic-auth.json \
  --from-file=ch-reader-basic-auth.json=./ch-reader-basic-auth.json
helm upgrade --install probectl deploy/helm/probectl ... \
  --set control.credentialFiles.existingSecret=probectl-store-credentials \
  --set-string control.extraEnv.PROBECTL_TSDB_BASIC_AUTH_FILE=/etc/probectl/credentials/prom-basic-auth.json \
  --set-string control.extraEnv.PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE=/etc/probectl/credentials/ch-basic-auth.json \
  --set-string control.extraEnv.PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE=/etc/probectl/credentials/ch-reader-basic-auth.json
```

**Upgrading a tenant-scoped install (DPR-285).** Since DPR-285 every
tenant-scoped ClickHouse read runs as the reader login, so a ClickHouse lane
with `…_TENANT_SCOPING=true` (the `values-multitenant.yaml` and
`values-strict.yaml` default) needs `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE`.
An upgraded release without it renders, but the new pods fail config
validation at start and never become ready; under the default rolling update
the old pods keep serving until the credential is supplied.
Before upgrading: create the reader (`CREATE USER probectl_reader IDENTIFIED
WITH sha256_password BY '...' SETTINGS readonly = 2`, then `GRANT SELECT ON <control login's default
database>.* TO probectl_reader`, nothing more), add its
`{"username":"probectl_reader","password":"..."}` file to the
`control.credentialFiles` Secret, and set the variable as above. At boot the
control plane proves the login cannot write and that the row policy binds it.

`control.extraEnv` is only for settings without a typed chart value. The chart
rejects names it already owns—including listener TLS, authentication, HSTS,
at-rest encryption, database, OIDC, and chart-Secret keys—so a generic map
cannot create duplicate ConfigMap entries or move credentials into that map.
Configure those settings through their documented typed value or Secret. In
particular, inject the offline `PROBECTL_IR_UNLOCK_KEY` only through the
operator-managed `secrets.existingSecret`; the chart rejects attempts to place
that investigation key in `control.extraEnv` or a ConfigMap.

## OpenSLO definitions and other operator files

The SLO engine reads OpenSLO v1 YAML from a directory (`PROBECTL_SLO_DIR`,
[`docs/slo.md`](../../docs/slo.md)). Put the definitions in a ConfigMap and name
it in `control.slo.existingConfigMap`; the chart mounts it read-only at
`control.slo.mountPath` (`/etc/probectl/slo`) and sets the variable, which is
chart-owned and refused in `control.extraEnv` (DPR-064). Any other file the
control plane must read goes through `control.extraVolumes` /
`control.extraVolumeMounts`, the same typed passthrough the analyzer and
browser workloads offer.

## Optional public-feed BGP analyzer

`bgpAnalyzer.enabled=true` adds one listener-free workload containing the
Python analyzer and its tenant-bound Go Kafka bridge: a Deployment for the
`ris-live` stream, a one-shot Job per analyzer configuration for a finite `mrt` or
`replay` artifact (Kubernetes would otherwise restart a completed run and
re-publish the same events; the Job name digests the image, source, config and
bus settings, so an unrelated upgrade leaves a finished run alone — delete the
Job to re-run the same artifact; DPR-059). Create a Secret whose
`analyzer.json` key contains exactly one tenant's analyzer config, use an
immutable `probectl-bgp-analyzer` image digest, and set the existing Kafka TLS
variables under `bgpAnalyzer.extraEnv`. Put SASL credentials in the dedicated
`bgpAnalyzer.busSecret`, not in values.

Select `bgpAnalyzer.source` explicitly. The stock image runs MRT files and
recorded RIS replay; a custom live-RIS image must add the analyzer's documented
optional `websockets` package under the same hash-pinning policy.

The analyzer NetworkPolicy is fail-closed: enabling the component also requires
a non-empty `bgpAnalyzer.networkPolicy.egressTo` list covering the Kafka broker
and any explicitly configured RIS/RPKI destination. No Service is rendered,
and the pod receives no Kubernetes API token. See
[`docs/bgp.md`](../../docs/bgp.md) and
[`docs/configuration.md`](../../docs/configuration.md) for the config schema.

## The agent listener (producers attach here)

Every producer — `probectl-agent`, and the flow, device, eBPF and endpoint
collectors' control channel — reaches the control plane over **one transport:
gRPC with mTLS SVIDs** on the agent listener. The chart ships it **off**
(`control.agentListener.enabled=false`) because it needs the deployment's agent
CA, which is created once and prints its root key a single time. Turn it on in
two steps (DPR-046):

```sh
# 1. once per deployment, with the release already running:
kubectl -n probectl exec deploy/probectl -- /usr/local/bin/app agent-ca init   # prints the ROOT key ONCE; keep it offline
# 2. enable the listener; an init container exports the PUBLIC trust bundle
#    from the database on every start, so no Secret is needed:
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set control.agentListener.enabled=true \
  --set control.agentListener.service.type=LoadBalancer      # or NodePort / ClusterIP for in-cluster agents
```

The listener serves the control plane's own certificate (`control.tls`) on
`control.agentListener.port` (9443), gets a dedicated `<release>-agents`
Service so probe hosts in customer networks can reach it without widening the
API Service, and a NetworkPolicy rule for that port (`ingressFrom` narrows the
sources; the SVID handshake is the authentication). Prefer a bundle you
exported yourself? `kubectl exec deploy/probectl -- /usr/local/bin/app agent-ca
export - > agent-ca.crt`, put it in a Secret and name it in
`control.agentListener.ca.existingSecret`. Then mint join tokens (Admin &
Settings → Agents & collectors → Add a test agent, or `enroll-token -tenant
<uuid>`) and enroll agents against the API host with gRPC at the `-agents`
address ([`docs/deploying-agents.md`](../../docs/deploying-agents.md)).

**Agents also need the API port, and only for their identity.** Enrollment
(`POST /enroll/agent/join`) and identity **rotation** (`POST
/enroll/agent/rotate`) are HTTP endpoints on `service.port`, not on the mTLS
listener — rotation cannot live behind mTLS, because the certificate it exists
to replace is the one that is about to stop working. An SVID lasts hours, not
months; an agent that cannot reach this endpoint keeps running on the identity
it has, goes silent one lifetime later, and can then only return by enrolling
again with a fresh join token (DPR-174).

The chart opens this path for the product's own agent pods
(`app.kubernetes.io/name: probectl-agent`), but scoped to BOTH the namespace
where those agents run AND their pod label — combined in one NetworkPolicy peer
so both must match. The label alone is not a credential (any pod can self-apply
it), so a labelled pod in some other namespace is denied; `networkPolicy.agentNamespace`
sets where agents run and defaults to this release's own namespace (RTO-13):

```yaml
networkPolicy:
  # Namespace the product's own agents are installed into (empty => this
  # release's namespace). The agent pod-label selector is agentPodLabels.
  agentNamespace: probectl-agents
```

Agents you deploy another way get their own fully-scoped peer via
`networkPolicy.agentEnrollmentFrom` (combine a namespaceSelector with a
podSelector, not a bare label):

```yaml
networkPolicy:
  agentEnrollmentFrom:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: probectl-agents } }
      podSelector: { matchLabels: { app: my-flow-collector } }
```

Agents that run OUTSIDE the cluster reach the same endpoint through the
ingress, so they need nothing here.

## Optional rendered-browser synthetic agent

`browserAgent.enabled=true` adds a listener-free DaemonSet using the dedicated
`probectl-browser-agent` image. The image packages the tenant-bound Go agent and
Playwright child in one pod; no Service is rendered because their control
contract is stdin/stdout, while results still leave over the agent's mTLS gRPC
connection.

Enabling it fails closed unless all three deployment boundaries are explicit:

- `browserAgent.image.digest` pins the immutable release/mirror image;
- `browserAgent.configSecret` names a Secret containing `agent.yml`,
  `cert.pem`, `key.pem`, and `ca.pem`; the config selects
  `browser.driver: browser` and those certificate paths;
- `browserAgent.networkPolicy.egressTo` is non-empty and names the mTLS control
  plane plus the tenant-approved targets. DNS is the only automatically added
  egress rule.

The pod runs as UID/GID 1000 with no API token, a read-only root filesystem,
drop-ALL capabilities, RuntimeDefault seccomp, and memory-backed `/dev/shm` for
Chromium. Example values:

```yaml
browserAgent:
  enabled: true
  image:
    digest: sha256:<64-hex-release-digest>
  configSecret: tenant-a-browser-agent
  networkPolicy:
    enabled: true
    egressTo:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: probectl
            podSelector:
              matchLabels:
                app.kubernetes.io/name: probectl
        ports:
          - { protocol: TCP, port: 9443 }
```

See [`docs/browser-synthetic.md`](../../docs/browser-synthetic.md) for test
semantics and the Secret's agent YAML.

## The agent chart (`probectl-agent/`)

[`probectl-agent/`](probectl-agent/) deploys the eBPF host agent as a DaemonSet
with its privilege contract declared **in the artifact**, not implied:
capabilities (the kernel's itemized slices of root privilege) drop ALL and add
back exactly `CAP_BPF` + `CAP_PERFMON`
(`capabilityMode: legacy` swaps in `CAP_SYS_ADMIN` only after the explicit
`legacyKernelRingBufferAck` confirms the runtime probe saw BTF + BPF
ring-buffer support, not as a generic old-kernel escape hatch), a
seccomp profile (a kernel-enforced syscall filter on the process), a read-only
root filesystem, and the
`/sys/kernel/btf/vmlinux` host mount (the running kernel's type catalog, which
lets one compiled BPF object adapt to any kernel). It **fails closed**: the
chart refuses to
render without a `tenantID` (every captured flow must belong to a tenant), and
refuses plaintext Kafka unless you set the explicit dev-only
`bus.allowPlaintext=true`. Liveness/readiness use exec probes by default: the
agent writes small state files in `health.stateDir`, and Kubernetes runs
`probectl-ebpf-agent healthcheck` inside the container. That keeps the default
DaemonSet from opening a plaintext health port. The old HTTP probe listener
has been removed; `health.mode=http` and `health.allowPlaintextHTTP=true`
fail validation. Migrate to the state directory and exec probes.

The eBPF agent opens no `/metrics` listener by default. Set
`metrics.enabled=true` to make it scrapeable on the pod network. The
chart then requires `metrics.tls.existingSecret` (keys `tls.crt` and `tls.key`),
configures the agent's TLS 1.3 listener, opens the named `metrics` container
port, and adds `prometheus.io/{scrape,path,port,scheme}` pod annotations with
`scheme=https`. In other words, enabling fleet scraping cannot accidentally
turn a local HTTP endpoint into a cluster-wide plaintext endpoint.

For a private-CA serving certificate, enable `metrics.podMonitor.enabled`,
put the public CA in a separate ConfigMap named by
`metrics.podMonitor.caConfigMap.name/key`, and set
`metrics.podMonitor.serverName` to a DNS SAN in `tls.crt`. The optional
Prometheus Operator PodMonitor scrapes the named pod port over HTTPS and
verifies the CA and SAN. It suppresses legacy scrape annotations to avoid
duplicate targets. Prometheus Operator must be installed and allowed to read
the CA ConfigMap in the PodMonitor namespace; it needs no access to the
serving Secret or its `tls.key`. With PodMonitor
off, annotation discovery needs equivalent CA and server-name verification in
the operator's Prometheus configuration; never disable TLS verification.

The chart renders two Kyverno policies by default. The image-integrity
policy enforces digest + keyless signature admission, and
`probectl-agent-capability-posture` runs in background Audit mode so
legacy `SYS_ADMIN` or any extra capability creates policy reports. In other
words, the documented break-glass path stays available, but it cannot be
invisible.

```sh
AGENT_FLAGS=(
  --set tenantID=<tenant>
  --set agentID=<collector-id>
  --set bus.namespace=t-<tenant-slug>
  --set 'bus.brokers={kafka.internal.example:9093}'
  --set bus.tls.existingSecret=probectl-bus-tls
  --set bus.sasl.mechanism=scram-sha-512 --set bus.sasl.existingSecret=probectl-bus-sasl
  --set-string image.tag='0.7.2@sha256:<digest>'
)
# 1. the image-integrity policy first, until Kyverno reports it Ready (RTO-12)
helm template probectl-agent deploy/helm/probectl-agent -n probectl "${AGENT_FLAGS[@]}" \
  --show-only templates/image-integrity-policy.yaml \
  | kubectl apply --server-side --force-conflicts --field-manager=helm -f -
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true \
  imagevalidatingpolicy/probectl-agent-image-integrity --timeout=2m
# 2. the agent; the chart refuses this step until step 1's policy is live and Ready
helm install probectl-agent deploy/helm/probectl-agent -n probectl "${AGENT_FLAGS[@]}"
```

`agentID` is the collector identity the tenant registered for these nodes and
`bus.namespace` the lane the registration printed; the chart refuses to render
without the identity because the control plane rejects batches from an
unregistered one (TENANT-101, DPR-051). Bus client auth is read from a Secret
(`bus.sasl.*`, or `bus.tls.clientAuth=true` for broker mTLS).

Because this is a privileged node agent, the chart also renders the Kyverno
`ImageValidatingPolicy` (`policies.kyverno.io/v1`, Kyverno 1.17 or later; Kyverno
1.19 deprecates the `kyverno.io/v1` `ClusterPolicy` it replaces) that verifies
the eBPF-agent image digest and keyless cosign
signature from the `release.yml` tag workflow before Kubernetes admits a pod.
Kyverno must already be installed in the cluster; regulated installs fail closed
unless that rendered policy is enforcing or an equivalent admission control is
named. The policy's `matchImageReferences` are derived from `image.repository`, so a
mirrored registry is verified too, and the install is two steps (policy, then
agent) so the first pod is verified as well — what it enforces, why hooks are
not used, mirror/air-gap keys and GitOps ordering:
[`docs/ops/image-admission.md` → Image-integrity admission](../../docs/ops/image-admission.md#image-integrity-admission-kubernetes).
`scripts/kyverno_admission_smoke.sh` (CI job `kyverno-admission`) proves it on a
real kind + Kyverno cluster. Disabling the verifier requires both
`admission.imageIntegrity.enabled=false` and a non-empty
`admission.imageIntegrity.acceptedRisk` note so a tag-only/dev path leaves an
audit-visible footprint in values.

Details: [`docs/ebpf-agent.md`](../../docs/ebpf-agent.md) and the privilege
contract in [`deploy/agent/README.md`](../agent/README.md).

## Reference values

Pick a sizing profile and layer your overrides on top:

| Profile | File | Shape |
| ------- | ---- | ----- |
| single-tenant default | [`probectl/values.yaml`](probectl/values.yaml) | 1 replica |
| small | [`probectl/values-small.yaml`](probectl/values-small.yaml) | lab / pilot |
| medium | [`probectl/values-medium.yaml`](probectl/values-medium.yaml) | 3 replicas + PDB + spread |
| large | [`probectl/values-large.yaml`](probectl/values-large.yaml) | HPA 4–12 + PDB + operator-supplied NetworkPolicy egress list |
| provider (MSP) | [`probectl/values-multitenant.yaml`](probectl/values-multitenant.yaml) | 3 replicas + anti-affinity + PDB |
| multi-region | [`probectl/values-multiregion.yaml`](probectl/values-multiregion.yaml) | active-active HA, one release per region ([`docs/multi-region.md`](../../docs/multi-region.md)) |
| strict | [`probectl/values-strict.yaml`](probectl/values-strict.yaml) | regulated/air-gapped: operator-supplied egress allow-list required, monitored HTTPS listener, PrometheusRule self-alerts, backup CronJobs |

`values.schema.json` types every key (Helm validates it). The security defaults
(non-root pinned uid, read-only root FS, drop-ALL caps, NetworkPolicy/PDB/HPA,
`/readyz` drain probe, HTTPS listener, HSTS, no default credentials, immutable
control image — the chart refuses to render without a TLS Secret, image digest,
envelope key, and session-HMAC key) are
enforced by `make helm-gate`, which runs
[`scripts/check_helm_hardening.sh`](../../scripts/check_helm_hardening.sh):
hardening assertions against the rendered default / medium / large /
multitenant / strict profiles, `helm lint` across every values file, **and** the
agent chart's privilege contract + image-integrity admission policy + lint. The
default and strict render checks prove the HTTPS endpoints resolve to an actual
HTTPS Service target and container listener, with the control TLS Secret
mounted into the pod. CI's
`helm-gate` job runs the same gate plus kubeconform (a schema validator
proving the rendered YAML is well-formed Kubernetes) on the rendered
charts, so a hardening regression fails the build, not a customer install.

Opt-in extras, both off by default and enabled in the strict profile:
`backup.enabled=true` renders the encrypted Postgres + ClickHouse + filesystem
object-store/WORM backup CronJobs
([`docs/ops/backup-restore.md`](../../docs/ops/backup-restore.md)). The object
CronJob reads `backup.objectStore.sourceClaim` through a read-only mount and
streams it directly into `.tar.pbk`; the chart carries no object-store
credentials;
`metrics.serviceMonitor.enabled=true` renders a Prometheus-Operator
ServiceMonitor; `metrics.prometheusRule.enabled=true` renders the
PrometheusRule self-alert pack with runbook annotations. Every profile targets
the control process's named `https` listener. The strict profile additionally
supplies a reference Prometheus CA configuration. An enabled ServiceMonitor
requires `metrics.serviceMonitor.authorizationSecret.name/key`: create that
Secret with a random token in the ServiceMonitor namespace and permit the
Prometheus Operator to read it. The chart gives the same Secret key to the
control process and the scrape authorization header; no token goes in values.

**NetworkPolicy is ON by default** in every profile. API ingress is already
restricted to the named ingress-controller namespace, and that path uses TLS
to the pod listener too. Adjust
`networkPolicy.ingressFrom` to your ingress controller's labels. An empty
`networkPolicy.egressTo` now stops Helm rendering; supply an operator-owned
allow-list for your datastore, bus, IdP and feed peers. The large profile no
longer supplies a broad private-range/HTTPS-anywhere list. The regulated
profile supplies a private-range reference that must be narrowed to your
cluster; add exact IdP/feed proxy peers if used. Enforcement needs a
NetworkPolicy-capable CNI (the cluster's container-network plugin, e.g.
Calico or Cilium — without an enforcing one the object is accepted but inert);
the gate asserts the default ingress selector renders.
Terraform + GitOps wrap this same chart; see
[`docs/iac-gitops.md`](../../docs/iac-gitops.md). Full guide:
[`docs/install.md`](../../docs/install.md).
