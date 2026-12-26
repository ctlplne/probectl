# Configuration

> - **Kind:** Reference
> - **What it is:** Every setting the [control plane](glossary.md#control-plane) and the agents read at startup, with its environment variable, default, range and one-line meaning.
> - **Why it exists:** The control plane keeps no state of its own, so these values are the only place its behavior comes from. A reader needs one place to look up any value without reading code.
> - **Use it when:** You deploy or tune probectl, a startup error names a variable, or you review what a deployment can be told to do.
> - **Read before:** [Install across many sites](ops/install-front-door.md) — it gets a control plane running with the defaults below.
> - **Read after:** [Hardening](hardening.md) — it lists which values to change for production; [Deploying agents](deploying-agents.md) — it covers the agent side.

## How this page works

The control plane and every server-side feature read **environment variables**,
all prefixed `PROBECTL_`. An environment variable is a named string the
operating system hands a process when it starts. The agents read a **YAML file**
instead, and the same `PROBECTL_*` variables override single fields in it.

How to read the tables:

- A variable's **default** is what you get if you set nothing. The defaults give
  a fresh install a safe posture: it refuses to start without Transport Layer
  Security ([TLS](glossary.md#tls)) or the secrets it needs. The standing rules behind that posture
  are in the [threat model](security/threat-model.md).
- A default of **`(none)`** means the value is empty. The feature it controls
  usually stays off until you set it.
- **Where each value is read:** the control plane resolves its settings in
  `internal/config/config.go`. Its `Load` function checks every value, reports
  all the bad ones at once and exits non-zero, so you fix a bad configuration in
  one pass instead of one error at a time. Each agent has its own loader in
  `internal/agent`, `internal/ebpf`, `internal/flow`, `internal/device` or
  `internal/endpoint`.
- **This page is checked against the code.** A test fails if a variable the
  loaders read has no row here, or if a row names a variable they do not read.

## Conventions

- **Control plane (`probectl-control`):** environment variables with the
  `PROBECTL_` prefix, listed in the next section.
- **Agents:** a YAML file is the source of truth. The matching `PROBECTL_*`
  variables override single fields, which suits containers. Each agent's keys are
  in its own section below.
- **Agent YAML schema:** every agent file starts with a top-level `apiVersion`:
  `probectl.io/agent/v1`, `probectl.io/ebpf-agent/v1`,
  `probectl.io/flow-agent/v1`, `probectl.io/device-agent/v1` or
  `probectl.io/endpoint/v1`. `schema_version: 1` is accepted as a compatibility
  alias. An unknown YAML key stops startup, so a misspelled or retired safety
  setting is loud instead of silently ignored.
- **Secrets** are never hardcoded, logged, or placed in URLs or query strings.
  Sensitive values at rest are sealed with [envelope encryption](glossary.md#envelope-encryption):
  each value is encrypted with its own data key, and one master key (the
  *envelope key*) encrypts all the data keys. These fields accept a
  *secret reference* such as `vault:…` or `env:NAME` instead of the raw value:
  `PROBECTL_OIDC_CLIENT_SECRET`, `PROBECTL_CMDB_SECRET`, `PROBECTL_AI_MODEL_TOKEN`,
  `PROBECTL_SIEM_TOKEN`, `PROBECTL_SIEM_PROVIDER_TOKEN`, `PROBECTL_BUS_SASL_PASSWORD`,
  `PROBECTL_OUTAGE_RADAR_TOKEN`, `PROBECTL_OBJECTSTORE_S3_SECRET_KEY`,
  `PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN`, `PROBECTL_ALERT_SMTP_PASSWORD`, and
  the secrets of notify connectors, change webhooks and inbound notify
  endpoints. Other values, such as `PROBECTL_SESSION_HMAC_KEY` and the IR unlock
  key, are read as written. Recognised schemes are `env`, `vault`, `cyberark`,
  `aws`, `azure` and `gcp`; any other prefix is a literal value. See
  [Secrets integration](#secrets-integration).

## Control plane (`probectl-control`)

The control plane serves the application programming interface ([API](glossary.md#api)) and the web UI, accepts agent
connections, runs the alerting, [incident](glossary.md#incident) and correlation engines, and talks to
the datastores. It is **stateless**: all durable state lives in
[Postgres](glossary.md#postgres), [ClickHouse](glossary.md#clickhouse) and the
[TSDB](glossary.md#tsdb) (time-series database). Every behavioral choice therefore comes from these
variables, read once at boot. The table is the base set every deployment uses;
the feature sections that follow add more.

### Subcommands

`probectl-control [serve]` is the default. The others run once and exit:

| Subcommand | What it does | Home |
| ---------- | ------------ | ---- |
| `migrate` | applies database migrations | — |
| `version` | prints the build version and the number of license trust anchors | — |
| `ready` | asks the control plane beside it for `/readyz` and exits 0 when it is ready: the health check of its container, whose image has no shell. It trusts exactly the certificate in `PROBECTL_TLS_CERT_FILE` | [Install on one server](server-install.md) |
| `gen-cert [--if-missing] [dir]` | writes a self-signed `tls.crt`, `tls.key` and `ca.crt` for an HTTPS quickstart. `PROBECTL_CERT_HOSTS` (default `localhost,127.0.0.1`) sets the certificate's host names, and `PROBECTL_CERT_DAYS` (default 365, at most 3650) how long it is valid. Existing output entries are never overwritten. `--if-missing` keeps a complete existing bundle; a partial bundle is always refused. Use a new empty directory for deliberate rotation. Production brings its own CA-issued certificate | — |
| `gen-cert --renew [--every 12h] [--ca-key FILE] [dir]` | makes that bundle with an authority for ten years, which may sign for these hosts and nothing else, and a certificate for 397 days. It keeps the key of the authority in `--ca-key` (default: `ca.key` in the directory); give it a place that the server itself cannot read. In the last third of its life, or when `PROBECTL_CERT_HOSTS` changes, it issues a new certificate from the same authority, which the listeners take up without a restart. With `--every` it stays and looks that often. A certificate that somebody else issued has no `ca.key` beside it and is left alone | [Install on one server](server-install.md) |
| `metrics-snapshot` | has the [Prometheus](glossary.md#prometheus) behind `PROBECTL_TSDB_URL` copy itself while it runs, and prints the name of the copy, a folder under `snapshots/` in its data directory. It needs the admin API | [Install on one server](server-install.md#backup-and-restore) |
| `stage-binary <destination>` | internal, shell-free helper that the [Helm](glossary.md#helm) backup and restore Jobs run in a distroless init container | — |
| `agent-ca init\|renew\|export`, `enroll-token`, `revoke-agent` | agent transport and enrollment | [Agent enrollment](agent/enrollment.md) |
| `scim-token` | System for Cross-domain Identity Management ([SCIM](glossary.md#scim)) provisioning token | [SSO & RBAC](#sso--rbac) |
| `mcp-stdio`, `mcp-token` | Model Context Protocol ([MCP](glossary.md#mcp)) server | [MCP server](#mcp-server) |
| `preflight` | storage-encryption preflight | [Hardening](hardening.md) |
| `support-bundle` | offline, secret-stripped diagnostics bundle | [Supportability](supportability.md) |
| `backup-seal`, `backup-open` | sealed backups | [Tenant lifecycle](#tenant-lifecycle-export-retention-erasure-core) |
| `backup-rewrap`, `envelope-rewrap` | deployment envelope-key rotation | [Hardening](hardening.md) |
| `bgp-analyzer` | optional Python analyzer bridge | [BGP routing intelligence](#bgp-routing-intelligence) |
| `replay-deadletter` | re-ingests dead-lettered records | [Dead-letter replay](ops/dead-letter-replay.md) |
| `bootstrap-admin` | seeds the first explicit role grants for a [tenant](glossary.md#tenant) | [Admin](admin.md) |
| `stage-credentials` | internal, shell-free init-container helper that turns a projected Secret volume into private `0600` credential files | — |
| `ir-key-install <tenant-id>` | installs a tenant's incident-response public key into the [break-glass](glossary.md#break-glass) keyring from stdin | [Audit log](audit.md) |
| `backup-control-state`, `restore-control-state` | seal the control-state key material the store backups do not carry, and write it onto a fresh volume before boot | [Backup and restore](ops/backup-restore.md) |
| `public-mrt-fetch` | fetches one public [MRT](glossary.md#mrt) archive into the cache | [BGP prefix visibility](bgp-prefix-visibility.md) |
| `testsync public-key` | prints the test-bundle public key agents verify with | [Central test distribution](adr/central-test-distribution.md) |
| `revoke-enroll-token` | voids an unredeemed join token at once | [Agent enrollment](agent/enrollment.md) |
| `register-collector` | registers a bus-publishing collector ([eBPF](glossary.md#ebpf), flow, device) from a one-time token on standard input (`-token-stdin`) and prints its UUID identity; token arguments are refused | [Deploying agents](deploying-agents.md) |
| `sync-cloud-topology` | one-shot cloud topology sync for a tenant | [Cloud inventory](cloud-inventory.md) |

### Core settings

The listen address defaults to `:8080`. The database URL is required and has no
default credential: it is one `postgres://` or `postgresql://` connection string
that carries host, user, password, database and TLS mode. PostgreSQL
keyword/value strings are rejected, so a credential can never bypass the
redaction applied to config logs and support bundles. A production URL should
verify the server certificate with **`sslmode=verify-full`** and an `sslrootcert`
trust anchor; the `multi-tenant` and `regulated` deployment profiles require it.
HSTS ([HTTP](glossary.md#http) Strict Transport Security) is a response header that tells browsers to
reach this host only over [HTTPS](glossary.md#tls). It is on by default. The shipped [Helm](glossary.md#helm) and Compose
deployments set the TLS certificate and key pair below, so the process serves
HTTPS directly, including behind an ingress.

| Variable                          | Default                                                              | Description                                  |
| --------------------------------- | ------------------------------------------------------------------- | -------------------------------------------- |
| `PROBECTL_HOP_GEO_FILE`             | *(empty)*                                                           | Optional operator-supplied JSON table (`[{"cidr","lat","lon","city","country"}]`) locating path responders for the geographic path view (maximum 1 MiB). Longest prefix wins; private ranges are the operator's to map. Nothing is ever fetched from a geolocation service; a malformed or oversized file disables enrichment (fail closed) with a warning. |
| `PROBECTL_PATH_RDNS` | `false` | Look up the reverse [DNS](glossary.md#dns) name of each public path responder so the path view can show router hostnames. It makes outbound DNS queries to the deployment's own resolver, so it is opt-in. Private, shared-space and reserved addresses are never looked up. Names are cached for an hour (misses for 10 minutes), checked to be plausible DNS names, and attached when a path is served, never stored. Who holds each address ([ASN](glossary.md#asn), network name, prefix, exchange) comes from the open-data sources the `PROBECTL_FLOW_ENRICH_*` keys configure. |
| `PROBECTL_OWN_RDNS` | `false` | Show computers in the traffic by the names that your own name server gives them. The server asks its resolver for the reverse [DNS](glossary.md#dns) name of private addresses (RFC 1918 and unique local IPv6) and of no others. It is opt-in, because a resolver without a zone for them may pass the question on. Names are cached for an hour (misses for 10 minutes) and never stored. It is the name server of whoever runs this server, so only the first organization on it gets the names: the same private address is another computer to every other one. With the `multi-tenant` profile the server refuses to start with it. |
| `PROBECTL_NMS_IMPORT_APPROVED_CIDRS` | *(empty)* | Comma-separated deployment-approved CIDRs for opt-in LibreNMS HTTPS import. Empty disables live source configuration and outbound fetch. The pinned client checks every Domain Name System ([DNS](glossary.md#dns)) answer against these CIDRs immediately before dialing; the [tenant](glossary.md#tenant) request cannot widen them. |
| `PROBECTL_NMS_IMPORT_REF_PREFIX` | *(empty)* | Deployment-owned secret reference namespace ending in `/` with exactly one `{tenant}` token, for example `vault:probectl/nms/{tenant}/`. It must start with `vault:`, `cyberark:`, `aws:`, `azure:` or `gcp:`. Only references under the authenticated tenant's namespace are stored; `env:` and literal values are refused. Must be set together with approved CIDRs. |
| `PROBECTL_NMS_IMPORT_CA_FILE` | *(empty; system roots)* | Optional Privacy-Enhanced Mail (PEM) trust bundle for the approved LibreNMS HTTPS origin. An unreadable or certificate-less bundle refuses startup. Setting only this key also activates the import and then requires both the approved CIDRs and the ref prefix. TLS verification is never disabled. |
| `PROBECTL_NMS_IMPORT_TIMEOUT` | `10s` | Whole-request timeout for each opt-in source fetch, positive and at most 30 seconds. The authenticated `advance` route caps each endpoint at 10 seconds to leave time for tenant page/audit writes inside the listener deadline. This does not cap total inventory; capture streams bounded pages. |
| `PROBECTL_HTTP_ADDR`                | `:8080`                                                             | API listen address                           |
| `PROBECTL_HTTP_READ_TIMEOUT`        | `15s`                                                              | HTTP read timeout                            |
| `PROBECTL_HTTP_WRITE_TIMEOUT`       | `15s`                                                              | HTTP write timeout                           |
| `PROBECTL_HTTP_IDLE_TIMEOUT`        | `60s`                                                              | HTTP idle (keep-alive) timeout               |
| `PROBECTL_SHUTDOWN_TIMEOUT`         | `15s`                                                              | graceful-shutdown drain timeout              |
| `PROBECTL_DRAIN_GRACE`             | `5s`                                                               | drain window at shutdown: readiness answers `503` while the listener stays open, so probes and load balancers stop routing before connections are refused; capped at half `PROBECTL_SHUTDOWN_TIMEOUT`; `0` disables |
| `PROBECTL_VIEW_GROUP_SWEEP`        | `15m`                                                              | how often this instance deletes the per-replica view consumer groups left behind by control-plane processes that are gone (every restart and rolling upgrade abandons a set); shared durable groups are never touched; `0` disables |
| `PROBECTL_CLUSTER_PROBE_TIMEOUT`   | `5s`                                                               | bound on each multi-region role probe, so one unreachable endpoint cannot stall the refresh loop that drives the write fence |
| `PROBECTL_COMPLIANCE_REALERT`      | `24h`                                                              | how long a segmentation violation stays claimed before the (policy, rule) pair re-arms: inside the window every replica and replay collapses to one incident/security information and event management ([SIEM](glossary.md#siem)) export, the next window reports it again. ([re-alert window](compliance.md#the-re-alert-window)) |
| `PROBECTL_DATABASE_URL`             | *(required; no default)*                                             | PostgreSQL URL (`postgres://` or `postgresql://`; keyword/value DSNs are rejected). Direct binary startup fails closed when it is absent; Compose and Helm supply it explicitly. `multi-tenant`/`regulated` profiles require certificate **and hostname** verification on writer and read-replica URLs: `sslmode=verify-full` **with** `sslrootcert` set (a trust anchor). `verify-ca` checks the issuer but not the hostname; `require` encrypts but trusts any presented certificate. Both and all weaker modes are rejected. Each TLS query key may occur only once, and the `ssl=true` alias is refused because pgx can override an earlier mode. These profiles also reject query-string `host=` overrides so pgx cannot replace the TLS-checked authority. Explicit dev-only `sslmode=require`/`disable` remains accepted under the `single` profile |
| `PROBECTL_QUICKSTART_DATABASE_URL` | *(unset)* | `probectl-control quickstart` only: the existing PostgreSQL to bootstrap, as its owner login, when `-database-url` is not given. Quickstart creates the least-privilege `probectl_runtime` login and writes `control.env`; the server never serves as this owner ([Getting started](getting-started.md#the-native-quickstart-one-binary-and-an-existing-postgresql)) |
| `PROBECTL_MIGRATE_DATABASE_URL`     | *(empty = use `PROBECTL_DATABASE_URL`)*                              | A separate, privileged connection string used only to apply schema migrations (which `CREATE SCHEMA`/`ROLE`/`EXTENSION`). The serving control plane connects with the least-privilege runtime login in `PROBECTL_DATABASE_URL` (NOSUPERUSER, NOBYPASSRLS) and never serves a request through this one, so a superuser serve login cannot silently disable tenant [RLS](glossary.md#rls). With siloed isolation licensed it also runs the silo schemas' DDL (provisioning and the startup catch-up), which the serve login cannot; without it a siloed tenant is refused. Empty keeps the single-login behaviour (migrations use `PROBECTL_DATABASE_URL`) |
| `PROBECTL_KEY_DATABASE_URL` | (none) | Required when an Enterprise/[MSP](glossary.md#msp) license enables per-tenant keys/[BYOK](glossary.md#byok). Passwordless PostgreSQL writer URL for the distinct `probectl_key_online_login`, pointing at the same host/database as `PROBECTL_DATABASE_URL`, with `sslmode=verify-full` and `sslrootcert`. The normal runtime login has no raw `tenant_keys` grants and cannot assume `probectl_key_online`; startup refuses a missing or mismatched key connection. |
| `PROBECTL_KEY_DATABASE_PASSWORD` | (none) | Dedicated online key login password, injected separately from its URL. Do not reuse the request, migration, audit-maintenance or envelope-rewrap credentials. This secret is present only in the licensed request process, which must read and rotate tenant keys; protect that process and its secret mount accordingly. |
| `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB` | `false`                                                          | By default the control plane refuses to serve as a `SUPERUSER` or `BYPASSRLS` Postgres login, because such a login silently disables the storage-layer [tenant](glossary.md#tenant) isolation ([guardrail G7-1](guardrails.md)). Set `true` only to override that check. Dangerous; never set it in production |
| `PROBECTL_DATABASE_MAX_CONNS`       | `25`                                                               | max request pool connections (2–1000). One session is reserved by the singleton advisory-lock lease. Flow Explorer result snapshots and their coordinated retention/erasure require at least `4` total connections (the singleton plus three workers); smaller pools receive an explicit resource refusal. Snapshot instances sharing a pool share admission before acquiring leases. Per-tier sizing: small/single-node `25`; medium `50`; large/multi-tenant `100+`. Licensed per-tenant keys add a separate online pool of up to 4 connections per replica; size PostgreSQL for `replicas × (max_conns + 4)` with migration/admin headroom. |
| `PROBECTL_DATABASE_MIN_CONNS`       | `2`                                                                | min (warm) pool connections — keeps a couple of conns open so the first request after idle skips the connect+TLS cold start. Range 0–1000, and not above `PROBECTL_DATABASE_MAX_CONNS`. Production profiles may raise this |
| `PROBECTL_DATABASE_CONNECT_TIMEOUT` | `5s`                                                              | per-connection connect timeout. At start the control plane keeps trying for two minutes while the database takes no connections yet               |
| `PROBECTL_MIGRATE_ON_BOOT`          | `false`                                                            | apply migrations during `serve` startup      |
| `PROBECTL_LOG_LEVEL`                | `info`                                                             | `debug` \| `info` \| `warn` \| `error`       |
| `PROBECTL_LOG_FORMAT`               | `json`                                                             | `json` \| `text`                             |
| `PROBECTL_THEME_OVERRIDES`          | (none)                                                             | JSON object of deployment-wide design-token overrides, for example `{"--radius-panel":"10px"}`. Only shipped color tokens plus `--radius-control\|panel\|pill` and `--font-sans\|mono\|display` are accepted. A color value must be the bare hue-saturation-lightness (HSL) triplet the stylesheet consumes (`"28 85% 30%"`, optionally `"28 85% 30% / 0.12"`) — a hex or `rgb()` value is refused because the stylesheet reads the token as `hsl(var(--token) / <alpha>)`. Unsafe values, unknown token names, or any set that breaks Web Content Accessibility Guidelines (WCAG) contrast in either shipped theme fails startup. Sets the deployment defaults for all tenants. The fixed probectl attribution has its own styling |
| `PROBECTL_HSTS_ENABLED`             | `true`                                                             | send `Strict-Transport-Security`             |
| `PROBECTL_HSTS_MAX_AGE`             | `8760h`                                                            | HSTS `max-age`                               |
| `PROBECTL_TLS_CERT_FILE`            | (none)                                                            | PEM server certificate; the process serves HTTPS directly when set together with the key. A renewed file is taken up within half a minute, without a restart |
| `PROBECTL_TLS_KEY_FILE`             | (none)                                                            | PEM server private key (set together with the cert)        |
| `PROBECTL_TLS_INTERNAL_CERT_FILE`   | (none)                                                            | PEM certificate of a second name for the same listener, for the parts of the deployment that reach it as, for example, `control`. Whoever asks for a name of this certificate gets it, everybody else gets the first one |
| `PROBECTL_TLS_INTERNAL_KEY_FILE`    | (none)                                                            | PEM private key of that certificate (set together with it) |
| `PROBECTL_PUBLIC_TLS`               | `false`                                                          | tells the app its public origin is TLS so browser cookies are `Secure`. Shipped Helm and Compose paths also serve TLS on the application listener |
| `PROBECTL_ALLOW_PLAINTEXT_HTTP`     | `false`                                                          | explicit, loud compatibility opt-in for a **non-loopback** plaintext control listener. Shipped Helm and Compose paths leave it false; without TLS files, plaintext + a non-loopback bind refuses to start |
| `PROBECTL_SECURITY_CONTACT`         | (none)                                                          | your vulnerability-disclosure mailbox; published in the served `/.well-known/security.txt` (when unset, `Contact:` is the probectl `SECURITY.md` URL and a comment tells you to set this key) |
| `PROBECTL_ENVELOPE_KEY`             | (none)                                                            | base64-encoded 32-byte key-encryption key (KEK) for at-rest envelope encryption. The single root secret behind sealed credentials and backups — **back it up** |
| `PROBECTL_ENVELOPE_KEY_FILE`        | (none)                                                            | path to the KEK file — loaded only if regular, not a symlink, and owner-only on POSIX; or GENERATED+persisted (0600) on first boot if absent. An explicit `PROBECTL_ENVELOPE_KEY` wins over it. Shipped compose mounts it on the `controldata` volume. The resolved key id is pinned in a `<file>.id` sidecar beside it so a fresh-host restore reloads the SAME id instead of renumbering — back up the sidecar with the key, or let `backup-control-state` carry it |
| `PROBECTL_ENVELOPE_KEY_ID`          | `dev`                                                             | identifier recorded alongside each sealed value and backup container header. For a file-based KEK the `<PROBECTL_ENVELOPE_KEY_FILE>.id` sidecar is authoritative once written (it names the id that sealed the data); change the active id through `envelope-rewrap`, not by editing this in place |
| `PROBECTL_ENVELOPE_OPENER_KEYS`     | (none)                                                            | comma-separated `oldKeyID=base64KEK` opener keyring for envelope-key rotation overlap. New values use only `PROBECTL_ENVELOPE_KEY`; old `dv1` values and `.pbk` backups can still open by their stored key ID. Treat this like key material; remove a retired entry only after `probectl-control envelope-rewrap --verify-retired-key-id=<oldKeyID>` and backup rewrap/expiry prove it is no longer needed |
| `PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL` | (none) | Required for the one-shot commercial `envelope-rewrap` command when an envelope key is configured. Passwordless `postgres://probectl_envelope_maintenance@<host>/<db>?sslmode=verify-full&sslrootcert=<CA>` URL for a separate login with assume-only `probectl_key_rewrap` membership. Do not mount it in the request-serving process. The command refuses an absent or non-verified URL. |
| `PROBECTL_ENVELOPE_MAINTENANCE_PASSWORD` | (none) | Password for that one-shot login, supplied separately from the URL. It must differ from the app, migration, and audit-maintenance passwords. Never mount it in the request-serving process. |
| `PROBECTL_SESSION_HMAC_KEY`         | (none)                                                            | hex-encoded 32-byte session-token hash-based message authentication code ([HMAC](glossary.md#hmac)) key (`openssl rand -hex 32`). Browser/operator session tokens are random, but this server-side pepper means a DB snapshot cannot verify guesses without the app secret. Required whenever `PROBECTL_AUTH_MODE=session`, in every profile and with or without `PROBECTL_OIDC_*`; startup refuses a missing or wrong-length key (`internal/config/config.go`, `productionSessionCookiesEnabled`) |
| `PROBECTL_REQUIRE_AT_REST_ENCRYPTION` | `true`                                                         | records the desired at-rest posture. The serve path refuses to start without an envelope key by default; setting this `false` alone does **not** allow plaintext |
| `PROBECTL_ALLOW_KEYLESS_DEV`        | `false`                                                           | explicit local-dev-only escape hatch for no envelope key. When `true`, sensitive-value sealing falls back to plaintext passthrough; never set it in production/provider profiles |
| `PROBECTL_STORAGE_ENCRYPTION_ATTESTED` | `false`                                                       | operator attestation that the bulk-store volumes are encrypted *below* the host (e.g. encrypted cloud volumes the startup preflight can't see); logged, and downgrades the preflight warning |
| `PROBECTL_AGENT_GRPC_ADDR`          | (none)                                                            | agent [gRPC](glossary.md#grpc) listen address; enables the transport when set together with the agent [mTLS](glossary.md#mtls) files below |
| `PROBECTL_AGENT_PUBLIC_PORT`        | (the listener's own port)                                         | port on which agents reach that listener from outside, when something in front of it maps another one there. The console puts it into the commands that install agents |
| `PROBECTL_AGENT_TLS_CERT_FILE`      | (none)                                                            | agent-transport server certificate (PEM)                   |
| `PROBECTL_AGENT_TLS_KEY_FILE`       | (none)                                                            | agent-transport server private key (PEM)                   |
| `PROBECTL_AGENT_TLS_CA_FILE`        | (none)                                                            | certificate authority ([CA](glossary.md#ca)) bundle that signs agent client certificates (PEM)       |
| `PROBECTL_AGENT_MAX_RECEIVE_BYTES` | `16777216` | Positive, operator-raiseable [gRPC](glossary.md#grpc) message byte admission, range 1–2147483647. The default admits a complete 100000-probe Internet Control Message Protocol ([ICMP](glossary.md#icmp)) network-error population, including IPv6 responders. Increase together with public routing operation budgets for larger original Multi-threaded Routing Toolkit ([MRT](glossary.md#mrt)) records. Per-tenant evidence byte admission still applies. |
| `PROBECTL_BGP_VISIBILITY_CACHE_DIR` | empty | Absolute opt-in path to the shared [public MRT archive cache](bgp-prefix-visibility.md). The control plane opens local files. |
| `PROBECTL_BGP_VISIBILITY_COLLECTORS` | empty | Comma-separated list of one to three published [RouteViews](glossary.md#ris-and-routeviews) collectors. Setting either visibility key starts the supervisor, and without `PROBECTL_BGP_VISIBILITY_FETCH` it needs both. Collectors must be 1–3 unique entries; otherwise startup fails with `configure BGP visibility: …`. |
| `PROBECTL_BGP_VISIBILITY_FETCH` | `false` | `true` makes the control plane download the route tables it reads and remove old ones: about 1.5 GB a day for one collector while a prefix is watched. It then reads `route-views4` and stores under `PROBECTL_PUBLIC_DATA_DIR` unless the two keys above say otherwise. Needs a server that may use 1 GB of memory. See [public data sources](#public-data-sources). |
| `PROBECTL_BMP_SESSION_SIGNALS_ENABLED` | `true` | Enable observed session-loss and flap findings from [authorized BMP session history](bgp-session-history.md). |
| `PROBECTL_BMP_SESSION_FLAP_THRESHOLD` | `2` | Confirmed peer losses on the same continuous Border Gateway Protocol ([BGP](glossary.md#bgp)) Monitoring Protocol ([BMP](glossary.md#bmp)) source required for a flap finding. Range 2–100. |
| `PROBECTL_BMP_SESSION_FLAP_WINDOW_MINUTES` | `5` | Window for those confirmed losses. Range 1–1440 minutes. |
| `PROBECTL_PUBLIC_ROUTING_MEMORY_BYTES` | `2147483648` | Positive whole-operation memory admission for complete raw public peer tables/RIB records and raw/authenticated flow routing capture. Both capture writers share this policy. Refusal invalidates a known uncertain public source instead of truncating it. |
| `PROBECTL_PUBLIC_ROUTING_WORK_UNITS` | `2147483648` | Positive whole-operation work admission for public-source decoding and raw/authenticated flow routing capture. Raising it never changes source/tenant authority. |
| `PROBECTL_BGP_ROUTING_STATE_BYTES` | `68719476736` | Positive per-tenant retained routing-state admission shared by BMP and public writers. All writers account against the same allowance. |
| `PROBECTL_BGP_CAPTURE_STATE_BYTES` | `68719476736` | Separate positive per-tenant allowance for immutable routing capture facts, observation clocks and private first-ingestion intents. Both raw and authenticated writers use it; repeated facts remain content-shared. No state is preallocated. When it is full, flows are stored without route evidence ([Storing a flow never waits for its route](flow-routing-and-peering.md#storing-a-flow-never-waits-for-its-route)). |
| `PROBECTL_PUBLIC_ROUTING_MAX_AGE` | `12h` | Positive original-file age and private capture lease. Clamped by current collector/assignment expiry. Retries and reception do not renew the original file clock. These settings enable no downloads or listener by themselves. |
| `PROBECTL_BUS_MODE`                 | `memory`                                                         | result bus: `memory` (**volatile** lightweight — in-process, nothing survives a restart; development and tests only) \| `nats` (**durable** lightweight — one [NATS](glossary.md#nats) server with JetStream, its built-in persistence layer; records on disk, consumer positions survive a restart and a rolling upgrade; suited to small deployments; see [Data plane](ops/data-plane.md)) \| `kafka` (the default at scale) |
| `PROBECTL_BUS_BROKERS`              | (none)                                                           | comma-separated `host:port` [Kafka](glossary.md#kafka) brokers, or `nats://`/`tls://` server URLs for `nats`. Required for both networked modes |
| `PROBECTL_BUS_STREAM_MAX_AGE`       | `168h`                                                           | `nats` only: how long a record stays on the broker (JetStream stream `MaxAge`, the equivalent of Kafka's retention) |
| `PROBECTL_BUS_STREAM_REPLICAS`      | `1`                                                              | `nats` only: JetStream replica count. `1` is the single-broker lightweight shape; raise it on a NATS cluster. Range 1–5 |
| `PROBECTL_BUS_CONSUMER_IDLE`        | `168h`                                                           | `nats` only: a durable consumer nobody has used for this long is retired by the server — the server-side half of the abandoned-view-group sweep |
| `PROBECTL_BUS_MEMORY_BUFFER`        | `1024`                                                           | in-memory bus: per-subscriber channel depth (lightweight mode). Range 1–1048576 |
| `PROBECTL_BUS_MEMORY_OVERFLOW`      | `block`                                                          | in-memory bus overflow policy: `block` (default — back-pressure the publisher so an agent is not ACKed after a known in-process drop) \| `drop` (explicit isolation mode; drops are counted at `probectl_bus_memory_dropped` and `Publish` returns an error so upstream retries) |
| `PROBECTL_BUS_TLS_ENABLED`          | `false`     | TLS to the Kafka brokers or the NATS server. **Required in both `kafka` and `nats` modes** unless the explicit dev flag below is set |
| `PROBECTL_BUS_TLS_CA_FILE`          | (none)      | private CA bundle for the brokers |
| `PROBECTL_BUS_TLS_CERT_FILE`        | (none)      | client certificate (broker mTLS; with `_KEY_FILE`). A network bus requires this pair or usable broker user/password; TLS alone is refused |
| `PROBECTL_BUS_TLS_KEY_FILE`         | (none)      | client key (broker mTLS) |
| `PROBECTL_BUS_SASL_MECHANISM`       | (none)      | Simple Authentication and Security Layer (SASL) mechanism: `plain` \| `scram-sha-256` \| `scram-sha-512`. Kafka requires a mechanism when user/password are set; `nats` accepts only `plain` or empty with a complete user/password pair |
| `PROBECTL_BUS_SASL_USER`            | (none)      | SASL username |
| `PROBECTL_BUS_SASL_PASSWORD`        | (none)      | SASL password (secret references supported; never logged) |
| `PROBECTL_BUS_ALLOW_PLAINTEXT`      | `false`     | **local development only**: allow a plaintext, possibly anonymous broker in the single-profile dev stack. Multi-tenant and regulated profiles reject this flag |
| `PROBECTL_BUS_MAX_BUFFERED`         | `0` (= built-in bound `65536`) | bound on the async Kafka producer's in-flight records; a full buffer SHEDS new records (counted, never blocking ingest). `0`/unset keeps the built-in 65536-record bound — there is deliberately no unbounded mode. Range 0–10,000,000 |
| `PROBECTL_BUS_MAX_MESSAGE_BYTES`    | `1048576` (1 MiB) | the broker's configured max message size — the largest single record the bus will accept (0–1 GiB). The [OpenTelemetry](glossary.md#opentelemetry) Protocol ([OTLP](glossary.md#otlp)) receiver rejects a marshaled batch over this BEFORE publish with a retryable **503/UNAVAILABLE** so the client retries, instead of the async producer acking the push `200` and the broker dropping the oversized record afterwards (telemetry loss is never silent). The default matches Kafka's out-of-the-box `message.max.bytes`; raise it to match a broker tuned higher. `0` = unbounded (no pre-publish cap) |
| `PROBECTL_BUS_CREATE_TOPICS`        | `true`      | the control plane creates the bus topics it publishes and consumes — the shared lanes at startup and a siloed tenant's namespaced lanes when that tenant appears — instead of relying on broker auto-creation, which production brokers usually disable. `false` = you pre-create them (list in [`docs/deploying-agents.md`](deploying-agents.md#bus-topics)); startup then verifies and fails closed naming any missing topic |
| `PROBECTL_BUS_TOPIC_PARTITIONS`     | `3`         | partitions for a topic the plane creates (range 1–1024; existing topics are left as they are) |
| `PROBECTL_BUS_TOPIC_REPLICATION`    | `-1`        | replication factor for a topic the plane creates; `-1` = the broker's `default.replication.factor`. Range −1 to 32 |
| `PROBECTL_BUS_WORKERS`              | `4`         | per-subscription consume parallelism — each Kafka poll batch is fanned out across this many key-sharded workers (per-key ordering preserved). `0`/`1` = serial. Range 0–256 |
| `PROBECTL_INGEST_MAX_SERIES_PER_AGENT`  | `0` (= built-in admission `16384`) | active metric-series identities per agent, including device fleets. The default admits a complete 512-component/channel optical population of 5632 series alongside interface measurements. Raise for the intended fleet; new identities exceeding configured admission are counted and rejected while known series keep flowing. Idle identities release their charge after 1h. `0`/unset selects the finite default; it never disables admission. Range 0–10,000,000. Both result and device consumers use this setting and the tenant setting below. |
| `PROBECTL_INGEST_MAX_SERIES_PER_TENANT` | `0` (= built-in cap `50000`) | tenant-wide active-series wall, so one tenant's cardinality explosion never bleeds into others. `0`/unset keeps the built-in 50000 cap. Range 0–100,000,000 |
| `PROBECTL_INGEST_WRITE_WORKERS`     | `4`         | result-pipeline TSDB write-stage worker count (range 0–4096). This is separate from `PROBECTL_BUS_WORKERS`: bus workers decode/verify records, write workers perform durable store writes plus retry/dead-letter queue ([DLQ](glossary.md#dlq)) before offsets ACK |
| `PROBECTL_INGEST_WRITE_QUEUE`       | `0` (= workers × `16`) | bounded queue between decode/verify and TSDB writes. A full queue increments `probectl_pipeline_results_write_queue_saturated_total` and back-pressures the bus consumer instead of growing memory without bound. Range 0–10,000,000 |
| `PROBECTL_TSDB_MEMORY_RETENTION` | `0` (= built-in window `1h`) | lightweight-mode (in-memory) TSDB retention window, aged by ARRIVAL time (backfilled or clock-skewed sample timestamps are never swept early). `0`/unset keeps the built-in 1h window — the buffer never grows forever |
| `PROBECTL_TSDB_MEMORY_MAX_BYTES` | `0` (= built-in wall 256 MiB) | byte ceiling for the in-memory TSDB; oldest-first eviction once exceeded, with usage + eviction counters exposed. `0`/unset keeps the built-in 256 MiB wall. Range 0–2147483647 |
| `PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS` | `90` | age-retention clock for derived topology and endpoint identity labels (hop Internet Protocol ([IP](glossary.md#ip)) labels, device labels, SSIDs, gateway/session targets). The daily lifecycle sweeper prunes stale labels from tenant query surfaces and appends `lifecycle.retention_sweep` receipts; `0` disables this derived-cache time to live ([TTL](glossary.md#ttl)). Range 0–3650. A tenant's tighter `flow_retention_days` shortens this clock too |
| `PROBECTL_REPORT_RETENTION_DAYS` | `0` | days that generated dashboard reports stay in the tenant inbox. The daily lifecycle sweeper deletes older ones and appends `lifecycle.retention_sweep` receipts. `0` keeps them until someone deletes them. Range 0–3650. Details: [Dashboard reporting](dashboard-reporting.md) |
| `PROBECTL_AUDIT_WORM_DIR` | (none) | enables write-once audit export: the provider audit chain is exported as Ed25519-signed segments into this directory and chain-verified each cycle. Set it through the chart's `audit.worm.*` values, not by hand. Segments never live in the tenant artifact store, and the export never renders onto `emptyDir`. Details: [Audit log](audit.md) |
| `PROBECTL_AUDIT_SPOOL_DIR` | (none) | absolute directory that makes audit deferral durable. A sensitive read served while the writer is fenced during a failover seals its `access.read` event under the tenant's key, appends it with fsync and only then serves the read. A restarted control plane verifies the files it finds, replays the events not yet appended and then removes the files; a file that fails verification is kept as `.rejected`. Empty keeps the queue in memory, where a restart loses it. Needs the envelope key: the control plane refuses to start with this set and no key. The production compose file and the chart (`audit.spool.*`) set it. Details: [Multi-region](multi-region.md#audited-reads-during-a-failover) |
| `PROBECTL_AUDIT_WORM_INTERVAL` | `1h` | catch-up and chain-verify cadence. Each cycle exports up to eight 1,000-event pages, then probes for lag. Lag and success metrics: [Hardening](hardening.md#0b-audit-worm-export) |
| `PROBECTL_AUDIT_RETENTION` | `0` in `single`; `8760h` in `multi-tenant` / `regulated` | deployment maximum for local audit-log retention. `0` keeps provider history indefinitely in the single profile. A positive value requires a separate audit-maintenance login and worker with a fresh matching heartbeat; request-serving startup fails closed otherwise. It caps every tenant's `audit_retention_days`; `multi-tenant` / `regulated` also require [WORM](glossary.md#worm) and SIEM watermarks. Pruning and receipts: [Audit log](audit.md#retention-and-the-chain) |
| `PROBECTL_AUDIT_RETENTION_MIN` | `720h` (30 days) | floor for a tenant's `audit_retention_days`: the API rejects a tenant setting below this many days, so no tenant can shrink its audit evidence window beneath the deployment's minimum. `0` removes the floor |
| `PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL` | (none) | worker only: passwordless PostgreSQL URL for login `probectl_audit_maintenance` with exactly one `sslmode=verify-full` and `sslrootcert` query value; other query fields and fragments are refused. Never supply it to the API process. |
| `PROBECTL_AUDIT_MAINTENANCE_PASSWORD` | (none) | worker only: separate database password, injected by Compose or a dedicated Helm Secret. Keep it out of the control runtime Secret. |
| `PROBECTL_WORM_SIGNING_KEY_FILE` | (none) | single-replica path to the Ed25519 audit-export signing key (PKCS#8 PEM) — loaded, or GENERATED+persisted (0600) only when absent, so the key is **stable across restarts**. Existing empty, symlinked, or non-owner-only files fail closed; 0400 and 0600 are accepted. Keep it on a persistent key volume (`auditkeys` in durable Compose), separate from WORM segments. Helm rejects this setting when more than one replica can run. **Back it up like the envelope key** |
| `PROBECTL_WORM_SIGNING_KEY` | (none) | base64-encoded Ed25519 private-key PEM (KMS/secret-manager injection) — wins over `PROBECTL_WORM_SIGNING_KEY_FILE`. Enabling audit export with neither set **fails closed** (no silent ephemeral key). Multi-replica Helm installs require one shared value in `secrets.existingSecret` |
| `PROBECTL_IR_PUBLIC_KEY_DIR` | (none) | absolute path to the operator-owned directory of per-tenant incident-response (IR) wrapping public keys (`<tenant-uuid>.pem`, Rivest–Shamir–Adleman (RSA) 3072-bit). Break-glass attribution is sealed with them; a missing key returns `409 ir_key_unavailable`. Licensed provider-plane admission also requires `PROBECTL_AUDIT_WORM_DIR`. Install and rotate: [Audit log](audit.md#install-the-keys) |
| `PROBECTL_IR_PRIVATE_KEY_DIR` | (none) | investigation-only absolute path to an owner-only directory of envelope-encrypted RSA private-key artifacts (`<tenant-uuid>.<sha256-of-key-id>.pem.enc`, mode `0600`, directory not a symlink). Requires `PROBECTL_IR_PUBLIC_KEY_DIR` and both unlock settings below. Leave it unmounted in routine operation. Reveal and deletion: [Audit log](audit.md#reveal-an-attribution) |
| `PROBECTL_IR_UNLOCK_KEY_ID` | (none) | non-secret identity of the operator-owned key-encryption key (KEK) that encrypts the IR private-key artifacts. Required only with `PROBECTL_IR_PRIVATE_KEY_DIR` |
| `PROBECTL_IR_UNLOCK_KEY` | (none) | base64-encoded 32-byte KEK for the IR private-key artifacts, injected through your secret mechanism. Required only with `PROBECTL_IR_PRIVATE_KEY_DIR`; never bake it into an image, values file or repository. Omitted from logs and support bundles |
| `PROBECTL_OBJECTSTORE_MODE` | `filesystem` | `filesystem` local/dev backend or durable `s3` backend (Amazon S3 or an S3-compatible store such as MinIO). No backend is contacted unless its mode and required fields are explicitly configured. |
| `PROBECTL_OBJECTSTORE_DIR` | (none) | filesystem-mode tenant artifact directory. Tenant lifecycle export/erase inventories/deletes the same namespace. Use this as the local/single-node fallback. |
| `PROBECTL_OBJECTSTORE_S3_ENDPOINT` | (none) | S3/MinIO base endpoint for `s3` mode; remote endpoints must use verified HTTPS (loopback HTTP is test-only). |
| `PROBECTL_OBJECTSTORE_S3_BUCKET` | (none) | operator-owned artifact bucket. |
| `PROBECTL_OBJECTSTORE_S3_REGION` | `us-east-1` | Amazon Web Services Signature Version 4 (SigV4) region. |
| `PROBECTL_OBJECTSTORE_S3_ACCESS_KEY` | (none) | SigV4 access-key id; required with `s3` mode. |
| `PROBECTL_OBJECTSTORE_S3_SECRET_KEY` | (none) | SigV4 secret; required with `s3` mode and secret-reference capable. Never place it in a ConfigMap. |
| `PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN` | (none) | optional temporary-credential token; secret-reference capable. |
| `PROBECTL_OBJECTSTORE_S3_PREFIX` | `probectl` | traversal-free bucket prefix shared by control plane and artifact-writing agents. |
| `PROBECTL_TESTSYNC_SIGNING_KEY_FILE` | (none) | path to the Ed25519 test-bundle signing key (Public-Key Cryptography Standards #8, PKCS#8, PEM), loaded or generated at mode `0600` on first boot. When set, central test distribution is on and `GET /v1/tests/bundle` serves the bundle; when unset that route returns 503 and agents run only local tests. Every replica must load the same key. Agents verify bundles against one public key, so a key per replica would make them refuse the bundles of all but one replica: [Central test distribution](adr/central-test-distribution.md) |
| `PROBECTL_TESTSYNC_SIGNING_KEY` | (none) | the same key as a base64-encoded PKCS#8 PEM Ed25519 private key, for secret-manager or [Kubernetes](glossary.md#kubernetes) Secret injection. Use one value on every high availability ([HA](glossary.md#ha)) replica. Wins over `PROBECTL_TESTSYNC_SIGNING_KEY_FILE`; malformed refuses to start. Helm sets it from `secrets.testSyncSigningKey`. Omitted from support bundles and logs |
| `PROBECTL_EVIDENCE_SIGNING_KEY_FILE` | (none) | single-replica path to the stable Ed25519 incident-evidence signing key (PKCS#8 PEM). The file is generated once at mode 0600 and reused across restarts. If no evidence key resolves, `POST /v1/incidents/{id}/exports` fails closed with 503; it never mints an ephemeral per-export identity |
| `PROBECTL_EVIDENCE_SIGNING_KEY` | (none) | base64-encoded PKCS#8 PEM Ed25519 private key for shared secret-manager injection. Use the same value on every HA replica. The package embeds the public half and fingerprint for offline integrity verification; publish/pin that fingerprint out of band to establish operator identity. This secret is omitted from support bundles and logs |
| `PROBECTL_TSDB_MODE`                | `memory`                                                         | time-series writer: `memory` (in-process) \| `prometheus`  |
| `PROBECTL_TSDB_URL`                 | (none)                                                           | [Prometheus](glossary.md#prometheus)/VictoriaMetrics base URL for [remote-write](glossary.md#remote-write) (required for `prometheus`) |
| `PROBECTL_TSDB_BASIC_AUTH_FILE`     | (none)                                                           | optional owner-only (`0600`), regular non-symlink JSON credential file for the configured Prometheus URL namespace: `{"username":"...","password":"..."}`. The strict parser rejects unknown/duplicate/empty fields; the client never places the secret in URL userinfo, env values, arguments, or logs, refuses to forward it across an origin or configured path-prefix change, and requires HTTPS except for loopback development |
| `PROBECTL_REMOTE_WRITE_BATCH_ENABLED` | **`true` in `prometheus` mode** (else `false`)                | Coalesce concurrent results into one remote-write POST instead of one POST per result. Defaults ON for `prometheus` so the production ingest path is batched by default; set explicitly to override |
| `PROBECTL_REMOTE_WRITE_BATCH_SERIES`  | `500`                                                          | flush when this many series have accumulated. Range 1–100000 |
| `PROBECTL_REMOTE_WRITE_BATCH_WAIT`    | `50ms`                                                         | max time a batch waits before flushing |
| `PROBECTL_ALERT_EVAL_INTERVAL`      | `30s`                                                            | how often the alerting engine evaluates metric, trap and saved-query sources |
| `PROBECTL_ALERT_DEPENDENCY_PUBLICATION_TIMEOUT` | `5m` | Positive complete dependency-notification publication deadline, including current source/graph authority, original observed health and atomic incident/notification storage. Tune for the complete intended population. Shared memory/fairness admission and policy freshness still apply; expired source evidence or a failed batch rolls back the whole publication. This does not change the flow-query request timeout. |
| `PROBECTL_ALERT_SMTP_ADDR`          | (none)                                                           | Simple Mail Transfer Protocol (SMTP) endpoint (`host:port`) for the rule-level **email** channel. Unset keeps email off: rules with an email channel are skipped with a logged warning and the channel-test endpoint reports the failure |
| `PROBECTL_ALERT_SMTP_FROM`          | (none)                                                           | envelope sender address; required with `_ADDR`. Setting it without `_ADDR` refuses startup |
| `PROBECTL_ALERT_SMTP_TLS_MODE`      | `starttls`                                                       | `starttls` (the server MUST advertise STARTTLS, the command that upgrades a plain connection to TLS; a plaintext-only server is refused) \| `implicit` (SMTPS from the first byte, usually :465). There is no plaintext mode ([guardrail G7-12](guardrails.md)); certificates are always validated |
| `PROBECTL_ALERT_SMTP_USERNAME`      | (none)                                                           | SMTP AUTH username; set together with `_PASSWORD` (one without the other refuses startup), and `_ADDR` must be set. Authentication happens only after the session is TLS-secured |
| `PROBECTL_ALERT_SMTP_PASSWORD`      | (none)                                                           | SMTP AUTH password; a [secret reference](#secrets-integration) (`env:`, `vault:`, `cyberark:`, `aws:`, `azure:` or `gcp:`) is resolved at boot, and an unresolvable configured credential refuses to start. Any other prefix is a literal value. Never logged |
| `PROBECTL_ALERT_SMTP_CA_FILE`       | (none)                                                           | PEM trust bundle that anchors validation of the SMTP relay's certificate instead of the system roots — for an internal relay behind an enterprise CA (Helm: mount it with `control.trustBundle.existingConfigMap` and point this at the mounted path). Requires `_ADDR`; without it startup is refused. Validated at startup: an unreadable or certificate-less bundle refuses to start. Certificate validation is never disabled |
| `PROBECTL_ALERT_WEBHOOK_CA_FILE`    | (none)                                                           | PEM trust bundle that anchors validation of webhook receivers' certificates instead of the system roots, for receivers behind an enterprise CA. It replaces the system roots for webhook delivery, so include the public roots too if tenants also deliver to public receivers. The server-side request forgery (SSRF) guard refuses proxied hostname destinations whose proxy-side DNS cannot be verified ([alerting](alerting.md)). Validated at startup; certificate validation is never disabled |
| `PROBECTL_INCIDENT_WINDOW`          | `10m`                                                            | time window within which related signals correlate into one incident |
| `PROBECTL_INCIDENT_QUIET_AFTER`     | `24h`                                                            | how long nothing new may come before an incident ends by itself, when it holds something whose end nobody reports, such as a detection or a route change. An incident made of [alerts](glossary.md#alert) ends one `PROBECTL_INCIDENT_WINDOW` after the last of them stopped. At least `1h`; `0` leaves every incident open until a person or a ticket resolves it. See [How an incident ends](incident-evidence.md#how-an-incident-ends) |
| `PROBECTL_PROVISION_REAP_INTERVAL` | `15m`  | how often one elected replica sweeps stranded tenant-provisioning attempts. An attempt is a staging row created before the external silo legs run: it holds no routable tenant and no licensed band slot, and provisioning is now **compensating** (a failed leg drops the databases the earlier legs created), so a stranded row means the attempt was abandoned, not that data is orphaned |
| `PROBECTL_PROVISION_REAP_AFTER`    | `24h`  | how old an attempt's LAST try must be before the sweep abandons it. Abandoning tears the external silo down **first**, then removes the staging row |
| `PROBECTL_PROVISION_REAP_MAX`      | `25`   | how many attempts one sweep may abandon — the sweep is destructive, so it is bounded per run. Range 1–1000 |
| `PROBECTL_TOPOLOGY_WHATIF_MAX_AGENTS` | `2000`                                                         | how many agents one what-if simulation expands routes for. What-if runs a breadth-first search per agent plus two whole-graph reachability passes on a **synchronous** handler, so it is bounded: exceeding a bound returns an **honest partial result** (`partial: true` plus a note naming the bound), never an unbounded run. Range 1–1,000,000 |
| `PROBECTL_TOPOLOGY_WHATIF_MAX_VISITS` | `2000000`                                                      | total nodes one simulation may visit across every traversal — the bound that tracks real cost on a dense graph. Range 1000–1,000,000,000 |
| `PROBECTL_TOPOLOGY_WHATIF_TIMEOUT`    | `5s`                                                           | wall-clock bound on one simulation, applied on both `POST /v1/topology/whatif` and the export GET |
| `PROBECTL_AUTH_MODE`                | `session`                                                          | identity mode: `session` (real OpenID Connect (OIDC) single sign-on ([SSO](glossary.md#sso)) + session cookies) \| `dev` (LOCAL EVALUATION ONLY — exists only in `-tags devauth` builds; release binaries refuse it at boot) |
| `PROBECTL_DEV_AUTH_ACK`             | (none)                                                             | must be `i-understand` to start in dev auth mode (tagged builds only, loopback bind required) |
| `PROBECTL_SESSION_TTL`              | `12h`                                                            | server-side absolute session lifetime and the minimum authenticated-callback replay/detail-retention horizon. The daily tenant lifecycle leader deletes expired session identity detail and predecessor detail older than this horizon; the hash-only locator tombstone remains so cleanup cannot reopen a multiple-successor race |
| `PROBECTL_SESSION_IDLE_TIMEOUT`     | `30m`                                                            | default-on inactivity limit for tenant and provider sessions; `0` keeps the safe 30m default rather than disabling it |
| `PROBECTL_AUTH_RATE_MAX_FAILURES`   | `5`         | auth brute-force guard: failures per window before lockout. Range 1–1000 |
| `PROBECTL_AUTH_RATE_WINDOW`         | `1m`        | failure-counting window for the auth throttle |
| `PROBECTL_AUTH_RATE_LOCKOUT`        | `1m`        | base lockout; doubles per consecutive lockout, capped at 1h; lockouts are audited |
| `PROBECTL_TRUSTED_PROXIES`          | (none)      | comma-separated CIDRs or addresses of the proxies in front of the control plane (ingress controller, load balancer). When the Transmission Control Protocol ([TCP](glossary.md#tcp-and-udp)) peer is one of them, the tenant SSO and provider login limiters key on the nearest untrusted `X-Forwarded-For` hop (or `X-Real-IP`) instead of the peer; forwarded headers from any other peer stay ignored. Without it, every user behind an ingress shares the ingress pod's address, so five failed logins by anyone lock SSO for the whole deployment. The Helm chart therefore **refuses to render** when the bundled ingress is enabled (the default) and `control.trustedProxies` is empty — set it to the ingress controller's pod Classless Inter-Domain Routing ([CIDR](glossary.md#prefix)), or disable the bundled ingress if you front probectl yourself. Helm: `control.trustedProxies`. |
| `PROBECTL_OIDC_ISSUER`              | (none)                                                           | Deployment OIDC issuer URL; when set, it must be an absolute HTTPS URL without credentials or fragment or startup refuses it. Private and loopback hosts are allowed for the operator-owned [IdP](glossary.md#idp); SSO discovery runs at login |
| `PROBECTL_OIDC_CLIENT_ID`          | (none)                                                           | OIDC client ID registered with the identity provider ([IdP](glossary.md#idp))               |
| `PROBECTL_OIDC_CLIENT_SECRET`      | (none)                                                           | OIDC client secret (kept out of logs/URLs)            |
| `PROBECTL_OIDC_REDIRECT_URL`       | (none)                                                           | The control plane's `/auth/callback` URL registered with the IdP; when set, it must be an absolute HTTPS URL without credentials or fragment or startup refuses it |
| `PROBECTL_SAML_BASE_URL`           | (none)                                                           | The control plane's public HTTPS origin (for example `https://probectl.example.com`, no path) that every tenant's SAML service provider URLs are built on; a tenant on its own branded host uses that host. Left empty, a tenant's admin gives the address with the tenant's SAML settings. See [SAML 2.0 sign-in](auth/saml.md) |
| `PROBECTL_OIDC_CA_FILE`            | (none)                                                           | PEM trust bundle for the deployment IdP (`PROBECTL_OIDC_ISSUER`) behind a private CA — a self-hosted IdP on the operator's network. It replaces the system roots for that connection; certificate validation is never disabled, and a missing or certificate-less bundle refuses startup. Unset means the system trust store. Tenant-configured IdPs never use it |
| `PROBECTL_OIDC_CONNECT_ADDR`       | (none)                                                           | `host:port` at which this server itself reaches the deployment IdP, when browsers find it at another address, for example inside one Docker network or behind a firewall that does not lead back in. The certificate still has to name the host of `PROBECTL_OIDC_ISSUER` |

| `PROBECTL_REQUIRE_MFA`             | `false`                                                         | require multi-factor auth. The session's multi-factor authentication ([MFA](glossary.md#mfa)) state comes from the ID token's `amr`/`acr` claims. Supported `acr` class names are listed in [identity provider configuration](auth/self-hosted-idp.md). When `true`, every authenticated `/v1` request from a principal without a satisfied second factor gets 403, enforced at request time. Bearer, API and MCP tokens carry no second factor, so they are refused too. Off by default |
| `PROBECTL_METRICS_SCRAPE_TOKEN`    | (none)                                                         | Scrape credential for the control-plane `GET /metrics` exposition. The Prometheus text carries build provenance (`probectl_build_info{version,commit}`) and pipeline counters — a fingerprinting surface — so on the public API listener an anonymous scrape is refused `401`. Set this to a high-entropy secret; when Helm enables its ServiceMonitor, `metrics.serviceMonitor.authorizationSecret.name/key` reference one Secret used by both the control container and Prometheus Operator. A mismatched or absent credential gets `401`. Empty on a non-dev deployment means `/metrics` fails closed (no anonymous exposition). Kept out of logs and the support bundle. A local `dev`-auth build (loopback-only) serves `/metrics` without it |

When any deployment OIDC setting is present, issuer, client ID, client secret
and redirect URL are all required at startup. Leave all five settings unset
when only tenant-configured IdPs are used. The optional CA file alone also
counts as an incomplete deployment IdP configuration.

Invalid values fail fast: `probectl-control` reports **all** configuration problems
at once and exits non-zero. The database password is redacted from logs.

Tenant-owned tables are protected by Postgres Row-Level Security ([RLS](glossary.md#rls)): the
*database itself* filters every row by the requesting tenant, so even a buggy or
hostile SQL query cannot read another tenant's rows. The isolation does not
depend on application code getting a `WHERE` clause right. The
`PROBECTL_DATABASE_URL` role must be able to assume the least-privilege `probectl_app`
role (a superuser always can; otherwise run `GRANT probectl_app TO <login_role>`),
which `internal/tenancy` assumes per transaction so isolation holds regardless of
how the control plane authenticated. It must also be able to *assume* — never
inherit — `probectl_provider`, the role the [provider plane](glossary.md#provider-plane), the audit and WORM
streams, agent enrollment and tenant lifecycle run as:
`GRANT probectl_provider TO <login_role> WITH INHERIT FALSE, SET TRUE`. Boot
refuses a login that cannot assume it, or that inherits it (its provider-only
policies would then apply outside a provider transaction). See
[`architecture.md`](architecture.md).

### HTTP endpoints

| Method & path      | Purpose                                                  |
| ------------------ | -------------------------------------------------------- |
| `GET /healthz`     | Liveness — `200` while the process is serving            |
| `GET /readyz`      | Readiness — `200` when the database is reachable and, with positive audit retention, the maintenance worker has a fresh matching heartbeat; otherwise `503`. Also `503` while the process drains at shutdown. An anonymous probe gets `status` only; an **authenticated** caller additionally gets aggregate `audit_retention` + `alerting` posture, the multi-region `cluster` view, and any `volatile_stores` |
| `GET /version`     | Build and runtime metadata — full detail only for an authenticated caller; an anonymous caller gets the service name |
| `GET /metrics`     | Prometheus self-metrics (process/aggregate health; no tenant data). Gated by `PROBECTL_METRICS_SCRAPE_TOKEN` as a bearer on the public listener — an anonymous scrape gets `401` |
| `GET /openapi.json`| The OpenAPI 3.1 document                                 |

Every response carries an `X-Request-Id` (honoring an inbound one) and the
security headers `Strict-Transport-Security` (when enabled) and
`X-Content-Type-Options: nosniff`. The versioned resource routes under `/v1` are
documented in [Resource API & CLI](#resource-api--cli) below.

### Error envelope

All errors share one JSON shape and a stable domain-error → HTTP mapping:

```json
{ "error": { "code": "not_found", "message": "…", "request_id": "…" } }
```

`error.code` is the client branching contract: it is enumerated as `ErrorCode`
in `/openapi.json`. `message` is for humans and may be localized. `request_id`
is optional, but when present the CLI prints it next to the code so operators can
join a user-facing failure to server logs.

| Domain kind   | Code           | HTTP |
| ------------- | -------------- | ---- |
| BadRequest    | `bad_request`  | 400  |
| Unauthorized  | `unauthorized` | 401  |
| Forbidden     | `forbidden`    | 403  |
| NotFound      | `not_found`    | 404  |
| Conflict      | `conflict`     | 409  |
| Validation    | `validation`   | 422  |
| RateLimited   | `rate_limited` | 429  |
| TooLarge      | `too_large`    | 413  |
| Internal      | `internal`     | 500  |
| Unavailable   | `unavailable`  | 503  |
| UnsupportedMediaType | `unsupported_media_type` | 415 |

Specialized stable codes include `writer_unavailable`, `quota_exceeded`,
`tenant_suspended`, `tenant_offboarded`, `license_read_only`, `approvals_disabled`,
`blast_radius_exceeded`, `blast_radius_unknown`, `not_proposed`,
`private_target_denied`, `cross_origin_denied`, `flow_query_budget_exceeded`,
`flow_query_coverage_unavailable`, and `tenant_quarantined` (503: the tenant's
isolated data plane failed a startup proof and the control plane quarantined it,
see `PROBECTL_SILO_FAILURE_MODE`). The OpenAPI `ErrorCode` enum is the
authoritative list.

### Transport security

probectl never wants a plaintext channel exposed to the network. The shipped
deployment path uses app-terminated TLS:

- **App-terminated TLS** — set `PROBECTL_TLS_CERT_FILE` + `PROBECTL_TLS_KEY_FILE`, and
  the control plane serves **HTTPS only** (TLS 1.3 minimum; plaintext is
  refused).
- **Ingress compatibility mode** — a legacy/operator-owned deployment can leave
  them unset only with the explicit `PROBECTL_ALLOW_PLAINTEXT_HTTP=true`
  acknowledgment behind its TLS ingress. Shipped Helm and Compose do not use
  this mode because it leaves the ingress-to-process hop unencrypted.

All TLS and crypto policy lives in `internal/crypto`; a CI guard
(`scripts/check_crypto_imports.sh`) forbids crypto-primitive imports elsewhere so
a Federal Information Processing Standards ([FIPS](glossary.md#fips)) 140-3 validated module can be swapped in. At-rest secrets use the envelope
helper (a per-record data key wrapped by a key-encryption key behind a provider interface; the dev
`StaticKeyProvider` reads `PROBECTL_ENVELOPE_KEY`).

### Agent transport

Agents reach the control plane over [gRPC](glossary.md#grpc), a binary
remote-procedure-call protocol on HTTP/2 that carries Protobuf messages. The
transport runs only when `PROBECTL_AGENT_GRPC_ADDR` **and** all three
`PROBECTL_AGENT_TLS_*` files are set: the address, the server certificate, the
server key, and the [CA](glossary.md#ca) that signs client certificates. Setting the address without the
files stops startup with `PROBECTL_AGENT_GRPC_ADDR requires mTLS: also set
PROBECTL_AGENT_TLS_CERT_FILE, PROBECTL_AGENT_TLS_KEY_FILE, and
PROBECTL_AGENT_TLS_CA_FILE`.

The service is `probectl.agent.v1.AgentService`, and it accepts
[mutual TLS](glossary.md#mtls) only (`RequireAndVerifyClientCert`). In mutual TLS both
sides prove who they are with certificates, so the agent must present a client
certificate. The control plane reads the agent's tenant and id **out of that
certificate's identity**, a [SPIFFE](glossary.md#spiffe) URI of the form
`spiffe://probectl/tenant/<tenant>/agent/<agent>`, and never from the request
body. A misbehaving agent can therefore write only to its own tenant. Fill
`PROBECTL_AGENT_TLS_CA_FILE` with `probectl-control agent-ca export <file>`,
which writes the public agent-CA bundle (root and intermediate, no key). The
`.proto` files live under `proto/probectl/agent/v1/`; `make proto` regenerates
the Go code. Enrollment and certificates: [Agent enrollment](agent/enrollment.md).

**Version-skew policy.** At registration the control plane rejects agents outside
the supported version window, so a rolling upgrade never admits an incompatible
agent. See [`lifecycle.md`](lifecycle.md).

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `PROBECTL_AGENT_SKEW_WINDOW` | `1` | allowed minor-version skew on either side (N/N-1); the control plane at minor N accepts agents at N-1…N+1. Range 0–100; a value outside it refuses startup (`out of range [0,100]`). `0` is treated as `1`, so an exact minor match cannot be configured ([`version.go`](../internal/lifecycle/version.go), `Policy.window`) |
| `PROBECTL_AGENT_MIN_VERSION` | (none) | an explicit floor — agents older than this are rejected regardless of the window (force-retire a known-bad version) |

A rejected agent gets a gRPC `FailedPrecondition` whose message reads `agent version "<agent>" incompatible with control plane "<control>": <reason>` ([`service.go`](../internal/agenttransport/service.go)); a dev/unpinned
build (`0.0.0-dev`) on either side skips the check.

### One-shot public MRT import

`probectl-agent import-mrt` streams an explicitly supplied local regular [MRT](glossary.md#mrt),
gzip or bzip2 file through the existing evidence mTLS listener. It downloads
nothing. Enroll a dedicated evidence-purpose identity and assign its exact
`public_bgp` source reference to the intended context first; the server derives
tenant and collector from that issued certificate. A normal agent certificate
cannot write this evidence.

```sh
probectl-agent import-mrt --file ./bview.gz \
  --source ris/mrt_table_dump_v2/rrc00 --control-addr control.example:8444 \
  --identity-dir ./collector-evidence --server-name control.example
```

The identity directory contains `cert.pem`, `key.pem` and `server-ca.pem` from
enrollment. No tenant, context, router or interpreted path is supplied on this
command. Whole records retain their original bytes. Only clean file EOF can
publish; partial frames, decompression/checksum errors, replaced peer tables,
unsupported records and failed submissions trigger attempt retirement. An
unacknowledged retirement is reported as an error. Receiving an old file does
not renew its original timestamp or current source authority.

| Import option | Default | Meaning |
|---|---|---|
| `--record-bytes` | `4190208` | finite whole-record admission, including its 12-byte header; raise together with `PROBECTL_AGENT_MAX_RECEIVE_BYTES` and decoder admission for a larger intended record |
| `--memory-bytes` | `536870912` | per-record decoder memory admission, paired with the control-plane public routing policy |
| `--work-units` | `2147483648` | per-record decoder work admission |
| `--rpc-timeout` | `30s` | deadline for each submission and bounded cleanup RPC |
| `--retry-attempts` | `2` | finite attempts for an ambiguous unavailable/deadline response; nonce, sequence, clock and bytes stay identical |
| `--retry-delay` | `250ms` | pause before an ambiguous retry; authorization, source and rate refusals are not retried |

These are record/operation policies, not file-row or file-byte ceilings. The
control plane enforces finite tenant state, fairness and original-file age.
Import receipt counters cover all accepted original records and bytes; they do
not attest that the operator's input came from a live upstream collector.

### Agent self-metrics

Every shipped collector process serves [Prometheus](glossary.md#prometheus) text at
`GET /metrics`: `probectl-agent`, `probectl-flow-agent`,
`probectl-device-agent`, `probectl-ebpf-agent`, `probectl-endpoint` and
`probectl-bmp-listener`. The series (counts, errors, queue depth and publish
time) are process-wide and carry no tenant id, probe target, device address or
payload field. The series list is in [Supportability](supportability.md#agents).

Each process has its own default address after TLS opt-in, so the collectors can
share one host. Without TLS files, no metrics socket opens. Replace `<PREFIX>` with `PROBECTL_AGENT`, `PROBECTL_FLOW`,
`PROBECTL_DEVICE`, `PROBECTL_EBPF`, `PROBECTL_ENDPOINT` or `PROBECTL_BMP`:

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `<PREFIX>_METRICS_ADDR` | no listener; with both TLS files, `127.0.0.1:9464` through `127.0.0.1:9469` in the binary order above | metrics listen address. An explicit address without both TLS files fails startup, including loopback |
| `<PREFIX>_METRICS_TLS_CERT_FILE` | (none) | HTTPS server certificate. Set together with the key to enable a listener; probectl's TLS 1.3 listener policy is applied through `internal/crypto` |
| `<PREFIX>_METRICS_TLS_KEY_FILE` | (none) | HTTPS server private key. A one-sided certificate/key configuration fails startup |

An endpoint in either mode leaves its metrics listener off by default. To enable
HTTPS metrics, set `PROBECTL_ENDPOINT_METRICS_TLS_CERT_FILE` and
`PROBECTL_ENDPOINT_METRICS_TLS_KEY_FILE`. The OS assigns a loopback port unless
you set `PROBECTL_ENDPOINT_METRICS_ADDR` to a fixed scrape address. See [Endpoint deployment](endpoint-deploy.md).

**`probectl_agent_published_total` counts acceptance, not delivery.** An
asynchronous producer returns from `Publish` long before the broker answers, so
on an agent that publishes onto a bus the counter means "the transport took it".
Where the transport can report what it then failed to deliver, three more series
appear. Alert on them:

| Series | Meaning |
| ------ | ------- |
| `probectl_agent_bus_publish_failed_total` | records the transport accepted that never reached the broker, after its own retries |
| `probectl_agent_bus_publish_shed_total` | records dropped at a full in-flight buffer under broker-degraded backpressure |
| `probectl_agent_bus_no_subscriber_total` | records dropped because the **volatile in-process memory bus** had no subscriber at publish time. In a standalone collector that is every batch, because memory mode delivers only to a consumer in the same process |

All three describe records that `published_total` has **already counted**: a
climbing `published_total` beside a climbing `failed_total` or
`no_subscriber_total` is data loss, not throughput. A transport that cannot
report undelivered records exposes none of them. The [canary](glossary.md#canary) agent needs none: its
`published_total` is verified delivery. Series reference:
[Supportability](supportability.md#agents).

### probectl-agent

The canary agent, `probectl-agent`, runs the probes (ping, TCP, DNS, HTTP and
the others). Unlike the control plane, it reads a **YAML file**. Pass the path
with `-config` or `PROBECTL_AGENT_CONFIG`; the flag wins. A full example is
[`deploy/agent/probectl-agent.example.yml`](../deploy/agent/probectl-agent.example.yml).

The loader reads at most 1 MiB, and it refuses the file when:

- it holds a key the schema does not know;
- `control_plane.grpc_addr` is empty (`config: control_plane.grpc_addr is
  required`);
- `tls.cert_file`, `tls.key_file` or `tls.ca_file` is empty (the error ends
  "(mTLS)");
- a canary has no `type`;
- `security.allow_insecure_skip_verify` is set. That key survives only to give
  an old file a clear error: outbound certificate checks cannot be turned off.

([`config.go:32`, `:326-373`, `:589-597`](../internal/agent/config.go).)

The agent does **not** configure its own tenant or ID. Both come from its mTLS
client certificate (see [Agent transport](#agent-transport)), so editing the file
cannot point an agent at another tenant ([`config.go:184-186`](../internal/agent/config.go)).

#### Labels

`agent.labels` is a map of placement metadata that you declare, for example
`region` and `site`. Set both if you want the Targets coverage view to group
this agent. Labels travel only on the authenticated mTLS registration call and
never select a tenant. probectl never guesses a label from an IP address and
never calls a geolocation service. The control plane stores them in a `labels`
column of the agent's tenant-owned `agents` row, which forced [RLS](glossary.md#rls) already
protects ([`0063_agent_coverage_labels.sql:7-12`](../migrations/0063_agent_coverage_labels.sql)).

| Limit | Value |
| ----- | ----- |
| Labels per agent | 32 |
| Key | 1 to 63 bytes: letters, digits, `.`, `_`, `-` and `/`. Normalized to lower case; two keys that match after that are refused |
| Value | 1 to 128 bytes, after trimming |

([`labels.go:19-60`](../internal/agentlabel/labels.go).)

```yaml
agent:
  capabilities: ["icmp", "tcp", "dns", "http"]
  labels:
    region: eu-west
    site: dub-1
```

#### Optional site and ICMP evidence

The optional `evidence` block lets the agent attest its `site` label, its local
address list and its ICMP and configured-test outcomes to the control plane over
a second, evidence-only mTLS identity. The registry rules, the accepted claims
and the failure modes are in [Sender-bound evidence](entity-registry.md#sender-bound-evidence).
This page holds the keys and the checks the loader makes.

| YAML key | Environment variable | Rule |
| -------- | -------------------- | ---- |
| `evidence.control_addr` | `PROBECTL_AGENT_EVIDENCE_CONTROL_ADDR` | The control plane's existing agent gRPC listener |
| `evidence.cert_file`, `evidence.key_file` | `PROBECTL_AGENT_EVIDENCE_CERT_FILE`, `PROBECTL_AGENT_EVIDENCE_KEY_FILE` | The evidence-only `/entity/` certificate and its key |
| `evidence.ca_file` | `PROBECTL_AGENT_EVIDENCE_CA_FILE` | The CA that signed the control plane's server certificate |
| `evidence.server_name` | `PROBECTL_AGENT_EVIDENCE_SERVER_NAME` | Optional TLS name override |

Setting any evidence key turns the block on. The loader then requires all of
these, and refuses the file with a `config:` error when one is missing
([`config.go:217-235`, `:613-640`](../internal/agent/config.go),
[`identity.go:566-577`](../internal/agent/identity.go)):

- `control_addr`, `cert_file`, `key_file` and `ca_file` together;
- the three files in one dedicated directory, named `cert.pem`, `key.pem` and
  `server-ca.pem`, and that directory differs from the ordinary identity
  directory. Rotation swaps one directory's current version at a time, and it
  keeps the issuing CA bundle in a separate `ca.pem`;
- `agent.labels.site`, which must be usable as a site alias;
- `identity.server` set and `identity.auto_rotate` not `false`, so the
  certificate renews itself.

The evidence certificate must name the same tenant and agent as the ordinary
certificate ([`main.go:214-233`](../cmd/probectl-agent/main.go)). Missing or
unresolved evidence never stops tests, heartbeats or raw results
([`entity_site.go:115-118`](../internal/agent/entity_site.go)).

| Behavior | Value |
| -------- | ----- |
| Site attestation refresh | every 12 hours |
| Retry after a failed attempt | 1 minute |
| Local address list | read about once a minute; sent only on a change, a certificate rotation or the 12-hour refresh |
| Deadline on each evidence call, queue delivery included | 1 minute (a caller's earlier deadline or cancellation wins) |
| Memory for queued ICMP and outcome evidence | the same `buffer.max_records` and `buffer.max_bytes`; when `max_bytes` is negative (unbounded on disk), 256 MiB |

([`entity_site.go:67-69`, `:118-125`](../internal/agent/entity_site.go),
[`entity_client.go:44`](../internal/agent/entity_client.go),
[`probe_evidence.go:48-58`](../internal/agent/probe_evidence.go).)

A full evidence queue refuses the new item, logs `probe evidence refused;
ordinary collection continues` and counts an agent error. Probes and result
delivery keep running ([`probe_evidence.go:82-92`](../internal/agent/probe_evidence.go)).
The ICMP and outcome rules are in
[ICMP collector facts](entity-registry.md#icmp-collector-facts-preview) and
[configured-test outcomes](entity-registry.md#configured-test-outcomes-preview).

#### Temporary prospect collectors

The `probectl-agent`, `probectl-device-agent` and `probectl-flow-agent`
installations made for a prospect engagement accept the top-level YAML key
`prospect_collection_ends_at`. Set it to the engagement's exact end as an
timestamp in Request for Comments (RFC) 3339 format, a date and time with a time zone, for example `2027-05-01T17:00:00Z`.
The loader refuses any other form
([`prospect_collection.go:23-36`](../internal/configschema/prospect_collection.go)).
The local workload stops at that instant, even while the control plane is down,
and an installation started after the deadline exits before it collects. To
keep the collector after the prospect converts, redeploy it with the key
removed. The consent record is in
[Prospect engagement consent](provider-console.md#prospect-engagement-consent).

#### Environment overrides

A few environment variables override single YAML fields. They suit containers,
where mounting a whole file is awkward. A variable overrides the file only when
it is non-empty ([`config.go:419-456`](../internal/agent/config.go)).

| Variable | Overrides (YAML) | Meaning |
| -------- | ---------------- | ------- |
| `PROBECTL_AGENT_CONFIG` | — | path to the YAML config (the `-config` flag wins over it) |
| `PROBECTL_AGENT_GRPC_ADDR` | `control_plane.grpc_addr` | the control plane's agent-gRPC endpoint to dial |
| `PROBECTL_AGENT_TLS_CERT_FILE` | `tls.cert_file` | the agent's mTLS client certificate (PEM) |
| `PROBECTL_AGENT_TLS_KEY_FILE` | `tls.key_file` | the agent's mTLS client key (PEM) |
| `PROBECTL_AGENT_TLS_CA_FILE` | `tls.ca_file` | the CA that signed the control plane's server cert (PEM) |
| `PROBECTL_AGENT_EVIDENCE_CONTROL_ADDR` | `evidence.control_addr` | optional existing agent gRPC listener for sender-bound site evidence |
| `PROBECTL_AGENT_EVIDENCE_CERT_FILE` | `evidence.cert_file` | separate evidence-only `/entity/` SPIFFE Verifiable Identity Document ([SVID](glossary.md#spiffe)) certificate for this registered agent |
| `PROBECTL_AGENT_EVIDENCE_KEY_FILE` | `evidence.key_file` | local evidence-only private key, never sent to the control plane |
| `PROBECTL_AGENT_EVIDENCE_CA_FILE` | `evidence.ca_file` | trusted control-plane CA for the evidence mTLS connection |
| `PROBECTL_AGENT_EVIDENCE_SERVER_NAME` | `evidence.server_name` | optional TLS DNS name override for that connection |
| `PROBECTL_AGENT_BUFFER_DIR` | `buffer.dir` | on-disk store-and-forward directory; default `/var/lib/probectl-agent/buffer`, inside the packaged unit's state directory (see [Result buffer](#result-buffer)) |
| `PROBECTL_AGENT_OBJECTSTORE_MODE` | `artifact_store.mode` (`filesystem`) | `filesystem` (default) or `s3`. Any other value refuses startup (`artifact_store.mode must be filesystem or s3`). `s3` cannot be combined with a directory and needs an endpoint, bucket, access key and secret key |
| `PROBECTL_AGENT_OBJECTSTORE_DIR` | `artifact_store.dir` | optional filesystem-mode directory for browser artifacts |
| `PROBECTL_AGENT_OBJECTSTORE_S3_ENDPOINT` | `artifact_store.endpoint` | S3 or MinIO endpoint. It must be verified HTTPS; plain HTTP is accepted only for a loopback host |
| `PROBECTL_AGENT_OBJECTSTORE_S3_BUCKET` | `artifact_store.bucket` | artifact bucket; match the control-plane configuration |
| `PROBECTL_AGENT_OBJECTSTORE_S3_REGION` | `artifact_store.region` (`us-east-1`) | SigV4 (AWS request-signing) region |
| `PROBECTL_AGENT_OBJECTSTORE_S3_ACCESS_KEY` | `artifact_store.access_key` | SigV4 access-key id |
| `PROBECTL_AGENT_OBJECTSTORE_S3_SECRET_KEY` | `artifact_store.secret_key` | SigV4 secret; inject it through a runtime Secret and never commit it |
| `PROBECTL_AGENT_OBJECTSTORE_S3_SESSION_TOKEN` | `artifact_store.session_token` | optional temporary-credential token |
| `PROBECTL_AGENT_OBJECTSTORE_S3_PREFIX` | `artifact_store.prefix` (`probectl`) | bucket prefix; match the control-plane configuration so tenant export and erase find the agent's artifacts |
| `PROBECTL_AGENT_OBJECTSTORE_ISOLATION` | `artifact_store.isolation` (empty, which means `pooled`) | the isolation model your tenant was provisioned with: `pooled`, `hybrid` or `siloed`. A hybrid or siloed tenant's agent writes artifacts under `silo/<tenant-id>/`, the namespace the tenant's `GET /v1/isolation/status` names. The agent cannot learn the model from the control plane, because the control plane pushes no configuration. Any other value refuses startup |
| `PROBECTL_AGENT_BROWSER_DRIVER` | `browser.driver` (`http`) | `http` runs a non-rendering HTTP transaction; `browser` runs the rendered Playwright worker. Any other value refuses startup, and `browser` refuses startup unless its worker is usable |
| — | `browser.api.max_bytes` (`31457280`, 30 MiB) | cumulative request, response and capture size admitted for one HTTP API transaction; negative is refused |
| — | `browser.api.ca_file` | PEM trust bundle for private HTTPS APIs. Hostname verification stays on |
| — | `browser.api.secrets` | agent-local bindings of `tenant_id`, `origin`, `alias` and an existing secret `ref`. See [API transactions](browser-synthetic.md#api-transaction-preview) |
| — | `browser.worker.step_timeout` (`15s`) | time one browser step may take; must be positive in `browser` mode |
| `PROBECTL_AGENT_BROWSER_WORKER_COMMAND` | `browser.worker.command` (`node` in local-worker mode) | executable that runs an in-process worker; a present empty environment value clears the file setting for socket mode |
| `PROBECTL_AGENT_BROWSER_WORKER_PATH` | `browser.worker.path` | worker program passed to the command, required only in local-worker mode; a present empty environment value clears the file setting for socket mode |
| `PROBECTL_AGENT_BROWSER_WORKER_SOCKET` | `browser.worker.socket` | UNIX socket of a browser worker in a separate sidecar container. Socket mode needs no local worker command or path and refuses a combination. The shipped Helm chart sets the socket and explicitly clears command and path; its `extraEnv` cannot override those mode controls. Config loading is tested; a live Kubernetes pod startup remains unverified. |
| `PROBECTL_AGENT_IDENTITY_SERVER` | `identity.server` | control-plane HTTPS base URL that turns on automatic certificate rotation: the agent rotates its mTLS identity at about two thirds of its lifetime through `/enroll/agent/rotate`. See [Agent enrollment](agent/enrollment.md) |
| `PROBECTL_AGENT_HOSTNAME` | `agent.hostname` (this host's name) | what the console calls the agent |
| `PROBECTL_AGENT_ROUTES_LISTEN` | `routes.listen` | where the BGP router on this same computer tells its routes, such as `127.0.0.1:1790`. Empty, the default, takes none. Only a loopback address is allowed: what a router says over [BMP](glossary.md#bmp) is not encrypted. See [Your own BGP routers](bgp-own-routers.md) |
| `PROBECTL_AGENT_STATE_DIR` | — (`/var/lib/probectl-agent`) | only without a configuration file: where the agent keeps its identity and its buffer |
| `PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS` | — (`false`) | only without a configuration file: `true` sets `test_sync.allow_private_targets` and `a2a.allow_private_targets`, for an operator who runs both ends |
| `PROBECTL_AGENT_JOIN_TOKEN` | — | a one-time join token for **first-boot enrollment**: with no identity yet, the agent redeems it, writes its identity and then runs. A present identity is never overwritten. See [Agent enrollment](agent/enrollment.md) |
| `PROBECTL_AGENT_ENROLL_TOKEN_FILE` | `enroll.token_file` | a file that holds the join token (a mounted secret, read once, at most 64 KiB). A larger file is refused without exposing token bytes, and `PROBECTL_AGENT_JOIN_TOKEN` takes precedence |
| `PROBECTL_AGENT_ENROLL_SERVER` | `enroll.server` | enrollment target for first-boot enrollment; defaults to `identity.server` |
| `PROBECTL_AGENT_ENROLL_CA_PIN` | `enroll.ca_pin` | optional hex [SHA-256](glossary.md#sha-256) pin of the server certificate for first contact; without it `tls.ca_file` verifies the server |
| `PROBECTL_AGENT_ENROLL_EXPECTED_TENANT` | `enroll.expected_tenant` | optional tenant UUID: a join token of another tenant is refused before it is spent |
| — | `enroll.allow_plaintext_loopback` | development and test escape hatch for `http://localhost` enrollment. Default `false`; plaintext to any other host is always refused |
| `PROBECTL_AGENT_CANARY_CA_DIR` | `tls.canary_ca_dir` | the one directory that a probe's `ca_file` parameter may reference (an allowlist of trust anchors for HTTP and DNS-over-TLS probes). Empty means the `ca_file` parameter is refused |
| `PROBECTL_AGENT_LOG_LEVEL` | — | `debug`, `info` (default), `warn` or `error` |
| `PROBECTL_AGENT_LOG_FORMAT` | — | `json` (default) or `text` |

([`config.go:26-34`, `:270-289`, `:457-511`, `:722-653`](../internal/agent/config.go),
[`main.go:90-103`](../cmd/probectl-agent/main.go),
[`s3.go:63-64`](../internal/objectstore/s3.go),
[`api_transaction_run.go:19`](../internal/browser/api_transaction_run.go).)

These YAML keys have no environment variable:

| YAML key | Default | Meaning |
| -------- | ------- | ------- |
| `agent.hostname` | the host's name | name the agent reports |
| `agent.capabilities` | (none) | probe types the agent advertises at registration. Unless `test_sync.enabled` is `false`, the agent adds the instant-test capability itself |
| `agent.heartbeat_interval` | `30s` | heartbeat cadence |
| `tls.server_name` | (none) | overrides the name checked against the control plane's server certificate |
| `identity.auto_rotate` | `true` when `identity.server` is set | `false` enrolls only and never rotates |

([`config.go:193-199`, `:466-475`](../internal/agent/config.go),
[`agent.go:218-225`](../internal/agent/agent.go),
[`client.go:34-42`](../internal/agent/client.go).)

#### Result buffer

While the control plane is unreachable, the agent keeps measuring and writes
results to a buffer on disk. When the control plane returns, the agent drains
the buffer. Delivery is at least once. A control-plane outage never blocks
measurement: the agent queues and catches up.

| YAML key | Default | Meaning |
| -------- | ------- | ------- |
| `buffer.dir` | `/var/lib/probectl-agent/buffer` | where results queue. The default sits under the packaged unit's state directory, the one path that unit may write ([`probectl-agent.service`](../deploy/packaging/systemd/probectl-agent.service)) |
| `buffer.max_records` | `10000` | most records held |
| `buffer.max_bytes` | `0`, which uses 256 MiB | most on-disk bytes held; a negative value removes the byte bound and keeps only the record cap |
| `buffer.drain_max_records` | `500` | most records sent in one drain chunk |
| `buffer.drain_max_bytes` | `8388608` (8 MiB) | most bytes sent in one drain chunk |
| `buffer.drain_pace` | `150ms` | pause between drain chunks |

The three `drain_*` keys refuse a negative value. A `0` selects the default.
Each stored frame costs 4 header bytes plus its payload, so a buffer full to the
record cap holds about `max_records × (4 + average payload bytes)`.

When either cap would be exceeded, `Enqueue` refuses the new result: the buffer
keeps the old results, drops the newest and counts it as `dropped`. The agent
logs a warning when the buffer passes 90% of either cap. After an outage the
agent does not push a full 10,000-record, 256 MiB queue through one stream. It
takes a first-in, first-out (FIFO) prefix of one chunk, sends it, removes only
what the control plane accepted, and waits a jittered pause before the next chunk. A fleet therefore does not
hit the control plane in lockstep. The agent also logs the backlog size and the
age of the oldest result, at debug level only; the default log level is `info`,
so set `PROBECTL_AGENT_LOG_LEVEL=debug` to see them.

([`buffer.go:21-24`, `:57-91`](../internal/agent/buffer.go),
[`host.go:333-340`](../internal/agent/host.go),
[`agent.go:425-495`](../internal/agent/agent.go),
[`config.go:237-247`, `:599-607`](../internal/agent/config.go).)

### Scheduled canary identity and cadence evidence

Every entry under `canaries:` accepts these common fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `type` | yes | Compiled-in probe family such as `icmp`, `dns`, or `http` |
| `target` | by probe | Address, name, or URL the probe measures |
| `interval` | no | Local execution interval; defaults to `30s` |
| `timeout` | no | Per-execution timeout |
| `params` | no | Probe-specific string parameters |
| `test_id` | no | Stable server definition ID copied from `probectl test list`; 1–128 characters from letters, digits, `.`, `_`, `:`, and `-`, unique inside this agent file |

([`config.go:316-324`, `:499-503`, `:661-695`](../internal/agent/config.go).)

`test_id` is evidence attribution, not remote control. When it is present, the
agent stamps `probectl.test.id` and its effective
`probectl.test.interval_seconds` onto every result after the probe returns. The
control plane can then compare the rounds it observed with the server
definition on Targets → Owned-vantage coverage. A duplicate or malformed ID
refuses agent startup. An absent ID is valid for older or local-only
configurations, but its cadence receipt then stays `unknown` instead of guessing
from a shared type and target.

The control plane does not read, push, rebalance or verify the current local
YAML. Even after an exact result, the receipt therefore says that the current
assignment is unverified. Server-driven configuration stays deliberately
unimplemented ([`adr/config-push.md`](adr/config-push.md)); the agent pulls
central tests (next section) and stamps their own `test_id`.

#### ICMP egress pins

A centrally assigned ICMP test can be pinned to an upstream link that you
provisioned on the agent. Add an entry under `test_sync.icmp_egress`, keyed by
the registered test's UUID. The entry takes six keys, and the registered test's
`params` must carry the matching `routing_probe_*` keys:

| Local agent key | Test parameter | Value |
| --- | --- | --- |
| `target` | (the test's target) | the test's literal destination |
| `handoff_id` | `routing_probe_handoff_id` | the canonical handoff interface UUID (universally unique identifier) |
| `peer_address` | `routing_probe_peer_address` | the BGP peer IP |
| `interface` | `routing_probe_interface` | the local Linux Ethernet interface |
| `source` | `routing_probe_source_address` | the interface's source address |
| `peer_mac` | `routing_probe_peer_mac` | the expected first-hop media access control (MAC) address |

The loader refuses an entry on a non-Linux host, a key that is not a registered
test UUID, or an entry without central tests and the `evidence` block
([`config.go:551-554`, `:658-660`](../internal/agent/config.go),
[`probe_egress_config.go:33-47`](../internal/agent/probe_egress_config.go)).
The agent runs the test only when the signed definition's full binding and its
literal target equal the local entry; otherwise it refuses the test
([`probe_egress_config.go:49-70`](../internal/agent/probe_egress_config.go)).

A bound test still passes the bundle signature and tenant checks and the
agent's normal target policy. It allows at most 32 requests and 1200 payload
bytes ([`icmp_egress.go:80-81`](../internal/canary/icmp_egress.go)). The test
yields egress evidence only when the kernel saw every request leave the chosen
interface with the configured first-hop MAC. The witness opens a raw packet
socket and keeps the matching request headers and challenges in memory for the run
([`icmp_egress_linux.go:62,96,114`](../internal/canary/icmp_egress_linux.go)). That
socket needs `CAP_NET_RAW` *(unverified: the repository names the socket type
but not the capability)*. Keep your route to the target scoped to the intended
handoff.

### Agent path tracing (`path`)

| Key | Default | Meaning |
| --- | --- | --- |
| `path.enabled` | `false` | trace the route from this agent to each of its tests' targets and report it, so the Path page can show the agent's own route ([Path discovery](path-discovery.md#where-traces-run-from)) |
| `path.interval` | `5m` | time between rounds for each test; at least `1m` |
| `path.unprivileged` | `false` | use datagram ICMP only. Without `CAP_NET_RAW` (Linux) or root (macOS) a trace sees only the destination, not the hops |

### Central tests (`test_sync`)

Tests that you create in the console, the API or the CLI reach the tenant's
agents without any YAML edit. Each agent **pulls** its tenant's enabled tests as
a signed bundle over its existing mTLS connection. The agent then:

1. verifies the bundle's signature against the deployment's test-bundle public
   key;
2. checks that the bundle names the tenant of its own certificate;
3. filters the tests through the local policy below;
4. runs what it admits next to its local `canaries:`, which are unaffected.

The bundle's version only increases, so an older or replayed bundle is refused.
A heartbeat tells the agent at once when its tenant's set has changed. Each
central test stamps its server `test_id` on every result. The design is in
[`adr/central-test-distribution.md`](adr/central-test-distribution.md).

([`testsync.go:245-269`](../internal/agent/testsync.go),
[`bundle.go:84-120`](../internal/testsync/bundle.go).)

A test the agent refuses is not run, and the console says so. The heartbeat
that first reports a newly applied set also reports which of its tests the
agent refused and why (at most 500 entries). The control plane stores that
report on the agent's own row and returns it in each test's `run_check`, which
`GET /v1/tests` and the Targets & Tests page show as **Refused by agents** with
the reason. A test aimed at a private or loopback address without the per-test
`allow_private_targets` exception reads **Won't run** as soon as it is saved,
because every agent refuses it. The page offers **Allow it** to somebody who may.

`probectl-agent enroll` and first-boot enrollment write the public key as
`testsync.pub` beside `cert.pem`, and so does every identity rotation. An agent
enrolled before central test distribution was on gets the key at its next
renewal (automatic when `identity.server` is set, or run `probectl-agent
rotate`). It then turns central tests on within 30 seconds, without a restart,
unless `test_sync.enabled` is `false`
([`agent.go:330-355`](../internal/agent/agent.go)). For an agent that you
provisioned by hand, write the output of `probectl-control testsync
public-key` there. With no key, the agent runs local canaries only. The control
plane needs `PROBECTL_TESTSYNC_SIGNING_KEY_FILE`.

| YAML key | Default | Meaning |
| --- | --- | --- |
| `test_sync.enabled` | on when the public key file exists | `false` keeps the agent on local canaries. `true` without a readable key refuses startup (fail closed) |
| `test_sync.public_key_file` | `<dir of tls.cert_file>/testsync.pub` | the deployment's test-bundle public key (PEM) that every bundle must verify against |
| `test_sync.interval` | `30s` | pull cadence; a heartbeat that reports a newer set pulls sooner |
| `test_sync.allowed_types` | every canary type compiled into the agent | central tests of any other type are refused (`type_not_allowed`); an empty entry refuses startup. Without `voice` the agent also answers no [calls of other agents](voice.md#call-another-of-your-sensors), so it never opens a port for them |
| `test_sync.allow_private_targets` | `false` | `false` refuses a central test with a literal private, loopback, link-local or `localhost` target, and a test that carries the per-test `allow_private_targets` override (`private_target`). `true` honors the audited per-test override as for local tests; a private target without the override is still refused (`private_target`). See [When to set `allow_private_targets: true`](#when-to-set-allow_private_targets-true) |
| `test_sync.min_interval` | `10s` | central tests scheduled more often, or with an interval of zero or less, are refused (`interval_below_floor`) |
| `test_sync.max_tests` | `200` | a bundle with more tests is refused whole (`over_cap`); the agent keeps its last verified set |
| `test_sync.state_dir` | `<buffer.dir>/testsync` | where the last verified bundle is kept (mode 0600). The agent verifies it again at start, so central tests survive restarts and control-plane outages |

A negative `test_sync.interval`, `min_interval` or `max_tests` refuses startup
([`config.go:84-113`, `:523-587`](../internal/agent/config.go)).

#### When to set `allow_private_targets: true`

The agent's default stays `false`, and the control plane can never change it.
The value is the agent operator's own limit on what a bundle may make the agent
probe. Set it to `true` only where one operator owns both ends:

- **Single-tenant (sovereign) installs** (`PROBECTL_DEPLOYMENT_PROFILE=single`,
  the default). You run the control plane and the agent, so letting the agent
  run audited private-target tests, such as onboarding's `127.0.0.1` first test,
  gives no one else reach into your network. The shipped evaluation canaries
  ([`eval-agent.yml`](../deploy/compose/eval-agent.yml),
  [`eval-browser-agent.yml`](../deploy/compose/eval-browser-agent.yml)) set it
  and say why. The Get started page hands out a `test_sync:` block with
  `true` when `GET /v1/onboarding/progress` reports `deployment_profile:
  single` ([`onboardingapi.go:68-74`](../internal/control/onboardingapi.go),
  [`agentTestSync.ts`](../web/src/routes/agentTestSync.ts)).
- **Hosted installs run by a managed service provider
  ([MSP](glossary.md#msp))** (`multi-tenant` or `regulated`) keep `false` in
  every agent config probectl hands out. There, the agent-side guard stops the
  MSP's control plane from making a customer's agent probe that customer's
  internal network. Get started shows `false` for these profiles, and also
  when the profile is unknown. A customer who owns an agent's network may still
  set `true` in that agent's own config.

The generic agent configs keep the default: the example file, the deb and rpm
config file, cloud-init and the [Ansible](glossary.md#ansible) role. A CI test
in [`internal/cipolicy`](../internal/cipolicy/agent_private_targets_test.go)
refuses any shipped agent config, other than the two evaluation canaries, that
turns it on. The same test fails if a single-tenant evaluation canary loses the
explicit `true` or the comment above it that says why
([`agent_private_targets_test.go:114-119`](../internal/cipolicy/agent_private_targets_test.go)).

#### Refusals

The agent counts refusals on its metrics endpoint as
`probectl_agent_testsync_refused_total{reason}`, with these reasons:

| Reason | Scope | Meaning |
| ------ | ----- | ------- |
| `bad_signature` | whole bundle | the signature does not verify against `testsync.pub` |
| `malformed` | whole bundle | the bundle cannot be decoded |
| `stale_version` | whole bundle | the version is not newer than the applied one (replay or rollback) |
| `foreign_tenant` | whole bundle | the bundle names another tenant than the certificate does |
| `over_cap` | whole bundle | more tests than `test_sync.max_tests` |
| `type_not_allowed` | one test | the type is not compiled in or not in `allowed_types` |
| `private_target` | one test | a private target that this agent does not allow |
| `interval_below_floor` | one test | an interval of zero or less, or under `test_sync.min_interval` |
| `peer_address_unknown` | one test | an agent-to-agent test whose other agent has not reported an address |
| `call_port_unavailable` | one test | other agents call this one in a [voice test](voice.md#call-another-of-your-sensors), and it cannot listen on that UDP port |
| `needs_browser` | one test | the test renders its page, and this agent has no browser |
| `invalid_test` | one test | the canary refused its definition, or the ID is malformed or repeated |

A whole-bundle refusal keeps the last verified set. A per-test refusal drops
that test and applies the rest of the bundle. Failed pulls count in
`probectl_agent_testsync_fetch_failures_total`, and the applied version is
`probectl_agent_testsync_version`
([`metrics.go:138-144`, `:360-378`](../internal/agent/metrics/metrics.go)).
If you restore the control-plane database from a backup older than the version
an agent runs, the agent refuses the older bundles and keeps its set until the
version passes it again, or until its `test_sync.state_dir` is cleared.

### Result pipeline

This is the path every measurement takes from an agent to a queryable metric.
Two keys decide how heavy the pipeline is. `PROBECTL_BUS_MODE` selects the
[message bus](glossary.md#message-bus), the queue that decouples ingest from storage so a slow consumer
never stalls an agent. `PROBECTL_TSDB_MODE` selects the time-series writer; a
TSDB is a database specialized for timestamped measurements and the range
queries that dashboards make over them. Both default to `memory`, so a single
binary works with no external dependency. Switch them to `kafka` (or `nats`) and
`prometheus` when you outgrow that. Their rows are in [Core settings](#core-settings),
and [Data plane](ops/data-plane.md) holds the sizing for the bus and the stores.

A streamed result flows in this order:

1. The agent sends the canonical OpenTelemetry-aligned result
   (`proto/probectl/result/v1`) over gRPC `StreamResults`.
2. The control plane's ingest **re-stamps the tenant and the agent ID from the
   verified mTLS certificate**, so a result is attributed to the sending
   agent's tenant whatever the payload says. The tenant boundary is
   cryptographic, never self-asserted.
3. Ingest publishes the result to the result bus, topic
   `probectl.network.results`, as Protobuf. The bus key is the `tenant_id`.
4. A consumer reads the topic and writes to the time-series writer.

([`service.go:528-561`](../internal/agenttransport/service.go),
[`bus.go:21`](../internal/bus/bus.go).)

#### The three bus modes

`PROBECTL_BUS_MODE` accepts `memory`, `nats` or `kafka`; the default is
`memory` ([`config.go:1275`](../internal/config/config.go)). The word
"lightweight" once covered two of them, which let a deployment end up on a
transport that loses everything when the process exits. They now have separate
names: `memory` is the **volatile lightweight** bus (in-process publish and
subscribe, no broker), and `nats` is the **durable lightweight** bus (one NATS
server with JetStream). `kafka` is the broker for larger deployments. What each
mode keeps across a restart, and which to pick by size, is in
[Data plane: the three bus modes](ops/data-plane.md#the-three-bus-modes).

In `memory` mode, `Flush` waits for the current subscriber handlers to finish
before the agent stream is acknowledged. The volatile path is therefore
at-least-once with respect to the in-process store and dead-letter handlers, but
it is not a broker log, and a crash loses what it held
([`memory.go:397-401`](../internal/bus/memory.go)).

The memory bus is also a live, in-process-only publish and subscribe. It
delivers only to a consumer in the *same* process and keeps no backlog. The
standalone collectors (`probectl-flow-agent`, `probectl-device-agent`,
`probectl-ebpf-agent`, `probectl-endpoint` and `probectl-bmp-listener`) have no
such consumer, so on `memory` one discards **every** batch it publishes. A
collector with no `PROBECTL_*_BUS_MODE` therefore refuses to start and says what
to set. One told to use `memory` starts, to try it out, and logs a loud `WARN`. A batch dropped for want of
a subscriber is counted at `probectl_agent_bus_no_subscriber_total` and, on the
control plane's own in-process bus, at `probectl_bus_memory_no_subscriber`,
instead of reading as a silent publish success. Memory mode stays valid for the
embedded single-process and test case. For a standalone collector, use a
durable `nats` or `kafka` bus with `PROBECTL_*_BUS_BROKERS`
([`bus.go:365-381`](../internal/bus/bus.go),
[`builders.go:1665`](../cmd/probectl-control/builders.go)).

In `nats` mode:

- each topic is a JetStream stream of its own, so a siloed tenant's lane stays
  its own lane;
- each consumer group is a durable consumer, and its position survives restarts
  and rolling upgrades;
- a message is acknowledged only after its handler returns nil;
- `Flush` waits for the server's acknowledgment, the same delivery contract that
  Kafka carries.

Set `PROBECTL_BUS_BROKERS` to one or more `nats://` or `tls://` URLs. The
transport policy equals Kafka's: the control plane refuses a networked bus
without TLS unless the explicit development-only
`PROBECTL_BUS_ALLOW_PLAINTEXT=true` is set. It checks a SASL user and password
only when a SASL mechanism is set, and a client certificate and key only as a
pair
([`nats.go:25-57`](../internal/bus/nats.go),
[`security.go:65-82`, `:120-124`](../internal/bus/security.go)). "Lightweight" never meant
"plaintext".

The production Compose broker uses a separate `probectl-control` login for
stream administration. A direct collector uses only its own
`tenant-t-<tenant-slug>` login, the `t-<tenant-slug>` namespace printed by
collector registration, and the matching secret. The NATS broker permits that
login to publish on `probectl.t-<tenant-slug>.>` and receive JetStream replies
only on its private inbox; it denies sibling lanes, subscriptions to telemetry
and stream administration. Set `NATS_TENANT_CREDENTIALS` in the production
Compose `.env` to comma-separated `t-<tenant-slug>:<random-password>` entries,
then give each collector only its matching password. Use
`make compose-prod-nats-rotate` after adding, removing or rotating a login so
Compose runs a fresh initializer and recreates the broker with the current `.env`.
The control password must never be
copied to a tenant collector.

#### The time-series writer

`PROBECTL_TSDB_MODE` selects the writer: `memory` (default, in-process) or
`prometheus`. In `prometheus` mode the control plane remote-writes to
`PROBECTL_TSDB_URL`: Prometheus with `--web.enable-remote-write-receiver`, or
VictoriaMetrics. Use an `https://` URL so the write is encrypted in transit.

Each probe result becomes these series:

- `probectl_probe_success`;
- `probectl_probe_duration_seconds`;
- one `probectl_probe_<metric>` per custom metric, with characters outside
  letters, digits and `_` replaced by `_`.

Every series carries the labels `tenant_id`, `agent_id`, `canary_type` and
`server_address`. When the canary carries a server definition ID, it also
carries `test_id`. `server_address` is the host, so two definitions against one
host need the ID to stay separate series
([`convert.go:18-69`](../internal/pipeline/convert.go)). The mapping from each
signal to OpenTelemetry is in [`otel-mapping.md`](otel-mapping.md).

### Volatile stores lose all telemetry on restart

The `memory` modes above are the shipped defaults for the bus, the TSDB and
every telemetry store. They keep data in process memory only. The telemetry
stores are set by these keys:

- `PROBECTL_PATHSTORE_MODE`
- `PROBECTL_FLOWSTORE_MODE`
- `PROBECTL_OTELSTORE_MODE`
- `PROBECTL_EBPFSTORE_MODE`
- `PROBECTL_ENDPOINTSTORE_MODE`

Each accepts `memory` (default) or `clickhouse`
([`config.go:1340-1357`](../internal/config/config.go)).

**Every synthetic result, metric series, path, flow, OTLP trace and log, eBPF
edge and endpoint event is erased on any restart, upgrade, out-of-memory (OOM) kill or
node drain.** [Alerts](glossary.md#alert) then evaluate only the data since the
last restart. The default single-binary install runs this way so that a cold
start needs no external dependency. It is a development and test posture, not a
durable one.

The control plane never runs volatile silently
([`builders.go:211-241`](../cmd/probectl-control/builders.go)):

- it logs a `WARN` at boot that names every memory-backed plane;
- `/readyz` lists them under `volatile_stores` for an authenticated caller. The
  node stays ready, because the request path is up, and an anonymous probe gets
  `status` only ([`handlers.go:68-95`](../internal/control/handlers.go));
- `/v1/diagnostics` reports **degraded** with the finding
  `readiness.volatile_stores`
  ([`diagnostics.go:564-591`](../internal/control/diagnostics.go));
- `probectl-control preflight --strict` exits non-zero
  ([`preflight.go:115-116`](../cmd/probectl-control/preflight.go),
  [`preflight.go:136-145`](../internal/preflight/preflight.go)).

For a deployment whose history must survive, configure durable modes: a `nats`
(JetStream) or `kafka` bus, the `prometheus` TSDB and ClickHouse-backed stores.
Production-like profiles (`PROBECTL_DEPLOYMENT_PROFILE` other than `single`)
**refuse** memory modes outright, with the error `requires durable bus/store
modes; volatile lightweight modes are not allowed`
([`config.go:1691-1693`, `:2307-2316`](../internal/config/config.go)).

To run volatile on purpose on a development or test single-binary deployment,
set the acknowledgment below. It records that you understand the trade-off. It
downgrades the diagnostics finding to OK and turns the preflight finding into
information, so `preflight --strict` passes. It never makes storage durable, and
the boot `WARN` still fires.

| Variable | Default | Meaning |
|---|---|---|
| `PROBECTL_ALLOW_VOLATILE` | (none) | Set to `i-understand-data-is-not-durable` to acknowledge that this deployment keeps telemetry in volatile memory and loses it on restart. Any other value is not an acknowledgment. Production-like profiles ignore it, because they refuse memory modes |

### ICMP test

The `icmp` canary sends echo requests to a `target` (an IPv4 or IPv6 address or name) and measures loss, latency and [jitter](glossary.md#jitter). Set it per canary under `canaries:` in the agent file (see [`probectl-agent.example.yml`](../deploy/agent/probectl-agent.example.yml)). The schedule `interval` and the reply `timeout` are canary fields, not `params`. `timeout` is the wait for replies after the last request and defaults to 3 s when unset. The `params` below come from [`internal/canary/icmp.go`](../internal/canary/icmp.go); the canary refuses a value outside its range when it is built, with an `icmp: <param>: <n> out of range [lo,hi]` error.

| Param | Default | Range | Meaning |
| ----- | ------- | ----- | ------- |
| `count` | `5` | 1 to 100000 | echo requests per probe. In `continuous` mode with no `count`, it is the schedule `interval` in whole seconds, clamped to 1 to 3600 |
| `payload_bytes` | `56` | 8 to 65000 | ICMP data bytes. The first 8 carry the match token |
| `read_buffer_bytes` | `1048576` | 1 to 2147483647 | receive-buffer size requested for the probe socket only. Kernel limits may reduce it. Failing to set it is an internal error, not measured loss |
| `dscp` | `0` | 0 to 63 | [DSCP](glossary.md#dscp) (Differentiated Services Code Point) marking on outgoing packets. It is best effort and a failure to set it does not abort the probe. Probe with the marking your real traffic class uses to measure that class's path |
| `mode` | `batch` | `batch`, `continuous` | `batch` sends back to back. `continuous` sends one packet per second. The canary refuses any other value |
| `privileged` | `false` | `true` or `false` | `true` tries a raw socket first. Otherwise the canary tries an unprivileged datagram socket first. Either way it falls back to the other |

**Result.** A probe succeeds when at least one reply arrives. Total loss reports `success=false` with the error `100% packet loss`, and partial loss is a success with a non-zero `loss.ratio`. If neither socket type opens, the canary returns an internal error and the [sensor](glossary.md#sensor) sends no result, so a socket fault is never reported as loss. [Active testing](features/active-testing.md#what-a-result-contains) lists the metric family, the `packets.requested`, `packets.attempted`, `packets.send_errors` and `measurement.complete` fields, and the `probectl_probe_*` series names. Continuous mode adds the attributes `probectl.icmp.dropped_seqs` and `probectl.icmp.drop_send_offsets_ms`.

**Privileges.** The unprivileged datagram socket needs, on Linux, the agent's group inside `net.ipv4.ping_group_range` (for example `sysctl -w net.ipv4.ping_group_range="0 2147483647"`). The alternative is the raw-socket [Linux capability](glossary.md#linux-capability): run `setcap cap_net_raw+ep /usr/bin/probectl-agent`, or start the agent with `CAP_NET_RAW`, and set `privileged: "true"`.

### TCP & UDP tests

The `tcp` and `udp` canaries are agent-to-server probes. Set `target` to `host:port`, or to a host plus `params.port` (1 to 65535). Both accept the params below. [Active testing](features/active-testing.md#network-tests-and-agent-to-agent) explains the measurement. The reply `timeout` defaults to 3 s for both.

| Param | Canary | Default | Range | Meaning |
| ----- | ------ | ------- | ----- | ------- |
| `count` | `tcp` | `3` | 1 to 100000 | connects per probe. A failed connect counts as loss, and all-failed is `success=false` |
| `count` | `udp` | `5` | 1 to 100000 | token-tagged datagrams per probe. A target that does not echo reports 100% loss |
| `payload_bytes` | `udp` | `56` | 10 to 65000 | datagram size. The first 10 bytes carry the token and sequence number |
| `dscp` | both | `0` | 0 to 63 | DSCP marking, as for ICMP |
| `port` | both | (none) | 1 to 65535 | the port, when `target` has none |

Source: [`tcp.go`](../internal/canary/tcp.go), [`udp.go`](../internal/canary/udp.go).

### Voice/RTP tests

The `voice` canary streams [RTP](glossary.md#rtp) (Real-time Transport Protocol) packets at codec cadence to an echoing `host:port` and scores the path with a computed [MOS](glossary.md#mos). [Voice / RTP tests](voice.md) owns the model, the result attributes and the limits. The params come from [`voice.go`](../internal/canary/voice.go):

| Param | Default | Range | Meaning |
| ----- | ------- | ----- | ------- |
| `codec` | `g711` | `g711`, `g729` | codec profile. The canary refuses any other name |
| `duration_seconds` | `3` | 1 to 10 | length of the RTP stream |
| `dscp` | `46` | 0 to 63 | DSCP marking. The default is 46, expedited forwarding |

### Phone server (SIP) tests

The `sip` canary asks a phone server whether it is alive, with an `OPTIONS` request. [Voice](voice.md#check-that-a-phone-server-answers) owns its parameters (`transport`, `count`, `dscp`, `port` and `ca_file`), what counts as an answer, and the result.

### DNS tests

The `dns` canary queries DNS and reports resolution time, the answer and an optional [DNSSEC](glossary.md#dnssec) verdict. The `target` is the query name. The reply `timeout` defaults to 5 s. [Active testing](features/active-testing.md#dns-tests) owns the behaviour: the two modes, the four DNSSEC verdicts and the result metrics. The params come from [`dns.go`](../internal/canary/dns.go):

| Param | Values | Default | Meaning |
| ----- | ------ | ------- | ------- |
| `type` | any record type the DNS library knows (`A`, `AAAA`, `MX`, `TXT`, `NS`, ...) | `A` | record type to query. The canary refuses an unknown type |
| `transport` | `udp`, `tcp`, `dot`, `doh` | `udp` | how the query is sent. `dot` is DNS over TLS and `doh` is DNS over HTTPS (RFC 8484). The canary refuses any other value |
| `server` | `host[:port]` or an HTTPS DoH URL | per transport (below) | resolver to query. DoH requires an HTTPS URL without credentials, query or fragment and refuses redirects. A resolver you name is request input and passes the same private-target guard as any target, so a loopback or private resolver needs `allow_private_targets`. The host's own default resolver is operator infrastructure and is exempt, so Docker's `127.0.0.11` and systemd-resolved's `127.0.0.53` stubs work unchanged |
| `mode` | `resolver`, `trace` | `resolver` | one query, or a delegation walk from the root servers. The canary refuses any other value |
| `dnssec` | `true`, `false` | `false` | validate signatures. The canary checks them itself and does not trust the resolver's AD (authenticated data) bit |
| `trust_anchor` | one or more DS (delegation signer) records in presentation format, `;`-separated | built-in IANA root anchors | the DNSSEC chain-of-trust entry points. Pin your own to replace the built-in root. A key set that does not chain to a configured anchor is never `secure`. The canary refuses a value that is not a DS record |
| `root_hints` | one or more root-server addresses `host[:port]`, `,`-separated (port defaults to `53`) | built-in IANA roots | **`trace` mode only.** The servers the walk starts from, for a private or isolated network. Each hint passes the private-target guard at dial time, so a loopback or private root also needs `allow_private_targets` |

For `udp` and `tcp`, an omitted `server` uses the first nameserver in `/etc/resolv.conf`; if none exists, configuration fails closed. `dot` and `doh` require an explicit `server`, so selecting encrypted DNS never silently chooses a public provider. `dot` and `doh` verify the resolver certificate with TLS 1.2 or later. The canary does not detect DNS exfiltration. That belongs to [NDR](glossary.md#ndr) (network detection and response) and the open-data features.

### HTTP server tests

The `http` canary measures HTTP(S) availability with a response-time breakdown and captures the TLS handshake for the certificate plane (see [TLS / certificate observability](#tls--certificate-observability)). The `target` is the URL. The request `timeout` defaults to 10 s. [Active testing](features/active-testing.md#http-server-tests) owns the behaviour: the timing metrics, the TLS capture and the redirect rules. The params come from [`http.go`](../internal/canary/http.go):

| Param | Values | Default | Meaning |
| ----- | ------ | ------- | ------- |
| `method` | `GET`, `HEAD`, `POST`, ... | `GET` | request method |
| `expect_status` | comma list of exact codes (`200`), classes (`2xx`) and inclusive ranges (`200-204`) | `2xx,3xx` | which statuses count as available. A response outside the set is `success=false`. The canary refuses an empty list |
| `follow_redirects` | `true`, `false` | `true` | follow 3xx redirects. Each redirect re-checks the certificate for its own hostname and re-applies the private-target guard |
| `insecure_skip_verify` | `false` only | `false` | legacy key. The canary always refuses `true`: outbound certificate verification cannot be disabled, even for a caller holding the legacy `test.insecure_tls` permission. Use `ca_file` for a private trust anchor |
| `ca_file` | path to a PEM (Privacy-Enhanced Mail) bundle | (none) | extra trust anchor for a private CA. It must sit under `PROBECTL_AGENT_CANARY_CA_DIR` (`tls.canary_ca_dir`). With no directory set, the agent refuses the parameter |
| `body` | string | (none) | request body, for example for `POST` |
| `expect_text` | up to 1,024 bytes | (none) | text that the page must contain, matched exactly. Without it the probe fails, although the status is right. Only the bytes that `max_body_bytes` allows are searched |
| `user_agent` | up to 256 printable ASCII characters | `probectl-synthetic` | what the test calls itself in the `User-Agent` header. Some sites refuse programs, or let in only the ones they know |
| `max_body_bytes` | integer, 0 or more | `10485760` | bytes read per probe (10 MiB). The read only times the transfer |
| `allow_private_targets` | `true`, `false` | `false` | **Private-target guard override.** Every canary (http, tcp, udp, icmp, dns, voice, sip, browser) refuses loopback, RFC 1918 and ULA (unique local address), link-local (including the `169.254.169.254` cloud metadata address), carrier-grade NAT (network address translation), special-use IPv4 (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`), multicast and numeric-encoded targets by default. It checks the **resolved** address at dial time, so a name that later resolves to an internal address is caught. `true` lifts the guard for that one test. It needs the admin-only `test.allow_private` permission, remains subject to tenant [ABAC](glossary.md#rbac-and-abac) deny policies and is written to the tenant audit trail |

The guard blocks SSRF (server-side request forgery): a test that makes your agent fetch an internal-only address. Lifting it is a per-test, admin-only, audited act. [When to set `allow_private_targets: true`](#when-to-set-allow_private_targets-true) says when to use it.

HTTP canaries ignore the ambient `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` variables and connect directly. A proxy would be one more network target the agent could be steered to.

A bad certificate fails the probe, and its handshake details stay attached ([Active testing](features/active-testing.md#http-server-tests)). An agent file that sets `security.allow_insecure_skip_verify: true` does not load.

### Browser / transaction tests

The `browser` canary has two execution semantics, and a test names the one it needs with `browser_driver`. An agent configured for the other driver refuses the test, so a rendered test never quietly becomes a cheaper HTTP check.

- `browser.driver: http` is the default for an ordinary `probectl-agent`. The script runs as real HTTP requests with a cookie jar, status and text assertions, per-step timings and a request waterfall. No page is rendered.
- `browser.driver: browser` is set by the `probectl-browser-agent` image. A packaged Playwright worker renders the page for DOM and paint timings and screenshots.

[Browser / transaction synthetic](browser-synthetic.md) owns the script format, the result fields, the private-target rule and the deployment shapes. The `target` is the default `start_url`. The test params are:

| Param | Values | Default | Meaning |
| ----- | ------ | ------- | ------- |
| `browser_driver` | `http`, `browser` | `http` | required execution semantics. The canary refuses any other value, and the agent refuses a test whose driver differs from its `browser.driver` |
| `script` | JSON `browser.Script` | generated | the transaction script. If omitted, the agent runs `goto target`, then `assert_status 200` |
| `allow_private_targets` | `true`, `false` | `false` | the same audited override as for [HTTP](#http-server-tests). It covers `start_url`, every step `url` and every resolved dial address |

The agent file selects the driver. The defaults are in [`internal/agent/config.go`](../internal/agent/config.go), and each key except `browser.worker.step_timeout` has an environment override in the [`probectl-agent`](#probectl-agent) table:

```yaml
# ordinary probectl-agent
browser:
  driver: http

# dedicated probectl-browser-agent image
browser:
  driver: browser
  worker:
    command: node
    path: /worker/worker.mjs
    step_timeout: 15s
```

With `driver: browser`, the agent refuses to start unless `worker.path` is set to a regular file, the worker `command` is on the path and `step_timeout` is positive ([`config.go`](../internal/agent/config.go)). [Browser / transaction synthetic](browser-synthetic.md#deploy) owns how the worker runs and how the image deploys.

The agent starts the worker with two internal variables. Do not set them on the agent: the Go driver derives them for each child from the validated YAML and the test definition, and overwrites any value you set. They are listed because this page inventories every startup variable.

| Variable | Internal default | Source of truth |
|---|---|---|
| `PROBECTL_BROWSER_STEP_TIMEOUT_MS` | `15000` | `browser.worker.step_timeout`, converted to milliseconds by the Go driver |
| `PROBECTL_BROWSER_ALLOW_PRIVATE_TARGETS` | `false` | the test's audited `allow_private_targets` parameter |
| `PROBECTL_BROWSER_WORKER_SOCKET` | (none) | set on the worker process itself to run it as a sidecar socket server. It listens on this UNIX domain socket and the agent dials it once per transaction, instead of the default one-shot stdin and stdout. The step timeout and the private-target flag then arrive in each request |

Create a browser test with `probectl test create --type browser` and pass `--timeout`. The example is in [Browser / transaction synthetic](browser-synthetic.md#create-a-test).

Browser results emit these metrics: `probectl_probe_transaction_total_ms`, `probectl_probe_transaction_steps`, `probectl_probe_transaction_resources`, `probectl_probe_transaction_failed_steps` (only when above zero) and one `probectl_probe_transaction_step_<n>_duration_ms` per step. Step names, actions, success flags and failure details ride as `browser.step.<n>.*` attributes, so they appear in `/v1/results/latest` and the web result view without becoming high-cardinality TSDB labels.

### Agent-to-agent tests

An agent-to-agent (A2A) test measures between two registered agents, and the control plane brokers it: one agent responds and the other initiates. [Active testing](features/active-testing.md#network-tests-and-agent-to-agent) explains the TWAMP-lite measurement and its result metrics. The [A2A coordination decision](adr/a2a-broker-coordination.md) records the boundary and failure behavior and why the broker is a separate execution path.

An agent takes part only when its `a2a` block enables it. The keys are in [`internal/agent/config.go`](../internal/agent/config.go):

| Key | Default | Meaning |
| --- | ------- | ------- |
| `a2a.enabled` | `false` | permission to participate. With `false` the agent opens no A2A listener |
| `a2a.advertise_host` | for the responder, the first non-loopback IPv4 found, else `127.0.0.1`; for agent tests, the local address the agent reaches the control plane from | the address peers use to reach this agent: its responder, and the address that [agent tests](path-discovery.md#agent-to-agent-paths) probe, which the agent reports when it registers. Set it when the auto-detected address is wrong, for example behind NAT. An IP address or hostname without a port |
| `a2a.poll_interval` | `2s` | how often the agent polls the control plane for a coordination task |
| `a2a.responder_ttl` | `15s` | how long a responder listener stays open. It bounds only the responder: a measurement the agent initiates waits up to 3 s for its echoes, whatever this value ([`coordination.go`](../internal/agent/coordination.go)) |
| `a2a.allow_private_targets` | `false` | with `false`, the initiator refuses a responder endpoint on a private, loopback or metadata address, so a compromised peer cannot aim it at internal hosts. Set `true` only when agents legitimately measure each other across a private network |

`a2a.enabled` is permission to participate, not a schedule. Do not add `type: a2a` under `canaries:`: no agent registers that type, and the interval scheduler cannot sequence two peers. Start a pair or a site mesh through the tenant-scoped API or CLI instead:

| Action | Route | CLI |
| --- | --- | --- |
| Start a pair | `POST /v1/a2a/sessions` | `probectl a2a create-session` |
| Start a site mesh | `POST /v1/a2a/mesh` | `probectl a2a start-mesh` |
| Read mesh edges | `GET /v1/a2a/mesh` | `probectl a2a mesh-status` (`--query session_id=<id>` for one session) |

Starting needs `agent.write` and reading needs `agent.read` ([`v1.go`](../internal/control/v1.go)). Mesh state is held in the memory of one control-plane replica for 15 minutes from assignment ([`mesh.go`](../internal/a2a/mesh.go)), so a replica restart can end outstanding sessions.

Two caveats for production:

- **NAT and firewalls.** The responder advertises `advertise_host`, so behind NAT that must be a reachable address, and the responder's ephemeral port must be reachable from the initiator.
- **Clocks.** The forward and reverse one-way delays assume the two agents' clocks agree. Within one host they do. Across hosts, synchronise with NTP (Network Time Protocol). Round-trip time does not depend on the clocks.

### Path discovery

The path engine (`internal/path`) runs Paris-style traceroutes (ICMP and TCP) and merges the traces into one multi-path picture. [Path discovery and visualization](path-discovery.md) owns the behaviour: how a trace works, what the control plane asks for, the fidelity receipt, history rounds and path-change [alerts](glossary.md#alert). Paris-style matters because of [ECMP](glossary.md#ecmp) (equal-cost multi-path routing): a naive traceroute varies the header fields routers hash, so its hops come from different paths. Paris-style holds those fields constant per trace and varies them on purpose to enumerate the other paths. The engine also records [MPLS](glossary.md#mpls) labels where routers expose them.

A full per-hop trace needs a raw socket, so grant the process that traces `CAP_NET_RAW` (`setcap cap_net_raw+ep`, or run it privileged). Without it, only the destination is discovered. The control plane traces from its own host, and those paths carry `vantage: control_plane`; an agent with `path.enabled` traces from where it runs and needs the capability itself, and its paths are kept under that agent's vantage ([Where traces run from](path-discovery.md#where-traces-run-from)). CI exercises the raw-socket path in the `path-raw-live` job, which uses a multi-hop Linux network-namespace fixture.

Where discovered hops and links are stored is a control-plane choice, read from [`internal/config/config.go`](../internal/config/config.go):

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `PROBECTL_PATHSTORE_MODE` | `memory` | `memory` (in process, for the lightweight single-binary case and tests) or `clickhouse` (durable hop and link rows). Config load refuses any other value |
| `PROBECTL_PATHSTORE_URL` | (none) | ClickHouse HTTP(S) endpoint, for example `http://localhost:8123` for single-profile development or `https://clickhouse.example:8443` for production. Data is partitioned by tenant. **Required** when the mode is `clickhouse`. The `multi-tenant` and `regulated` profiles require `https://` and no credentials in the URL |
| `PROBECTL_PATH_RETENTION_DAYS` | `90` | delete-after-N-days TTL (time to live) on the path ClickHouse tables, applied when the store starts. Range 0 to 3650. `0` disables the TTL |

Three test parameters tune path discovery and path-change detection, all set on the test:

| Test param | Default | Meaning |
| ---------- | ------- | ------- |
| `path_dscp` | `0` | the DSCP every path probe carries, 0 to 63 or a name (`EF`, `VA`, `AF11` to `AF43`, `CS0` to `CS7`), so each hop shows whether the network kept the marking. Test create and validate refuse anything else (`path_dscp must be 0-63 or a DSCP name such as EF or AF41`) |
| `path_change_alerts` | `true` | `false` keeps confirmed changes in the timeline without opening incidents. Test create and validate refuse any value other than `true` or `false` (`path_change_alerts must be true or false`) |
| `path_change_min_latency_ms` | `10` | the absolute round-trip-time difference floor in ms, an integer from 1 to 60000. Test create and validate refuse a value outside the range (`path_change_min_latency_ms must be an integer between 1 and 60000`). The default 10 applies to tests that omit it and to older stored or imported rows that carry an invalid value. A change signal also needs at least 50% separation from the reference envelope and two confirming rounds |

Source: [`internal/testspec/spec.go`](../internal/testspec/spec.go) and [`path_changes.go`](../internal/control/path_changes.go).

The credentials of a ClickHouse path store are in [ClickHouse credentials and silo failure handling](#clickhouse-credentials-and-silo-failure-handling).

### BGP routing intelligence

The BGP plane watches for announcements that put your prefixes at risk, in two ways. A Python analyzer (`analyzer/`) with a Go bridge (`internal/bgp`) reads public collector data. A direct BMP listener serves routers that stream their own BGP view. [BGP and routing monitoring](bgp.md) explains the model, [Deploying BGP monitoring](bgp-deploy.md) gives the steps, and [Router-local selected-RIB bindings](bgp-routing-bindings.md) covers source ownership and the serializer settings. [Architecture](architecture.md) places the plane among the others. This section holds the keys and defaults.

#### Analyzer and its bridge

The analyzer reads **public** collector data: MRT files (the archive format for routing-table dumps from RouteViews and RIPE RIS) and RIS Live (RIPE's websocket stream of route updates). It emits `probectl.bgp.events`:

```sh
python -m probectl_analyzer --config config.json --mrt rib.mrt        # RouteViews/RIS dump
python -m probectl_analyzer --config config.json --replay cap.jsonl   # recorded RIS Live
python -m probectl_analyzer --config config.json --ris-live           # live RIS Live websocket
```

The JSON config is **per tenant**. `tenant_id` is required: every event carries it, and the bridge rejects any event without one.

| Key | Meaning |
| --- | ------- |
| `tenant_id` | the owning tenant (outermost scope) |
| `monitored_prefixes[].prefix` | a prefix to watch (a more-specific announcement is matched too) |
| `monitored_prefixes[].expected_origins` | allowed origin [ASNs](glossary.md#asn); an origin outside this set raises `possible_hijack` |
| `monitored_prefixes[].no_transit` | ASNs that must not transit this prefix; a mid-path appearance raises `possible_leak` |
| `collector` | collector label recorded on events (for example `rrc00`) |
| `ris_message_memory_bytes` | positive integer, default `67108864` (64 MiB); the normalization workspace for one whole RIS message, including complete AS segments and each prefix's path copy, for replay and live input. A refusal emits no partial routes |
| `rpki_vrp_file` / `rpki_vrp_url` | a `rpki-client` or Routinator VRP (validated prefix-to-origin record) JSON export for RFC 6811 validation; absent means every event carries [RPKI](glossary.md#rpki) status `unknown`. `rpki_vrp_url` must be `https` unless `rpki_vrp_allow_insecure` is set; redirects are refused, including same-origin redirects |
| `rpki_vrp_allow_insecure` | JSON boolean, default `false`; only literal `true` allows `http` and `file` URLs for `rpki_vrp_url`, for local development. Strings such as `"false"` are rejected |
| `event_suppression_seconds` | number, default `300`; the analyzer emits one event per prefix, kind and origin in this window. `0` turns suppression off; a negative value is refused |
| `log_level` | string, default `"INFO"`; log level of the Python process |

The analyzer emits `origin_change`, `possible_hijack`, `possible_leak` and `rpki_invalid` events. Each carries an RPKI status (`valid`, `invalid`, `not_found` or `unknown`), a severity and a confidence. They are signals: probectl never acts on routing. [BGP and routing monitoring](bgp.md#detections) lists the rules, severities and confidences. A missing or unreadable RPKI export degrades the run to RPKI `unknown` and analysis continues ([`rpki.py`](../analyzer/probectl_analyzer/rpki.py)). A dropped RIS Live connection reconnects with a doubling backoff ([`rislive.py`](../analyzer/probectl_analyzer/rislive.py)), and the Go runner restarts a stopped analyzer process ([`runner.go`](../internal/bgp/runner.go)). RouteViews and RIS are open data, and their acceptable-use terms matter for MSP and commercial resale ([Open-data provenance](opendata-aup.md)).

The shipped `probectl-control bgp-analyzer` sidecar starts that Python command, reads its JSON Lines, checks every payload tenant against the `tenant_id` in the mounted config, and publishes each event as the `probectl.bgp.v1.BGPEvent` protobuf on `probectl.bgp.events`. The bus key is the tenant plus partition entropy derived from the event ([`bridge.go`](../internal/bgp/bridge.go)). The sidecar is off unless you run it. It has no listener. It needs Kafka or NATS because a separate process cannot share the control plane's in-memory bus ([`bgp_analyzer.go`](../cmd/probectl-control/bgp_analyzer.go)). The bridge accepts one JSON line of up to 16 MiB. A longer line ends the stream and publishes nothing partial. A live source restarts after a crash with a backoff that doubles up to 30 seconds. A finite `mrt` or `replay` run exits after one clean pass. The child Python process never receives your bus credentials. [Step 3 of the deployment page](bgp-deploy.md#step-3-run-the-bridge-that-publishes-to-the-bus) walks through the sequence and shows the refusal messages.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `PROBECTL_BGP_ANALYZER_CONFIG` | (none) | analyzer JSON path (maximum 1 MiB); required; its `tenant_id` becomes the trusted output binding |
| `PROBECTL_BGP_ANALYZER_SOURCE` | (none) | required: `ris-live` \| `mrt` \| `replay`; the stock image supports all three (its hash-locked runtime pins the `websockets` package live mode needs); a source install outside the image adds it with the analyzer's `rislive` extra |
| `PROBECTL_BGP_ANALYZER_SOURCE_FILE` | (none) | required input path for `mrt` and `replay` |
| `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE` | (none) | publish on the config tenant's own lane, `probectl.<ns>.bgp.events` (`t-<slug>`, the value collector registration prints for every plane). Required wherever `PROBECTL_INGEST_STRICT_TENANT_LANES` is on: the multi-tenant and regulated profiles refuse BGP events on the shared lane. A malformed value refuses start. Empty routes through the isolation router (the shared lane for a pooled tenant), which suits only the `single` profile |
| `PROBECTL_BGP_ANALYZER_RESTART` | `true` for `ris-live`; `false` for `mrt` and `replay` | restart the subprocess after it exits; backoff is always bounded |
| `PROBECTL_BGP_ANALYZER_PYTHON` | `python3` | Python executable path |
| `PROBECTL_BGP_ANALYZER_MODULE` | `probectl_analyzer` | Python module passed to `python -m` |
| `PROBECTL_BGP_ANALYZER_WORKDIR` | (none; image uses `/opt/probectl/analyzer`) | child working directory |
| `PROBECTL_BUS_*` | see result-bus table | `PROBECTL_BUS_MODE` must be `kafka` or `nats`, and `PROBECTL_BUS_BROKERS` must be set; the same TLS, mTLS and SASL policy applies |

The Helm chart renders the sidecar through the `bgpAnalyzer.*` values, with no Service and an explicit egress NetworkPolicy. It renders a one-replica Deployment for `ris-live` and a one-shot Job for `mrt` and `replay`. The Job name carries a digest of the image digest, source, source file, config Secret name, bus Secret name, `extraEnv`, effective restart setting and chart version, so an upgrade that changes none of them does not re-run the artifact. The chart's `bgpAnalyzer.restart: auto` defaults to `true` for `ris-live` and `false` for finite jobs; it refuses `true` for `mrt`/`replay`. [Run the analyzer on Kubernetes or Compose](bgp-deploy.md#run-the-analyzer-on-kubernetes-or-compose) lists every value. The Compose `bgp-analyzer` profile replays a recorded RIS fixture end to end for evaluation.

#### BMP listener

For routers that export **BMP** (BGP Monitoring Protocol), run `probectl-bmp-listener` next to the routing fabric. It serves **mTLS only**. Every router presents a SPIFFE-style client certificate, `spiffe://probectl/tenant/<tenant>/bmp/<router-id>`, issued through the collector registry. The listener derives the tenant from that verified certificate and checks the exact tenant, router, SPIFFE ID and serial against the local registry. It trusts no BMP payload field. A certificate that your CA signed but the registry never recorded, and an agent-plane certificate, are both refused. Each observed prefix is published to the same `probectl.bgp.events` topic as the analyzer. The peer is recorded in an in-process, tenant-scoped peer inventory.

Registration is the tenant-bound collector registration the other bus publishers use: **Admin & Settings > Agents > Register collector > BGP**, or `probectl bgp setup --body '{"token":"pjt_...","plane":"bgp","hostname":"rrc00"}'`. The response carries `source_type: bmp`, the `PROBECTL_BMP_*` hints and the startup command `probectl-bmp-listener`. Each router registers through `/v1/collectors/register` with `plane=bmp` and a router-owned `csr_pem`; the returned certificate uses the existing rotation and revocation APIs. Everything stays operator-local. [Deploying BGP monitoring, Part 2](bgp-deploy.md#part-2-your-own-routers-through-the-bmp-listener) gives the steps and [BGP and routing monitoring](bgp.md#what-the-bmp-listener-accepts-and-who-it-trusts) lists what the listener checks.

The optional entity-evidence channel uses a separate certificate. Its `cert.pem` and `key.pem` must sit in a dedicated identity directory, apart from the listener's TLS directory, and that directory's `server-ca.pem` is the `ca_file` that verifies the HTTPS rotation endpoint and the gRPC server. Rotation swaps only the evidence certificate and writes its issuing CA to `ca.pem` ([`identity.go`](../internal/agent/identity.go)). A failed renewal leaves raw BMP events on their tenant lane, and canonical evidence stops resolving when the old certificate expires. [Optional: canonical peer evidence](bgp-deploy.md#optional-canonical-peer-evidence) describes what the listener sends, and [Original physical BMP session observations](entity-registry.md#original-physical-bmp-session-observations-preview) describes the Peer Up and Peer Down records.

Whole Peer Up decoding costs 128 bytes of memory admission per wire byte against `PROBECTL_BMP_ROUTING_STATE_BYTES` ([`bmp_peer_up_evidence.go`](../internal/bgp/bmp_peer_up_evidence.go)). Raise that existing budget for larger complete metadata. The same evidence connection also carries complete BMP routing messages in preview. A routing lease lasts one minute and renews only from a complete source statistics frame, so set the router's statistics interval below that lease. [Keep a quiet source alive](bgp-routing-bindings.md#keep-a-quiet-source-alive) shows the router setting.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `PROBECTL_BMP_LISTEN_ADDR` | (none) | BMP TCP listen address, for example `:1179`; required |
| `PROBECTL_BMP_AGENT_ID` | (none) | this listener's registered collector id (`register-collector -plane bmp` output). With `PROBECTL_BMP_TENANT_ID` the listener heartbeats its own fleet entry once a minute through its registry connection, so the fleet view reports `online` or `offline` instead of freezing at registration time. Empty means no heartbeat |
| `PROBECTL_BMP_TENANT_ID` | (none) | the tenant that registered the listener as a collector; required together with `PROBECTL_BMP_AGENT_ID`. The registry login must be able to update `agents.last_seen_at` under that tenant's [RLS](glossary.md#rls) policy (the `probectl_app` membership the registry role already needs) |
| `PROBECTL_BMP_EVIDENCE_CONTROL_ADDR` | (none) | optional restricted entity evidence RPC on the existing agent mTLS listener; requires all evidence paths, registered listener ID, tenant ID and exact bus lane |
| `PROBECTL_BMP_EVIDENCE_ROTATE_URL` | (none) | required with evidence: HTTPS control-plane base URL for automatic renewal of the separate 24-hour entity SVID at two thirds of its life |
| `PROBECTL_BMP_EVIDENCE_CERT_FILE` | (none) | separately enrolled entity-plane certificate for this listener's tenant and agent |
| `PROBECTL_BMP_EVIDENCE_KEY_FILE` | (none) | matching entity-plane private key path |
| `PROBECTL_BMP_EVIDENCE_CA_FILE` | (none) | trusted control-plane CA bundle; verification is mandatory |
| `PROBECTL_BMP_EVIDENCE_SERVER_NAME` | (none) | optional expected control-plane DNS name |
| `PROBECTL_BMP_TLS_CERT_FILE` | (none) | server certificate PEM; required |
| `PROBECTL_BMP_TLS_KEY_FILE` | (none) | server private key PEM; required |
| `PROBECTL_BMP_TLS_CA_FILE` | (none) | CA bundle that signs router/client certificates; required |
| `PROBECTL_BMP_DATABASE_URL` | (none) | local probectl PostgreSQL URL used only to verify registry-issued BMP identities; required and must use `sslmode=verify-full`. Startup rejects plaintext and server-unverified modes before opening the identity registry |
| `PROBECTL_BMP_REVOCATION_DATABASE_URL` | (none) | separate local PostgreSQL login URL for authoritative revocation snapshots; required and must use `sslmode=verify-full`. Grant that login only the `probectl_bmp_revocation_reader` NOLOGIN role |
| `PROBECTL_BMP_REVOCATION_REFRESH` | `30s` | bounded interval between complete revocation snapshots; must be positive. The maximum authority age is `3 × refresh + timeout`; stale authority refuses router identities |
| `PROBECTL_BMP_REVOCATION_TIMEOUT` | `5s` | deadline for initial and periodic revocation snapshot reads; must be positive; default maximum authority age is 95 seconds |
| `PROBECTL_BMP_COLLECTOR` | `bmp` | collector label written on published BGP events |
| `PROBECTL_BMP_BUS_NAMESPACE` | (none) | bind the listener to `PROBECTL_BMP_TENANT_ID`'s lane: every event is published on `probectl.<ns>.bgp.events`, and a router registered to any other tenant is refused after authentication. Printed by `plane=bgp` collector registration; requires `PROBECTL_BMP_TENANT_ID`; a malformed value refuses to serve. Required wherever `PROBECTL_INGEST_STRICT_TENANT_LANES` is on (multi-tenant and regulated), since those profiles refuse BGP events on the shared lane, so run one listener per tenant there. Empty means one listener for every tenant's routers on the shared lane (`single` profile) |
| `PROBECTL_BMP_HANDSHAKE_TIMEOUT` | `10s` | maximum time for an unauthenticated mTLS handshake; must be positive |
| `PROBECTL_BMP_READ_TIMEOUT` | `2m` | maximum for a BMP frame in progress: once its first byte arrived, the rest of the header and the payload must complete within this; must be positive. Idle time between frames is governed by `PROBECTL_BMP_IDLE_TIMEOUT` |
| `PROBECTL_BMP_IDLE_TIMEOUT` | `0` | how long an authenticated router session may wait for its next frame; `0` means unbounded (BGP tables are quiet most of the time, and TCP keepalive every 30 s detects a dead peer). Set `2m` to drop a quiet session after the read timeout, which makes the router reconnect and re-dump its table |
| `PROBECTL_BMP_EVENT_SUPPRESSION` | `5m` | an unchanged route observation from the same peer of the same router is published at most once per window (a reconnecting router re-sends its whole Adj-RIB-In); `0` publishes every observation. The peer inventory still counts every announcement |
| `PROBECTL_BMP_MAX_SESSIONS` | `256` | process-wide concurrent post-authentication BMP session limit; excess sockets are refused |
| `PROBECTL_BMP_ROUTING_STATE_BYTES` | `67108864` (64 MiB) | positive byte admission for complete per-selector routing generation metadata in this listener's tenant lane; also `--routing-state-bytes`. No fixed selector-count limit. Increase for larger source manifests. Refusals increment evidence-loss metrics and log retained and budget bytes; known affected generations reset, while siblings and raw collection continue. The wire queue and the server-side routing storage have separate admission |
| `PROBECTL_BMP_MAX_PREAUTH_HANDSHAKES` | `64` | concurrent unauthenticated mTLS handshakes; kept smaller than `PROBECTL_BMP_MAX_SESSIONS` so idle or slow-dripping sockets that never authenticate occupy at most this many slots (for at most the handshake timeout) and never consume a post-authentication session slot; must be positive |
| `PROBECTL_BMP_MAX_SESSIONS_PER_SOURCE` | `32` | concurrent connections (pre-authentication plus admitted) allowed from one remote IP, so one noisy source cannot monopolize the pools; must be positive |
| `PROBECTL_BMP_MAX_SESSIONS_PER_IDENTITY` | `4` | concurrent admitted sessions allowed for one registered router identity, so one compromised credential cannot monopolize the post-authentication pool; must be positive |
| `PROBECTL_BMP_BUS_MODE` | *(required)* | `nats` (durable lightweight) \| `kafka`, or `memory` to try the listener without sending anything. Without a mode the listener refuses to start |
| `PROBECTL_BMP_BUS_BROKERS` | (none) | comma-separated Kafka brokers (required for kafka mode) |
| `PROBECTL_BMP_BUS_TLS_ENABLED` | `false` | TLS to Kafka brokers; required in kafka mode unless the explicit dev-only plaintext flag is set |
| `PROBECTL_BMP_BUS_TLS_CA_FILE` | (none) | private CA bundle for Kafka |
| `PROBECTL_BMP_BUS_TLS_CERT_FILE` / `PROBECTL_BMP_BUS_TLS_KEY_FILE` | (none) | Kafka client certificate and key |
| `PROBECTL_BMP_BUS_SASL_MECHANISM` / `PROBECTL_BMP_BUS_SASL_USER` / `PROBECTL_BMP_BUS_SASL_PASSWORD` | (none) | Kafka SASL authentication, or `plain` with a `tenant-<namespace>` NATS principal for a direct BMP collector |
| `PROBECTL_BMP_BUS_ALLOW_PLAINTEXT` | `false` | dev-only Kafka plaintext escape hatch |
| `PROBECTL_BMP_BUS_MAX_BUFFERED` | `0` (= built-in bound `65536`) | async Kafka producer in-flight record bound |
| `PROBECTL_BMP_LOG_LEVEL` | `info` | `debug` \| `info` \| `warn` \| `error` |
| `PROBECTL_BMP_LOG_FORMAT` | `json` | `json` \| `text` |

For both BMP PostgreSQL URLs, the URL authority is the canonical database host. The listener rejects a query-string `host=` override before either pool opens. PostgreSQL clients may otherwise replace the checked authority, and Unix-socket overrides carry no TLS even when the URL also says `sslmode=verify-full`.

Example:

```sh
PROBECTL_BMP_LISTEN_ADDR=:1179 \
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

Create both logins in the operator's own PostgreSQL credential domain. The registry login verifies a router's issued identity through the same tenant-scoped lookup the control plane uses. That query runs after `SET LOCAL ROLE probectl_app` under forced [RLS](glossary.md#rls), so the login must be a member of the migration-created `probectl_app` role. The revocation login is granted only the execute-only role:

```sql
CREATE ROLE bmp_registry LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT probectl_app TO bmp_registry;
CREATE ROLE bmp_revocation LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT probectl_bmp_revocation_reader TO bmp_revocation;
GRANT CONNECT ON DATABASE probectl TO bmp_registry, bmp_revocation;
```

Both URLs take the usual libpq TLS parameters, for example `?sslmode=verify-full&sslrootcert=/etc/probectl/trust/ca-bundle.crt` for a private PostgreSQL CA. Set each login's password or client-certificate authentication outside probectl.

The listener assumes `probectl_bmp_revocation_reader`, which can execute only `provider_list_revoked_agent_identities()` and cannot select `agent_identities` or tenant telemetry. Startup refuses to bind if the initial complete revocation snapshot is unavailable. Later refresh failures keep known revocations, but after `3 × refresh + timeout` without a complete snapshot, handshake and session authorization fail closed. A complete successful refresh restores decisions atomically. Both connections stay inside the deployment: no Internet service, vendor dependency or phone-home path is involved.

### Open-data enrichment

`internal/opendata` annotates IP addresses with context from public datasets: the [ASN](glossary.md#asn) (which network organization an address belongs to), geolocation, [IXP](glossary.md#ixp) presence (the shared facilities where networks interconnect) and registry allocation data. A bare address such as `203.0.113.7` becomes a network name, a country and an allocation date. The framework is a library that the flow and test pipelines consume where enrichment is enabled, and each source is pluggable and enabled on its own. [Open-data enrichment and the internet-outage view](features/open-data-and-outage.md) explains the model, [Open-data sources](opendata-sources.md) describes each source, and the provenance and acceptable-use matrix is in [Open-data provenance](opendata-aup.md). [Architecture](architecture.md) places the library.

| Source | Kind | Enable with | Notes |
| ------ | ---- | ----------- | ----- |
| Team Cymru | `asn` | `PROBECTL_FLOW_ENRICH_ASN=true` | IP→ASN/prefix/registry/AS-name via the Cymru IP-to-ASN DNS service (outbound DNS, unencrypted: [what leaves your network](opendata-sources.md#team-cymru-team-cymru)) |
| ASN local file | `asn` | `PROBECTL_FLOW_ENRICH_ASN_FILE=<path>` | IP→ASN/AS-name/prefix from an **operator-supplied** MaxMind GeoLite2-ASN CSV (or any compatible `network,asn,organization` CSV). Local file, no egress — **air-gap friendly**. **Supersedes** `PROBECTL_FLOW_ENRICH_ASN`: when set, the Team Cymru DNS source is not registered, so no outbound DNS is issued |
| MaxMind GeoLite2 | `geo` | `PROBECTL_FLOW_ENRICH_GEOIP_DB=<path>` | country/city/lat-lon from an **operator-supplied** `.mmdb` (not shipped); local file, no egress |
| [RIR](glossary.md#rir) delegated-stats | `allocation` | `PROBECTL_FLOW_ENRICH_RIR_DIR=<dir>` | RIR, allocation country, status and date from uncompressed local delegated-extended statistics. Files are parsed once with no egress. A directory without usable IPv4 or IPv6 records leaves the source unavailable |
| PeeringDB | `ixp` | `PROBECTL_FLOW_ENRICH_IXP=true` | IXP/facility presence via the PeeringDB REST API (outbound HTTPS); cached per ASN for 24 hours, up to 65,536 entries; requires `PROBECTL_FLOW_ENRICH_ASN` or `PROBECTL_FLOW_ENRICH_ASN_FILE` |

#### Public data sources

An administrator of an install that hosts one organization can turn five shared sources on and off in the console, under **Admin**, **Data & retention**, **Public data**, and on the pages that need them. Every one is off until someone does, the console says first what leaves the network, and each change is audited as `public_data.switch`. The same switches are `GET /v1/public-data` and `PUT /v1/public-data/{source}`, or `probectl public-data list` and `probectl public-data set SOURCE --body '{"on":true}'`. They need `governance.read` and `governance.write`.

| Source | What it brings | Settings that decide it instead |
| ------ | -------------- | ------------------------------- |
| `networks` | Names of networks from Team Cymru; where networks meet from PeeringDB, asked only about the networks on the [peering list](flow-routing-and-peering.md#networks-worth-peering-with) | `PROBECTL_FLOW_ENRICH_ASN`, `PROBECTL_FLOW_ENRICH_ASN_FILE` |
| `outages` | [Internet outages](outage.md) that others measured | `PROBECTL_OUTAGE_FEEDS_ENABLED` |
| `routes` | [Public routes](bgp-prefix-visibility.md) | `PROBECTL_BGP_VISIBILITY_FETCH`, `PROBECTL_BGP_VISIBILITY_CACHE_DIR`, `PROBECTL_BGP_VISIBILITY_COLLECTORS` |
| `route-origins` | The public list of [signed route origins](opendata-sources.md#public-rpki-list-rpki-list) | `PROBECTL_RPKI_LIST_ENABLED`, `PROBECTL_FLOW_ENRICH_RPKI_FILE` |
| `threats` | [Threat feeds](threat-intel.md) | `PROBECTL_THREATINTEL_ENABLED` |

A setting that names a source wins, whether it says on or off, and the console then shows the source as decided by the server. The multi-tenant and regulated profiles, and an install with a second tenant, leave every source to the settings.

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `PROBECTL_PUBLIC_DATA_CONSOLE` | `true` | `false` takes the switches away from the console. Set it on a server that must never reach outside. |
| `PROBECTL_PUBLIC_DATA_DIR` | `probectl-public-data` in the system's temporary directory | Absolute path for what is downloaded. It needs about 1 GB while public routes are on. |
| `PROBECTL_RPKI_LIST_ENABLED` | `false` | `true` downloads the public list of signed route origins. It cannot be combined with `PROBECTL_FLOW_ENRICH_RPKI_FILE`. Needs a server that may use 1 GB of memory. |
| `PROBECTL_RPKI_LIST_URL` | `https://rpki.cloudflare.com/rpki.json` | Where the list is: any `https` address that serves an export of rpki-client or Routinator, such as your own validator. |
| `PROBECTL_RPKI_LIST_REFRESH` | `2h` | How often it is downloaded. At least `10m`. |

The first table above lists the primary switch for each source of address context. The remaining `PROBECTL_FLOW_ENRICH_*` keys (cache size, the IX prefix and membership files, the RPKI, IRR and service-range files, and their age and budget limits) are in the [Flow collector](#flow-collector-probectl-flow-agent) table.

The `Enricher` runs every enabled source over an IP and merges the results. It caches per IP and degrades gracefully: a source that is disabled, failing, slow or panicking is logged, marked `degraded` or `disabled`, and skipped, so a partial enrichment is returned and a down dataset never breaks a core path. A source whose configured local data cannot be loaded (a missing `.mmdb`, an empty statistics directory) is registered `unavailable` with the load error and never invoked, so a broken path shows in `GET /v1/threat/intel/status` instead of vanishing. Sources run in registration order: the geo, RIR and ASN local files, then the Cymru DNS fallback, then the local IX prefix and membership files, and PeeringDB last because it keys on the ASN that the local file or Cymru resolves ([`enrichment.go`](../internal/control/enrichment.go)). `GET /v1/opendata/enrichment?ip=<addr>` (CLI: `probectl opendata enrich --query ip=<addr>`) returns the merged context for one IP with per-source provenance. Each source's descriptor records its license, commercial-use rating and attribution so that the operator or MSP can check them. probectl does not enforce the rating, and [Open-data provenance](opendata-aup.md) explains how to read it ([`source.go`](../internal/opendata/source.go)). All fetches use TLS with certificate validation, and fetched content is untrusted. Open data is loaded once and shared across tenants; the consuming record scopes enrichment per tenant.

### Alerting

The alerting engine (`internal/alert`) evaluates rules over the time-series database (TSDB) and notifies channels. A cluster singleton runs it in the control plane and ticks every `PROBECTL_ALERT_EVAL_INTERVAL` (default `30s`). Rules are created, read, updated and deleted through **`/v1/alerts`**, which is tenant-scoped. [Alerting](alerting.md) is the home for rule types, rule fields, channels, the evaluation loop and the active-alert API; [Alerting and incidents](features/alerting-and-incidents.md) gives the overview. The `PROBECTL_ALERT_SMTP_*` and `PROBECTL_ALERT_WEBHOOK_CA_FILE` keys are in [Core settings](#core-settings). [probectl self-alerts](runbooks/probectl-self-alerts.md) covers the alert rules probectl ships to watch itself.

A rule targets a metric series and is either a **threshold** rule or a **baseline** rule:

| Field | Applies | Meaning |
| ----- | ------- | ------- |
| `metric` + `match` | both | the TSDB metric (for example `probectl_probe_loss_ratio`) and label matchers |
| `type` | both | `threshold` \| `baseline` |
| `comparison` + `threshold` | threshold | `gt`/`lt`/`gte`/`lte`/`eq`/`neq` against a bound |
| `window` + `sensitivity` | baseline | rolling-history size and deviation (in standard deviations); warms up until the window fills |
| `for_n` | both | consecutive breaching measurements before firing (debounce); one that is read at several evaluations counts once |
| `renotify_seconds` | both | re-notify cadence while firing (`0` notifies once) |
| `severity` | both | `info` \| `warning` \| `critical` |
| `channels` | both | webhook and email destinations |

A `channels` entry is `{"type":"webhook","url":...,"secret":...}` or `{"type":"email","recipients":[...]}`. The webhook secret is the HMAC key. The API redacts it to `***` in responses and never returns it. `POST /v1/alerts/test-channel` sends a tenant-scoped test delivery before you save a rule. [Channels](alerting.md#channels) lists the `probectl.alert.v1` payload fields, the `X-Probectl-Signature` header and the email transport. Each channel delivers on its own: a failing channel is logged and skipped and never blocks the others. Alerts are signals: probectl notifies and does not act on the network.

An original path-error rule supplies `path_health_source` instead of a raw metric or `query_source`. It needs `test_id` and `interface_id`, plus `metric` (one supported error or discard category), `lookback_seconds` (default `86400`) and `poll_gap_seconds` (default `300`). Both durations must be positive whole seconds that fit the server's duration type ([`path_health_source.go`](../internal/alert/path_health_source.go)). Reads still use the configured query byte, memory and deadline limits and tenant fairness admission, and the source imposes no fixed row population and truncates no health window. `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/path-health-source` inspect, replace or clear the source. The configuration derives the owner and the read ceiling from the actual credential, and public responses never expose that ceiling. A scheduled rule read uses the rule's retained read ceiling intersected with the owner's current grants. It carries no bearer, session or MFA assertion, and interactive requests keep their MFA checks ([`alert_path_health_source.go`](../internal/control/alert_path_health_source.go), [`query_source.go`](../internal/alert/query_source.go)). Clearing the source disables the rule. [Owned interface path-health alerts](alerting.md#owned-interface-path-health-alerts) describes the rule.

### Incidents

The incident correlator (`internal/incident`) groups related signals across planes into one **Incident** with a unified **timeline**. It runs in the control plane, fed by the alert engine (network plane) and a `probectl.bgp.events` consumer (BGP plane), and is exposed at **`/v1/incidents`**, tenant-scoped. [Alerting and incidents](features/alerting-and-incidents.md) gives the overview and [Incident evidence](incident-evidence.md) is the home for correlation, shares and exports.

- `GET /v1/incidents` lists the tenant's incidents, most recently active first.
- `GET /v1/incidents/{id}` returns an incident with its time-ordered signal timeline.
- `PATCH /v1/incidents/{id}` with `{"status":"resolved"}` resolves an incident, and with `{"taken":true}` says that you are [on it](incident-evidence.md#who-is-on-it).
- `POST /v1/incidents/{id}/shares` creates an audited, redacted, cited snapshot. It also requires `ai.query`. The default seven-day expiry is capped by the tenant's `object_retention_days` policy.
- `GET /v1/incident-shares/{id}` replays a live snapshot through the calling tenant's [RLS](glossary.md#rls) scope. `DELETE /v1/incident-shares/{id}` requires `incident.write` and revokes that tenant's live snapshot with an atomic audit event. A missing, expired, revoked or foreign ID returns the same not-found response.

Signals correlate into one incident when they are **close in time** (within `PROBECTL_INCIDENT_WINDOW`, default `10m`) **and related in target**: the same target, the same host when one of the two names no port, an IP inside the other's prefix (either direction), or overlapping prefixes. A network alert on `192.0.2.10` and a BGP event on `192.0.2.0/24` therefore land together. The end of an alert joins the incident of that alert, however long ago it began, and a detection that comes back joins its open incident for a day. An incident ends by itself once everything in it is over ([How an incident ends](incident-evidence.md#how-an-incident-ends)). An incident's severity is the highest severity among its signals. A signal without a tenant is rejected. A `Signal` carries a free-form `plane`, `kind` and an `attributes` map, so the change, threat, cost and [SLO](glossary.md#slo) planes attach as more signal types without a schema change. AI root-cause analysis runs over the timeline.

### SSO & RBAC

probectl authenticates users with **OIDC SSO**. OIDC (OpenID Connect) is the standard login handshake built on OAuth 2.0. SSO (single sign-on) means users sign in at their organization's identity provider (the IdP: Okta, Entra, Keycloak) and hold no probectl-local password. probectl authorizes them with **role-based access control (RBAC)**: every action requires a permission, and permissions come from roles. The security order is the **two-level boundary**. A request resolves to exactly one tenant first, then RBAC decides whether the caller may perform the route's action within that tenant. [Identity and access](features/identity-and-access.md) maps the parts, and [Self-hosted OIDC IdP](auth/self-hosted-idp.md) is the home for IdP setup.

**Login flow.** `GET /auth/login` (optionally `?tenant=<uuid>`) starts the OIDC authorization-code flow with [PKCE](glossary.md#pkce) (S256). The IdP redirects back to `GET /auth/callback`, which verifies the state, the PKCE verifier and the ID token's nonce, provisions the user within the tenant, mints a server-side session and sets the session cookie. A missing or mismatched transient value refuses the login. `POST /auth/logout` revokes the session. `GET /v1/me` returns the caller's tenant, identity and effective permissions. [How the login works](auth/self-hosted-idp.md#how-the-login-works) walks through each step and names the tests. A brand-new user gets **no roles**, so an admin grants access. [How a login is matched to an account](auth/self-hosted-idp.md#how-a-login-is-matched-to-an-account) explains when first-login provisioning is allowed: under the `multi-tenant` and `regulated` profiles, a login through the deployment IdP must match an account that SCIM or an admin already created. [Multi-factor flag](auth/self-hosted-idp.md#multi-factor-flag) explains how the ID token sets the session's MFA state, and the `PROBECTL_REQUIRE_MFA` row in [Core settings](#core-settings) states what the key enforces.

**Sessions.** A session is a random, high-entropy opaque token. The database stores only its server-keyed **HMAC hash** (table `sessions`), so a database read cannot mint or cheaply test a session without `PROBECTL_SESSION_HMAC_KEY`. Startup refuses a missing or wrong-length key whenever `PROBECTL_AUTH_MODE` is `session`, in every deployment profile and with or without OIDC ([`config.go`](../internal/config/config.go), `productionSessionCookiesEnabled`). The cookie is HttpOnly and SameSite=Lax, and Secure whenever the API serves HTTPS ([`manager.go`](../internal/auth/manager.go)). `PROBECTL_SESSION_TTL` sets the absolute lifetime, and activity never extends it. `PROBECTL_SESSION_IDLE_TIMEOUT` sets a second, database-enforced inactivity limit: each successful lookup atomically advances `last_activity_at`, and an idle or expired token returns no session. An idle value of `0` keeps the default and creates no unlimited session. [Core settings](#core-settings) lists both defaults.

Every successful login replaces the browser's previous session ID. Each session also stores a deterministic digest of its effective permission grants. When a role grant or revoke changes that digest, the next request atomically consumes the old token, sets a new random cookie, and only then serves the request. Two racing requests cannot create two successors. The `sessions` table also has a composite `(tenant_id, user_id)` foreign key, so the database rejects a session that pairs one tenant with another tenant's user ([`0060_session_idle_rotation.sql`](../migrations/0060_session_idle_rotation.sql)).

The cluster-wide daily lifecycle leader owns cleanup of session identity detail. Under each tenant's storage scope it deletes absolutely expired rows on the next sweep, and it deletes replaced predecessor detail after one `PROBECTL_SESSION_TTL` replay horizon. probectl has no separate retention setting. The global `credential_locators` row holds only the keyed token hash, the credential UUID, the tenant UUID and state timestamps. The cleanup keeps that hash-only tombstone on purpose: it stays the database lock for authenticated callbacks, so a cleanup and callback race still commits at most one successor. Identity detail therefore ages out within the session TTL plus the daily sweep interval. Tenant erasure removes the locator by its tenant key. Subject erasure removes one while its detail row still supplies the credential ID. After detail cleanup has unlinked a tombstone from a subject, it remains only as replay-protection metadata until tenant erasure.

**Per-tenant IdP.** A provider factory resolves the IdP per tenant. The environment configuration (`PROBECTL_OIDC_*`) is the deployment fallback. An enabled row saved through **Admin & Settings → Identity & access → Your own login: OpenID Connect** or `PUT /v1/identity/settings` overrides it for that tenant. The two are reached differently on purpose: the deployment IdP is the operator's own, so it may sit on the operator's network (loopback, RFC 1918 private ranges or in-cluster DNS) behind the CA in `PROBECTL_OIDC_CA_FILE`. A tenant-configured issuer is tenant input, so its discovery, keys and code exchange go through the SSRF-guarded client and must resolve to a public address. [Where the IdP may live](auth/self-hosted-idp.md#where-the-idp-may-live) lists the refused address classes. `GET /v1/identity/settings` returns public metadata plus `client_secret_configured`, never plaintext or ciphertext. An update with an empty `client_secret` keeps the stored secret.

The `tenant_idp` table has forced [RLS](glossary.md#rls) from its first migration ([`0055_tenant_idp.sql`](../migrations/0055_tenant_idp.sql)). Its client secret is envelope-encrypted through `internal/crypto` with tenant-bound authenticated data, so copied ciphertext cannot be opened under another tenant. That needs `PROBECTL_ENVELOPE_KEY` (or the configured enterprise key provider), and a write refuses when encryption is unavailable. A missing or disabled tenant row uses the environment fallback. A present, enabled row that is malformed, unreadable or undecryptable refuses the login and never falls through to another IdP. A login always resolves to one tenant before provider selection. Provider and MSP operators authenticate into the **provider domain** (the management plane), not into tenant data.

**RBAC.** Every `/v1` route declares a required permission key. The wrapped handler returns **401** when the caller is unauthenticated and **403** when the principal lacks the permission, and it checks before the handler runs. The control plane loads effective permissions on every request from the user's role bindings, scoped to the tenant by [RLS](glossary.md#rls), so a role grant or revoke takes effect at once. These permissions guard the routes this page describes:

| Permission        | Granted to (seeded roles)   | Guards |
| ----------------- | --------------------------- | ------ |
| `test.read`       | viewer, editor, admin       | `GET /v1/tests*`, `GET /v1/tests/{id}/path` |
| `test.write`      | editor, admin               | `POST/PUT/DELETE /v1/tests*`, `POST /v1/tests/{id}/path` |
| `agent.read`      | viewer, editor, admin       | `GET /v1/agents*` |
| `agent.write`     | admin                       | `PATCH/DELETE /v1/agents/{id}`, `POST /v1/agents/{id}/revoke` |
| `alert.read`      | viewer, editor, admin       | `GET /v1/alerts*` |
| `alert.write`     | editor, admin               | `POST/PUT/DELETE /v1/alerts*` |
| `incident.read`   | viewer, editor, admin       | `GET /v1/incidents*`, `GET /v1/incident-shares/*`, `POST /v1/incidents/*/shares` |
| `incident.write`  | editor, admin               | `PATCH /v1/incidents/{id}`, `DELETE /v1/incident-shares/{id}` |

The seeded system roles are **admin**, **editor** and **viewer**. [The system roles](admin.md#the-system-roles) in the admin guide holds the full permission list for each, including the differences for the default tenant. `GET /v1/me` requires only authentication, with no specific permission ([`v1.go`](../internal/control/v1.go)).

**Programmatic bearer tokens.** Browser users authenticate with the session cookie. Scripts and the `probectl` CLI can send `Authorization: Bearer <token>` instead. Mint the token with `probectl-control mcp-token --tenant <tenant-uuid> --user <user-uuid> --name <label>` after the user exists through OIDC login or SCIM. The command also takes `--expires-days` (default 90; `0` never expires) and `--scope` ([`mcp.go`](../cmd/probectl-control/mcp.go)). The database stores only a hash of the token (`mcp_tokens`). The token resolves to exactly that user's tenant and effective RBAC permissions. A client can send `X-Probectl-Tenant: <tenant-uuid>` as a tenant assertion, but a mismatched assertion rejects the token and the header never switches tenants ([`auth.go`](../internal/control/auth.go)). Do not use SCIM, OTLP or agent-enrollment tokens for ordinary `/v1` calls: those tokens authenticate only their own subsystem. The `PROBECTL_REQUIRE_MFA` row in [Core settings](#core-settings) states how that key treats bearer tokens.

**Dev mode.** `PROBECTL_AUTH_MODE=dev` bypasses SSO and gives every request an all-permissions principal for the default tenant, with the `X-Probectl-Tenant: <uuid>` override for multi-tenant development. It has three gates. First, the code path exists only in binaries built with `-tags devauth` (`make build-devauth`), and a release binary refuses to start in this mode. Second, `PROBECTL_DEV_AUTH_ACK=i-understand` must be set. Third, the listener must bind loopback (`PROBECTL_HTTP_ADDR=127.0.0.1:…`). When active, the control plane logs at error level and writes an `auth.dev_mode_active` audit event ([`builders.go`](../cmd/probectl-control/builders.go), [`server.go`](../internal/control/server.go)). The CI job `no-devauth-in-release` proves that release binaries contain neither the symbols nor the dev-principal literal ([`ci.yml`](../.github/workflows/ci.yml)), and [Hardening](hardening.md) lists the posture. The test suite installs its own hook in `_test.go` files, which never ship.

### Resource API & CLI

The versioned resource API lives under **`/v1`**, and the full schema is served at `/openapi.json`:

- `GET/POST /v1/tests` and `GET/PUT/DELETE /v1/tests/{id}` create, read, update and delete synthetic tests.
- `GET /v1/agents` and `GET/PATCH/DELETE /v1/agents/{id}`: agents register over mTLS, and the API lists, renames and deregisters them.
- `GET/POST /v1/tests/{id}/path` returns the latest discovered network path for a test and triggers a new discovery. The Path & Topology UI consumes it.

The `probectl` CLI environment keys (`PROBECTL_API_URL`, `PROBECTL_API_TOKEN`, `PROBECTL_TENANT`, `PROBECTL_CA_FILE` and the rest) are in [API lifecycle](#api-lifecycle).

### API lifecycle

`/v1` is the long-term-support (LTS) compatibility line. A compatible field or route can be added at any time. Before an operation is removed, or its meaning changes in an incompatible way, [`openapi.json`](../internal/control/openapi.json) marks it with `deprecated: true` and an `x-probectl-lifecycle` object. The object holds `stage`, `deprecated_at`, `sunset`, `lts_until`, `replacement` and `policy`. The policy text in the object says a deprecated operation stays served for at least **12 months** after `deprecated_at`. `TestDeprecatedOperationsDeclareLifecycle` ([`openapi_test.go`](../internal/control/openapi_test.go)) requires every deprecated operation to carry the object, to match the runtime table, and to keep its dates in order. No test stops a removal that skipped the deprecation step *(unverified: the 12-month rule is policy text, not a gate)*.

The lifecycle wrapper is the outermost layer on a deprecated route, so every answer carries machine-readable headers, including the 401 and 403 the permission check returns, so clients find the retirement date and the replacement without reading release notes:

| Header | Value |
| --- | --- |
| `Deprecation` | the `deprecated_at` date as a structured-field date (`@` and Unix seconds) |
| `Sunset` | the `sunset` date as an HTTP date |
| `X-Probectl-API-Replacement` | the replacement, for example `POST /v1/agents/{id}/revoke` |
| `X-Probectl-API-LTS-Until` | the `lts_until` date |
| `Link` | one entry for the successor operation (`rel="successor-version"`) and one for `/openapi.json` (`rel="deprecation"`) |

Today one operation is deprecated: `DELETE /v1/agents/{id}`. It stays served for metadata deregistration through `2027-06-19`. Use `POST /v1/agents/{id}/revoke` for security offboarding, because that call persists the identity revocation and feeds the live [mTLS](glossary.md#mtls) deny-list ([`apilifecycle.go`](../internal/control/apilifecycle.go)).

Every `/v1` route is **tenant-scoped** through `internal/tenancy` and Postgres [RLS](glossary.md#rls), so a request reads and writes only its own tenant's rows. Authentication and RBAC are real (see [SSO & RBAC](#sso--rbac)): the caller's tenant and effective permissions come from an authenticated session, and each route requires a permission. A test matches the route table against `openapi.json`, so a route without a documented operation fails the build ([`route_coverage_test.go`](../internal/control/route_coverage_test.go)).

#### CLI environment

The `probectl` CLI is the web-parity client. Each setting comes from a flag or from the environment, and a flag wins. The global flags are `--url`, `--token`, `--tenant`, `--ca-file`, `--request-timeout`, `--download-timeout` and `--max-response-bytes`. Put them before the command name. `--session-cookie-file` and `--bundle` are not global: put each after its command, as the table says ([`cli.go`](../internal/cli/cli.go)).

| Variable | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `PROBECTL_API_URL` | `--url` (global) | `https://localhost:8443` | Control plane base URL. Plain `http` is accepted only for a loopback host, and the URL carries no credentials, query or fragment. |
| `PROBECTL_API_TOKEN` | `--token` (global) | (none) | API token, sent as `Authorization: Bearer`. Prefer the variable to `--token` so the token stays out of process arguments. |
| `PROBECTL_TENANT` | `--tenant` (global) | (none) | Tenant UUID, sent as `X-Probectl-Tenant`. |
| `PROBECTL_CA_FILE` | `--ca-file` (global) | the operating system trust store | PEM bundle that verifies the control plane's certificate when a private CA issued it. Verification is never switched off. Go on macOS ignores `SSL_CERT_FILE`, so without this setting the CLI reaches only a control plane whose issuer is in the operating system trust store ([`cli.go`](../internal/cli/cli.go)). An unreadable or non-PEM bundle fails the first request with the reason. |
| `PROBECTL_SESSION_COOKIE_FILE` | `--session-cookie-file` (after the command) | (none) | Owner-only file that holds the tenant user's session cookie from an OIDC sign-in; the server checks further authority such as MFA. Every command that needs a tenant user session reads it: `audit reveal`; `provider consent`, `decide-consent` and `revoke-consent`; `routing-transfer propose`, `approve` and `withdraw`; and the `remediation` commands `flowspec-propose`, `flowspec-approve`, `flowspec-withdraw`, `diversion-propose` and `diversion-approve`. It takes precedence over the bearer token for those requests, and the command refuses to send the request without it. The file must be a regular file, not a symlink, with mode `0600` and 1 to 4096 bytes, and the cookie must hold no whitespace or control characters ([`audit.go`](../internal/cli/audit.go)). |
| `PROBECTL_LOCALE` | (none) | `en` | Language tag for CLI help and API error messages, such as `es` or `es-MX`. An unsupported tag falls back to `en`. |
| `PROBECTL_CLI_REQUEST_TIMEOUT` | `--request-timeout` (global) | unset: the route default | Positive duration for one request; see [Request time limits](#request-time-limits). |
| `PROBECTL_CLI_DOWNLOAD_TIMEOUT` | `--download-timeout` (global) | `15m` | Positive duration for a streamed download. |
| `PROBECTL_CLI_MAX_RESPONSE_BYTES` | `--max-response-bytes` (global) | `33554432` | Positive byte limit for one buffered success response. |
| `PROBECTL_INSTALL_BUNDLE` | `--bundle` (after `install`) | (none) | Directory of the extracted deployment bundle, for `probectl install`. The bundle's `./probectl` launcher sets it. |

API error `code` values stay stable and machine-readable; only the human message is localized. In `en` the CLI prints the server's own message, which says what to fix, as the console shows it. In other locales it prints the localized message for the `code`. When the error carries a `request_id`, the CLI prints it too, for support and debugging.

For `probectl install`, `PROBECTL_TENANT` must equal the tenant in the generated plan. `PROBECTL_API_TOKEN` must permit minting tenant-local agent tokens, reading agents, and reading the telemetry the install deploys. `install run` writes one mode-0600, single-use [enrollment token](glossary.md#enrollment-token) file per sensor into an owner-only directory outside the plan. It passes that directory to its Ansible child process and strips every other `PROBECTL_*` variable from the child's environment. The installer reads the token at execution time and hands it to the sensor's `enroll` command on standard input. `--bundle DIR` overrides `PROBECTL_INSTALL_BUNDLE`. See [Install probectl](ops/install-front-door.md).

#### Request time limits

A CLI request gives up after 15 seconds by default. The server runs some routes longer and lifts its own write deadline for them, and the CLI gives each of those routes the same budget ([`cli.go`](../internal/cli/cli.go), `longRequests`):

| Operation | CLI budget |
| --- | --- |
| Any other request | 15 seconds |
| Export and other streamed downloads | 15 minutes (`--download-timeout`) |
| Tenant or subject erasure (`POST /v1/lifecycle/erase`, `POST /v1/lifecycle/subjects/erase`, `tenant erase`) | 15 minutes |
| Tenant provisioning (`provider create-tenant`, `tenant create`) | 5 minutes |
| Path discovery (`test path <id> --body`) | 150 seconds |
| `ai ask` | 90 seconds |
| Counter-backed `capacity-agreements check`, `capacity forecast`, incident `impact`, `verdict` and evidence `export`, and the change-effects read (`GET /v1/changes/{id}/effects`) | 75 seconds |
| `dashboard-report generate`, incident `draft` | 5 minutes 15 seconds |

The 75-second budget is the server's default one-minute calculation admission plus 15 seconds for delivery. The 5 minute 15 second budget is the default report operation timeout (`PROBECTL_REPORT_OPERATION_TIMEOUT`, `5m`) plus 15 seconds. For the counter-backed routes, the server's write deadline follows the admitted execution deadline plus 15 seconds. If you raise a server execution budget, raise the CLI request timeout to cover that budget and delivery. `PROBECTL_HTTP_WRITE_TIMEOUT` sets the server's ordinary write timeout; the long routes keep their own budgets above it.

Size the client limits for the workload the server runs:

- `--request-timeout` (`PROBECTL_CLI_REQUEST_TIMEOUT`) sets one positive finite deadline for every request. Unset keeps the route budgets above.
- `--download-timeout` (`PROBECTL_CLI_DOWNLOAD_TIMEOUT`) sizes streamed downloads on their own. A streamed download writes its body straight to the output and does not use the response buffer limit.
- `--max-response-bytes` (`PROBECTL_CLI_MAX_RESPONSE_BYTES`) sizes the complete buffered success response. Raise it only as far as the client has memory to buffer. The CLI refuses a value larger than the host can represent.
- The CLI refuses zero or a negative value and never reads it as unlimited. Error envelopes keep a separate 1 MiB limit.

TLS, authentication, tenant scope, redirect and signed-export checks still apply. Offline `help` and `version` need no usable server and no valid limit settings. For example, a report operation the server admitted for 120 seconds can run with `probectl --request-timeout 150s --json dashboard-report generate --body-file report.json`.

#### Terminal surface and credential-bearing bodies

The terminal-native product surface is the CLI. There is no separate committed TUI mode today; if one is added later it must be declared in the surface catalog and backed by its own parity tests. For automation, use `--json`. A parity test checks both the tenant `/v1` and the provider `/provider/v1` JSON APIs: every operation needs a named CLI command or a documented none-by-design exception ([`parity_test.go`](../internal/cli/parity_test.go)).

Credential-bearing payloads need `--body-file <0600-file|->`, and the CLI rejects inline `--body` before it sends any request. That covers provider bootstrap, enrollment and login, NMS source configuration (`nms-import configure-source`) and NMS export page capture (`nms-import export-page`), including when you call them through `probectl api` (`POST /v1/nms-imports/sources` and `POST /v1/nms-imports/{id}/export-pages`). Use `PROBECTL_API_TOKEN` rather than `--token` for the provider bearer token that results, so it stays out of process arguments.

#### Journey commands

These journeys have CLI coverage today:

| Operator journey | CLI command family | Primary API path |
| ---------------- | ------------------ | ---------------- |
| Incident triage, cited sharing, and tenant-local journal | `probectl incident list\|get\|changes\|journal\|journal-append\|cis\|share\|shared\|share-revoke` | `/v1/incidents*`, `/v1/incident-shares/*` |
| Alert review and response | `probectl alert active\|ack\|silence` | `/v1/alerts*` |
| Topology and path investigation | `probectl topology show\|whatif` plus `probectl test path <id>` | `/v1/topology*`, `/v1/tests/{id}/path` |
| Ask and [RCA](glossary.md#rca) (root cause analysis) answer, with a local Markdown handoff | `probectl ai ask "a question"`, or `--body JSON` for the whole answer as JSON; add `--handoff` for the versioned point-in-time artifact | `/v1/ai/ask` |
| Whether a remote AI model or an MCP client may receive this tenant's data | `probectl ai consent\|set-consent` | `/v1/ai/consent` |
| Human-gated remediation review | `probectl remediation list\|get\|create\|approve\|reject` | `/v1/remediation/proposals*` |
| Live detection rules (defaults + overlay) | `probectl threat rules` | `/v1/threat/rules` |
| SLO and cost posture | `probectl slo list\|export\|definitions\|get\|create\|update\|delete`, `probectl cost summary` | `/v1/slos*`, `/v1/cost/summary` |
| Tenant lifecycle portability and erasure | `probectl lifecycle export --redact`, `probectl lifecycle erase --body JSON` | `/v1/lifecycle*` |
| Tenant identity-provider settings | `probectl identity settings\|set-settings` | `/v1/identity/settings` |
| Incumbent NMS import capture and review | `probectl nms-import configure-source\|disable-source\|start-live\|advance\|rows\|dry-run\|poll-proposals\|poll-target-preview\|alert-target-preview\|alert-target-apply\|review-choices\|finalize-review\|verify-before-apply\|apply\|config-export` | `/v1/nms-imports/*` |

The NMS import commands bind a configured LibreNMS source to a tenant [routing context](glossary.md#routing-context). [NMS import](nms-import.md) owns the whole flow: the source body file and its fields, the inert capture plan, the `advance` stages up to `sealed`, the redacted rows, the `409` and `503` answers, the permissions and the 100-row apply limit.

```bash
probectl test list
probectl test create --name edge-dns --type icmp --target 1.1.1.1 --interval 30
probectl test delete <id>
probectl agent list
probectl incident list --query status=open
probectl --json incident journal <id>
probectl incident journal-append <id> --body '{"kind":"note","body":"Operator hypothesis"}'
probectl topology show
probectl alert active
probectl ai ask --body '{"question":"Why is WAN loss high?","subject":{"incident_id":"inc_123"}}'
probectl ai ask --handoff --body '{"question":"Why is WAN loss high?","subject":{"incident_id":"inc_123"}}' > ask-handoff.md
probectl remediation list
probectl slo list
probectl lifecycle export --redact > tenant-export.tar.gz
probectl --json cost summary      # machine-readable output
probectl api GET /v1/fairness     # raw escape hatch for JSON APIs
```

### eBPF host agent

The eBPF agent watches a host's network from inside the Linux kernel. It sees which processes talk to which services without you instrumenting anything. It is **observe-only**: it never blocks or modifies traffic. Like the canary agent, its real config is a **YAML file** (`-config` or `PROBECTL_EBPF_CONFIG`), limited to 1 MiB before YAML decoding. `PROBECTL_EBPF_*` environment variables override single fields, and the agent ignores an environment number or duration that does not parse. See [`deploy/agent/probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml) and [`ebpf-agent.md`](ebpf-agent.md). The build includes the in-kernel loader only with the `ebpf` build tag. Without it, or in tests, point `fixture_path` at a recording to replay.

The central idea in the keys below: **capture of [L7](glossary.md#l4-and-l7) (application-layer) plaintext is off, and it stays off until three separate statements are made**. Turn it on (`L7_CAPTURE`), name the tenant that consents (`L7_CONSENT_TENANT`), and list the exact workloads (`L7_SCOPE`). If any one is missing, the kernel copies no payload. This is the fail-closed posture for the most sensitive thing the agent can do. [Reading TLS plaintext is off by default and triple-gated](ebpf-l7-capture.md#reading-tls-plaintext-is-off-by-default-and-triple-gated) owns how the three gates work. With `L7_CAPTURE=true`, an empty consent tenant or an empty scope makes the agent refuse to start. A consent tenant that differs from `TENANT_ID` starts the agent with capture off.

| Variable                     | Default     | Description                                                     |
| ---------------------------- | ----------- | -------------------------------------------------------------- |
| `PROBECTL_EBPF_CONFIG`         | (none)      | path to the YAML config (`-config` flag overrides)             |
| `PROBECTL_EBPF_TENANT_ID`      | (required)  | the tenant the agent stamps on every flow. The agent refuses to start without it |
| `PROBECTL_EBPF_HOST`           | OS hostname | observing host name, carried as each record's `host`. Also the `agent_id` fallback when no collector identity is set (single-node lightweight mode only) |
| `PROBECTL_EBPF_AGENT_ID`       | (none)      | the registered collector identity every record carries as `agent_id`: the ID minted by `register-collector -plane ebpf` or `POST /v1/collectors/register`. The control plane checks the (tenant, `agent_id`) pair against the tenant's registry before it accepts a batch, so the control plane rejects every batch from an unregistered identity ([Tenant binding](ebpf-agent.md#tenant-binding-and-the-path-to-the-control-plane)). Printable, no whitespace, at most 128 bytes. Required with `PROBECTL_EBPF_CONTROL_PLANE_GRPC_ADDR` |
| `PROBECTL_EBPF_BUS_MODE`       | *(required)* | `nats` \| `kafka`, or `memory` to try the agent without sending anything, as for the flow, device and endpoint agents. The agent refuses to start without a mode, or with any other value ([`config.go`](../internal/ebpf/config.go)). NATS and Kafka modes need brokers. |
| `PROBECTL_EBPF_BUS_BROKERS`    | (none)      | comma-separated Kafka brokers (kafka mode)                     |
| `PROBECTL_EBPF_BUS_NAMESPACE`  | (none)      | publish on this tenant's siloed bus lane (`probectl.<ns>.ebpf.flows`) instead of the shared topic; for per-tenant-namespaced (siloed) deployments. A malformed value refuses agent start |
| `PROBECTL_EBPF_CONTROL_PLANE_GRPC_ADDR` | (none) | the control plane's agent gRPC listener (`host:port`): the agent's mTLS **policy channel**. Over it the agent fetches its tenant's L7 capture redaction floor and reports its capture posture. It carries policy only; flows still go to the bus. **Required for consented live L7 capture.** When it is unset, the agent refuses consented live capture (`probectl_ebpf_l7_capture_channel_refused` = 1), and the chart refuses `l7Capture.enabled` without `controlPlane.grpcAddr`. Setting it also requires `AGENT_ID`, `ROTATE_URL`, `CERT_FILE`, `KEY_FILE` and `CA_FILE`, or the agent refuses to start. The recorded fixture replay needs no channel |
| `PROBECTL_EBPF_CONTROL_PLANE_CERT_FILE` | (none) | the agent's client certificate, which is its registered eBPF-collector identity: [SPIFFE](glossary.md#spiffe) `spiffe://probectl/tenant/<t>/ebpf/<agent_id>`. The agent listener admits that identity to the L7 policy calls only, never as a synthetic agent. Required with `GRPC_ADDR`; its tenant and agent ID must equal `TENANT_ID` and `AGENT_ID`. Issued by `POST /v1/collectors/register` (or `register-collector`) with `plane=ebpf` and a `csr_pem`; the listener refuses an agent-plane SVID on the policy calls. The agent reloads it on every handshake, so an in-place renewal needs no restart |
| `PROBECTL_EBPF_CONTROL_PLANE_KEY_FILE` | (none) | the private key for that certificate. You generate it on the agent host, and the agent never sends it anywhere. Required with `GRPC_ADDR`. It must sit in the same directory as `CERT_FILE` under a different file name, because the agent rotates the two as one unit |
| `PROBECTL_EBPF_CONTROL_PLANE_CA_FILE` | (none) | the CA bundle the agent verifies the control plane's listener certificate against. Required with `GRPC_ADDR`; there is no plaintext or unverified agent channel |
| `PROBECTL_EBPF_CONTROL_PLANE_ROTATE_URL` | (none) | the control plane's `https://` API base URL. **Required with `GRPC_ADDR`.** The channel certificate is short-lived (the enrollment leaf lifetime, 24 h), so the agent renews it at two thirds of its lifetime through `POST /enroll/agent/rotate`, proving possession of the current key over a [CSR](glossary.md#csr) (certificate signing request) for a new key it generates on the host. The agent replaces `CERT_FILE` and `KEY_FILE` as one unit and keeps the reply's agent-CA bundle beside them as `ca.pem`, so the two files must be writable and in one directory ([how the swap works](ebpf-agent.md#tenant-binding-and-the-path-to-the-control-plane)). The agent verifies the API against `CA_FILE`, and refuses a renewed certificate that does not carry the same eBPF identity. It retries a failed renewal every minute and counts it in `probectl_ebpf_control_plane_cert_rotation_failures_total` |
| `PROBECTL_EBPF_CONTROL_PLANE_IDENTITY_SEED_DIR` | (none) | optional directory that holds the registered identity (`cert.pem`, `key.pem`), for example a read-only Secret mount. At start the agent installs it as `CERT_FILE` and `KEY_FILE` when those are missing, do not load as one pair (a torn write), name another identity, or expire sooner than the seed. A fresh registration therefore takes effect, and the seed never overwrites a rotated certificate. The chart sets it |
| `PROBECTL_EBPF_CONTROL_PLANE_SERVER_NAME` | (none) | the TLS server name to verify, when it differs from the host in `GRPC_ADDR` |
| `PROBECTL_EBPF_CONTROL_PLANE_POLICY_INTERVAL` | `5m` | how often the agent re-reads the floor and re-reports its posture: `0` (the 5-minute default) or at least `30s`. The agent enforces the 30-second minimum only when `GRPC_ADDR` is set. What the agent does when the floor tightens, loosens or cannot be read is in [The tenant's redaction floor](ebpf-l7-capture.md#the-tenants-redaction-floor). The control plane rate-limits posture reports per agent (a burst of 5, one more per 10 s) and caches each tenant's floor for 30 s |
| `PROBECTL_EBPF_FIXTURE_PATH`   | (none)      | replay recorded flows instead of loading eBPF (no-kernel path). Maximum 8 MiB; the agent rejects an oversized fixture at startup |
| `PROBECTL_EBPF_FIXTURE_REPLAY` | `0` (once)  | with `PROBECTL_EBPF_FIXTURE_PATH`, replay the recording again about every interval (a duration such as `60s`, at least the flush interval) so a sample producer keeps reporting like a live agent. Each wait varies by up to three quarters either way, because a recording repeated on the dot looks like malware calling home and raises a beaconing alert; `0` replays it once and exits. The evaluation stack sets `60s` |
| `PROBECTL_EBPF_L7_FIXTURE_PATH` | (none)     | replay recorded L7 events (no-kernel L7 path). Maximum 8 MiB; the agent rejects an oversized fixture at startup |
| `PROBECTL_EBPF_RING_BUFFER_BYTES` | `16777216` | size of the L4 flow kernel-to-userspace ring buffer (the fixed-size queue the kernel fills and the agent drains; 16 MiB; live loader only). `0` means the default. A bigger buffer absorbs bigger flow bursts at the cost of memory. The agent rounds it up to the next power of two at load. **Capped at 268435456 (256 MiB)**; a larger value fails validation |
| `PROBECTL_EBPF_L7_RING_BUFFER_BYTES` | `16777216` | size of the TLS/plaintext L7 chunk ring buffer (`tls_chunks`, 16 MiB default; live `ebpf` build only). It is separate from the L4 flow ring because L7 chunk bursts and flow bursts are different queues. Rounded and capped like `PROBECTL_EBPF_RING_BUFFER_BYTES` (**capped at 268435456 (256 MiB)**) |
| `PROBECTL_EBPF_LIBSSL`         | (auto)      | explicit OpenSSL/BoringSSL-compatible `libssl` path for TLS-plaintext L7 capture. A uprobe is a kernel hook the agent attaches to a library function. When unset, the live loader auto-discovers installed `libssl.so.*` and `libgnutls.so.*` libraries (`ebpf` build) |
| `PROBECTL_EBPF_L7_CAPTURE`     | `false`     | master switch: live TLS-plaintext capture is off by default. Only the exact value `true` turns it on, and `true` alone is **not** enough; the consent tenant and scope below are also required |
| `PROBECTL_EBPF_L7_CONSENT_TENANT` | (none)   | the explicit per-tenant consent. It must equal this agent's bound tenant ID exactly, or capture stays off |
| `PROBECTL_EBPF_L7_SCOPE`       | (none)      | the explicit workload opt-in: comma-separated `pid:<n>`, `exe:/abs/path` and `cgroup:/abs/cgroup-dir` entries (a cgroup is the Linux control group that holds a container's processes). The kernel program drops every other process before it copies a byte. Host-wide capture is deliberately not expressible. Container and pod scoping is the `cgroup:` form, because a container is a cgroup. The agent re-resolves `exe:` entries every 10 s, so restarts stay in scope |
| `PROBECTL_EBPF_L7_REDACTION` | `metadata` | requested redaction: `metadata`, `headers`, `length` or `full`; empty means `metadata`. Live capture and fixture replay reduce `metadata` and `headers` to effective `length` (zero plaintext and no parsed L7 calls) because their chunk boundaries cannot prove header framing. The agent reports the effective mode; active live capture exposes `probectl_ebpf_l7_payload_suppressed`. `headers` and `full` remain tenant-floor opt-ins; the regulated profile refuses `full`. See [Redaction is layered, and defaults closed](ebpf-l7-capture.md#redaction-is-layered-and-defaults-closed) |
| `PROBECTL_EBPF_L7_KERNEL_WINDOW` | `0` | accepted for compatibility within 128–4095 (`0` = no override), but cannot reopen live `metadata` or `headers` plaintext. Live `length`, `metadata`, and `headers` force zero bytes; consented `full` forces 4095. An unprogrammed kernel also ships no plaintext |
| `PROBECTL_EBPF_L7_IDENTITY_HEADER_FRAGMENTS` | built-ins | comma-separated extra header-name fragments whose values are identity-like and that the agent zeroes in `headers` mode (`metadata` zeroes every non-framing header value regardless). The built-ins already cover `user`, `email`, `subject`, `employee`, `account`, `customer`, `session` and `person`; use this key for local names such as `member`, `viewer` or `operator` |
| `PROBECTL_EBPF_L7_HASH_ALL_HEADER_VALUES` | `false` | when `true`, the agent replaces every non-denied header value in `headers` mode (ignored under `metadata`, which zeroes them) with a length-preserving `sha256:` fingerprint. The agent still zeroes secret and identity-like header values, so this is for correlation without raw header-value retention |
| `PROBECTL_EBPF_PROC_ROOT`      | `/proc`     | procfs root for process and cgroup enrichment                  |
| `PROBECTL_EBPF_L7_HOST_ROOT`   | (none)      | where the node's filesystem appears inside the agent container, when TLS capture must attach a uprobe to the node's own libssl rather than the container's. It must be an absolute path (the chart mounts `/host`). Discovery looks under it for the library and accepts any regular file, executable or not; when the default uprobe attach refuses a library without an execute bit, the agent falls back to a tracefs uprobe ([TLS library uprobe coverage](ebpf-l7-capture.md#tls-library-uprobe-coverage)). Empty means look only inside the container |
| `PROBECTL_EBPF_FLUSH_INTERVAL` | `10s`       | periodic flow/service-map emission and idle-prune cadence. The agent also flushes early when its bounded raw-flow or L7-call queue fills. It must be greater than zero |
| `PROBECTL_EBPF_MAX_SERVICE_EDGES` | `50000`  | cap on live service-map edges; the agent evicts the least recently seen edge past the cap. `0` = unbounded (lightweight and test only) |
| `PROBECTL_EBPF_MAX_BATCH_BYTES` | `786432` | per-record bound for one published `FlowBatch`. The service map is a cumulative snapshot that travels with every flush, so an unbounded record outgrows the bus's per-message limit on a busy host. A code comment gives the Kafka limits as 1,000,012 bytes client-side and 1 MiB at the broker *(unverified here: no test proves them)*, after which the bus rejects every flush asynchronously. A flush above the bound splits into several records that together carry exactly the flush. `0` = unbounded (lightweight and test only). The agent logs undelivered records at ERROR (`ebpf publish FAILED`, with the bus's reason) and counts them in `publish_failures_total`. They also take the readiness probe down until a flush delivers cleanly |
| `PROBECTL_EBPF_MAX_L7_CONNS`   | `8192`      | cap on live L7 per-connection trackers; the agent evicts the oldest-seen connection past the cap. `0` = unbounded |
| `PROBECTL_EBPF_L7_CONN_IDLE_TTL` | `5m`      | the agent abandons a connection or edge idle longer than this on the flush ticker. Connection IDs have no socket-close signal yet, so this sweep bounds the maps |
| `PROBECTL_EBPF_SPOOL_DIR` | (none) | absolute directory (YAML `spool_dir`). A flush the bus did not take, during an outage or as the agent stops, is written there as an owner-only file with an fsync. Every later flush, and the next start, delivers it before new data until the bus takes it. It goes through the same tenant check, record bound and publish verification, and L7 calls are minimized again under the capture mode current at replay. A batch naming another tenant is kept as `.rejected` and never published. The service map in a batch replays only before the new process has published its own. Delivery is at-least-once: a batch whose bus flush timed out after some records landed may arrive twice. The spool holds at most 64 MiB. The packaged config and the agent chart (`flushSpool.*`, an `emptyDir` that survives a container restart) set it. Empty holds undelivered flushes in memory instead, up to 8,192 flows and 4,096 L7 calls, and loses them when the agent stops; `publish_failures_total` counts each failed flush |
| `PROBECTL_EBPF_HEALTH_STATE_DIR` | (none)    | write `live.json` and `ready.json` health state files for exec probes. The Helm [DaemonSet](glossary.md#daemonset) sets this from `health.stateDir` by default, so probes work without opening a plaintext listener. Each state file is limited to 16 KiB, and the agent fails closed on an oversized file before decoding |
| `PROBECTL_EBPF_HEALTH_ADDR`    | (none)      | legacy plaintext health listener setting. Any nonempty value now refuses agent startup; migrate to `PROBECTL_EBPF_HEALTH_STATE_DIR` and the exec `healthcheck` probes. Helm refuses `health.mode=http` even with the old plaintext acknowledgment |
| `PROBECTL_EBPF_LOG_LEVEL`      | `info`      | `debug` \| `info` \| `warn` \| `error`                         |
| `PROBECTL_EBPF_LOG_FORMAT`     | `json`      | `json` \| `text`                                               |

The agent publishes flows and service edges to `probectl.ebpf.flows` (`ebpfv1.FlowBatch`, tenant-keyed). The live loader needs a Linux kernel with [BTF](glossary.md#btf) (version 5.8 or later; BTF is the type metadata that modern kernels embed, which lets one compiled eBPF program adapt itself to many kernel versions instead of being rebuilt per machine) and `CAP_BPF` and `CAP_PERFMON`. See [`ebpf-agent.md`](ebpf-agent.md).

#### Kubernetes inventory collector

The optional `kubernetes_inventory` YAML block enables one authorized namespace per collector. Bind the collector to its routing context, then create the cluster and namespace assignment with `POST /v1/entity-contexts/{context_id}/kubernetes-inventory-sources`. Use the returned source ID as `binding_id`. The evidence certificate must name the same `tenant_id` and registered `agent_id` as the eBPF configuration. The collector submits stable ownership intervals through the agent evidence listener. To revoke the assignment, send `DELETE /v1/entity-contexts/{context_id}/kubernetes-inventory-sources/{id}`.

Use one collector process per source binding. Run `probectl-ebpf-agent --inventory-only --config /etc/probectl/ebpf-agent.yaml` in an unprivileged, single-replica Deployment with the `Recreate` strategy. `--inventory-only` refuses to start without a `kubernetes_inventory` block. Use a namespace service account, and mount the evidence client certificate, private key and listener CA from a read-only Secret. The [entity evidence enrollment](entity-registry.md) instructions describe issuing the separate `plane=entity` identity.

The same source operations are available as `probectl entities kubernetes-source-assign <context-id> --body-file source.json` and `probectl entities kubernetes-source-revoke <context-id> <source-id>`. Use the same stable `cluster_id` for every source in a cluster. OpenTelemetry uses the UID of the `kube-system` namespace for `k8s.cluster.uid`; an operator can supply that value while granting collectors access only to their own namespaces ([OpenTelemetry Kubernetes attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/k8s/)).

Grant the Kubernetes service account `list` and `watch` within that namespace for Pods, Services, EndpointSlices, Deployments, ReplicaSets, DaemonSets, StatefulSets, Jobs, CronJobs and ReplicationControllers.

| YAML key | Default | Description |
| --- | --- | --- |
| `namespace` | Required | Kubernetes namespace authorized by the inventory binding. |
| `binding_id` | Required | ID (a UUID) of the operator's Kubernetes inventory source assignment. |
| `api_server` | In-cluster API | HTTPS API origin. Uses `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` when empty. |
| `token_file` | Service-account volume | Path to the projected bearer token, read again for each request. |
| `ca_file` | Service-account volume | CA bundle for verifying the Kubernetes API. |
| `interval` | `15s` | Minimum delay between inventory snapshots. Explicit values must be at least `1s`. Kubernetes watch progress can delay publication on quiet resources. |
| `evidence_grpc_addr` | Required | Address of the control plane's agent evidence listener. |
| `evidence_cert_file` | Required | Evidence-only client certificate for this collector. |
| `evidence_key_file` | Required | Private key for that certificate. |
| `evidence_ca_file` | Required | CA bundle for verifying the evidence listener. |
| `evidence_server_name` | Host in `evidence_grpc_addr` | TLS hostname override when needed. |
| `evidence_rotate_url` | (none) | The control plane's `https://` API. The collector renews its evidence certificate there at two thirds of its lifetime and replaces the two files, so their directory must be writable. Empty leaves renewal to you: the certificate lasts at most a day. |
| `evidence_identity_seed_dir` | (none) | A read-only directory, such as a mounted Secret, with the `cert.pem` and `key.pem` from registration. The collector copies them to `evidence_cert_file` and `evidence_key_file` unless those already hold a later certificate of the same identity. |

The block also requires `agent_id` at the top level of the eBPF configuration. A block without a registered collector, a valid namespace, a binding ID and the evidence address, certificate, key and CA refuses to start.

An incomplete watch or a disputed Pod address leaves a coverage gap. Ordinary flow collection continues independently of the inventory capture.

For Flow Explorer, set `flow_clock_error_ms` in the source assignment to the measured upper bound on the difference between the flow exporter's event clock and the inventory collector's clock. Leave it unset if the bound is unknown. Use a new assignment if the bound changes. Explorer uses the largest configured bound among the current inventory sources in the routing context, and it requires the exporter to have an authenticated capture for the original flow. The entire flow event interval, including clock uncertainty, must fit inside a proven ownership interval ([Flow exporter capture configuration](flow-routing-and-peering.md#original-routing-capture-references--implementation-preview)).

The `src_k8s_*` and `dst_k8s_*` fields expose cluster, namespace, Pod, workload and Service identity in Flow Explorer. They require current `entities.read` and `flow.read` access to the contributing sources. A Service VIP can identify the Service. A Pod IP can identify the Pod and its proven controller chain. Missing original timing, conflicting assignments and uncovered intervals produce blank dimensions. Rollups cannot recover these raw event-time dimensions. Kubernetes evidence ages out with the derived identity retention policy.

In Topology, select the collector's routing context and enable **Show Kubernetes inventory**. Nodes carry the observed cluster, namespace and time. Controller ownership and Service backend edges describe Kubernetes inventory at that time. The CLI accepts the same options with `probectl topology show --query context_id=<uuid> --query include_kubernetes=true`. Use `--query at=<RFC3339>` for a historical instant. The native MCP `topology_kubernetes` tool takes `context_id` and an optional `at` under the same current tenant, collector and source authorization.

#### Kubernetes rollout evidence

Two optional parts let a rollout verify which image the agents' Pods run ([Verify the image of agents in Kubernetes](ops/fleet-rollout.md#verify-the-image-of-agents-in-kubernetes)). The agent chart sets both from `rolloutEvidence.kubernetes`.

- **In each agent**, the `rollout_evidence` YAML block shows the control plane the token of the Pod the agent runs in, over `control_plane.grpc_addr`. It has no environment form.
- **In one collector**, `probectl-ebpf-agent --rollout-evidence-only` uses the `kubernetes_inventory` block above to report the agents' Pods in its namespace. It uploads no inventory, and its service account needs only `list` on Pods. It reports the Pods that carry the label `probectl.dev/agent-id`, and of those only their name, UID, readiness and the image digest of the container named `agent`.

| `rollout_evidence` key | Default | Description |
| --- | --- | --- |
| `token_file` | Required | A projected service-account token with the audience `probectl-rollout`, read again each time. |
| `interval` | `1m` | How often the agent shows it. At least `10s`; the control plane counts a proof for five minutes. |

#### Agent→bus TLS/SASL (eBPF, endpoint, flow, and device agents)

When a telemetry agent publishes straight to the bus, its broker connection takes the same hardening keys as the control plane's `PROBECTL_BUS_*` set, under the agent's own prefix: `PROBECTL_EBPF_BUS_*` here, and likewise `PROBECTL_ENDPOINT_BUS_*`, `PROBECTL_FLOW_BUS_*` and `PROBECTL_DEVICE_BUS_*` for the agents below. TLS encrypts the broker hop. SASL (Simple Authentication and Security Layer) is Kafka's authentication layer on top of it: a username and password proven either directly (`plain`, safe only inside TLS) or through SCRAM (Salted Challenge Response Authentication Mechanism: `scram-sha-256` or `scram-sha-512`).

The policy fails closed. A `kafka` or `nats` bus without TLS refuses to start unless the explicit dev-only plaintext flag is set ([`security.go`](../internal/bus/security.go)). With an empty mechanism, Kafka ignores any SASL user and password ([`security.go`](../internal/bus/security.go)). The agent refuses an unknown SASL mechanism, a mechanism without both user and password, and a client certificate without its key (or the reverse). A direct `nats` collector additionally requires TLS, a nonempty `t-<tenant-slug>` namespace, the matching `tenant-<namespace>` broker user and a password; neither the plaintext override nor the control login works. The canary agent has no bus keys: it talks gRPC with mTLS to the control plane, which publishes on its behalf.

| Suffix (append to the agent's prefix) | Default | Meaning |
| --- | --- | --- |
| `_BUS_TLS_ENABLED` | `false` | TLS to the brokers. **Required** in `kafka` and `nats` mode unless `_BUS_ALLOW_PLAINTEXT` is set. Only the exact value `true` enables it |
| `_BUS_TLS_CA_FILE` | (none) | private CA bundle for the brokers |
| `_BUS_TLS_CERT_FILE` / `_BUS_TLS_KEY_FILE` | (none) | client certificate and key (broker mTLS); set both or neither. A network bus needs this pair or usable broker user/password |
| `_BUS_SASL_MECHANISM` | (none) | `plain` \| `scram-sha-256` \| `scram-sha-512`; Kafka requires a mechanism for user/password, while NATS accepts `plain` or empty |
| `_BUS_SASL_USER` / `_BUS_SASL_PASSWORD` | (none) | SASL credentials. The agents read these as literal environment values; the secret-reference schemes are a control-plane feature |
| `_BUS_ALLOW_PLAINTEXT` | `false` | **dev only**: allow a plaintext broker (the dev compose stack). Production never sets this. Only the exact value `true` enables it |
| `_BUS_MAX_BUFFERED` | `0` (= built-in bound `65536`) | async-producer in-flight bound. A full buffer sheds and counts new records and never blocks. A non-numeric value means the default, and the maximum is `10000000` |

### Endpoint / DEM agent (`probectl-endpoint`)

[DEM](glossary.md#dem) (digital experience monitoring) means measuring the experience from a person's own device. This agent runs on an end-user's laptop (Linux, macOS or Windows), measures their actual last-mile experience, and works out whether a slowdown is the WiFi, the ISP or the network. Because it sits on a personal device, its defaults are **privacy-first**. It collects the WiFi name and the gateway (useful, low-risk) but **not** the access-point MAC or public hop IPs, which can geolocate a person, and it discloses exactly what it collects on every start. It reads a YAML config (default path `PROBECTL_ENDPOINT_CONFIG`), limited to 1 MiB before YAML decoding, and `PROBECTL_ENDPOINT_*` environment variables override it. See [`endpoint-dem.md`](endpoint-dem.md).

| Variable                              | Default        | Meaning                                                          |
| ------------------------------------- | -------------- | ---------------------------------------------------------------- |
| `PROBECTL_ENDPOINT_CONFIG`              | (none)         | path to the YAML config (`-config` flag overrides)               |
| `PROBECTL_ENDPOINT_TENANT_ID`           | (required)     | the tenant the agent stamps on every result. The agent refuses to start without it |
| `PROBECTL_ENDPOINT_AGENT_ID`            | OS hostname    | device identifier in the fleet                                   |
| `PROBECTL_ENDPOINT_BUS_MODE`            | *(required without a control channel)* | `nats` (durable lightweight) \| `kafka`, or `memory` to try the agent without sending anything. A `nats` or `kafka` bus needs brokers                                              |
| `PROBECTL_ENDPOINT_BUS_BROKERS`         | (none)         | comma-separated brokers (`nats` and `kafka` modes)               |
| `PROBECTL_ENDPOINT_BUS_NAMESPACE`       | (none)         | publish on this tenant's siloed bus lane instead of the shared topic (siloed deployments). A malformed value refuses start |
| `PROBECTL_ENDPOINT_CONTROL_ADDR`         | (none)         | `control.address`, the operator's mTLS agent listener as `host:port` |
| `PROBECTL_ENDPOINT_ENROLLMENT_URL`      | (none)         | `control.enrollment_url`, the operator's HTTPS API origin (no path, query or credentials) used for device certificate rotation |
| `PROBECTL_ENDPOINT_IDENTITY_DIR`         | (none)         | `control.identity_dir`, the device's pre-enrolled certificate, key and server CA directory |
| `PROBECTL_ENDPOINT_INTERVAL`            | `60s`          | how often a sample is collected. It must be greater than zero    |
| `PROBECTL_ENDPOINT_TARGETS`             | (none)         | comma-separated absolute HTTPS URLs without credentials or fragments (at most 32, each at most 2048 bytes). The first target's host drives the last-mile trace; all targets drive the session probes. Plaintext or malformed targets refuse startup. **No external hosts ship by default.** An agent with no configured targets probes nothing off the device (local Wi-Fi and gateway only) until you set your own |
| `PROBECTL_ENDPOINT_MAX_HOPS`            | `20`           | last-mile trace hop cap                                          |
| `PROBECTL_ENDPOINT_COLLECT_SSID`        | `true`         | retain the WiFi network name (SSID)                              |
| `PROBECTL_ENDPOINT_COLLECT_BSSID`       | `false`        | retain the access-point MAC (BSSID), which is geolocatable personal data; off by default |
| `PROBECTL_ENDPOINT_COLLECT_GATEWAY_IP`  | `true`         | retain the (private) default-gateway address                    |
| `PROBECTL_ENDPOINT_COLLECT_PUBLIC_HOPS` | `false`        | retain public last-mile hop IPs (which reveal ISP and geography); off by default |
| `PROBECTL_ENDPOINT_LOG_LEVEL`           | `info`         | `debug` \| `info` \| `warn` \| `error`                           |
| `PROBECTL_ENDPOINT_LOG_FORMAT`          | `json`         | `json` \| `text`                                                 |

The agent publishes results (WiFi, gateway, last-mile and session signals, plus the attribution verdict) to `probectl.endpoint.results` (`resultv1.Result`, tenant-keyed), and they flow through the same pipeline as every other canary. The agent **discloses exactly what it collects at startup** and never phones home.

Set all three `control` settings to use enrolled delivery. The endpoint checks `tenant_id` against the certificate before it dials, and the control plane routes each result using the verified certificate identity. The endpoint waits for the control plane to accept endpoint routing on the stream before it sends samples. Upgrade every control replica before you roll out this transport. Leave the direct-bus settings unset in enrolled mode: the agent refuses to start when `control` is set together with a non-`memory` bus mode, brokers or a bus namespace, or without `identity_dir`.

### Flow collector (`probectl-flow-agent`)

A **flow record** is a router's summary of one conversation: who talked to whom, on which ports and protocol, when, and how many bytes and packets. It holds no payload. [NetFlow](glossary.md#netflow), IPFIX (IP Flow Information Export) and sFlow are the export formats devices speak. The collector listens for NetFlow v5 and v9, IPFIX and sFlow v5 datagrams, decodes them, and publishes normalized batches to `probectl.flow.events` (`flowv1.FlowBatch`, tenant-keyed). [Flow](flow.md) owns how decoding, tenant binding and the trust boundary work. [Cloud flow logs](flow-cloud-logs.md) owns the import path for AWS, Azure and GCP exports.

The collector reads a YAML file and then applies the `PROBECTL_FLOW_*` environment variables over it. The default path comes from `PROBECTL_FLOW_CONFIG`, and the `-config` flag overrides it. The flow loader refuses a file over 1 MiB (1,048,576 bytes) before it decodes the YAML. An explicitly set listener toggle, count or duration that is empty, malformed or non-positive refuses startup with the key's name; it never silently keeps a YAML or default value. YAML tuning fields must also be positive. The built-in listeners bind only loopback; an `allowed_sources` list containing a remote exporter with a loopback bind refuses startup, so older configurations that set only a source list must also set the corresponding `*_LISTEN` address. The example file [`probectl-flow-agent.example.yml`](../deploy/agent/probectl-flow-agent.example.yml) shows the listener, bus, tuning and evidence keys. It has no `cloud_import`, `bus.namespace`, `schema_version` or `prospect_collection_ends_at`; see [Cloud flow import](#cloud-flow-import) for `cloud_import`.

#### Flow collector keys

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOW_CONFIG` | (none) | Path to the YAML config. The `-config` flag overrides it. |
| `PROBECTL_FLOW_TENANT_ID` | (required) | The [tenant](glossary.md#tenant) every record is stamped with. The collector refuses to start without it. Same name as the other agents use; the older `PROBECTL_FLOW_TENANT` still works, and `PROBECTL_FLOW_TENANT_ID` wins when both are set. |
| `PROBECTL_FLOW_BUS_NAMESPACE` | (none) | Publish this agent's batches on its tenant's own bus lane, `probectl.<namespace>.flow.events`, instead of the shared topic. The collector refuses to start on a malformed value. The device, eBPF and endpoint agents have the same key: `PROBECTL_DEVICE_BUS_NAMESPACE`, `PROBECTL_EBPF_BUS_NAMESPACE`, `PROBECTL_ENDPOINT_BUS_NAMESPACE`. |
| `PROBECTL_FLOW_AGENT_ID` | OS hostname | Collector identifier. It must be non-blank and at most 128 bytes. |
| `PROBECTL_FLOW_BUS_MODE` | *(required)* | `nats` (durable) or `kafka`, or `memory` to try the collector without sending anything. No value, or any other value, refuses start. |
| `PROBECTL_FLOW_BUS_BROKERS` | (none) | Comma-separated brokers. `nats` and `kafka` modes refuse to start without them. |
| `PROBECTL_FLOW_NETFLOW_ENABLED` | `true` | Serve NetFlow v5 and v9 on one socket. |
| `PROBECTL_FLOW_NETFLOW_LISTEN` | `127.0.0.1:2055` | NetFlow UDP listen address, `host:port`. Bind a non-loopback address only with an explicit exporter source list. |
| `PROBECTL_FLOW_NETFLOW_ALLOWED_SOURCES` | (required for non-loopback) | Comma-separated exporter [CIDR](glossary.md#prefix) prefixes or IPs admitted before decode. A non-loopback listener with an empty list refuses start; a remote source list with a loopback listener also refuses start. |
| `PROBECTL_FLOW_IPFIX_ENABLED` | `true` | Serve IPFIX. |
| `PROBECTL_FLOW_IPFIX_LISTEN` | `127.0.0.1:4739` | IPFIX UDP listen address. |
| `PROBECTL_FLOW_IPFIX_ALLOWED_SOURCES` | (required for non-loopback) | Same rule as NetFlow. |
| `PROBECTL_FLOW_SFLOW_ENABLED` | `true` | Serve sFlow v5. |
| `PROBECTL_FLOW_SFLOW_LISTEN` | `127.0.0.1:6343` | sFlow UDP listen address. |
| `PROBECTL_FLOW_SFLOW_ALLOWED_SOURCES` | (required for non-loopback) | Same rule as NetFlow. |
| `PROBECTL_FLOW_CLOUD_PROVIDER` | (none) | One-shot cloud import provider: `aws_vpc_flow_logs`, `azure_nsg_flow_logs`, `azure_vnet_flow_logs` or `gcp_vpc_flow_logs`. When set, the agent imports and exits. |
| `PROBECTL_FLOW_CLOUD_FILE` | (none) | Local file for the import, or `-` for standard input. Leave it unset when the YAML selects `cloud_import.object` or `cloud_import.queue`. |
| `PROBECTL_FLOW_BATCH_SIZE` | `1000` | Records per emitted batch. Positive. |
| `PROBECTL_FLOW_FLUSH_INTERVAL` | `2s` | Longest time a record waits before emission. Positive duration. |
| `PROBECTL_FLOW_TEMPLATE_TTL` | `30m` | Expiry of a learned NetFlow v9 or IPFIX template. Positive duration. |
| `PROBECTL_FLOW_MAX_TEMPLATES` | `4096` | Template cache size cap. Positive. |
| `PROBECTL_FLOW_READ_BUFFER_BYTES` | `4194304` | Kernel UDP receive buffer in bytes. Positive. |
| `PROBECTL_FLOW_QUEUE_SIZE` | `65536` | Depth of the decode-to-flush queue. Overflow drops the record and counts it. Positive. |
| `PROBECTL_FLOW_WORKERS` | `2` | Reader goroutines per socket. Positive. |
| `PROBECTL_FLOW_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `PROBECTL_FLOW_LOG_FORMAT` | `json` | `json` or `text`. |

The collector refuses to start when no UDP listener and no cloud import is enabled, when the tenant is empty, or when an enabled listener's address is not `host:port`. A cloud import cannot run together with exporter evidence. A remote cloud import (`object` or `queue`) needs a `kafka` or `nats` bus.

#### Routers added in the console

The collector can also take flow from the routers people add under **Planes → Flow**, besides the ones in its own `allowed_sources`. It then asks the control plane for its tenant's list. [Connect a router](flow.md#connect-a-router) shows the steps. In YAML the keys sit under `senders:`.

| Variable | YAML | Default | Meaning |
| --- | --- | --- | --- |
| `PROBECTL_FLOW_SENDERS_API_URL` | `senders.api_url` | (none) | The control plane's HTTPS origin. Setting it turns this on, and a listener may then have no `allowed_sources` of its own: it takes nothing until the first answer. |
| `PROBECTL_FLOW_SENDERS_TOKEN_FILE` | `senders.token_file` | (none) | File with an API token whose only scope is `flow.senders.collect`. Read again for every question. Required with the address. |
| `PROBECTL_FLOW_SENDERS_CA_FILE` | `senders.ca_file` | (none) | [CA](glossary.md#ca) bundle that verifies the control plane; system roots when empty. |
| `PROBECTL_FLOW_SENDERS_INTERVAL` | `senders.interval` | `30s` | Time between questions, at least `10s`. |
| `PROBECTL_FLOW_SENDERS_ADDRESS` | `senders.address` | (none) | The address routers reach this collector at, as the console shows it. Empty shows this computer's own addresses, which are of no use behind a container or address translation. |

#### Exporter evidence

The optional evidence channel lets the collector tell the control plane which exporter addresses it has seen. [Flow](flow.md#optional-exporter-evidence-channel) owns what the channel does. Setting any one evidence key requires all of the control address, rotate URL, certificate, key, CA file and exporters.

Keep `cert.pem`, `key.pem` and `server-ca.pem` in one dedicated, writable identity directory. The collector refuses to start with other file names or a split directory. Renewal replaces the files and writes the new issuing CA bundle as `ca.pem`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOW_EVIDENCE_CONTROL_ADDR` | (none) | Address of the control plane's agent [mTLS](glossary.md#mtls) listener. |
| `PROBECTL_FLOW_EVIDENCE_ROTATE_URL` | (none) | HTTPS base URL of the control plane, used to renew the evidence certificate. The collector checks every minute and renews once two thirds of the certificate's total lifetime has passed, about 16 hours after issue for a 24-hour certificate. |
| `PROBECTL_FLOW_EVIDENCE_CERT_FILE` | (none) | Client certificate. Its tenant and agent must equal the configured ones, or the collector refuses to start. |
| `PROBECTL_FLOW_EVIDENCE_KEY_FILE` | (none) | Matching private key. |
| `PROBECTL_FLOW_EVIDENCE_CA_FILE` | (none) | CA bundle that verifies the control plane. Server certificate verification is always on. |
| `PROBECTL_FLOW_EVIDENCE_SERVER_NAME` | (none) | Optional expected control-plane DNS name. |
| `PROBECTL_FLOW_EVIDENCE_EXPORTERS` | (none) | Comma-separated literal unicast exporter IPs. A CIDR, a duplicate, an unspecified, multicast or zoned address is refused. |

#### Cloud flow import

Set `cloud_import` in the YAML to import one local export or one read from cloud storage, then exit. The table below is the key list. [Cloud flow logs](flow-cloud-logs.md) owns the formats, credentials, limits and failure messages.

```yaml
cloud_import:
  provider: aws_vpc_flow_logs
  path: /var/lib/probectl/cloud-flow/aws-vpc-flow.log
```

A remote read replaces `path` with `object` or `queue`. The three are mutually exclusive. Turn the UDP listeners off in that case:

```yaml
netflow: {enabled: false}
ipfix: {enabled: false}
sflow: {enabled: false}
cloud_import:
  provider: aws_vpc_flow_logs
  object:
    bucket: customer-flow-exports
    key: AWSLogs/111122223333/vpcflowlogs/eu-west-1/example.log.gz
    region: eu-west-1
    expected_owner: "111122223333"
    credential_ref: env:AWS_FLOW_READ_CREDENTIAL
```

| Field | Meaning |
| --- | --- |
| `object.bucket`, `object.key` | Bucket (or Azure container) and exact object name. Both are required. |
| `object.version` | Optional pinned revision: an S3 version ID, an Azure Blob version timestamp or a GCS generation. AWS refuses the reserved value `null`. |
| `object.region`, `object.expected_owner` | AWS only: the bucket region and the 12-digit owner account ID. |
| `object.account` | Azure only: the storage account name. |
| `object.credential_ref` | Required [secrets](secrets.md#secret-references) reference. The collector refuses a literal value at validation. |
| `queue` | One notification poll in place of a named object. The provider fields are `account`, `region` and `name` (AWS), `account` and `name` (Azure) or `project` and `subscription` (GCP), plus the queue's own `credential_ref`. |
| `queue.object` | The fixed storage scope: `bucket` and the storage `credential_ref`, plus the AWS or Azure fields above. Leave `key` and `version` empty, because the notice supplies them. |
| `queue.prefix` | Required. It must end with `/` and be at most 768 bytes. Only keys below it are read. |
| `queue.state_dir` | Required absolute path for the replay markers. Create it with a mode that has no group or other bits, such as `0700`. |

If every UDP listener is off, `cloud_import` must be complete or the collector refuses to start. Cloud import publishes to the configured bus as `probectl.flow.events`, tenant-keyed. Run one collector configuration per tenant, each with its own narrowly scoped read identity.

Cloud metrics use the separate `probectl-cloud-metrics` importer, which has its own section below.

#### Control-plane flow, eBPF and endpoint stores

The control plane consumes `probectl.flow.events`, optionally enriches each record, and stores it behind `/v1/flows/*`. The keys from here to the end of this section are control-plane keys, not flow-collector keys. A value that does not parse, or that falls outside its range, stops the control plane at start with an error that names the key, for example `<key>: <n> out of range [1,<max>]`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOWSTORE_MODE` | `memory` | `memory` (single binary, volatile) or `clickhouse` (durable). |
| `PROBECTL_FLOWSTORE_URL` | (none) | [ClickHouse](glossary.md#clickhouse) HTTP(S) endpoint. Required in `clickhouse` mode. |
| `PROBECTL_EBPFSTORE_MODE` | `memory` | Where eBPF service-edge aggregates live: `memory` or `clickhouse`. |
| `PROBECTL_EBPFSTORE_URL` | (none) | ClickHouse endpoint. Required in `clickhouse` mode. |
| `PROBECTL_ENDPOINTSTORE_MODE` | `memory` | Where event-shaped endpoint observations live: `memory` or `clickhouse`. Numeric endpoint metrics always use the configured time-series store. |
| `PROBECTL_ENDPOINTSTORE_URL` | (none) | ClickHouse endpoint. Required in `clickhouse` mode. |
| `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE` | (none) | Strict `0600` JSON Basic-auth file used by every enabled ClickHouse store. It holds a secret, so mount it as a secret and never in a ConfigMap. It requires at least one ClickHouse-backed store. |
| `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` | (none) | The reader login's `0600` JSON Basic-auth file. Every tenant-scoped ClickHouse read authenticates as this login. Required when a ClickHouse-backed lane has `*_TENANT_SCOPING=true`, and refused when no such lane exists. It must differ from the file in `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE`. Only the pooled ClickHouse origin uses it: siloed and hybrid data planes use `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES`. [Tenant isolation models](isolation.md#clickhouse-database-level-tenancy) explains the reader login. |

[Path discovery](#path-discovery) lists the path lane's own store keys. [Tenant isolation](security/tenant-isolation.md#clickhouse) owns how the reader login and its row policy work.

#### Deployment profile and tenant scoping

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_DEPLOYMENT_PROFILE` | `single` | `single`, `multi-tenant` or `regulated`. The last two turn on the checks listed after this table. |
| `PROBECTL_FLOWSTORE_TENANT_SCOPING` | by profile | Also constrain flow reads in the database: each read runs as the reader login, with a per-request tenant setting that a ClickHouse row policy on that login enforces. The ClickHouse server needs `custom_settings_prefixes=SQL_`. `false` under `single`, `true` under the other two profiles. |
| `PROBECTL_FLOWSTORE_READER_USER` | (none) | ClickHouse reader user for this lane. It must be the user named in `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE`. |
| `PROBECTL_OTELSTORE_TENANT_SCOPING` | by profile | The same switch for the OTLP traces and logs lane. |
| `PROBECTL_OTELSTORE_READER_USER` | (none) | Reader user for the OTLP lane. |
| `PROBECTL_EBPFSTORE_TENANT_SCOPING` | by profile | The same switch for the eBPF lane. |
| `PROBECTL_EBPFSTORE_READER_USER` | (none) | Reader user for the eBPF lane. |
| `PROBECTL_PATHSTORE_TENANT_SCOPING` | by profile | The same switch for the path lane. |
| `PROBECTL_PATHSTORE_READER_USER` | (none) | Reader user for the path lane. |
| `PROBECTL_ENDPOINTSTORE_TENANT_SCOPING` | by profile | The same switch for the endpoint lane. |
| `PROBECTL_ENDPOINTSTORE_READER_USER` | (none) | Reader user for the endpoint lane. |
| `PROBECTL_INGEST_STRICT_TENANT_LANES` | by profile | Refuse flow, eBPF, device, endpoint and BGP batches on the shared bus lane, so each tenant uses its own lane, `probectl.t-<slug>.<plane>`. Collector registration prints the namespace to set. `false` under `single`, `true` otherwise. Rejections increment `probectl_pipeline_tenant_rejected_total` on `/metrics`. |

Under `multi-tenant` or `regulated`, the control plane also refuses to start unless all of these flow-related checks hold. Other keys add further profile checks, which their own sections list:

- Strict tenant lanes are on.
- No volatile mode is in use. Set `PROBECTL_BUS_MODE` to `kafka` or `nats`, `PROBECTL_TSDB_MODE` to `prometheus`, and the path, flow, OTLP, eBPF and endpoint store modes to `clickhouse`.
- Each ClickHouse URL is `https://` with no credentials in it. The Postgres URLs use `sslmode=verify-full` with `sslrootcert` set so the certificate matches the DSN host. `verify-ca` and the server-unverified `require` are refused in these profiles.
- Each ClickHouse-backed lane has its `*_TENANT_SCOPING=true` and its `*_READER_USER`, and the reader credential file is set.

The `single` profile may run the memory modes for a lightweight lab install. [Isolation](isolation.md) explains the profiles.

#### ClickHouse credentials and silo failure handling

These keys apply to every pooled ClickHouse lane (path, flow, OTLP, eBPF and endpoint) and to siloed or hybrid tenants. Config load checks them in `validateDataPlaneCredentials`, `validateDataPlaneReaderCredentials` and `validateClickHouseReaderCredential` in [`internal/config/config.go`](../internal/config/config.go). [Tenant isolation models](isolation.md#clickhouse-database-level-tenancy) explains the reader login and the row policy, and [Upgrade notes](upgrade-notes.md) lists the `GRANT` steps. Every credential file must be a regular, non-symlink file with mode exactly `0600`, holding `{"username":"...","password":"..."}`.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE` | (none) | the control login's credential file, shared by the pooled ClickHouse-backed stores. A certificate-verifying client pins it to the exact origin and path prefix of each configured store URL, so the client refuses a redirect or route outside that namespace. Remote endpoints must use HTTPS. Config load refuses it unless at least one ClickHouse-backed store mode is on. Routed silo and residency origins take their own credentials from `PROBECTL_DATAPLANE_BASIC_AUTH_FILES` |
| `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` | (none) | the credential file of the ClickHouse **reader** login, in the same shape and loader as the control file. With a lane's `*_TENANT_SCOPING=true`, every tenant-scoped pooled read (queries and tenant and subject exports) runs as this login under the `SQL_probectl_tenant` setting, so the row policy bound to `*_READER_USER` filters it in the database. Writes, migrations, policy DDL, retention TTLs and erasure stay on the control login. **Required** whenever a ClickHouse lane has tenant scoping on, and config load refuses it when no lane does. It must differ from `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE`. Grant the reader `SELECT` on the pooled database only, directly and not through a role; it must be a SQL-created user and not one defined in `users.xml`. At start the control plane proves that the reader's name equals each scoped lane's `*_READER_USER`, that it is not the control login, that it cannot `INSERT` or `CREATE`, that its grants are only `SELECT` on that database and on individual tables, and that it sees no row outside its tenant. Residency planes take their reader credential from `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES`. Helm: stage it through `control.credentialFiles` |
| `PROBECTL_DATAPLANE_BASIC_AUTH_FILES` | (none) | one control credential file per named data plane: `name=/abs/file[;name=/abs/file...]`, with names from `PROBECTL_DATAPLANES`. Each file is pinned to exactly that plane's ClickHouse origin, so a siloed or residency-pinned tenant's database is never reached with the pooled credential. Config load requires an absolute path per entry and requires `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE`. Every plane needs an entry, except a plaintext `http://` plane on a loopback host (a development target), which may omit it. A plane that shares the pooled origin must name that same file. Helm: stage the files through `control.credentialFiles` |
| `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` | (none) | one **reader** credential file per named data plane, in the same format, pinned to that plane's origin. With tenant scoping on, a siloed or hybrid tenant's reads on its residency plane run as the reader login under the per-tenant row policy and never as the plane's control login. **Required** for a plane that hosts a siloed or hybrid tenant whenever `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` is set, unless the plane shares the origin of every tenant-scoped store. Startup and provisioning on that plane refuse and name the missing entry. A plane that hosts no such tenant needs nothing. Config load checks only that plane names are known, paths are absolute, no file is a control credential file, and a plane on the pooled origin names `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` itself. Each file must authenticate as the same reader user, checked at start. On each plane, create that reader user (with `SQL_probectl_tenant` defaulting to `''`) and give the plane's control login `SELECT ON *.* WITH GRANT OPTION`. Helm: stage the files through `control.credentialFiles` |
| `PROBECTL_SILO_FAILURE_MODE` | `quarantine` | what startup does when one siloed or hybrid tenant's isolation targets cannot be proven: its residency plane is missing from `PROBECTL_DATAPLANES`, the plane's ClickHouse is unreachable or its reader-scope proof fails, the reader has no credential for the plane, its Postgres silo schema catch-up fails, or its silo schema lacks a tenant-owned table. The default `quarantine` isolates only the affected tenants and starts for everyone else. Set `stop` explicitly to refuse startup for every tenant, naming each tenant and the fix. Config load refuses any other value. A configuration fault, such as a plane missing from `PROBECTL_DATAPLANES` or a missing reader-credential entry, needs a rolling restart to clear, because there is no live reload. [Tenant isolation models](isolation.md#quarantine-one-tenant-fails-the-rest-run) explains what a quarantined tenant sees, and the [ProbectlTenantQuarantined runbook](runbooks/probectl-self-alerts.md#probectltenantquarantined) covers the response |
| `PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL` | `30s` | how often each replica's quarantine supervisor re-runs the failed checks for every quarantined tenant and releases the ones that pass. It is also the heartbeat of the replica's rows in the provider quarantine view, where a row not refreshed for ten intervals is dropped. Range 5s to 1h |
| `PROBECTL_SILO_QUARANTINE_CHECK_TIMEOUT` | `5m` | the budget of each per-tenant check the supervisor runs. The Postgres silo schema catch-up and the reader-scope proof each get their own, so a slow catch-up cannot starve the proof. A check that overruns it quarantines (or keeps quarantined) only that tenant and retries at the next recheck. Raise it for very large silos. Range 10s to 6h |

ClickHouse pooled-store policy usernames keep their validated account-name shape: 1 to 63 ASCII letters, digits, underscores or hyphens, and a hyphen cannot be first. Policy DDL quotes the account name, so a hyphenated, digit-leading or keyword-shaped name binds that exact account.

#### Native flow query budgets

These budgets are deployment settings. The serving process and the standalone MCP server read the same values. Every integer must be 1 or more, and zero never means unlimited. The control plane refuses a request that exceeds a budget as a whole, with no partial result. The meaning of each key is in the table below. [Explorer](explorer.md#query-budgets) owns how a refusal looks and how the Explorer schema reports the live values.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOW_QUERY_TIMEOUT` | `1m` | Deadline for one native flow operation. Positive, and small enough that six passes fit. |
| `PROBECTL_FLOW_QUERY_MAX_READ_BYTES` | `1073741824` | Bytes one operation may read from ClickHouse and retained originals. |
| `PROBECTL_FLOW_QUERY_MAX_READ_ROWS` | `5000000` | Source rows one operation may examine. |
| `PROBECTL_FLOW_QUERY_MAX_RESPONSE_BYTES` | `67108864` | ClickHouse response size budget. Overflow refuses the whole result. |
| `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES` | `2147483648` | Memory admission for one operation: ClickHouse and reference queries, role source snapshots, complete ordered role evaluation, and complete latest device and component metric reads. It is an allowance, not a preallocation. The default admits the saved 4,097-rule role workload. Tenant query fairness still applies. |
| `PROBECTL_FLOW_QUERY_MAX_INTERMEDIATE_GROUPS` | `500000` | Intermediate aggregation groups. Overflow refuses the query. |
| `PROBECTL_FLOW_QUERY_MAX_INTERFACE_ITEMS` | `10000` | Interface-name lookup admission for one tenant. Reference telemetry sample admission is ten times this value. The upper bound is one tenth of the largest integer. |
| `PROBECTL_FLOW_QUERY_MAX_THREADS` | `2` | ClickHouse threads per native flow query. |
| `PROBECTL_FLOW_QUERY_LIBRARY_BYTES` | `268435456` | Per-tenant byte admission, counted separately for each saved-filter library, saved-query library, preference set and capacity-agreement revision history. Raise it for the whole intended population: nothing is silently evicted or truncated. Capacity-agreement operations also use the flow query execution, memory and read budgets. See [Capacity agreements](flow-capacity-agreements.md). |
| `PROBECTL_FLOW_SNAPSHOT_LIFETIME` | `15m` | Lifetime of a private result snapshot, further bounded by the earliest expiry of its inputs. Positive duration. See [Paging and snapshots](explorer.md#paging-and-snapshots). |
| `PROBECTL_FLOW_SNAPSHOT_TENANT_BYTES` | `536870912` | Total snapshot bytes per tenant. |
| `PROBECTL_FLOW_SNAPSHOT_MAX_BYTES` | `134217728` | Bytes for one frozen query or comparison. |
| `PROBECTL_FLOW_SNAPSHOT_OBJECT_BYTES` | `67108864` | Bytes for each encrypted result object or manifest. |
| `PROBECTL_FLOW_SNAPSHOT_EXPORT_BYTES` | `268435456` | Budget for preparing one CSV export. A refusal publishes nothing. |
| `PROBECTL_FLOW_MCP_SOURCE_BYTES` | `33554432` | Native MCP source JSON bytes after redaction. |
| `PROBECTL_FLOW_MCP_WIRE_BYTES` | `134217728` | Bytes of one complete native JSON-RPC response. |
| `PROBECTL_FLOW_MCP_RESULT_NODES` | `4194304` | Structural node budget before JSON encoding. |
| `PROBECTL_FLOW_MCP_CSV_PAGE_BYTES` | `2097152` | Bytes in one native CSV page. A page ends between complete records. |
| `PROBECTL_FLOW_QUESTION_MAX_BYTES` | `8388608` | Bytes of question and planner context. |
| `PROBECTL_FLOW_QUESTION_MAX_TOKENS` | `1048576` | Lexer and JSON structural tokens. These are not model billing tokens. |
| `PROBECTL_FLOW_QUESTION_MAX_NESTING` | `32` | Planner syntax and JSON nesting depth. |
| `PROBECTL_FLOW_QUESTION_MODEL_MAX_RESPONSE_BYTES` | `16777216` | Bytes of one model HTTP success body. Overflow releases no partial text. |
| `PROBECTL_FLOW_QUESTION_MODEL_MAX_OUTPUT_TOKENS` | `16384` | Completion output token limit. Set it within the selected model's own limit. |
| `PROBECTL_FLOW_QUESTION_MODEL_OPENAI_TOKEN_PARAMETER` | `max_completion_tokens` | Token-limit parameter name for OpenAI-compatible endpoints: `max_completion_tokens` or `max_tokens`. |

[Paging and snapshots](explorer.md#paging-and-snapshots) owns the paging rules and the snapshot expiry rule.

#### Report budgets

These keys bound generated reports. [Dashboard reporting](dashboard-reporting.md) owns the report behaviour.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_REPORT_CSV_ROWS` | `500000` | CSV detail rows allowed in one report. Range 1 to half the largest integer. |
| `PROBECTL_REPORT_PDF_ROWS` | `4000` | PDF detail rows allowed in one report. Same range. |
| `PROBECTL_REPORT_MAX_BYTES` | `268435456` | Largest complete report body, for generation, schedules and verified reads. Range 1 to 2^47. |
| `PROBECTL_REPORT_RENDER_MEMORY_BYTES` | `1073741824` | Memory admission for rendering, staging and reading a static report. |
| `PROBECTL_REPORT_OPERATION_TIMEOUT` | `5m` | Deadline for one report operation, from capture to verified download. Positive duration. |

#### Retention

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOW_RETENTION_DAYS` | `90` | Delete raw `probectl_flows` rows after this many days. Range 0 to 3650. `0` disables the TTL and keeps flows indefinitely, and the control plane logs a warning at boot. Hourly rollups stay. [Flow](flow.md#storage) and [Data retention](data-retention.md) own the rollup behaviour. |
| `PROBECTL_EBPF_RETENTION_DAYS` | `30` | Delete eBPF history after this many days. Range 0 to 3650. `0` keeps it forever. |
| `PROBECTL_ENDPOINT_RETENTION_DAYS` | `90` | Delete raw endpoint event history after this many days. Range 0 to 3650. `0` disables the table TTL. A tenant derived-identity policy can still apply a tighter window. |

`PROBECTL_PATH_RETENTION_DAYS` follows the same pattern for raw path rows. Its row is under [Path discovery](#path-discovery).

#### Flow enrichment

Enrichment fills the AS number, AS name and country on a stored flow. Every source is off or unset by default. [Open-data sources](opendata-sources.md#open-data-enrichment) owns what each source reads, sends and reports. A local file source sends nothing, and an unreadable or stale file shows as `unavailable` in `GET /v1/threat/intel/status` while the control plane keeps serving.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_FLOW_ENRICH_ASN` | `false` | Turn on the Team Cymru [ASN](glossary.md#asn) lookup. It sends the addresses of your flows out as plain DNS queries, which your resolver and the networks on the way can read, so it is opt-in. The local ASN file below keeps them inside. |
| `PROBECTL_FLOW_ENRICH_ASN_FILE` | (unset) | Path to a local `network,asn,organization` CSV. When set, it replaces the Team Cymru source, and no outbound DNS is made. |
| `PROBECTL_FLOW_ENRICH_CACHE_MAX` | `65536` | Maximum entries in the shared enrichment cache. Range 1 to 10,000,000. Stale entries expire first, then the least recently used entry is evicted. |
| `PROBECTL_FLOW_ENRICH_GEOIP_DB` | (unset) | Path to a MaxMind GeoLite2 `.mmdb` file. probectl never ships or fetches it. See [Open-data AUP](opendata-aup.md) for licensing. |
| `PROBECTL_FLOW_ENRICH_RIR_DIR` | (unset) | Directory of uncompressed delegated-extended statistics. Supply all five registries for a global view. |
| `PROBECTL_FLOW_ENRICH_IXP` | `false` | Turn on PeeringDB [IXP](glossary.md#ixp) enrichment. It makes outbound HTTPS calls, so it is opt-in. It requires `PROBECTL_FLOW_ENRICH_ASN=true` or a local `PROBECTL_FLOW_ENRICH_ASN_FILE`, or the control plane refuses to start. A local ASN file suppresses Team Cymru DNS even when the DNS switch is set. |
| `PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE` | (unset) | Local PeeringDB `ixpfx` snapshot. No outbound lookup. See [Local IX prefix input](features/interface-roles.md#local-ix-prefix-input). |
| `PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE` | `24h` | Positive maximum age, counted from the snapshot's `observed_at`. File time and restarts never renew it. |
| `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE` | (unset) | Local PeeringDB `netixlan` membership snapshot. No outbound lookup. See [Local IX membership input](flow-routing-and-peering.md#local-ix-membership-input). It is a peering-estimate input, not proof of an established session. |
| `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_MAX_AGE` | `24h` | Positive maximum age for the membership snapshot, counted separately. |
| `PROBECTL_FLOW_ENRICH_RPKI_FILE` | (unset) | Local validator JSON export, read again within a minute after it changes (`metadata` plus `roas`, or a raw array of [ROAs](glossary.md#roa), Route Origin Authorizations). See [Local RPKI validator input](opendata-sources.md#local-rpki-validator-input). |
| `PROBECTL_FLOW_ENRICH_RPKI_MAX_AGE` | `2h` | Positive maximum age, counted from the export's own generation time. |
| `PROBECTL_FLOW_ENRICH_RPKI_MEMORY_BYTES` | `2147483648` | Memory admission for loading the whole export. 1 or more. |
| `PROBECTL_FLOW_ENRICH_RPKI_WORK_UNITS` | `8589934592` | Parsing work admission. 1 or more. |
| `PROBECTL_FLOW_ENRICH_IRR_MANIFEST` | (unset) | Path to the manifest of local Internet Routing Registry exports. See [IRR snapshots](opendata-sources.md#irr-snapshots-irr-local). |
| `PROBECTL_FLOW_ENRICH_IRR_MAX_AGE` | `48h` | Positive maximum age of a registry snapshot. A stale source reports `unavailable`. |
| `PROBECTL_FLOW_ENRICH_IRR_REVIEW_AGE` | `8760h` | Positive age at which an object's original modification time marks it for review. |
| `PROBECTL_FLOW_ENRICH_IRR_MEMORY_BYTES` | `1073741824` | Memory budget across the configured snapshots. At least 131072. |
| `PROBECTL_FLOW_ENRICH_IRR_WORK_UNITS` | `8589934592` | Work budget across all sources, including decompression and parsing. At least 131072. |
| `PROBECTL_FLOW_ENRICH_SERVICE_FILE` | (unset) | Local envelope of vendor service-range documents with their original fetch times. See [Published service range input](opendata-sources.md#published-service-range-input). |
| `PROBECTL_FLOW_ENRICH_SERVICE_MAX_AGE` | `24h` | Positive maximum age, counted from each document's `fetched_at`. |
| `PROBECTL_FLOW_ENRICH_SERVICE_MEMORY_BYTES` | `268435456` | Memory admission for the whole envelope. 1 or more. |

### Local device inventory reference files

The control process optionally loads these operator-mounted files once at startup. [Physical hardware inventory](device-telemetry.md#local-reference-files-for-lifecycle-and-vulnerability-data) owns the file formats, the size limits, the 30-day age rule and how the reference data reaches a component row.

| Environment key | Default | Optional local input |
| --- | --- | --- |
| `PROBECTL_DEVICE_INVENTORY_LIFECYCLE_FILE` | unset | Version 1 JSON of vendor end-of-life notices. |
| `PROBECTL_DEVICE_INVENTORY_KEV_FILE` | unset | Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities JSON. |
| `PROBECTL_DEVICE_INVENTORY_NVD_FILE` | unset | One complete National Vulnerability Database (NVD) JSON 2.0 snapshot, optionally gzipped. |
| `PROBECTL_DEVICE_INVENTORY_NVD_METADATA_FILE` | unset | Publisher sidecar for the same NVD snapshot. Required with the NVD file. |
| `PROBECTL_DEVICE_INVENTORY_CPE_BINDINGS_FILE` | unset | Version 1 JSON of reviewed manufacturer and model bindings to CPE (Common Platform Enumeration) names. Required with the NVD file. |

### Device telemetry agent (`probectl-device-agent`)

The device agent reads metrics from routers and switches. It polls with the
Simple Network Management Protocol ([SNMP](glossary.md#snmp), version 2c or 3),
listens for authenticated SNMP traps, and subscribes with the gRPC Network
Management Interface ([gNMI](glossary.md#gnmi)) over OpenConfig paths. Every
sample becomes one `DeviceMetric` on `probectl.device.metrics`, keyed by
[tenant](glossary.md#tenant). [Device telemetry](device-telemetry.md) owns the
behaviour: protocols, bus lanes, tenant binding, traps, neighbor evidence,
discovery and limits. This section lists the keys.

The agent reads a YAML file and then applies the `PROBECTL_DEVICE_*` variables
over it ([`config.go`](../internal/device/config.go) lines 193-209 and 263-367). The
file may not exceed 1 MiB, and the agent refuses a larger file before it decodes
the YAML (`config.go` lines 25, 216-217 and 233-242). The device list and the trap
listener exist only in YAML ([`probectl-device-agent.example.yml`](../deploy/agent/probectl-device-agent.example.yml)).
The variables below supply the tenant, the agent identity, the bus and one
**quick-start device** for trying a single device fast
(`config.go` lines 311-367).

The agent has these subcommands: `discover` (see [Discovery jobs](#discovery-jobs)),
`config-check` and `version` ([`main.go`](../cmd/probectl-device-agent/main.go)
lines 53-69). `config-check -config <path>` and `probectl device config-preview
--config <path>` print the effective collection plan without a network
connection or a credential; [Built-in evidence-budget profiles](device-telemetry.md#built-in-evidence-budget-profiles)
describes the output.

#### Collection profiles

Set the top-level `collection_profile` to `minimal`, `standard` or
`topology-rich`. [Built-in evidence-budget profiles](device-telemetry.md#built-in-evidence-budget-profiles)
describes each profile and the `collection_overrides` block. A profile combined
with the legacy top-level `interval`, `sensors`, `neighbors`,
`gnmi.sample_interval` or `gnmi.paths` is refused (`config.go` lines 423-440).
The override bounds are:

| Override | Range | Error when outside |
| --- | --- | --- |
| `collection_overrides.interval` (SNMP) | 15 s to 24 h | `collection_overrides.interval must be between 15s and 24h` |
| `collection_overrides.gnmi_sample_interval` | 5 s to 1 h | `collection_overrides.gnmi_sample_interval must be between 5s and 1h` |
| `collection_overrides.gnmi_paths` | at most the two compiled paths, no duplicates | `unsupported profile gNMI path` or `duplicate profile gNMI path` |

(`config.go` lines 537-595.) Without a profile, an SNMP target polls every 60 s
on port 161, and a gNMI target samples every 30 s on port 9339
(`config.go` lines 445-469).

`probectl nms-import config-export` can write a complete single-target
`probectl.io/device-agent/v1` file from a reviewed Zabbix proposal. It introduces
no device-agent variable; [NMS import](nms-import.md) has the steps.

#### Evidence channel

The optional top-level `evidence` block (`control_addr`, `rotate_url`,
`cert_file`, `key_file`, `ca_file` and optional `server_name`) sends device
observations to the control plane over a second, evidence-only identity. Setting
any of its fields requires `control_addr`, `rotate_url`, `cert_file`, `key_file`
and `ca_file` together; the agent refuses to start with `device: evidence
requires control_addr, rotate_url, cert_file, key_file and ca_file together`
(`config.go` lines 131-143). [How a record reaches the right tenant](device-telemetry.md#how-a-record-reaches-the-right-tenant)
explains the channel.

`cert.pem`, `key.pem` and `server-ca.pem` must sit in one dedicated writable
directory, because the renewal loop rewrites them; otherwise validation fails
with `evidence rotation requires cert.pem, key.pem and server-ca.pem in one
dedicated directory` ([`identity.go`](../internal/agent/identity.go) lines
566-578). The loop checks each minute and renews the certificate once two thirds
of its total lifetime has passed (`identity.go` lines 616-618 and 653-661).

#### Exact counter history

An explicitly configured SNMP target also publishes original counters to
`probectl.device.counters`. The control plane keeps them as exact counter
history; [Exact counter history](device-telemetry.md#exact-counter-history)
explains the lane and its checks. These control-plane keys bound that history:

| Variable | Default | Range | Meaning |
| --- | --- | --- | --- |
| `PROBECTL_DEVICE_COUNTER_CAPTURE_STATE_BYTES` | `68719476736` (64 GiB) | 1 or more | bytes of retained counter poll witnesses per tenant |
| `PROBECTL_DEVICE_COUNTER_MEMORY_BYTES` | `2147483648` (2 GiB) | 65,536 or more | memory admitted for one complete counter operation |
| `PROBECTL_DEVICE_COUNTER_WORK_UNITS` | `4294967296` (4 Gi units) | 65,536 or more | work admitted for one complete counter operation |
| `PROBECTL_DEVICE_COUNTER_TIMEOUT` | `1m` | positive | whole-operation deadline |
| `PROBECTL_DEVICE_COUNTER_TENANT_MEMORY_BYTES` | `1073741824` (1 GiB) | 1 or more | memory-store bytes retained per tenant; the lightweight memory store refuses a new whole poll instead of evicting an older one |
| `PROBECTL_DEVICE_COUNTER_TOTAL_MEMORY_BYTES` | `4294967296` (4 GiB) | at least the per-tenant value | memory-store bytes retained in total |

The loader reads these at [`public_routing.go`](../internal/config/public_routing.go)
lines 23-34 and logs them at startup ([`config.go`](../internal/config/config.go)
lines 2502-2507). A value below its range, or a total below the per-tenant value,
stops startup. Raise the values together for a larger polling workload: the
collector refuses an over-budget poll and never trims it.

The device-agent YAML keys `counter_memory_bytes` and `counter_work_units`
bound whole-poll validation on the collector. Each defaults to 2 GiB, `0` selects
the default, and a negative value is refused with `counter_memory_bytes and
counter_work_units must be positive` (`config.go` lines 379-386 and 192-192;
[`counter_batch.go`](../internal/device/counter_batch.go) line 26).

#### Device agent variables

| Variable                       | Default     | Meaning                                                          |
| ------------------------------- | ----------- | ----------------------------------------------------------------- |
| `PROBECTL_DEVICE_CONFIG`         | (none)      | path to the YAML config (`-config` flag overrides)                |
| `PROBECTL_DEVICE_TENANT_ID`      | (required)  | the tenant every device metric is stamped with; the agent refuses to start without it. Same name as the other agents use; the older `PROBECTL_DEVICE_TENANT` still works, and `PROBECTL_DEVICE_TENANT_ID` wins when both are set |
| `PROBECTL_DEVICE_AGENT_ID`       | OS hostname | agent identifier; networked Kafka/NATS delivery and evidence require the registered collector UUID, checked by `config-check` before startup |
| `PROBECTL_DEVICE_EVIDENCE_CONTROL_ADDR` | (none) | `host:port` of the control plane's agent gRPC listener for evidence; needs the other evidence settings |
| `PROBECTL_DEVICE_EVIDENCE_ROTATE_URL` | (none) | HTTPS control-plane base URL that renews the evidence certificate |
| `PROBECTL_DEVICE_EVIDENCE_CERT_FILE` | (none) | evidence certificate file; its tenant and agent must match this collector |
| `PROBECTL_DEVICE_EVIDENCE_KEY_FILE` | (none) | evidence private key file; it stays on the collector |
| `PROBECTL_DEVICE_EVIDENCE_CA_FILE` | (none) | CA bundle that verifies the control plane for the evidence connection |
| `PROBECTL_DEVICE_EVIDENCE_SERVER_NAME` | (address host) | TLS server-name override; certificate verification stays required |
| `PROBECTL_DEVICE_BUS_MODE`       | *(required)* | `nats` \| `kafka`, or `memory` to try the agent without sending anything; no value, or any other value, is refused |
| `PROBECTL_DEVICE_BUS_BROKERS`    | (none)      | comma-separated broker list (`nats` and `kafka`)                  |
| `PROBECTL_DEVICE_BUS_NAMESPACE`  | (none)      | publish on this tenant's siloed bus lane instead of the shared topic; a malformed value refuses start |
| `PROBECTL_DEVICE_PROFILE`        | (none)      | `minimal` \| `standard` \| `topology-rich`; empty keeps the legacy explicit config |
| `PROBECTL_DEVICE_TARGET`         | (none)      | quick start: add one device by address                            |
| `PROBECTL_DEVICE_TRANSPORT`      | `snmpv2c`   | quick-start transport: `snmpv2c` \| `snmpv3` \| `gnmi`            |
| `PROBECTL_DEVICE_CREDENTIAL`     | (none)      | quick start: credential name for the device (see below)           |
| `PROBECTL_DEVICE_PORT`           | `161` (SNMP) / `9339` (gNMI) | quick start: port override; a value that is not a port number is ignored |
| `PROBECTL_DEVICE_INTERVAL`       | profile value, or `60s` (SNMP) / `30s` (gNMI) without a profile | quick start: poll or sample interval; without a profile a non-positive or unparsable value is ignored, with a profile it is refused |
| `PROBECTL_DEVICE_SENSORS`        | `false`     | quick start: poll temperature sensors; with a profile it is recorded as `collection_overrides.sensors`. A value that is not true or false is ignored without a profile and refused with one |
| `PROBECTL_DEVICE_NEIGHBORS`      | `false`     | quick start: opt in to the bounded neighbor-table walk on this SNMP target (see below); with a profile it is recorded as `collection_overrides.neighbors`. A value that is not true or false is ignored without a profile and refused with one |
| `PROBECTL_DEVICE_CORRELATION_RETENTION` | `2160h` | age limit for the agent's in-process sysName and interface cache; `0` disables pruning, and a negative or unparsable value is ignored |
| `PROBECTL_DEVICE_LOG_LEVEL`      | `info`      | `debug` \| `info` \| `warn` \| `error`                            |
| `PROBECTL_DEVICE_LOG_FORMAT`     | `json`      | `json` \| `text`                                                  |

(`config.go` lines 150-192 and 268-372; `main.go` line 114.) The quick-start
interval, sensor and neighbor settings have no effect without
`PROBECTL_DEVICE_TARGET`.

Set `neighbors: true` on an SNMP target (or `collection_overrides.neighbors:
true` with a profile) to collect the Link Layer Discovery
Protocol ([LLDP](glossary.md#lldp-and-cdp)) and Cisco Discovery Protocol (CDP)
neighbor tables. A gNMI target with `neighbors` is refused (`config.go` lines
460-465). The snapshot size limit, retention, read limit and receipt rules are
in [Physical adjacency](device-telemetry.md#physical-adjacency--direct-lldpcdp-evidence).
Set `physical_inventory: true` on an SNMP target to collect its physical
components; a gNMI target with it is refused (`config.go` lines 457-459), and the
collection cadence is in [Physical hardware inventory](device-telemetry.md#physical-hardware-inventory).
The trap read model keeps 30 days and 10,000 rows per tenant, and no key changes
either ([Trap read model](device-telemetry.md#snmp-traps--the-read-model)).

#### Device credentials

The configuration names a credential and never holds the secret. The default
source resolves the name from `PROBECTL_DEVICE_CRED_<NAME>_*` variables, and a
secrets backend can supply any value
([Credentials](device-telemetry.md#credentials--referenced-by-name-never-stored)).
`<NAME>` is the upper-cased credential name with `-` and `.` replaced by `_`. A
name with no variable at all stops the agent
(`device: credential "<name>" not found`;
[`creds.go`](../internal/device/creds.go) lines 115-134).

| Variable                                  | Used by        | Meaning                                        |
| ------------------------------------------ | -------------- | ----------------------------------------------- |
| `PROBECTL_DEVICE_CRED_<NAME>_COMMUNITY`     | snmpv2c        | community string                                |
| `PROBECTL_DEVICE_CRED_<NAME>_USERNAME`      | snmpv3, gnmi   | SNMPv3 user-based security model (USM) user, or the gNMI metadata user |
| `PROBECTL_DEVICE_CRED_<NAME>_AUTH_PROTO`    | snmpv3         | `sha` (default) \| `sha256` \| `sha512` \| `md5`; read only when `AUTH_PASS` is set, and then any other value fails the poll's connect |
| `PROBECTL_DEVICE_CRED_<NAME>_AUTH_PASS`     | snmpv3         | authentication passphrase; set alone it selects authNoPriv, and with `PRIV_PASS` authPriv. Both empty selects noAuthNoPriv |
| `PROBECTL_DEVICE_CRED_<NAME>_PRIV_PROTO`    | snmpv3         | `aes` (default) \| `aes256` \| `des`; read only when `PRIV_PASS` is set, and then any other value fails the poll's connect |
| `PROBECTL_DEVICE_CRED_<NAME>_PRIV_PASS`     | snmpv3         | privacy passphrase; needs `AUTH_PASS` as well. Set alone, each poll fails to connect |
| `PROBECTL_DEVICE_CRED_<NAME>_PASSWORD`      | gnmi           | gNMI metadata password                          |

(`snmp.go` lines 123-163; the SNMPv3 username is required, line 125.) A privacy
passphrase with no authentication passphrase sets the authPriv flag but leaves
the authentication protocol unset, so the SNMP library rejects the session. No
loader checks this at startup: the poll logs `snmp dial failed` each cycle
([Polling limits and error behaviour](device-telemetry.md#polling-limits-and-error-behaviour)).

#### SNMP traps

SNMP trap ingestion is opt-in in YAML. A trap-only agent is valid, but
`traps.sources` must name at least one sender and its credential
(`config.go` lines 673-697):

```yaml
traps:
  enabled: true
  listen: ":9162" # default
  sources:
    - name: core-switches
      address: 192.0.2.10       # optional exact source IP; empty accepts any sender
      transport: snmpv2c        # snmpv2c (default) | snmpv3
      credential: core-traps    # resolves PROBECTL_DEVICE_CRED_CORE_TRAPS_*
```

An SNMPv3 trap source needs both `USERNAME` and `AUTH_PASS`; the sender
must use authPriv when that source also has `PRIV_PASS`. Authenticated plaintext
authNoPriv traps from that source are refused instead of silently downgrading
the configured privacy policy. SNMPv2c traps remain plaintext on UDP; use
SNMPv3 authPriv for sensitive varbinds. The sender
rules are in [SNMP trap authentication](device-telemetry.md#snmp-trap-authentication)
([`trap.go`](../internal/device/trap.go) lines 266-293 and 376).

#### gNMI transport

gNMI always uses TLS with certificate verification, against the system roots or
a per-device `ca_file`. A `plaintext: true` value is refused with
`gnmi.plaintext is forbidden; verified TLS is required` (`config.go` line
467). [gNMI transport security](device-telemetry.md#gnmi-transport-security)
has the channel rules.

#### Console discovery

The `discovery:` block lets the console's **Discover devices** wizard use this
collector: it pulls scans, reports what answered and polls the devices the
tenant approves ([From the console](device-telemetry.md#from-the-console-scan-review-add)).

| Key | Default | Meaning |
| --- | --- | --- |
| `discovery.enabled` | `false` | pull console scans and poll approved devices; a collector with it on may have no static devices |
| `discovery.api_url` | (none) | the control plane's HTTPS origin; required when enabled |
| `discovery.ca_file` | (none) | CA bundle that verifies the control plane; system roots when empty |
| `discovery.token_file` | (none) | API token scoped to `device.discovery.collect` only, re-read on every pull; required when enabled |
| `discovery.collector_id` | `agent_id` | this collector's registered ID |
| `discovery.interval` | `30s` | time between pulls, at least `10s` |
| `discovery.gnmi_ca_file` | (none) | CA bundle that verifies the devices whose streaming is turned on in the console; system roots when empty |

#### Discovery jobs

`probectl-device-agent discover -job discovery.json -out review.json` runs a
bounded SNMP discovery pass inside one tenant and writes review candidates. It
does not change the YAML config or start monitoring
([Discovery and import review](device-telemetry.md#discovery-and-import-review)).
The job file is JSON:

| Field | Meaning |
| --- | --- |
| `id` | operator-chosen job ID, carried in audit events |
| `tenant_id` | tenant of the job, every credential and every result |
| `created_by` | optional actor string for audit events |
| `ranges` | IPv4 addresses or CIDR ranges that are private, loopback, link-local, in `100.64.0.0/10` or in `198.18.0.0/15`; a public range is refused before any probe |
| `max_hosts` | maximum expanded targets, default `1024` |
| `credentials[]` | tenant-owned credential references: `tenant_id` (must equal the job's), `name`, `transport` (`snmpv2c` or `snmpv3`) and optional `port` |
| `classifier_rules[]` | optional rules using `sys_name_contains`, `sys_descr_contains`, `if_name_contains`, `min_interfaces`, `role` and `confidence` |

(`discovery.go` lines 23, 41-68, 207 and 719-722.) The command resolves
credentials through the same `PROBECTL_DEVICE_CRED_<NAME>_*` variables. The
optional `-fixture fixture.json` flag supplies canned device inventories and
sends no network probe. The job file and the fixture may each be at most 8 MiB;
the command refuses a larger file before it decodes it
(`main.go` lines 48 and 351-357).

#### Local vendor SNMP profiles

In a device-agent YAML file, set `devices[].snmp_vendor_profile` to `auto` or to
the ID of a built-in or local profile. Omitting the key keeps standard polling.
With `auto`, an exact observed `sysObjectID` takes precedence over a matching
subtree. A named profile narrows selection to one definition and still checks its
identity.

Add local definitions under `snmp_vendor_profiles`. Each declares its unique ID (`auto` is reserved),
vendor, platform, numeric `sys_object_id` and original objects. Set
`match_subtree: true` to include children on complete OID arc boundaries, and
`sys_descr_prefix` to narrow selection when the identity is shared. Config load
validates the profile and all its objects.

```yaml
snmp_vendor_profiles:
  - id: example-appliance
    vendor: Example
    platform: Appliance
    sys_object_id: .1.3.6.1.4.1.32473.42
    objects:
      - mib_object: EXAMPLE-MIB::cpuLoad
        oid: .1.3.6.1.4.1.32473.42.2.0
        kind: scalar
        syntax: gauge32
        metric: probectl.device.cpu.utilization
        unit: percent
```

Use `kind: scalar` with an explicit `.0` instance, or `kind: column` with a
table-column root. The original ASN.1 type is `integer` or `gauge32`. Set a
positive `multiplier` for documented unit scaling, `zero_unavailable: true` for
a documented zero sentinel, or `valid_values` (at most 32 codes) for exact integer state codes. Use
`index: if_index` only where the vendor documents a single IF-MIB interface
index; other columns keep the full numeric component index. Each read uses the
same credential reference and connection as the standard SNMP poll. The
[built-in vendor catalogue](device-telemetry.md#vendor-snmp-object-profiles)
lists the shipped profiles.

### OTLP receiver

The OpenTelemetry protocol ([OTLP](glossary.md#otlp)) is the vendor-neutral wire
format for metrics, traces and logs. This receiver lets other systems push OTLP
data into probectl. It is off by default. When it is on, it serves TLS only,
authenticates every push with a bearer token, and binds the push to that token's
tenant, on listeners separate from the `/v1` REST API. Setting an address
without both TLS files stops startup
([`config.go`](../internal/config/config.go) lines 2089-2091). The listeners,
the authentication order, the limits and the bus topics are in
[OTLP exposure](otlp.md).

Bearer tokens can live in the database and be revoked at once through
`/v1/otlp-tokens`. A static `PROBECTL_OTLP_TOKENS` entry is for legacy and
bootstrap use. Static tokens never expire, so each must clear a strength floor
when the config loads: at least 32 characters and at least 64 bits of Shannon
entropy. A random secret such as the output of `openssl rand -hex 32` clears
both. A shorter or repetitive token stops startup, and the error names the
length or entropy and never the token (`config.go` lines 1838-1872).

| Variable                    | Default | Description                                                  |
| --------------------------- | ------- | ------------------------------------------------------------ |
| `PROBECTL_OTLP_GRPC_ADDR`     | (none)  | OTLP/gRPC listen address (for example `:4317`)               |
| `PROBECTL_OTLP_HTTP_ADDR`     | (none)  | OTLP/HTTP listen address (for example `:4318`); serves the three signal routes ([routes](otlp.md#the-two-listeners)) |
| `PROBECTL_OTELSTORE_MODE`     | `memory` | where ingested OTLP traces and logs live: `memory` (lightweight) \| `clickhouse` (production; `(tenant_id, day)` partition) |
| `PROBECTL_OTELSTORE_URL`      | (none)  | ClickHouse HTTP(S) URL; required in `clickhouse` mode, and the `multi-tenant` and `regulated` profiles require `https://` |
| `PROBECTL_OTEL_RETENTION_DAYS` | `30`   | delete-TTL in days for stored OTLP traces and logs; range 0-3650, `0` disables |
| `PROBECTL_OTLP_TLS_CERT_FILE` | (none)  | PEM server certificate; required with an address                |
| `PROBECTL_OTLP_TLS_KEY_FILE`  | (none)  | PEM server private key; required with an address                |
| `PROBECTL_OTLP_TOKENS`        | (none)  | optional static bearer-token to tenant map: `token1=tenant1,token2=tenant2`; each token must clear the strength floor above, and DB tokens from `/v1/otlp-tokens` can be the only token source |
| `PROBECTL_OTLP_FRESHNESS_HMAC_KEY` | (none) | hex-encoded 32-byte key; when set, every OTLP/gRPC and OTLP/HTTP push must carry a signed timestamp and nonce ([freshness](otlp.md#freshness-and-replay-protection)) |
| `PROBECTL_OTLP_FRESHNESS_WINDOW` | `5m` | accepted clock-skew and replay window for that envelope; must be positive when the key is set |

(`config.go` lines 1349-1351, 1475-1486 and 2092-2094.) A missing, unknown,
revoked or freshness-invalid credential fails that request.

### Syslog receiver

An authenticated, TLS-only listener for network devices that forward RFC 3164 or
RFC 5424 syslog over TLS. It is off by default. Each sender is an explicit
*source* in `PROBECTL_SYSLOG_SOURCES`. A source authenticates each message with a
TLS client-certificate subject, which the listener verifies against
`PROBECTL_SYSLOG_TLS_CA_FILE`, or with a versioned HMAC-SHA256 signature over
the tenant, source, fresh timestamp, random nonce and exact line. See the
[signed frame contract](siem.md#inbound-syslog-is-a-different-feature). HMAC
sources require the PostgreSQL device store so replay claims survive restarts;
the receiver refuses to start with an in-memory store. The tenant comes from the source here and never from the payload, so one
listener can serve many tenants. A sender that matches no source is rejected and
nothing is stored. Accepted lines are normalized and read back on
`GET /v1/device/syslog` ([Syslog and config archive](device-telemetry.md#syslog-and-config-archive);
[Inbound syslog](siem.md#inbound-syslog-is-a-different-feature) for how it
differs from SIEM export).

The listener admits at most 128 simultaneous connections. It closes excess
connections, ends incomplete TLS handshakes after 10 seconds, and closes a
connection that sends no complete line for five minutes. A sender may reconnect
after a slot becomes free.

These checks stop startup (`config.go` lines 2180-2204):

- An address, certificate, key or source without the others: the listener needs an
  address, both TLS files and at least one source.
- A source with neither `tls_client_subject` nor `hmac_secret`.
- A source with no `tenant_id` when `PROBECTL_SYSLOG_DEFAULT_TENANT_ID` is unset.
- A source with `tls_client_subject` while `PROBECTL_SYSLOG_TLS_CA_FILE` is unset.

| Variable                          | Default | Description                                                  |
| --------------------------------- | ------- | ------------------------------------------------------------ |
| `PROBECTL_SYSLOG_LISTEN_ADDR`      | (none)  | syslog-over-TLS listen address (for example `:6514`); enables the receiver |
| `PROBECTL_SYSLOG_TLS_CERT_FILE`    | (none)  | PEM server certificate; required with an address               |
| `PROBECTL_SYSLOG_TLS_KEY_FILE`     | (none)  | PEM server private key; required with an address                |
| `PROBECTL_SYSLOG_TLS_CA_FILE`      | (none)  | PEM CA bundle that verifies client certificates; required when any source uses `tls_client_subject` |
| `PROBECTL_SYSLOG_DEFAULT_TENANT_ID`| (none)  | tenant stamped on records from a source that has no `tenant_id` |
| `PROBECTL_SYSLOG_MAX_LINE_BYTES`   | `65536` | maximum line length; range 0 to 1 MiB, and `0` selects the 64 KiB default |
| `PROBECTL_SYSLOG_SOURCES`          | (none)  | JSON array of senders, for example `[{"name":"edge-fw","tenant_id":"tenant-a","tls_client_subject":"CN=edge-fw,O=probectl"}]`; a source holds the fields below |

Source fields (`config.go` lines 1154-1164):

| Field | Meaning |
| --- | --- |
| `name` | required, 1–128 letters, digits, `_ . : / -`; signed into the HMAC frame |
| `tenant_id` | tenant for this source; defaults to `PROBECTL_SYSLOG_DEFAULT_TENANT_ID` |
| `address` | optional source host to pin |
| `tls_client_subject` | client-certificate subject, for example `CN=edge-fw,O=probectl` |
| `hmac_secret` | shared secret for v2 freshness and replay-protected frames; never logged and left out of support bundles |
| `rate_limit` | successfully accepted lines per minute; `0` or unset applies no limit. Rejected replays and persistence errors refund the source's quota reservation |
| `pattern_family` | `cisco_ios`, `cisco_nxos` or `frr`; empty selects no family |
| `fault_device` | exact hostname of a directly authenticated device; enables fault signals for its recognized messages. Needs `pattern_family`. Leave it empty on a relay that authenticates for several devices |
| `fault_routing_instance` | routing instance that BGP peer events must match; needs `fault_device` |

The receiver checks these fields when it is built: an unsupported family, a
`fault_routing_instance` without a `fault_device`, or a `fault_device` without a
`pattern_family` is refused. With a `fault_device`, the source name, the device
and the instance may use only letters, digits and `_ . : / -`, up to 128
characters (64 for the instance)
([`ingest.go`](../internal/siem/ingest.go) lines 44 and 157-182).
[Syslog and config archive](device-telemetry.md#syslog-and-config-archive)
explains the patterns and the fault signals.

### OTLP export

probectl can export OTLP to an upstream collector. All three signals are
forwarded: metrics, traces and logs. [OTLP exposure](otlp.md#export) describes what is exported, the
redaction applied first, the audit entry written at startup and how failures are
retried. This section lists the keys and the startup rules.

Export starts when a shared or per-tenant destination is configured, even if no
inbound OTLP receiver listener is enabled. Probe results and other authenticated
bus telemetry can still be exported.

- A remote endpoint must be encrypted. For `http` it must be `https://`, and
  redirects are refused. For `grpc` the insecure flag is refused. A loopback
  collector, such as a local sidecar, may use plain `http://` only with the
  explicit insecure flag (`internal/config/config.go`).
- `PROBECTL_OTLP_EXPORT_ENDPOINT` is shared: every tenant's telemetry goes to it.
  Only the `single` profile accepts it. The `multi-tenant` and `regulated`
  profiles refuse it at startup, and per-tenant export through
  `PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS` is the way to export there. A tenant
  with no configured endpoint is dropped, never forwarded
  ([OTLP exposure](otlp.md#export)). The two keys are mutually exclusive
  (`config.go` lines 2135-2141).

| Variable                        | Default | Description                                                  |
| ------------------------------- | ------- | ------------------------------------------------------------ |
| `PROBECTL_OTLP_EXPORT_ENDPOINT` | (none)  | shared upstream collector; setting it enables export. Refused under `multi-tenant` and `regulated` |
| `PROBECTL_OTLP_EXPORT_PROTOCOL` | `grpc`  | `grpc` \| `http`                                             |
| `PROBECTL_OTLP_EXPORT_TOKEN`    | (none)  | bearer token sent to the shared collector                    |
| `PROBECTL_OTLP_EXPORT_INSECURE` | `false` | disable TLS; accepted for loopback endpoints only            |
| `PROBECTL_OTLP_EXPORT_CA_FILE` | (none) | optional PEM trust bundle for the shared HTTPS/gRPC collector; requires the shared endpoint and TLS |
| `PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS` | (none) | JSON object of per-tenant targets: `{"<tenant>":{"endpoint":"https://collector.example.com","token":"example-token","protocol":"grpc\|http","insecure":false,"ca_file":"/etc/probectl/collector-ca.pem"}}`. Each tenant exports only to its own collector and can use its own PEM trust bundle |

(`config.go` lines 1475-1479 and 1139-1144.)

An explicit `ca_file` replaces system roots for that export target. The file must
contain a PEM certificate bundle readable at startup; an unreadable or invalid
file fails startup. A CA file cannot be combined with `insecure`, and certificate
verification is never disabled.

### Ecosystem integrations

The [Grafana](glossary.md#grafana) data source API (`/v1/grafana/api/v1/*`), the
[federation](glossary.md#federation) endpoint (`/v1/prometheus/federate`) and the
remote-write receiver (`/v1/prometheus/write`) use the existing time-series
database settings (`PROBECTL_TSDB_MODE` and `PROBECTL_TSDB_URL`) and the `/v1`
API listener. They add no keys. Reads need `metrics.read` and remote-write needs
`metrics.write`. [Ecosystem integrations](ecosystem-integrations.md) has the
routes and the failure table.

#### CMDB

A configuration management database ([CMDB](glossary.md#cmdb)) is an inventory of
configuration items (CIs). The ServiceNow or NetBox integration tags incidents
and agents with the CI they belong to. It is off unless `PROBECTL_CMDB_PROVIDER`
is set, and it only reads ([Link incidents to your CMDB](ecosystem-integrations.md#link-incidents-to-your-cmdb)
has the routes, the lookup rules and the tenant checks).

| Variable                  | Default   | Meaning                                                            |
| -------------------------- | --------- | ------------------------------------------------------------------- |
| `PROBECTL_CMDB_PROVIDER`    | (none)    | `servicenow` or `netbox`; enables CI correlation. Needs `PROBECTL_CMDB_URL` and `PROBECTL_CMDB_SECRET` |
| `PROBECTL_CMDB_URL`         | (none)    | instance URL, for example `https://netbox.example.com`. HTTPS, or HTTP for a loopback host only; credentials, query parameters and fragments are refused |
| `PROBECTL_CMDB_SECRET`      | (none)    | ServiceNow `user:password` or NetBox token for a read-only integration user; never logged and set by environment only; the value may be a [secret reference](secrets.md#secret-references) |
| `PROBECTL_CMDB_TABLE`       | `cmdb_ci` | ServiceNow CI table that the Table API queries; ignored for NetBox  |
| `PROBECTL_CMDB_SERVICENOW_TENANT_ID` | seeded tenant under the `single` profile | canonical nonzero UUID of the one probectl tenant allowed to use the ServiceNow credential. Required under `multi-tenant` and `regulated`. Give the integration user access only to that tenant's inventory |
| `PROBECTL_CMDB_CACHE_TTL`   | `10m`     | how long a lookup result, including a miss, is cached; a CMDB outage serves the cached entry, even an expired one |
| `PROBECTL_CMDB_LOOKUP_TIMEOUT` | `15s` | positive deadline for one whole lookup, across pages, related CIs and selected facts |
| `PROBECTL_CMDB_MAX_RESPONSE_BYTES` | `4194304` | positive cumulative response bytes one lookup may read |
| `PROBECTL_CMDB_MEMORY_BYTES` | `536870912` | positive parser and result workspace admission for one lookup; each source byte counts 64 bytes against it. An allowance, not a preallocation |
| `PROBECTL_CMDB_NETBOX_TENANT_MAP` | (none) | JSON object that maps each probectl tenant UUID to its own positive-integer NetBox tenant ID, for example `{"11111111-1111-4111-8111-111111111111":"7"}`. Required for every tenant that uses NetBox correlation; a tenant with no entry gets no NetBox data |
| `PROBECTL_CMDB_CA_FILE` | (none) | PEM bundle that replaces the system roots when validating the CMDB's server certificate, for a self-hosted NetBox or a ServiceNow endpoint behind a private CA. Needs `PROBECTL_CMDB_PROVIDER`. An unreadable bundle or one with no certificate stops startup. Certificate validation is never disabled |

(`config.go` lines 1398-1411 and 2067-2075; [`cmdb.go`](../internal/config/cmdb.go)
lines 21-77; [`lookup_budget.go`](../internal/cmdb/lookup_budget.go) lines 95 and
109.) The map must name canonical tenant UUIDs and distinct IDs: a duplicate key,
a duplicate NetBox ID, a malformed ID or a map over 1 MiB stops startup with
`PROBECTL_CMDB_NETBOX_TENANT_MAP must map canonical tenant UUIDs to distinct
positive NetBox tenant ID strings`
([`netbox_tenancy.go`](../internal/cmdb/netbox_tenancy.go) lines 28-84). Only the
deployment operator sets the map, and a change applies on the next control-plane
restart. The same binding applies to a single-tenant deployment.

The CI-only real NetBox source proof has its own
[test harness settings and proof scope](../test/netbox/README.md).

### Cloud metric import

`probectl-cloud-metrics` imports AWS CloudWatch, Azure Monitor or Google Cloud
Monitoring rows from a local JSON Lines (JSONL) file into `/v1/prometheus/write`.
It never polls a cloud API; the file comes from your own export pipeline
([Cloud metric import](ecosystem-integrations.md#cloud-metric-import) has the
row shapes and a worked example). The API URL must be HTTPS, or HTTP for a
loopback host. Every remote-write response must come from that endpoint;
the importer refuses redirects before sending its bearer or tenant telemetry
to a second URL. For a control plane behind a private CA, set `PROBECTL_CA_FILE`
to a PEM bundle or pass `-ca-file`. The importer verifies the server certificate
through `internal/crypto`; an unreadable or invalid bundle fails before the first
POST. See [Ecosystem integrations](ecosystem-integrations.md#cloud-metric-import).

Most settings have a flag that overrides its variable; the bearer token is
environment-only ([`main.go`](../cmd/probectl-cloud-metrics/main.go)):

| Variable | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `PROBECTL_CLOUD_METRICS_PROVIDER` | `-provider` | (none) | `aws_cloudwatch_export`, `azure_monitor_export` or `gcp_cloud_monitoring_export`; any other value is refused |
| `PROBECTL_CLOUD_METRICS_FILE` | `-file` | `-` | JSONL export path; `-` reads standard input |
| `PROBECTL_CLOUD_METRICS_BATCH_SIZE` | `-batch-size` | `1000` | samples per remote-write request; the variable ignores a value that is not a positive integer, and the flag refuses one |
| `PROBECTL_API_URL` | `-url` | `https://localhost:8443` | probectl API base URL |
| `PROBECTL_CA_FILE` | `-ca-file` | system trust roots | PEM CA bundle for a privately issued control-plane certificate; verification stays enabled |
| `PROBECTL_TENANT` | `-tenant` | (none) | tenant UUID sent as `X-Probectl-Tenant`; required, and an empty value stops the command with `cloudmetrics: tenant_id is required` |
| `PROBECTL_API_TOKEN` | (no flag) | (none) | bearer token for `/v1/prometheus/write`; `-token` is refused so the credential stays out of process arguments |
| (none) | `-dry-run` | `false` | parse and validate without posting |

([`main.go`](../cmd/probectl-cloud-metrics/main.go);
[`cloudmetrics.go`](../internal/cloudmetrics/cloudmetrics.go).)

### AI assistant

The AI assistant answers root-cause and natural-language questions about one
tenant's telemetry. Its default provider, `builtin`, is an in-process
synthesizer that makes no network call. Any other `PROBECTL_AI_MODEL_PROVIDER`
sends prompts to a model endpoint over HTTP. [Remote-AI egress](ai-egress.md)
owns the consent, redaction and audit rules, and
[AI root-cause analysis](ai-rca.md#copy-paste-recipes) has a worked setup for each provider.

The control plane treats a model endpoint as **remote** unless its host is
`localhost` or a loopback IP address. A private-network address such as
`10.0.0.5`, or a name such as `llm.internal`, counts as remote. The configuration
loader enforces three rules and refuses to start when one fails:

- A remote endpoint must use `https`. A loopback endpoint may use `http`, for a
  model on the same host.
- A remote endpoint needs `PROBECTL_AI_EGRESS_ACK` set to the exact phrase in the
  table below. The phrase is a deliberate "yes, tenant data leaves" decision.
- An endpoint must be an `http` or `https` URL with a host and no embedded
  credentials.

The acknowledgment is the first of three gates. Per-tenant consent (denied by
default) and the audit record apply on every remote call. Builtin and loopback
calls are exempt: [the three gates](ai-egress.md#the-three-gates).

#### Redaction

Before a prompt leaves for a remote model, probectl masks sensitive values. One
gate with four doors applies the masks: the remote RCA model, MCP tool results,
the test-authoring model and native flow plan proposals
([one gate, four doors](ai-egress.md#one-gate-four-doors)). MCP tool results are
always gated, whatever the provider, including the builtin model. What is always
masked, what the keys below control and how masked labels stay stable are in
[what redaction masks](ai-egress.md#what-redaction-masks).

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_AI_MODEL_PROVIDER` | `builtin` | `builtin`, `ollama`, `openai` or `anthropic`. Any other value refuses start. `builtin` needs no network. |
| `PROBECTL_AI_EGRESS_ACK` | (none) | Must equal `yes-send-tenant-data-to-the-remote-model` whenever the endpoint is remote; any other value refuses start. The builtin provider and a loopback endpoint do not need it. |
| `PROBECTL_AI_REDACT_IPS` | `true` | Mask IP addresses in text sent to a remote model. |
| `PROBECTL_AI_REDACT_HOSTNAMES` | `true` | Mask hostnames. Internal names reveal a service inventory, so `false` is a deliberate opt-out. Secrets stay masked either way. |
| `PROBECTL_AI_REDACT_PII` | `true` | Mask email addresses, phone numbers and MAC addresses. |
| `PROBECTL_AI_REDACT_PATTERNS` | (none) | Your own regular expressions, separated by `;;`, masked as `[custom:<token>]` after the built-in masks. A pattern that does not compile refuses start. |
| `PROBECTL_AI_MODEL_ENDPOINT` | (none) | Base URL of the model. Required for any provider except `builtin`. |
| `PROBECTL_AI_MODEL_NAME` | (none) | Model name sent to the provider, for example `llama3.1`. |
| `PROBECTL_AI_MODEL_TOKEN` | (none) | API key or bearer token. Optional for a local Ollama. Accepts a [secret reference](secrets.md). |
| `PROBECTL_AI_MODEL_CA_FILE` | (none) | PEM trust bundle that replaces the system roots when validating the model endpoint's certificate, for a gateway behind a private certificate authority (Helm: mount it with `control.trustBundle.existingConfigMap` and point this key at the mounted path). An unreadable bundle, or one with no certificate, refuses start. Certificate validation is never turned off. |
| `PROBECTL_AI_MODEL_TIMEOUT` | `60s` | How long a model may take for one answer. After that the rules of probectl answer, and the answer says so. A model without a graphics card writes about 5 to 10 tokens a second, so give it `5m` or more. |
| `PROBECTL_AI_MAX_EVIDENCE` | `50` | Most signals one answer may gather. Range 1 to 1000. |
| `PROBECTL_AI_MAX_CONCURRENT` | `8` | Process-wide cap on concurrent analyses; a request over the cap gets HTTP `429`. Range 1 to 1024. It sits beneath the per-tenant [fairness](fairness.md) gate. |
| `PROBECTL_AI_PERSIST_ANSWERS` | `false` | Store a redacted copy of each answer with its model name and a hash of the AI settings. See [audit, limits and persistence](ai-rca.md#audit-limits-and-persistence). |
| `PROBECTL_AI_ANSWER_RETENTION` | `2160h` (90 days) | Age after which stored answers are deleted. Pruning runs only when a new answer is written, for that answer's tenant, in the same transaction as the save. A negative value refuses start. `0` deletes every stored answer of the tenant on the next write, including the answer that write stored. Separately, a tenant's own `ai_answer_retention_days` policy deletes stored answers in the daily lifecycle sweep ([data retention](data-retention.md)). |

### MCP server

The Model Context Protocol ([MCP](glossary.md#mcp)) lets AI applications such as
Claude Desktop call external tools. The MCP server exposes tenant- and
role-scoped probectl tools. Most read; a few write records inside the caller's
tenant; none changes a network device ([write tools](mcp.md#what-the-write-tools-can-and-cannot-do)). An MCP caller is an external AI reading tenant data,
so its tool results pass the same egress gate as the RCA model
([Remote-AI egress](ai-egress.md)). Two transports exist:

- **HTTP** is off by default. It needs an address and a TLS certificate and key,
  and every request needs a bearer token.
- **stdio** has no listener. The client starts `probectl-control mcp-stdio` as a
  subprocess and talks over stdin and stdout. The token comes from
  `PROBECTL_MCP_TOKEN` in that process's environment.

Mint a token with `probectl-control mcp-token --user <user-uuid>`. The command
prints the token once and stores only its hash. The flags, the authentication
steps and the tool catalog are in [MCP server](mcp.md#mint-a-token).

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_MCP_HTTP_ADDR` | (none) | Listen address, for example `:8090`. Setting it enables the HTTP transport. Without both TLS files below, startup is refused, so the endpoint is never plaintext. |
| `PROBECTL_MCP_TLS_CERT_FILE` | (none) | PEM server certificate. Required with the address. |
| `PROBECTL_MCP_TLS_KEY_FILE` | (none) | PEM server private key. Required with the address. |
| `PROBECTL_MCP_RATE_PER_MIN` | `120` | Tool calls per minute for each tenant. Range 0 to 100000; `0` disables the limit. Each control-plane replica counts separately ([rate limit](mcp.md#the-per-tenant-rate-limit)). |
| `PROBECTL_MCP_ALLOWED_ORIGINS` | empty | Comma-separated browser origins that may call the HTTP transport, for example `https://mcp-client.example`. Each entry is one `http` or `https` origin: scheme, host and optional port, with no wildcard, user information, path, query or fragment. A request without an `Origin` header (a native client) passes. A request whose `Origin` is not listed is refused with `403`, so an empty list refuses every browser origin. An invalid entry refuses start. Listener TLS and the bearer token stay required. |
| `PROBECTL_MCP_STDIO_WORKERS` | `2` | Requests that run at once per stream on the `2025-11-25` and `2026-07-28` protocol revisions. Positive integer. |
| `PROBECTL_MCP_STDIO_QUEUED` | `8` | Requests that wait per stream on those revisions. A full queue refuses new requests while cancellations still process. Closing stdin cancels active and queued work. Positive integer. |
| `PROBECTL_MCP_HTTP_WORK_TIMEOUT` | `3m` | Deadline for the work of one `2025-11-25` HTTP request, including encoding a large result. Must be positive. On that revision a client disconnect does not cancel the work; an explicit cancel or this deadline does. A `2026-07-28` request is cancelled when the client disconnects. |
| `PROBECTL_MCP_HTTP_ACTIVE_REQUESTS` | `1024` | `2025-11-25` HTTP requests admitted at once per process. A full pool refuses new work. Positive integer. |

### TLS / certificate observability

The control plane analyzes TLS and certificate posture from handshakes that probes
already captured: the HTTPS test and the eBPF layer-7 lane. It never dials a
target itself. The probe makes one narrow exception, a second record-only
handshake for servers that speak only legacy TLS; see
[the legacy-TLS peek](tls-observability.md#one-extra-handshake-the-legacy-tls-peek).
Findings become threat-plane incident signals. [TLS observability](tls-observability.md)
has the checks and the lanes.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_TRUSTCTL_URL` | (none) | Base URL of [trustctl](glossary.md#trustctl). When set, certificate findings carry a renewal link under it. It must be `https`, or `http` on loopback, or startup is refused ([handoff](tls-observability.md#trustctl-handoff)). |
| `PROBECTL_TLS_EXPIRY_WARNING` | `504h` (21 days) | How far ahead of expiry a certificate is flagged as expiring soon. A zero value falls back to 21 days. A negative value refuses start. |
| `PROBECTL_CT_ENABLED` | `false` | Opt in to Certificate Transparency correlation. This is an outbound fetch to the configured [CT](glossary.md#ct) endpoint. |
| `PROBECTL_CT_ENDPOINT` | `https://crt.sh` | CT search endpoint. Checked only when CT is enabled; it must be `https`, or `http` on loopback, or startup is refused. |

Certificate Transparency (CT) logs are public, append-only records of issued
certificates. With CT on, the analyzer looks up the serial number of each
uncached leaf certificate. A serial that no log lists becomes an info-severity
`ct_not_logged` finding, a prompt to look closer and not proof of a rogue
certificate. A CT service that is down, throttled or returns bad JSON produces no
finding, and posture analysis continues. The checker discards a response body over 1 MiB, or one with
trailing data after the JSON, before decoding. Request spacing,
caching and counters are in [CT correlation](tls-observability.md#ct-correlation-opt-in).

### Threat-intel enrichment

Threat-intel feeds are public lists of **indicators of compromise** (IOCs):
known-bad IP addresses, certificates and URLs. The control plane matches values
seen in your own telemetry against them and raises confidence-scored,
source-attributed threat-plane signals. A signal is not an [IPS](glossary.md#ips) (intrusion prevention system): detection
never does inline blocking, and nothing is blocked. [Threat-intel enrichment](threat-intel.md) has the feed and
acceptable-use table and the caveats.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_THREATINTEL_ENABLED` | `false` | Master switch. Enabling it makes outbound feed fetches; while it is off, no feed code runs ([status](threat-intel.md#status-off-by-default)). |
| `PROBECTL_THREATINTEL_REFRESH` | `6h` | How often each process refetches every selected feed. |
| `PROBECTL_THREATINTEL_FEEDS` | (all) | Comma-separated feed names from `spamhaus_drop`, `feodo_tracker`, `sslbl`, `sslbl_ja3`, `urlhaus`, `tor_exit`, `firehol_level1`. Empty selects all. `urlhaus` is read [from a mirror only](threat-intel.md#urlhaus-needs-a-mirror). An unknown name is skipped; if no name is known, a warning is logged and threat-intel stays off. |
| `PROBECTL_THREATINTEL_MIRROR` | (unset) | Base location that replaces every feed's public URL. Each feed loads from `<base>/<feed-name>`, for example `<base>/spamhaus_drop`. The base must be an absolute local directory, a local `file://` URL (read from disk, no connection), or an `https://` URL with certificate validation. Plain `http://`, URL credentials, queries, fragments, and relative paths refuse startup. A `file://` path that climbs out of the directory, including through a symlink, is refused. The mirror takes effect only while `PROBECTL_THREATINTEL_ENABLED` is `true`. |

Mirrored and public bodies are untrusted: the refresher accepts at most 32 MiB
per body and 1 MiB per line. An oversized or unreadable body fails in full;
the refresher keeps each source's last good indicators, so a feed outage or
truncation degrades the feature and never breaks a core path.

### Enterprise identity: SCIM + ABAC

SCIM is the standard API an identity provider uses to push user lifecycle into
applications: a joiner appears and a leaver is deactivated without anyone
touching probectl. ABAC (attribute-based access control) adds policy conditions
on top of RBAC roles, such as "editors may write tests only in project X". Both
have **no environment keys**. [SCIM and ABAC](scim-abac.md) has the routes and the
policy language.

An operator with `directory.write` mints a per-tenant SCIM token for the identity
provider in **Admin & Settings → Identity & access**, with
`POST /v1/directory/scim-tokens`, or with the control-plane command below. The
token prints once ([mint a token](scim-abac.md#mint-a-token)). With `--roles` it
manages only the roles you name. ABAC policies are
managed in the same Admin surface or at `/v1/abac/policies`. The directory-admin
APIs need `directory.read` or `directory.write`, and `/scim/v2/*` answers `401`
without a valid SCIM token.

```sh
probectl-control scim-token --tenant <tenant-uuid> --name okta --roles viewer,editor --expires-at 2027-01-01T00:00:00Z
```

SCIM provisioning is bounded per tenant by built-in constants, because it has no
environment keys:

| Limit | Value |
| --- | --- |
| SCIM users per tenant | 10,000 |
| SCIM groups per tenant | 2,000 |
| List `count` | default 100, maximum 200 |
| Request rate | 600 requests a minute, one bucket shared by all of a tenant's SCIM tokens |

The caps count every user and role row in the tenant, including rows SCIM did
not create. The rate limiter runs after the token resolves to a tenant, so an
unknown token gets `401` and never touches a bucket. A noisy or compromised token
therefore burns only its own tenant's budget.

### Change intelligence

Most outages follow a change. This feature accepts signed change webhooks
(deploys, configuration pushes, route changes, infrastructure-as-code applies,
commits) into a change timeline and correlates them with incidents. See
[change intelligence](change-intel.md) for the webhook contract, the providers
and signatures, and the replay handling.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_CHANGE_WEBHOOKS` | (none) | Comma-separated `id:tenant:provider:secret` credentials. `provider` is `generic`, `github` or `gitlab`. The secret is the last field, so it may contain `:` but not `,`, and its actual value must be at least 32 bytes. A [secret reference](secrets.md) may be shorter; the resolved value is checked before startup. Use URL-safe (hex or base64) secrets. A malformed entry, an unknown provider or a short resolved secret refuses start without logging the value. |
| `PROBECTL_CHANGE_CORRELATION_WINDOW` | `24h` | How far before an incident a change counts as a candidate cause. |

The `id` is a non-secret URL selector for `POST /ingest/changes/{provider}/{id}`.
The credential, not the payload, decides the tenant. Inject secrets from a secret
manager and never commit them.

### SIEM export

A SIEM (security information and event management system, such as Splunk,
Microsoft Sentinel, Elastic or Google Chronicle) is where a security team
collects events. This feature forwards the **audit stream** and **threat-plane
signals** there. probectl is the forwarder and not a SIEM: events are rendered in
a standard format and pushed. [SIEM export](siem.md) has the formats, the delivery
guarantees and their limits, and per-SIEM setup.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_SIEM_ENABLED` | `false` | Master switch. Enabling it opens an outbound connection to your SIEM. The `multi-tenant` and `regulated` deployment profiles refuse to start without it and an endpoint, because local audit rows are pruned only up to the SIEM cursor. |
| `PROBECTL_SIEM_PRESET` | `generic` | `generic`, `splunk`, `sentinel`, `elastic` or `chronicle`. The preset sets the authorization scheme and the default format. |
| `PROBECTL_SIEM_FORMAT` | (preset) | `syslog` (RFC 5424), `cef`, `ecs` or `otlp`. Empty uses the preset's format: `ecs` for Elastic, `otlp` for Chronicle, `cef` otherwise. |
| `PROBECTL_SIEM_ENDPOINT` | (none) | HTTPS ingest URL; `http` is allowed only on loopback. Enabled without it, the control plane logs a warning, leaves export off and keeps running. |
| `PROBECTL_SIEM_TOKEN` | (none) | Ingest credential. Splunk sends `Splunk <token>`, Elastic `ApiKey <token>`, other presets `Bearer <token>`. Accepts a [secret reference](secrets.md). |
| `PROBECTL_SIEM_CA_FILE` | (system trust roots) | Path inside the control-plane container to a readable PEM bundle for a privately issued SIEM certificate. A nonempty bundle replaces system roots; hostname verification stays on. A missing or invalid bundle, one set without enabled SIEM export, or one paired with an `http` endpoint refuses startup. Mount the public CA through Helm `control.extraVolumes`/`control.extraVolumeMounts` or a Compose volume override and set this key to the mounted path. |
| `PROBECTL_SIEM_AUTH_SCHEME` | (preset) | Pins the `Authorization` scheme: `apikey`, `bearer`, `basic` (the token is `user:password`, encoded for you), `splunk` or `none`. OpenSearch takes Basic where Elasticsearch takes ApiKey, so `PROBECTL_SIEM_PRESET=elastic` with this key set to `basic` is the OpenSearch combination. |
| `PROBECTL_SIEM_POLL_INTERVAL` | `30s` | How often the audit-stream poller wakes. |
| `PROBECTL_SIEM_BUFFER` | `100000` | How many security events one tenant may have waiting for the SIEM, 1 to 1,000,000. They wait in Postgres, so a restart loses none. At the limit new ones wait for room instead of being dropped ([threat stream](siem.md#threat-stream-a-queue-per-tenant)). |
| `PROBECTL_SIEM_PROVIDER_ENDPOINT` | (none) | HTTPS ingest URL of a SIEM that only the provider reads. It receives the provider's own audit stream, [break-glass](glossary.md#break-glass) included, and no tenant's. It works without `PROBECTL_SIEM_ENABLED` and must differ from `PROBECTL_SIEM_ENDPOINT` ([the provider's own stream](siem.md#the-providers-own-stream)). |
| `PROBECTL_SIEM_PROVIDER_TOKEN` | (none) | Its ingest credential, sent the way its preset sends it. Accepts a [secret reference](secrets.md). |
| `PROBECTL_SIEM_PROVIDER_PRESET` | `generic` | `generic`, `splunk`, `sentinel`, `elastic` or `chronicle`. Sets its authorization scheme and format. |
| `PROBECTL_SIEM_PROVIDER_CA_FILE` | (system trust roots) | PEM bundle for its certificate when a private CA issued it. |
| `PROBECTL_SIEM_REDACT_KEYS` | (none) | Extra audit `data` keys to scrub, on top of the built-in secret and personal-data key list. |
| `PROBECTL_SIEM_AUDIT_IDENTITY` | `clear` | `clear` or `pseudonymize`. `clear` sends the real actor, because the SIEM is your own security team's system and must say who did what. `pseudonymize` masks actor identities in the SIEM copy. |
| `PROBECTL_SIEM_AUDIT_PRUNE_MASKED` | `false` | With `pseudonymize`, local audit rows are not pruned past the SIEM delivery cursor, because the masked copy cannot replace them. `true` prunes anyway. |

Audit forwarding resumes from a saved per-tenant cursor, so a restart or a SIEM
outage continues where delivery stopped, and failed sends retry. Audit events are
redacted before they leave: a key list first, then a text scrubber. In `clear`
identity mode the scrubber masks only secrets, payment-card numbers and US Social
Security numbers; `pseudonymize` also masks personal data
([redaction](siem.md#redaction)). Threat signals also pass through the
always-mask secret scrubber before formatting; source identities remain visible
to the operator's SOC.

Inbound syslog collection is a separate feature, not SIEM export. Its keys are
under [Syslog receiver](#syslog-receiver).

### MSP device inventory from RMM

A remote monitoring and management ([RMM](glossary.md#rmm)) tool discovers device candidates. This
key brings them into the owning tenant for operator review, and agent deployment
reuses the same site mapping.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_RMM_INVENTORY_CONFIG` | (none) | MSP-only. A deployment [secret reference](secrets.md) to an array of site mappings and inventory credential references. The control plane reads it only when the license grants the `provider_plane` feature; then a value that is not a secret reference refuses start. See [MSP deployment from RMM](ops/rmm-deployment.md#msp-deployment-from-rmm). |

### On-call + ITSM integration

[ITSM](glossary.md#itsm) (IT service management) tools such as ServiceNow and Jira track operations
work, and on-call tools such as PagerDuty and Opsgenie page the right person.
This feature mirrors incidents into them: it pages on-call, posts to chat, and
opens tickets that sync both ways. probectl is the forwarder and not the system
of record. [On-call + ITSM](oncall-itsm.md) has the connector matrix, the ticket
mapping and the inbound webhook contract. `GET /v1/oncall/status` and
`probectl oncall status` show the tenant-scoped posture. The response is
redacted and never returns connector secrets.

| Variable | Default | Description |
| --- | --- | --- |
| `PROBECTL_NOTIFY_CONNECTORS` | (none) | Outbound connectors, comma-separated, each `tenant\|provider\|endpoint\|secret`. The secret is the last field, so it may contain `\|` but not `,`. Providers: `pagerduty`, `opsgenie`, `slack`, `teams`, `servicenow`, `jira`, `psa`, `autotask`, `halopsa`. `psa` needs a non-empty HMAC secret. `autotask` and `halopsa` need a non-empty connection secret and allow one connector per tenant. Remote endpoints must be `https`; plain `http` is allowed only on loopback. Examples per provider: [configure a connector](oncall-itsm.md#configure-a-connector). |
| `PROBECTL_NOTIFY_INBOUND` | (none) | Inbound status-sync credentials, comma-separated, each `id:tenant:provider:secret`. The `id` selects the credential in `POST /ingest/itsm/{provider}/{id}`. The secret may contain `:` but not `,`, and its actual value must be at least 32 bytes. A short [secret reference](secrets.md) is accepted only when it resolves to at least 32 bytes; otherwise startup fails without logging the value. See [inbound status sync](oncall-itsm.md#inbound-status-sync). |
| `PROBECTL_NOTIFY_CA_FILE` | (none) | PEM trust bundle that replaces the system roots for every connector's server certificate and for `POST /v1/oncall/test`, for a self-hosted Jira, ServiceNow or professional services automation ([PSA](glossary.md#psa)) tool behind a private certificate authority. Include the public roots too when other connectors reach public providers. Requires `PROBECTL_NOTIFY_CONNECTORS`. An unreadable or certificate-less bundle refuses start. Certificate validation is never turned off. |
| `PROBECTL_HALO_PSA_BILLING_CONFIG` | (none) | MSP-only HaloPSA usage sync: a deployment secret reference to an array of tenant-to-subscription mappings. Read only when the license grants `metering`; then a value that is not a secret reference refuses start. See [HaloPSA usage billing](oncall-itsm.md#halopsa-usage-billing-msp). |
| `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` | (none) | MSP-only Autotask usage sync: a deployment secret reference to an array of tenant-to-contract-service mappings. Read only when the license grants `metering`; then a value that is not a secret reference refuses start. See [Autotask usage billing](oncall-itsm.md#autotask-usage-billing-msp). |

Connectors are off until you configure them, and each is an outbound connection
to your tooling. A connector fires only for its own tenant. Paging and ticket
creation are idempotent, so a retry or a restart never double-pages, and an
inbound resolve is never echoed back to the system it came from. Inbound
deliveries must be signed or carry the shared token over TLS; an unsigned or
forged delivery gets `401`. Inject secrets from a secret manager and never commit
them. `POST /v1/oncall/test` sends a test incident through an already-configured
connector for the caller's tenant; the browser never supplies endpoints or
secrets.

### Topology graph + what-if

The topology graph is the live map probectl assembles from eBPF, BGP and device
streams and path discoveries: nodes (hosts, services, devices, prefixes) and the
edges between them. What-if is a simulation over that map: "if this link or node
disappeared, what would be cut off?". `GET /v1/topology` returns the graph,
and `POST /v1/topology/whatif` runs the simulation. See [topology](topology.md). The
simulation bounds are `PROBECTL_TOPOLOGY_WHATIF_*` in the control-plane table
earlier on this page.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_TOPOLOGY_ENGINE` | `indexed` | Graph engine: `indexed` (adjacency-indexed, for large graphs) or `memory` (the simpler reference engine). Both sit behind the same query API. The key is not validated: any value other than `memory` selects the indexed engine ([engines](topology.md#engine-in-memory-vs-indexed)). |

### FinOps / egress cost

Cloud providers bill for **egress**: bytes that leave a zone, region or cloud.
This engine prices the flow volume probectl already observes (bytes times public
list rates) entirely locally. It never calls a billing API, so the numbers are
estimates with stated provenance. See [FinOps](finops.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_COST_ENABLED` | `true` | Run the cost engine over the local flow stream. |
| `PROBECTL_COST_ZONES` | (none) | Comma-separated `cidr=zone` or `cidr=zone/region` rules, for example `10.0.1.0/24=us-east-1a`. A zone without a region drops one trailing lowercase letter to get it, so `us-east-1a` gives `us-east-1`. |
| `PROBECTL_COST_SERVICES` | (none) | Comma-separated `cidr=service:team` rules for showback. |
| `PROBECTL_COST_BUDGETS` | (none) | Comma-separated `team:<name>=<usd>` or `service:<name>=<usd>` monthly budgets, for example `team:payments=500`. Each amount is a positive finite number and each target appears once. A breach produces one cost-plane signal per UTC calendar month. |
| `PROBECTL_COST_PRICES_FILE` | (none) | JSON price table that overrides the embedded public list rates. Read only while `PROBECTL_COST_PRICED` is `true`. Maximum 1 MiB; an oversized or malformed file fails startup. |
| `PROBECTL_COST_PRICED` | `true` | `false` selects volume-only mode: bytes are attributed and no dollar figure is invented. |

`PROBECTL_COST_ZONES`, `PROBECTL_COST_SERVICES` and `PROBECTL_COST_BUDGETS` are
**deployment-wide**: one map applies to every tenant. In a pooled deployment two
tenants that share a prefix would be cross-attributed, and a budget keyed on a
shared owner would fire for every tenant. The `multi-tenant` and `regulated`
values of `PROBECTL_DEPLOYMENT_PROFILE` therefore refuse these three keys at
startup while the cost engine is enabled. Leave them unset there; each tenant
can set [its own maps](finops.md#a-tenants-own-maps) instead, which every profile
accepts, and a tenant with none runs in volume-only terms. The price table is the
same for every tenant and stays allowed in every profile ([classification and pricing](finops.md#how-traffic-is-classified-and-priced)).

`GET /v1/cost/summary` returns the summary, and the Cost page shows it.

### SLO engine

An **SLO** (service-level objective) is a reliability target, such as "99.9% of
probes to this service succeed over 30 days". The **SLI** is the measured
indicator behind it, and the **error budget** is the failure the target allows.
OpenSLO is the vendor-neutral YAML format for declaring SLOs. The engine reads
synthetic-probe results and emits error budgets and multi-window burn-rate
signals. See [SLOs](slo.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_SLO_ENABLED` | `true` | Run the SLO engine over synthetic results. |
| `PROBECTL_SLO_DIR` | (none) | Directory of OpenSLO v1 `.yaml` or `.yml` files, several documents per file allowed. Each file is limited to 1 MiB. A missing directory, a malformed or oversized file, or a duplicate name within a tenant fails startup. |
| `PROBECTL_SLO_BURN_WINDOWS` | (none: fast `1h/5m@14.4`, medium `6h/30m@6`, slow `3d/6h@1`) | The burn-rate ladder for every SLO: a comma-separated list of `name:long/short@burn:severity`, such as `page:2h/10m@10:critical,ticket:1d/2h@2:warning`. At most six windows; the long window must exceed the short one; severity is `critical`, `warning` or `info`. A malformed value fails startup ([burn-rate alerts](slo.md#error-budgets--multi-window-burn-rate-alerts)). An SLO whose document sets the `probectl.io/burn-windows` annotation uses its own ladder instead ([SLOs](slo.md)). |

Under the `multi-tenant` and `regulated` profiles every definition must carry
`metadata.labels.tenant`, or startup fails ([tenant binding](slo.md#tenant-binding)).
`GET /v1/slos` returns statuses, `GET /v1/slos/openslo` exports OpenSLO, and the
SLOs page shows both.

### Compliance / segmentation validation

**Segmentation** is the declared rule set of who may talk to whom, for example
"only the app tier may reach the database tier". Firewalls enforce such rules.
This validator checks them against the traffic probectl observed and produces
evidence that the boundaries hold, or a verdict that names the flow that crossed
one. It validates only; it never enforces. See [compliance](compliance.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_COMPLIANCE_ENABLED` | `true` | Run the segmentation validator over observed flow and eBPF traffic. |
| `PROBECTL_COMPLIANCE_POLICY_DIR` | (none) | Directory of segmentation policy `.yaml` or `.yml` files. Each file is limited to 1 MiB. A malformed or oversized file, or a duplicate policy name, fails startup. |
| `PROBECTL_COMPLIANCE_FRAMEWORKS_FILE` | (none: the built-in NIS2, DORA and GAIA-X mappings) | A JSON array of framework mappings the auditor bundle carries instead of the built-in ones: `{"id", "framework", "area", "ref", "sections"}`, with `sections` naming the bundle's sections. A malformed file stops startup ([compliance](compliance.md)). |

A tenant declares its own policies without any setting ([compliance](compliance.md#a-tenants-own-policies)).
The policy directory is for a one-tenant deployment: a file's zones are CIDR-to-zone maps that apply to **every** tenant, so the
directory is deployment-wide. The `multi-tenant` and `regulated` profiles refuse
it at startup while the validator is enabled; leave it unset there. Re-alerting is
set by `PROBECTL_COMPLIANCE_REALERT` in the control-plane table earlier on this
page. A value below `24h` does not make a violation repeat sooner, because the
engine's own 24-hour latch is a constant ([re-alert window](compliance.md#the-re-alert-window)).

`GET /v1/compliance` returns verdicts, `GET /v1/compliance/evidence` returns signed
evidence, and the Compliance page shows both.

### Collective internet-outage view

"Is it us, or is it the internet?" A local engine detects outages from your own
vantage points (many tests failing toward one provider at once). Only if you opt
in, it also correlates them with public outage feeds (IODA, the Georgia Tech Internet Outage Detection and Analysis service, and Cloudflare Radar)
that report trouble in the same networks or countries. See [outage view](outage.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_OUTAGE_ENABLED` | `true` | Run the local engine: vantage detection over your own results, plus correlation with any loaded feed events. The engine makes no outbound call. |
| `PROBECTL_OUTAGE_FEEDS_ENABLED` | `false` | Opt in to the public feeds. Enabling it makes outbound fetches ([what leaves your network](outage.md#what-leaves-your-network)). |
| `PROBECTL_OUTAGE_FEEDS` | (all) | Feeds to load: `ioda`, `cloudflare_radar`. Unknown names are skipped. |
| `PROBECTL_OUTAGE_REFRESH` | `10m` | Feed refresh interval. Last good data is kept on failure. |
| `PROBECTL_OUTAGE_RETENTION` | `48h` | How long events are kept and queried. |
| `PROBECTL_OUTAGE_RADAR_TOKEN` | (none) | Cloudflare API token required only for the direct Radar API. Accepts a [secret reference](secrets.md). Without it and without an outage mirror, the Radar feed is omitted and the control plane logs that. The token is never sent to a mirror. |
| `PROBECTL_OUTAGE_MIRROR` | (unset) | Base location that replaces the feeds' public URLs. Each feed loads from `<base>/<feed-name>`, for example `<base>/ioda`. It accepts the same absolute-directory, local `file://`, and certificate-validated `https://` forms as `PROBECTL_THREATINTEL_MIRROR`; plain `http://` refuses startup. The mirror takes effect only while `PROBECTL_OUTAGE_FEEDS_ENABLED` is `true`. |

`GET /v1/outages` returns the view, and the Internet outages page shows it. Resolving an
IP address to an AS number or country uses the open-data enricher, which any
`PROBECTL_FLOW_ENRICH_*` source switches on (see
[Open-data enrichment](#open-data-enrichment)). Without an enricher the response
reports the degradation.

### RUM convergence

**[RUM](glossary.md#rum)** (real-user monitoring) is timing data that real browsers report from real
visits, sent as small beacons. It complements synthetic probes: synthetics show a
path is broken before users arrive, and RUM shows what users experienced.
*Convergence* lays the two over each other for the same service. See [RUM](rum.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_RUM_ENABLED` | `false` | Enable the browser-beacon ingest and the convergence engine. This is an inbound surface, so it is opt-in. Enabled with an empty app registry fails startup. |
| `PROBECTL_RUM_APPS` | (none) | Comma-separated registry entries `key=tenant/app` with optional `;origins=<origin>\|<origin>` and `;hosts=<host>\|<host>` options, for example `pk_shop=<tenant-id>/shop;origins=https://shop.example;hosts=shop.example`. `origins` is required under `multi-tenant` and `regulated` and optional under `single`. An origin must be `https`, or `http` on loopback. A beacon from another origin or reporting another host is refused with `403`. Each beacon binds to its key's tenant. |
| `PROBECTL_RUM_RATE_PER_MIN` | `300` | Beacons per minute for each app key. Range 0 to 1,000,000; `0` is unlimited. Above the limit the answer is `429` with `Retry-After`. |

Browsers send beacons to `POST /ingest/rum`, and `GET /v1/rum` returns the convergence view.
Beacons are consent-gated: one without explicit consent is rejected. The privacy rules and ingest checks are in [RUM](rum.md#ingest-hardening-guardrail-12). The
browser snippet is `web/public/probectl-rum.js`.

### Carbon / power observability

Moving bytes costs energy, and energy has a carbon intensity. This engine
multiplies observed traffic volume by published energy coefficients and your
grid's intensity to produce **estimates**, always labeled as such, entirely
locally. See [carbon](carbon.md).

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_CARBON_ENABLED` | `true` | Run the estimate over the local flow stream. The methodology is served with every response. |
| `PROBECTL_CARBON_GRID_GCO2E` | `436` | Your grid's carbon intensity in gCO2e per kWh; the default is a world average, so set yours. Integer from 1 to 5000. A value outside the range, or a non-integer, refuses start. |

Attribution reuses `PROBECTL_COST_ZONES` and `PROBECTL_COST_SERVICES`. The carbon
engine is on by default and refuses these deployment-wide maps at startup in
`multi-tenant` and `regulated` profiles, even if the cost engine is disabled.
Two tenants can use the same CIDR for different services; a shared map would
show one tenant's label in the other's summary. Leave both maps unset in those
profiles. Carbon then reports tenant-scoped volume with unknown locality and
unattributed service/team labels.
`GET /v1/carbon` returns the estimate, and the Cost page shows it. The chaos
injector and the large-scale gate are test-harness tools; see
[chaos](chaos.md) and [scale gate](scale-gate.md).

### Editions / license

A license file is a small signed document that states the tier, the feature list,
the expiry and the customer. Verification is offline: the control plane checks an
Ed25519 signature against public keys compiled into the binary, so it makes no
network call. [Editions and licensing](editions.md)
owns the file format, the signing command (`probectl-license`) and the gating
pattern.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_LICENSE_FILE` | (none) | Path to the license file (at most 1 MiB). Unset means no license: the full free core runs. A path that is missing, oversized, forged, corrupt or signed by an untrusted key refuses start ([invalid versus expired](editions.md#invalid-is-a-startup-error-expired-is-not)). A license issued more than 24 hours in the future also refuses start. |
| `PROBECTL_LICENSE_PUBKEYS_B64` | (none) | **Build-time, not runtime.** Comma-separated base64 PEM Ed25519 public keys linked into `probectl-control` and `probectl-license` as extra trust anchors. The Makefile variable, the Docker build argument `LICENSE_PUBKEYS_B64` and `scripts/build-release-binaries.sh` carry it. The anchors also include every `internal/license/trusted_keys/*.pub` file in the source tree. The running program never reads this variable from its environment. A build with no anchor runs the free core and refuses any license file; `probectl-control version` prints the anchor count ([trust anchors](editions.md#trust-anchor-build-time-only)). |

An expired license is not an error. For 30 days after `expires_at` every granted
feature keeps working and the web UI shows a banner. After that, commercial
features become read-only: they keep serving reads and refuse writes, and
telemetry pipelines are unaffected ([expiry ladder](editions.md#runtime-states-the-expiry-ladder)).
The control plane also records the latest clock reading it has seen in a state
file beside the license file, so setting the host clock back does not revive an
expired license. Writing that file is best effort: on a read-only license
directory the protection is off ([clock rollback](editions.md#the-ladder-resists-a-rolled-back-clock)).

Commercial features are built only at the `Build*` seams in
`cmd/probectl-control`, and the check is in `internal/license`; an unlicensed
feature is hidden, and its routes answer `404`. License state and the
feature-to-tier map come from `GET /v1/editions` and appear on **Admin → Editions**, the
one place tiers show when unlicensed ([unlicensed behavior](editions.md#unlicensed-ux)).

### Provider / management plane (ee/)

The [provider plane](glossary.md#provider-plane) is the console an
[MSP](glossary.md#msp) (managed service provider) uses to provision, suspend and
offboard [tenants](glossary.md#tenant). It is a separate privilege domain:
operators have their own accounts, sessions and audit stream, and no standing
access to tenant telemetry. [Break-glass](glossary.md#break-glass) is the only
path to that telemetry. An operator requests a grant with a reason and a
lifetime, a tenant administrator approves it, it expires, and the provider audit
stream records each read. The approver holds the tenant permission
`directory.write`. It is never the requesting operator, nor any provider
operator who shares that identity, and a tenant administrator can also revoke a
grant it approved. [Provider plane](provider-plane.md) owns the model, and its
[break-glass
section](provider-plane.md#break-glass-the-only-path-to-tenant-telemetry) owns
the steps.

The plane exists only when the license grants `provider_plane`, and the
`tierFeatures` table in `internal/license` lists that feature under the MSP tier
only. Without it, every `/provider/` path answers a plain `404`, the same as an
unknown path.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` | (none) | The secret that creates the first operator through `POST /provider/v1/auth/bootstrap`. The control plane reads it as a literal value, never as a secret reference. It refuses to start when the value is set and weak. The value must be at least 32 bytes long, and its Shannon entropy must reach 128 bits. Shannon entropy here is the average information per byte, computed from how often each byte value occurs in the token itself, multiplied by the token length. The refusal names the key, says it is "too weak" and reports the length it received. A random 32-character hex string fails the entropy test, because a perfectly uniform one would score exactly 128 bits and a random one scores less. Generate the token with `openssl rand -hex 32`, which gives 64 hex characters. Unset means bootstrap is not configured. The endpoint is single use: once any operator exists an attempt answers `403`. A throttled caller gets `429` first, a read-only license gets a `403` with a different code, and a racing second attempt gets `409`. [Provider plane](provider-plane.md#bootstrap--enrollment--login) lists the codes |
| `PROBECTL_PROVIDER_BREAKGLASS_MAX_TTL_MINUTES` | `240` | The longest lifetime a break-glass grant may be requested for, in minutes. Range 5–1440. A request with no lifetime, or one above this cap, is refused with `400` |

The plane also requires `PROBECTL_ENVELOPE_KEY`, because it seals each
operator's [TOTP](glossary.md#totp) (time-based one-time password) secret under
that key before storing it. It requires a database, the incident-response public
key directory (`PROBECTL_IR_PUBLIC_KEY_DIR`) and a signed audit export
(`PROBECTL_AUDIT_WORM_DIR`). If one is missing, startup stops. The errors for
the key, the directory and the export name the setting. Operator multi-factor
authentication ([MFA](glossary.md#mfa)) is mandatory. Suspending a tenant makes
the API answer its users with `403 tenant_suspended` and leaves its data and
ingestion untouched. [Provider plane](provider-plane.md#configuration) lists
every key the plane reads, and [Engineering eval
smoke](development.md#engineering-eval-smoke) states the preconditions for a
provider evaluation.

### Siloed / hybrid isolation (ee/)

Two models keep tenants apart. A **pooled** tenant shares tables with the other
tenants, and every row carries a `tenant_id` filter. A **siloed** tenant has its
own Postgres schema, [ClickHouse](glossary.md#clickhouse) database, bus topic
namespace and object key namespace. A **hybrid** deployment mixes the two per
tenant. Pooled is the default and needs no configuration. Siloed and hybrid
tenants need a license that grants `siloed_isolation`, and the provider picks
the model per tenant at provisioning (`isolation_model`, plus an optional
`residency`). [Tenant isolation models](isolation.md) owns the mechanics.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_DATAPLANES` | (none) | Named residency data planes: `name=clickhouseURL[;name=clickhouseURL...]`, for example `eu=https://ch-eu:8443;us=https://ch-us:8443`. With a `siloed_isolation` license, a malformed entry, a repeated name or a URL that does not start with `http://` or `https://` stops startup. The `multi-tenant` and `regulated` profiles require `https://` and no credentials in the URL. Every plane except an `http://` loopback one also needs a credential file in `PROBECTL_DATAPLANE_BASIC_AUTH_FILES`: its own file, or the pooled `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE` when it shares the pooled ClickHouse origin. A tenant's `residency` names the plane that holds its ClickHouse database |
| `PROBECTL_DATAPLANE_OBJECTSTORE_DIRS` | (none) | pins each residency plane's tenant objects to its own directory: `name=/abs/dir[;name=/abs/dir...]`, with names from `PROBECTL_DATAPLANES`. A pinned tenant's artifacts (screenshots, reports, exports, snapshots) are then written to, read from and erased from that directory only; unpinned tenants and deployment-wide keys stay on the default object store. Mount a volume that sits in the plane's region. An unknown plane name or a relative directory stops startup. Details: [Tenant isolation models](isolation.md#residency) |
| `PROBECTL_DATAPLANE_BUS_BROKERS` | (none) | gives each residency plane its own bus brokers: `name=host:port,host:port[;name=...]` (NATS server URLs in NATS mode), with names from `PROBECTL_DATAPLANES`. A pinned tenant's lanes, `probectl.t-<slug>.*` with their dead-letter lanes, are then created, published, consumed and replayed on its plane's brokers only; shared topics and pooled tenants stay on `PROBECTL_BUS_BROKERS`. The plane's brokers use the deployment's `PROBECTL_BUS_MODE`, `PROBECTL_BUS_TLS_CA_FILE` and `PROBECTL_BUS_SASL_*` settings. Needs `PROBECTL_DATAPLANES` and `PROBECTL_BUS_MODE=kafka` or `nats`. An unknown plane, an empty broker list or a plane that also declares `bus` in-region stops startup. Details: [Tenant isolation models](isolation.md#residency) |
| `PROBECTL_DATAPLANE_TSDB_URLS` | (none) | gives each residency plane its own Prometheus-compatible TSDB: `name=https://tsdb:8428[;name=...]`, with names from `PROBECTL_DATAPLANES`. A pinned tenant's series are then written to, read from (PromQL selectors, raw PromQL for alerts and device and AI reads, raw samples for SLOs and baselines) and erased from its plane's TSDB only; global self-metrics and pooled tenants stay on `PROBECTL_TSDB_URL`. A raw query must pin one `tenant_id`. In a shared ingest batch a plane whose TSDB is down fails only its own tenants. Needs `PROBECTL_DATAPLANES` and `PROBECTL_TSDB_MODE=prometheus`. An unknown plane, a URL with credentials in it, a plane URL on the default TSDB's origin, or a plane that also declares `metrics` in-region stops startup. Details: [Tenant isolation models](isolation.md#residency) |
| `PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES` | (none) | each residency plane's TSDB credential file: `name=/abs/path.json[;...]`, the same JSON format as `PROBECTL_TSDB_BASIC_AUTH_FILE`, owner-only. The default TSDB's credential is never sent to a plane's TSDB, so when `PROBECTL_TSDB_BASIC_AUTH_FILE` is set, every plane in `PROBECTL_DATAPLANE_TSDB_URLS` except a loopback `http://` development target needs its own file. A relative path or a plane not in `PROBECTL_DATAPLANE_TSDB_URLS` stops startup |
| `PROBECTL_DATAPLANE_IN_REGION` | (none) | declares which of the deployment's shared services run in each plane's region: `name=postgres,objects,bus,metrics[;...]`. Every store that holds a pinned tenant's data must be pinned to its plane or declared here; a tenant whose plane leaves one unaccounted is quarantined (`residency_store_unaccounted`) and its object writes, lane publishes and series are refused. A plane may not both pin and declare its object store, its bus or its metrics. Unknown planes or store names stop startup |

The pin covers a tenant's ClickHouse database only. Postgres, the metrics store,
the object store and the bus brokers stay on the deployment's shared services
([Isolation: residency](isolation.md#residency)). If a siloed or hybrid tenant
names a plane that this key no longer lists, the default failure mode
(`quarantine`, set by `PROBECTL_SILO_FAILURE_MODE`) isolates only that tenant.
Only an explicit `stop` refuses startup ([Isolation:
quarantine](isolation.md#quarantine-one-tenant-fails-the-rest-run)). Offboarding
changes a tenant's status only, for every model ([Isolation:
lifecycle](isolation.md#lifecycle)).

### Deployment theme and product identity

`PROBECTL_THEME_OVERRIDES` (its row is in the Control plane table) sets one
design-token map for the whole deployment. The value is a JSON object with
string values, because CSS color functions and font lists can contain commas. At
startup the control plane checks every token name, every value, the cap of 64
entries, and the contrast of the result against both shipped themes. It refuses
to start when a check fails. Color tokens take a bare HSL (hue, saturation,
lightness) triplet such as `28 85% 30%`. The deployment may also override
`--radius-control`, `--radius-panel`, `--radius-pill`, `--font-sans`,
`--font-mono` and `--font-display`. The light and dark themes stay built in, and
light is the default.

The public `GET /branding` route answers before authentication, so the sign-in
page and the signed-in console read the same theme. Its `product_name` is always
`probectl`, and it adds the validated `token_overrides` when any are set. A
deployment with no provider plane answers with `Cache-Control: public,
max-age=60`. A deployment with the provider plane answers `private, no-store`
and `Vary: Host, Cookie, Authorization`, because the brand then depends on the
host or the signed-in tenant.

Per-customer white-label branding belongs to the same MSP-only `provider_plane`
feature: the control plane attaches the brand store only inside that license
check, and no separate feature key exists. An MSP administrator can set a
customer's name, logo, colors and domain through the provider plane. **Powered
by probectl** is fixed. It is a constant in the code, it has no field in the
brand document, and the customer-facing surfaces add it themselves, so no brand
can remove or restyle it. [MSP customer branding](white-label.md) owns the
limits and the rendering.

### Advanced data governance (`governance`, ee/)

Per-tenant data classification and redaction, composed with retention, residency
and [BYOK](glossary.md#byok) (bring your own key). It has no keys of its own.
The classification and masking code is core, so the `?redact=true` export option
works on every edition and masks personal data with the `partial` strategy. The
`governance` license feature adds a per-tenant policy, stored in
`tenant_governance` (migration 0033) and set from the provider plane with `GET`
and `PUT /provider/v1/tenants/{id}/governance`. IP addresses count as personal
data by default. [Governance](governance.md) owns the model. `GET
/v1/lifecycle/export?redact=true` is the redacted export.

### Tenant lifecycle: export, retention, erasure (core)

Export and verifiable deletion are core in every edition. A tenant user with the
right permission runs them:

| Route | Permission | What it does |
|---|---|---|
| `GET /v1/lifecycle/export` | `lifecycle.export` | Streams the tenant's data as one archive. `?redact=true` masks personal data |
| `POST /v1/lifecycle/subjects/export` | `lifecycle.export` | The same for one data subject, with a body such as `{"subject":"alice@example.com","redact":true}` |
| `GET` and `PUT /v1/lifecycle/retention` | `lifecycle.erase` | Reads and sets the tenant's retention clocks |
| `POST /v1/lifecycle/erase` | `lifecycle.erase` | Erases the whole tenant. The body `{"confirm":"<slug>"}` must name the tenant's slug (spaces trimmed, case ignored). Irreversible |
| `POST /v1/lifecycle/subjects/erase` | `lifecycle.erase` | Erases one data subject. `confirm` must equal `subject` after trimming spaces |

A provider operator with the `admin` role can also start a whole-tenant erase
with `POST /provider/v1/tenants/{id}/erase`. The provider console has no erase
button. The subject routes take the subject in a `POST` body, so it does not
land in a URL. [Tenant offboarding](runbooks/tenant-offboarding.md) is the
procedure, and [Data retention](data-retention.md) is the data-class and purpose
matrix for the clocks.

The erase engine deletes from each store, counts most of them again afterwards,
and returns an **attestation**: the deletion report. It lists each store, how
many rows were deleted, whether the store verified at zero, the backup policy
text, and `complete`. It ends with `report_sha256`, a
[SHA-256](glossary.md#sha-256) digest of the report computed with that field
empty. The report is not signed. Before the call returns, the engine appends the
digest, the slug, `complete` and the store count (not the report) to the
provider audit stream, a tamper-evident chain. The tenant keeps the report, and
the digest on the provider stream lets an auditor check that the report was not
edited later. When Prometheus's admin delete API is disabled, the metric-series
entry reads `MANUAL STEP REQUIRED` and `complete` is `false`. [Offboarding:
erase](runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable) lists the
per-store checks and the three entries that are not re-read.

A subject erase returns a smaller receipt. It holds the tenant ID, the subject
as a tenant-scoped hash in `subject_hash`, the actor, the `reason` text the
caller sent, trimmed of surrounding whitespace (so keep the subject out of
`reason`), start and finish times, one result per plane, `complete` and
`report_sha256`. It is not a tenant deletion attestation: the audit stream keeps
its rows and projects the subject as erased, and backups age out under the
backup policy. [Data retention](data-retention.md#what-a-subject-erase-reports)
lists the per-plane statuses, and [its audit
section](data-retention.md#audit-entries-and-the-erase-boundary) explains the
erase marker. [Offboarding: subject
erasure](runbooks/tenant-offboarding.md#1a-subject-export--erasure-data-subject-request)
has the requests.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_BACKUP_RETENTION_NOTE` | (empty) | Your backup-expiry statement. The attestation's `backup_policy` field carries it word for word. When unset, the field carries a fixed sentence that tells the reader to set this key |
| `PROBECTL_BACKUP_RETENTION_DAYS` | `0` | The age, in days, at which your backups expire. Range 0–3650. A value above `0` adds `backup_retention_days` and `backup_erasure_deadline` (the erase's `finished_at` plus this many days) to the attestation. `0` leaves the deadline out and keeps the note only |

`PROBECTL_ENVELOPE_KEY` (its row is in the Control plane table) also seals
backups: `probectl-control backup-seal` and `backup-open` read it, and the
chart's Postgres backup CronJob mounts it to seal each dump ([Backup and
restore](ops/backup-restore.md)).

A daily sweep applies the tenant retention policy. It runs on the cluster-wide
background-work holder, and the first sweep follows the holder's start by 24
hours. The policy has eight clocks, each a whole number of days of at least 1:
`flow_retention_days`, `otel_retention_days`, `ebpf_retention_days`,
`path_retention_days`, `audit_retention_days`, `ai_answer_retention_days`,
`object_retention_days` and `derived_identity_retention_days`. The API stores no
upper bound. An omitted or `null` field keeps its stored value, and `NULL` in
the store means the deployment default applies. A tenant value tightens the
deployment value, except `derived_identity_retention_days`, which replaces it
and is then capped by the tenant's `flow_retention_days`. Several stores cannot
prune one tenant, and the sweep then records a `not_capable` or `delegated`
receipt instead of claiming a prune. The audit clock is the hourly audit
runner's. `audit_retention_days` has floors of its own (30 days in the
`multi-tenant` and `regulated` profiles, and `PROBECTL_AUDIT_RETENTION_MIN`) and
a ceiling (a positive `PROBECTL_AUDIT_RETENTION` or the supported duration), and
a value outside them is refused before anything is written. [Tenant retention
policy](data-retention.md#tenant-retention-policy) owns the clocks and the
receipts, and [Rules the API enforces](data-retention.md#rules-the-api-enforces)
lists the refusals.

### Per-tenant metering & quotas (ee/)

Metering opens with a license that grants `metering`, which `tierFeatures` lists
under the MSP tier only. It has no keys of its own. The recorder flushes
counters every minute, the collector snapshots gauges every 15 minutes (the
first snapshot runs at startup), and usage and quotas live in Postgres
(migration
0026). Three keys relate to it, and each has a row elsewhere on this page:
`PROBECTL_EVIDENCE_SIGNING_KEY` and `PROBECTL_EVIDENCE_SIGNING_KEY_FILE` sign
the usage export (without either, the control plane signs with an ephemeral key
and logs a warning), and `PROBECTL_HALO_PSA_BILLING_CONFIG` and
`PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` start a usage sync to the MSP's own PSA
tool. A quota gates the creation of agents and tests only. It never drops
telemetry. [Metering](metering.md) owns the usage API, the signed export and the
quotas.

### Per-tenant key isolation / BYOK (ee/)

[BYOK](glossary.md#byok) means a tenant brings its own encryption key, and the
tenant can revoke it. The `byok` license feature, which `tierFeatures` lists
under the Enterprise and MSP tiers, seals each tenant's sensitive stored values
under a key of its own. The keyring wraps managed tenant keys under
`PROBECTL_ENVELOPE_KEY`, so the control plane refuses to start when `byok` is
licensed and that key is not set. It resolves BYOK references through the secret
backends on every use. The surfaces are `GET /v1/security/keys`, `POST
/v1/security/keys/rotate` (permission `security.keys`) and the Admin
**Encryption keys** card. [Per-tenant key isolation](byok.md) owns the sealing
format, rotation, the lockout guard and cryptographic offboarding.

A tenant types the reference it submits to `POST /v1/security/keys/rotate`, and
the control plane resolves it with the deployment's own secret-store
credentials. `PROBECTL_BYOK_REF_PREFIX` limits which references a tenant may
bind, so a tenant administrator cannot aim the resolver at any other secret, and
cannot store key material in the database ([guardrails
G7-1](guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) and
[G7-6](guardrails.md#g7-6--secrets)).

| key | default | meaning |
| --- | --- | --- |
| `PROBECTL_BYOK_REF_PREFIX` | (none) | The reference prefix a tenant may bind, for example `vault:secret/probectl/byok/{tenant}/`. A `vault:` reference names `<mount>/<path>`, the path you write with `vault kv put`. probectl reads HashiCorp Vault's versioned key-value engine (KV v2) and adds that engine's `data/` segment itself, so leave it out. Exactly one `{tenant}` token must occupy a complete path segment and the prefix must end with `/`; malformed nonempty prefixes fail startup. This pins each tenant to its own namespace even when a sibling tenant ID starts with the same characters. A reference is refused when it starts with `env:` (that would read the control plane's environment), when it is not a secret reference (a bare value or a `literal:` value would store key material), when it is outside the prefix, or when its path contains empty, `.` or `..` segments, encoded separators, or backslashes. A reference that passes must also resolve to base64 of exactly 32 bytes. **An empty prefix refuses every tenant BYOK reference**, and startup logs a warning. Managed-mode rotation is not affected. Every refusal returns one fixed `422` message, `byok_ref is not an allowed secret reference for this tenant`, and the reason goes to the server log only |
| `PROBECTL_HYOK_APPROVED_CIDRS` | (none) | comma-separated CIDRs a tenant's hold-your-own-key KMS may resolve to. With none, every `hyok` rotation is refused. The KMS URL is tenant input, so the pinned client checks every resolved address against this list, verifies TLS and follows no redirect or proxy. Details: [BYOK](byok.md#hold-your-own-key-hyok) |
| `PROBECTL_HYOK_CA_FILE` | (none) | PEM bundle added to the system roots for a KMS with a private certificate authority. Verification is never disabled; an unreadable bundle stops startup |
| `PROBECTL_HYOK_TIMEOUT` | `5s` | bound on each call to a customer KMS (one wrap or unwrap), at most `30s` |

### Tenant fairness (core)

Fairness bounds each tenant's share of a pooled deployment, so one noisy tenant
cannot starve the others. It is core in every edition. The ingest-rate and query
bounds are on by default. An explicit **`0`** switches a bound off, with one
exception: for `PROBECTL_FAIRNESS_INSTANT_TEST_AGENTS_PER_SEC`, `0` turns
on-demand test dispatch off. An unset key keeps the default, and a negative
value stops startup. The provider plane sets per-tenant overrides with `PUT
/provider/v1/tenants/{id}/fairness`, stored in `tenant_fairness`. An override
can set a bound for one tenant, and a `0` in it means "inherit the deployment
value". [Fairness](fairness.md#policies-and-overrides) owns the model.

The ingest and instant-test bounds are token buckets. The steady rate is the
value below, and the bucket holds `rate × PROBECTL_FAIRNESS_BURST_SECONDS`. The
query budget is a bucket that holds one full minute of its rate, and the query
concurrency cap is a count of queries in flight, not a bucket. Telemetry over an
ingest bound is shed and counted, never silently corrupted.

| Key | Default | Description |
| --- | --- | --- |
| `PROBECTL_FAIRNESS_RESULTS_PER_SEC` | `1000` | Per-tenant result-message admission rate. Identity-evidence records have their own bucket at the same rate, so evidence cannot spend result credits. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_FLOW_EVENTS_PER_SEC` | `10000` | Per-tenant flow-record admission rate, applied separately to storage (`flow_events`) and to secondary detection (`ndr_flow_events`). Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_INGEST_BYTES_PER_SEC` | `2097152` | Per-tenant ingest byte rate (2 MiB/s). Identity-evidence requests use the same rate in a separate `entity_evidence_bytes` bucket, and so do the routes of the tenant's own routers (`route_bytes`), which wait instead of being dropped. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_DEVICE_METRICS_PER_SEC` | `2000` | Per-tenant device-sample (SNMP and gNMI) admission rate. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_OTLP_SERIES_PER_SEC` | `5000` | Per-tenant OTLP metric, trace and log series admission rate. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_INSTANT_TEST_AGENTS_PER_SEC` | `30` | Per-tenant rate for one-shot agent executions. A run is admitted whole, so the complete agent selection must fit in the available burst. Explicit `0` disables on-demand dispatch |
| `PROBECTL_FAIRNESS_BURST_SECONDS` | `10` | Burst window: bucket capacity is rate × this value. `0` falls back to 10, because an enforced bucket always has a burst |
| `PROBECTL_FAIRNESS_QUERY_CONCURRENCY` | `4` | Per-tenant in-flight query cap (HTTP 429 over it). Range 0–100000. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_QUERIES_PER_MIN` | `1200` | Per-tenant query-operation budget per minute, including current source metadata reads (HTTP 429 over it). It covers a complete Explorer registry, filter and matrix workflow, and per-tenant overrides remain available. Explicit `0` = unlimited |
| `PROBECTL_FAIRNESS_TENANT_IDLE_TTL` | `24h` | Evicts a tenant's in-memory fairness state after it is idle this long, which bounds the gate's per-tenant map under tenant churn. A returning tenant's state is created again, and the defaults apply from its next message. `0` falls back to 24h |

### Multi-region / active-active HA (core)

Everything here is inert unless `PROBECTL_REGION` is set, so a single-region
deployment needs none of it. The control plane stays stateless and active in
every region. A split-brain fence pauses API writes during a failover when the
current writer cannot be verified. Authentication and tenant API queries use the
writer endpoint, `PROBECTL_DATABASE_URL` (its row is in the Control plane
table), which should resolve to the current primary. 
**[RPO and RTO](glossary.md#rpo-and-rto)** mean the recovery point objective (how much
recent data a disaster may cost) and the recovery time objective (how long
recovery may take). Here they are declared targets for humans to sign off on,
and the software does not promise them. [Multi-region](multi-region.md) owns the
model, and the [region failover runbook](runbooks/region-failover.md) owns the
procedure.

| Key | Default | Description |
| --- | --- | --- |
| `PROBECTL_REGION` | (empty) | This replica's region. Empty means single-region and the fence is inert |
| `PROBECTL_REGIONS` | (empty) | Comma-separated list of all regions in the deployment |
| `PROBECTL_DATABASE_READ_URL` | (empty) | Optional local replica `postgres://` or `postgresql://` URL for readiness and replica probes. With no replica URL, readiness pings the writer. The `multi-tenant` and `regulated` profiles require `sslmode=verify-full` with `sslrootcert`. In Helm, place this credential-bearing URL in `secrets.existingSecret`, never `control.extraEnv` (a plaintext ConfigMap); the chart rejects that key there |
| `PROBECTL_REPLICATION_MODE` | `async` | `sync` (RPO 0) or `async` (RPO about the replication lag). Descriptive only: configure Postgres to match |
| `PROBECTL_RESIDENCY` | (empty) | The deployment's default residency region. The control plane records it in `topology.residency` on `/readyz` (when `PROBECTL_REGION` is set) and in the configuration summary. It moves no data and blocks none ([Multi-region: residency](multi-region.md#per-region-data-residency)) |
| `PROBECTL_RPO_SECONDS` | `0` with `sync`; none with `async` | Provisional RPO target, for human sign-off. Asynchronous replication cannot promise zero loss, so `/readyz` leaves the target out until you state one |
| `PROBECTL_RTO_SECONDS` | `60` | Provisional RTO target, for human sign-off |
| `PROBECTL_SINGLETON_LEASE_INTERVAL` | `5s` | How often the holder of the cluster-wide background-work lock renews it, and the longest normal wait before a standby takes over. Alert evaluation, SIEM audit polling, retention, WORM export and the other single-holder tasks run only on the holder. Minimum `250ms` |

The writer must be reachable for API writes. `cluster_state` (migration 0032)
holds the promotion epoch the fence reads, and promotion is `cluster_promote()`
in the failover runbook.

### Supportability (core)

In **Admin & Settings → Support & diagnostics**, the **Storage configuration**
recovery action opens **Docs & API → Configuration** inside the console. That
offline guide explains the durable Compose profile and the limits of volatile
evaluation storage. Recovery navigation keeps the console's `/ui` base path, and
support-bundle downloads keep using the authenticated `/v1` API.

Deep health and a secret-stripped support bundle serve triage. They are core,
and they add no keys. The permission `diagnostics.read` (migration 0034, seeded
to admins) gates `GET /v1/diagnostics` and `GET /v1/diagnostics/bundle`.
`probectl-control support-bundle [-o file]` builds an offline bundle. The
control plane records `probectl_self_*` series and `probectl_build_info`, which
feed the native Dashboards surface.
`deploy/grafana/dashboards/probectl-self.json` is an optional example for a
client the operator supplies, not a bundled runtime. An allowlist builds the
bundle's configuration file, and a final scrub removes the secret values the
deployment holds. [Supportability](supportability.md) states what the scrub does
and does not cover.

### Guarded agentic remediation (`remediation`, ee/)

The assistant proposes remediations, a human approves, and probectl never
executes: the service has no executor, and a unit test fails if one appears.
Approval is a recorded, audited, blast-radius-limited sign-off that an operator
carries out in their own change process. Data the assistant reads, such as a
prompt injection that reaches the `propose_remediation` MCP tool, can at most
create a `proposed` proposal that a human must approve through the authenticated
UI. The `remediation` license feature gates the routes, which answer `404` when
it is not licensed. [Remediation](remediation.md) owns the policy.

| Variable | Default | Notes |
|---|---|---|
| `PROBECTL_REMEDIATION_APPROVALS_ENABLED` | `false` | Advisory-only master switch. Until it is on, Approve answers `409 approvals_disabled` and proposals are review-only |
| `PROBECTL_REMEDIATION_MAX_BLAST_RADIUS` | `50` | Range 1–100000. A proposal whose simulated blast radius (a read-only topology what-if) exceeds this cannot be approved, and neither can one whose radius is unknown because no topology is available |

The permissions `remediation.propose` and `remediation.approve` (migration 0035,
seeded to admins) gate the `/v1/remediation/*` routes.

### NDR-lite detection

[NDR](glossary.md#ndr) (network detection and response) looks for attacker
behavior in traffic patterns, and it can also weigh a threat-intelligence match
when a feed is configured. The detectors cover **DGA** (algorithmically
generated domains that malware uses to find its command server),
**exfiltration** (unusual volume or covert channels such as DNS), **beaconing**
(the regular heartbeat of an implant calling out), unusual egress, and **lateral
movement** (an internal host that suddenly probes its neighbors). They read
telemetry the deployment already collects, and add no packet capture. A
detection is a signal and never blocks traffic. [NDR-lite detection
engine](ndr.md) owns the detectors and their tuning.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_NDR_ENABLED`   | `true` | Turns on the behavioral detection engine (DGA, exfiltration, beaconing, egress, lateral movement) over local DNS, flow and eBPF streams. Signals only |
| `PROBECTL_NDR_RULES_DIR` | (none) | A directory of `.yaml` or `.yml` rule files that overlay the embedded rules. A rule with the same `id` replaces the default and a new `id` adds a detection. With `PROBECTL_NDR_ENABLED=true`, a malformed or unreadable directory stops startup. A rule file over 1 MiB is refused, and two rules with one `id` in one file are refused |
| `PROBECTL_DNSTAP_PRESSURE_ENABLED` | `true` | Evaluates reduced response counts from explicitly assigned resolver sources when the NDR plane is enabled. Turn it off to keep admitted coverage without producing new resolver-pressure signals |
| `PROBECTL_DNSTAP_MIN_RESPONSES` | `100` | Minimum captured client responses in each of two adjacent completed minutes. Range 1–1,048,576 |
| `PROBECTL_DNSTAP_MIN_ERRORS` | `50` | Minimum captured responses of the same error class in each minute. Range 1–1,048,576 |
| `PROBECTL_DNSTAP_ERROR_SHARE_BP` | `5000` | Minimum share of that error class among captured client responses per minute, in basis points. Range 1–10,000 |
| `PROBECTL_DNSTAP_NAME_DAYS` | `7` | Days the control plane keeps, per tenant, how often its bound resolvers answered each registered domain, so [test discovery](ai-authoring.md#discovery-targets-nobody-tests-yet) can propose DNS tests. No client address is kept. `0` keeps none. Range 0–30 |

Detections are confidence-scored threat-plane signals (`ndr.*`). They flow to
incidents, the Security triage surface and the SIEM (see *SIEM export* above).
[Resolver dnstap](resolver-dnstap.md) owns the resolver-pressure detector.

### Secrets integration

Where this page says a credential may be a reference, you can give probectl a
**pointer** to the secret instead of the secret: `env:NAME`,
`vault:<mount>/<path>#<field>`, `cyberark:<query>`, `aws:<id>[#<json-field>]`,
`azure:<vault>/<name>`, `gcp:<project>/<secret>[/<version>]`, or
`literal:<value>` as the escape hatch. Only the settings listed next resolve
this way. `PROBECTL_ENVELOPE_KEY` and `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` do
not: the control plane reads each as a literal value. The control plane resolves
a pointer when it starts, and a failed resolution stops startup. The keys below
tell probectl how to reach each backend. [Secrets](secrets.md) owns the
reference forms, the resolver, the cache and the failure modes.

The control plane resolves these settings once, at startup:
`PROBECTL_OIDC_CLIENT_SECRET`, `PROBECTL_CMDB_SECRET`,
`PROBECTL_AI_MODEL_TOKEN`, `PROBECTL_SIEM_TOKEN`, `PROBECTL_SIEM_PROVIDER_TOKEN`, `PROBECTL_BUS_SASL_PASSWORD`,
`PROBECTL_OUTAGE_RADAR_TOKEN`, `PROBECTL_OBJECTSTORE_S3_SECRET_KEY`,
`PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN`, and the secret part of each
`PROBECTL_CHANGE_WEBHOOKS`, `PROBECTL_NOTIFY_CONNECTORS` and
`PROBECTL_NOTIFY_INBOUND` entry. The device agent resolves every
`PROBECTL_DEVICE_CRED_<NAME>_*` value on each poll cycle. The cache keeps a
resolved value only in encrypted form, for a lease of 5 minutes
(`secrets.DefaultLease`). [Secrets: where references
resolve](secrets.md#where-references-resolve) lists the other consumers, the
exceptions and when a rotation reaches each.

Backend access settings come from the environment only. A Vault or CyberArk base
URL must use `https://`, and plain `http://` is accepted only for `localhost` or
a loopback address. Two Vault terms appear below. **AppRole** is Vault's login
method for machines, a role ID and secret ID pair that plays the part of a
username and password. A **lease** is the expiry Vault stamps on what it issues,
and probectl logs in again with AppRole once two thirds of the token's lease has
passed.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_SECRETS_VAULT_ADDR`      | (none) | Vault base URL. Enables `vault:` references. Remote URLs must be `https://` |
| `PROBECTL_SECRETS_VAULT_TOKEN`     | (none) | Static Vault token, as an alternative to AppRole. It is used as is and never renewed |
| `PROBECTL_SECRETS_VAULT_ROLE_ID` / `PROBECTL_SECRETS_VAULT_SECRET_ID` | (none) | AppRole login. probectl logs in again when two thirds of the token's lease has passed |
| `PROBECTL_SECRETS_VAULT_NAMESPACE` | (none) | Sent as `X-Vault-Namespace` (Vault Enterprise) |
| `PROBECTL_SECRETS_CYBERARK_URL`    | (none) | CyberArk Central Credential Provider (CCP) base URL. `cyberark:` references are enabled only when both this and the application ID are set. Remote URLs must be `https://` |
| `PROBECTL_SECRETS_CYBERARK_APP_ID` | (none) | The CCP application ID |
| `PROBECTL_SECRETS_CYBERARK_CERT_FILE` / `PROBECTL_SECRETS_CYBERARK_KEY_FILE` / `PROBECTL_SECRETS_CYBERARK_CA_FILE` | (none) | Optional client-certificate authentication to the CCP. It takes effect only when both the certificate file and the key file are set, and the CA file is read only then |
| `AWS_REGION` (or `AWS_DEFAULT_REGION`), `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | (none) | Enables `aws:` references (Secrets Manager, request signing with SigV4) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | (none) | Enables `azure:` references (Key Vault) |
| `GOOGLE_APPLICATION_CREDENTIALS` | (none) | Service-account key file. Must be regular, not a symlink, and owner-only on POSIX; enables `gcp:` references (Secret Manager) |

The code registers the CyberArk, AWS, Azure and GCP backends when their
variables are set, but probectl supports only Vault-compatible KV v2 ([Secrets:
which backends are supported](secrets.md#which-backends-are-supported)). Backend
health, as counters and a redacted last error with no secret material, is at
`GET /v1/secrets/health` and on the Admin page.

## Shipped all-in-one stack (`deploy/compose/probectl.yml`)

`make compose-prod-up` starts the production-shaped stack in
[`deploy/compose/probectl.yml`](../deploy/compose/probectl.yml): `postgres`,
the `certgen`, `migrate` and `pg-appuser` one-shots, and `control`. It reads
`deploy/compose/.env`, which you copy from `.env.example`
([Install: step 1](install.md#step-1-write-env) lists the required secrets
and the image and TLS keys; [Install your license](install.md#install-your-license)
covers the license). On its own the stack keeps the bus, the
metrics store and every telemetry store in memory; see [Volatile stores lose
all telemetry on restart](#volatile-stores-lose-all-telemetry-on-restart).

The variables below are optional. They are **Compose interpolation variables**
that `docker compose` reads from `.env`. The `probectl-control` binary does not
read them.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PROBECTL_BIND_ADDR` | `127.0.0.1` | Host interface on which the HTTPS API (container port 8443) is published. The default is loopback, so the stack does not expose the API on every interface. Set a LAN address, or `0.0.0.0` for all interfaces, only behind a firewall or load balancer. The file publishes no plaintext port ([guardrails G7-12](guardrails.md)). |
| `PROBECTL_CONTROL_MEM_LIMIT` | `2g` | Memory ceiling (`mem_limit`) for `control`. Accepts Docker byte suffixes such as `512m` or `2g`. |
| `PROBECTL_CONTROL_PIDS_LIMIT` | `512` | Process and thread ceiling (`pids_limit`) for `control`. |
| `PROBECTL_POSTGRES_MEM_LIMIT` | `1g` | Memory ceiling for `postgres`. |
| `PROBECTL_NATS_MEM_LIMIT` | `1g` | Durable profile only: memory ceiling for `nats`. |
| `NATS_TENANT_CREDENTIALS` | (none) | Durable Compose only: comma-separated `t-<tenant-slug>:<password>` entries for direct NATS collectors. Generate each separately with `openssl rand -hex 24`; each must be unique, distinct from the control password, and at least 32 URL/config-safe characters. `secrets-init` hashes them into owner-only broker ACLs; each collector receives only its own credential. Use the [rotation procedure](../deploy/compose/README.md#rotate-nats-tenant-credentials) to add, remove or rotate a login. |
| `PROBECTL_CLICKHOUSE_MEM_LIMIT` | `4g` | Durable profile only: memory ceiling for `clickhouse`. The [maintenance settings](#clickhouse-background-maintenance) fit this default. |
| `PROBECTL_PROMETHEUS_MEM_LIMIT` | `2g` | Durable profile only: memory ceiling for `prometheus`. |
| `PROBECTL_PROMETHEUS_RETENTION` | `30d` | Durable profile only: Prometheus `--storage.tsdb.retention.time`, how long metric series stay on the `promdata` volume. |

In the base stack, `control`, `certgen` and `migrate` run the control image with
a read-only root filesystem, an in-memory `/tmp`, all Linux capabilities
dropped and `no-new-privileges`. Their only writable volumes are `controldata`
(at `/var/lib/probectl`, on `control` and `migrate`) and the certificate
directory on `certgen`: the `certs` volume, or `PROBECTL_TLS_DIR` when set. The
durable overlay adds a writable `auditworm` volume on `control`.
`postgres` and `pg-appuser` run the upstream Postgres image, which keeps its
own root filesystem and capabilities, with `no-new-privileges` set. The
[Compose README](../deploy/compose/README.md) describes the hardening.

### Durable production profile (`deploy/compose/probectl.prod.yml`)

[`probectl.prod.yml`](../deploy/compose/probectl.prod.yml) is an overlay on
`probectl.yml` that replaces each in-memory plane with a service on a named
volume. Start it with `make compose-prod-durable-up`. [Install: the durable
profile](install.md#production-the-durable-profile) is the home for the steps,
the `.env` secrets, the certificate upgrade and the backup list.

| Plane | Keys the overlay sets on `control` |
| --- | --- |
| Bus (`nats`) | `PROBECTL_BUS_MODE=nats`, `PROBECTL_BUS_BROKERS=tls://nats:4222`, `PROBECTL_BUS_TLS_ENABLED=true`, `PROBECTL_BUS_TLS_CA_FILE=/certs/ca.crt`, `PROBECTL_BUS_SASL_MECHANISM=plain`, `PROBECTL_BUS_SASL_USER=probectl-control`, `PROBECTL_BUS_SASL_PASSWORD` |
| Metrics (`prometheus`) | `PROBECTL_TSDB_MODE=prometheus`, `PROBECTL_TSDB_URL=https://prometheus:9090`, `PROBECTL_TSDB_BASIC_AUTH_FILE` |
| Path, flow, OTLP, eBPF and endpoint stores (`clickhouse`) | For each of `PATHSTORE`, `FLOWSTORE`, `OTELSTORE`, `EBPFSTORE` and `ENDPOINTSTORE`: `PROBECTL_<NAME>_MODE=clickhouse`, `_URL=https://clickhouse:8443`, `_TENANT_SCOPING=true`, `_READER_USER=probectl_reader`. Also `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE` and `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` |

Every tenant read runs as the SELECT-only `probectl_reader` login. A ClickHouse
row policy (a per-user filter on `tenant_id`) binds that login; writes, schema
changes and erasure run as the `probectl` login.

The overlay sets `PROBECTL_DEPLOYMENT_PROFILE=multi-tenant` and
`PROBECTL_INGEST_STRICT_TENANT_LANES=true`. The config loader refuses that
profile with a memory mode (`config.go` line 1751), a plaintext ClickHouse or
Prometheus URL (lines 2031 and 2039), a Postgres `sslmode` that does not verify
the server certificate (line 2023), or a ClickHouse store without tenant
scoping and a reader user (lines 2354 and 2357), all in
[`config.go`](../internal/config/config.go). The overlay never sets
`PROBECTL_ALLOW_VOLATILE`. The profile also needs a finite audit retention,
`PROBECTL_AUDIT_WORM_DIR`, a WORM signing key and a SIEM export (`config.go`
lines 1902-1911). The overlay mounts the `auditworm` volume at
`/var/lib/probectl/audit-worm`, points `PROBECTL_WORM_SIGNING_KEY_FILE` at
`/var/lib/probectl/audit-keys/worm-signing-ed25519.pem` on `auditkeys`, where the
`audit-key-init` one-shot generates it before the control and retention worker
start. The worker receives only its dedicated database password, the WORM key,
the IR public keys and read-only WORM storage; it does not receive the session
HMAC or envelope key. The profile also requires `PROBECTL_SIEM_ENDPOINT` in `.env`
(`PROBECTL_SIEM_PRESET` defaults to `generic`; `PROBECTL_SIEM_TOKEN` is optional).

The base file sets `SSL_CERT_FILE=/certs/ca.crt` and
`SSL_CERT_DIR=/etc/ssl/certs:/front` for the control plane. Go reads the file and every
file of the folders, so three kinds of authority are trusted at once: the `certgen` CA,
against which the HTTPS ClickHouse and Prometheus hops verify; the public roots of the
image; and the authority beside your own certificate (`ca.crt` in `PROBECTL_TLS_DIR`),
which often issued the certificate of your sign-in service too.

The overlay turns the Prometheus admin API on, so that tenant erasure deletes the
tenant's metric series and a backup can copy the store while it runs. The API asks for
the password that only the control plane has, over TLS, and its port is not published.
With a Prometheus of your own that has it off, erasure reports a manual step: see [Tenant
offboarding](runbooks/tenant-offboarding.md#prometheus-with-its-admin-api-off).

The one-shots `secrets-init` and `clickhouse-init`, the five required overlay
passwords (Compose variables, not control-plane keys) and the certificate
upgrade are in [Install: the durable
profile](install.md#production-the-durable-profile). The gate
[`compose_prod_durable_test.go`](../internal/cipolicy/compose_prod_durable_test.go)
fails the build if the merged stack regains a memory mode, a non-TLS
backing-service URL, a backing service without a named data volume or with a
host port, or the volatile acknowledgment.

#### ClickHouse background maintenance

The overlay mounts
[`prod/clickhouse/resources.xml`](../deploy/compose/prod/clickhouse/resources.xml)
read-only into `clickhouse`. Its comment says it fits background merges and
mutations to the 4 GiB default container. The file sets:

- 16 background workers and a concurrency ratio of 2.
- A soft memory limit of 1,073,741,824 bytes (1 GiB) for merges and mutations.
- Merge blocks of 1,024 rows, and vertical merging enabled from one row. The
  file's comment gives the reason: wide parts such as the internal metric log
  should not wait for the upstream 131,072-row threshold while every column
  sits in a horizontal-merge buffer.
- Free-entry thresholds of 8, 20 and 25 in the merge tree.

Metric logs, merges, mutations and retention stay enabled. Foreground Explorer
query limits and the server and container memory ceilings are unchanged (file
comment, lines 6-11).

A test checks the file. It requires 16 workers, a ratio of 2, a soft limit of
at most 1 GiB, merge blocks of at most 1,024 rows, vertical merging from one
row, and each free-entry threshold between 1 and pool size times ratio
([`compose_clickhouse_resources_test.go`](../internal/cipolicy/compose_clickhouse_resources_test.go),
`clickhouseMaintenanceProblems`, lines 39-72; the shipped-file test is lines
74-90). If you mount an override, keep to those bounds. The following ClickHouse
behaviours come from upstream and the repository does not test them
*(unverified)*: the soft limit stops admitting new maintenance work but does not
cancel running tasks; lowering the background pool needs a restart; vertical
merging reads a wide part's columns separately, which lowers buffers and can
slow merges; thresholds above pool size times ratio stop the server from
starting. Keep the `chdata` volume when you apply the profile.

## Local dev stack (`deploy/compose/dev.yml`)

`make compose-up` runs `docker compose -f deploy/compose/dev.yml up -d --wait`
([`Makefile`](../Makefile) lines 704-706). The stack is **local and not for
production**: it has plaintext listeners and fixed dev credentials, while
shipped deploys serve TLS on every listener. It starts the backing services
only. You run the control plane from source ([Development: run it
locally](development.md#run-it-locally)).

| Service | Compose name | Host port (variable) | Purpose | Dev credentials |
| --- | --- | --- | --- | --- |
| PostgreSQL | `postgres` | `5432` (`PROBECTL_DEV_POSTGRES_PORT`) | Durable state, tenants, RBAC, audit, SLOs | user, password and database are all `probectl` |
| Kafka | `kafka` | `9092` (`PROBECTL_DEV_KAFKA_PORT`) | Result and event bus in KRaft mode (Kafka's built-in consensus, so no ZooKeeper) | none (plaintext) |
| NATS | `nats` | `4222` (`PROBECTL_DEV_NATS_PORT`), `8222` monitor (`PROBECTL_DEV_NATS_MONITOR_PORT`) | Durable [NATS](glossary.md#nats) bus with JetStream, its built-in persistence | none (plaintext) |
| ClickHouse | `clickhouse` | `8123` HTTP (`PROBECTL_DEV_CLICKHOUSE_HTTP_PORT`), `9000` native (`PROBECTL_DEV_CLICKHOUSE_NATIVE_PORT`) | High-cardinality events and flows | user, password and database are all `probectl` |
| Prometheus | `prometheus` | `9090` (`PROBECTL_DEV_PROMETHEUS_PORT`) | Metrics store with the remote-write receiver | none |

The host-port variables are Compose interpolation variables. A disposable copy
of the stack, as [`scripts/run_isolated_integration.sh`](../scripts/run_isolated_integration.sh)
starts, sets them so it can run beside your own dev stack.

The bus refuses a networked Kafka or NATS connection without TLS in every
deployment, unless `PROBECTL_BUS_ALLOW_PLAINTEXT=true`
([`security.go`](../internal/bus/security.go) lines 78-79; the row is in
[Control plane](#control-plane-probectl-control)). Set it to point a control
plane at this plaintext Kafka or NATS. Agents have their own
`PROBECTL_<AGENT>_BUS_ALLOW_PLAINTEXT` keys.

Kafka listens on `9092` for host clients (`localhost:9092`), on `19092` for
other containers (`kafka:19092`) and on `localhost:9093` inside the container
for the KRaft controller. Prometheus runs with `--web.enable-remote-write-receiver`, so
the result pipeline can write into it, and with `--web.enable-admin-api`, so
tenant erasure can delete a tenant's series and verify them gone. That admin API
can delete any series, so keep it off a shared Prometheus.

The disposable ClickHouse `probectl` user has access management enabled, so
`make test-isolation` can create and remove temporary tenant reader users and
row policies. It exists only for local testing. Production uses a separate
bootstrap administrator to install the policies and a least-privilege service
login at runtime.

The service names and ports are a **contract**: the integration test harness and
the CI jobs that start services by name (`kafka`, `clickhouse`, `nats`,
`prometheus`) depend on them, so do not rename them casually.

## Tear-down

`make compose-down` is for the dev stack only. It runs `docker compose -f deploy/compose/dev.yml down -v`
([`Makefile`](../Makefile) lines 708-710). It removes the dev stack's containers
and all five of its volumes: `pgdata`, `natsdata`, `chdata`, `chbackups` and
`promdata`. It does not touch the shipped stack. To stop that one, see [Install:
stop the stack](install.md#stop-the-stack).

## Evaluation first-data variables

These variables control only `make first-data` and its disposable evaluation
stack; they are not control-plane runtime settings.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_FIRST_DATA_TENANT` | `00000000-0000-0000-0000-000000000001` | Tenant used when minting the evaluation canary's join token. |
| `PROBECTL_FIRST_DATA_TARGET` | `https://127.0.0.1:8443/readyz` | HTTPS target of the first server-side test. Only URL-safe characters without credentials, quotes or shell syntax are accepted; invalid values fail before Docker starts. |
| `PROBECTL_FIRST_DATA_REQUIRE_SERVER_SIDE` | `0` | Set to `1` to count only a result from the test created through the API; CI uses this proof mode. |

## Evaluation SSO Compose variables

[`deploy/compose/eval-sso.yml`](../deploy/compose/eval-sso.yml) reads these
variables, not the control plane's environment loader. The overlay is **for
evaluation only**. It layers a local Dex [identity provider](glossary.md#idp) (demo-only, with one
user whose password you choose) over `eval.yml`, publishes both ports on `127.0.0.1`,
and runs on a stack that still has a plaintext in-network bus and a self-signed
certificate. `./scripts/trial.sh` makes these secrets and keeps them in
`deploy/compose/.env.eval`, which git ignores. By hand, keep them in that same
file: its envelope key also decrypts the enrolled-agent CA.
[Getting started](getting-started.md#see-the-web-ui) has the steps.

| Variable | Default | Purpose |
|---|---|---|
| `PROBECTL_EVAL_UI_PORT` | `8443` | Loopback host port for the HTTPS UI. It also sets the OIDC callback on both `control` and Dex. |
| `PROBECTL_EVAL_DEX_PORT` | `5556` | Dex HTTPS listener and its loopback host port. The browser and the control plane both use this issuer port. |
| `PROBECTL_EVAL_ENVELOPE_KEY` | `(none)` | An existing evaluation envelope key, forwarded to `control` as `PROBECTL_ENVELOPE_KEY`. It is required to reopen an enrolled-agent CA that first-data created. Never replace it while you keep that database. |
| `PROBECTL_SESSION_HMAC_KEY` | `(none)` | Required. The overlay refuses to start without it. Generate it per evaluation; the key's row is in [Control plane](#control-plane-probectl-control). |
| `DEX_CLIENT_SECRET` | `(none)` | Generated OpenID Connect ([OIDC](glossary.md#sso)) client secret shared by `control` and the demo Dex. The overlay refuses to start without it. |
| `DEX_DEMO_PASSWORD_HASH` | `(none)` | bcrypt hash (a salted one-way password hash) of the demo user's chosen password. No default password ships, and the overlay refuses to start without the hash. |

The shared Dex template reads `DEX_DEMO_PORT` and `DEX_DEMO_REDIRECT_URL`. The
overlays set both: `eval-sso.yml` derives them from the evaluation ports, and
`dex-demo.yml` keeps its fixed `5556` issuer port and `8443` callback. Do not
set a second, conflicting callback in the template. Both listeners use the
generated TLS certificate, and certificate verification stays on.

## DNS result details

In Targets & Tests, open **Results** on a DNS test to see the response code,
the answer records, the resolver, the transport and the query type, next to the
query time and the answer count. Current agents emit these details as
`probectl.dns.*` attributes. The console also reads historical `dns.*`
attributes and prefers the current name when both exist
([`ResultDetail.tsx`](../web/src/routes/ResultDetail.tsx) lines 111-117). The
DNSSEC line appears only when the result carries the `dns.dnssec.secure`
metric, and it reads `validated` only when that metric is 1. A missing metric
does not mean the answer was validated. [Active testing](features/active-testing.md)
has the test settings and the DNSSEC verdicts.

## ClickHouse backup and restore script transport

`scripts/backup_clickhouse.sh` and `scripts/restore_clickhouse.sh` read
`CH_*` and `COMPOSE_FILE` settings. These are script settings, not control-plane
keys. [Backup and restore](ops/backup-restore.md) owns their defaults and the
`CH_SECURE` and `CH_HOST` rule for the durable profile. Raw `.zip` restore also
requires `PROBECTL_CLICKHOUSE_RESTORE_ACK` set to
`accept-unsealed-clickhouse-artifact`; sealed `.zip.pbk` restore does not.

## Tenant report email destinations

| Key | Default | Meaning |
| --- | --- | --- |
| `PROBECTL_REPORT_EMAIL_DESTINATIONS` | `(empty)` | JSON array of deployment-managed report email routes; a value that is not a JSON array is refused. Each entry has `tenant_id`, `id`, `name` and `recipients`. The loader refuses an unknown field, trailing JSON, a `tenant_id` that is the all-zero or not a canonical lowercase universally unique identifier (UUID), an `id` outside `[a-zA-Z0-9_-]`, an empty or whitespace-only `name`, an empty recipient list, a repeated `id` inside one tenant, and any recipient that is not a distinct bare address. |

```json
[{"tenant_id":"11111111-1111-4111-8111-111111111111","id":"monthly","name":"Client accounting","recipients":["accounting@example.com"]}]
```

The report email transport is the existing `PROBECTL_ALERT_SMTP_*` relay, which
needs STARTTLS or implicit TLS with certificate verification. A tenant report
owner selects a ready destination, and a request never supplies recipient
addresses or relay credentials. The destination ID that the API shows binds the
tenant, the `id` and the exact recipients, so a recipient change creates a new
ID and the owner must select it again. [Dashboards and reporting: where a report
can go](dashboard-reporting.md#where-a-report-can-go) describes delivery,
attachments, retries and the at-least-once delivery.
