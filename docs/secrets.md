# Secrets integration

> - **Kind:** Concept
> - **What it is:** How probectl keeps secrets out of its configuration: a secret reference such as `vault:kv/netops/snmp#auth` that the resolver replaces with the real value at the moment it is needed, the sealed in-memory cache behind it, the envelope key that protects stored values, and the rules for logs, URLs and credential files.
> - **Why it exists:** A configuration file, a shell history or a log line is a bad place for a password. A reference holds the location of the secret, so the file holds no secret, and the secret store stays the one place that decides who may read it.
> - **Use it when:** You are wiring Vault or another secret store into probectl, you need to know which settings accept a reference, or you are checking what probectl does with credential files, logs and URLs.
> - **Read before:** [Configuration](configuration.md#secrets-integration), for the environment variables that point probectl at each secret store.
> - **Read after:** [Per-tenant keys and BYOK](byok.md), for keys a [tenant](glossary.md#tenant) owns, and [Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what), for what is encrypted at rest and how to rotate the envelope key.

The [control plane](glossary.md#control-plane) resolves secret references for its
own settings. Guardrail [G7-6](guardrails.md#g7-6--secrets) is the rule behind this page.
This page shows the code that keeps it. It does not restate the rule.

## The idea

A **secret reference** works like a library call number. The configuration holds the
call number, not the book. Anyone who reads the configuration learns which shelf
to look at. The library still checks probectl's own credentials at the desk
before it hands anything over.

Three parts do the work, and each has its own section below:

1. The **resolver** (`internal/secrets`) turns a reference into a value, one use at a time.
2. **Envelope encryption** (`internal/crypto`) protects the values probectl itself stores.
3. A set of **handling rules** keeps secrets out of logs, URLs and loose files.

## Secret references

A credential setting may hold a literal value or a reference. `secrets.IsRef`
decides which: the value is a reference when it does not start with `literal:` and
the text before its first `:` is one of the six scheme names in the table
([`secrets.go:74-84`](../internal/secrets/secrets.go)).

| Form | Backend | What the backend does |
|---|---|---|
| `env:NAME` | process environment | Reads variable `NAME`. An unset or empty variable is an error. |
| `vault:<mount>/<path>#<field>` | Vault KV v2 (version 2 of Vault's key-value store; HashiCorp Vault or the OpenBao fork) | Reads `<mount>/data/<path>`. The `#<field>` is required, and the field must hold a non-empty string. |
| `cyberark:<query>` | CyberArk Central Credential Provider | Sends `<query>` as the `Query` parameter. `#username` selects the account's `UserName` instead of its secret. |
| `aws:<secret-id>[#<json-field>]` | AWS Secrets Manager | Signs the request with SigV4 (AWS Signature Version 4). |
| `azure:<vault-name>/<secret-name>` | Azure Key Vault | Uses an OAuth 2.0 client-credentials grant (a machine-to-machine login). |
| `gcp:<project>/<secret>[/<version>]` | GCP Secret Manager | Signs a service-account JWT (JSON Web Token) to get the access token. |
| `literal:<value>` | none | Escape hatch. The resolver strips the prefix and returns `<value>`, so a literal that starts with a scheme name is not misread. |

Any other value is a literal and passes through unchanged, so a plaintext
configuration keeps working while you migrate. A value that is a reference but
has an empty path, such as `env:`, is an error, not a literal
([`secrets.go:86-100`](../internal/secrets/secrets.go)).

### Which backends are supported

The product contract says the beta supports Vault-compatible KV v2 and cites
one shipped test: a real OpenBao server (an open-source fork of Vault) over [TLS](glossary.md#tls), with AppRole login (Vault's machine login: a role ID and a secret ID), that checks
immediate key revocation, restoration, sibling-tenant isolation and redacted
health ([`product-contract.json:242-245`](contract/product-contract.json)).
`env:` and `literal:` are built-in forms, not external backends. CyberArk, AWS,
Azure and GCP are **not supported in the beta**. The code does register a backend
for each of them when its variables are set
([`fromenv.go`](../internal/secrets/fromenv.go)), and unit tests exercise them
against fake servers ([`secrets_test.go:534-760`](../internal/secrets/secrets_test.go)),
but no test reaches a real CyberArk, AWS, Azure or GCP service. Setting those
variables therefore turns on code the beta does not support.

The variables that enable each backend live in
[Configuration](configuration.md#secrets-integration). Two rules apply to all of
them, and the code enforces both:

- Backend access settings come from environment variables
  (`secrets.FromEnv` reads `os.Getenv`). Two backends name files in those
  variables: CyberArk can use a client certificate and key
  (`PROBECTL_SECRETS_CYBERARK_CERT_FILE` / `_KEY_FILE`,
  [`backends.go:248-249`](../internal/secrets/backends.go)), and GCP reads the
  service-account key file that `GOOGLE_APPLICATION_CREDENTIALS` points at
  ([`cloud.go:306-312`](../internal/secrets/cloud.go)). Every other backend
  credential is the variable's value itself.
- A Vault or CyberArk base URL must use `https://`. Plain `http://` is accepted
  only when the host is `localhost` (any letter case) or an [IP](glossary.md#ip) (Internet Protocol) address literal
  that Go's `net.IP.IsLoopback` accepts: all of `127.0.0.0/8`, and `::1`
  ([`backends.go:262-314`](../internal/secrets/backends.go),
  `validateSecretBackendBaseURL` and `isLoopbackHost`).
- Every remote backend call uses TLS with certificate verification, and the code
  never disables it: each backend builds its client with
  `crypto.HardenedHTTPClient` ([`backends.go:114`](../internal/secrets/backends.go),
  [`cloud.go:58`](../internal/secrets/cloud.go)). No cloud SDK is linked in. The
  AWS, Azure and GCP backends use the standard library [HTTP](glossary.md#http) client, and the
  signing (SigV4, the OAuth 2.0 grant and the GCP JWT) goes through
  `internal/crypto` ([`cloud.go:28-67`](../internal/secrets/cloud.go), `:350`).

A misconfigured backend stops startup instead of being skipped: a remote
plain-HTTP URL, a CyberArk client certificate that will not load, or an
unreadable GCP key file all return an error from `FromEnv`. A backend you did
not configure leaves its scheme unavailable, and a reference to it fails
with `<scheme> backend not configured`.

## How the resolver works

`Resolver.resolveBytes` ([`secrets.go:209`](../internal/secrets/secrets.go))
takes one raw value and does this, in order:

1. **Literal check.** A literal returns at once, with any `literal:` prefix removed.
2. **Parse.** `Parse` splits `scheme:path#field`.
3. **Cache lookup.** If a sealed entry exists and its lease is still valid, the
   resolver unseals it and returns it. An expired entry is wiped and deleted.
4. **Fetch.** The resolver calls the backend. If no backend has that scheme, it
   returns an error.
5. **Seal and store.** On success the resolver seals the value and stores it
   with a new expiry.
6. **Fail closed.** On failure the resolver counts the failure, drops any cached
   lease for that reference, and returns an error. It never returns an empty,
   partial or stale value.

The cache is **sealed**. At creation, `NewResolver` draws a 32-byte key from
`crypto.Default.Random`. Each entry is encrypted with AES-256-GCM (a 256-bit authenticated cipher) through
`internal/crypto`, and the reference string is bound in as associated data (text the cipher authenticates but does not encrypt, so an entry cannot be moved under another reference). The key is
kept in the same process and is never written to disk. The cache entries hold no
plaintext (`TestLeaseCacheSealedAndFailClosedOnRotation`), and a restart resolves
everything again. `Resolver.Close` wipes the key and every
entry ([`secrets.go:340`](../internal/secrets/secrets.go)).

A **lease** is the time a resolved value may be served from cache
(`secrets.DefaultLease`; the length is in [Configuration](configuration.md#secrets-integration)). Rotate a secret upstream, and the next
resolution after the lease expires picks up the new value. If the backend is
down at that moment, the call fails. A lease that is still valid is served
without asking the backend, so a lease is not a guarantee that the backend still
holds the value.

Callers that can take bytes use `ResolveBytes`, which returns a cleanup function
that zeroes the buffer. `Resolve` returns a Go string for configuration fields
that need one. The resolver zeroes its own buffer afterward, but it cannot wipe
the string it returned.

### Where references resolve

Not every consumer sees the lease the same way. The table lists the paths this
page verified in code.

| Consumer | When it resolves | Rotation reaches it |
|---|---|---|
| Control-plane settings listed below | Once, at startup, through `Config.ResolveSecretRefs` | At the next control-plane restart. The code replaces the field once and holds it. |
| `PROBECTL_DEVICE_CRED_<NAME>_*` in the device agent | Every poll cycle, through the lease cache | At lease expiry. A failed resolution skips that cycle, adds one to `cred_errors` and logs a warning ([`runtime.go:272-275`](../internal/device/runtime.go)). |
| Cloud inventory, cloud flow import, LibreNMS import, browser-canary [API](glossary.md#api) (application programming interface) transactions | On every use, with `ResolveBytesUncached` and no cache | On the next use. |
| `PROBECTL_HALO_PSA_BILLING_CONFIG`, `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` and `PROBECTL_RMM_INVENTORY_CONFIG` (licensed builds) | Through the cached `ResolveBytes`, when the control plane wires them ([`ee_attach.go:173`](../cmd/probectl-control/ee_attach.go), [`:272`](../cmd/probectl-control/ee_attach.go)). The value must be a reference. | At lease expiry. |
| The [RMM](glossary.md#rmm) (remote monitoring and management) inventory sync's own credential reference | On every use, with `ResolveBytesUncached` ([`ee/rmm/sync.go:133`](../ee/rmm/sync.go)) | On the next use. |
| [gNMI](glossary.md#gnmi) ([gRPC](glossary.md#grpc) Network Management Interface) streams in the device agent | On every connect, through the lease cache ([`gnmi.go:98-100`](../internal/device/gnmi.go)) | At lease expiry of the next connect. |
| [BYOK](glossary.md#byok) (bring your own key) tenant keys | On every use, with `ResolveBytesUncached` | On the next use, so a customer's revocation applies at once. See [byok.md](byok.md). |

`ResolveBytesUncached` skips the cache and leaves the shared health counters
unchanged, so a tenant's activity never shows in the deployment view
([`secrets.go:205`](../internal/secrets/secrets.go),
`TestUncachedTenantResolutionPreservesDeploymentHealthAndLease`).

`Config.ResolveSecretRefs` ([`resolve.go:40`](../internal/config/resolve.go))
resolves a fixed list of control-plane settings at startup, and any failure aborts
startup. [Configuration](configuration.md#secrets-integration) lists the settings
and the lease length. The [alert](glossary.md#alert) SMTP (Simple Mail Transfer Protocol)
password is resolved the same way when the alert channels are built
([`alerteval.go:253`](../internal/control/alerteval.go)).

Two things are **not** references. [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) ingest tokens are tokens probectl issues
to senders, and their `token=tenant,...` list syntax cannot hold a reference
([`resolve.go:34-38`](../internal/config/resolve.go)). `PROBECTL_ENVELOPE_KEY` is
also not in the list: set it to the key itself, as the next section shows.

## Envelope encryption at rest

The control plane stores some tenant secrets in [Postgres](glossary.md#postgres),
such as alert-channel credentials. It encrypts them with [envelope encryption](glossary.md#envelope-encryption):
each value gets its own random data-encryption key ([DEK](glossary.md#envelope-encryption)), and one
master key-encryption key ([KEK](glossary.md#envelope-encryption)) wraps that data key.

`crypto.Envelope.Seal` ([`envelope.go:139`](../internal/crypto/envelope.go))
does the work through `internal/crypto`, the only package that imports crypto primitives:

1. Draw a fresh 32-byte data key.
2. Encrypt the value with AES-256-GCM, with a caller-supplied row or column
   identifier bound in as associated data (authenticated, not encrypted), so a ciphertext cannot be moved to another row.
3. Wrap the data key under the master key, and wipe the plain data key.
4. Return the key ID, the wrapped data key and the ciphertext. `Encode` writes
   them as one versioned byte string.

`PROBECTL_ENVELOPE_KEY` is that master key: a base64 text of 32 bytes. The control
plane takes it from the environment, or from the file named by
`PROBECTL_ENVELOPE_KEY_FILE`, which it generates with mode 0600 on first boot. It
refuses to start without either unless `PROBECTL_ALLOW_KEYLESS_DEV=true`. The
source order, the defaults and the rotation steps are in
[Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what), and the keys
are in [Configuration](configuration.md).

`PROBECTL_ENVELOPE_KEY` cannot be a reference, because it is not in the
`ResolveSecretRefs` list ([`resolve.go:55-62`](../internal/config/resolve.go)); the
control plane resolves references first and then loads the envelope key. The
no-key error also names the licensed per-tenant keyring as a third source
([`builders.go:939-943`](../cmd/probectl-control/builders.go)). `preflight` warns when the key file is
missing, unreadable, a directory or empty
([`posture.go:44-62`](../internal/preflight/posture.go)). Key rotation, `envelope-rewrap`
and what the operator must encrypt on disk are in
[Hardening](hardening.md#0c-at-rest-encryption--who-encrypts-what). Keys that belong to one
tenant, and the customer-owned (BYOK) variant, are in [byok.md](byok.md).

## What is never logged and never put in a URL

The resolver, the configuration loader and the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) clients each enforce a part:

- **Errors name the reference, not the value.** `Ref.Redacted` prints
  `scheme:path#…`, hiding the field name. A resolution error reads
  `secrets: resolve <redacted ref>: <cause>`. One cause leaks the field name: the
  Vault error `field "<name>" not present at vault:<path>` includes it
  ([`backends.go:208`](../internal/secrets/backends.go)).
- **Backend response bodies are never echoed.** `httpDo` returns only the status
  code for a non-2xx answer ([`backends.go:29`](../internal/secrets/backends.go)).
  Transport errors have their query string cut at the `?`.
- **Health holds counters, not values.** A failed lookup records a fixed error
  category, either `secrets: backend unavailable` or
  `secrets: backend resolution failed`, never the backend's message.
- **Tokens ride headers or request bodies.** The Vault token goes in the
  `X-Vault-Token` header. The AppRole pair goes in a POST body. The Azure grant
  goes in a form body.
- **Database URLs are redacted before they are shown.** `redactURL` replaces a
  URL password and the password query parameters with `xxxxx`
  ([`config.go:2580`](../internal/config/config.go)). Support bundles scrub the
  envelope key, integration secrets and database credentials from their output
  ([`support.go:97`](../cmd/probectl-control/support.go)).
- **No credentials inside URLs.** The [Prometheus](glossary.md#prometheus) and [ClickHouse](glossary.md#clickhouse) credential
  files exist so a password never sits in URL user information
  ([`config.go:374-377`](../internal/config/config.go)). The AI model endpoint
  must have no embedded credentials ([`config.go:2014`](../internal/config/config.go)),
  and the production profiles refuse URL credentials on the data-plane endpoints
  ([`config.go:1942`](../internal/config/config.go), [`:1950`](../internal/config/config.go)).
- **The CLI keeps credentials off the command line.** A request that carries
  credentials refuses `--body` and requires `--body-file`
  ([`generic.go:266`](../internal/cli/generic.go)).

## File mode requirements

Several readers refuse a credential file that other users can read. The common
reader, `readOwnerOnlyCLIFile` ([`audit.go:183`](../internal/cli/audit.go)),
requires all of the following, and re-checks them after it opens the file:

- a real regular file, not a symbolic link;
- mode exactly `0600`;
- size between 1 byte and the caller's limit.

| File | Setting | Check |
|---|---|---|
| Request body of a credential-bearing CLI (command-line interface) call (provider login, enrollment and bootstrap, NMS import sources and export pages) | `--body-file` | `readOwnerOnlyCLIFile`, limit 1 MiB unless the operation sets its own ([`generic.go:28`](../internal/cli/generic.go)). `--body-file -` reads standard input and skips the mode check. |
| Session cookie for CLI calls that need an interactive session | `--session-cookie-file`, `PROBECTL_SESSION_COOKIE_FILE` | `readOwnerOnlyCLIFile`, limit 4096 bytes ([`audit.go:161`](../internal/cli/audit.go)). |
| Prometheus and ClickHouse basic-auth files | `PROBECTL_TSDB_BASIC_AUTH_FILE`, `PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE`, `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` | Regular non-symlink file, mode `0600` on every platform except Windows ([`basic_auth.go:262-285`](../internal/crypto/basic_auth.go)). |
| Credential files staged for a [Helm](glossary.md#helm) pod | `probectl-control stage-credentials` | Copies each file as an owner-only `0600` file, because a [Kubernetes](glossary.md#kubernetes) Secret volume cannot supply that shape ([`stage_credentials.go:39`](../cmd/probectl-control/stage_credentials.go)). |
| Keys and files probectl writes | root key, `--key-out`, device-agent exports, install plans | Written with mode `0600` (for example [`enroll.go:78`](../cmd/probectl-control/enroll.go), [`install_paths.go:236`](../internal/cli/install_paths.go)). |

Two readers do not check the mode of what they read. Both are logged as
defects below: the envelope key file, and the GCP service-account key file.

## Running example

One operator keeps the SNMPv3 authentication passphrase for the switch `core-sw` in
Vault. The device agent's environment holds only the reference
(the full variable layout is in [Device telemetry](device-telemetry.md)):

```sh
export PROBECTL_DEVICE_CRED_CORE_SW_AUTH_PASS='vault:kv/netops/snmp#auth'
```

The agent resolves that reference on every poll cycle, as the table above shows. The
same operator also sends credential-bearing calls with the CLI, such as a provider
login. Those calls read their body from a file, and the file must be private. Output
below is real, from this commit. Run it from the repository root.

```sh
echo '{"username":"operator@example.com"}' > login.json
chmod 0644 login.json
go run ./cmd/probectl provider login --body-file login.json
```

```text
invalid --body-file: file permissions are 0644, want 0600
exit status 2
```

The CLI exits with code 2 and sends nothing. Passing the body inline is refused too:

```sh
go run ./cmd/probectl provider login --body '{"username":"operator@example.com"}'
```

```text
credential-bearing request refuses --body; use --body-file <0600-file|->
exit status 2
```

A symbolic link to a good file is refused as well:

```sh
chmod 0600 login.json
ln -s login.json link.json
go run ./cmd/probectl provider login --body-file link.json
```

```text
invalid --body-file: file must be a real regular file
exit status 2
```

With the real file at mode 0600, the CLI reads it and sends the request. Point it at
an address where nothing listens, and the failure moves to the network:

```sh
PROBECTL_API_URL=https://127.0.0.1:9 go run ./cmd/probectl provider login --body-file login.json
```

```text
error: request failed: Post "https://127.0.0.1:9/provider/v1/auth/login": dial tcp 127.0.0.1:9: connect: connection refused
exit status 1
```

The resolver rules have a focused test. It resolves a reference three times (one
backend call), checks that the cache holds no plaintext, rotates the value past the
lease, then takes the backend down and confirms the call fails instead of returning
the old value:

```sh
go test ./internal/secrets -v -run 'TestRefParsingAndLiterals|TestResolverLiteralEnvAndFailClosed|TestLeaseCacheSealedAndFailClosedOnRotation|TestRemoteSecretBackendHTTPURLsFailClosed'
```

```text
=== RUN   TestRemoteSecretBackendHTTPURLsFailClosed
--- PASS: TestRemoteSecretBackendHTTPURLsFailClosed (0.00s)
=== RUN   TestRefParsingAndLiterals
--- PASS: TestRefParsingAndLiterals (0.00s)
=== RUN   TestResolverLiteralEnvAndFailClosed
--- PASS: TestResolverLiteralEnvAndFailClosed (0.00s)
=== RUN   TestLeaseCacheSealedAndFailClosedOnRotation
--- PASS: TestLeaseCacheSealedAndFailClosedOnRotation (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/secrets	<time>
```

## Watching it work

`GET /v1/secrets/health` (CLI: `probectl secret health`) returns
`resolver_running` and one entry per configured backend: `scheme`, `configured`,
`resolves`, `failures`, `last_ok`, `last_error`, `last_error_at` and
`cached_leases` ([`secretshealth.go:38-61`](../internal/control/secretshealth.go)).
The route needs the `diagnostics.read` permission
([`v1.go:167`](../internal/control/v1.go)). The Admin page shows it as the
**Secret backends** card. `resolver_running: false` means no resolver was wired. That is
different from a resolver that is configured and idle. The counters are
per process, and they cover deployment lookups only.

## Failure modes

| You see | Cause | Fix |
|---|---|---|
| Control plane exits at startup with `config: <KEY>: secrets: ...` | A listed setting holds a reference that did not resolve. | Fix the reference or the backend. The error names the setting and the redacted reference. |
| `secrets: <scheme> backend not configured` | The environment variables for that backend are missing. | Set them, as listed in [Configuration](configuration.md#secrets-integration). |
| `secrets: PROBECTL_SECRETS_VAULT_ADDR must use https://...` at startup | A remote Vault or CyberArk URL uses `http://`. | Use `https://`. Plain HTTP works only on loopback. |
| `field "<name>" not present at vault:<path>` | The Vault secret has no such field, or the field is empty. | Check the `#<field>` part. |
| `vault reference needs #<field>` | The reference has no field. | Add `#<field>`. |
| `no envelope key is resolvable ... refusing to start` | No `PROBECTL_ENVELOPE_KEY` or `PROBECTL_ENVELOPE_KEY_FILE`. | Set one. `PROBECTL_ALLOW_KEYLESS_DEV=true` is for throwaway runs only. |
| Device agent logs `device credential resolve failed; skipping cycle` | A credential reference failed during a poll. | Fix the backend. The device is not polled with an old credential. |
| CLI prints `file permissions are 0644, want 0600` | The credential file is readable by others. | `chmod 0600` the file. |

## Agent identity from trustctl

The agent reads its client certificate and key from files and watches them. It loads
them through `crypto.RotatingIdentity` ([`identity.go:30`](../internal/crypto/identity.go)). On each
[mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) handshake it compares the certificate file's
modification time and size, at most every 10 seconds. A changed file is loaded and
used on the next connection, with no agent restart. Renewal by
[trustctl](glossary.md#trustctl) writing the files in place is the design intent in the
code comments *(unverified: no test or doc in this repository runs trustctl itself)*.

The identity is always pinned to a [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework for Everyone) URI prefix. The default is the
probectl trust domain, and there is no unpinned mode. A renewed certificate with the
wrong identity is rejected, and the agent keeps the last good pair. A half-written
file that fails to parse is also skipped. The agent and the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) layer-7 ([L7](glossary.md#l4-and-l7)) collector
use `ClientMTLSConfigRotating`
([`client.go:37`](../internal/agent/client.go), [`l7floor.go:84`](../internal/ebpf/l7floor.go)).
The server-side twin, `serverMTLSConfigRotating`, is not exported and only a test calls it.
The agent transport listener loads its certificate once at startup
([`server.go:131`](../internal/agenttransport/server.go)).

## Known limits

- **The envelope key file is read without a mode check** ([G7-6](guardrails.md#g7-6--secrets)). `LoadOrGenerateKeyFile` writes
  the file as 0600, but it reads an existing file with `os.ReadFile` and never checks
  the mode, owner or type ([`keyfile.go:34`](../internal/tenantcrypto/keyfile.go)).
  `probectl-control preflight` only reports that the file exists and is readable
  ([`posture.go:44`](../internal/preflight/posture.go)). A 0644 key file starts
  without a warning.
- **The GCP service-account key file is read without a mode check** ([G7-6](guardrails.md#g7-6--secrets))
  ([`fromenv.go:41`](../internal/secrets/fromenv.go), [`cloud.go:312`](../internal/secrets/cloud.go)).
- **Control-plane references do not rotate while the process runs.** The settings
  resolved at startup are held until the process exits. A rotation reaches them at the
  next restart. The device agent and the per-use consumers in the table above pick up a rotation sooner.
- **A dump of the whole process holds both the cache key and the sealed entries**
  ([`secrets.go:146`](../internal/secrets/secrets.go)), so the sealed cache protects
  a dump of the cache alone, not a dump of the process. The key is also in memory
  while a value is in use.
- **`--body-file -` skips the mode check**, because standard input has no file mode.
- **Unsupported backends.** CyberArk, AWS, Azure and GCP are not supported in the beta:
  they have no real-backend test.
