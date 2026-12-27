# Hardening and FIPS 140-3 guide

> - **Kind:** Operations
> - **What it is:** The operator's guide to running probectl in a hardened or regulated posture: the signed audit export, the at-rest encryption duties, the [FIPS](glossary.md#fips) (Federal Information Processing Standards) 140-3 build, a STIG/CIS-style checklist and a secure-defaults table.
> - **Why it exists:** A hardened deployment is only as strong as the settings the operator actually applies. This page says which protections probectl ships on, which ones the operator must add, and how to check each one.
> - **Use it when:** You prepare a regulated, air-gapped or [MSP](glossary.md#msp) (managed service provider) deployment, answer an auditor, or rotate the deployment envelope key.
> - **Read before:** [Install across many sites](ops/install-front-door.md), to get a working deployment first.
> - **Read after:** [Per-tenant keys and BYOK](byok.md), for keys a [tenant](glossary.md#tenant) owns, and [Secrets integration](secrets.md), for secret references.

**Hardening** means removing slack from a deployment: fewer defaults trusted,
fewer ports open, every security claim checked instead of assumed. STIG
(Security Technical Implementation Guide) and CIS (Center for Internet
Security) are two widely used catalogs of security configuration requirements,
and auditors walk them as checklists.

Where a setting has a configuration key, this page names the key and
[Configuration](configuration.md) holds its default. The rules this page applies
are the twelve [guardrails](guardrails.md).

---

## 0. Prometheus-mode deployment restriction

In `tsdb=prometheus` mode, probectl stores metrics in an upstream
[Prometheus](glossary.md#prometheus) or VictoriaMetrics server (a time-series database, [TSDB](glossary.md#tsdb)). The
upstream does not know about tenants. probectl's query proxy is the boundary,
and two layers in code enforce it:

1. `promapi.ForceTenant` removes every caller-supplied `tenant_id` matcher from
   a parsed selector and adds one `tenant_id="<tenant>"` equality for the
   authenticated tenant ([`selector.go:204`](../internal/promapi/selector.go)).
2. The upstream forwarder refuses any selector that is not pinned to exactly one
   tenant and returns `ErrUnscopedUpstreamQuery`
   ([`upstream.go:22-36`](../internal/promapi/upstream.go)).

Both layers live in probectl, so the restriction follows: only the [control plane](glossary.md#control-plane)
may reach the upstream TSDB. Use a network policy, a private listener or mutual
[TLS](glossary.md#tls) to enforce that. Anyone who can reach the upstream
directly can read every tenant's series. [Grafana](glossary.md#grafana) and [federation](glossary.md#federation) must query
probectl's own routes (`/v1/prometheus/federate`, `/v1/prometheus/write` and `/v1/grafana/api/v1/*`, [`v1.go:145-157`](../internal/control/v1.go)), never the upstream.

## 0b. Audit WORM export

**What it does.** The control plane exports the provider audit chain as signed
[WORM](glossary.md#worm) (write once, read many) segments to a directory that you back with write-once storage. A database owner
can still delete rows in [Postgres](glossary.md#postgres). The exported copy sits where the database
owner cannot reach it.

**Why it is needed.** The audit chains are
tamper-evident: each record's hash covers the
previous record's hash, so editing, deleting or reordering a record breaks every
later link ([`audit.go`](../internal/audit/audit.go); the chain itself is
described in [Audit log](audit.md)). Tamper-evident means tampering cannot stay
hidden. It does not stop a database owner from truncating a table. The
application role holds only `SELECT` and `INSERT` on a tenant's audit events
table ([`0007_app_role.sql:30`](../migrations/0007_app_role.sql); per-silo copies
in [`0075_audit_stream_heads.sql:226-230`](../migrations/0075_audit_stream_heads.sql)).
The provider role does hold `DELETE` on `provider_audit_events`, so that
retention can prune the exported prefix
([`0124_provider_audit_prune_grant.sql:13`](../migrations/0124_provider_audit_prune_grant.sql)).
A signed copy outside Postgres is what makes that prune safe to audit.

**How it works.**

1. **Enable it.** In [Helm](glossary.md#helm), set `audit.worm.enabled=true` and point
   `audit.worm.existingClaim` at a volume that is backed by object-lock or
   compliance-mode storage. The chart turns `audit.worm.mountPath` into
   `PROBECTL_AUDIT_WORM_DIR` ([`configmap.yaml:221`](../deploy/helm/probectl/templates/configmap.yaml))
   and rejects an `emptyDir`, a non-absolute or non-canonical mount path, and any
   attempt to set `PROBECTL_AUDIT_WORM_DIR` by hand through `control.extraEnv`
   ([`configmap.yaml:103-113`](../deploy/helm/probectl/templates/configmap.yaml)).
   Compose sets the directory and a key file in
   [`probectl.prod.yml:322-323`](../deploy/compose/probectl.prod.yml).
2. **Export.** On every `PROBECTL_AUDIT_WORM_INTERVAL` tick (default in [Configuration](configuration.md)) the exporter writes up to
   eight pages of 1,000 events as Ed25519-signed segments, then runs a read-only
   one-event probe to see whether lag remains
   ([`worm.go:62-66`](../internal/audit/worm.go); the 1,000-event page cap is [`export.go:36`](../internal/audit/export.go), enforced again at [`worm.go:1124`](../internal/audit/worm.go)).
   Ed25519 is a compact, fast signature algorithm. Each segment is
   `worm/audit/provider/segment-<from>-<to>.json` with a `.sig` next to it, and
   the public key is `worm/audit/provider/signing.pub`
   ([`worm.go:509-513`](../internal/audit/worm.go), [`worm.go:601`](../internal/audit/worm.go)).
3. **Verify.** Each cycle re-verifies every segment signature, the hash chain
   across segments and sequence continuity, then re-verifies the retained SQL
   chain against its stored hashes ([`worm.go:331-350`](../internal/audit/worm.go)).
   Because the public key sits beside the segments, a third party can verify the
   export with that key alone.
4. **Alert.** A cycle that stops with source events still pending sets
   `probectl_audit_worm_lagging=1` and never advances
   `probectl_audit_worm_last_success_unix_seconds`
   ([`worm.go:325-330`](../internal/audit/worm.go)). A verification failure logs an
   error and increments `probectl_audit_worm_chain_failures_total` (and
   `probectl_audit_worm_signature_failures_total` for a signature problem). The
   chart's [alert](glossary.md#alert) pack watches the export gap and the failures
   ([`prometheusrule.yaml:153-184`](../deploy/helm/probectl/templates/prometheusrule.yaml)).

**The immutability comes from the storage, not from probectl.** probectl does not
guarantee that exported files stay unchanged; it writes files to a directory. Object-lock or compliance mode on the volume is what makes
them unchangeable ([`worm.go:36-37`](../internal/audit/worm.go)).

**The exported bytes are untrusted input.** Verification caps the public key at
4 KiB, the detached signature at its exact Ed25519 size (64 bytes) and a segment
at 4 MiB or 1,000 events ([`worm.go:51-53`](../internal/audit/worm.go)), and the
object adapters enforce the byte ceiling while reading
([`objectstore.go:49-52`](../internal/objectstore/objectstore.go)). Export applies
the same segment ceiling ([`worm.go:503`](../internal/audit/worm.go)). A directory
with more than 200,000 segment artifacts fails verification and retention rather
than growing without bound ([`worm.go:55-60`](../internal/audit/worm.go)).

**A segment is a privacy projection, not a table dump.** It keeps `seq`,
`action`, `prev_hash` and `hash`, so continuity still verifies. It replaces
`actor` (and `target`, when set) with `[worm-redacted]` and replaces `data` with
a marker that carries the event hash
([`privacy.go:208-229`](../internal/audit/privacy.go)). Recomputing a raw row's hash
still needs the in-database row.

**The signing key must be stable.** Resolution order
([`worm.go:271-295`](../internal/audit/worm.go)):

| Source | Behavior |
|---|---|
| `PROBECTL_WORM_SIGNING_KEY` | Base64 of an Ed25519 private key in PEM (privacy-enhanced mail) text encoding. Wins over the file. Inject it from your secret manager. |
| `PROBECTL_WORM_SIGNING_KEY_FILE` | A PEM path on the persistent claim. Created with mode `0600` on first boot, then reused ([`ed25519.go:134`](../internal/crypto/ed25519.go)). |
| Neither | When WORM export is enabled, the control plane refuses to start ([`worm.go:265-295`](../internal/audit/worm.go)). It never mints a new key per boot, which would break verification of every earlier segment. |

Back the key up the way you back up the envelope key. If you lose it, you lose
cross-restart verification of every segment signed before the loss.

**More than one replica.** The chart refuses to render WORM export when
`replicaCount > 1` or the autoscaler can exceed one replica, unless
`secrets.existingSecret` carries one shared `PROBECTL_WORM_SIGNING_KEY`, and it
rejects `PROBECTL_WORM_SIGNING_KEY_FILE` in that case
([`configmap.yaml:114-125`](../deploy/helm/probectl/templates/configmap.yaml)). The
`multi-tenant` and `regulated` deployment profiles require WORM export and a key
source ([`configmap.yaml:197-203`](../deploy/helm/probectl/templates/configmap.yaml),
[`config.go:1905`](../internal/config/config.go)). The segments have their own volume
and are not the tenant artifact store, so artifacts can live on S3 or MinIO while
segments stay on an object-lock claim
([`values.yaml:292-300`](../deploy/helm/probectl/values.yaml)).

## 0c. At-rest encryption — who encrypts what

probectl is self-hosted, so the product encrypts some data at rest and the
operator must encrypt the rest. This section draws the line.
`probectl-control preflight` checks it.

**What probectl encrypts.** Sealed tenant values, such as alert-channel secrets
and integration credentials, are envelope-encrypted before they reach Postgres
(`internal/tenantcrypto`). In **[envelope encryption](glossary.md#envelope-encryption)** each value is encrypted
under a data key, and the data keys are encrypted ("wrapped") under one master
**key-encryption key** (KEK). Think of a hotel key cabinet: every room has its
own key, and the master key opens only the cabinet.

- The control plane refuses to start without a key. If no envelope key resolves
  and `PROBECTL_ALLOW_KEYLESS_DEV` is not `true`, startup fails with
  "refusing to start with plaintext at-rest storage"
  ([`builders.go:944-949`](../cmd/probectl-control/builders.go)). The default of
  `PROBECTL_REQUIRE_AT_REST_ENCRYPTION` is in [Configuration](configuration.md).
- `PROBECTL_ENVELOPE_KEY` always wins over `PROBECTL_ENVELOPE_KEY_FILE`. With only
  the file set, the control plane loads the key from it, or generates and persists
  one on first boot ([`builders.go:911-931`](../cmd/probectl-control/builders.go)).
  The generated file has mode `0600` in a `0700` directory
  ([`keyfile.go:21-27`](../internal/tenantcrypto/keyfile.go)). A first-boot
  key file with group/other access or a symlink is refused at startup;
  `probectl-control preflight --strict` reports the same unsafe file posture.
  First-boot generation logs a warning that names the key file and key id and tells you to back
  it up (it does not print the key; [`main.go:125-127`](../cmd/probectl-control/main.go)).
  The key-file path is in [Configuration](configuration.md).
- The production Compose file's control service sets `PROBECTL_ENVELOPE_KEY_FILE` and
  `PROBECTL_REQUIRE_AT_REST_ENCRYPTION`
  ([`probectl.yml:232`](../deploy/compose/probectl.yml), [`probectl.yml:254`](../deploy/compose/probectl.yml)). Back up that volume as
  key material: without the key, sealed values cannot be read.
- The Helm chart refuses to render without `secrets.envelopeKey` and
  `secrets.sessionHMACKey`, unless `secrets.existingSecret` supplies them
  ([`secret.yaml:3-14`](../deploy/helm/probectl/templates/secret.yaml)).
- In production, supply the key from a key management service (KMS) or secret manager through
  `PROBECTL_ENVELOPE_KEY` (see [Secrets integration](secrets.md#which-backends-are-supported)
  for which backends have proof), or use per-tenant keys on the licensed tier
  ([BYOK](glossary.md#byok); see [byok.md](byok.md)).
- `PROBECTL_ALLOW_KEYLESS_DEV=true` is the only plaintext mode. It exists for
  throwaway local runs. The eval Compose files set it
  ([`eval.yml:152-153`](../deploy/compose/eval.yml)). Never use it for production,
  provider or regulated deployments.

### Rotate the deployment envelope key

Rotation has two phases: overlap, then proof of retirement.

1. Start the control plane with the new `PROBECTL_ENVELOPE_KEY` and
   `PROBECTL_ENVELOPE_KEY_ID`, and put the old key in
   `PROBECTL_ENVELOPE_OPENER_KEYS` as `old-id=<old base64 KEK>`. The format is
   `keyID=base64`, comma-separated, and a malformed or duplicate entry is an error
   ([`config.go:3301-3327`](../internal/config/config.go)). New writes use the new
   key. Old rows still open.
2. Count what the old key still protects, then rewrap it:

   On commercial builds, provision the separate `probectl_envelope_maintenance`
   login after migration `0274` (the durable Compose profile runs
   `pg-envelopeuser`). Supply `PROBECTL_ENVELOPE_MAINTENANCE_DATABASE_URL` and
   `PROBECTL_ENVELOPE_MAINTENANCE_PASSWORD` only to this one-shot command, from
   your secret manager. The URL must use `sslmode=verify-full` and a trusted
   [CA](glossary.md#ca). Do not place this credential in the
   [API](glossary.md#api) container or its runtime Secret.
   During upgrade, deploy the new binary and migration together: the migration
   removes the old provider table grants, so an old binary's key-mode lookup,
   rewrap, or final erasure fails closed until every replica runs the new binary.

   ```sh
   probectl-control envelope-rewrap --dry-run --from-key-id=old-id
   probectl-control envelope-rewrap --from-key-id=old-id
   ```

   The command refuses a `--from-key-id` equal to the active key id
   ([`envelope_rewrap.go:70`](../cmd/probectl-control/envelope_rewrap.go)). It walks
   these stores and re-seals values stamped with the retired key under the active
   key: `alert_rules.channels`, `tenant_idp.client_secret_sealed`, each
   tenant's pseudonym key in `tenant_governance.pseudonym_key` (see
   [Data governance](governance.md)), the
   deployment-global `agent_ca.key_sealed`, and on builds with `ee/` also
   `tenant_keys.wrapped_kek` and `provider_operators.totp`
   ([`envelope_rewrap.go`](../cmd/probectl-control/envelope_rewrap.go),
   [`ee_attach.go:825-851`](../cmd/probectl-control/ee_attach.go)). Unless it is a dry
   run, it appends a provider-audit event, `envelope.rewrap`, with no secret in it.
   `envelope.rewrap_started` goes on record before the first value changes, so a
   run that stops half way is visible too
   ([`envelope_rewrap.go:110`](../cmd/probectl-control/envelope_rewrap.go)). When the run
   is not a dry run and `PROBECTL_AUDIT_WORM_DIR` is set, it first reconciles the
   provider chain ([`envelope_rewrap.go:78-80`](../cmd/probectl-control/envelope_rewrap.go)).
3. Remove `old-id` from `PROBECTL_ENVELOPE_OPENER_KEYS`, restart, and prove the key
   is retired:

   ```sh
   probectl-control envelope-rewrap --verify-retired-key-id=old-id
   ```

   Verify exits with an error while any sealed value still carries the retired id
   ([`envelope_rewrap.go:105`](../cmd/probectl-control/envelope_rewrap.go)).
4. Rewrap encrypted Postgres backup containers that must outlive the old key before
   you destroy it:

   ```sh
   probectl-control backup-rewrap < old.dump.pbk > new.dump.pbk
   ```

   `backup-rewrap` reads the container from standard input, opens it through the
   configured opener ring, and writes the container sealed under the active key to
   standard output ([`backup.go:37-58`](../cmd/probectl-control/backup.go)). Plaintext exists only in memory between the open and the seal and is never written as an intermediate file ([`backup.go:195-198`](../internal/backup/backup.go)). It needs
   an existing key and never mints one
   ([`backup.go:107-135`](../cmd/probectl-control/backup.go)). Backups that are past
   retention can expire instead.

### What the operator encrypts

The table names three common mechanisms: dm-crypt (the Linux disk-encryption layer), LUKS (its standard on-disk format) and ZFS (a filesystem with native encryption).

probectl does not encrypt the data files of the bulk telemetry stores. That is the
storage layer's job. **You must provide at-rest encryption for the volumes
behind:**

| Store | Holds | How |
|---|---|---|
| Postgres | Durable state, tenants, audit, sealed values | dm-crypt/LUKS, ZFS native encryption, or an encrypted cloud volume |
| [ClickHouse](glossary.md#clickhouse) | Flow, path, threat, change and cost telemetry | The same, or ClickHouse disk-level encryption |
| Object store | Exports, support bundles, WORM segments | Server-side encryption or an encrypted volume |
| `controldata` | The generated envelope key | An encrypted volume. It is key material. |

*(unverified: the "How" column is operator guidance. The repository only
checks the mount type, shown next.)*

### The preflight check

```text
probectl-control preflight [--strict] [--paths /var/lib/probectl]
```

`--paths` takes a comma-separated list and defaults to `/var/lib/probectl`
([`preflight.go:35-37`](../cmd/probectl-control/preflight.go)). For each path the
check finds the backing mount in `/proc/self/mounts` and reports:

- **OK** when the source is under `/dev/mapper/` (dm-crypt/LUKS, but plain LVM also
  matches, so confirm) or the filesystem type is `zfs`, `ecryptfs` or `gocryptfs`
  ([`preflight.go:47-49`](../internal/preflight/preflight.go),
  [`preflight.go:80-86`](../internal/preflight/preflight.go)).
- **WARN** for anything else, unless `PROBECTL_STORAGE_ENCRYPTION_ATTESTED=true`.
  The attestation downgrades the finding to informational. Use it when a cloud
  volume is encrypted below the host, where the container cannot see it.

The same command also reports whether an envelope key resolves, whether any
[telemetry plane](glossary.md#telemetry-plane) is memory-only, whether an [OIDC](glossary.md#sso) (OpenID Connect) identity provider is configured,
whether Postgres answers, and whether the database login is least-privilege
([`preflight.go:104-134`](../cmd/probectl-control/preflight.go)). `--strict` exits
non-zero on any warning, so regulated profiles and CI can gate on it. To reproduce the output below, set a placeholder `PROBECTL_DATABASE_URL` that points at an unreachable address (for example `postgres://probectl@db.example.com:5432/probectl?sslmode=verify-full`) and `PROBECTL_SESSION_HMAC_KEY="$(openssl rand -hex 32)"`. Without the [HMAC](glossary.md#hmac) key the command stops at config load, because session mode requires it. Run on a
macOS laptop with no envelope key and no stores, it prints:

```text
[WARN] envelope-key                             PROBECTL_REQUIRE_AT_REST_ENCRYPTION is set and no key resolves — the control plane will REFUSE to start (fail-closed)
[WARN] storage-encryption                       cannot read /proc/self/mounts (open /proc/self/mounts: no such file or directory) — assess volume encryption manually (docs/hardening.md)
probectl-control: preflight: warnings present and --strict set (operator duties: docs/hardening.md)
```

(Three more `WARN` lines for the in-memory stores, the missing identity provider
and the unreachable database are omitted. The exit status was 1.) Run it on a
Linux host that carries your data paths to get the mount findings.

---

## 1. FIPS 140-3 mode

### What the FIPS build is

FIPS 140-3 is the U.S. and Canadian government standard for validating
cryptographic modules. **CMVP**, the Cryptographic Module Validation Program, tests
modules and issues the certificate numbers an auditor accepts. **CAVP** is its
sibling program for individual algorithms.

probectl routes every cryptographic primitive through one package,
`internal/crypto`, and the CI guard `scripts/check_crypto_imports.sh` blocks any
other package from importing a primitive ([`fips-evidence.md`](compliance/fips-evidence.md)
describes both). That single door lets a FIPS 140-3 validated module compile in
while the `Provider` [API](glossary.md#api) and its outputs stay identical. `TestTransparentSwap`
asserts the known outputs
([`selftest_test.go:31`](../internal/crypto/selftest_test.go)).

The FIPS artifact embeds the Go Cryptographic Module v1.0.0, which holds CMVP
certificate #5247 and CAVP certificate A6650 and ships in Go 1.24 and later *(upstream Go behaviour, unverified in this repo)*. You
select it at build time with `GOFIPS140` and mark the artifact with the
`probectl_fips` build tag ([`Makefile:17-19`](../Makefile)). The dated evidence for
that claim is in [FIPS evidence](compliance/fips-evidence.md).

**Read this before you quote FIPS to an auditor.** The module holds the CMVP
certificate. probectl as a product holds none. The accurate claim is: "probectl's
FIPS artifact builds against and operates the FIPS 140-3-validated Go
Cryptographic Module v1.0.0 (CMVP #5247), with a power-on self-test asserting the
validated module is live." Verify the certificate number yourself in the
[Go FIPS 140-3 documentation](https://go.dev/doc/security/fips140) and the NIST
CMVP listing. If a buyer needs product-level validation, that is a separate
engagement with an accredited lab, and no product-level certificate is claimed
anywhere ([`fips-evidence.md`](compliance/fips-evidence.md)).

```sh
make build-fips   # GOFIPS140=v1.0.0 -tags probectl_fips -> bin/<name>-fips for every FIPS_BINARIES entry
make fips-gate    # FIPS-tagged self-test and transparent-swap tests with the module active, plus the coverage policy test
```

`make fips-gate` does not build. It runs the tests named in
[`Makefile:107-112`](../Makefile). `build-fips` builds every entry in
`FIPS_BINARIES`: all of `BINARIES` (`probectl-control`, `probectl-agent`,
`probectl-ebpf-agent`, `probectl-endpoint`, `probectl-flow-agent`,
`probectl-device-agent`, `probectl-cloud-metrics`, `terraform-provider-probectl`,
`probectl`, `probectl-bmp-listener`) plus `probectl-license`
([`Makefile:12-15`](../Makefile)).

**The artifact is the gate, not a license check.** No code calls a license check
for FIPS. The tier table lists `fips` for the Enterprise and MSP tiers
([`license.go:97`](../internal/license/license.go),
[`license.go:112-121`](../internal/license/license.go)), which records the
entitlement to the validated distribution. The running binary enforces nothing
license-side. The build you run is the gate.

### Power-on self-test (POST)

Every binary built from `FIPS_BINARIES` calls `crypto.RunPowerOnSelfTest()` at
startup, and `TestFIPSArtifactsCoverPOSTEntrypoints` fails CI if one does not
([`cipolicy_test.go:420`](../internal/cipolicy/cipolicy_test.go)).
`probectl-control` runs it before every subcommand except `version`, so it runs
before the serve path loads keys or opens listeners
([`main.go:72-81`](../cmd/probectl-control/main.go)). The test fails closed: an
error means the process exits, never "warn and serve"
([`selftest.go:66-74`](../internal/crypto/selftest.go)). A failure prints
`crypto power-on self-test: ...` and stops the process.

The POST runs, in order ([`selftest.go:140-232`](../internal/crypto/selftest.go)):

- **Known-answer tests (KATs).** A KAT feeds an algorithm a fixed input and
  demands the standard's exact output. That catches a swapped or miscompiled
  primitive. The POST runs [SHA-256](glossary.md#sha-256), HMAC-SHA-256 (RFC 4231 test case 1) and
  PBKDF2-HMAC-SHA-256.
- **Operational tests.** HMAC verify must reject a tampered MAC. AES-256-GCM
  seal and open must round-trip and reject tampered associated data. Ed25519 must
  sign and verify through the PEM round-trip and reject a tampered message and a
  foreign key. A random-bit draw (DRBG, the deterministic random bit generator
  behind `crypto/rand`) must return full-length, differing outputs.
- **Module check.** In a `probectl_fips` build, the POST fails if
  `crypto/fips140.Enabled()` is false. That catches an artifact tagged FIPS but
  built without `GOFIPS140`.

The Go module also runs its own self-tests at init. The POST proves the probectl
integration on top of them.

### Activating the module

| How | Effect |
|---|---|
| `make build-fips` (`GOFIPS140=v1.0.0`) | Makes `fips140=on` the default *(upstream Go behaviour, unverified in this repo)*. The artifact runs validated with no further setting. |
| `GODEBUG=fips140=on` at runtime | Enables the module for a normally built binary. |
| `GODEBUG=fips140=only` | Enforced mode: `Status().Enforced` is true ([`selftest.go:50`](../internal/crypto/selftest.go)). The POST's HMAC key and PBKDF2 salt were chosen to clear the length floors that this mode enforces ([`selftest.go:117-132`](../internal/crypto/selftest.go)). Use it to prove your deployment touches only approved algorithms. Upstream describes `only` as a testing and assessment mode, not a production requirement *(upstream statement, unverified in this repo)*; run production with `on`. |

`GET /v1/editions` reports the live posture under `fips`: `build_tag`,
`module_active`, `enforced`, `module_version` (only when the module is active) and
`self_test_passed` ([`editionsapi.go:71-90`](../internal/control/editionsapi.go),
[`selftest.go:36-50`](../internal/crypto/selftest.go)). The Admin → Editions card
shows a FIPS badge when the build tag or the module is present
([`LifecycleCards.tsx:748`](../web/src/routes/admin/LifecycleCards.tsx)). This is a
status indicator. FIPS is a hardening mode, not a feature.

### FIPS coverage / boundary

The validated boundary is the Go Cryptographic Module. In the table, [AEAD](glossary.md#aead) means
authenticated encryption with associated data: ciphertext that detects tampering.
A KDF is a key-derivation function.

| Operation | Algorithm | Evidence |
|---|---|---|
| Digest (`Hash`) | SHA-256 | POST KAT, [`selftest.go:144`](../internal/crypto/selftest.go) |
| MAC (`Sign`/`Verify`) | HMAC-SHA-256 | POST KAT, [`selftest.go:150`](../internal/crypto/selftest.go) |
| AEAD (`Encrypt`/`Decrypt`, envelope) | AES-256-GCM, 32-byte key | `KeySize` test, [`hardening_test.go:110-114`](../internal/crypto/hardening_test.go) |
| Password KDF | PBKDF2-HMAC-SHA-256, 600,000 iterations | [`password.go:36`](../internal/crypto/password.go) |
| Signatures (license, identity, WORM) | Ed25519 | POST, [`selftest.go:196-212`](../internal/crypto/selftest.go) |
| Random bits | `crypto/rand`, DRBG inside the module | POST, [`selftest.go:219-223`](../internal/crypto/selftest.go) |
| TLS | AES-GCM suites and P-256 are offered | [`hardening_test.go:48-59`](../internal/crypto/hardening_test.go) |

**Uses outside the approved set, and why they are there:**

- **[TOTP](glossary.md#totp)** (time-based one-time password) uses HMAC-SHA-1, because authenticator
  apps fix that algorithm (RFC 6238). It is HMAC mode, not a bare SHA-1 digest
  ([`totp.go:12`](../internal/crypto/totp.go)).
- **Certificate fingerprints** (`CertSHA1`) use SHA-1 only as a non-secret content
  identifier, never as a signature or security primitive
  ([`certfp.go:11-29`](../internal/crypto/certfp.go)).
- These two step outside the enforcement of `fips140=only` by name
  (`fips140.WithoutEnforcement`), each around its one computation. Any other use
  of SHA-1 still stops the process there, and `make fips-gate` runs all of
  `internal/crypto` in that mode.
- **TLS** also offers ChaCha20-Poly1305 and X25519, which are not approved
  ([`tls.go:43-51`](../internal/crypto/tls.go)). The configuration always carries
  AES-GCM and P-256 too, and a test fails if either is removed
  ([`hardening_test.go:48-59`](../internal/crypto/hardening_test.go)), so a
  handshake with a FIPS-mode peer still has an approved suite and curve.

For `fips140=only` deployments, confirm your clients support an AES-GCM suite and
P-256, and that your accreditation scope accepts the TOTP and fingerprint uses.

---

## 2. STIG / CIS hardening checklist

Each item is a shipped default (`[x]`) or an operator action (`[ ]`). The items
map to the [guardrails](guardrails.md).

### Transport and network

- [x] Every listener serves **TLS 1.3** as its minimum, with AEAD-only suites, wherever probectl terminates TLS itself ([`tls.go:59-70`](../internal/crypto/tls.go); the API, [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) and [MCP](glossary.md#mcp) servers, agent mutual TLS and the enrollment client use it). [G7-12](guardrails.md#g7-12--tls-everywhere-fail-closed)
- [x] Outbound TLS has three policies. `crypto.HardenedClientTLSConfig` gives TLS 1.2 or later with certificate verification, AEAD cipher suites and no `InsecureSkipVerify`; remote model endpoints and other outbound fetches use it, and [gNMI](glossary.md#gnmi) devices use the same policy with an operator [CA](glossary.md#ca) (certificate authority) file ([`tls.go:99-125`](../internal/crypto/tls.go)). The [canary](glossary.md#canary) [HTTP](glossary.md#http) probe sets TLS 1.2 as its minimum but sets `InsecureSkipVerify` and verifies by hand in `VerifyConnection`, so it can capture an invalid chain; an invalid certificate still fails the probe ([`http.go:382-402`](../internal/canary/http.go)). A separate TLS-posture observation handshake uses a TLS 1.0 floor and makes no trust decision: it only records what the server offers ([`http.go:430-442`](../internal/canary/http.go)).
- [x] A control-plane listener without TLS starts only when you bind to loopback or opt in with `PROBECTL_ALLOW_PLAINTEXT_HTTP` ([`server.go:942-949`](../internal/control/server.go); default in [Configuration](configuration.md)). Leave the opt-in off in a hardened deployment. [G7-12](guardrails.md#g7-12--tls-everywhere-fail-closed)
- [x] The agent-to-control-plane channel is mutual TLS ([mTLS](glossary.md#mtls)) with a tenant-bound identity, and has no plaintext transport. [G7-4](guardrails.md#g7-4--mtls-between-agents-and-the-control-plane)
- [x] The Helm chart serves HTTPS directly from `control.tls.existingSecret`; `control.tls.enabled` defaults to true and the chart schema requires the secret ([`values.yaml:111-116`](../deploy/helm/probectl/values.yaml)). The chart's `allowPlaintextHTTP` is `false` ([`values.yaml:334`](../deploy/helm/probectl/values.yaml)). The production Compose file serves HTTPS on the application listener.
- [x] The control plane sets `Strict-Transport-Security` (HSTS, HTTP Strict Transport Security), a Content Security Policy (CSP, the page's allowlist of what may load or run), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on authenticated paths ([`middleware.go:39-86`](../internal/control/middleware.go)). The HSTS keys and defaults are in [Configuration](configuration.md). [G7-12](guardrails.md#g7-12--tls-everywhere-fail-closed)
- [x] The session cookie is `HttpOnly` and `SameSite=Lax`, and it is `Secure` only when the process serves TLS itself or `PROBECTL_PUBLIC_TLS` says the edge does ([`manager.go:225-235`](../internal/auth/manager.go), [`config.go:2405`](../internal/config/config.go); keys in [Configuration](configuration.md)). The chart sets `publicTLS: true` ([`values.yaml:330`](../deploy/helm/probectl/values.yaml)).
- [x] A syslog ingest source in [SIEM ingest](siem.md) must name an `hmac_secret` or a `tls_client_subject`, or the constructor rejects the source ([`ingest.go:153`](../internal/siem/ingest.go)).
- [x] Every networked bus mode (`kafka` and `nats`) requires TLS unless the dev-only `PROBECTL_BUS_ALLOW_PLAINTEXT` is set ([`security.go:65-80`](../internal/bus/security.go)).
- [ ] **Operator action:** terminate TLS at a hardened ingress, keep any proxy in front of probectl at TLS 1.3, and restrict the management and provider planes to an admin network.

### Identity, access and tenancy

- [x] [Tenant](glossary.md#tenant) isolation is enforced at the storage layer ([RLS](glossary.md#rls), partitions or physical silos), not in handler code alone. [G7-1](guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary); the mechanics are in [Tenant isolation](isolation.md).
- [x] The control plane refuses to serve as a Postgres superuser or `BYPASSRLS` login ([`posture.go:63-89`](../internal/tenancy/posture.go), called at [`builders.go:184`](../cmd/probectl-control/builders.go)). **Exception:** `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true` makes that check return no error, so never set it outside a throwaway sandbox.
- [x] Provider and MSP operators get no implicit read of tenant telemetry. See [Provider plane](provider-plane.md) for the grants and the [break-glass](glossary.md#break-glass) rules.
- [x] Passwords use PBKDF2-HMAC-SHA-256 with 600,000 iterations ([`password.go:36`](../internal/crypto/password.go)). TOTP multi-factor authentication is available.
- [x] When `PROBECTL_AUTH_MODE=session`, `PROBECTL_SESSION_HMAC_KEY` (32 bytes, 64 hex characters) is required, and the config loader rejects startup without it ([`config.go:1693-1695`](../internal/config/config.go), [`config.go:2319-2331`](../internal/config/config.go)). The chart requires it too ([`secret.yaml:7-14`](../deploy/helm/probectl/templates/secret.yaml)).
- [x] Dev auth is absent from release builds. A release binary refuses `PROBECTL_AUTH_MODE=dev` at boot ([`builders.go:131-137`](../cmd/probectl-control/builders.go)). The `devauth` build additionally needs `PROBECTL_DEV_AUTH_ACK=i-understand` and a loopback-only bind ([`builders.go:145-168`](../cmd/probectl-control/builders.go)). The `no-devauth-in-release` CI job checks the symbol absence and the boot refusal ([`ci.yml:111-122`](../.github/workflows/ci.yml)).
- [ ] **Operator action:** configure per-tenant SSO and [SCIM](glossary.md#scim) (System for Cross-domain Identity Management, automated user provisioning from your identity provider), require [MFA](glossary.md#mfa) for admins and every provider operator, and assign least-privilege [RBAC](glossary.md#rbac-and-abac) roles.

### Crypto and secrets

- [x] Every primitive goes through `internal/crypto`, which is what makes the FIPS build possible (this page, section 1). [G7-3](guardrails.md#g7-3--crypto-only-through-internalcrypto)
- [x] Sealed tenant values use envelope encryption, and startup fails without a key (section 0c).
- [x] Secret references, their backends and their rotation are described in [Secrets integration](secrets.md#which-backends-are-supported). Control-plane settings that come from references are resolved once at startup, so a rotation needs a control-plane restart ([`secrets.md`](secrets.md#where-references-resolve)).
- [ ] **Operator action:** supply `PROBECTL_ENVELOPE_KEY` from a secret manager, enable [BYOK](byok.md) for regulated tenants, and encrypt the bulk telemetry volumes, then run `probectl-control preflight --strict`.

### Audit and data lifecycle

- [x] Configuration changes and data-access actions write to a tamper-evident audit chain, and provider and break-glass actions go to a separate provider chain ([Audit log](audit.md)). [G7-7](guardrails.md#g7-7--audit-everything)
- [x] Per-tenant export and verifiable deletion exist, and cryptographic offboarding is described in [BYOK](byok.md) and the [tenant offboarding runbook](runbooks/tenant-offboarding.md).
- [ ] **Operator action:** ship the audit streams to your [SIEM](glossary.md#siem) (security information and event management; see [SIEM export](siem.md)), set `PROBECTL_BACKUP_RETENTION_NOTE` and a retention policy, and enable the WORM export in section 0b.

### Sovereignty

- [x] No outbound telemetry or analytics is on by default. [G7-2](guardrails.md#g7-2--no-phone-home-ever)
- [x] Threat detection is a signal and never does inline blocking: it is not an [IPS](glossary.md#ips) (intrusion prevention system). [G7-9](guardrails.md#g7-9--detection-is-a-signal-never-an-ips)
- [x] Remediation is observe-only or human-gated. [G7-8](guardrails.md#g7-8--remediation-is-observe-only-or-human-gated)
- [x] Open data and threat intelligence are ingested once (shared), then scoped per tenant. They are read-only and cached, and a failed feed degrades without breaking core function. [G7-10](guardrails.md#g7-10--open-data-and-threat-intelligence)
- [x] The web UI makes no third-party calls (`default-src 'self'` in the CSP above) and uses no browser storage beyond the design. [G7-11](guardrails.md#g7-11--no-browser-storage-beyond-the-design)
- [ ] **Operator action:** for an air-gapped install, use the air-gap bundle, point AI at a local model, and turn external feeds off if policy requires.

### Containers and hosts (CIS Docker and Kubernetes)

- [x] The Helm chart runs the control plane as a non-root user (65532) with a read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped, the `RuntimeDefault` seccomp profile and no mounted service-account token ([`values.yaml:480-500`](../deploy/helm/probectl/values.yaml)).
- [x] The production Compose control service sets `read_only`, `cap_drop: ["ALL"]` and `no-new-privileges` ([`probectl.yml:291-296`](../deploy/compose/probectl.yml); `scripts/check_compose_image_contract.sh` enforces it).
- [x] The [eBPF](glossary.md#ebpf) agent [DaemonSet](glossary.md#daemonset) drops all capabilities and adds only `BPF` and `PERFMON`. It adds `SYS_PTRACE` on the consented [L7](glossary.md#l4-and-l7) capture path and `SYS_ADMIN` only in the explicit legacy mode. It runs as uid 0 inside the container, because [Kubernetes](glossary.md#kubernetes) grants added capabilities to uid 0 only ([`daemonset.yaml:199-245`](../deploy/helm/probectl-agent/templates/daemonset.yaml)). Its probes are `exec` probes by default, so no plaintext pod listener opens ([`values.yaml:323-328`](../deploy/helm/probectl-agent/values.yaml)).
- [x] The chart renders a NetworkPolicy by default (see section 3a).
- [x] The production Compose file and the Helm chart require an immutable image digest. Compose refuses a tag-only `PROBECTL_IMAGE` unless `PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable` ([`compose_image_preflight.sh:94-104`](../scripts/compose_image_preflight.sh)). The Helm schema requires `image.digest` to match `sha256:<64 hex>`.
- [x] The `multi-tenant` and `regulated` profiles refuse to start unless Postgres URLs use `sslmode=verify-full` with `sslrootcert` (`verify-ca` and `require` are refused), ClickHouse URLs are `https://`, and a Prometheus TSDB URL is `https://` ([`config.go:1961-1989`](../internal/config/config.go), [`config.go:2007-2039`](../internal/config/config.go)).
- [ ] **Operator action:** verify the release signature or your approved mirror's provenance, and scan the pinned digest with your supply-chain tooling.

#### OpenShift (restricted-v2 SCC)

The chart pins explicit numeric `runAsUser`, `runAsGroup` and `fsGroup` ids,
because vanilla Kubernetes restricted Pod Security Standards and many policy
engines want an explicit non-root uid. OpenShift's default `restricted-v2`
SecurityContextConstraint (SCC) assigns each namespace its own uid range and
rejects a pod that pins an id outside it.

Layer the OpenShift profile after your other profile. It sets
`assignNumericUIDs: false`, which drops every numeric id from the control-plane,
BGP-analyzer, browser-agent and backup and restore pods and lets the SCC assign
them ([`values-openshift.yaml:1-22`](../deploy/helm/probectl/values-openshift.yaml)).
`runAsNonRoot: true`, the `RuntimeDefault` seccomp profile, the read-only root
filesystem and the dropped capabilities stay.

```sh
helm install probectl deploy/helm/probectl \
  -f deploy/helm/probectl/values-multitenant.yaml \
  -f deploy/helm/probectl/values-openshift.yaml \
  --set <your required secrets and stores>
```

`scripts/check_helm_openshift_scc.sh` renders both profiles and asserts the
OpenShift render carries no explicit uid while staying non-root.

---

## 3. Secure-defaults review

"Shipped" is what probectl does out of the box. "Hardened" is the regulated
posture. A default marked ✓ needs no action.

| Component | Shipped default | Hardened recommendation | Action? |
|---|---|---|---|
| API and UI transport | HTTPS, TLS 1.3 listener minimum, HSTS, CSP, `Secure` cookies behind TLS | Keep any fronting proxy at TLS 1.3 | default ✓ |
| Agent transport | mTLS, tenant-bound identity | Same | default ✓ |
| Dev auth | Absent from release binaries; `PROBECTL_AUTH_MODE=dev` is refused at boot | Never deploy a `-tags devauth` build | default ✓ |
| Crypto module | Go standard library, swappable through `internal/crypto` | FIPS build (`make build-fips`) with `fips140=on` | operator |
| Tenant isolation | Pooled, enforced at the storage layer | Siloed or hybrid for regulated tenants ([Tenant isolation](isolation.md)) | operator |
| Password KDF | PBKDF2-HMAC-SHA-256, 600,000 iterations | Same | default ✓ |
| MFA | TOTP available | Required for admins and all operators | operator |
| Envelope key | Required at startup; generated on first boot from a key file | `PROBECTL_ENVELOPE_KEY` from a KMS or secret manager | default ✓ |
| Session-token HMAC key | Required when `PROBECTL_AUTH_MODE=session` | From a secret manager | default ✓ |
| Bulk telemetry volumes | The operator's storage layer (section 0c) | LUKS, ZFS or cloud-volume encryption, plus `preflight --strict` | operator |
| Per-tenant keys | Deployment envelope key | [BYOK](byok.md) for regulated tenants | operator |
| Secrets | Environment values or references ([Secrets integration](secrets.md)) | References to a backend you have verified | operator |
| Outbound telemetry | Off | Off | default ✓ |
| Remediation | Observe-only or human-gated | Same | default ✓ |
| Threat engine | Signal only | Same, and export to your SIEM | default ✓ |
| External feeds | On, cached, degrade on failure | Off for air-gapped installs | operator |
| Audit | Two chains: tenant and provider | Ship to a SIEM, enable WORM export, verify periodically | operator |
| Datastore TLS | Required by the `multi-tenant` and `regulated` profiles | On everywhere | operator |
| Container | Non-root, read-only filesystem, no capabilities (Helm and Compose) | Add NetworkPolicy tightening (section 3a) | operator |

CI asserts the code-level defaults in this table that have tests: the TLS
minimum versions and cipher suites (`TestSecureDefaults`,
`TestServerListenerTLSFloorMatchesHardeningDoc`), and the FIPS self-test
(`make fips-gate`). The operator-action rows are deployment policy. The Helm
hardening gate (`scripts/check_helm_hardening.sh`) checks the chart's side of
them.

---

## 3a. Day-2 ops and the strict NetworkPolicy profile

A **NetworkPolicy** is Kubernetes's pod-level firewall rule: it says which peers
may reach a pod (ingress) and which peers the pod may reach (egress).

The default Helm profile renders a NetworkPolicy. Its API ingress is narrowed
to the `ingress-nginx` namespace. When NetworkPolicy is enabled, the chart
refuses to render without named ingress peers and an explicit egress allow-list.
Name the database, bus, store, [IdP](glossary.md#idp) and feed proxy CIDRs and ports in an
operator-owned values file. The **strict profile** supplies a private-range
reference list for regulated and air-gapped deployments; narrow it to your
actual peers.

### Install the strict profile

`values-strict.yaml` sets `PROBECTL_DEPLOYMENT_PROFILE=regulated`
([`values-strict.yaml:162`](../deploy/helm/probectl/values-strict.yaml)). That makes
the control plane validate a full production surface at startup: a Postgres URL
that verifies the server certificate, durable bus, TSDB and stores, and WORM and
SIEM audit watermarks. The overlay cannot ship defaults for these, so the chart
refuses to render until you supply them, and it prints the whole list at once.
A bare render shows the start of that list:

```sh
helm template probectl deploy/helm/probectl -f deploy/helm/probectl/values-strict.yaml
```

```text
Error: execution error at (probectl/templates/secret.yaml:2:4): PROBECTL_DEPLOYMENT_PROFILE=regulated (the strict/regulated profile, deploy/helm/probectl/values-strict.yaml) cannot be installed without operator-supplied values. The control plane validates ALL of these at startup, so the chart fails here, before deploy, rather than letting a pod crash-loop. Supply every value below (see values-strict.yaml and docs/hardening.md), then re-run:
  --set-string image.digest=sha256:<64-hex>  (the signed release/mirror digest; SUPPLY-deb3c967)
  --set ingress.backendTLS.trustSecret=<secret>  (ingress-nginx proxy-ssl CA for the verified backend; CRYPTO-bced5da5)
  --set ingress.backendTLS.serverName=<name>  (a SAN in the control listener certificate; CRYPTO-bced5da5)
  --set 'control.trustedProxies={<ingress CIDR>}'  (the forwarded-client trust for the auth throttle; AUTHZ-04)
  --set secrets.existingSecret=<secret>  (the operator-managed runtime Secret holding PROBECTL_DATABASE_URL with sslmode=verify-full, PROBECTL_ENVELOPE_KEY, PROBECTL_SESSION_HMAC_KEY and PROBECTL_WORM_SIGNING_KEY; WIRE-001/PRIVACY-001)
  ...
```

(The real output continues with the WORM, SIEM, bus, TSDB and per-plane store
values, 24 `--set` lines in all.) The complete, annotated install command is at the top of
[`values-strict.yaml`](../deploy/helm/probectl/values-strict.yaml); copy it from
there, because it also carries the ClickHouse reader credential values that this
page does not repeat. The runtime Secret must contain `PROBECTL_DATABASE_URL`
(`sslmode=verify-full` with `sslrootcert`), `PROBECTL_ENVELOPE_KEY`,
`PROBECTL_SESSION_HMAC_KEY` and a base64 `PROBECTL_WORM_SIGNING_KEY`
([`values-strict.yaml:57-60`](../deploy/helm/probectl/values-strict.yaml)).

### Trusted proxies

`control.trustedProxies` is mandatory while the bundled ingress (the default) or
the Gateway route is enabled. Behind either, every client arrives from the controller's pod [IP](glossary.md#ip), so
the authentication throttle must key on the forwarded client address. Set it to the
controller's pod [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) range and any L4 load balancer in front of it. The chart refuses to
render without it, so every client cannot collapse into one throttle bucket
([`configmap.yaml:16`](../deploy/helm/probectl/templates/configmap.yaml)). If you
front probectl with your own ingress, set `ingress.enabled=false` and point
`control.trustedProxies` at that proxy.

### What the strict profile changes

- **Ingress** allows the `ingress-nginx` and `monitoring` namespaces only
  ([`values-strict.yaml:76-84`](../deploy/helm/probectl/values-strict.yaml)).
- **Egress** beyond [DNS](glossary.md#dns) (Domain Name System) has no preset
  destinations ([`values-strict.yaml`](../deploy/helm/probectl/values-strict.yaml)).
  Supply an operator-owned values overlay with exact database, bus, store,
  identity-provider and feed-proxy peers and ports. The chart refuses an empty
  list. See [Install](install.md) for the `networkPolicy.egressTo` shape.
- **Monitoring** turns on the ServiceMonitor (the Prometheus operator's scrape
  object), the PrometheusRule alert pack and the backup CronJobs
  ([`values-strict.yaml:107-130`](../deploy/helm/probectl/values-strict.yaml)).
  The ServiceMonitor keeps `insecureSkipVerify: false`.
- **AI** masks hostnames before any prompt egresses to a remote model
  (`PROBECTL_AI_REDACT_HOSTNAMES`, [`values-strict.yaml:163`](../deploy/helm/probectl/values-strict.yaml)).
- **TLS** cannot be turned off: a strict render with `control.tls.enabled=false` fails, and the Helm hardening gate asserts it
  ([`check_helm_hardening.sh:776`](../scripts/check_helm_hardening.sh)).

### Other chart-managed day-2 surfaces

- **Probes.** The control Deployment probes `/healthz` and `/readyz`
  ([`deployment.yaml:197-204`](../deploy/helm/probectl/templates/deployment.yaml)). The
  eBPF agent uses `exec` probes: it writes health state files and
  `probectl-ebpf-agent healthcheck` verifies them, so no plaintext listener opens. Agent readiness means the flow source is attached and streaming, so a stuck attach shows as not ready ([`health.go:38-41`](../internal/ebpf/health.go)).
- **Metrics.** `/metrics` carries process and aggregate series only, never per-tenant values ([`metrics.go:10-13`](../internal/metrics/metrics.go)). The ServiceMonitor scrapes it
  (`metrics.serviceMonitor.enabled`) over the same HTTPS listener
  ([`servicemonitor.yaml:25`](../deploy/helm/probectl/templates/servicemonitor.yaml)).
- **Self-alerts.** `metrics.prometheusRule.enabled` installs probectl's alerts
  about itself
  ([`prometheusrule.yaml`](../deploy/helm/probectl/templates/prometheusrule.yaml)).
  [Runbook: probectl self-alerts](runbooks/probectl-self-alerts.md) lists each
  alert and what to do when it fires.
- **Backups.** Postgres and ClickHouse backup CronJobs sit behind `backup.enabled`,
  which is `false` by default ([`values.yaml:651-652`](../deploy/helm/probectl/values.yaml)).

---

## 4. References

- FIPS module behavior: <https://go.dev/doc/security/fips140>
- FIPS module evidence snapshot: [compliance/fips-evidence.md](compliance/fips-evidence.md)
- Editions and licensing: [editions.md](editions.md)
- Per-tenant keys and BYOK: [byok.md](byok.md)
- Secret references: [secrets.md](secrets.md)
- Tenant isolation models: [isolation.md](isolation.md)
- Storage-layer isolation threat model: [security/tenant-isolation.md](security/tenant-isolation.md)
- Audit chain: [audit.md](audit.md)
- Provider plane and break-glass: [provider-plane.md](provider-plane.md)
- Lifecycle and verifiable deletion: [runbooks/tenant-offboarding.md](runbooks/tenant-offboarding.md)
- The twelve guardrails: [guardrails.md](guardrails.md)
- Contributor conventions: [../CONTRIBUTING.md](../CONTRIBUTING.md)
