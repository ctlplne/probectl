# Backup and restore

> - **Kind:** Operations
> - **What it is:** The procedure to back up probectl's durable state, restore it onto a clean machine, and check that the restore worked, with the scripts and chart jobs that do each step.
> - **Why it exists:** A backup you have never restored is a guess. This page gives the commands for both directions, says which store each one covers, and describes the scripted drill that rehearses the whole cycle.
> - **Use it when:** You set up backups, take one before an upgrade, restore after a failure, rotate the encryption key, or need to read a restore drill result.
> - **Read before:** [Hardening](../hardening.md), for the encrypted-volume duty that backup staging paths rely on.
> - **Read after:** [Disaster recovery](dr.md), for the recovery objectives ([RPO and RTO](../glossary.md#rpo-and-rto)) and what the continuous integration (CI) drills prove, and [Data retention](../data-retention.md), for how erasure and backups interact.

## What gets backed up

probectl keeps its durable state in two databases, an object store and a few key
files. A **backup** is a copy of that state kept where the failure that destroys
the original cannot reach it. A **restore** puts the copy back and gives you a
working deployment. Anything that another source can rebuild is left out.

| Store | Holds | Backed up by | Artifact |
| --- | --- | --- | --- |
| [Postgres](../glossary.md#postgres) | [tenants](../glossary.md#tenant), tests, role-based access control ([RBAC](../glossary.md#rbac-and-abac)), audit chains, service level objectives ([SLOs](../glossary.md#slo)), [incidents](../glossary.md#incident), cluster state | [`scripts/backup_postgres.sh`](../../scripts/backup_postgres.sh), or the chart CronJob | `postgres-<db>-<ts>.dump.pbk`, a `.sha256` file, and a sealed `.dump.pbk.roles.pbk` roles companion with its own `.sha256` (script only) |
| [ClickHouse](../glossary.md#clickhouse) | every table in the telemetry database, including the `probectl_ch_migrations` ledger | [`scripts/backup_clickhouse.sh`](../../scripts/backup_clickhouse.sh), or the chart CronJob | `clickhouse-<db>-<ts>.zip.pbk` and a `.sha256` file |
| Object store | tenant objects, support bundles, signed audit write-once-read-many ([WORM](../glossary.md#worm)) exports | [`scripts/backup_objectstore.sh`](../../scripts/backup_objectstore.sh), or the chart CronJob (filesystem mode only) | `objectstore-<ts>.tar.pbk` and a `.sha256` file, or a timestamped `s3://` prefix |
| Control state | the evidence-signing key, the test-bundle signing key, the audit signing key, the key id of the encryption key, the agent certificate-authority public bundle | `probectl-control backup-control-state`, run by hand | one `.pcs` file, which you checksum yourself |

`<ts>` is the Coordinated Universal Time (UTC) stamp in the file name, in the form
`20261206T021500Z`. For how the signed WORM audit segments work, see
[the signed copy of the provider stream](../audit.md#the-signed-copy-of-the-provider-stream). [Multi-region](../multi-region.md#metadata-vs-telemetry-the-rpo-asymmetry)
lists what each database holds.

**Not backed up.**

- The metrics store ([Prometheus](../glossary.md#prometheus) or VictoriaMetrics). No shipped script covers it.
  Use your metrics store's own tooling if your policy requires a copy.
- The [message bus](../glossary.md#message-bus). It is a transport buffer that
  consumers drain into the stores above, not a store
  ([Data retention](../data-retention.md#copies-outside-the-live-stores)).
- The encryption key itself. It is the one secret you carry out of band, and a
  restore on a fresh machine needs exactly that one secret.

**Why the control state matters.** Without the `.pcs` artifact, a restore onto a
fresh host boots with three faults. It has a new evidence-signing key, so evidence signed
before the loss stops verifying. It has a renumbered key id, so sealed values
stop opening. It also lacks the agent certificate-authority bundle. The test-bundle
signing key matters for the same reason: every enrolled agent verifies its
tenant's test bundles against that key's public half, so a restore that minted a
new one would leave every agent rejecting every bundle until each agent received
the new public key. A deployment that injects the evidence key
(`PROBECTL_EVIDENCE_SIGNING_KEY`) or the test-bundle key
(`PROBECTL_TESTSYNC_SIGNING_KEY`) from a secret manager re-injects it on the
restored host and has nothing to capture for that key
([`control_state.go`](../../cmd/probectl-control/control_state.go)).

## How backups are protected

Backups hold tenant data, so every shipped path encrypts them before anything
lands on the backup volume.

1. A **backup filter**, `probectl-control backup-seal`, reads plaintext on
   standard input and writes an encrypted container on standard output. Its
   counterpart, `backup-open`, reverses it. Neither has input or output file
   flags. You use shell redirection ([`backup.go`](../../cmd/probectl-control/backup.go)).
2. The Postgres script pipes `pg_dump` straight into `backup-seal`, and the
   object-store script pipes `tar` into it, so no plaintext dump or archive is
   written. ClickHouse differs: its `BACKUP` statement runs inside the ClickHouse
   server and first writes a plain `.zip` to the server's backup path. The script
   then seals that zip, deletes the raw zip and keeps only `.zip.pbk` for
   off-box custody ([`backup_clickhouse.sh`](../../scripts/backup_clickhouse.sh)).
3. The key is the deployment's [envelope encryption](../glossary.md#envelope-encryption)
   key-encryption key (KEK), the same one that protects live data. Data is
   encrypted under a one-off data key (DEK), and the KEK wraps that data key. An
   attacker who holds a backup but not the KEK holds nothing readable.

The ClickHouse staging path is the one place raw telemetry exists briefly, so it
must sit on an encrypted volume you control. That is the operator duty described
in [Hardening](../hardening.md#0c-at-rest-encryption--who-encrypts-what), which
`probectl-control preflight --strict` checks. The ClickHouse script fails closed unless a key is available for the
`.zip.pbk` output or you acknowledge a raw fallback with
`PROBECTL_CLICKHOUSE_BACKUP_ACK=encrypted-clickhouse-backup-target`
(`backup_clickhouse.sh:59-69`). The chart is stricter: with `backup.enabled` and
ClickHouse backup on, `backup.clickhouse.encryptedTargetAck` must equal
`encrypted-clickhouse-backup-target` even when a key is set, or the chart refuses
to render ([`backup-cronjobs.yaml`](../../deploy/helm/probectl/templates/backup-cronjobs.yaml),
lines 7-8). Use the fallback only when both the staging path and the off-box target are
encrypted storage you control.

Keep every backup path inside your own network: telemetry never leaves it (one
of the project's [non-negotiables](../../CONTRIBUTING.md#non-negotiables)).

### Container integrity

The `.pbk` container is **tamper-evident end to end**, not only encrypted. The
format is named `PBK2`. It works in four ways
([`internal/backup/backup.go`](../../internal/backup/backup.go)):

- Each 1 MiB chunk is sealed with its position bound in.
- A running message authentication code, keyed by the data key, chains the header
  and every chunk in order.
- A final sealed trailer fixes the exact chunk count and that chain.
- `backup-open` verifies the trailer before it reports success.

A container that was truncated, had its chunks reordered, had its header
substituted or had bytes appended therefore fails closed with an error. An
incomplete backup cannot open as if it were whole. The `.sha256` file is a
separate check that catches corruption before you start a restore.

The earlier `PBK1` format had no trailer and cannot be made truncation-evident
afterwards. `backup-open`, `backup-rewrap` and `restore-control-state` reject it
with an error that says to re-seal. If you hold `PBK1` artifacts, take a fresh
backup from the live data. If you cannot, open the old container with a build
that predates `PBK2` and the original KEK, and pipe the output straight into
`backup-seal` on this build.

### Rotating the key

When you rotate the deployment key, a long-lived `.pbk` file must either expire
under your retention policy or be re-wrapped before you remove the old key:

```sh
PROBECTL_ENVELOPE_KEY=<new base64 KEK> \
PROBECTL_ENVELOPE_KEY_ID=new-id \
PROBECTL_ENVELOPE_OPENER_KEYS=old-id=<old base64 KEK> \
  probectl-control backup-rewrap < old.dump.pbk > new.dump.pbk
```

`backup-rewrap` opens the container with the old key from the opener list
(`PROBECTL_ENVELOPE_OPENER_KEYS` takes `id=base64` pairs, comma separated) and
seals it under the active key. No plaintext is written between the two steps. The
key names are in [Configuration](../configuration.md). A destination key-provider
failure exits rather than waiting on the decrypting pipe; discard any partial
`new.dump.pbk` output and retry only after the provider is healthy.

## Take a backup

The running example is a single-host Docker Compose deployment, backed up into
`/srv/probectl-backups`. The scripts run `pg_dump` and `clickhouse-client` inside
the Compose containers, so the host needs neither client. They do need
`probectl-control` on the host, because that binary seals the stream.

First put the key in the environment without echoing it:

```sh
printf 'Paste the deployment envelope key, then press Enter: ' >&2
read -rs PROBECTL_ENVELOPE_KEY; printf '\n'; export PROBECTL_ENVELOPE_KEY
```

Then take the four artifacts:

```sh
./scripts/backup_postgres.sh   /srv/probectl-backups
./scripts/backup_clickhouse.sh /srv/probectl-backups
PROBECTL_OBJECTSTORE_DIR=/var/lib/probectl/objects \
  ./scripts/backup_objectstore.sh /srv/probectl-backups

ts="$(date -u +%Y%m%dT%H%M%SZ)"
probectl-control backup-control-state > "/srv/probectl-backups/controlstate-${ts}.pcs"
(cd /srv/probectl-backups && sha256sum "controlstate-${ts}.pcs" > "controlstate-${ts}.pcs.sha256")
```

**What each command does.**

- The Postgres script dumps the database in custom format, seals it, checks the
  result is not empty, renames it into place and writes the `.sha256` file. It
  then writes the roles file: a `pg_dumpall --roles-only --no-role-passwords`
  extract of the `probectl*` roles, because a logical dump does not carry cluster
  roles. No password hash leaves the source.
- The ClickHouse script runs `BACKUP DATABASE <db> TO File('/backups/<name>')` on
  the server, streams the zip through `backup-seal`, deletes the raw zip from the
  server and writes the `.sha256` file.
- The object-store script, in its default `filesystem` mode, refuses a destination
  inside the source, refuses symbolic links and special files, then streams `tar`
  through `backup-seal`.
- `backup-control-state` is a one-shot of the control-plane binary. It reads the
  same `PROBECTL_*` configuration the [control plane](../glossary.md#control-plane) serves with and reads the
  agent certificate authority ([CA](../glossary.md#ca)) bundle from the database, so run it against a live control plane. The
  artifact is sealed under the deployment KEK, so the evidence private key is
  never written in the clear. If no evidence-signing key file is configured,
  because the deployment injects that key instead, the command stops with an
  error that says so.

**What you should see.** The scripts print one line per artifact, in these forms
(`<n>` is a count and the angle-bracket names are filled in by the script):

```text
backup_postgres: wrote /srv/probectl-backups/postgres-probectl-<ts>.dump.pbk (<n> bytes)
backup_postgres: wrote /srv/probectl-backups/postgres-probectl-<ts>.dump.pbk.roles.pbk
backup_clickhouse: wrote /srv/probectl-backups/clickhouse-probectl-<ts>.zip.pbk (<n> bytes)
backup_objectstore: wrote sealed /srv/probectl-backups/objectstore-<ts>.tar.pbk (<n> bytes)
```

These are the `echo` lines in the scripts (`backup_postgres.sh:67,94`,
`backup_clickhouse.sh:104-105`, `backup_objectstore.sh:58`). ClickHouse also prints
`wrote sealed ClickHouse artifact ... via backup-seal` to standard error. If a key
is missing, a script stops before it writes any tenant data, for example
`backup_postgres: refusing to write plaintext tenant backup; set PROBECTL_ENVELOPE_KEY ...`.

Copy the whole directory off the machine that runs the stores. A backup on the
same disk as the database shares its fate.

### Settings the scripts read

These are variables of the scripts, not control plane configuration keys. The
exceptions are `PROBECTL_ENVELOPE_KEY`, `PROBECTL_ENVELOPE_KEY_FILE`,
`PROBECTL_ENVELOPE_KEY_ID`, `PROBECTL_ENVELOPE_OPENER_KEYS` and
`PROBECTL_OBJECTSTORE_DIR`, which are documented in [Configuration](../configuration.md).

| Variable | Used by | Meaning |
| --- | --- | --- |
| `PROBECTL_ENVELOPE_KEY`, or `PROBECTL_BACKUP_KEY_FILE` / `PROBECTL_ENVELOPE_KEY_FILE` | all sealing and opening | The KEK as base64 in the environment, or the path of a key file. The environment value wins. A missing key file stops the command rather than creating a key. |
| `PROBECTL_CONTROL_BIN` | all standalone backup and restore scripts | The `probectl-control` binary used to seal or open artifacts. Default: `probectl-control` on `PATH`. |
| `COMPOSE_FILE` | the Postgres and ClickHouse backup and restore scripts (for example `backup_postgres.sh:21`, `restore_postgres.sh:44`, `restore_clickhouse.sh:14`); not the object-store scripts | The Compose file. Default `deploy/compose/dev.yml`. |
| `PG_SERVICE`, `PGUSER`, `PGDATABASE` | Postgres | Compose service, role and database. |
| `CH_SERVICE`, `CH_USER`, `CH_PASSWORD`, `CH_DB` | ClickHouse | Compose service, login and database. Defaults: `clickhouse`, and `probectl` for the login, password and database (`backup_clickhouse.sh:24-27`, `restore_clickhouse.sh:15-18`). These are settings of the scripts, not control-plane environment keys. The restore script requires `CH_DB` to be an unquoted ClickHouse identifier (`[A-Za-z_][A-Za-z0-9_]*`) before it issues SQL. |
| `CH_SECURE`, `CH_HOST`, `CH_PORT` | ClickHouse | `CH_SECURE` is `true` or `false`; any other value exits. `true` uses the Transport Layer Security ([TLS](../glossary.md#tls)) port 9440 and verifies the certificate with the client's configured trust. The defaults, `false`, `localhost` and 9000, suit only the development stack. |
| `PROBECTL_PLAINTEXT_BACKUP_ACK` | Postgres | Must equal `allow-plaintext-tenant-backup` to write an unsealed `.dump`. |
| `PROBECTL_CLICKHOUSE_BACKUP_ACK` | ClickHouse | Must equal `encrypted-clickhouse-backup-target` to write a raw `.zip`. |
| `PROBECTL_CLICKHOUSE_RESTORE_ACK` | ClickHouse restore | Must equal `accept-unsealed-clickhouse-artifact` to restore a raw `.zip`; sealed `.zip.pbk` needs no acknowledgment. A [SHA-256](../glossary.md#sha-256) sidecar provides no authenticity when an attacker can replace both files. Review provenance before acknowledging a raw artifact. |
| `PROBECTL_OBJECTSTORE_MODE` | both object-store scripts | `filesystem` (default) or `s3`. |
| `PROBECTL_OBJECTSTORE_S3_URI`, `PROBECTL_OBJECTSTORE_S3_ENDPOINT`, `PROBECTL_OBJECTSTORE_S3_SSE`, `PROBECTL_OBJECTSTORE_S3_KMS_KEY_ID` | `backup_objectstore.sh:62-65`, `restore_objectstore.sh` (s3 mode) | Source URI, custom `https://` endpoint, encryption mode (default `AES256`) and the KMS key id. |
| `PROBECTL_OBJECTSTORE_BACKUP_ENCRYPTION_ACK` | `backup_objectstore.sh:96`, `restore_objectstore.sh:115` | Must equal `encrypted-objectstore-target` when the encryption mode is `none`. |
| `PGSUPERUSER`, `PGAPPPASSWORD` | `restore_postgres.sh:48-49` | The bootstrap superuser (defaults to `PGUSER`) and the password set on the login role (defaults to `PGUSER`). |
| `PROBECTL_RESTORE_ROLES_PBK` | `restore_postgres.sh` | Optional path of the sealed roles companion. Default `<dump>.roles.pbk`. The old plaintext `PROBECTL_RESTORE_ROLES_SQL` is refused. |
| `PROBECTL_PLAINTEXT_RESTORE_ACK` | `restore_postgres.sh` | Must equal `allow-plaintext-tenant-restore` to use an unsealed `.dump` and matching `.roles.sql`; this is [break-glass](../glossary.md#break-glass) only. |
| `PROBECTL_OBJECTSTORE_RESTORE_ACK` | `restore_objectstore.sh:22,25` | Must equal `replace-objectstore`. |

For the production Compose profile, both ClickHouse scripts also need
`CH_SECURE=true` and `CH_HOST=clickhouse`, with `CH_USER=probectl_admin` and its
password in `CH_PASSWORD`
([`probectl.prod.yml`](../../deploy/compose/probectl.prod.yml), the `clickhouse`
and `clickhouse-init` services).
The scripts forward `CH_USER` and `CH_PASSWORD` into the ClickHouse client's
environment by variable name, so the credential does not appear in the
`docker compose exec` or `clickhouse-client` command line. Keep the runner's
environment and Compose access restricted to backup operators.

Set `CH_DB` to the database your deployment uses, and back up each siloed
database separately. Back the backup volume with encrypted storage.

**Plaintext Postgres dumps** are [break-glass](../glossary.md#break-glass) only. The script writes a `.dump`
only when the acknowledgment variable is set exactly. The chart refuses to
render with `backup.encryption.enabled=false` unless
`backup.plaintextAck=allow-plaintext-tenant-backup` is set. Treat the file as raw tenant data and seal or
destroy it at once.

### Object-store modes

In `s3` mode (Amazon S3, or the S3-compatible application programming interface ([API](../glossary.md#api)) of MinIO) the script copies
`PROBECTL_OBJECTSTORE_S3_URI` to a timestamped prefix under the destination you
pass, with the credential chain of the Amazon Web Services (AWS) command-line tool. It
refuses the copy unless:

- a custom endpoint (`PROBECTL_OBJECTSTORE_S3_ENDPOINT`) uses `https://`, (for an internal CA, the AWS command-line tool reads `AWS_CA_BUNDLE`; the scripts
  never read it *(not exercised by the scripts)*);
- the destination bucket reports a default Object Lock retention mode of
  `COMPLIANCE`;
- the encryption setting is valid: `AES256` by default, `aws:kms` with
  `PROBECTL_OBJECTSTORE_S3_KMS_KEY_ID`, or `none` with
  `PROBECTL_OBJECTSTORE_BACKUP_ENCRYPTION_ACK=encrypted-objectstore-target`.

It then repeats the sync with `--dryrun --delete` and fails if anything differs.
The signed audit evidence has two protections: the Ed25519 signature detects a
change, and Object Lock prevents a change or deletion during retention. The S3
copy is not sealed with `backup-seal`.

### Schedule backups

[`deploy/backup/`](../../deploy/backup/README.md) holds the scheduled forms: a
Compose overlay for host cron, standalone [Kubernetes](../glossary.md#kubernetes) CronJobs and the chart.
Set `backup.enabled=true` in the [Helm](../glossary.md#helm) chart to render
Postgres, ClickHouse and filesystem object-store CronJobs. The chart default is
off, and the [strict profile](../../deploy/helm/probectl/values-strict.yaml) turns
it on. The chart's schedules are staggered so the jobs do not contend:
Postgres at 02:00, ClickHouse at 02:30 and the object store at 02:45
([`values.yaml`](../../deploy/helm/probectl/values.yaml)).

Three behaviours matter in operation:

- **A failed job fails.** Every chart CronJob and standalone manifest runs its
  script under `bash -euo pipefail`. A failed `pg_dump`, a ClickHouse `BACKUP`
  error or a `tar` error fails the job, and `backup-seal` refuses to seal empty
  input. A failed job is the signal to act on.
- **Nothing prunes.** No script or CronJob deletes old artifacts. Delete them
  from the backup volume by your own policy, and record that policy as described
  in [Backups and tenant erasure](#backups-and-tenant-erasure).
- **The chart does not schedule the control state or the roles file.** Only the
  scripts write the roles file, and `backup-control-state` is always a manual
  run.

When the chart creates the backups volume claim (`backup.persistence.create=true`),
a one-shot job named `<release>-backups-bind-<revision>` mounts it so it binds at
once. Most storage classes bind on first use, and a CronJob is no consumer until
it first fires, so `helm install --wait` would otherwise wait on a pending claim.
Set `backup.persistence.bind=false` for a storage class that binds immediately.

## Telemetry regional DR profile: off-region ClickHouse backups

The shipped telemetry recovery profile is **off-region ClickHouse backups**. It
is not cross-region ClickHouse replication.

| Property | Baseline value |
| --- | --- |
| Scope | The ClickHouse telemetry database (`flow`, `path`, `eBPF`, `OTLP`, `threat`, `change`, `cost`, and the migration ledger) |
| Backup mechanism | `BACKUP DATABASE ... TO File()` via `scripts/backup_clickhouse.sh` or the Helm `backup.clickhouse` CronJob, then `backup-seal` to `.zip.pbk` |
| Off-region copy | Required: copy the `.zip.pbk` and its `.sha256` out of the failed region to encrypted object storage or another vault you control |
| Default RPO | **≤ 24 h**. [Disaster recovery](dr.md#recovery-objectives) defines the recovery point objective (RPO) and holds the figure. The schedule is `backup.clickhouse.schedule` in [`values.yaml`](../../deploy/helm/probectl/values.yaml) (line 661) |
| Restore proof | `make backup-restore-drill` writes tenant-scoped telemetry markers, destroys the local database, restores from the off-box artifact, and checks that `tenant_id`-scoped rows return with the same nonce |

The ClickHouse server's `/backups` path is a staging area, not the recovery
destination. A backup that stays on the primary region's ClickHouse disk shares
that region's fate. [Disaster recovery](dr.md#recovery-objectives) holds the
telemetry recovery objective and how to tighten it, and
[Multi-region](../multi-region.md#telemetry-store-regional-dr-clickhouse)
describes the topology.

**ClickHouse prerequisites.** The server must allow backups to its `/backups`
path and must be able to write that volume as the `clickhouse` user (uid 101).
[`deploy/compose/clickhouse-backups.xml`](../../deploy/compose/clickhouse-backups.xml)
is the allowed-path drop-in for the development stack. In production, mount the
equivalent plus a `/backups` volume. A fresh volume mounts owned by root, so the
Compose scripts run a best-effort `chmod 1777 /backups` as root. In Kubernetes,
set the ClickHouse pod's `securityContext.fsGroup: 101` or pre-set the ownership
of the claim.

## Restoring

**Both restore scripts are destructive: they drop and recreate the database.**
Stop the control plane first. Agents keep measuring while it is down and buffer
their results on disk, then send them when it returns. The buffer is bounded by a
record count and a byte count. A long enough outage sheds the newest results
([Configuration](../configuration.md#probectl-agent)).

`restore_postgres.sh`, `restore_clickhouse.sh` and `restore_objectstore.sh` in
`filesystem` mode verify the artifact's `.sha256` before they open, copy, drop or
restore anything. The `s3` mode of `restore_objectstore.sh` has no sidecar to
check. It syncs the backup prefix, checks for drift, then reads every object back
from both sides and compares its SHA-256 (`restore_objectstore.sh:70-121`). Set
`PROBECTL_OBJECTSTORE_S3_VERIFY=listing` to skip that last step on a store too
large to read twice; the script then says that contents were not compared.
**Checksum sidecars are required restore inputs**:
the artifact and its `.sha256` file travel together.

The steps below continue the running example. You need the same KEK as for the
backup and the artifacts from `/srv/probectl-backups`.

```sh
# 1. Stop probectl-control. Agents buffer; the UI is down from here.

# 2a. Verify both sealed Postgres artifacts. Restore needs the ORIGINAL KEK.
(cd /srv/probectl-backups && sha256sum -c postgres-probectl-<ts>.dump.pbk.sha256)
(cd /srv/probectl-backups && sha256sum -c postgres-probectl-<ts>.dump.pbk.roles.pbk.sha256)

# 2b. Restore Postgres. The script authenticates and binds both sealed files
#     before sending any SQL to the target cluster; no plaintext dump is saved.
./scripts/restore_postgres.sh /srv/probectl-backups/postgres-probectl-<ts>.dump.pbk

# 3. Restore ClickHouse from the sealed zip.
./scripts/restore_clickhouse.sh /srv/probectl-backups/clickhouse-probectl-<ts>.zip.pbk

# 4. Restore the object tree.
PROBECTL_OBJECTSTORE_RESTORE_ACK=replace-objectstore \
  ./scripts/restore_objectstore.sh \
    /srv/probectl-backups/objectstore-<ts>.tar.pbk \
    /var/lib/probectl/objects

# 5. Restore the control state onto the fresh controldata volume BEFORE boot.
(cd /srv/probectl-backups && sha256sum -c controlstate-<ts>.pcs.sha256)
PROBECTL_EVIDENCE_SIGNING_KEY_FILE=/var/lib/probectl/evidence-signing-ed25519.pem \
PROBECTL_TESTSYNC_SIGNING_KEY_FILE=/var/lib/probectl/testsync-signing-ed25519.pem \
PROBECTL_WORM_SIGNING_KEY_FILE=/var/lib/probectl/worm-signing-ed25519.pem \
PROBECTL_AGENT_TLS_CA_FILE=/var/lib/probectl/agent-ca.crt \
PROBECTL_ENVELOPE_KEY_FILE=/var/lib/probectl/envelope.key \
  probectl-control restore-control-state < /srv/probectl-backups/controlstate-<ts>.pcs

# 6. Start probectl-control.
```

The key stays in the environment from the backup step, so the commands above do
not repeat it.

**What each step does.**

- **Step 2.** `restore_postgres.sh` checks both checksums, copies the ciphertext
  into a private temporary directory, authenticates the complete dump and roles
  companion with `backup-open`, and checks that the companion names this exact
  sealed dump. It then applies the roles as bootstrap superuser, sets the login
  role's password from `PGAPPPASSWORD`, force-drops and recreates the database,
  and streams the authenticated dump into `pg_restore`. No decrypted dump is
  written to disk. It prints `restore_postgres: checksum verified`,
  `restore_postgres: applied authenticated roles from <path>` and
  `restore_postgres: restored <db> from <dump>`. See
  [Restoring onto a new cluster](#restoring-onto-a-brand-new-cluster-roles).
- **Step 3.** `restore_clickhouse.sh` checks the checksum, opens the `.zip.pbk` into
  a temporary directory, copies the zip into the server's `/backups`, drops the
  database and runs `RESTORE DATABASE ... FROM File(...)`. That restores schema,
  data and the migration ledger. The artifact basename must use letters,
  digits, dots, underscores or hyphens and end in `.zip` or `.zip.pbk`;
  transfer tools should preserve the generated name. The basename is not
  authenticated by the backup envelope and is rejected before a container
  command if it contains shell or SQL syntax.
  A raw `.zip` is refused before any Docker or database command unless the
  operator sets `PROBECTL_CLICKHOUSE_RESTORE_ACK=accept-unsealed-clickhouse-artifact`.
  This acknowledges that the raw artifact has no authenticated origin; its
  `.sha256` sidecar alone can be replaced with the artifact. Prefer the sealed
  `.zip.pbk` for routine restores.
- **Step 4.** `restore_objectstore.sh` refuses to run without the acknowledgment
  variable. It checks the checksum, opens the archive straight into a staging
  directory beside the target, moves the old target aside as
  `<target>.pre-restore-<time>`, then moves the staging directory into place. If
  the final move fails, it moves the old tree back. It prints
  `restore_objectstore: previous target preserved at <path>`.
- **Step 5.** `restore-control-state` needs only the KEK and no database. It
  writes the evidence-signing key, the test-bundle key, the audit signing key, the
  agent CA bundle and the key-id sidecar to the paths in the variables, and it
  refuses to overwrite an existing key file. It does not write the KEK. Put the
  KEK where the control plane reads it. The command prints the restored
  evidence-signing fingerprint and each path to standard error
  ([`control_state.go`](../../cmd/probectl-control/control_state.go)).
- **Step 6.** On boot the control plane re-runs the Postgres migrations, which are
  idempotent. The restored `probectl_ch_migrations` ledger keeps the ClickHouse
  schema consistent with the data. The control plane reloads the key material from
  step 5 instead of generating new keys.

The key-id sidecar is `<PROBECTL_ENVELOPE_KEY_FILE>.id`. It pins the id that
sealed the at-rest data and is authoritative on every boot, so a restore that
omits `PROBECTL_ENVELOPE_KEY_ID` still opens the restored sealed values. Rotate
the id with `envelope-rewrap`, never by editing the environment. If the original
deployment used a custom id and you supply the KEK through `PROBECTL_ENVELOPE_KEY`,
pass that id to `restore-control-state --key-id`. The shipped default id is `file`
and needs no flag. The audit signing key follows the same rule: if the artifact
carries one and no destination is set, the command stops. Backups made before the
audit key was captured lack it. Recover the original separately before booting
against restored audit data, because a replacement key does not repair the old
signatures. If `PROBECTL_WORM_SIGNING_KEY` is injected, it takes precedence over
the file, so re-inject the same secret on the restored host.

### Check the restore

Before you let traffic back in:

1. `GET /readyz` on the control plane answers ready.
2. A tenant-scoped query returns data from before the incident.
3. `GET /v1/audit/verify` answers `{"ok": true}` for the tenant
   ([Audit log](../audit.md#read-and-verify-the-log)).
4. The evidence-signing fingerprint that `restore-control-state` printed equals the
   fingerprint you recorded before the loss, so earlier evidence still verifies.

### Restoring on Kubernetes

On Kubernetes the chart ships one-shot restore Jobs, so a restore is repeatable
and recorded rather than a manual `kubectl exec`. Both Jobs have
`backoffLimit: 0`: a restore that fails stops instead of retrying over a
half-restored database.

```sh
# Postgres: verifies the .pbk.sha256, decrypts into an ephemeral work volume,
# runs pg_restore --clean --if-exists, then runs the migrations.
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set restore.enabled=true \
  --set restore.backupFile=postgres-probectl-<ts>.dump.pbk

# ClickHouse: opens the sealed .zip.pbk into the server-visible backup path,
# then runs RESTORE DATABASE ... FROM File(...) on the server.
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set restore.clickhouse.enabled=true \
  --set restore.clickhouse.backupFile=clickhouse-probectl-<ts>.zip.pbk \
  --set restore.clickhouse.serverBackupPath=/backups

kubectl logs -f job/probectl-clickhouse-restore

# Turn it off again so a later upgrade does not re-run it.
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set restore.clickhouse.enabled=false
```

Know these differences from the script path
([`restore-job.yaml`](../../deploy/helm/probectl/templates/restore-job.yaml)):

- The Postgres Job restores into the existing database with `pg_restore --clean
  --if-exists`. It does not drop and recreate the database, and it does not apply
  a roles file. The roles must already exist.
- `RESTORE ... FROM File(...)` runs inside the ClickHouse server, so the zip must
  be visible on the server's own backup path. A claim mounted only into the Job
  pod is the wrong filesystem. The Job stops if it cannot read
  `<serverBackupPath>/<backupFile>` and its `.sha256`.
- To rehearse a restore without touching production, create a scratch database and
  set `restore.database` to it, for example `probectl_restore_drill`. The Job
  restores into that database and runs the migrations against it. `restore.host`,
  `restore.port` and `restore.database` are the single target for both steps.
- The Job names above assume a release named `probectl`.

The chart validates backup/restore values before creating a Job. ClickHouse
database names and the Postgres restore database use simple unquoted
identifiers (letters, digits and underscores, starting with a letter or
underscore). Backup filenames are basenames with no slash or `..` traversal;
server-visible and object-store mount paths must be absolute, clean paths.
Hosts accept [DNS](../glossary.md#dns) names or [IP](../glossary.md#ip) literals without URL or shell syntax. Values
reach the backup containers as environment data, not embedded Bash source.
The Postgres migration URL explicitly carries the resolved TLS mode and
brackets a bare IPv6 host while `pg_restore` receives its unbracketed form.

### Restoring onto a brand-new cluster (roles)

A logical `pg_dump` does not carry cluster roles. `backup_postgres.sh` therefore
writes the roles file, and `restore_postgres.sh` applies it as the bootstrap
superuser before it restores any data. It recreates `probectl`, `probectl_app`
and the other roles that cannot log in, with their attributes. It then sets the
login role's password from `PGAPPPASSWORD`. Without that variable the password
defaults to the role name, so set it. Each `CREATE ROLE` tolerates an existing
role, so re-running the restore is safe.

`PGSUPERUSER` defaults to `PGUSER`. probectl's own Compose and chart Postgres are
initialised with `probectl` as the cluster superuser and have no separate
`postgres` role, so the default is right there. Set it to the real bootstrap role
only when your target cluster's superuser differs.

By default the script requires `<dump>.roles.pbk` beside the sealed `.dump.pbk`
and requires both checksum sidecars. The roles artifact is authenticated with
the original backup key and contains the sealed dump's [SHA-256](../glossary.md#sha-256), so swapping in
another valid roles artifact is refused before any database command. Set
`PROBECTL_RESTORE_ROLES_PBK` only if the companion is stored elsewhere. Old
unsealed `.roles.sql` companions are accepted only with the explicit plaintext
restore acknowledgment and a bound plaintext dump; use that path only for
trusted legacy recovery.

### One database user, all the way through

Run every migration as the same database user that created the schema. Migration
0007 grants the application role access to future tables with
`ALTER DEFAULT PRIVILEGES`, and Postgres records that grant for the role that ran
it. A table created later by a different user carries its row-filter
([RLS](../glossary.md#rls)) policies without the grant behind them. Nothing complains
at migration time. The control plane then refuses to start and names the tables.
This happens most easily when you restore into a scratch database under another
login, or after you rotate the migration user
([`posture.go`](../../internal/tenancy/posture.go), lines 571-585).

### How the jobs reach the datastores

The backup and restore jobs carry the whole metadata database and all telemetry
over the pod network, so they connect at least as strictly as the control plane.

- **Postgres:** `backup.postgres.sslmode` and `restore.sslmode`. Left empty, they
  resolve to `verify-full` when `control.trustBundle.existingConfigMap` is set, and
  to `require` otherwise. That bundle is mounted into the job as `PGSSLROOTCERT`.
  With `require` the connection is encrypted but there is no CA to verify against.
  The connection host must match a name in the server certificate.
- **ClickHouse:** `backup.clickhouse.secure` and `restore.clickhouse.secure`, on by
  default, use the native TLS port 9440 with a verified certificate. The chart
  mounts a client configuration file that sets strict verification against the same
  trust bundle. A hardened ClickHouse does not listen on plaintext 9000, so set
  `secure=false` and `port=9000` only for a server that is deliberately plaintext.

## The drill (executed, not aspirational)

```sh
make backup-restore-drill-isolated
```

The drill rehearses the full cycle against the development Compose stack. The
`-isolated` target runs it in a disposable Compose project of its own, so it
cannot wipe the shared development stack
([`run_isolated_drill.sh`](../../scripts/run_isolated_drill.sh)). `make backup-restore-drill`
runs the same script against the shared stack, and wipes its databases.

[`backup_restore_drill.sh`](../../scripts/backup_restore_drill.sh) does this, in
order:

1. Generates a random key and builds `probectl-control` if it is not on `PATH`.
2. Generates a signed three-event WORM audit segment and a tenant object.
3. Seeds nonce-marked rows: 137 in Postgres, 251 for one tenant in ClickHouse and
   17 for a second tenant as a control. A **nonce** is a one-time random marker.
   Only this run's rows carry this run's nonce, so a pass proves today's data
   round-tripped and not leftovers from an earlier run.
4. Creates a role and a table with a row policy that references it, so the restore
   succeeds only if the roles file recreated the role.
5. Backs up all three stores, checks the checksums, and fails if a plaintext
   artifact was left behind.
6. **Wipes** both databases, drops the application role and moves the object tree
   aside.
7. Restores from the sealed artifacts with the same commands as the steps above.
8. Checks every marker and nonce, the second tenant's row count, the restored
   role, and that the WORM segment, its signature, its public key and the tenant
   object are byte-for-byte identical.

It prints each step as `== drill: <step> ==`. The closing lines include (the list
is partial) `roles-companion drill: PASS` (`backup_restore_drill.sh:217`),
`clickhouse regional-loss drill: PASS`, `object-store/WORM drill: PASS`, a
`BACKUP_RESTORE_RESULT` line and a final `backup-restore drill: PASS (backup <n>s,
restore <n>s ...)` (lines 240-243). A divergence exits non-zero. The CI
`backup-drill` job runs it ([Disaster recovery](dr.md#what-the-ci-drills-prove-and-what-they-do-not)
lists when and what it proves). If you set `PROBECTL_DRILL_RESULT_FILE`, the
script appends the row to that comma-separated values (CSV) file, and CI publishes the same shape as a
`backup-restore-results` artifact.

**What it does not prove.** The "off-box" artifacts are host-side copies on the
same machine as the stores. [Disaster recovery](dr.md#what-the-ci-drills-prove-and-what-they-do-not)
owns the full list of limits. This page adds that the drill does not run
`backup-control-state` or `restore-control-state` and does not exercise the chart's
restore Jobs.

### Production-shaped drill

The CI drill is intentionally tiny. To produce evidence at the size of your
environment, run it on a loaded stack with the large target:

```sh
PROBECTL_DRILL_MIN_ARTIFACT_BYTES=<minimum bytes for the loaded dataset> \
PROBECTL_DRILL_RTO_BUDGET_SECONDS=<restore budget seconds> \
PROBECTL_DRILL_RPO_SECONDS=<numeric backup-cadence RPO seconds> \
PROBECTL_DRILL_RESULT_FILE=backup-restore-results.csv \
  make backup-restore-drill-large
```

`backup-restore-drill-large` stops at once unless both
`PROBECTL_DRILL_MIN_ARTIFACT_BYTES` and `PROBECTL_DRILL_RTO_BUDGET_SECONDS` are set
(Makefile `backup-restore-drill-large`). It runs the same loop. It fails when the
summed Postgres, ClickHouse and object-store artifacts are smaller than the
minimum, or when the restore takes longer than the budget. A marker-sized
database therefore cannot pass as production-shaped evidence.
`PROBECTL_DRILL_RPO_SECONDS` only records the cadence in the row: the script
defaults it to `86400`, which matches the shipped nightly schedule. Keep the
emitted `BACKUP_RESTORE_RESULT` row with your release evidence.

## How long a restore takes

The restore time you can rely on is the one you measure. The table records the
drill rows kept in the repository
([`backup-restore-results.csv`](backup-restore-results.csv)).

| Date (UTC) | Profile | Data | Backup | Restore | Notes |
| --- | --- | --- | --- | --- | --- |
| 2026-07-14 | `ci-marker`, development Compose | 137 Postgres rows, 251 tenant ClickHouse rows, a three-event signed WORM chain and a tenant object; 249,638 B of artifacts | 1 s | 2 s | The object `.tar.pbk` is 20,590 B. |
| 2026-07-01 | `small`, development Compose | 137 Postgres rows, 251 ClickHouse rows; 345,746 B | 1 s | 2 s | ClickHouse zip 7,379 B. |
| 2026-07-01 | `medium`, development Compose | 5,000 Postgres rows, 50,000 ClickHouse rows; 470,028 B | 1 s | 2 s | ClickHouse zip 118,806 B. |
| 2026-07-01 | `large`, development Compose | 20,000 Postgres rows, 250,000 ClickHouse rows; 1,004,783 B | 0 s | 1 s | ClickHouse zip 611,640 B. [Archived log](drill-logs/backup-restore-large-20260701.log). |
| 2026-11-20 | `local-three-store-10gb`, isolated arm64 Docker Desktop on an Apple M1 Max | CSV row: 137 Postgres rows, 251 ClickHouse rows, 3 WORM events, 11,816,997,111 B. Log header: two tenant populations of 458,752 bulk rows each in Postgres and in ClickHouse. Log: 56 tenant object digests matched | 328 s | 123 s | Every ordered row digest and object digest matched after restore. [Archived log](drill-logs/backup-restore-large-20261120.log). |

All rows use an RPO field of `86400` s, which records the configured nightly
cadence, not a measured loss. The 2026-11-20 run was local, in disposable Compose
volumes, from commit `d33b0459c64d`. It is not a production capacity, regional
failover or served-API measurement. The restore time grows with the artifact
size: the 11.8 GB run took 123 s where the megabyte-sized runs took seconds. The
repository states no formula for larger sizes, so run the large target on your own
data.

## Point-in-time recovery with WAL archiving

The nightly dump gives one restore point a day. To recover to any moment, enable
Postgres write-ahead log (WAL) archiving. The WAL is Postgres's journal of every
change, so a base backup plus the archived journal lets you replay to a chosen
time, such as the instant before a bad migration.

**This recipe is not exercised by the repository.** The only check is a unit test
that the commands use the real `backup-seal` and `backup-open` syntax
([`backup_cli_contract_test.go`](../../cmd/probectl-control/backup_cli_contract_test.go)).
No drill and no chart value configures or checks WAL archiving, so test it on your
own cluster before you rely on it.

Set these Postgres server settings and restart:

```text
wal_level = replica
archive_mode = on
# Archive each completed WAL segment to durable, off-host, encrypted storage.
# backup-seal reads the segment on stdin; feed it with shell redirection.
# The key comes from PROBECTL_ENVELOPE_KEY or --key-file.
archive_command = 'probectl-control backup-seal < %p | aws s3 cp - s3://YOUR-BUCKET/wal/%f'
archive_timeout = 60   # force a segment at least every 60 s, which bounds the RPO
```

The archive holds tenant data. It must be encrypted and must not share a volume
with the data directory. Take a sealed base backup on a schedule:

```sh
pg_basebackup -D - -Ft -z -Xnone | probectl-control backup-seal \
  | aws s3 cp - s3://YOUR-BUCKET/base/$(date -u +%Y%m%dT%H%M%SZ).tar.gz.sealed
```

To restore to a point in time:

1. Provision a fresh Postgres data directory.
2. Open the most recent base backup taken before your target time with
   `backup-open` and unpack it into the data directory.
3. Create `recovery.signal` and set the recovery target:

   ```text
   restore_command = 'aws s3 cp s3://YOUR-BUCKET/wal/%f - | probectl-control backup-open > %p'
   recovery_target_time = '2026-06-12 09:14:00+00'
   recovery_target_action = 'promote'
   ```

4. Start Postgres. It replays the archive up to the target and promotes.
5. Run `probectl-control migrate`, which is idempotent, check `/readyz`, then run
   the checks in [Check the restore](#check-the-restore).

ClickHouse has no equivalent recipe here. Its native incremental
`BACKUP ... SETTINGS base_backup = ...` into the same off-host store is the
route named in [the telemetry profile](#telemetry-regional-dr-profile-off-region-clickhouse-backups).

## Backups and tenant erasure

Erasing a tenant deletes its live data. It does not rewrite old backups, because
probectl cannot reach into your backup destinations. Instead the erase attestation
records a deadline by which every backup that contains the tenant has aged out.
Set `PROBECTL_BACKUP_RETENTION_DAYS` to your backup lifetime in days. The
attestation then records `backup_erasure_deadline` as the erase finish time plus
that many days ([`tenantlife.go`](../../internal/tenantlife/tenantlife.go),
lines 468-475). `PROBECTL_BACKUP_RETENTION_NOTE` records your own policy
statement. Both keys are in [Configuration](../configuration.md), and
[Data retention](../data-retention.md#copies-outside-the-live-stores) explains the
rule. The [offboarding runbook](../runbooks/tenant-offboarding.md#3-erase-irreversible-verifiable)
covers the erase itself.

The `test-go` CI job runs a step named "Backup-encryption + erasure-covers-backups
gate" ([`ci.yml`](../../.github/workflows/ci.yml), lines 378-379). It runs the unit
tests in `internal/backup` and `internal/tenantlife` that match
`Backup|Restore|Erasure|Retention|Coverage|SealOpen|Tamper`. It is a unit test of
the seal format and the attestation fields. It does not take or restore a backup.

## When something fails

| You see | Cause and fix |
| --- | --- |
| `backup_postgres: refusing to write plaintext tenant backup` | No key is set. Set `PROBECTL_ENVELOPE_KEY` or `PROBECTL_BACKUP_KEY_FILE`. |
| `backup_postgres: <bin> not found; set PROBECTL_CONTROL_BIN` | `probectl-control` is not on `PATH` on the host. |
| `backup_clickhouse: refusing to write an off-box raw ClickHouse .zip` | No key and no `PROBECTL_CLICKHOUSE_BACKUP_ACK`. Provide a key. |
| `restore_clickhouse: refusing unauthenticated raw ClickHouse .zip` | The restore input is unsealed. Use the sealed `.zip.pbk` or explicitly review provenance and set `PROBECTL_CLICKHOUSE_RESTORE_ACK=accept-unsealed-clickhouse-artifact`. |
| `backup-seal: refusing to seal empty input` | The producer (`pg_dump`, ClickHouse `BACKUP` or `tar`) wrote nothing. The job fails instead of publishing an empty artifact. |
| `backup key file "<path>" did not exist` | A key file that does not exist is never created for a backup. Supply the original key. |
| `restore_postgres: missing checksum sidecar` (and the same for the other restore scripts) | A `.sha256` file is missing beside the sealed dump or roles companion. Transfer both files with their sidecars. |
| `restore_objectstore: set PROBECTL_OBJECTSTORE_RESTORE_ACK=replace-objectstore` | The replacement acknowledgment is missing. |
| `backup: legacy "PBK1" container ... no longer accepted` | An old container. See [Container integrity](#container-integrity). |
| `... already exists — restore populates a fresh host, it does not overwrite a live key` | `restore-control-state` found a key file at the destination. Restore onto a fresh volume. |
| `CH_SECURE must be true or false` | `CH_SECURE` has another value. |
| Control plane refuses to start after a restore and names tables | The migrations ran under a different database user. See [One database user](#one-database-user-all-the-way-through). |
