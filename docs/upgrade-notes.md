# Upgrade notes by release

## Release upgrade notes

Most releases upgrade by the rules above and nothing else. A release that needs
an operator step before its pods can start is listed here, newest first.

### Historical audit records during upgrade

The verifier preserves hashes written by v0.6.5 rather than rewriting audit
history. Records without durable canonical bytes can verify using the exact
historical format, provided their headers contain neither newlines nor
backslashes. Ambiguous historical headers fail closed and require operator
investigation; the upgrade does not silently reinterpret them. Current records
always use the timestamp-bound, escaped-header format, including in mixed
old/new chains. Removing a current record's canonical-data marker does not
make a changed timestamp valid.

Historical timestamps were **not hash-bound** by v0.6.5. Compatibility does not
retroactively attest them. Payload, stream identity, sequence and chain links
still verify against the original hashes, with the existing signed head/WORM
anchors checked independently. Preserve the original database and signed
artifacts when rehearsing an upgrade.

### 0.6.6: the ClickHouse reader credential (DPR-285)

**Who this affects:** any install where a ClickHouse lane has
`PROBECTL_*STORE_TENANT_SCOPING=true` — the default under
`PROBECTL_DEPLOYMENT_PROFILE=multi-tenant` or `regulated`, and therefore under
the Helm `values-multitenant.yaml` and `values-strict.yaml` profiles. A `single`
profile install without tenant scoping is unaffected.

**What changed:** before 0.6.6 every ClickHouse read authenticated as the
control login, which no row policy filtered, so only the application's
`WHERE tenant_id = …` kept tenants apart. From 0.6.6 every tenant-scoped read
runs as the SELECT-only reader login the row policy binds, so the database
itself refuses another tenant's rows. Think of it as the difference between a
librarian promising to fetch only your books and a reading room whose door
only opens onto your shelf.

**What happens if you skip it:** the 0.6.6 control plane fails config
validation at start and never becomes ready; it does not fall back to reading
as the control login. Under the Helm chart's default rolling
update the 0.6.5 pods keep serving until the credential is supplied.

**Before upgrading:**

1. Create the reader in ClickHouse and grant it `SELECT` on the control login's
   default database only:
   `CREATE USER probectl_reader IDENTIFIED WITH sha256_password BY '…'`, then
   `GRANT SELECT ON <database>.* TO probectl_reader`.
2. Stage its owner-only (`0600`) credential file,
   `{"username":"probectl_reader","password":"…"}` — in Helm, add it to the
   `control.credentialFiles` Secret.
3. Set `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` to that file's path. Its
   username must equal every scoped lane's `PROBECTL_*STORE_READER_USER`.

At boot the control plane refuses to start unless that login is not the
control login, resolves the same default database, is denied `INSERT` and
`CREATE`, holds no grant beyond `SELECT` on that database and on individual
tables (no `SELECT ON *.*`, no role, no grant option; DPR-328), and sees no row
outside the tenant it is scoped to. The Helm commands
are in [`deploy/helm/README.md`](../deploy/helm/README.md) ("Upgrading a
tenant-scoped install"); the key is documented in
[`configuration.md`](configuration.md). The durable Compose profile
(`deploy/compose/probectl.prod.yml`, new in 0.6.6) provisions the reader from
`CLICKHOUSE_READER_PASSWORD` in `.env`, so a fresh Compose install needs no
extra step.

### 0.6.6: per-tenant ClickHouse databases are read as the reader too (DPR-323)

**Who this affects:** an install with the `siloed_isolation` license, tenant
scoping on (as above) and at least one siloed or hybrid tenant, or that will
provision one. A pooled-only install is unaffected.

**What changed:** a siloed or hybrid tenant's own ClickHouse database used to
be read as the control login, so the database name the router chose was the
only boundary. From 0.6.6 those reads run as the reader login with the
tenant's setting, and every per-tenant table carries the same row policy as the
pooled tables, so a read the router sends to the wrong tenant's database finds
nothing. Back to the reading room: each shelf now checks your card too, not
just the room's door.

**What happens if you skip it:**

- If the control login cannot grant the reader its per-tenant tables, startup
  refuses at the silo reader-scope catch-up (the error names
  `SELECT ON *.* WITH GRANT OPTION`), and new siloed/hybrid provisioning is
  refused the same way. It never falls back to reading as the control login.
- If a siloed or hybrid tenant lives on a residency plane off the pooled
  ClickHouse origin and `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` has no
  entry for that plane, startup refuses at the reader-scope catch-up, naming
  the entry, and provisioning onto that plane is refused the same way. A plane
  that hosts no siloed or hybrid tenant needs nothing new.

Under the Helm chart's default rolling update the 0.6.5 pods keep serving
until the steps below are done.

**Before upgrading:**

1. On every ClickHouse server that hosts per-tenant databases (the default
   server and each residency plane), let the control login grant `SELECT`:
   `GRANT SELECT ON *.* TO <control login> WITH GRANT OPTION`. The durable
   Compose profile's `clickhouse-init` does this on the next `up`.
2. On each residency plane, create the same reader user as on the default
   server (same name; `SQL_probectl_tenant` defaulting to `''`, as in
   `deploy/compose/prod/clickhouse/users.xml`). It needs no grant of its own:
   the control plane grants it each per-tenant table. The reader must be a
   SQL-created user (`CREATE USER`), not one defined in `users.xml`, whose
   read-only storage refuses grants.
3. For each plane that hosts a siloed or hybrid tenant, stage that plane
   reader's owner-only credential file and list it in
   `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` (`eu=/etc/probectl/credentials/ch-eu-reader.json`).
   A plane on the pooled ClickHouse origin, or one with no such tenant, needs
   no entry.

At boot, before the silo router is published, the control plane installs the
reader scope on every existing siloed and hybrid tenant's database and proves
it per plane: the reader authenticates as the configured reader user, is not
the control login, is denied `INSERT` and `CREATE`, and sees no row of a
per-tenant table under another tenant's setting. A scope that fails the proof
is withdrawn and startup is refused. The key is documented in
[`configuration.md`](configuration.md); the mechanism in
[`security/tenant-isolation.md`](security/tenant-isolation.md).

### 0.7.0: per-tenant quarantine by default (D-62, D-66)

**Who this affects:** an install with the `siloed_isolation` license and at
least one siloed or hybrid tenant. On upgrade, an unprovable tenant is
quarantined by default; set `PROBECTL_SILO_FAILURE_MODE=stop` to retain the
earlier all-tenant startup refusal.

**What changed:** the startup preconditions of the notes above (residency
plane configured, reader credential, reader-scope proof, Postgres silo
catch-up) previously refused startup for every tenant when one tenant failed
them. The v0.7.0 default `PROBECTL_SILO_FAILURE_MODE=quarantine` quarantines
only the affected tenant: its reads and writes are refused with HTTP 503
`tenant_quarantined`, every other tenant starts and runs, the quarantine is
audited, alerted (`ProbectlTenantQuarantined`) and listed in the provider
console, and the tenant is released by itself once the check passes. Migration
`0130_tenant_quarantine` adds the provider-domain table behind that list
(expand-only; release N-1 never reads it).

**Before upgrading:**

1. Enable `metrics.prometheusRule` (or add the `ProbectlTenantQuarantined`
   rule to your own Prometheus): in quarantine mode a broken plane no longer
   stops the rollout, so the alert is how you learn of it.
2. Keep Kafka's `offsets.retention.minutes` (7 days by default) well above how
   long a quarantine may last: a quarantined tenant's lanes wait unconsumed,
   and their committed offsets expire after that window.
3. A configuration cause (a plane removed from `PROBECTL_DATAPLANES`, a missing
   `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` entry) clears when the fixed
   configuration is rolled out; a runtime cause (an unreachable plane, a
   missing `GRANT`, a schema catch-up precondition) clears without a restart
   within one `PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL` of the fix.
