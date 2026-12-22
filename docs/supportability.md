# Supportability

> - **Kind:** Operations
> - **What it is:** The tools that let you see what is wrong with a probectl deployment and hand a support engineer a file that carries no secrets: the support bundle (a `.tar.gz` of JSON files), the deep health report, and the process metrics probectl publishes about itself.
> - **Why it exists:** When a deployment misbehaves, someone who cannot log in to your hosts has to triage it from what you send. A file that might hold a password or another customer's data cannot be sent. This page shows what each file holds, which rule keeps secrets out, and which test proves the rule.
> - **Use it when:** A check is red, you open a support ticket, you review what a bundle exposes before you share it, or you wire probectl's own metrics and [alerts](glossary.md#alert) into your monitoring.
> - **Read before:** [Configuration](configuration.md), for the keys this page names, and [Tenant isolation](isolation.md), for how a [tenant](glossary.md#tenant) is kept apart from the others.
> - **Read after:** [Incident response plan](security/incident-response.md#preserve-evidence-before-you-remediate), when a finding points at the audit volume and you must keep evidence, and [probectl self-alerts](runbooks/probectl-self-alerts.md), for the response to each shipped alert.

## What this layer gives you

Three things, all in the core build, so every deployment has them:

- A **support bundle**: one `.tar.gz` of ten JSON files that describes the deployment's version, redacted configuration, health, process metrics and the shape of one tenant's data.
- **Deep health checks**: a status for each component, and one aggregate that equals the worst of them.
- **Self-metrics**: the [control plane](glossary.md#control-plane) and each agent publish metrics about their own process.

The support organization and any service-level agreement are a contract entitlement, not code: see `ha_support` in [Editions](editions.md). This page does not cover them. In an [MSP](glossary.md#msp) (managed service provider) deployment, first-line support for end customers is the MSP's job.

The rule that matters most: **a bundle never carries a secret, a credential, or another tenant's data**. The code cites two rules from [the guardrails](guardrails.md): [G7-6, secrets](guardrails.md#g7-6--secrets) ([`health.go`](../internal/support/health.go) line 13), and G7-1, tenant isolation ([`diagnostics.go`](../internal/control/diagnostics.go) line 298). The sections below show how the code keeps each rule and which test fails if it breaks.

## How it works

Both bundles come from one function, `support.Generate` ([`bundle.go`](../internal/support/bundle.go)). It takes a `Sources` struct whose fields are already safe, serializes each one to indented JSON, scrubs the bytes, and writes the file into a tar archive inside a gzip stream. The `manifest.json` file goes last so it can list every other file.

Two callers fill `Sources`:

| Caller | Route | Who runs it |
| --- | --- | --- |
| The control plane, `handleDiagnosticsBundle` ([`diagnostics.go`](../internal/control/diagnostics.go) line 291) | `GET /v1/diagnostics/bundle` | A tenant user whose role holds `diagnostics.read`. |
| The `support-bundle` subcommand ([`support.go`](../cmd/probectl-control/support.go)) | none: it reads its environment and writes a file | An operator on the control-plane host. |

Both use the same ten files. They differ in what fills them, as the next table shows.

## Support bundle

The ten files, in the order `Generate` writes them ([`bundle.go`](../internal/support/bundle.go) lines 197-226):

| File | What it holds | Live bundle (`/v1/diagnostics/bundle`) | Offline bundle (`support-bundle`) |
| --- | --- | --- | --- |
| `version.json` | version, commit, build date, Go version, OS, architecture | same | same |
| `config-redacted.json` | operational configuration from an allowlist | the tenant view: 11 deployment-wide keys removed, `region` among them | the full view, including the redacted database URL |
| `health.json` | every deep-health check and the aggregate | every check this replica runs | the `database` check only |
| `self-metrics.json` | `goroutines`, `mem_alloc_bytes`, `mem_sys_bytes`, `num_gc` (garbage collections), `uptime_seconds`, `max_procs` | the running server's values | values for the short-lived command, so uptime is near zero |
| `topology-summary.json` | counts for the calling tenant: `tenants`, `agents`, `isolation_models`; deployment `region` is provider-only | counted from the database; tenant bundle omits `region` | `partial: true` with `offline_topology_unavailable`; zero counts are placeholders because the command does not query tenants |
| `device-collection.json` | readiness receipts for device collection ([LLDP](glossary.md#lldp-and-cdp), the Link Layer Discovery Protocol, and CDP, the Cisco Discovery Protocol), with `agent-NNNN` and `target-NNNN` references | the calling tenant's receipts, at most 500 (`MaxCollectionOutcomeRead`, [`collection_outcomes.go`](../internal/device/collection_outcomes.go) line 43); `truncated` is set past that | an empty list |
| `flow-ingest-quality.json` | flow-ingest counters and states, with `agent-NNNN` and `exporter-NNNN` references | the calling tenant's receipts, at most 500 (`MaxQualityReceiptRead`, [`quality.go`](../internal/flow/quality.go) line 62); `truncated` is set past that | an empty list |
| `l7-capture.json` | the tenant's [L7](glossary.md#l4-and-l7) capture redaction floor, strip counters for that tenant, and each [eBPF](glossary.md#ebpf) agent's capture state under `agent-NNNN` references | the calling tenant's posture, for at most 200 agents (`maxSupportL7Agents`, `diagnostics.go` line 347); `truncated` is set past that, and `error` holds `tenant-scoped L7 redaction floor read unavailable` or `tenant-scoped agent L7 capture posture read unavailable` (lines 378, 388) | the floor and an empty agent list |
| `runtime.json` | Go version, OS, architecture, goroutines, allocated memory, GC count, uptime | the running server | the short-lived command |
| `manifest.json` | `format_version` (1), `generated_at`, `probectl_version`, the file list, and notes | same | same, plus a note that the bundle came from the offline command |

Each diagnostic file is limited to 4 MiB (`maxFileBytes`, [`bundle.go`](../internal/support/bundle.go)). If a scrubbed file exceeds that limit, its archive entry becomes a valid JSON omission record with `truncated: true`, and `manifest.json` names the omitted file in its notes. The omitted diagnostics are not partially exported.

`TestBundleCompleteness` ([`completeness_test.go`](../internal/support/completeness_test.go) line 26) pins the file set. It fails when a file is dropped, when the manifest lists a file the archive lacks or omits one it holds, when a file is not valid JSON, or when the manifest loses its `SECRET-STRIPPED` note.

### How it stays secret-free (defense in depth)

Three layers work independently, so one mistake in one layer does not leak a secret.

**1. An allowlist builds the configuration file.** An allowlist names what may enter. A blocklist names what may not, and it fails the first time someone adds a secret field and forgets to list it. `Config.Redacted()` ([`config.go`](../internal/config/config.go) line 2431) returns a map literal of known-safe settings, so a field added to `Config` later stays out until someone lists it. Three rules shape the values:

- A database URL keeps its host, database and `sslmode`. The password in the URL, and the values of the `password` and `sslpassword` query keys, become `xxxxx` (`redactURL`, line 2580). A URL that cannot be parsed becomes `invalid-database-url`.
- The envelope key appears only as `envelope_key_configured` (true or false) and `envelope_key_source` (`env`, `file` or `none`). Neither the key nor the key file's path is written.
- Where the setting is a path or an address that could identify infrastructure, the file carries a boolean, such as `flow_enrich_geoip_db`.

The tenant view, `RedactedForTenant()` (line 2549), also removes the 11 keys that describe the whole deployment rather than the caller: `http_addr`, `database_url`, `database_read_url`, `database_max_conns`, `database_min_conns`, `oidc_issuer`, `backup_retention_note`, `region`, `regions`, `residency` and `replication_mode` (`deploymentInfraRedactedKeys`, line 2527). In an MSP deployment these would show every customer the provider's database host and identity provider.

The tenant bundle omits deployment region from both `config-redacted.json` and `topology-summary.json`. `topologySummary` includes it only when the provider privilege domain requests the deployment view ([`diagnostics.go`](../internal/control/diagnostics.go)).

Proof: `TestRedactedEmitsNoSecretMaterial` ([`logvalue_exhaustive_test.go`](../internal/config/logvalue_exhaustive_test.go) line 95) sets a sentinel value on 21 named secret fields of `Config` and fails if any sentinel appears in the JSON of `Redacted()`. `TestRedactedDatabaseURLsRedactQueryCredentials` (`config_test.go` line 1316) covers the URL form of a database DSN (data source name), and `TestKeywordDatabaseDSNRedactionFailsClosed` (line 215) proves a keyword-form password does not reach `Redacted()`. `TestRedactedEnvelopeKeySourceReflectsResolvedKeyring` (line 1345) proves neither the key nor its path is written. `TestSupportBundleScopesDeploymentInfraToProviderPlane` ([`diagnostics_test.go`](../internal/control/diagnostics_test.go)) checks six of the 11 keys (`database_url`, `database_read_url`, `http_addr`, `oidc_issuer`, `backup_retention_note`, `region`) and their values in `config-redacted.json`, plus the deployment region in `topology-summary.json`. It does not cover the other five keys or every other file.

The allowlist is the rule; the 21-field test is a sample of it, not a list of everything the rule covers. It cannot prove that a safe-looking value holds nothing sensitive: `backup_retention_note` is free text an operator typed, which is why the tenant view removes it.

**2. The data files are scoped to one tenant and anonymized.** `topology-summary.json` is built inside the calling tenant's database scope (`tenancy.InTenant`) and filters by `tenant_id` ([`diagnostics.go`](../internal/control/diagnostics.go) lines 481-535). It holds counts only. When a query fails, the file records one of three fixed codes, `tenant_topology`, `agents_count` or `tenant_scope`, and never the database's error text. The device, flow and L7 files replace agent, target and exporter identities with ordinal references (`agent-0001`, `target-0001`, `exporter-0001`) that exist only inside that bundle. They carry no tenant ID, address, hostname, raw datagram, [SNMP](glossary.md#snmp) value, credential or captured call content. [Tenant isolation](isolation.md) explains the database mechanism.

Proof: `TestSupportBundleTopologyTwoTenantIsolation` (`diagnostics_test.go` line 486; it uses a fixture querier, so it proves the summary logic, not the database filter, which is in `diagnostics.go` lines 481-535), `TestDiagnosticsBundleRedactsDependencyErrors` (line 543), `TestSupportBundleAnonymizesDeviceCollectionReceipts` (line 316) and `TestSupportBundleAnonymizesFlowQualityReceipts` (line 355).

**3. A final scrub removes listed secret values.** Both live and offline bundles now use `Config.SupportBundleSecretValues` ([`config.go`](../internal/config/config.go)) as their shared in-memory inventory. It includes database credentials from serve, reader, migration and key-store URLs; envelope, [WORM](glossary.md#worm), evidence and test-sync keys; session and [OTLP](glossary.md#otlp) freshness [HMAC](glossary.md#hmac) keys in hex; bus, metrics scrape, SMTP, [OIDC](glossary.md#sso), [CMDB](glossary.md#cmdb), AI, provider, [SIEM](glossary.md#siem) and object-store credentials; and tokens or secrets from per-tenant OTLP export, syslog sources, change webhooks and on-call connectors. Tenant export endpoints and connector webhook URLs are also scrub targets because their paths can carry credentials. `scrubber` ([`bundle.go`](../internal/support/bundle.go)) matches each value as JSON-encoded text, so quotes and escaped control bytes are covered. It runs on every file, including `manifest.json`, and skips values shorter than 6 bytes to avoid overmatching ordinary words.

A database setting in keyword form (`host=... password=...`) does not parse as a URL, so `DatabaseCredentialValues` skips its password. The config allowlist still keeps it out: `redactURL` writes `invalid-database-url` for that setting. The scrub cannot cover that password, values absent from its inventory, or values shorter than 6 bytes. Source allowlisting and tenant scoping remain the primary protection.

Proof: `TestBundleHasNoSecrets` and `TestScrubberCoversJSONEscapedSecret` ([`support_test.go`](../internal/support/support_test.go)) check assembled bundle bytes and escaped secret text. `TestSupportBundleRedactsDatabaseQueryCredentials` ([`diagnostics_test.go`](../internal/control/diagnostics_test.go)) and `TestOfflineSupportRedactsDatabaseQueryCredentials` ([`support_test.go`](../cmd/probectl-control/support_test.go)) check both callers' lists and the offline assembled archive.

### Getting a bundle

| Method | Needs | What you get |
| --- | --- | --- |
| `GET /v1/diagnostics/bundle` | the `diagnostics.read` permission | the live bundle as a download named `probectl-support-bundle.tar.gz`. The Admin page, Support & diagnostics, has a download link ([`LifecycleCards.tsx`](../web/src/routes/admin/LifecycleCards.tsx) line 443). |
| `probectl diagnostics bundle` | the same permission, through `PROBECTL_API_URL` and `PROBECTL_API_TOKEN` | the same bytes written to standard output, so redirect them to a file |
| `GET /v1/diagnostics` and `probectl diagnostics status` | the same permission | the deep-health report as JSON, plus `self_metrics` and `build` |
| `probectl-control support-bundle [-o file]` | shell access to the control-plane host and its environment | the offline bundle, with no running server |

The CLI prints a download exactly as the server sent it ([`generic.go`](../internal/cli/generic.go) line 593), so `probectl diagnostics bundle` without a redirect writes compressed bytes to your terminal.

The offline `probectl-control support-bundle -o file` creates a private `0600` file and refuses an existing path or symlink. Choose a new filename for each capture; the archive still contains operational details after secret redaction.

**Who holds `diagnostics.read`.** The permission is registered by migration [`0034_diagnostics.sql`](../migrations/0034_diagnostics.sql). The system `admin` role holds every permission ([`0094`](../migrations/0094_system_roles_every_tenant.sql)). Migration [`0103`](../migrations/0103_system_role_operator_key_exclusions.sql) removed it from the `viewer` and `editor` roles, and `EnsureSystemRoles` ([`rbac.go`](../internal/store/rbac.go) lines 503-504) keeps it out of new tenants. The routes are declared with this permission in [`v1.go`](../internal/control/v1.go) lines 203-204.

The report and the bundle routes are in the generated Go client ([`pkg/sdk/sdk.gen.go`](../pkg/sdk/sdk.gen.go), `GetV1Diagnostics`) and the generated TypeScript client ([`web/src/api/sdk.gen.ts`](../web/src/api/sdk.gen.ts)).

A provider-plane bundle, with the deployment-wide configuration view, is not available today: `supportSources(..., true)` has no caller outside tests ([`diagnostics.go`](../internal/control/diagnostics.go) lines 304-306, 327), so the only bundles are the tenant bundle and the offline one.

Each call is audited: the report is a sensitive read and the bundle an export ([`audit_policy.go`](../internal/control/audit_policy.go) lines 498-499). [Audit log](audit.md) shows how to read those entries.

#### Worked example: a degraded deployment

An operator at `probectl.example.com` sees a red status on the Admin page. They gather evidence in three steps.

```sh
export PROBECTL_API_URL=https://probectl.example.com
printf 'Paste an API token whose role has diagnostics.read, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN; printf '\n'; export PROBECTL_API_TOKEN

probectl diagnostics status                              # the deep-health report
probectl diagnostics bundle > support-bundle.tar.gz      # the live bundle
```

`status` prints the JSON of [`diagnosticsResponse`](../internal/control/diagnostics.go): the aggregate `status`, the `checks`, `checked_at`, `self_metrics` and `build`. This page shows no output for these two commands because they need a running server and the repository has no recorded response for them.

The control plane itself cannot start, so the operator also runs the offline command on its host. The block below was recorded from a build of this tree on 2026-12-06, with the development authentication mode and a database URL that refuses connections (`127.0.0.1:1`), to show what a down database looks like:

```text
$ probectl-control support-bundle -o support-bundle.tar.gz
support bundle written to support-bundle.tar.gz (10 files)
$ tar -tzf support-bundle.tar.gz
version.json
config-redacted.json
health.json
self-metrics.json
topology-summary.json
device-collection.json
flow-ingest-quality.json
l7-capture.json
runtime.json
manifest.json
```

`health.json` says what failed, and nothing more:

```json
{
  "status": "down",
  "checks": [
    {
      "name": "database",
      "status": "down",
      "detail": "health check failed",
      "finding": {
        "id": "readiness.database",
        "component": "database",
        "scope": "deployment",
        "severity": "critical",
        "observed_at": "2026-12-06T00:42:00.752175Z",
        "summary": "database is down",
        "evidence": "The local database health check reported down.",
        "next_action": {
          "label": "Review diagnostics",
          "href": "/admin#support-bundle",
          "kind": "navigate"
        }
      }
    }
  ],
  "checked_at": "2026-12-06T00:42:00.752175Z"
}
```

`config-redacted.json` shows the redaction. The database URL carried a password, and the bundle carries `xxxxx`:

```text
  "database_url": "postgres://probectl:xxxxx@127.0.0.1:1/probectl?sslmode=disable",
  "envelope_key_configured": false,
  "envelope_key_source": "none",
```

Searching the whole archive for the password finds nothing: `tar -xzOf support-bundle.tar.gz | grep -c <the password>` printed `0`.

What you should see: ten files, a manifest whose notes include `SECRET-STRIPPED`, and no value you recognize as a secret. When you share the file, say whether it is the live or the offline bundle. The offline `topology-summary.json` has `partial: true` and `errors: ["offline_topology_unavailable"]`; its zero counts do not mean the tenant has none.

## Deep health checks

`GET /v1/diagnostics` returns each component's status, `ok`, `degraded` or `down`, and an aggregate `status` that equals the worst component, so one field tells you whether the deployment is healthy. `RunChecks` ([`health.go`](../internal/support/health.go) line 109) runs the checks, sorts them by name, and ranks `down` above `degraded` above `ok`. A check that returns an unknown status becomes `down`.

Liveness (`/healthz`) and readiness (`/readyz`) are separate: they answer a blunt up or down for a load balancer. The deep report is for a person deciding what to fix first, so it probes backends that `/readyz` does not. Draining a replica over a blip in shared infrastructure would remove capacity without routing around the fault.

The checks are registered in [`diagnostics.go`](../internal/control/diagnostics.go) (`deepHealth`, line 31) and [`subsystemhealth.go`](../internal/control/subsystemhealth.go). Some exist only when the thing they watch is configured:

| Check | Present when | Not `ok` when |
| --- | --- | --- |
| `database` | always | the writer ping fails or takes over 3 seconds: `down`. With no pool configured: `down`, "not configured". |
| `alert_evaluator` | always | stored alert rules are not being evaluated: `degraded` |
| `agent_ca` | the control plane has an agent enrollment service | the issuing intermediate has used 75% of its lifetime, or has expired: `degraded`. The finding names `probectl-control agent-ca renew -root-key <file>`. |
| `audit_worm` | `PROBECTL_AUDIT_WORM_DIR` is set (the exporter exists) | see [the audit_worm check](#the-audit_worm-check) |
| `volatile_stores` | a configuration is loaded | any [telemetry plane](glossary.md#telemetry-plane) runs in memory: `degraded`, unless `PROBECTL_ALLOW_VOLATILE` acknowledges it |
| `bus` | a configuration is loaded | memory mode: `degraded`; [NATS](glossary.md#nats) (a messaging system) or [Kafka](glossary.md#kafka) that does not answer: `down`; also `ok` when acknowledged, with the detail "(acknowledged via PROBECTL_ALLOW_VOLATILE)" |
| `tsdb` | a configuration is loaded | memory mode: `degraded`, or `ok` with the same acknowledged detail; a [Prometheus](glossary.md#prometheus) backend that does not answer: `down` |
| `event_store` | a configuration is loaded | any event plane uses [ClickHouse](glossary.md#clickhouse) and the probe fails: `down` |
| `object_store` | a configuration is loaded | an S3 (Amazon Simple Storage Service-compatible) store does not answer: `down` |
| `secrets_resolver` | a secrets resolver is wired | a backend has a failure newer than its last success: `degraded` |
| `cluster` | multi-region mode is on | writes are fenced because the local writer is not usable: `degraded` |
| `license` | a license manager is wired | the license is in its grace period or read-only: `degraded` |

Backend probes time out after 3 seconds (`subsystemHealthProbeTimeout`). A probe the replica cannot run reports `ok` with the detail "reachability not probed on this replica", never a guess. `PROBECTL_ALLOW_VOLATILE` needs an exact phrase; `PROBECTL_BUS_MODE` and `PROBECTL_TSDB_MODE` are documented with it in [Configuration](configuration.md).

### The audit_worm check

The provider's signed audit export writes to a write-once volume ([WORM](glossary.md#worm) stands for write once, read many). The export runs after the audit row is already in the database, so a full or broken volume does not stop requests, and `/readyz` stays `200`. This check is the only place the problem shows up. [Audit log](audit.md#when-the-worm-volume-cannot-be-written) explains the export.

`deepHealth` picks the first matching case ([`diagnostics.go`](../internal/control/diagnostics.go) lines 123-169):

| State | Status | Finding |
| --- | --- | --- |
| The exporter's chain verification has failed at least once | `degraded` | `readiness.audit_worm_chain`: the exported segments no longer verify against the audit chain, "this is what a purge or tampering looks like", it is not cleared by restarting, and you should preserve the volume and compare it with the database chain |
| The export has failed at least once | `degraded` | `readiness.audit_worm_export`: events are still in the database, the signed copy is falling behind, and free space or permissions on the volume are the usual cause |
| The export is catching up | `ok` | none |
| Otherwise | `ok` | none; the detail gives the last success time, or `never (no cycle has completed)` |

A chain failure outranks a write failure. If you see `readiness.audit_worm_chain`, stop and follow [preserve evidence before you remediate](security/incident-response.md#preserve-evidence-before-you-remediate) before any restart. `TestAuditWORMCheckSaysWhatTheVolumeIsDoing` ([`diagnostics_worm_test.go`](../internal/control/diagnostics_worm_test.go) line 29) covers each row, including that a deployment without the volume has no `audit_worm` check at all.

The tenant diagnostics finding names the configured WORM volume generically.
Check `PROBECTL_AUDIT_WORM_DIR` on the control host for its actual path; tenant
responses and support bundles do not disclose that deployment-host path.

### Findings

Every `degraded` or `down` check carries exactly one finding, and an `ok` check carries none (`normalizeFinding`, [`health.go`](../internal/support/health.go) line 168). The id is sanitized first: lower-cased, every character outside `a-z`, `0-9`, `_` and `-` becomes `_`, and an empty result becomes `component` (lines 186-188, 212-225).

| Field | Meaning |
| --- | --- |
| `id` | a stable key that starts with `readiness.`, for example `readiness.cluster`. An invalid id is replaced with `readiness.<check name>`. |
| `component`, `scope` | the check name, and always `deployment` |
| `severity` | `warning` for `degraded`, `critical` for `down` |
| `observed_at` | the report's `checked_at` |
| `summary`, `evidence` | bounded text: at most 160 and 512 characters. Raw dependency errors are not copied, so a database check says only "health check failed". |
| `next_action` | a link with a `label`, an `href` and a `kind` of `navigate` or `download`. The `href` must be a path on this deployment. Anything else, such as an absolute URL, is replaced with `/admin#support-bundle`. The action opens a page or downloads a file and never runs a fix. |

`TestDeepHealthAggregates` ([`support_test.go`](../internal/support/support_test.go) line 106) and `TestReadinessActionsStayWithinTheLocalDeployment` (line 161) prove the aggregation, the bounds and the local-only links.

During a rolling upgrade an older replica can omit self-metrics, build information or finding details. The Admin page then shows each missing part as unavailable and does not call the deployment healthy.

Neither endpoint calls a probectl-operated service. There is no phone-home in this path: the only outbound connections are the database ping and the 3-second reachability probes to backends you configured.

## Self-monitoring (probectl observes probectl)

### Control plane

The control plane publishes process metrics in two places.

**On `GET /metrics`** (Prometheus text format, [`metrics.go`](../internal/metrics/metrics.go) lines 160-190): `probectl_build_info{version,commit}`, `probectl_uptime_seconds`, `process_start_time_seconds`, `go_goroutines`, `go_memstats_heap_alloc_bytes`, `go_memstats_sys_bytes`, `go_threads`, `probectl_self_goroutines`, `probectl_self_mem_sys_bytes`, and every counter and gauge registered elsewhere in the process. No tenant data appears. The endpoint refuses a caller without the bearer token in `PROBECTL_METRICS_SCRAPE_TOKEN`, except in the local development mode ([`handlers.go`](../internal/control/handlers.go) lines 107-139). Configure it in [Configuration](configuration.md).

**In the time-series store**, every 30 seconds, when a metrics store is wired: `probectl_self_goroutines`, `probectl_self_mem_alloc_bytes`, `probectl_self_mem_sys_bytes`, `probectl_self_num_gc`, `probectl_self_uptime_seconds`, `probectl_self_max_procs`, and `probectl_build_info{version,commit,go}` with the value 1 ([`metrics.go`](../internal/support/metrics.go) lines 65-107, started at [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) line 445). The `go` label is on this series only.

`TestRegistryExposesPrometheusText` ([`metrics_test.go`](../internal/metrics/metrics_test.go) line 18) proves the `/metrics` text format and the series names in the first list, nothing more. `TestWriteSelfSeries` ([`metrics_test.go`](../internal/support/metrics_test.go) line 73) proves the series written to the store. The values in `GET /v1/diagnostics` have their own collector, `CollectSelfMetrics`, and the Admin page reads that response.

The product needs no external dashboard runtime. `/metrics` and the example dashboard ([`probectl-self.json`](../deploy/grafana/dashboards/probectl-self.json)) are optional interoperability for operators who already run Prometheus-style tooling. The native view is the Admin page, Support & diagnostics, backed by `GET /v1/diagnostics`.

### Agents

Each agent binary can serve its own `/metrics`. The component, environment prefix and default address after [TLS](glossary.md#tls) opt-in are in [Configuration](configuration.md#agent-self-metrics). Without a certificate and key, no metrics listener opens. Any explicit address requires both TLS files, including loopback ([`metrics.go`](../internal/agent/metrics/metrics.go)). The endpoint permits an OS-assigned loopback port for concurrent launchers ([`main.go`](../cmd/probectl-endpoint/main.go)).

The eBPF [Helm](glossary.md#helm) chart can render an opt-in [PodMonitor](../deploy/helm/probectl-agent/templates/podmonitor.yaml) that scrapes HTTPS with a separate public [CA](glossary.md#ca) ConfigMap and serving-certificate [DNS](glossary.md#dns) name. This is the chart's verified scrape path for private-CA certificates; the Helm gate checks its CA reference, name verification, and refusal of incomplete settings. The scraper does not need access to the serving private key.

The series below are RED (rate, errors, duration) and USE (utilization, saturation, errors) signals. They carry no tenant, target or device label. The only label is `reason`, on `probectl_agent_testsync_refused_total`.

| Series | Kind | Meaning |
| --- | --- | --- |
| `probectl_agent_collections_total` | counter | probe or collector batches attempted |
| `probectl_agent_published_total` | counter | results or batches the output transport accepted |
| `probectl_agent_errors_total` | counter | probe, collection, buffer or publish errors |
| `probectl_agent_version_refused` | gauge | 1 while the control plane refuses this agent's version: upgrade the agent. Results stay in its buffer meanwhile |
| `probectl_agent_publish_latency_seconds` | gauge | seconds the most recent publish attempt took (the latest value, not a distribution) |
| `probectl_agent_buffer_depth` | gauge | results waiting in the local buffer or queue |
| `probectl_agent_active_sessions` | gauge | inbound collector sessions in progress |
| `probectl_agent_session_timeouts_total` | counter | inbound sessions closed on a handshake or read timeout |
| `probectl_agent_session_rejections_total` | counter | inbound sessions refused because the concurrency bound was full |
| `probectl_agent_quarantined_total` | counter | undecodable buffered frames set aside so draining can continue |
| `probectl_agent_metrics_tls` | gauge | 1 when the TLS listener is configured; 0 when it is disabled |
| `probectl_agent_testsync_version` | gauge | the central test-set version applied (0 for none) |
| `probectl_agent_testsync_fetch_failures_total` | counter | failed pulls of the central test bundle |
| `probectl_agent_testsync_refused_total{reason}` | counter | bundles or tests refused, by a fixed reason |

The agent also exports `probectl_agent_bmp_unsupported_updates_total` and six `probectl_agent_entity_*` counters ([`metrics.go`](../internal/agent/metrics/metrics.go) lines 131-137).

`TestMetricsEveryAgentComponentExposesCoreSeries` ([`metrics_test.go`](../internal/agent/metrics/metrics_test.go) line 25) starts each of the six components' metrics runtime and checks every series in the table above except `probectl_agent_quarantined_total`. It runs on a TLS loopback listener and does not test a deployed agent.

### Alerts that ship

Alert rules ship in two [Helm](glossary.md#helm) charts as `PrometheusRule` objects, a resource of the Prometheus Operator (a [Kubernetes](glossary.md#kubernetes) add-on that manages Prometheus). Both are off in each chart's `values.yaml` and need the Operator's custom resource definitions. The control-plane chart's strict profile turns its rule on ([`values-strict.yaml`](../deploy/helm/probectl/values-strict.yaml) lines 121-122), and `scripts/check_helm_hardening.sh` line 751 requires it there.

| Chart | Switch | Rules |
| --- | --- | --- |
| [`deploy/helm/probectl`](../deploy/helm/probectl/templates/prometheusrule.yaml) | `metrics.prometheusRule.enabled` | 13 alerts: from `ProbectlSelfMetricsMissing` through `ProbectlTenantQuarantined`, covering process pressure, cluster writes and replica lag, dead letters, the bus, ClickHouse, the agent fleet, fairness and the audit export |
| [`deploy/helm/probectl-agent`](../deploy/helm/probectl-agent/templates/prometheusrule.yaml) | `metrics.prometheusRule.enabled`, with `metrics.enabled` | 1 alert: `ProbectlEBPFChannelCertExpiring` |

The [self-alerts runbook](runbooks/probectl-self-alerts.md) lists each alert and the first response. What the repository proves about them:

- `scripts/check_helm_hardening.sh` renders both charts, requires the rules when the switch is on, and refuses a default render that includes them.
- `TestRunOpsPrometheusRuleMetricsAreRegistered` ([`prometheusrule_contract_test.go`](../cmd/probectl-control/prometheusrule_contract_test.go) line 156) fails when one of the eight run-operations alerts names a series the control plane never registers.
- Two `promtool` (Prometheus's rule-testing command) fixtures ([control plane](../deploy/helm/probectl/tests/prometheusrule-runops.promtool.yaml), [agent](../deploy/helm/probectl-agent/tests/prometheusrule.promtool.yaml)) describe firing and clear cases. The Helm CI job runs both against the rendered rules through [`check_prometheus_rules.sh`](../scripts/check_prometheus_rules.sh) in a pinned, network-isolated Prometheus image.

## Failure modes and limits

| You see | Why | What to do |
| --- | --- | --- |
| `403` on the report or the bundle | the credential's role lacks `diagnostics.read` | use an administrator credential, or grant the permission to a custom role |
| `401` on `/metrics` | the scrape token is unset or wrong | set `PROBECTL_METRICS_SCRAPE_TOKEN` and send it as a bearer token |
| The bundle download stops early | the response headers were already sent when generation failed, so the server logs `support bundle failed` and ends the stream ([`diagnostics.go`](../internal/control/diagnostics.go) line 311) | retry; read the server log |
| `topology-summary.json` has `"partial": true` and `errors` | a tenant query failed; the codes are `tenant_topology`, `agents_count` or `tenant_scope` | check the database, then fetch a new bundle |
| Offline `topology-summary.json` has `"offline_topology_unavailable"` | the offline command does not query tenant topology | use the live bundle for topology counts |
| A section has an `error` string such as `tenant-scoped flow quality read unavailable` | that section's read failed; the rest of the bundle is intact | check the matching store |
| `device-collection.json` or `flow-ingest-quality.json` has `"truncated": true` | more receipts exist than the cap of 500 | use the product's own device or flow pages for the full list |
| An offline bundle shows `database` as `down` | the 3-second ping from the host failed | test the URL from the host; the bundle does not name the cause |

## Out of scope

- The support organization and service levels are commercial terms, not part of the code.
- The failover drill on real multi-region infrastructure is an operator exercise. The runbook and the CI drill are in [Disaster recovery](ops/dr.md).
