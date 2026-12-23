# Repository layout

> - **Kind:** Reference
> - **What it is:** The package map of the repository: every binary under `cmd/`, every package under `internal/` and `ee/`, and the other top-level directories, each with a one-line purpose.
> - **Why it exists:** A map of a codebase is useless once it describes a different tree. A script compares this page with the directories on disk, so the map cannot drift quietly.
> - **Use it when:** You look for the package that owns a behaviour, you add or remove a package, or you need to know which tree is core and which is commercial.
> - **Read before:** [Contributing](../CONTRIBUTING.md) — how a change lands.
> - **Read after:** [Editions](editions.md) — what the `ee/` fence means and how license tiers open it.

## How the map is checked

[`scripts/check_layout_map.sh`](../scripts/check_layout_map.sh) reads the map below and compares it with the directories on disk. It checks both directions:

- every top-level directory under `internal/` and `ee/` must appear in the map;
- every name the map lists under `internal/` or `ee/` must exist as a directory.

The check covers `internal/` and `ee/` only. It does not read the `cmd/` list or the other top-level directories, so a person must keep those current. `make lint-go` runs the check, and the script's own `SELFTEST` mode plants a missing package and a ghost entry to prove the check catches both ([`Makefile`](../Makefile)).

To keep the check working, keep this format:

- Write each entry as `name (one-line purpose)`.
- Separate entries with `·`.
- Keep each entry on one line, and put no `·` or nested parentheses in a purpose.
- Start the sections with `internal/` followed by three spaces, and `ee/`.

A second script, [`scripts/check_contract_links.sh`](../scripts/check_contract_links.sh), checks that every path-shaped reference on this page resolves to a file or directory.

Each purpose is taken from the package's own comment: its `doc.go`, or the comment above its `package` line. A package without such a comment (`internal/gen`, `ee/cmd`, `ee/web`) is described from its contents.

## The map

```
cmd/        probectl-control (control-plane API server) · probectl-agent (canary agent) ·
            probectl-ebpf-agent (eBPF host agent, Linux) · probectl-endpoint (endpoint agent) ·
            probectl-flow-agent (passive flow collector) · probectl-device-agent (SNMP and gNMI collector) ·
            probectl-bmp-listener (direct router BMP sessions) · probectl-cloud-metrics (cloud metric importer) ·
            probectl-license (issuer-side license tool) · probectl-sdkgen (REST SDK generator) ·
            probectl-scorecard (offline evidence-aware comparison) ·
            probectl-workflow-policy (YAML facts for workflow security gates) ·
            probectl-chaos-dependency-drill (dependency chaos drill: pod-kill worker) ·
            probectl-delivery-audit (signed delivery receipts: seal, verify, lint, certs) ·
            probectl-deadseams (zero-call-site gate) ·
            probectl-completeness (capability completeness release gate) ·
            probectl-domainerrors (domain-error vocabulary gate) ·
            probectl-sbom-license (declares the first-party license in the SBOM) ·
            terraform-provider-probectl (native Terraform provider) · probectl (CLI for the /v1 API)
internal/   a2a (broker for agent-to-agent measurement sessions) · agent (agent runtime: plugin host, buffer, forwarder) ·
            agentlabel (validates agent placement labels) · agenttransport (control-plane side of the agent gRPC transport) ·
            ai (unified query layer under the AI and MCP servers) · alert (alerting engine) ·
            anomaly (local anomaly models over tenant-scoped features) · apierror (transport-agnostic domain errors) ·
            audit (audit log with tenant and provider streams) · auth (SSO, SCIM, RBAC and ABAC, sessions) ·
            backup (at-rest backup encryption) · bakeoff (evidence-linked buyer scenarios) ·
            bgp (bridge from BGP collectors to the control plane) ·
            branding (shared presentation contract and token validation) · breaker (circuit breaker for storage clients) ·
            browser (browser and transaction synthetics) · browsercanary (browser engine as a canary plugin) ·
            bus (Kafka, NATS JetStream and in-process transports) · canary (canary plugin interface and registry) ·
            carbon (network carbon and power estimates) · change (change-event ingest and incident correlation) ·
            chaos (in-process UDP fault injector) · cipolicy (policy tests over CI and release workflows) ·
            cli (probectl CLI library) · cloudmetrics (importer for exported cloud metric rows) ·
            cluster (multi-region active-active HA) · cmdb (CMDB correlation) ·
            collectorlink (how a bus collector asks the control plane for its work) ·
            compliance (segmentation validation and evidence) ·
            completeness (shipped-capability wiring registry validation) · config (control-plane configuration load and validate) ·
            configschema (strict YAML decoding primitives) · control (control-plane HTTP API server) ·
            controlstate (restore artifact for non-database key material) ·
            cost (FinOps and egress cost engine) · crypto (the only crypto door) ·
            deliveryaudit (signed offline delivery audit receipt) ·
            device (SNMP, trap and gNMI device telemetry plane) · docslint (doc-accuracy tests) ·
            ebpf (eBPF host agent core) · endpoint (endpoint and DEM agent core) ·
            entity (tenant and routing-context bound identity vocabulary) ·
            evidence (portable offline incident evidence package) ·
            enroll (agent trust root and enrollment) · fairness (per-tenant fairness in pooled deployments) ·
            flow (NetFlow, IPFIX, sFlow and cloud-flow plane) · gen (generated code: protobuf, gNMI, Prometheus) ·
            govern (data classification and redaction engine) · httpbody (bounded HTTP body readers) ·
            i18n (server and CLI message catalog) · incident (cross-plane incident correlation) ·
            ingesthealth (payload-free ingest-failure observability) · inventory (operator-list primitives such as saved views) ·
            l7redact (L7 data-minimisation rules shared by agent and ingest) ·
            license (offline edition gating) · lifecycle (upgrade skew policy and staged rollout) ·
            logging (structured slog setup) · metrics (self-observability registry) ·
            nmsimport (bounded decoding of untrusted NMS source pages) ·
            notify (on-call, chat and ticket integrations) · objectstore (pluggable blob store) ·
            opendata (open-data enrichment) · otel (OpenTelemetry semantic-convention mapping) ·
            outage (collective internet-outage view) · path (ECMP and MPLS aware path discovery) ·
            perf (load and perf harness) · pipeline (result pipeline from bus to time-series store) ·
            preflight (deployment self-check) · promapi (Prometheus-compatible API surfaces) · publicdata (switches of the shared public data sources) ·
            redactpat (shared secret and PII recognition patterns) ·
            remediation (core model and seam for guarded remediation) · reporting (bounded tenant report artifacts) ·
            rum (real-user monitoring) · schema (offline schema lints) ·
            scim (SCIM 2.0 wire types and patch semantics) · secrets (secret-backend integration) ·
            siem (SIEM export) · slo (OpenSLO-compatible SLO engine) ·
            store (tenant-scoped datastore adapters) · support (health checks and support bundles) ·
            tags (current tenant-owned metadata resolution) ·
            tenancy (tenant boundary and transaction wrapper) · tenantcrypto (per-tenant at-rest encryption seam) ·
            tenantlife (tenant lifecycle: export and deletion) · terraformprovider (Terraform provider core) ·
            testspec (synthetic-test schema) · testsupport (shared test-only helpers) ·
            testsync (signed pull-based test distribution) · threat (TLS and certificate observability, threat signals) ·
            topology (versioned tenant-scoped topology graph) · usage (core metering seam and quota gate) ·
            version (build metadata) · webui (embedded web UI) ·
            wire (bounded reader for untrusted wire bytes)
ee/         billing (metering and usage export) · cmd (commercial offline CLIs: probectl-tco) ·
            governance (per-tenant governance policy and operator surface) · pricing (offline assumption-first TCO worksheet) ·
            provider (provider and management plane) · remediation (guarded remediation workflow) ·
            rmm (MSP RMM site binding to enrollment and review) ·
            silo (siloed and hybrid isolation) · tenantkeys (per-tenant keys and BYOK) · web (provider-console frontend sources) ·
            whitelabel (provider-owned customer presentation)
analyzer/   Python BGP analyzer
proto/      Protobuf schemas for gRPC services and bus messages
migrations/ sequential, idempotent SQL migrations, embedded in the binary
web/        React and TypeScript frontend
pkg/        public Go libraries, MPL-2.0
examples/   SDK examples, MPL-2.0
browser-worker/ Playwright worker for browser synthetics
deploy/     helm · compose · terraform · backup · packaging · docker · gitops · ansible · admission · agent · grafana · otel-collector (deployment assets)
docs/       these docs
test/       black-box integration and end-to-end harness
scripts/    gates and tooling scripts
third_party/ vendored and first-party asset manifests
LICENSES/   REUSE license texts, checked by the reuse gate
```

The map lists every tracked top-level directory (`git ls-files | cut -d/ -f1`). The other tracked top-level entries are `.github` (workflows) and root files such as `Makefile`, `go.mod` and `capabilities.yaml`.

## Core and commercial trees

Core lives under `cmd/`, `internal/`, `analyzer/`, `proto/`, `migrations/`, `web/` and `deploy/`. Commercial capabilities live only under `ee/`, which imports core. Core never imports `ee/`, and a core-only build stays green with `ee/` inert. [Editions](editions.md) explains the fence and the gate that enforces it. [LICENSING.md](../LICENSING.md) states what each tree is licensed under.

`ee/web` holds TypeScript sources, not Go. The web build maps the `@ee` import alias to `ee/web`, or to a stub in a core-only web build ([`web/vite.config.ts`](../web/vite.config.ts)).
