# probectl threat model

> - **Kind:** Concept
> - **What it is:** The system-wide threat model of probectl: what the product protects, who might attack it, and, boundary by boundary, what stops each attacker and what does not.
> - **Why it exists:** A security reviewer needs one page written from the attacker's side. It names each mitigation with its evidence, and it names each residual risk instead of leaving the reader to find it.
> - **Use it when:** You are reviewing probectl before a deployment, changing a trust boundary, or deciding which controls you must add around the product.
> - **Read before:** [Guardrails](../guardrails.md), for the twelve rules this page tests, and [Glossary](../glossary.md), for the terms used here.
> - **Read after:** [Tenant isolation at the storage layer](tenant-isolation.md), for the database-level mechanism and its residual risk, and [Incident response plan](incident-response.md), for what happens when a control fails.

## How to read this page

A **threat model** describes a system from the attacker's side. This page lists
the assets, the places where trust changes (the **trust boundaries**), and the
attackers. For each boundary it states two things: what stops the attacker, and
what does not.

The mechanics of each control live on one home page, and this page links to
it instead of repeating it. A residual risk is one sentence and a link. Where
the code is weaker than a promise a reader might assume, the page says what the
code does.

**STRIDE** is the checklist the tables below follow: **S**poofing (pretending to
be someone else), **T**ampering (altering data or traffic), **R**epudiation
(denying an action because no trustworthy record exists), **I**nformation
disclosure (reading what you should not), **D**enial of service (making the
system unavailable) and **E**levation of privilege (gaining power you were not
granted).

## What probectl protects

| Asset | Why it matters | Where it lives | Home page |
| --- | --- | --- | --- |
| Tenant telemetry: flows, probe results, paths, device, [BGP](../glossary.md#bgp) (Border Gateway Protocol) and host events | Cross-tenant leakage is the failure the project ranks highest ([G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary)) | The [message bus](../glossary.md#message-bus) in transit, then [ClickHouse](../glossary.md#clickhouse), [Postgres](../glossary.md#postgres), the metrics store and the object store | [Isolation](../isolation.md) |
| Tenant and configuration state: [tenants](../glossary.md#tenant), roles, single sign-on settings, [incidents](../glossary.md#incident) | It decides who sees what | Postgres | [Isolation](../isolation.md) |
| Audit streams: one per tenant and one for the provider | The forensic record. Each stream is hash-chained and tamper-evident only to the extent [Audit](../audit.md#head-anchoring-what-a-database-writer-cannot-forge) states: the tenant head signature exists only when `PROBECTL_AUDIT_WORM_DIR` is set. The `multi-tenant` and `regulated` profiles refuse to start without that directory, a signing key, a finite retention window and a [SIEM](../glossary.md#siem) endpoint ([`config.go`](../../internal/config/config.go), lines 1830-1846) | Postgres, plus signed provider-stream segments in the [WORM](../hardening.md#0b-audit-worm-export) (write once, read many) directory | [Audit](../audit.md) |
| Secrets: database and bus credentials, device and [API](../glossary.md#api) (application programming interface) credentials, per-tenant keys | An attacker uses them to move sideways | Sealed through `internal/crypto`; referenced through `internal/secrets` | [Secrets](../secrets.md), [BYOK](../byok.md) |
| The agent fleet | It runs privileged code on customer hosts | Hosts the operator manages | [Agent whitepaper](agent-whitepaper.md) |
| AI prompts and evidence | The one path where tenant data may leave the network on purpose | The built-in model runs inside the [control plane](../glossary.md#control-plane); a remote model sits behind three gates | [Remote-AI egress](../ai-egress.md) |
| The supply chain: source, continuous integration (CI), release artifacts | A compromise reaches every deployment | GitHub, the CI workflows, signed releases | [Verify artifacts](../ops/verify-artifacts.md) |

## Trust boundaries

A trust boundary is a line where the level of trust changes. Whatever crosses
it must be authenticated, scoped to a [tenant](../glossary.md#tenant), and
treated as possibly hostile. The diagram shows where the lines run.

```text
[tenant user] --TLS/session--> [control plane] <--mTLS+SPIFFE--> [agents]
      |                          |       ^  ^                     (host privileges)
 [provider operator]             |       |  +--TLS/auth-- [OTLP/webhook senders]
  (separate domain,              v       |
   break-glass only)        [bus (Kafka, TLS)]--> [stores: Postgres, ClickHouse, metrics, objects]
                                 |
                            [AI adapter] --three gates--> (optional remote LLM)
                            [MCP server] --tenant, then RBAC--> callers
```

| ID | Boundary |
| --- | --- |
| B1 | tenant to tenant, inside every shared component |
| B2 | agent to control plane |
| B3 | ingest surfaces: the bus, [OTLP](../glossary.md#otlp) ([OpenTelemetry](../glossary.md#opentelemetry) protocol) and webhooks |
| B4 | control plane to stores |
| B5 | [provider plane](../glossary.md#provider-plane) to tenant data |
| B6 | AI and [MCP](../glossary.md#mcp) (Model Context Protocol) to models and callers |
| B7 | build and release to deployments |
| B8 | agent to the monitored host |
| B9 | direct-bus endpoint agent to the bus, a deliberately lower trust tier |

## Attackers

1. **External, unauthenticated.** Reaches the exposed listeners.
2. **Malicious tenant.** Holds valid credentials and aims at B1. This is the
   defining attacker of a multi-tenant system.
3. **On-path network attacker.** Reads or injects traffic between components.
4. **Compromised monitored host.** Controls the traffic the agent observes.
5. **Compromised agent node.** Holds the agent's identity and its host privileges.
6. **Malicious or compelled provider operator.** Holds legitimate provider-plane
   access and wants silent reach into tenant data (B5).
7. **Supply-chain attacker.** Targets dependencies, CI and release artifacts (B7).
8. **Prompt-injection attacker.** Plants text in telemetry that the AI layer reads
   (B6). This attacker needs no credentials.

## Boundaries, mitigations and residual risks

### B1: tenant to tenant

A malicious tenant with valid credentials tries to reach another tenant's data.
The mechanism is in [Isolation](../isolation.md#how-each-store-enforces-isolation)
and [Tenant isolation at the storage layer](tenant-isolation.md).

| Threat | What stops it | What does not |
| --- | --- | --- |
| **Information disclosure:** cross-tenant read | Pooled tenants are confined in Postgres by `FORCE RLS` on `tenant_id` ([RLS](../glossary.md#rls) is the Postgres per-row filter), which is enforced at the storage layer, not in handler code. The `cross-tenant-isolation` CI job runs the isolation suite against real Postgres and ClickHouse ([`ci.yml`](../../.github/workflows/ci.yml), line 1363). The metrics query proxy refuses a forward whose selector has no single `tenant_id` pin ([`upstream.go`](../../internal/promapi/upstream.go), line 27) | The control plane's Postgres login must not be a superuser. `AssertLoginRolePosture` refuses to start for one, but returns success when `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true` ([`posture.go`](../../internal/tenancy/posture.go), lines 59-82). The metrics store has no database policy, so its isolation is a label ([Isolation](../isolation.md#metrics-store)) |
| **Information disclosure:** ClickHouse reads | The control plane installs one ClickHouse row policy, `probectl_reader_scope`, and refuses to start if the reader check fails ([`builders.go`](../../cmd/probectl-control/builders.go), lines 646-672) | The policy is installed only when tenant scoping is on, and the profile decides the default ([Isolation](../isolation.md#clickhouse-database-level-tenancy)). With scoping off, the application `WHERE tenant_id` clause is the only filter. The per-tenant `probectl_tenant_isolation` policy is not installed by any production code path |
| **Tampering:** writing into another tenant | The tenant comes from a verified credential, never from a request body. A tenant lane overwrites a payload that names a different tenant ([Isolation](../isolation.md#how-a-request-gets-its-tenant)) | None found beyond the rows above |
| **Denial of service:** a noisy neighbor | A per-tenant fairness gate ahead of the pipeline ([`fairness.go`](../../internal/fairness/fairness.go)); per-agent and per-tenant series caps ([`cardinality.go`](../../internal/pipeline/cardinality.go)); in [Kafka](../glossary.md#kafka) and [NATS](../glossary.md#nats) modes a full producer buffer sheds new records and counts them ([`kafka.go`](../../internal/bus/kafka.go), lines 32-34, 154; [`nats.go`](../../internal/bus/nats.go), line 318) | The consumer treats the fairness gate as optional: with no gate wired, ingest is unbounded ([`consumer.go`](../../internal/pipeline/consumer.go), line 54). The CI scale gate proves the gate's machinery at CI scale, not the platform's absolute numbers ([`scale.go`](../../internal/perf/scale.go), lines 14-28) |
| **Elevation:** tenant to another tenant through AI or MCP | An MCP call checks the tenant first, then the caller's [RBAC](../glossary.md#rbac-and-abac) (role-based access control), then tenant-scoped ABAC (attribute-based access control) deny policies, and `tools/call` re-checks the same decision ([`doc.go`](../../internal/ai/mcp/doc.go), lines 12-18). A scoped bearer is narrowed before route authorization ([`auth.go`](../../internal/control/auth.go), line 535), and token creation refuses unscoped or broader successors using the originating token and current grants ([`apitokensapi.go`](../../internal/control/apitokensapi.go), lines 143-145, 171-212) | The black-box `e2e` job checks REST routes only (`/v1/topology`, `/v1/results/latest`, `/v1/agents`; [`e2e_test.go`](../../test/e2e/e2e_test.go), lines 409-410, 508-510); it is not MCP or AI proof. A stolen token with `security.keys` can still mint same-scope successors until revoked. |
| **Repudiation:** denying an action | Each tenant has a hash-chained audit stream, tamper-evident only as far as [Audit](../audit.md#head-anchoring-what-a-database-writer-cannot-forge) states. Offboarding erasure produces attestations ([Tenant offboarding](../runbooks/tenant-offboarding.md#4-the-attestation)) | See the audit rows in B4 |

### B2: agent to control plane

Agents hold a short-lived [mTLS](../glossary.md#mtls) (mutual Transport Layer Security) certificate whose
[SPIFFE](../glossary.md#spiffe) (Secure Production Identity Framework for Everyone) name carries the tenant. The enrollment steps are
in [Agent enrollment](../agent/enrollment.md).

| Threat | What stops it | What does not |
| --- | --- | --- |
| **Spoofing** an agent or the control plane | The agent listener requires and verifies a client certificate, then requires a SPIFFE identity in the pinned trust domain. A valid chain from a foreign trust domain fails the handshake ([`mtls.go`](../../internal/crypto/mtls.go), lines 115-160). A revoked certificate fails the handshake, and session resumption is off so the check runs every time ([`mtls.go`](../../internal/crypto/mtls.go), lines 126-129; [`revocation.go`](../../internal/crypto/revocation.go), lines 186-188). The tenant comes from the certificate ([Isolation](../isolation.md#how-a-request-gets-its-tenant)) | The listener's own certificate does not hot-rotate. `ServerMTLSConfigRevocable` loads the key pair once when the listener starts ([`tls.go`](../../internal/crypto/tls.go), lines 74-83), so replacing the files needs a restart of the control plane |
| **Tampering** in transit | Every probectl listener that serves [TLS](../glossary.md#tls) accepts TLS 1.3 only. Outbound clients that reach third-party targets accept TLS 1.2 and later, with certificate checks on ([`tls.go`](../../internal/crypto/tls.go), lines 26-65) | Not every listener serves TLS. The control plane may serve plaintext on loopback or with `PROBECTL_ALLOW_PLAINTEXT_HTTP` ([`server.go`](../../internal/control/server.go), lines 814-823, 855). The [eBPF](../glossary.md#ebpf) agent's optional health server and the agent metrics listener serve plain [HTTP](../glossary.md#http) (see [Open items](#open-items)). [G7-12](../guardrails.md#g7-12--tls-everywhere-fail-closed) says "1.2 minimum, 1.3 preferred"; the TLS listeners are stricter than that text |
| Outbound certificate checks are switched off | The agent refuses `security.allow_insecure_skip_verify` at start ([`config.go`](../../internal/agent/config.go), lines 579-581). The shared outbound TLS policy never sets `InsecureSkipVerify` ([`tls.go`](../../internal/crypto/tls.go), lines 98-101) | Three code paths set `InsecureSkipVerify` on purpose. The TLS posture probe only records what a server offers, with a TLS 1.0 floor ([`http.go`](../../internal/canary/http.go), lines 378-386). The HTTP [canary](../glossary.md#canary) request path verifies the chain itself in `VerifyConnection` ([`http.go`](../../internal/canary/http.go), lines 333-346). The agent enrollment client with `--ca-pin` replaces chain verification with a certificate authority ([CA](../glossary.md#ca)) pin ([`identity.go`](../../internal/agent/identity.go), line 720) |
| **Elevation:** takeover through an update | The agent has no self-update channel. A rollout plan refuses an artifact whose signature verification is not a recognized method, and a wave completes only when every member reports the exact deployed digest ([`rollout.go`](../../internal/agent/rollout.go), lines 14-35; [Fleet rollout](../ops/fleet-rollout.md)) | The operator's orchestrator and registry are outside this boundary |
| **Tampering:** forged or cross-tenant test definitions | The agent verifies the bundle's Ed25519 signature against the key it received at enrollment, refuses a bundle for another tenant or a bundle that is not newer, and admits tests only within its local policy ([`testsync.go`](../../internal/agent/testsync.go), lines 35-52, 241-257; [decision record](../adr/central-test-distribution.md)) | At start the persisted bundle is checked for signature and tenant only, so a correctly signed older bundle in the state directory applies until the first pull ([`testsync.go`](../../internal/agent/testsync.go), lines 44-50). A compromised control plane can still make agents probe public targets within those bounds ([Agent whitepaper](agent-whitepaper.md#8-updates-and-signing--deliberately-boring)) |
| **Denial of service:** a rogue agent floods | Fairness and series caps as in B1; a version-skew check that rejects an agent outside the supported window before it joins the registry ([`service.go`](../../internal/agenttransport/service.go), lines 221-224) | See B1 for the fairness gate limit |

### B3: ingest surfaces

| Threat | What stops it | What does not |
| --- | --- | --- |
| On-path read or injection on the bus | A networked bus without TLS is refused unless a dev-only flag is set ([`security.go`](../../internal/bus/security.go), lines 62-68). The agent [Helm](../glossary.md#helm) chart refuses to render plaintext [Kafka](../glossary.md#kafka) ([`daemonset.yaml`](../../deploy/helm/probectl-agent/templates/daemonset.yaml), lines 5-6) | The dev-only flag exists. Datastore TLS checks apply only to the `multi-tenant` and `regulated` profiles ([`config.go`](../../internal/config/config.go), lines 1874-1877) |
| Spoofed OTLP or webhook senders | The OTLP receiver serves TLS only, maps a bearer token to one tenant, refuses a cross-tenant push and bounds the body ([OTLP](../otlp.md)). A GitHub webhook is checked against its [HMAC](../glossary.md#hmac) (hash-based message authentication code) signature, and an empty secret or missing signature header is refused ([`provider.go`](../../internal/change/provider.go), lines 86-97) | OTLP asks for no client certificate; the bearer token alone authenticates the sender ([OTLP](../otlp.md)) |
| Malformed or poison input | The `make fuzz-smoke` target runs in the `test-go` CI job ([`ci.yml`](../../.github/workflows/ci.yml), lines 282, 389). A consumer retries a failed store write, then dead-letters the record and counts it, and a malformed sample is dropped as terminal ([`consumer.go`](../../internal/pipeline/consumer.go), lines 40-68) | Fuzzing finds crashes within its budget, not every parser flaw |
| **SSRF** (server-side request forgery): a probe target that points the agent at an internal address | The [canary](../glossary.md#canary) denies private and internal destinations by default, on literal addresses and again on every resolved address at dial time ([`ssrf.go`](../../internal/canary/ssrf.go), lines 17-35) | A per-test override exists. It is tenant-scoped, admin-gated and audited ([`ssrf.go`](../../internal/canary/ssrf.go), lines 33-35) |
| **SSRF:** a tenant webhook or [IdP](../glossary.md#idp) hostname resolves publicly on the control plane but privately at the egress proxy | The guarded client refuses any proxied hostname before CONNECT; direct connections are checked at dial time and every redirect is rechecked ([`tls.go`](../../internal/crypto/tls.go)). | Hostname delivery needs a direct guarded route (`NO_PROXY`) until a pinned-IP CONNECT client or a verifiable proxy policy is available. A proxy remains trusted to honor a public literal-IP CONNECT target. |

### B4: control plane to stores

| Threat | What stops it | What does not |
| --- | --- | --- |
| On-path database read | Under the `multi-tenant` and `regulated` profiles the control plane refuses to start unless its Postgres URLs verify the server certificate and its ClickHouse and [Prometheus](../glossary.md#prometheus) URLs use HTTPS ([`config.go`](../../internal/config/config.go), lines 1874-1952; profile rules in [Configuration](../configuration.md)) | Under the `single` profile the check is skipped. The Helm chart accepts `sslmode=require` where the binary does not (see [Open items](#open-items)) |
| Audit rewrite or purge by a database owner | The provider stream is exported as Ed25519-signed segments to the [WORM](../glossary.md#worm) directory and re-verified every cycle. Each tenant chain's head is signed with the same key ([Audit](../audit.md#the-signed-copy-of-the-provider-stream)) | Only the provider stream goes to WORM. A tenant stream relies on its signed head in Postgres, and that anchor exists only when `PROBECTL_AUDIT_WORM_DIR` is set. A signed older head with its matching rows verifies clean ([Audit](../audit.md#head-anchoring-what-a-database-writer-cannot-forge)). The directory is write-once only if you mount object lock there. |
| Audit deletion through the retention function | The `SECURITY DEFINER` function `probectl_prune_tenant_audit_prefix` deletes only the contiguous prefix that is both at or below the watermark and older than the cutoff ([`0109`](../../migrations/0109_audit_retention_definer_least_priv.sql), lines 150-249) | The function trusts its caller's tenant, watermark and cutoff, and `EXECUTE` is granted to both `probectl_app` and `probectl_provider` (lines 251-256) |
| Schema drift | The `migration-gate` CI job rejects destructive Postgres migrations ([`ci.yml`](../../.github/workflows/ci.yml), lines 820-838). ClickHouse migrations keep a checksummed ledger, and an edited shipped version is refused ([`chmigrate`](../../internal/store/chmigrate)) | None found |
| Crypto misuse | Cryptographic primitives sit behind `internal/crypto`, and `scripts/check_crypto_imports.sh`, run by the `lint-go` job, blocks a direct primitive import elsewhere ([G7-3](../guardrails.md#g7-3--crypto-only-through-internalcrypto)) | The guard checks imports, not how a caller uses the primitives |

### B5: provider plane to tenant data

A provider operator is a separate privilege domain. The grants, the session
rules and the [break-glass](../glossary.md#break-glass) steps are in [Provider plane](../provider-plane.md).

| Threat | What stops it | What does not |
| --- | --- | --- |
| Silent operator read of tenant telemetry | The `probectl_provider` database role holds no grant on telemetry tables, on `agents`, or on tenant `audit_events` ([`0024`](../../migrations/0024_provider_plane.sql), lines 60-68; [`0088`](../../migrations/0088_provider_agent_fleet_aggregate_only.sql), lines 47-48; [`0109`](../../migrations/0109_audit_retention_definer_least_priv.sql), line 372). [Break-glass](../glossary.md#break-glass) is the only path to tenant telemetry. `TestNoImplicitTelemetryAccess` covers it ([`provider_test.go`](../../ee/provider/provider_test.go), line 795) | The role still has full read and write on per-tenant key and settings tables and `SELECT` and `DELETE` on `credential_locators` (the full grant list is in [Provider plane](../provider-plane.md#the-database-role-holds-no-grant-on-telemetry)) |
| Key theft through the provider role | Ordinary key operations run under tenant-scoped RLS; the provider role still holds `SELECT`, `INSERT`, `UPDATE` and `DELETE` on `tenant_keys` ([`0030`](../../migrations/0030_tenant_keys.sql), line 59), where each tenant's wrapped key or [BYOK](../glossary.md#byok) reference lives ([BYOK](../byok.md#who-can-read-the-key-table)) | Global rewrap inventory and verified offboarding still use provider scope. Anyone who can run queries as that role reads every tenant's wrapped managed keys and BYOK references ([BYOK](../byok.md#who-can-read-the-key-table)) |
| Operator credential abuse | Provider sign-in needs a password and a one-time code, and failed logins trigger an exponential lockout that is audited to the provider stream ([Provider plane](../provider-plane.md#the-privilege-model); [`handler.go`](../../ee/provider/handler.go), lines 66, 155-159) | A valid operator with a stolen password and code holds that operator's role |
| Operator erases the evidence | The provider stream has its own signed WORM copy ([Audit](../audit.md#the-signed-copy-of-the-provider-stream)) | The provider role holds `SELECT`, `INSERT` and `DELETE` on `provider_audit_events` with no row policy ([Audit](../audit.md#who-can-read-and-change-the-audit-rows)). The WORM copy is the only safeguard |

### B6: AI and MCP

| Threat | What stops it | What does not |
| --- | --- | --- |
| Tenant data leaves through the model | The default model is the in-process builtin, which runs in an air-gap deployment and sends nothing out. A remote model needs an operator acknowledgment at boot, per-tenant consent that defaults to deny, and a durable per-call audit record. A missing or failing audit store blocks the call ([Remote-AI egress](../ai-egress.md#the-three-gates)) | Once all three gates pass, redacted tenant data does go to the remote provider ([Remote-AI egress](../ai-egress.md#exactly-what-is-sent-per-remote-call)) |
| Sensitive values in prompts | A redaction pass runs before a remote prompt; secrets are always masked ([Remote-AI egress](../ai-egress.md#what-redaction-masks)) | The [IP](../glossary.md#ip) address, hostname and personal-data tiers are settings, so an operator can relax them |
| Prompt injection through telemetry | Evidence IDs carry a per-session random nonce, prompt records are one framed line with delimiters defanged, and a claim that cites an ID outside the gathered evidence is dropped. The adversarial suite includes a model that obeys the injected text, and its answer degrades to insufficient evidence ([`injection_test.go`](../../internal/ai/injection_test.go), lines 15-100; [`rca.go`](../../internal/ai/rca.go), lines 202-210, 278-298) | Citation checks prove that a cited item was gathered, and that the headline shares salient terms with the cited evidence ([`rca.go`](../../internal/ai/rca.go), lines 417-425); they do not prove the text is true. Attacker-controlled telemetry text still reaches the model as evidence |
| MCP caller over-reach | Tenant first, then RBAC, then ABAC, for every tool ([`doc.go`](../../internal/ai/mcp/doc.go), lines 12-18). The catalog also holds write tools, each gated by RBAC, and the remediation tool only files a human-gated proposal ([`tools.go`](../../internal/ai/mcp/tools.go), line 160; [MCP](../mcp.md)) | A caller whose role holds a write permission can use the matching write tool |
| The model acts on the network | Detection is a signal and never does inline blocking, so it is not an [IPS](../glossary.md#ips) (intrusion prevention system) ([G7-9](../guardrails.md#g7-9--detection-is-a-signal-never-an-ips)). Remediation is observe-only or human-gated ([G7-8](../guardrails.md#g7-8--remediation-is-observe-only-or-human-gated)) | The remediation tool files a proposal only ([`results.go`](../../internal/ai/mcp/results.go), line 140; [Remediation](../remediation.md)). The agent's eBPF programs are covered by the observe-only test in B8. The detection layer is described in [NDR](../ndr.md) |

### B7: supply chain

| Threat | What stops it | What does not |
| --- | --- | --- |
| A malicious dependency or CI action | Every workflow action is pinned to a commit SHA and `scripts/check_action_pins.sh` refuses a floating reference. The `security-scan` workflow runs on a weekly schedule, on push to main and on demand ([`security-scan.yml`](../../.github/workflows/security-scan.yml), lines 10-15), and archives the reports from `govulncheck` (line 58), `npm audit` (line 102) and Trivy (line 139). The Dockerfiles pin base images by digest ([`Dockerfile`](../../deploy/docker/Dockerfile), lines 17, 58, 153) | A scanner reports known flaws only |
| A tampered release artifact | The release workflow signs images and binaries with [cosign](../glossary.md#sigstore) keyless signing, publishes [SBOMs](../glossary.md#sbom) (software bills of materials), and refuses to release a commit whose CI run is not green ([`release.yml`](../../.github/workflows/release.yml), lines 40-87, 306-333, 517) | You must run the verification yourself ([Verify artifacts](../ops/verify-artifacts.md)) |
| A tampered [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) object at load time | The loader checks each embedded object against a build-time [SHA-256](../glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) manifest and refuses an object that mismatches or has no entry ([`integrity.go`](../../internal/ebpf/integrity.go), lines 19-34) | The manifest comes from the same build, so it catches a mismatch, not a forged build. The cosign release signature covers that case |
| Unsigned artifacts reach the fleet | See the rollout row in B2 | See the B2 row |

### B8: agent to monitored host

The privilege posture, the observe-only proof and the data categories are in the
[Agent whitepaper](agent-whitepaper.md).

| Threat | What stops it | What does not |
| --- | --- | --- |
| The agent becomes an attack tool | A static test refuses enforcing eBPF program types, so the programs observe only ([`observeonly_test.go`](../../internal/ebpf/observeonly_test.go), lines 15-30). The `ebpf-kernel-matrix` CI job loads and attaches the programs on real long-term-support kernels ([`ci.yml`](../../.github/workflows/ci.yml), lines 1072-1076) | The agent still runs with host privileges ([Agent whitepaper](agent-whitepaper.md#2-privilege-posture--exact-declared-enforced)) |
| Privilege escalation from the agent | By default the chart and the [systemd](../glossary.md#systemd) unit drop all capabilities except the minimal pair (`BPF` and `PERFMON`), ship a default-deny seccomp profile (a kernel filter that refuses unlisted system calls) and a read-only root filesystem ([Agent whitepaper](agent-whitepaper.md#2-privilege-posture--exact-declared-enforced)) | The chart adds `SYS_PTRACE` when `l7Capture.enabled` is set, and `SYS_ADMIN` when `capabilityMode` is `legacy` ([`daemonset.yaml`](../../deploy/helm/probectl-agent/templates/daemonset.yaml), lines 207-239). On [Kubernetes](../glossary.md#kubernetes) the container runs as user ID 0 ([Agent whitepaper](agent-whitepaper.md#2-privilege-posture--exact-declared-enforced)) |
| Capture of sensitive payloads | Layer-7 capture is off by default. It needs the enable flag, consent that names the agent's tenant, and a capture scope ([`l7policy.go`](../../internal/ebpf/l7policy.go), lines 23-31, 347-350) | Payload bodies are zeroed at the redaction boundary by default; the `full` mode exists for consented debugging ([`l7policy.go`](../../internal/ebpf/l7policy.go), lines 26-31, 60-63). Once enabled and consented, the configured mode applies |
| Host resource exhaustion | Chart resource limits and a measured overhead budget ([Agent overhead](../agent-overhead.md)) | The live kernel [ring buffer](../agent-overhead.md) (the fixed-size queue the kernel fills for the agent) row is still pending ([Agent overhead](../agent-overhead.md)) |

### B9: direct-bus endpoint agent to the bus

probectl has two agent trust models, and this section records the second one as
a decision. Canary agents and enrolled endpoints hold an mTLS certificate, and
the tenant comes from it. The **direct-bus endpoint agent** writes its
`tenant_id` and `agent_id` from its own configuration file and publishes straight to
`probectl.endpoint.results` ([Endpoint DEM](../endpoint-dem.md)).

The tier is accepted on purpose. Requiring a certificate on every laptop is the
reason most end-user monitoring deployments never reach useful coverage. The tier
is declared, and one rule contains it:

> The endpoint payload's tenant is never authoritative. Every endpoint lane
> verifies the claimed tenant and agent against the agent registry before a
> sample is stored. A claim that does not verify is refused and counted.

| Threat | What stops it | What does not |
| --- | --- | --- |
| A tampered config claims another tenant | Every endpoint lane runs with `verify: true` ([`consumer.go`](../../internal/pipeline/consumer.go), line 272); a record that does not verify is dropped and counted ([`tenantverify.go`](../../internal/pipeline/tenantverify.go), lines 25-37) | The registry proves the agent is registered, not that its numbers are real |
| A siloed tenant's lane smuggles another tenant's data | A namespaced lane's tenant overwrites the payload's claim ([`tenantverify.go`](../../internal/pipeline/tenantverify.go), lines 363-404) | None found |
| Replay skips verification | Dead-letter replay re-enters through the lane the record left, so the same verification runs ([`replay.go`](../../internal/pipeline/replay.go), lines 37-61) | None found |
| A future lane forgets to verify | `TestEndpointLanesAlwaysVerify` asserts the property over every lane the consumer builds, base or namespaced ([`endpoint_trust_test.go`](../../internal/pipeline/endpoint_trust_test.go), lines 38-62) | None found |
| A compromised laptop floods the bus | Fairness admission runs before decode on the cheapest identity, and shed work is counted ([`consumer.go`](../../internal/pipeline/consumer.go), lines 517-519, 584-585) | Admission applies only when a fairness gate is wired (see B1) |

What this tier does not protect against: an attacker with code execution on an
enrolled laptop can emit plausible but false measurements for that laptop's own
tenant. Treat endpoint samples as fleet-experience telemetry, not as evidence in
a dispute.

## Residual risks

The rows below are the residual risks above, collected in one place. Each links
to the page that owns the mechanism.

| Residual risk | Guardrail | Where the detail lives |
| --- | --- | --- |
| A superuser login for the control plane bypasses Postgres RLS when `PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB=true` | [G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) | [Tenant isolation at the storage layer](tenant-isolation.md) |
| ClickHouse reads are policy-scoped only when tenant scoping is on | [G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) | [Isolation](../isolation.md#clickhouse-database-level-tenancy) |
| The provider role reads and writes every tenant's key table and holds `SELECT` and `DELETE` on `credential_locators` | [G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) | [Provider plane](../provider-plane.md#the-database-role-holds-no-grant-on-telemetry) |
| The provider role still holds cross-tenant key grants for global rewrap and verified offboarding | [G7-1](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary), [G7-6](../guardrails.md#g7-6--secrets) | [BYOK](../byok.md#who-can-read-the-key-table) |
| The audit prune function trusts its caller's tenant, watermark and cutoff | [G7-7](../guardrails.md#g7-7--audit-everything) | [Audit](../audit.md#who-can-read-and-change-the-audit-rows) |
| Only the tenant head signature is in Postgres, and only the provider stream goes to WORM | [G7-7](../guardrails.md#g7-7--audit-everything) | [Audit](../audit.md#head-anchoring-what-a-database-writer-cannot-forge), [Hardening](../hardening.md#0b-audit-worm-export) |
| A stolen token with `security.keys` can mint same-scope successors until revoked | [G7-5](../guardrails.md#g7-5--tenant-boundary-plus-rbacabac-on-every-path) | [`apitokensapi.go`](../../internal/control/apitokensapi.go) |
| The agent listener certificate does not hot-rotate | [G7-4](../guardrails.md#g7-4--mtls-between-agents-and-the-control-plane) | [`tls.go`](../../internal/crypto/tls.go) |

## Open items

These items are open at this revision.

| Item | Status |
| --- | --- |
| Large and extra-large full-stack load numbers and their service-level sign-off | The load harness and a CI smoke test exist. The reference-hardware run is scheduled by a person ([Scale gate](../scale-gate.md)) |
| Multi-region recovery time and recovery point at representative scale | The CI failover drill runs, and the regional proof is still required ([Multi-region](../multi-region.md#the-rporto-targets-locally-rehearsed-regional-proof-still-required)) |
| Agent overhead on a reference host, live kernel ring buffer | The userspace pipeline is measured and the on-host row is pending ([Agent overhead](../agent-overhead.md)) |
| Commercial terms for `ee/` and resellers | The core [`LICENSE`](../../LICENSE) is BUSL-1.1 and the `ee/` terms are a draft for counsel ([Editions](../editions.md)) |
| Plaintext health and metrics listeners | The eBPF agent's optional compatibility health server serves plain HTTP when `health_addr` is set ([`health.go`](../../internal/ebpf/health.go), lines 56-79; [`config.go`](../../internal/ebpf/config.go), lines 97-100), and Kubernetes uses the health state directory by default. The agent metrics listener serves plain HTTP on loopback ([`metrics.go`](../../internal/agent/metrics/metrics.go), lines 173-177, 203). Both sit against [G7-12](../guardrails.md#g7-12--tls-everywhere-fail-closed) |
| Helm chart and binary disagree on Postgres TLS | The chart accepts `sslmode=require` for the `multi-tenant` and `regulated` profiles ([`configmap.yaml`](../../deploy/helm/probectl/templates/configmap.yaml), lines 165-171). The control plane then refuses to start, because it accepts only `verify-ca` or `verify-full` ([`config.go`](../../internal/config/config.go), lines 1932-1935) |

## Review log

| Version | Date | Change | Reviewer |
| --- | --- | --- | --- |
| 1.0 | 2026-06-07 | Initial model | maintainer (solo); external review welcome via SECURITY.md |

Last reviewed against the repository: see the git history of this file.
