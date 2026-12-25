# CI pipeline overview

> - **Kind:** Reference
> - **What it is:** The map of what runs on every push and pull request: the nine GitHub Actions workflows, the 55 jobs of `ci.yml` by stage, the `verify-all` umbrella check that rolls 51 of them up, and what a green run proves.
> - **Why it exists:** Contributors need to know which job to look at when a change goes red, and reviewers need to know what "green" means before they trust it. One page holds the full job list so no other page has to copy it.
> - **Use it when:** A check fails and you want to know what it runs, you add or rename a job, you want to know what a green commit does and does not prove, or you qualify a release.
> - **Read before:** [Development](development.md), for how to build and test on your own machine.
> - **Read after:** [Main Ruleset](ops/branch-protection.md), for the direct-push and release limits, and [CI qualification](build/ci-qualification.md), for the manual full run on an exact commit.

CI (continuous integration) is the set of automated checks that run on every change. The source of truth is [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
This page explains it and does not replace it. When the two disagree, the
workflow file wins.

This page describes the contract of a green pipeline. It is not a claim that
today's branch is green. For buyer-facing or release-facing evidence, use the
workflow artifacts for the exact commit.

## How the pipeline is built

A push is like sending the change through a checkpoint with many
inspectors. Each inspector is one **job**: a unit of work that runs on its own
fresh machine and ends green or red. A **workflow** is a YAML (a plain-text configuration format) file under
`.github/workflows/` that lists jobs and says when they run. Most jobs start
only after the cheap `action-pins` job has finished. That job is the first
inspector and also decides how much of the pipeline a run needs (see
[Dependabot runs](#dependabot-runs)).

`ci.yml` has 55 jobs. One of them, `verify-all`, is the supervisor. It lists
51 of the other 54 under `needs:`, runs with `if: always() && !cancelled()`,
writes `verify-all-summary.json` as a receipt, and fails with a list of every
gate that was not green. Watch that one status: a green `verify-all` means the
whole pipeline passed.

Three jobs sit outside the roll-up and report as their own checks:

- `commitlint` and `dco` run only on pull requests. On a push to `main` they
  would show as "skipped" and redden the umbrella for no reason.
- `main-commit-policy` sits inside the umbrella. On a direct `main` push it
  checks every newly pushed commit for a DCO sign-off and a Conventional
  Commit header. On PR and manual runs it succeeds without a push-range check;
  the PR-only jobs check PR commits separately.
- `coverage-comment` posts the coverage summary on a pull request. It is
  best-effort (`continue-on-error: true`) and the only job that can write to a
  pull request. `ci.yml` itself starts with `contents: read`, so CI cannot push
  to `main`.

The current GitHub Ruleset permits direct `main` pushes, so CI reports after a
push lands. [Main Ruleset](ops/branch-protection.md) records that limit and
the exact-SHA release gate.

The principle behind the layout: every rule in the
[Non-negotiables](../CONTRIBUTING.md#non-negotiables) has a matching gate, and
the gates run the thing rather than inspect it. They boot real kernels, real
databases and a real [Kafka](glossary.md#kafka), and they run real failovers.

## The workflows

The repository has nine workflows. Only `ci.yml` rolls up into `verify-all`.
Every other workflow reports on its own, so check each one for a commit you
care about.

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `ci.yml` | push to `main`, every pull request, manual | The full build and test gate this page describes. |
| `codeql.yml` | push to `main`, pull request to `main`, weekly (Mondays 03:27 UTC), manual | CodeQL analysis of Go, JavaScript/TypeScript, Python and GitHub Actions. The language list lives in the file, so dropping a language is a reviewable change. |
| `security-scan.yml` | push to `main`, weekly (Mondays 05:17 UTC), manual | Checks that CodeQL really analysed the product languages, then `govulncheck`, `npm audit` and a Trivy filesystem scan, with every scanner's raw output kept as an artifact. |
| `endpoint-package-standins.yml` | push or pull request that touches endpoint packaging paths, manual | Native macOS and Windows endpoint package stand-ins (see [Deploy and packaging](#6-deploy-and-packaging)). |
| `nightly.yml` | daily 03:17 UTC, manual | The black-box end-to-end run, the sharded fuzz run, the upgrade and rollback drill, the ingest benchmark and the M-profile scale gate. |
| `release.yml` | push of a `v*` tag, manual dispatch against a tag | Release build, signing, the [eBPF](glossary.md#ebpf) agent integrity proof (`scripts/release_ebpf_integrity.sh`) and publication. See [Release gates](#release-gates). |
| `replay-release-install.yml` | manual only | Downloads a published release, verifies the deployment bundle, and runs the bundle's own installer on a Linux runner, then repeats the install from the offline bundle on a network with no route out. A third job does what the homepage tells a visitor: it starts the published [trial](getting-started.md#path-a-try-it-on-your-computer), adds the samples, reads a test, and goes on with the same trial from a second folder. |
| `routing-transfer.yml` | manual only | Stock routing-transfer qualification, or a focused diagnostic. |
| `ci-speed-prefix-qualification.yml` | manual only | A nonrequired trial that runs the interface-prefix stack on a separate runner against a green `ci.yml` run on the same main commit. It never replaces `ci.yml`. |

## When it runs

`ci.yml` triggers on a push to `main`, on every pull request, and on a manual
dispatch that carries a `qualification_sha` input
([CI qualification](build/ci-qualification.md) covers that path).

On `main` the workflow sets `cancel-in-progress: false` and `queue: single`
and uses one fixed lane name. The file's own comment says the intent: one
executing full run and one replaceable pending run. A newer push replaces the
pending run, and the executing run always reaches its verdict. Pull requests
get one lane per ref. Manual, scheduled and tag runs get a lane of their own
named after the run ID. A unit test inside
[`scripts/ci_qualification.py`](../scripts/ci_qualification.py)
(`test_main_queue_never_cancels_running_ci_and_keeps_protected_lanes_separate`)
checks these lines.

### Dependabot runs

Dependabot pull requests are advisory: dependency updates land on `main`,
where every job runs. `action-pins` runs
[`scripts/ci_change_scope.py`](../scripts/ci_change_scope.py) to classify each
run:

| Changed files | Jobs that run |
| --- | --- |
| All under `web/` | `web`, `web-build`, `web-rendered-a11y` |
| All under `browser-worker/` | `browser-worker` |
| All under `analyzer/` | `lint-python`, `test-python` |
| Anything else, or a mix | The full workflow |

Several jobs have no scope condition of their own (the `UNSCOPED` list in the
script, which also holds `commitlint`, `dco`, `coverage-comment` and
`verify-all`). On a scoped run they split by their `needs:`:

| Job | On a scoped run |
| --- | --- |
| `device-live`, `ebpf-kernel-matrix`, `nms-vendor-live`, `integration`, `integration-prefix` | Run: each needs only `action-pins`. |
| `integration-merge` | Runs: it needs `integration`. |
| `build-images` | Skipped: it needs `no-devauth-in-release`, which only runs on a full run. |
| `image-scan`, `e2e`, `kubernetes-rollout`, `one-server`, `trial` | Skipped: each needs `build-images`. |

A job whose needed job was skipped is skipped too (GitHub's default). `verify-all`
accepts those skips on a scoped run.

A scoped run also always runs `action-pins`, `secret-scan`, `dependency-scan`,
`packaging-smoke` and `sbom`. Every push, manual run, other author, mixed
change or unreadable change runs the full workflow. The script also checks that
each job's `if:` matches its area map, so a job cannot drop out of the full run
unnoticed.

## The jobs, by stage

### 1. Cheap gatekeeping

Is this change well-formed?

| Job | What it runs | What it proves |
| --- | --- | --- |
| `action-pins` | Scope classification, the manual-run pin check, `scripts/check_action_pins.sh`, `scripts/check_supply_pins.sh`, `make workflow-permissions-gate`, `scripts/check_cosign_wiring.sh` | Every GitHub Action is pinned to a commit SHA (the commit's unique hash), not a moving tag. A second pass rejects `:latest` image tags and unpinned tool installs, and requires literal digests for job containers, service images and matrix image values. A workflow helper may run a locally built variable image only when that run has `--pull=never`, so a skipped build cannot fetch a mutable tag. Write-capable jobs never run pull-request code. The installer's signature verification is wired in. |
| `secret-scan` | gitleaks over the full git history, with a planted deleted secret as a self-test | Nothing shaped like a credential is reachable in history, so deleting a secret later does not hide it. Allowlists are in `.gitleaks.toml`. |
| `commitlint` | Conventional Commits check (pull requests only) | Commit messages look like `feat(...)` or `fix(ci): ...`. |
| `dco` | `scripts/check_dco.sh` (pull requests only) | Every commit in the pull request carries a `Signed-off-by` line (the Developer Certificate of Origin, DCO), which `git commit -s` adds. |
| `main-commit-policy` | `scripts/check_dco.sh` and `scripts/check_main_commit_policy.mjs` (direct main pushes) | Every newly pushed commit has a DCO sign-off and a header matching the repository's Conventional Commit types. On PR and manual runs this job succeeds without checking a push range. |
| `no-devauth-in-release` | Symbol and literal absence checks on a release binary, plus a boot-time refusal | The dev-auth bypass is physically absent from a release binary, and the binary refuses `PROBECTL_AUTH_MODE=dev`. A tagged build is also compiled to show the check is not vacuous. |

### 2. Static checks

Compile, lint and spec. No services yet.

| Job | What it runs | What it proves |
| --- | --- | --- |
| `lint-go` | Source header gate, REUSE licensing gate, `make lint-go` (gofmt, `go vet`, golangci-lint), the test-clock gate, the docs-claims gate, `make strength-gate` | Code style and the repo's guard scripts hold: crypto only through `internal/crypto`, no swallowed errors, hardened [HTTP](glossary.md#http) clients, no string-built SQL, one [TLS](glossary.md#tls) configuration. |
| `lint-python` | Source header gate, then `make lint-python` (ruff and black) | The [BGP](glossary.md#bgp) analyzer is clean. |
| `editions-gate` | `make editions-gate` | `scripts/check_editions_imports.sh` (self-tested) shows core never imports `ee/`. Then the core-only build (`-tags probectl_core`) compiles and passes its tests with `ee/` linked out. |
| `packaging-smoke` | Third-party inventory, release-note preview, an `nfpm` deb and rpm build, version consistency, the compose image gate | The packaging path works on every change, not only at tag time. |
| `fips-gate` | `make build-fips fips-gate` | The [FIPS](glossary.md#fips) artifact (`-tags probectl_fips`, validated Go Cryptographic Module) builds and its power-on self-test passes with the validated module active. |
| `proto` | `buf lint`, then `buf breaking` against the event's base commit, then regenerate and compare | The schemas are the agent and bus wire contract, so an incompatible change blocks the merge (see [Proto schemas are append-only](../CONTRIBUTING.md#proto-schemas-are-append-only)). Committed `*.pb.go` files match the `.proto` files. |
| `openapi-gate` | `make openapi-gate` | Every registered core `/v1` and provider `/provider/v1` route matches its OpenAPI 3.1 spec, and every operation has a named CLI path or a reasoned none-by-design exception. |
| `sdk-gate` | `make sdk-gate` | The generated public SDKs (software development kits) match the tenant-facing OpenAPI contract byte for byte. |
| `completeness-gate` | `make completeness-gate`, then a check that both ledgers are non-empty | Every capability in the release catalog has concrete evidence for the ten wiring-spine cells, or an explicit `none_by_design` cell, or an explicit not-done `gap` on a partial row. Gaps stay outside the reported spine-coverage count. A planted negative self-test shows a missing cell turns the validator red. CI keeps the HTML and JSON (JavaScript Object Notation) ledgers as the `capability-completeness-ledger` artifact. See the [capability registry](../capabilities.yaml) and the [release claim catalog](claims/release-catalog.json). |
| `delivery-audit-gate` | `make delivery-audit-gate` | The signed delivery-receipt policy, the exact-source and trusted-signer promotion rules and the repository-only auditor boundary hold, and a planted fixture-only receipt is refused. The Docker-backed human-path run stays the separate `make delivery-audit` workflow. |
| `migration-gate` | `make migration-gate` | Database migrations are additive (expand and contract). It rejects a drop, a column-type change, a rename or a new `NOT NULL`, so release N's schema still works with release N-1's code during a rolling upgrade. |
| `docs-claims` (a step of `lint-go`) | `scripts/check_docs_claims.sh SELFTEST && scripts/check_docs_claims.sh`, also `make docs-claims-gate` | Every capability claim on a governed surface is declared in [`docs/claims/register.json`](claims/register.json) (the [register guide](claims/register-guide.md) explains how to read and extend it) and bound to the code that implements it and the test that proves it. See the [claims guide](claims/README.md). The self-test runs one negative fixture per rule, so the gate cannot go green by doing nothing. |

### 3. Tests and coverage

| Job | What it runs | What it proves |
| --- | --- | --- |
| `test-go` | The Go unit suite across every workspace module with `-race`, the backup-encryption and erasure gate, `make fuzz-policy`, `make fuzz-smoke`, an agent-overhead bench smoke, `make build-cross` (linux amd64 and arm64) and `make endpoint-build` (Linux, macOS, Windows) | Units pass with Go's race detector on. The fuzz smoke discovers every `Fuzz*` target under `internal/`, and `make fuzz-policy` proves the nightly job is sharded so each target gets its own budget. |
| `test-python` | `make test-python`, with dependencies from a hash-locked requirements file | The analyzer's tests pass with an 85% coverage floor (`fail_under = 85` in `analyzer/pyproject.toml`). The lock file is checked for drift against `pyproject.toml`. |
| `coverage` | `make cover-gate`, then a summary artifact | Per-package statement-coverage floors hold on the service-free logic, parser and probe packages (`scripts/check_coverage.sh`). `coverage.out` and a summary are kept as the `coverage-receipt` artifact for 90 days. See [Frontend coverage](frontend-coverage.md#the-code-coverage-floor) for the web side. |
| `coverage-comment` | Posts the coverage summary on a pull request (`continue-on-error: true`) | Nothing: it is best-effort and outside `verify-all`. See [How the pipeline is built](#how-the-pipeline-is-built). |
| `web-build` | Typecheck, production bundle, bundle budget, and a build of the [control plane](glossary.md#control-plane) with the bundle embedded | The bundle compiles and embeds. It runs early so image jobs can wait on it. |
| `web` | `npm ci`, two audit gates, `prettier`, type-checked `eslint`, the frontend-coverage gate, and `npm run coverage` | The frontend lints, every capability has its declared web surface, and the coverage threshold holds. Audit exceptions are exact and expire. |
| `web-rendered-a11y` | Playwright in a pinned container: `npm run a11y:browser`, then `scripts/check_web_perf_budgets.mjs` | Every native route renders under light and dark at desktop and mobile widths. Browser-computed contrast, keyboard focus, focus-obscured and target size pass, and LCP (largest contentful paint) and INP (interaction to next paint) budgets hold for the J1 to J6 landing routes. The raw samples and route JSON are kept as the `web-route-a11y-performance-receipts` artifact. |
| `browser-worker` | The Playwright browser-synthetic worker in the official Playwright image | A real scripted login records timings and a failure screenshot. |
| `rca-eval` | The AI root-cause evaluation against 20 or more scenarios, through the planner, engine and synthesizer, on the deterministic builtin model | A blocking floor on answer accuracy and citation precision. The floor values live in the job and in `rca_eval` in the [product contract](contract/product-contract.json). The job also runs the release's own check, [`check_rca_release.py`](../scripts/check_rca_release.py): neither score may fall more than five points below the committed baseline. If quality regresses, the build fails. |
| `report-pdf` | `scripts/ci_report_pdf.py` with an independent PDF verifier | Reports render offline, with Unicode, and complete. |
| `device-live` | A loopback `snmpd` target and `scripts/device_snmp_live_ci.sh` | The real [SNMP](glossary.md#snmp) wire path works against a live target. The test is env-gated locally, and CI requires it to run. |
| `path-raw-live` | Linux namespaces and `scripts/path_raw_live_ci.sh` | The full traceroute path works with raw [ICMP](glossary.md#icmp) over a multi-hop fixture. The job fails if the privileged test skips. |

### 4. eBPF

Building and loading real BPF objects.

| Job | What it runs | What it proves |
| --- | --- | --- |
| `ebpf-kernel-matrix` | `vimto` boots a kernel under QEMU (a machine emulator) and runs the live tests | The BPF (Berkeley Packet Filter) programs load and attach (tracepoint and uprobes, one flush cycle) on real kernels. Static analysis cannot prove a program loads. Only a kernel's verifier can. |
| `ebpf-image-live` | Builds `deploy/docker/Dockerfile.ebpf`, copies out the binary and reads its Go build info | The shipped `probectl-ebpf-agent` image carries the live [CO-RE](glossary.md#co-re) (Compile Once, Run Everywhere) loader (built with `-tags=ebpf`), not the fixture replayer. |

**What `ebpf-kernel-matrix` runs.** Three matrix rows, all on the hosted
`ubuntu-latest` runner, all digest-pinned `ghcr.io/cilium/ci-kernels` images:

| Row | Kernel | Test |
| --- | --- | --- |
| `5.15` | 5.15 LTS (long-term support) | `TestLive` |
| `6.6` | 6.6 LTS | `TestLive` |
| `6.6-lockdown` | 6.6 LTS with kernel lockdown raised to INTEGRITY inside the VM | `TestLiveHardenedLockdown` |

The last row proves load and attach still work on a hardened kernel. The
matrix is x86_64 only. It runs under KVM (hardware-accelerated
virtualization), and a missing `/dev/kvm` is a hard CI error, not a green
skip.

**arm64 is compile-verified, not live-verified** (recorded in the comment
above the `ebpf-kernel-matrix` job in [`ci.yml`](../.github/workflows/ci.yml)). The matrix has no
arm64 row. `vimto` does not emulate across architectures, so an arm64 row
needed a self-hosted Linux/ARM64 runner with a `kvm` label. Without one the
job never left `queued`, a run with a job that never starts never reaches
`completed`, and `release.yml` polls for `completed`, so every tag timed out
with all other jobs green. The self-hosted arm64 runner described in some
older text does not exist in the workflow. [eBPF agent](ebpf-agent.md) says
what arm64 does and does not prove and how to restore the row.

The shipped agent also runs end to end in the `rest` lane of `integration`
(see [Integration suites](#integration-suites)), on the kernel of the hosted
`ubuntu-latest` runner (the `integration` job's `runs-on`), not the LTS pair above.

### 5. Real-infrastructure suites

These jobs start real [Postgres](glossary.md#postgres), Kafka, [ClickHouse](glossary.md#clickhouse) and other services.

| Job | What it proves |
| --- | --- |
| `cross-tenant-isolation` | The [tenant isolation non-negotiable](../CONTRIBUTING.md#non-negotiables), executed (`make test-isolation`). The posture of [RLS](glossary.md#rls), the database feature in which Postgres itself filters each query by [tenant](glossary.md#tenant), so buggy handler code cannot return another tenant's rows, and cross-tenant injection against a real Postgres over TLS with `sslmode=verify-full` (the client checks the server's certificate and hostname, as in production) and a real ClickHouse, including its row-policy DDL. It also provisions separate request and online-key logins, then runs the exact `key_online_roles` tests; the general integration shards lack those credentials and do not compile these dedicated tests. |
| `integration` | The broad integration suite, in eight lanes. Its companion jobs `integration-merge`, `integration-prefix`, `integration-proofs` and `integration-reconcile` are listed under [Integration suites](#integration-suites). |
| `e2e` | Black-box end-to-end test of the release control-plane image. It loads the verified amd64 image from `build-images`, runs it as `deploy/compose/probectl.yml` does (read-only non-root container, `verify-full` Postgres, session auth against a real Dex), signs in two tenants' admins, writes and reads tests and [alert](glossary.md#alert) rules over HTTPS, and fails on any cross-tenant visibility. Then it drives the enroll, [SVID](glossary.md#spiffe) and [mTLS](glossary.md#mtls) [canary](glossary.md#canary) path and two-tenant Kafka flow lanes. Kafka serves SASL_SSL (authenticated login over TLS) and the telemetry stores serve HTTPS ClickHouse. It sits inside `verify-all` because the nightly copy alone once went red for 19 nights unnoticed. |
| `e2e-fips` | The same test against the FIPS image, built in the job on x86, with `GODEBUG=fips140=only` (`make e2e-fips`). In that mode Go stops the process at the first algorithm FIPS 140-3 does not approve, and the control plane itself must report the validated module as enforced. |
| `first-data` | Runs `make first-data`, the first command in [Getting started](getting-started.md), on a clean runner and requires a measurement from the server-side test it creates. |
| `perf-smoke` | `make perf-smoke`: a cheap, repeatable ingest and pooled multi-tenant latency baseline. The first place a pooled-cardinality or RLS-cost regression would show. |
| `backup-drill` | Backup, wipe, restore. Nonce-marked rows and signed [WORM](glossary.md#worm) (write-once, read-many) evidence must survive a full database drop. |
| `failover-drill` | Kills the primary, promotes the streaming standby, and times the recovery time (RTO, the first successful write on the new primary) and the recovery point ([RPO](glossary.md#rpo-and-rto), the acknowledged rows lost). |
| `chaos-dependency-drill` | `make chaos-dependency-drill`: fills the real agent buffer cap, kills a helper process mid-message, and drops and restarts a loopback dependency, then prints the recovery counters. |
| `load-smoke` | `make load-test-smoke`: synthetic agents, real Kafka, the production consumers (retry and a dead-letter queue, where a message that keeps failing is parked for inspection instead of retried forever, plus cardinality caps), [Prometheus](glossary.md#prometheus) [remote-write](glossary.md#remote-write), ClickHouse flow storage, and tenant-scoped queries back out. The large-tier run is `make load-test TIER=L\|XL` on reference hardware and is human-scheduled. |
| `netbox-live` | NetBox tenant mapping composed with the product's RLS and retained-flow queries. |
| `nms-vendor-live` | Digest-pinned LibreNMS and Zabbix [API](glossary.md#api) and export bytes imported into two Postgres tenants. |

#### Integration suites

`integration` starts the control plane against real Postgres (TLS,
`verify-full`) and a remote-write Prometheus. Migrations are idempotent,
`/readyz` passes and the result pipeline round-trips. It builds `web/` and
embeds the real bundle as the release does, and installs the pinned Chromium,
because the real-stack receipts render the live control plane's UI
(`internal/testsupport.RenderUI`). An embedded placeholder or a missing browser
fails the job instead of skipping a rendered check. It starts Dex, a real [OIDC](glossary.md#sso) (OpenID Connect)
identity provider, under a per-run test [CA](glossary.md#ca)
([`scripts/ci_dex.sh`](../scripts/ci_dex.sh)) so the SSO receipt signs people in
through a real login.

The suite runs as eight matrix lanes planned by
[`scripts/ci_integration_shards.py`](../scripts/ci_integration_shards.py), each
on its own complete service stack:

| Lane | Packages |
| --- | --- |
| `control-a` | `internal/control`, the root names that match `^(?:Test\|Fuzz\|Example)[A-D]` (`-run`) |
| `control-b` | `internal/control`, every other root (`-skip` of the same pattern) |
| `flow` | `internal/flow` |
| `bgp` | `internal/bgp` |
| `device-flowstore` | `internal/device` and `internal/store/flowstore` |
| `canary-silo` | `internal/canary`, `ee/silo`, `internal/alert` and `internal/tenantlife` |
| `rest` | every other package of the main module |
| `test-module` | the separate `test` Go module |

The script refuses a package assigned twice, a named package that no longer
exists, and a workflow matrix that differs from its `LANES` table. Inside a
lane, packages keep `-p=1`, `-count=1`, the integration tags, the receipt skip
set and the cross-package coverage instrumentation. Coverage instrumentation is limited to the configured coverage packages that lane's test builds link. Each lane records its Go
JSON event metadata and the package plan it computed.

The `rest` lane also runs the shipped eBPF agent test
`TestShippedLiveEBPFAgentReachesOnlyItsTenant`. A step first generates the BPF
objects with the pinned toolchain. The test builds `probectl-ebpf-agent` with
`-tags ebpf`, grants the binary `CAP_BPF` and `CAP_PERFMON` (it does not run as
root) and runs it for two tenants in turn, each with its own mTLS identity. Real
[TCP](glossary.md#tcp-and-udp) connections from a marked process must come back from that tenant's
ClickHouse database through the API, the CLI and the rendered eBPF plane page,
and never from the other tenant's. A run with an agent ID the tenant never
registered must be refused.

The other four jobs split the work around the lanes:

| Job | Role |
| --- | --- |
| `integration-merge` | Required and unconditional. Downloads every lane's inventory from the same run, re-plans the package enumeration, and refuses a lane that drifted from the committed partition, ran a different package set, ran a test another lane ran, or carries a different SHA, run, attempt or toolchain. It merges the lanes into the `integration-broad-${sha}-${attempt}` layout and enforces the eight integration-coverage floors on the merged profile. The floors are listed in `scripts/check_integration_coverage.sh`; a failing floor names its package. The completeness gate accepts the lane form of `make test-integration` only in its exact form, with this job required by `verify-all`. |
| `integration-prefix` | Required and unconditional. Runs every positive and planted-omission control of `scripts/ci_interface_prefix_transport.py` on its own `verify-full` TLS stack, beside the lanes. It uploads the `interface-prefix-timing` artifact and writes no coverage profile, so the merged floors are unaffected. The manual `ci-speed-prefix-qualification.yml` trial can requalify this stack. |
| `integration-proofs` | Boots its own full stack (`verify-full` Postgres, Kafka, ClickHouse, [NATS](glossary.md#nats), Prometheus, Dex, the stock Collector, rendered UI and pinned Chromium) and runs the fourteen receipt steps in their original order. The router and selected-row artifacts keep their original names. Its classifier checks each full test and subtest name and event count and uploads metadata only. Raw proof logs are removed after classification, and when a root fails the physical dependency proof reports only exact test names and Go source locations as check annotations. |
| `integration-reconcile` | Requires both execution jobs. Downloads only artifacts from the same run, SHA and attempt, verifies the proof summary and both broad inventories agree, rejects a missing or repeated receipt test, a planted failure, or a missing completion, and uploads `integration-inventory-${sha}-${attempt}`. It stays red if either execution job is skipped, fails or omits an artifact. |

The receipt tests have an exact duplicate inventory in
[`scripts/ci_integration_proof_duplicates.json`](../scripts/ci_integration_proof_duplicates.json).
The broad job skips those roots with one anchored `go test -skip` pattern while
`integration-proofs` runs them. Both jobs must succeed. A source census refuses
a newly colliding skipped root in another package, since Go's `-skip` flag
cannot select a package.

### 6. Deploy and packaging

| Job | What it proves |
| --- | --- |
| `helm-gate` | The [Helm](glossary.md#helm) charts lint for every reference profile and keep the secure-by-default invariants: non-root read-only pod, NetworkPolicy, PodDisruptionBudget and autoscaler, HTTPS Service, probes and ingress backend, a required serving-certificate Secret, HSTS (the header that tells browsers to use only HTTPS) and no default credentials. Manifests pass `kubeconform -strict`, a chart that sets a secret-managed DSN (database connection string) without `database.url` renders for the [Terraform](glossary.md#terraform) and GitOps (Argo CD, Flux) paths, and the shipped compose file passes `docker compose config`. |
| `kyverno-admission` | The agent chart's [Kyverno](https://kyverno.io) (a [Kubernetes](glossary.md#kubernetes) admission policy engine) image-integrity policy on a real `kind` (Kubernetes in Docker) cluster (`scripts/kyverno_admission_smoke.sh`). The node image and the Kyverno chart are pinned by digest or sha256, and the registry and [cosign](glossary.md#sigstore) keys are created in the job. The two-step install is admitted. An unsigned digest, a digest signed by another key, a tag-only reference and an unsigned image in a mirror are denied at admission with the policy's message. A Kyverno that cannot answer refuses. The chart refuses to roll out before its policy is live and Ready, or while Kyverno's webhooks are gone. |
| `kubernetes-rollout` | A rollout verifies the image that agents in Kubernetes really run (`make e2e-kubernetes`). The release control image, the shipped agent chart and the live agent image run on two `kind` clusters, one per tenant. The approved image completes a wave, by its index and by its platform manifest. Another image with the same version, tokens of another cluster, another Pod or another audience, and stale evidence do not. Then the control-plane chart restarts two replicas while a client keeps asking, and no request may fail. |
| `one-server` | The download for [one server](server-install.md) on an empty machine, with the images of this build ([`one_server_drill.sh`](../scripts/one_server_drill.sh)): start, sign-in with an account of the server, an agent on another network, a router that is turned away and then let in, a restart of everything, a backup, the loss of everything, a wrong key, a damaged backup, a restore, and a company certificate that is renewed while the server runs. The durable production stack really starts here; `compose-render` only reads its files. |
| `trial` | What the homepage tells a visitor to do, on a computer that has nothing, with the images of this build ([`trial_drill.sh`](../scripts/trial_drill.sh)): unpack the trial, start it, send the samples, see its two sites reach each other where the kernel filters what crosses a bridge, go on with it from another folder, and take it away without a trace. `replay-release-install` runs the same on a published release. |
| `terraform-gate` | The Terraform module is `fmt`-clean and `terraform validate` passes on an example root that consumes it. |
| `compose-render` | Every shipped compose file renders under `docker compose config` (`scripts/check_compose_render.sh`, which starts nothing and runs the same on your machine). |
| `endpoint-package-standins` (own workflow) | Native macOS packages on Intel and Arm and Windows MSI packages for x64 and Arm64. Each hosted runner uses an ephemeral certificate to verify the executable and installer signatures. The release process uses platform-issued certificates, trusted timestamps and Apple notarization. |

### 7. Supply chain and artifacts

| Job | What it proves |
| --- | --- |
| `dependency-scan` | `govulncheck` over the Go dependencies, a current third-party license inventory, and a Trivy filesystem scan. Receipts are kept as `dependency-scan-receipts`. |
| `build-images` | Builds 13 images (the control plane in core and `ee` editions, the agents, the CLI, the Terraform provider, the BGP analyzer and the browser agent) for linux/amd64 and linux/arm64, and exports an Open Container Initiative (OCI) archive and a cached amd64 Docker archive for the jobs below. [CI qualification](build/ci-qualification.md#image-producers-and-consumers) holds the artifact contract. |
| `image-scan` | Trivy scans each built image for known vulnerabilities and blocks on fixable CRITICAL and HIGH findings, including the browser-agent. The job loads the exact amd64 archive that `build-images` produced and never rebuilds. It also runs the shipped browser worker's success and failure screenshot smoke. |
| `sbom` | Emits a CycloneDX software bill of materials ([SBOM](glossary.md#sbom)) of the Go module graph with `cyclonedx-gomod`, kept for 90 days. The job comment calls it informational, but `verify-all` still requires it to succeed. |

### 8. The umbrella

| Job | What it proves |
| --- | --- |
| `verify-all` | Every gate in its `needs:` block succeeded. [Main Ruleset](ops/branch-protection.md) explains the direct-push and release limits. |

`verify-all` depends on the 51 jobs listed in its `needs:` block, writes
`verify-all-summary.json` and uploads it as `verify-all-receipt` for 90 days.
It goes red and names every gate that was not `success`. Only for a scoped
advisory Dependabot run does it accept skipped jobs outside that area: the
always-on and area jobs must still succeed and no job may fail.

The three jobs outside `needs:` are `commitlint`, `dco` and `coverage-comment`.

## What a green pipeline proves

When `verify-all` is green for a commit, you have shown, on that exact commit,
that the code:

- compiles and passes lint in every mode (normal, core-only, FIPS, eBPF);
- passes unit, real-Postgres, real-ClickHouse and real-Kafka tests;
- keeps tenants isolated at the storage layer, enforced and tested;
- ships container images that pass the vulnerability scan, with an SBOM and
  SHA-pinned actions;
- did not drift its API spec, protobufs, SDKs or migrations, and keeps
  zero-downtime upgrade compatibility;
- holds the AI root-cause quality above its floor;
- survives a backup and restore and a primary failover.

It does not prove arm64 eBPF loads on a live kernel, does not prove a
Ruleset was active when the push landed, and does not cover the independent
workflows above (CodeQL, `security-scan.yml`, `endpoint-package-standins.yml`,
`nightly.yml`).

## Release gates

`release.yml` has its own gates and does not rely on pre-push branch checks. The
first job, `require-green-ci`, refuses a tag unless the latest `main` push
`ci.yml` run for that exact commit is green. PR and manual runs do not qualify.
The second, `completeness-release-gate`, decides what the capability
ledger allows: a `v0.*` tag with acknowledged gaps still publishes, and any
other tag with a gap is refused. [Releasing](releasing.md#the-completeness-gate)
is the home for both, with the full case table and the other release jobs.

## What the pipeline cannot self-apply

The approved direct-main path lands a push before its CI run finishes. CI
cannot pre-block that push. The active main Ruleset enforces signed,
non-rewritten history; `scripts/export-receipts.sh` checks its live state.
The release workflow requires an exact-SHA green main-push CI run before
publication. [Main Ruleset](ops/branch-protection.md) explains both boundaries.
