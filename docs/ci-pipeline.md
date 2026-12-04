# CI pipeline overview

A deeply-technical-ELI5 map of what happens **every time you push** — what runs,
why each gate exists, and what "green" actually proves. The source of truth is
`.github/workflows/ci.yml`; this doc explains it.

This page describes the contract of a green pipeline. It is not itself a claim
that today's branch is green. For buyer-facing or release-facing evidence, use
the actual workflow artifacts for the exact commit; after the July 1, 2026 audit
harness run, coverage, integration, isolation, and e2e proof remain current only
when their named gates have rerun green on that commit.

## When it runs

`ci.yml` triggers on **push to `main`** and on **every pull request**. On main,
its concurrency rule keeps one executing full run and one replaceable pending
run. A newer push replaces the pending run while the executing run reaches its
verdict. The workflow starts with only `contents: read` permission — it can
read the repo but not write to it, so CI cannot push to `main`.

Dependabot pull requests are advisory: dependency updates land on `main`,
where every job runs. `action-pins` classifies each run with
`scripts/ci_change_scope.py`. A Dependabot pull request whose changed files
all sit under `web/`, `browser-worker/` or `analyzer/` runs only that area's
jobs plus `secret-scan`, `dependency-scan`, `packaging-smoke` and `sbom`.
Every push, manual run, other author, mixed or unreadable change runs the
full workflow. The same script checks that each job's `if:` matches its area
map, so a job cannot silently drop out of the full run.

The repository has eight workflows. `ci.yml` rolls its own jobs into
`verify-all`; CodeQL and the independent security workflow also run on main
pushes and must be checked separately for build acceptance.

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `ci.yml` | main push, PR, manual | Required full build and test gate described here. |
| `codeql.yml` | main push, main PR, weekly, manual | Independent Go, JS/TS, Python and Actions analysis. |
| `security-scan.yml` | main push, weekly, manual | Independent CodeQL coverage and dependency/CVE evidence. |
| `endpoint-package-standins.yml` | matching main push or PR paths, manual | Native macOS and Windows endpoint package stand-ins. |
| `nightly.yml` | daily 03:17 UTC, manual | Black-box E2E, ingest benchmark and M-profile scale gate. |
| `release.yml` | `v*` tag push or manual tag dispatch | Release build, signing, the eBPF agent integrity proof (`scripts/release_ebpf_integrity.sh`) and publication after exact-SHA green CI. |
| `routing-transfer.yml` | manual only | Stock routing-transfer qualification. |
| `ci-speed-prefix-qualification.yml` | manual only | Nonrequired separate-stack prefix trial against a fully green `ci.yml` run on the same current main SHA. |

## The shape: fan-out, then one umbrella

A push is like sending the change through a checkpoint with **53 specialist
inspectors**, each examining one thing. A 54th job —
`verify-all` — is the supervisor: it `needs:` 50 of them, runs with
`if: always()`, writes a receipt artifact, and **fails loudly listing any
non-green gate**. It is the one status you actually watch: green `verify-all` =
the whole pipeline passed.

Three jobs sit outside the roll-up and report as their own checks: `commitlint`
and `dco` run only on pull requests (on a push to `main` they'd register as
"skipped" and falsely redden the umbrella), and `coverage-comment` is a
write-capable best-effort PR reporting job. If you turn on branch protection,
[`docs/ops/branch-protection.md`](ops/branch-protection.md) documents the exact
required-check set.

The guiding principle, visible throughout the repo: **every rule in the
[Non-negotiables](../CONTRIBUTING.md#non-negotiables) has a matching CI gate,
and the gates _execute_ the thing rather than just inspecting it** — they boot
real kernels, real databases, real Kafka, and drill real failovers.
Verification you ran, not verification you described.

## The jobs, by stage

### 1. Cheap gatekeeping — "is this change even well-formed?"

- **action-pins** — every GitHub Action is pinned to a commit SHA, not a moving
  tag, so a hijacked upstream action can't slip in; a second pass
  (`scripts/check_supply_pins.sh`) rejects `:latest` image tags and unpinned
  tool installs, and requires literal digests for scalar/nested job containers,
  service images, and matrix image values in the workflows (supply-chain).
- **secret-scan** — gitleaks, a scanner that pattern-matches every reachable
  git commit for anything _shaped_ like a credential (tokens, private keys,
  `key=value` passwords): nothing secret-shaped can be committed and then
  hidden by deleting it later. The deliberately fake secrets inside redaction
  tests and the exact historical OIDC fixture are allowlisted in
  `.gitleaks.toml`.
- **commitlint** — commit messages follow Conventional Commits (`feat(...)`,
  `fix(ci): ...`).
- **dco** — every commit carries a `Signed-off-by` (the Developer Certificate of
  Origin; what `git commit -s` adds).
- **no-devauth-in-release** — proves the dev-auth bypass is _physically absent_
  from a release binary (symbol + literal absence + a boot-time refusal of
  `PROBECTL_AUTH_MODE=dev`), and compiles a tagged build to confirm the check
  isn't vacuous.

### 2. Static checks — compile, lint, spec; no services yet

- **lint-go** / **lint-python** — gofmt + `go vet` + golangci-lint on Go, plus
  the repo's guard scripts (crypto primitives only via `internal/crypto`, no
  swallowed errors, hardened HTTP clients, no string-built SQL, unified TLS
  config); ruff/black on the BGP analyzer.
- **editions-gate** — enforces the editions boundary via `make editions-gate`:
  `scripts/check_editions_imports.sh` (self-tested) proves **core never imports
  `ee/`**, then the core-only build (`-tags probectl_core`) compiles and passes
  its tests with the `ee/` tree linked out entirely.
- **fips-gate** — the FIPS artifact (`-tags probectl_fips`, validated Go
  Cryptographic Module via `GOFIPS140`) builds, and its power-on self-test
  passes with the validated module active — the build is real, not just tagged.
- **proto** — `buf lint`, then **`buf breaking` against `main`** (the schemas
  are the agent/bus wire contract, so incompatible changes block the merge —
  see [CONTRIBUTING.md](../CONTRIBUTING.md#proto-schemas-are-append-only)), then
  regenerates and asserts the committed `*.pb.go` match the `.proto` files (no
  drift, no codegen poisoning).
- **openapi-gate** — every registered core `/v1` and provider `/provider/v1`
  route exactly matches its OpenAPI 3.1 spec, and every operation has a named
  CLI path or a reasoned none-by-design exception; no undocumented route or
  silent provider-CLI gap ships.
- **completeness-gate** — validates that every capability in the release
  catalog has concrete engine, binary, API, CLI, UI, docs, configuration,
  telemetry, real-stack, and migration evidence (or an explicit reasoned
  `none_by_design` cell, or an explicit not-done `gap` on a partial-evidence row).
  Gaps remain outside the reported spine-coverage count. Its planted negative self-test proves a missing cell
  turns the same production validator red, and CI retains deterministic HTML
  and JSON ledgers. See the [capability registry](../capabilities.yaml) and
  [release claim catalog](claims/release-catalog.json).
- **delivery-audit-gate** — exercises the signed delivery-receipt policy,
  exact-source/trusted-signer promotion rules, repository-only auditor boundary,
  and a planted fixture-only negative. The Docker-backed human-path run remains
  the explicit `make delivery-audit` workflow; this fast CI job proves its
  acceptance policy cannot silently accept test-only evidence.
- **docs-claims gate** — `scripts/check_docs_claims.sh SELFTEST &&
  scripts/check_docs_claims.sh` (also `make docs-claims-gate`) enforces the
  claim register: every capability claim in a governed surface is declared
  in `docs/claims/register.json` and bound to the code path that implements
  it and the gate/test that proves it (`scripts/claims_register_check.py`,
  both directions — an undeclared claim-shaped line fails, and a stale
  code/proof/surface binding fails), plus the migrated DOCS-S honest-claim
  properties. SELFTEST first proves the good fixture passes, then runs one
  negative fixture per DOCS-S label AND per REG-* register failure shape,
  so the gate cannot go vacuously green in either direction.
- **migration-gate** — DB migrations are additive / expand-only: it rejects
  destructive or blocking changes (drop column, column-type change, rename,
  adding `NOT NULL`) so release N's schema still works with N-1's code during a
  rolling upgrade.

### 3. Tests + coverage

- **test-go** — the Go unit suite across every workspace module, run with
  `-race` (Go's race detector: it catches two goroutines touching the same
  memory unsynchronized — the class of bug that stays invisible until
  production load), plus a fuzz smoke over the untrusted-input parsers
  (fuzzing = feeding a parser machine-mutated random inputs to find the
  crashes no human would think to type). The fuzz smoke discovers every Go
  `Fuzz*` target under `internal/`, and `make fuzz-policy` proves the scheduled
  nightly job is matrix-sharded so each target gets its own long budget instead
  of all targets sharing one timeout. This job also runs the
  backup-encryption/erasure gate, an agent-overhead bench smoke, and
  cross-compile checks (linux amd64+arm64; the endpoint agent additionally
  builds for macOS and Windows).
- **test-python** — the BGP analyzer's tests, installed from a hash-locked
  requirements file (which is itself checked against `pyproject.toml` for
  drift), with an 85% coverage floor.
- **coverage** — per-package statement-coverage **floors** on the service-free
  logic/parser/probe packages (`scripts/check_coverage.sh`); retains
  `coverage.out` + a summary (the per-function tail of `go tool cover -func`)
  as a downloadable receipt artifact
  (see [`docs/frontend-coverage.md`](frontend-coverage.md)).
- **web** — the frontend: typecheck, lint, production build, surface coverage,
  jsdom axe, theme-token, and no-hardcoded-token gates.
- **web-rendered-a11y** — a real Chromium accessibility and interaction-performance
  gate in the pinned Playwright container. It renders every native route under
  light and dark at desktop and mobile reference widths, checks browser-computed
  contrast, keyboard focus, focus-obscured, and target size, then records five
  fresh-context LCP/INP runs for every J1–J6 landing route. CI recomputes p75 and
  retains the route/theme/viewport and raw-sample JSON receipts.
- **browser-worker** — the Playwright browser-synthetic worker, run inside the
  official Playwright image (a real scripted login, timings + failure screenshot).

### 4. eBPF — building and loading real BPF objects

- **ebpf-kernel-matrix** — boots real LTS kernels (5.15 and 6.6) in QEMU — a
  machine emulator that runs a complete virtual machine, real kernel and all,
  inside the CI runner (driven by `vimto`) — and actually **loads + attaches**
  the BPF programs (tracepoint + uprobes, one flush cycle). Static analysis
  cannot prove a BPF program loads; only a kernel's verifier can. One matrix
  entry raises kernel lockdown to INTEGRITY inside the VM and proves
  load+attach still works on a hardened kernel. The matrix is **x86_64 only** and
  runs under KVM (hardware-accelerated virtualization) on the hosted Linux runners;
  missing `/dev/kvm` is a hard CI error, not a green skip. **arm64 eBPF is
  compile-verified, not live-verified** (decision D-13): vimto does not emulate
  cross-arch, so the arm64 row needed a self-hosted Linux/ARM64 runner with a `kvm`
  label. Without one the job never left `queued`, and a job that never starts means
  the RUN never reaches `completed` — which is what release.yml polls, so every tag
  timed out with all other jobs green. See docs/ebpf-agent.md for what arm64 does
  and does not prove, and how to restore the row.
- **ebpf-image-live** — the shipped `probectl-ebpf-agent` image must carry the
  _live_ CO-RE loader (CO-RE = Compile Once – Run Everywhere: the BPF object is
  relocated at load time to fit the running kernel's struct layouts), built
  from `Dockerfile.ebpf` and asserting `-tags=ebpf` — not the fixture replayer.
- **integration (`rest` lane): the shipped agent end to end** — the lane first
  generates the BPF objects with the same pinned toolchain, then
  `TestShippedLiveEBPFAgentReachesOnlyItsTenant` builds `probectl-ebpf-agent`
  with `-tags ebpf`, grants the binary the unit's two capabilities (`CAP_BPF`,
  `CAP_PERFMON`; it does not run as root) and runs it on the runner's own
  kernel for two tenants in turn, each registered as an eBPF collector with
  its own mTLS identity. Real TCP connections from a marked process must come
  back from that tenant's ClickHouse database through the API, the CLI and the
  rendered eBPF plane page, and never from the other tenant's. A third run
  with an agent id the tenant never registered must be refused. The kernel
  here is the hosted runner's (x86_64), not the LTS pair above.

### 5. Real-infrastructure suites — spin up actual Postgres / Kafka / ClickHouse

- **cross-tenant-isolation** — the
  [tenant-isolation non-negotiable](../CONTRIBUTING.md#non-negotiables),
  executed (`make test-isolation`): row-level-security posture (RLS is the
  Postgres feature where the _database itself_ filters every query by tenant,
  so even buggy handler code cannot return another tenant's rows) +
  cross-tenant injection against a real Postgres (over TLS,
  `sslmode=verify-full` — the client checks the server's certificate _and_
  hostname, like production) _and_ a real ClickHouse (including its row-policy
  DDL).
- **integration** — independently boots the control plane against real Postgres (TLS,
  `verify-full`) plus a remote-write Prometheus; migrations are idempotent,
  `/readyz` passes, the result pipeline round-trips — and the eight exact
  security-package integration-coverage floors in
  `scripts/check_integration_coverage.sh` hold (including 60% for
  `internal/store`). It builds `web/` and embeds the real
  bundle (as the release does) and installs browser-worker's pinned Chromium,
  because real-stack receipts render the live control plane's UI
  (`internal/testsupport.RenderUI`); the embedded placeholder or a missing
  browser fails the job rather than skipping a rendered leg. It also starts
  Dex, a real OIDC IdP, under a per-run test CA (`scripts/ci_dex.sh`), so the
  SSO receipt signs people in through a real login. The broad suite runs as eight
  matrix lanes planned by `scripts/ci_integration_shards.py`, each on its
  own complete stack: two complementary `internal/control` lanes (`-run`
  and `-skip` of one root pattern), `internal/flow`, `internal/bgp`,
  `internal/device` with `internal/store/flowstore`, `internal/canary`
  with `ee/silo`, `internal/alert` and `internal/tenantlife`, every other
  main-module package, and the `test` module. Inside a lane, packages keep
  `-p=1`, `-count=1`, integration tags, the receipt skip set and the
  cross-package coverage instrumentation, limited to the configured
  coverage packages that lane's test builds link. Each lane records its Go JSON
  event metadata and the package plan it computed; the recorder prints
  failing-test diagnostics without publishing successful verbose logs and
  fails the lane when Go tests or the inventory check fail.

  The receipt tests have an exact duplicate inventory in
  `scripts/ci_integration_proof_duplicates.json`. The broad job uses the same
  anchored `go test -skip` pattern for those roots while an independent job
  executes their receipts. Both jobs must succeed before the shared inventory
  is accepted.
- **integration-prefix** — required and unconditional. The interface-prefix
  process proof runs every positive and planted omission control of
  `scripts/ci_interface_prefix_transport.py` on its own verify-full TLS and
  required-service stack, beside the lanes rather than after one of them. It
  records each Go process's exact requested roots, child selector, wall time
  and exit code and uploads the exact-SHA `interface-prefix-timing` artifact;
  its positive and expected-failure classifiers are unchanged. It writes no
  coverage profile, so the merged floors are unaffected. Before it left the
  `rest` lane, where it added about 77 minutes after the lane's tests, the
  manual `ci-speed-prefix-qualification.yml` trial ran its stack on a separate
  runner against a fully green `ci.yml` run on the same main SHA and matched
  each requested root selector, positive process and planted-failure
  outcome. The trial stays available to requalify the stack.
- **integration-proofs** — boots its own full CI-equivalent stack, including
  verify-full TLS Postgres, Kafka, ClickHouse, NATS, Prometheus, Dex, the stock
  Collector, rendered UI and pinned Chromium. It runs all fourteen original
  receipt steps in their original order. The router and selected-row artifacts
  keep their original names. Its classifier checks
  each full test/subtest name and event count, then uploads metadata only;
  ephemeral raw proof logs are removed after classification. The physical
  dependency proof also reports only exact test names and Go source
  locations as check annotations when a root fails; its runner-local
  verbose output is not uploaded.
- **integration-reconcile** — requires both execution jobs. It downloads only
  artifacts from the same workflow run, SHA and attempt; verifies that the
  complete proof summary and both broad module inventories agree on that
  context; rejects a missing or repeated receipt test, planted failure,
  broad test or package completion; and uploads the original
  `integration-inventory-${sha}-${attempt}` artifact name. It stays red if
  either execution job is skipped, fails or omits a required artifact. A
  source census refuses a newly colliding skipped root in another package,
  since Go's `-skip` flag cannot select a package. `verify-all` requires all
  three jobs. The services, profile instrumentation and eight floors are
  unchanged.
- **integration-merge** — required and unconditional. It downloads every
  lane's inventory from the same run, re-plans the lanes' common package
  enumeration and refuses a lane that drifted from the committed
  partition, executed a different package set, ran a test another lane
  ran, or carries a different SHA, run, attempt or toolchain. It merges
  the lanes into the original `integration-broad-${sha}-${attempt}`
  layout and enforces the eight floors on the merged coverage profile.
  The completeness gate accepts the lane branch of `make test-integration`
  only in its exact form, with this job required by `verify-all`.
- **perf-smoke** — a cheap, repeatable latency/throughput baseline; the first
  place a pooled-cardinality or RLS-cost regression would surface.
- **backup-drill** — backup → wipe → restore actually runs; nonce-marked rows
  must survive a full database drop.
- **failover-drill** — kills the primary, promotes the streaming standby, and
  times RTO (first write on the new primary) / RPO (acked rows lost).
- **load-smoke** — synthetic agents → real Kafka → the production consumer
  (retry/DLQ — a dead-letter queue, where a message that repeatedly fails
  processing is parked for inspection instead of retried forever or silently
  dropped — plus cardinality caps) → Prometheus remote-write → tenant-scoped
  PromQL, end to end.

### 6. AI quality

- **rca-eval** — a **blocking** evaluation of the AI root-cause analysis against
  fixtures, with quality floors (0.85 / 0.85). If RCA quality regresses, the build
  fails — the AI is held to a measured bar, not just "it compiled."

### 7. Deploy / packaging config

- **helm-gate** — the Helm charts lint for every reference profile and uphold
  the secure-by-default invariants (non-root/read-only pod,
  NetworkPolicy/PDB/HPA, HTTPS Service/probes/ingress backend, required serving
  certificate Secret, HSTS, and no default credentials); the manifests are
  schema-validated with `kubeconform`, the GitOps (ArgoCD/Flux) manifests are
  checked, and the shipped compose file must pass `docker compose config`.
- **kyverno-admission** (RTO-12) — the agent chart's Kyverno image-integrity
  policy on a real cluster (`scripts/kyverno_admission_smoke.sh`): a kind node
  image and Kyverno chart pinned by digest/sha256, a run-time TLS registry and
  cosign keys. The two-step install is admitted; an unsigned digest, a digest
  signed by another key, a tag-only reference and an unsigned image in a
  mirror are denied at admission with the policy's message; a Kyverno that
  cannot answer refuses; the chart refuses to roll out before its policy is
  live and Ready, or while Kyverno's webhooks are gone.
- **terraform-gate** — the Terraform module is `fmt`-clean and `terraform
validate`s via an example root that consumes it.
- **endpoint-package-standins** runs independently on endpoint packaging
  changes. It builds native macOS packages on Intel and Arm and Windows MSI
  packages for x64 and Arm64. Each hosted runner uses an ephemeral certificate
  to verify the executable and installer signatures. The release process uses
  platform-issued certificates, trusted timestamps and Apple notarization.

### 8. Supply chain & artifacts

- **dependency-scan** — vulnerability scan of the dependency graph.
- **build-images** — builds the multi-arch container images.
- **image-scan** — scans those built images for known vulnerabilities.
- **sbom** — emits a software bill of materials for the build.

### 9. The umbrella

- **verify-all** — depends on the gates above, writes `verify-all-summary.json`
  as a receipt, and goes red listing any gate that wasn't green. This is the
  single signal of overall pipeline health. Only for a scoped advisory
  Dependabot pull request does it accept skipped jobs outside that area; the
  always-on and area jobs must still succeed and no job may fail.

## What a green pipeline proves

When `verify-all` is green for a commit, you've demonstrated — _on that exact
commit_ — that the code:

- compiles and passes lint in every mode (normal, FIPS, eBPF);
- passes unit, real-Postgres, real-ClickHouse, and real-Kafka tests;
- keeps tenants isolated at the storage layer (RLS, enforced and tested);
- ships container images that scan clean, with an SBOM and SHA-pinned actions;
- didn't drift its API spec, protobufs, or migrations, and keeps zero-downtime
  upgrade compatibility;
- holds the AI's root-cause quality above its floor;
- survives a backup/restore and a primary failover.

That is a heavier pipeline than most projects run — closer to what a regulated
enterprise expects — which matches where probectl is aimed (sovereign,
multi-tenant, source-available).

## What the pipeline cannot self-apply

Branch-protection _enforcement_ (making GitHub refuse to merge a red PR) is a
server-side repository setting, not something a workflow in the tree can turn
on. Until an admin configures it, every check above is advisory at the merge
button — the recommended ruleset (require `verify-all` plus the two additional
required checks outside its roll-up, `commitlint` and `dco`) and the one-time
console steps are in
[`docs/ops/branch-protection.md`](ops/branch-protection.md). The release path
has its own independent backstop either way: `release.yml` refuses to publish a
tag whose commit lacks a green `ci` run or whose strict capability ledger is
below 100% spine coverage.
