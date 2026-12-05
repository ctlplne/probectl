# Development

This is the orientation page for building, testing, and contributing to probectl
from source. It tells you what toolchain to install, how the repo is laid out as a
Go workspace, which `make` target does what, and which CI gates your change has to
pass. If you just want to _deploy_ probectl, see [`install.md`](install.md)
instead.

## Toolchain

Install these once. Exact pinned versions for the tools probectl installs for you
(golangci-lint, buf, the protobuf plugins) live at the top of the
[`Makefile`](../Makefile) and are fetched by `make tools` / `make proto-tools` —
you do not pin them yourself.

| Tool            | Version              | Used for                                                                                          |
| --------------- | -------------------- | ------------------------------------------------------------------------------------------------- |
| Go              | 1.26.11 (exact)      | control plane, agents, CLI (the patch is pinned — see [`build/toolchain.md`](build/toolchain.md)) |
| Python          | 3.11+ (CI runs 3.12) | the BGP analyzer (`analyzer/`)                                                                    |
| Docker + Buildx | recent               | dev stack + multi-arch images                                                                     |
| golangci-lint   | v2.12.2              | Go linting (installed via `make tools`)                                                           |
| buf             | v1.50.0              | protobuf lint + codegen (installed via `make proto-tools`)                                        |

The web build uses Node 26/npm 11 and Tailwind CSS 4, with the dedicated
`@tailwindcss/postcss` adapter. Use `scripts/web_npm.sh` to generate the lock
with the digest-pinned build image, then prove a fresh `npm ci`. Semantic
utilities live in `web/src/styles/theme.css` and resolve the runtime tokens in
`tokens.css`; the reset and global element rules stay in the base cascade layer
so component utilities can override them. The shared keyboard-focus rules stay
unlayered so outline utilities cannot hide the focus indicator. A narrow
PostCSS transform emits literal semantic-token opacity tints as equivalent
HSL alpha colors, which the pinned rendered contrast checker can measure;
arbitrary color mixes remain unchanged. Add custom class groups only through
`web/src/lib/cn.ts`. The CSS build regression and rendered accessibility gate
cover both themes and preserve class-based dark mode and density controls.

Tailwind 4 requires Safari 16.4+, Chrome 111+, or Firefox 128+ because its
generated CSS uses modern browser features. See the
[upstream upgrade guide](https://tailwindcss.com/docs/upgrade-guide).

> The Go version is pinned to the _exact patch_ (`1.26.11`), not a loose `1.26`.
> That is intentional — it keeps `govulncheck`'s standard-library scan honest and
> keeps the FIPS build working under `GOTOOLCHAIN=local`. Details:
> [`build/toolchain.md`](build/toolchain.md).

Two terms from that table that recur on this page: a **linter** is a program
that reads source code and flags suspicious-but-compiling constructs — the
compiler answers "does it build?", the linter answers "will it bite?" —
golangci-lint being Go's standard meta-linter (it runs many individual linters
as one). **Protobuf** is the typed binary wire format probectl's agents and
bus speak (schemas live in `proto/`), and **buf** is the tool that lints those
schemas and drives the Go code generation from them.

## Go workspace & modules

A Go **module** is a versioned unit of Go code with its own dependency
manifest (`go.mod`); a **workspace** (the [`go.work`](../go.work) file) tells
the Go tool to build several modules side-by-side from local source, as if
they were one project. Picture two workshops sharing one driveway: tools and
work-in-progress roll freely between them while each keeps its own inventory
list — and when a product ships, only that workshop's own list counts. The
repo is a workspace tying together two modules:

- **`.`** — the primary module `github.com/ctlplne/probectl` (`cmd/`,
  `internal/`, `pkg/`). Production code and unit tests live here.
- **`./test`** — the black-box integration harness. Kept as a _separate_ module on
  purpose: its heavy, test-only dependencies stay out of the main module's
  `go.mod`/`go.sum`, so production builds never pull them. These tests talk to
  services over the wire, not through `internal/`.

`make` commands that span modules iterate both (the `GO_MODULE_DIRS` loop in the
`Makefile`). Production builds use each module's own `go.mod`; the workspace is a
local/CI convenience.

## Make targets

Run `make help` for the authoritative, self-documenting list. The ones you'll
reach for most:

| Target                             | What it does                                                                                                                    |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `make build`                       | Build all binaries into `./bin` (version stamped via `-ldflags`)                                                                |
| `make build-cross`                 | Cross-compile every binary for linux amd64 + arm64 (smoke)                                                                      |
| `make run`                         | Run `probectl-control` locally                                                                                                  |
| `make test`                        | Unit tests across all workspace modules (`-race`)                                                                               |
| `make test-performance`            | Isolated uninstrumented ingest, hot-path, flow-decode, eBPF-pipeline, and topology wall-clock smoke budgets                        |
| `make test-isolation`              | Cross-tenant isolation gate (`-tags=isolation`)                                                                                 |
| `make test-integration`            | Integration tests (`-tags=integration`; needs a DB / dev stack)                                                                 |
| `make test-python`                 | `pytest` for the analyzer (incl. Hypothesis property tests)                                                                     |
| `make cover-gate`                  | Per-package coverage floor on service-free packages (`scripts/check_coverage.sh`)                                               |
| `make audit-verify-gate`           | Validate repaired audit appendices, whole-run coverage summary, and citation fabrication metrics                                |
| `make completeness-gate`           | Validate all capability wiring cells, self-test the gate, and render deterministic HTML/JSON ledgers                            |
| `make interop-offline`             | Hermetic offline protocol-fixture replay for OTLP, Prometheus remote-write, flow, device, and BGP MRT protocols                 |
| `make interop-stock-offline`       | Strict stock-client proof gate; requires pinned stock executables or stock-emitted artifacts for every required protocol family |
| `make fuzz-smoke`                  | Run each Go fuzz target briefly to catch crashers                                                                               |
| `make lint`                        | `lint-go` + `lint-python`                                                                                                       |
| `make fmt`                         | Auto-format Go (`gofmt`) and Python (`ruff check --fix`, `black`)                                                               |
| `make sdk`                         | Generate Go + TypeScript REST SDKs from `internal/control/openapi.json`                                                         |
| `make sdk-gate`                    | Regenerate REST SDKs, fail on drift, and compile the generated Go SDK sample                                                    |
| `make proto`                       | `buf lint` + generate Go (+ gRPC) from `proto/`                                                                                 |
| `make proto-tools`                 | Install protobuf codegen tools (buf + Go plugins, pinned)                                                                       |
| `make migrate`                     | Apply DB migrations via `probectl-control migrate`                                                                              |
| `make vuln`                        | `govulncheck` over Go dependencies                                                                                              |
| `make images`                      | Multi-arch (`amd64`/`arm64`) images for every component                                                                         |
| `make compose-up` / `compose-down` | Start / stop the local dev dependency stack                                                                                     |
| `make tools`                       | Install pinned dev tools (golangci-lint)                                                                                        |
| `make ci`                          | `lint` + `test` + `test-isolation` + `completeness-gate` (the core gates locally)                                                |

Generated Go SDK optional boolean fields use `*bool` to preserve three states:
`nil` omits the field and lets the API apply its default, `sdk.Bool(false)` sends
an explicit false, and `sdk.Bool(true)` sends true. For example, create a disabled
test by setting `Enabled: sdk.Bool(false)` in `sdk.TestRequest`. Callers migrating
from plain boolean fields must wrap assignments with `sdk.Bool`; when reading
an optional boolean, check for nil before dereferencing it. Required booleans
remain plain `bool`. This does not change the JSON API or TypeScript types.

The central browser API client and generated TypeScript SDK buffer JSON only
through `web/src/api/response.ts`: successful responses are capped at 32 MiB
and error envelopes at 1 MiB, with the stream canceled on the first byte past
the limit. Branding and the API-docs JSON/executor use the same reader.
Intentional artifact downloads remain streaming and do not use this helper.

> `make ci` runs the **core** gates fast and locally. It is _not_ the full CI
> suite — the integration, isolation-against-real-DBs, eBPF-kernel-matrix,
> coverage, and supply-chain gates run in GitHub Actions (next section). Most
> per-surface gates have an identically-named `make` target you can run
> yourself: `editions-gate`, `fips-gate`, `openapi-gate`, `completeness-gate`, `sdk-gate`, `migration-gate`,
> `helm-gate`, `gitops-gate`, `terraform-gate`, `cover-gate`, `interop-offline`, `perf-smoke`,
> `e2e`, `journey-e2e`, `test-integration-isolated`, `evidence-receipt-gate`, `release-claim-gate`
> (the last four are release/nightly or `make lint` bundles run locally, not per-PR CI jobs).

### Reproducing an `ebpf-kernel-matrix` failure locally

The matrix boots real kernels under QEMU with KVM, which a Mac does not have.
`make ebpf-kernel-lane KERNEL=<5.15|6.6|image-ref> [RUN=<go test -run regex>]`
runs the same `go test -tags ebpf -exec vimto` step in a Docker container with
QEMU's software emulation instead (`VIMTO_DISABLE_KVM=1`). It generates the BPF
objects with the pinned toolchain first when they are missing (`GEN=1` forces
it); they are gitignored, so delete them before committing. On an arm64 host the
row maps to the arm64 build of the same ci-kernels series, since the CI pins are
amd64-only. Expect seconds per boot and about two minutes for the whole
`TestLive` set; the run keeps one core busy while it lasts. See
[eBPF agent → Kernel-matrix CI](ebpf-agent-build.md#kernel-matrix-ci).

## CI jobs (`.github/workflows/ci.yml`)

The CI job names are a **contract** — every pull request runs them, and they are
how a change earns its way to `main`. A **gate** is a job that must conclude
green before the change may proceed: each one defends a specific invariant, so
the table below doubles as a list of the things probectl refuses to break.
This is the full list; `ci.yml` is the source of truth.

| Job                      | Gate                                                                                                                                                                                                                             |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `action-pins`            | every workflow action is commit-SHA-pinned + supply-pin checks + the self-tested workflow-permission boundary (a job that executes PR code cannot also hold write authority)                                                     |
| `secret-scan`            | gitleaks over every reachable git commit (`fetch-depth: 0`, `gitleaks git --log-opts=--all`); `.gitleaks.toml` allow-lists only deliberate test fixtures and exact historical false positives                                    |
| `no-devauth-in-release`  | the dev-auth bypass is **physically absent** from release binaries — symbol + literal absence, and the binary refuses `PROBECTL_AUTH_MODE=dev` at boot                                                                           |
| `lint-go`                | `gofmt` + `go vet` + `golangci-lint` + crypto/editions/SQL/TLS import guards                                                                                                                                                     |
| `lint-python`            | `ruff check` + `black --check`                                                                                                                                                                                                   |
| `editions-gate`          | `ee/` import guard + the core-only build/test (`-tags probectl_core`)                                                                                                                                                            |
| `packaging-smoke`        | package/install smoke checks stay wired                                                                                                                                                                                          |
| `fips-gate`              | FIPS artifact builds + power-on self-test passes                                                                                                                                                                                 |
| `test-go`                | unit tests (`-race`) + backup/erasure tests + **fuzz smoke** (parsers must not crash) + bench smoke + cross-compile (incl. the endpoint agent's Linux/macOS/Windows builds)                                                      |
| `report-pdf`             | offline Unicode PDF, complete 4,000-row output, omission-control assertions, independent Poppler extraction/page bounds and PDF page images with an offline bundled-font Chromium reference |
| `device-live`            | live SNMP/device telemetry smoke                                                                                                                                                                                                 |
| `nms-vendor-live`        | live LibreNMS and Zabbix fixture import through two tenant-scoped reviews on real PostgreSQL; source rule delivery remains inert                                                                                                    |
| `netbox-live`           | real NetBox tenant mapping, fresh ownership refusal and read-only source proof over verified TLS; independently required alongside integration                                                                                       |
| `path-raw-live`          | live raw-socket path probe smoke                                                                                                                                                                                                 |
| `rca-eval`               | the AI root-cause eval set through the real pipeline; **blocking** floors: answer accuracy ≥ 0.85, citation precision ≥ 0.85                                                                                                     |
| `coverage`               | per-package coverage floor on service-free packages (`make cover-gate`)                                                                                                                                                          |
| `coverage-comment`       | best-effort PR comment from a bounded coverage-summary artifact; this write-capable job depends on `coverage`, performs no checkout, and executes no repository code                                                             |
| `test-python`            | analyzer `pytest` (incl. Hypothesis property tests) + hash-lock drift refusal                                                                                                                                                    |
| `browser-worker`         | the Playwright synthetic worker: real-browser scripted-login smoke inside the official Playwright image                                                                                                                          |
| `openapi-gate`           | specs are valid OpenAPI 3.1, registered core `/v1` plus provider `/provider/v1` routes exactly match them, and every operation has a named CLI path or governed none-by-design exception                                         |
| `completeness-gate`      | all release-catalog capabilities have validated wiring evidence, a reasoned none-by-design cell, or a visible partial-evidence gap that does not count as coverage; HTML/JSON ledgers are retained                                  |
| `delivery-audit-gate`    | signed exact-source receipt semantics, out-of-band signer trust, repository-only auditor packaging boundary, and planted fixture-only rejection                                                                                |
| `sdk-gate`               | REST SDKs regenerate from `internal/control/openapi.json` without drift, and the generated Go SDK sample compiles against `ListTests`                                                                                            |
| `migration-gate`         | expand/contract migrations only — rejects destructive/blocking schema changes                                                                                                                                                    |
| `helm-gate`              | chart hardening for every profile + the agent chart (`make helm-gate`), kubeconform on the rendered charts, GitOps manifest validation (`make gitops-gate`), compose config validation                                           |
| `kyverno-admission`      | `scripts/kyverno_admission_smoke.sh`: the agent chart's image-integrity policy on a real kind + pinned Kyverno cluster — two-step install admitted; unsigned, other-key, tag-only and mirrored-unsigned images denied; Kyverno down refuses |
| `terraform-gate`         | `terraform fmt -check` + `terraform validate` of the module's example root                                                                                                                                                       |
| `ebpf-kernel-matrix`     | the BPF programs **load and attach** on real LTS kernels (5.15/6.6 plus a lockdown-hardened entry) booted under QEMU/KVM on amd64 and on the self-hosted Linux/ARM64 `kvm` runner; missing KVM is a CI failure, not a green skip |
| `ebpf-image-live`        | the shipped eBPF-agent image is the live `-tags ebpf` build, not the fixture replayer                                                                                                                                            |
| `e2e`                    | black-box e2e against the release control-plane image in `session` auth (real Dex OIDC) over HTTPS, with verify-full Postgres, SASL_SSL Kafka and HTTPS ClickHouse read through the reader login: two tenants' writes and reads, fails on any cross-tenant visibility |
| `first-data`             | `make first-data`, the documented first command, on a fresh runner: builds and starts the evaluation stack, enrolls a canary over mTLS, and requires a result from the server-side test it creates                               |
| `cross-tenant-isolation` | **permanent** tenant-isolation gate (a [non-negotiable](../CONTRIBUTING.md#non-negotiables)), against real Postgres (TLS) + ClickHouse                                                                                           |
| `integration`            | migrations are idempotent + `/readyz` passes + result pipeline, against a real Postgres + Prometheus                                                                                                                             |
| `integration-proofs`     | fourteen exact positive, tenant-isolation and planted-failure receipt steps on a separate verify-full TLS stack, with original router and selected-row artifacts                                                                |
| `integration-reconcile`  | fails closed unless the proof summary and both broad module inventories match the same SHA, run ID and attempt, then retains the original inventory artifact                                                                       |
| `integration-merge`      | every lane ran the committed total partition; merged inventory and the eight floors on merged coverage                                                                                                                               |
| `integration-prefix`     | every interface-prefix positive and planted omission control on its own verify-full TLS and required-service stack, with the exact-SHA process timing artifact                                                                     |
| `perf-smoke`             | ingest baseline + pooled multi-tenant query-latency smoke                                                                                                                                                                        |
| `backup-drill`           | the backup → wipe → restore drill executes against real stores                                                                                                                                                                   |
| `failover-drill`         | timed kill-the-primary → promote-the-replica drill (RTO/RPO measured)                                                                                                                                                            |
| `chaos-dependency-drill` | dependency chaos injects agent-buffer disk pressure, a disposable control-plane pod kill, dependency outage, memory pressure, and prints recovery counters                                                                       |
| `load-smoke`             | S-tier full-stack load smoke through real Kafka + Prometheus + ClickHouse                                                                                                                                                        |
| `proto`                  | `buf lint` + `buf breaking` vs `main` (additive-only wire contract) + generated-code drift                                                                                                                                       |
| `web-build`              | early frontend typecheck, production bundle and performance budgets, plus release control compilation with the real embedded UI                                                                                                      |
| `web`                    | lint + the frontend surface-coverage gate + jsdom axe/theme/no-hardcoded-token gates + `npm audit` + complete frontend tests and coverage                                                                                               |
| `web-rendered-a11y`      | rendered Chromium route/theme/viewport accessibility plus J1–J6 LCP/INP and bundle-budget gates; writes JSON receipts under `receipts/web-ux/`                                                                                   |
| `dependency-scan`        | `govulncheck` + Trivy filesystem scan (**vulnerabilities only**)                                                                                                                                                                 |
| `image-scan`             | Trivy image scan (**vulnerabilities only**)                                                                                                                                                                                      |
| `build-images`           | multi-arch image build for every component (Buildx + QEMU)                                                                                                                                                                       |
| `commitlint`             | Conventional Commits (pull requests only)                                                                                                                                                                                        |
| `dco`                    | every commit carries a `Signed-off-by` trailer (pull requests only)                                                                                                                                                              |
| `sbom`                   | CycloneDX SBOM (a **software bill of materials** — the machine-readable parts list) of the Go module graph, retained 90 days (informational, not a merge gate)                                                                   |
| `compose-render`         | every shipped compose file renders with `docker compose config`                                                                                                                                                                  |
| `verify-all`             | the umbrella check: red unless every verification job it depends on concluded green — the gates are wired in series, like a strand of old holiday lights: one dark bulb darkens the whole strand                                 |

### Frontend design loop (no backend required)

`cd web && npm run dev:fixtures` starts the Vite dev server with a **dev-only**
middleware that answers `/v1` and `/branding` from the same read-only fixture
catalog the unit suite renders (`web/src/test/fixtureApi.ts`) — hot reload for
design/UI iteration with no control plane, database, or IdP on the laptop.
Open `http://localhost:5173/ui/` and every screen renders signed in as the
obviously-fake fixture operator; edits to components, tokens, or the fixture
catalog itself reload live. Every response carries `x-probectl-fixture: 1`.
Flow fixture responses honor the workspace grouping, filters, and limits, so
contributor pivots exercise the same request/response behavior as the real API.

This changes the laptop, not the product: the plugin (`web/dev/`) is
`apply: 'serve'` so a production build never evaluates it, it is inert without
`PROBECTL_WEB_FIXTURES=1`, and the shipped SPA still hard-requires the real
backend session (plain `npm run dev` keeps proxying `/v1` to `localhost:8080`).

`npm run dev:fixtures:cold` serves the same loop on the **install-day**
profile: the data endpoints answer as a freshly deployed control plane before
any agent enrolls (empty lists, truthful producer flags). Use it to design and
regression-check the first thirty minutes; the cold states are pinned by
`src/test/first-touch-cold.test.tsx`, and cold empty surfaces offer the
isolated sample tour as a secondary next step.
It is the interactive sibling of the CI review proxies
(`scripts/web_dashboard_fixture.mjs`, `scripts/web_rollout_fixture.mjs`). For
an interactive login against a real control plane instead, use the Dex demo
overlay in [`../deploy/compose/README.md`](../deploy/compose/README.md).

For the rendered Chromium accessibility/performance gate, `cd web && npm run a11y:browser`
uses a local Chrome/Chromium binary or the Playwright browser cache. On a fresh
machine, use `make web-rendered-a11y` from the repo root instead; it runs the
same digest-pinned Playwright container as CI's `web-rendered-a11y` job and does
not require a local browser install. `PROBECTL_PLAYWRIGHT_IMAGE` overrides the
image for mirrored or air-gapped environments. `PROBECTL_A11Y_THEMES` overrides
the theme matrix (default `light,dark`, which is the whole shipped matrix; e.g.
`dark` alone to narrow a local run). The container wrapper validates and
forwards the same value to the browser process; unknown or empty theme names
fail closed before Docker starts.

> **Trivy is vulnerability-only here, by design.** Secret scanning is the separate
> `secret-scan` job (gitleaks), which owns the `.gitleaks.toml` allow-list for the
> deliberate fake secrets inside redaction tests. Trivy can't see that allow-list,
> so pointing it at secrets would re-flag those intentional fixtures — hence
> `scanners: vuln` in both Trivy jobs.

Two more workflows run outside the pull-request loop: **`nightly.yml`** (a scheduled
copy of the black-box e2e via `make e2e` — the per-push one is the `e2e` job
above — ingest benchmarks, and the M-profile scale-gate regression guard, too
slow to run per-PR) and
**`security-scan.yml`** (weekly `govulncheck` / `npm audit` / Trivy with
retained evidence artifacts; Trivy fails on High/Critical findings, so a
newly-disclosed serious CVE in an _unchanged_ pin still goes red on its own).

CI itself cannot make merges blocking — that is **branch protection**, a GitHub
repository setting documented in
[`ops/branch-protection.md`](ops/branch-protection.md). Independently of it, the
release pipeline refuses to publish any tag whose CI run isn't green (see
[`releasing.md`](releasing.md)).

## Testing layers

probectl tests in layers, fast-to-slow, each catching a different class of bug —
sieves of decreasing mesh, where each pass is slower and catches what the
previous mesh let through. The vocabulary: a **unit test** runs a function
in-process with no real services — fast, deterministic, repeatable anywhere.
An **integration test** talks to the real thing (a live Postgres, a real
Kafka broker) over the wire, catching the bugs that only exist where two
systems meet. The **race detector** (`-race`) instruments the test binary so
that two goroutines touching the same memory without synchronization fail the
run on the spot, instead of corrupting state in production some Tuesday. And a
**build tag** (`-tags=integration`, `-tags=isolation`) is a compile-time label
on a file: tagged tests exist only when the tag is passed, which is how the
slow, service-needing suites stay out of the default fast path.

### Local test DSNs (documented dev-only plaintext)

Integration and isolation tests fall back to `sslmode=disable` DSNs (**data
source names** — database connection strings)
**only when `PROBECTL_DATABASE_URL` is unset** — the local-dev convenience path
against the `test/` compose stack. CI never uses those fallbacks: every DB-backed
job starts Postgres with TLS under a per-run test CA and connects
`sslmode=verify-full` (`scripts/ci_pg_tls.sh`), the production posture. The shipped
deploy recipes are `sslmode=require` or stricter.

- **Unit** (`make test`, `-race`) — hermetic (no real services, everything
  in-process), table-driven (one test body run over a table of cases); the
  default fast path.
- **Integration** (`make test-integration`, `-tags=integration`) — against real
  Kafka (in-process kfake), Postgres, ClickHouse, and Prometheus, plus in-process
  HTTPS/DNS servers and loopback sockets for the probes. The DNS/HTTP/TLS canary
  behavior (success / 5xx / slow / expired-cert / DNSSEC-bogus) lives here.
  Real-stack receipts with a rendered-UI leg render the live control plane in
  Chromium (`internal/testsupport.RenderUI`), so they need the real web bundle
  embedded — `npm --prefix web run build && cp -R web/dist/. internal/webui/dist/`
  before the run (CI does this) — and browser-worker's Playwright with a
  Chromium (`npx playwright install chromium` there, or point
  `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` at a local one). The SSO receipt also
  needs a real IdP: `scripts/ci_dex.sh <dir>` starts Dex on
  `https://localhost:5556/dex` under a throwaway CA and writes its
  `PROBECTL_TEST_DEX_*` settings to `<dir>/env` (`set -a; . <dir>/env; set +a`).
  Receipts that must exercise the production wiring itself (the bus lane
  supervisor, the silo router and provisioner, the OTLP listeners, the
  least-privilege serve login) boot the shipped binaries with
  `internal/testsupport/shipped`: it builds `probectl-control`, with a throwaway
  license key baked in the way a release bakes the real one, and
  `probectl-agent`; migrates a fresh database with the privileged login and
  serves it with a least-privilege one; and needs the same IdP, Chromium and web
  bundle plus the dev stack's Kafka, ClickHouse and Prometheus
  (`PROBECTL_TEST_KAFKA`, `PROBECTL_TEST_CLICKHOUSE_URL`, `PROBECTL_PROM_URL`).
- **Fuzz** (`make fuzz-smoke`) — **fuzzing** feeds a parser thousands of
  mutated, adversarial inputs hunting for the one that crashes it. The Go fuzz
  targets cover the untrusted-input parsers and tenant-bound ingest invariants.
  `scripts/list_fuzz_targets.sh` discovers every `Fuzz*` target under
  `internal/` and, when present, `ee/`, so adding a fuzz function automatically
  puts it in PR smoke and the nightly matrix. The invariant is "never panic",
  and tenant-sensitive paths must additionally never publish a tenant-less event
  under fuzzing — the fail-closed tenancy rule (see the
  [non-negotiables](../CONTRIBUTING.md#non-negotiables)). CI runs a short smoke;
  nightly runs each target in its own long-budget shard. A target calibrated in
  `docs/fuzz/nightly_budget.tsv` runs an execution-count budget (about 8 minutes)
  rather than a wall-clock one, which avoids the Go fuzz engine's deadline race;
  a new target runs 10 minutes until it is measured and given a row.
- **Property** (Hypothesis, in the analyzer suite) — where fuzzing asks "does it
  crash?", a **property test** asserts a stated invariant holds for every
  generated input: the MRT parser and RPKI
  validator are checked over thousands of generated inputs (robustness +
  round-trip + soundness), the Python counterpart to the Go fuzzers.
- **Coverage gate** (`make cover-gate` → the `coverage` CI job) — **statement
  coverage** is the fraction of code statements the tests actually executed; a
  **floor** fails CI when a package drops below its number. This gate floors the
  service-free logic / parser / probe packages
  (`scripts/check_coverage.sh`). The `integration` job measures the separate
  stateful package floors with `scripts/check_integration_coverage.sh`. Its
  profile includes statements exercised through the required-service suite,
  such as a control-plane test that reaches the tenant store. To verify tenant
  isolation guarantees, the `cross-tenant-isolation` job exercises read and
  write boundaries against real PostgreSQL and ClickHouse.

## Commits

Use **Conventional Commits** (e.g. `feat(canary): add ICMP network test`) — a
machine-parseable subject format, `type(scope): summary`, which is what lets
release notes be generated from history instead of written by hand — and
sign off every commit (`git commit -s`, which adds the `Signed-off-by` trailer the
`dco` CI job requires; the **DCO**, Developer Certificate of Origin, is your
recorded assertion that you have the right to contribute the change). See
[`../CONTRIBUTING.md`](../CONTRIBUTING.md). You can
pre-load the message template with:

```sh
git config commit.template .gitmessage
```

## Concurrency idioms

probectl uses a small, fixed set of concurrency patterns. The point is not
taste: a codebase with five vocabularies for "run these together" is a codebase
where a reviewer cannot tell a deliberate detached goroutine from a forgotten
one. These are the sanctioned patterns — reach for the one that fits before
inventing a sixth.

| Need | Pattern | Where |
|---|---|---|
| Fan out and JOIN | `errgroup.Group` — every goroutine joined before the starter returns | `internal/agent` (host schedules, coordination handlers), `internal/cluster`, `internal/agent/metrics` |
| Collapse duplicate work | `singleflight.Group` — concurrent misses share one load | `internal/control` ABAC policy cache |
| Mutual exclusion across replicas | namespaced, transaction-scoped Postgres advisory locks | nine namespaces, see `internal/store` |
| Serialize a write against concurrent writers | guarded compare-and-swap | the WORM audit head |
| Hold a role for a bounded time | fencing-epoch lease | `pglease` |
| Retry a remote dependency | exponential backoff with **jitter** (`jittered`) | agent forwarder and coordinator |

Two rules carry most of the weight:

**Joined lifetimes.** When a `Run` returns, nothing it started is still running.
A goroutine that outlives its starter keeps holding resources the starter has
already released — the coordinator's task handlers once outlived `Run` and could
still be using a gRPC client the reconnect loop had closed. If a goroutine must
genuinely outlive the call, it belongs to a supervisor with its own `Run`, not
to a bare `go`.

**Jitter every backoff.** Backoff without jitter converts one control-plane
restart into a synchronized fleet-wide reconnect (SCALE-008). Two identical
reconnect loops with only one jittered is the failure mode this rule exists to
prevent; it happened.

## Store transport

Every store that talks to an external data plane over HTTP goes through ONE
breaker-guarded transport, `internal/store/chclient` (CODE-006). It owns the
hardened TLS client, a circuit breaker **per data-plane endpoint** (SCALE-021 —
one down silo never trips another's writes), the bounded response read
(`MaxResponseBytes`), and the classification of what counts as an upstream
fault: 5xx and 429 are the upstream's problem and trip the breaker; 4xx is the
caller's and does not, so one malformed sample cannot take ingestion down.

The four ClickHouse-backed stores (flowstore, otelstore, pathstore, ebpfstore)
were consolidated onto it first. The TSDB remote-write writer
(`internal/store/tsdb`) kept a parallel breaker and its own copy of that
classification, so the per-target-breaker fix landed for the silos and not for
metrics — and its admin-API (erasure) calls bypassed the breaker entirely. It
now uses `chclient` too, and `internal/store/tsdb` carries a parity test that
drives the same fault sequence through both and requires identical breaker
state. Asserting each path's behavior in isolation is how they drifted.

Stores keep their own DDL, routing, tenant-scoping and SQL; `chclient` owns only
wire transport and decode. A new HTTP-backed store belongs on it — a second
transport is a second place for a resilience fix to be forgotten.

## Load/perf harness

`internal/perf` is a reusable load/perf harness — a **cheap, repeatable baseline**
that runs in CI, not a long-running soak. Its job is to catch a scaling regression
(including the cost of pooled tenancy) early in CI rather than at the final scale
gate. Two pure drivers exercise the core path, and the recorded numbers and
thresholds live in [`perf-baseline.md`](perf-baseline.md).

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    subgraph Ingest["DriveIngest (no services)"]
      P["producers<br/>build + marshal results"] -->|publish, keyed by tenant| BUS["bus (memory)<br/>probectl.network.results"]
      BUS --> CON["pipeline consumer"]
      CON --> TS["TSDB (memory)"]
      TS -->|throughput + publish p95<br/>+ per-tenant correctness| RPT1["IngestReport"]
    end
    subgraph Pooled["DrivePooled (Postgres)"]
      W["K tenants × N rows<br/>(seeded, pooled stores)"] --> Q["concurrent tenant-scoped<br/>queries (mixed load)"]
      Q -->|RLS: each query sees<br/>EXACTLY its rows| ISO{"count ==<br/>expected?"}
      ISO -->|p95 latency + isolation_ok| RPT2["PooledReport"]
    end
    RPT1 --> BL["Baseline.Check<br/>(floors/ceilings)"]
    RPT2 --> BL
```

**Ingest baseline** measures end-to-end throughput and publish latency on the
lightweight path, and asserts every result is ingested with its series tagged by
the right tenant. **Pooled multi-tenant** runs tenant-scoped queries concurrently
across many tenants sharing the pooled Postgres stores, and asserts isolation
*under load* — every query must return exactly its own tenant's rows — plus a
bounded p95 (the 95th-percentile latency: what the slowest one-in-twenty query
experiences). This is the first place a pooled-cardinality or RLS-cost problem
would surface. `Baseline` holds the generous floors and ceilings that the CI
`perf-smoke` job asserts; the larger L/XL/XXL scale gate and the fairness work both
build on this same harness (see [`scale-gate.md`](scale-gate.md)).

## Engineering eval smoke

The provider journey has one deliberate precondition: a deployment must attach
the provider plane through the edition seam. A community or otherwise
unlicensed build must keep returning a plain 404 for `/provider/*`. Think of
that as the door not existing in that build, not as a locked door with a sales
message behind it.

For an engineering evaluation, use a disposable local stack and an MSP-tier
eval license issued for that evaluation. Do not weaken `internal/license`, do
not make core import `ee/`, and do not use `PROBECTL_ALLOW_KEYLESS_DEV` for a
provider-plane smoke. The minimum runtime preconditions are:

- `PROBECTL_LICENSE_FILE` points at an offline-signed license whose feature set
  includes `provider_plane`.
- `PROBECTL_ENVELOPE_KEY` is set, because provider TOTP secrets are sealed at
  rest.
- `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` is set for the first operator bootstrap.
- `PROBECTL_AUDIT_WORM_DIR` points at a durable absolute directory: the plane
  refuses admission until provider/break-glass audit rows have a signed WORM
  export (the signing key is generated at `PROBECTL_WORM_SIGNING_KEY_FILE` on
  first start unless `PROBECTL_WORM_SIGNING_KEY` is injected).
- `PROBECTL_IR_PUBLIC_KEY_DIR` points at the operator-owned IR public keyring
  (absolute path; created empty on first start). Break-glass attribution is
  sealed to `<tenant-uuid>.pem` in that directory, and a grant for a tenant
  whose key is absent is refused with `409 ir_key_unavailable` until the key
  exists. Mint the pair with `probectl audit ir-keygen <tenant-id>` and
  install the public half with `probectl-control ir-key-install <tenant-id>`
  (it reads stdin, so it works through `kubectl exec -i` on the shell-less
  image) — see [`audit.md`](audit.md).
- The database migrations have run, including the provider tables and
  `probectl_provider` role grants.

The shipped deploys wire the last two for you: Compose with
`deploy/compose/provider.yml` layered over `probectl.yml` + `license.yml`
(evaluation-grade, on the persistent volume), and the Helm multitenant profile
(`values-multitenant.yaml`, on the shared object-lock mount). A missing setting
is reported by name at startup instead of a crash loop.

The quick smoke has two halves:

```sh
GOCACHE=/private/tmp/probectl-gocache go test ./internal/control -run TestProviderPlaneMountSeam -count=1
GOCACHE=/private/tmp/probectl-gocache go test ./ee/provider -run 'TestProviderLifecycle|TestProviderOpenAPIMatchesRoutes' -count=1
cd web && npm test -- src/test/provider-console.test.tsx
```

The first command proves the hidden-unlicensed contract from core: without an
attached provider handler, `/provider/*` is indistinguishable from any unknown
route; with an attached handler, core dispatches without knowing any `ee/`
types. The second command proves the provider-enabled onboarding path:
bootstrap, MFA enrollment/login, tenant lifecycle, license-band enforcement,
audit records, and provider OpenAPI parity. The web command proves the console
renders both states: "Provider plane not enabled" when the API is hidden, and
the operator onboarding/lifecycle surfaces when the provider API is available.
