# Development

> - **Kind:** How-to
> - **What it is:** The contributor's start page: how to install the toolchain, build probectl from source, run its tests and linters, and run the pieces on your own machine.
> - **Why it exists:** probectl is a Go workspace with a Python analyzer, a React web app and a pile of gates. A new contributor needs one page that says which command does what, which checks to run before a push, and where each deeper topic lives.
> - **Use it when:** You are about to change code, you want to reproduce a failing check on your machine, or you need to know which `make` target runs which test layer.
> - **Read before:** [Contributing](../CONTRIBUTING.md), for the workflow, the commit rules and the non-negotiables.
> - **Read after:** [CI pipeline](ci-pipeline.md), for every job that checks a pull request and what a green run proves.

To _deploy_ probectl instead of changing it, start at
[Install probectl: start here](ops/install-front-door.md).

## The shape of the checks

A change passes through three rings. Each ring is slower and catches what the
one inside it missed.

1. **Your machine, fast.** `make ci` runs the linters, the unit tests, the
   cross-tenant isolation gate, the capability completeness gate and the
   delivery-audit gate. It is not the whole pipeline.
2. **Your machine, per surface.** Most continuous integration (CI) gates have a `make` target of the
   same name (for example `make openapi-gate`). Run the ones your change
   touches. [Make targets](#make-targets) lists them.
3. **CI.** GitHub Actions runs everything, including the suites that need real
   databases, real kernels and real browsers. [CI pipeline](ci-pipeline.md)
   is the home for the job list. Branch protection, the GitHub setting that
   makes a red job block a merge, is documented in
   [Branch protection](ops/branch-protection.md).

## Install the toolchain

Install these once.

| Tool | Version | Used for |
| --- | --- | --- |
| Go | The exact patch pinned in [Where the pin is written](build/toolchain.md#where-the-pin-is-written) | The [control plane](glossary.md#control-plane), the agents and the CLI. |
| Python | 3.11 or newer (`requires-python` in [`analyzer/pyproject.toml`](../analyzer/pyproject.toml)); CI runs 3.12 (`PYTHON_VERSION` in [`ci.yml`](../.github/workflows/ci.yml)) | The Border Gateway Protocol ([BGP](glossary.md#bgp)) analyzer in `analyzer/`. |
| Node and npm | Node 26 and npm 11 (`engines` in [`web/package.json`](../web/package.json)) | The web app in `web/`. |
| Docker with Buildx | Any current release | The dev stack (`make compose-up`), multi-arch images (`make images`) and the containerised gates. |
| golangci-lint | The version at the top of the [`Makefile`](../Makefile) | Go linting. `make tools` installs it. |
| buf | The version at the top of the [`Makefile`](../Makefile) | [Protobuf](https://protobuf.dev/) schema linting and code generation. `make proto-tools` installs it and the two Go plugins. |

Go installs both lint tools with `go install` at the pinned version, so the Go
module checksum database verifies each download (`tools` and `proto-tools` in
the Makefile). You never pin them yourself.

Two terms recur on this page. A **linter** reads source code and flags
constructs that compile but are probably wrong. The compiler answers "does it
build?" and the linter answers "will it break?". golangci-lint runs many Go
linters as one. **Protobuf** is the typed binary format the agents and the
[message bus](glossary.md#message-bus) speak. The schemas live in `proto/`, and
buf lints them and drives the Go code generation.

## The Go workspace

A Go **module** is a versioned unit of Go code with its own `go.mod`. A
**workspace** (the [`go.work`](../go.work) file) tells the Go tool to build
several modules side by side from local source. This repository has two
modules:

- **`.`** is `github.com/ctlplne/probectl` (`cmd/`, `internal/`, `pkg/`). It
  holds production code and unit tests.
- **`./test`** is the black-box integration harness. It is a separate module so
  its heavy, test-only dependencies stay out of the main `go.mod` and
  `go.sum`. Its tests talk to running services over their public interfaces and
  do not import `internal/`.

`make` targets that span modules loop over both (`GO_MODULE_DIRS` in the
Makefile). Production builds use each module's own `go.mod`. The workspace is a
convenience for local work and CI. [Repository layout](repository-layout.md) is
the home for the package map.

## Build, test and lint

One example runs through this section: you change a package under
`internal/perf`, build the control plane, run the package's test, and vet it.

**Build.** `make build` builds every binary in the Makefile's `BINARIES` list
into `./bin`, with `CGO_ENABLED=0`, `-trimpath` and the version, commit and
date stamped through `-ldflags`. The version comes from the `VERSION` file, or
from the git tag when the checkout sits exactly on a `v*` tag. A commit built
from a modified tree gets a `-dirty` suffix. To check that everything compiles
without writing binaries:

```sh
go build ./cmd/...
```

This prints nothing and exits 0 when every command compiles. `make
print-version` prints the version a build would stamp (`0.7.7` at this
commit).

**Run one test.** A single package test is the fast loop. The `-count=1` flag
turns off Go's result cache so the test really runs:

```sh
go test ./internal/perf -run '^TestIngestBaseline$' -count=1 -v
```

```text
=== RUN   TestIngestBaseline
    perf_test.go:48: ingest: tenants=4 agents/t=5 tests/a=5 results/test=20 → 2000 results in 32.41ms = 61702 results/s; publish[n=2000 min=0s p50=0s p95=72µs p99=545µs max=2.55ms mean=24µs]
--- PASS: TestIngestBaseline (0.03s)
PASS
ok  	github.com/ctlplne/probectl/internal/perf	0.577s
```

This output was recorded at this commit. The throughput and latency numbers
vary by machine. The test asserts floors and ceilings, not the exact values.

**Vet.** `go vet ./internal/perf` prints nothing and exits 0 when the package
is clean. `make lint-go` runs `gofmt -l`, `go vet` (with and without
`-tags integration`, in both modules), `golangci-lint run` and about twenty guard
scripts, each self-tested before it runs (the recipe is `lint-go` in the
[`Makefile`](../Makefile); the guards cover crypto imports, editions imports,
string-built SQL, [TLS](glossary.md#tls) (Transport Layer Security) configs, docs claims and links, and more).

**The local gate set.** Before you push, run `make ci`. It runs
`lint test test-isolation completeness-gate delivery-audit-gate` (the `ci`
target in the Makefile). It does not run the integration suites, the kernel
matrix, the coverage floors or the supply-chain scans (the Trivy scans cover
vulnerabilities only, and the `secret-scan` job owns secrets; see
[CI pipeline](ci-pipeline.md#the-jobs-by-stage)). You can run some of
them by hand (`make test-integration`, `make cover-gate`, `make vuln`), but CI
is the only place they all run together.

**If a gate fails and you do not know why,** run the `make` target that has the
gate's name and read its first error. The CI job name and the `make` target
match in most cases ([CI pipeline](ci-pipeline.md#the-jobs-by-stage) lists
each job with the command it runs).

## Make targets

`make help` prints every target that carries a `##` description in the
Makefile (its `awk` filter matches only those lines). It is the authoritative
list. The targets below are the ones you will use most. Each
row names what the target runs, taken from the Makefile.

| Target | What it runs |
| --- | --- |
| `make build` | Builds every binary into `./bin` with the version stamped in. |
| `make build-cross` | Cross-compiles every binary for linux/amd64 and linux/arm64 as a smoke test. |
| `make build-devauth` | Builds the control plane with the `devauth` tag into `./bin/probectl-control-devauth`. For local evaluation only; release builds never use the tag. |
| `make run` | Runs `go run ./cmd/probectl-control`. It needs configuration (see [Run it locally](#run-it-locally)). |
| `make test` | Runs `go test -race -count=1 -timeout 30m ./...` in each workspace module, then `make test-performance`. |
| `make test-performance` | Runs the wall-clock smoke budgets without `-race`: `internal/perf`, the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) agent overhead report, the flow high-volume decode and the topology scale what-if. |
| `make test-isolation` | Runs `go test -tags=isolation -race ./...`, the cross-tenant isolation gate ([Guardrail G7-1](guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary)). |
| `make test-integration` | Runs the `integration`-tagged tests in both modules against the dev stack. It sets the connection variables itself when they are unset. |
| `make test-integration-isolated` | Runs the same suite in a unique disposable Compose project, so shared dev volumes are never touched. |
| `make test-python` | Runs `pytest` with the coverage floor for the analyzer. |
| `make cover-gate` | Runs the service-free packages with `-tags=integration` and enforces the per-package floors in `scripts/check_coverage.sh`. |
| `make fuzz-smoke` | Runs each Go fuzz target briefly (`scripts/fuzz_smoke.sh`). |
| `make fuzz-policy` | Checks that every fuzz target is discovered, in the PR smoke run and in the nightly budget. |
| `make interop-offline` | Replays recorded protocol fixtures for [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol), [Prometheus](glossary.md#prometheus) [remote-write](glossary.md#remote-write), flow, device and BGP protocols. |
| `make interop-stock-offline` | The strict variant. It requires pinned stock executables or stock-emitted artifacts for every protocol family. |
| `make perf-smoke` | Runs the ingest baseline, then the pooled multi-tenant smoke (needs [Postgres](glossary.md#postgres)). |
| `make lint` | Runs `license-header-gate`, `lint-go`, `lint-python`, `web-supply-policy-gate`, `workflow-permissions-gate`, `evidence-receipt-gate` and `release-claim-gate`. |
| `make lint-go`, `make lint-python` | The Go checks described above, and `ruff check` plus `black --check` on `analyzer/`. |
| `make fmt` | Formats Go with `gofmt` and the analyzer with `ruff check --fix` and `black`. |
| `make tidy` | Runs `go mod tidy` in each workspace module. |
| `make sdk`, `make sdk-gate` | Generate the Go and TypeScript REST SDKs (software development kits, the client libraries) from `internal/control/openapi.json`. The gate fails on drift and compiles the generated Go sample. |
| `make proto`, `make proto-gate` | `buf lint` and `buf generate`. The gate fails if the committed `internal/gen` is stale. |
| `make openapi-gate` | Checks that the specs are valid OpenAPI 3.1 and that every registered core `/v1` route and provider `/provider/v1` route is documented. |
| `make completeness-gate` | Validates every capability's wiring cell and renders the HTML and JSON ledgers under `dist/completeness`. |
| `make migration-gate` | Rejects destructive, locking or non-idempotent Postgres DDL and destructive [ClickHouse](glossary.md#clickhouse) DDL. |
| `make editions-gate` | Runs the `ee/` import guard, then builds and tests with `-tags probectl_core`. |
| `make migrate` | Runs `probectl-control migrate` against `PROBECTL_DATABASE_URL`. |
| `make vuln` | Runs `govulncheck` over each module. |
| `make images` | Builds multi-arch (linux/amd64 and linux/arm64) images for every binary. |
| `make compose-up`, `make compose-down` | Start and stop the dev dependency stack in `deploy/compose/dev.yml`. `compose-down` also removes the volumes (`down -v`). |
| `make first-data` | One command from a clean checkout to a real measurement through the production pipeline. Evaluation only: it uses dev auth on loopback. |
| `make web-rendered-a11y` | Runs the rendered accessibility, journey, LCP (largest contentful paint), INP (interaction to next paint) and bundle-budget gate in the pinned Playwright container (Playwright is a browser-automation test library). |
| `make ebpf-kernel-lane` | Reproduces a kernel-matrix row without KVM (Kernel-based Virtual Machine, Linux hardware virtualisation; see [Reproducing an `ebpf-kernel-matrix` failure](#reproducing-an-ebpf-kernel-matrix-failure-locally)). |
| `make tools`, `make proto-tools` | Install the pinned golangci-lint, and the pinned buf and protobuf Go plugins. |
| `make ci` | `lint test test-isolation completeness-gate delivery-audit-gate`. |

A CI job runs each of these gates through the `make` target of the same name:
`fips-gate` (as `make build-fips fips-gate`), `helm-gate`, `terraform-gate`,
`delivery-audit-gate`, `e2e`, `failover-drill` and `chaos-dependency-drill`.
Four targets are not jobs of their own:

- `gitops-gate` runs as a step inside the `helm-gate` job (`ci.yml`).
- `journey-e2e` is a local release-journey bundle of other targets
  (`test-integration-isolated`, `e2e`, `editions-gate`, `web-journey-e2e`,
  `fips-gate` and more). It is not a CI job.
- `backup-drill` is an alias for `backup-restore-drill`, which the CI job of
  that name runs.
- `release-claim-gate` and `evidence-receipt-gate` run inside `make lint`.

[CI pipeline](ci-pipeline.md#the-jobs-by-stage) says what each job proves.
`audit-verify-gate` validates audit appendices from a sibling directory.
`PROBECTL_AUDIT_OUTPUTS` overrides that directory (default
`../probectl-audit/outputs`).

[Evidence receipts](evidence-receipts.md#the-two-gates) is the home for what
the receipt and release-claim gates prove.

For the dependency rules (how a new module or package gets added), see
[Dependency policy](dependency-policy.md). To cut a release, see
[Releasing](releasing.md). To build the eBPF agent with the live loader, see
[Building the eBPF agent](ebpf-agent-build.md#building).

### Reproducing an `ebpf-kernel-matrix` failure locally

The CI matrix boots real kernels under QEMU (a machine emulator) with KVM. A Mac has no KVM.
`make ebpf-kernel-lane KERNEL=<5.15|6.6|image-ref> [RUN=<go test -run regex>]`
runs the same `go test -tags ebpf -exec vimto` step (`vimto` runs a Go test binary inside a booted kernel) inside a Docker container
with QEMU's software emulation (`VIMTO_DISABLE_KVM=1`). `KERNEL` defaults to
`5.15` and `RUN` to `TestLive` (the Makefile's `$(or ...)` defaults).

If the BPF objects are missing, the script generates them first with the pinned
toolchain. `GEN=1` forces regeneration. The objects are gitignored, so delete
them before you commit. On an arm64 host the row maps to the arm64 build of the
same ci-kernels series, because the CI pins are amd64-only. The script header
records a boot time of about six seconds on an arm64 Mac, and the run keeps one
CPU busy while it lasts. The mechanism and the matrix itself are in
[Kernel-matrix CI](ebpf-agent-build.md#kernel-matrix-ci).

## Run it locally

Three paths exist, from least to most real:

1. **The web app against fixtures, no backend.** See
   [Frontend design loop](#frontend-design-loop-no-backend-required).
2. **The evaluation stack.** `make first-data` builds and starts it, enrolls a
   [canary](glossary.md#canary) over [mTLS](glossary.md#mtls) (mutual TLS) and prints a real
   measurement (`scripts/first_data.sh`). It runs dev auth, so it is for
   evaluation only.
3. **One control plane from source against real dependencies.** `make
   compose-up` starts Postgres, [Kafka](glossary.md#kafka), [NATS](glossary.md#nats), ClickHouse and Prometheus from
   [`deploy/compose/dev.yml`](../deploy/compose/dev.yml). [Configuration](configuration.md#local-dev-stack-deploycomposedevyml) is
   the home for the stack's settings.

`make run` alone does not start a working server. A control plane with no
configuration refuses to start and names what is missing. This is the real
output at this commit:

```sh
go build -o probectl-control ./cmd/probectl-control
./probectl-control
```

```text
probectl-control: load config: PROBECTL_SESSION_HMAC_KEY is required and must be exactly 32 bytes (64 hex chars) for production session-cookie deployments (PROBECTL_AUTH_MODE=session under the single deployment profile)
PROBECTL_DATABASE_URL is required (postgres:// or postgresql:// URL); no default credential ships
```

[Getting started from source](getting-started-from-source.md) is the home for
the full walkthrough. It builds the dev-auth binary, runs the migrations, mints
the agent certificate authority and feeds the control plane from an agent.

## Frontend design loop (no backend required)

`cd web && npm run dev:fixtures` starts the Vite dev server (Vite is the web app's dev server and bundler) with a dev-only
middleware (`web/dev/fixtureApiPlugin.ts`). The middleware answers `/v1` and
`/branding` from the same read-only fixture catalog the unit tests render
(`web/src/test/fixtureApi.ts`). You get hot reload for UI work with no control
plane, database or identity provider. Open `http://localhost:5173/ui/`. Every
screen renders signed in as the fixture operator, and every response carries
the header `x-probectl-fixture: 1`.

The loop changes your laptop, not the product. The plugin applies only to
`vite serve`, so a production build never evaluates it. It does nothing unless
`PROBECTL_WEB_FIXTURES=1`, which `npm run dev:fixtures` sets. The shipped app
still requires a real backend session. Plain `npm run dev` proxies `/v1` and
`/provider` to `http://localhost:8080` (`web/vite.config.ts`).

`npm run dev:fixtures:cold` serves the **install-day** profile
(`PROBECTL_WEB_FIXTURES_PROFILE=cold`): the data endpoints answer as a freshly
deployed control plane before any agent enrolls. The cold states are pinned by
`web/src/test/first-touch-cold.test.tsx`, and the large empty screens offer the
isolated sample tour as a secondary next step. Flow fixture responses honour
the grouping (`flowFixtureGroup` in `web/src/test/fixtureApi.ts`), so a flow
pivot behaves like the real application programming interface ([API](glossary.md#api)). The CI review proxies are
`scripts/web_dashboard_fixture.mjs` and `scripts/web_rollout_fixture.mjs`. For
an interactive login against a real control plane, use the Dex (an OpenID Connect identity provider) demo overlay in
[`deploy/compose/README.md`](../deploy/compose/README.md).

### Web tooling and checks

- **Node and the lockfile.** Run npm through `scripts/web_npm.sh`. It runs
  npm inside the same digest-pinned Node image that CI and the Dockerfile use,
  so the lockfile comes from one npm generation. Always prove a fresh `npm ci`
  (`scripts/web_npm.sh ci`), because a populated `node_modules` can hide a
  broken lockfile.
- **Styling.** The app uses Tailwind CSS 4 through the `@tailwindcss/postcss`
  adapter (`web/postcss.config.js`). Semantic utilities live in
  `web/src/styles/theme.css` and resolve the runtime tokens in `tokens.css`.
  The reset and global element rules sit in the base cascade layer, so component
  utilities can override them. The keyboard-focus rules stay unlayered so no
  outline utility can hide the focus indicator. A small PostCSS transform
  rewrites a literal token-opacity `color-mix` into an equivalent HSL alpha
  colour, which the contrast checker can measure. Arbitrary colour mixes pass
  through unchanged. Add custom class groups only in `web/src/lib/cn.ts`.
  `web/src/test/tailwind-build.test.ts` is the CSS build regression test. It
  checks class-based dark mode and the density tokens (`--density-*`).
- **Response size caps.** The central API client and the generated TypeScript
  SDK buffer JSON only through `web/src/api/response.ts`. It caps a successful
  response at 32 MiB and an error envelope at 1 MiB, and cancels the stream at
  the first byte past the cap. The branding client and the API-docs page use the same reader
  (`web/src/api/brand.ts`, `web/src/routes/ApiDocsPage.tsx`). Optionally, a
  declared `Content-Length` over the cap is rejected before any bytes are read;
  it is only a hint, and streamed bytes are always counted. Intentional
  artifact downloads stream and do not use the helper.
- **Rendered gate.** `cd web && npm run a11y:browser` builds the app and runs
  `scripts/web_rendered_a11y.mjs` against a local Chrome or Chromium or the
  Playwright browser cache. On a fresh machine run `make web-rendered-a11y`
  from the repo root. It runs the same digest-pinned Playwright container as
  the CI job and needs no local browser. `PROBECTL_PLAYWRIGHT_IMAGE` overrides
  the image, for mirrored or air-gapped environments. `PROBECTL_A11Y_THEMES` overrides the
  theme matrix, which defaults to `light,dark`, the two shipped themes. The
  container wrapper validates the value and rejects unknown or empty theme
  names before Docker starts. [Frontend coverage](frontend-coverage.md) is the
  home for the surface-coverage gate.

### The generated Go SDK and optional booleans

The Go SDK accepts an absolute HTTPS API base URL with no credentials, query or
fragment. `NewClient` keeps its existing return type; each request validates the
base URL before adding a bearer, including after changes to its exported
`BaseURL` field. Redirects stay on the original HTTPS origin even with a custom
[HTTP](glossary.md#http) client. The generated TypeScript SDK requires HTTPS for explicit URLs and
refuses automatic redirects; a relative same-origin URL may carry a token only
when the page itself uses HTTPS.

The generated Go SDK writes an optional boolean field as `*bool` so it keeps
three states. `nil` omits the field and lets the API apply its default.
`sdk.Bool(false)` sends an explicit false and `sdk.Bool(true)` sends true. To
create a disabled test, set `Enabled: sdk.Bool(false)` in `sdk.TestRequest`.
Check for `nil` before you dereference an optional boolean you read back.
Required booleans stay plain `bool`. The JSON API and the TypeScript types do
not change. (`pkg/sdk/sdk.gen.go` defines `Bool`.)

## Testing layers

probectl tests in layers, fast to slow, like sieves with a finer mesh each
time. Each layer catches what the previous mesh let through. The vocabulary:

- A **unit test** runs a function in-process with no real services. It is
  fast, deterministic and repeatable anywhere.
- An **integration test** talks to the real thing (a live Postgres, a real
  Kafka broker) over the wire. It catches bugs that exist only where two
  systems meet.
- The **race detector** (`-race`) instruments the test binary so two
  goroutines that touch the same memory without synchronisation fail the run.
- A **build tag** (`-tags=integration`, `-tags=isolation`) is a compile-time
  label on a file. Tagged tests exist only when you pass the tag, which keeps
  the slow suites out of the default fast path.

### Local test DSNs

A **DSN** (data source name) is a database connection string. The shared test
resolver, `testsupport.PostgresDSN` in `internal/testsupport/services.go`,
picks one in this order:

1. `PROBECTL_DATABASE_URL`.
2. `PROBECTL_TEST_POSTGRES`, the older per-suite override.
3. A plaintext localhost DSN (`postgres://probectl:probectl@localhost:5432/probectl`)
   for the local dev stack.

`make test-integration` exports its own defaults when the variables are unset.
The Postgres default there ends in `sslmode=disable`, and the other defaults
point at the dev stack's loopback ports (see
[Configuration](configuration.md#local-dev-stack-deploycomposedevyml)). CI never uses these plaintext paths. Every
DB-backed CI job starts Postgres with TLS under a per-run test certificate authority ([CA](glossary.md#ca)) and connects
with `sslmode=verify-full` (`scripts/ci_pg_tls.sh`). [Configuration](configuration.md)
is the home for the shipped deploy settings, including which `sslmode` values each
deployment profile accepts.

### The layers

- **Unit** (`make test`, with `-race`). Hermetic and table-driven (one test
  body run over a table of cases). It is the default fast path.
- **Isolation** (`make test-isolation`). The cross-tenant isolation gate, run
  with `-tags=isolation`. Every data-path change comes with an isolation test
  ([Contributing: non-negotiables](../CONTRIBUTING.md#non-negotiables)).
- **Integration** (`make test-integration`, `-tags=integration`). It runs
  against real Postgres, ClickHouse and Prometheus, an in-process Kafka fake
  (`kfake`, from the franz-go Kafka client library), and in-process HTTPS and [DNS](glossary.md#dns) servers and loopback sockets for the
  probes. The DNS, [HTTP](glossary.md#http) (Hypertext Transfer Protocol) and TLS [canary](glossary.md#canary) behaviours
  (success, 5xx, slow, expired certificate, DNSSEC-bogus) live here.
  - *Rendered-UI receipts* render the live control plane in Chromium
    (`internal/testsupport.RenderUI`). They need the real web bundle embedded
    first: `npm --prefix web run build && cp -R web/dist/. internal/webui/dist/`
    (CI does this). They also need a Chromium for the browser worker's
    Playwright (`npx playwright install chromium` there, or set
    `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH`).
  - The *single sign-on ([SSO](glossary.md#sso)) receipt* needs a real identity provider.
    `scripts/ci_dex.sh <dir>` starts Dex on `https://localhost:5556/dex` under
    a throwaway CA and writes its `PROBECTL_TEST_DEX_*` settings to
    `<dir>/env`. Load them with `set -a; . <dir>/env; set +a`.
  - *Shipped-binary receipts* exercise the production wiring itself (the bus
    lane supervisor, the silo router and provisioner, the OTLP listeners, the
    least-privilege serve login). `internal/testsupport/shipped` builds
    `probectl-control` with a throwaway licence key baked in the way a release
    bakes the real one, builds `probectl-agent`, migrates a fresh database with
    the privileged login and serves it with separate least-privilege request
    and online-key logins. `scripts/ci_pg_tls.sh` generates the required
    `PROBECTL_TEST_KEY_DATABASE_PASSWORD` (32 random bytes as hex) for CI;
    local shipped-stack runs must set an independently generated value. It needs
    the same Dex, Chromium and web bundle, plus the dev stack's Kafka,
    ClickHouse and Prometheus (`PROBECTL_TEST_KAFKA`,
    `PROBECTL_TEST_CLICKHOUSE_URL`, `PROBECTL_PROM_URL`).
- **Fuzz** (`make fuzz-smoke`). **Fuzzing** feeds a parser thousands of
  mutated, adversarial inputs to find the one that crashes it. The Go fuzz
  targets cover the untrusted-input parsers and the tenant-bound ingest
  invariants. `scripts/list_fuzz_targets.sh` discovers every `Fuzz*` function
  under `internal/` and, when it exists, `ee/`, so a new fuzz function joins
  the PR smoke run and the nightly matrix automatically. The invariant is that
  the code never panics, and a tenant-sensitive path never publishes an event
  with no [tenant](glossary.md#tenant) under fuzzing (the fail-closed tenancy rule; see
  [Contributing: non-negotiables](../CONTRIBUTING.md#non-negotiables)). CI runs
  a short smoke. The nightly run gives each target its own shard. A target with
  a row in `docs/fuzz/nightly_budget.tsv` runs a fixed execution count, sized
  at about seven minutes at its measured rate. That avoids the Go fuzz
  engine's deadline race. A target with no row runs for 10 minutes
  (`FUZZ_NIGHTLY_FUZZTIME` in [`nightly.yml`](../.github/workflows/nightly.yml)).
- **Property** (Hypothesis, in the analyzer suite). Where fuzzing asks "does it
  crash?", a **property test** asserts that a stated invariant holds for every
  generated input. `analyzer/tests/test_property.py` is the Python counterpart
  to the Go fuzzers. It checks the [MRT](glossary.md#mrt) parser and the
  [RPKI](glossary.md#rpki) validator over generated inputs.
- **Coverage** (`make cover-gate`, the `coverage` CI job). **Statement
  coverage** is the fraction of statements the tests executed, and a **floor**
  fails the run when a package drops below its number.
  `scripts/check_coverage.sh` floors the service-free packages. The
  `integration` job floors the stateful packages with
  `scripts/check_integration_coverage.sh`. When
  `PROBECTL_INTEGRATION_COVERPROFILE` is set, `make test-integration` writes a
  coverage profile for the packages that script lists, so statements reached
  through the required-service suites count (`Makefile`, `test-integration`). The analyzer has its own floor
  (`fail_under` in `analyzer/pyproject.toml`).
- **Isolation against real stores** (the `cross-tenant-isolation` CI job). To
  verify the tenant isolation guarantees, it exercises read and write
  boundaries against real PostgreSQL and ClickHouse.

## Commits

Use **Conventional Commits** (for example `feat(canary): add a DNS check`). The `type(scope): summary` format lets release notes come from history.
Sign off every commit with `git commit -s`, which adds the `Signed-off-by`
trailer that the `dco` CI job requires. The DCO (Developer Certificate of
Origin) is your recorded statement that you have the right to contribute the
change. [Contributing](../CONTRIBUTING.md) has the full rules. To preload the
message template:

```sh
git config commit.template .gitmessage
```

## Concurrency idioms

probectl uses a small, fixed set of concurrency patterns. A codebase with five
ways to say "run these together" is one where a reviewer cannot tell a
deliberate detached goroutine from a forgotten one. Reach for one of these
before you invent another.

| Need | Pattern | Where |
| --- | --- | --- |
| Fan out and join | `errgroup.Group`: every goroutine is joined before the starter returns | `internal/agent`, `internal/cluster`, `internal/agent/metrics` |
| Collapse duplicate work | `singleflight.Group`: concurrent misses share one load | `internal/control/abac.go` |
| Mutual exclusion across replicas | Transaction-scoped Postgres advisory locks (`pg_advisory_xact_lock`) | for example `internal/tenancy/auditlock.go` |
| Serialise a write against concurrent writers | A guarded compare-and-swap on the head row | the provider audit stream head, `internal/audit/audit.go` |
| Hold a role for a bounded time | A fencing-epoch lease | `internal/cluster/pglease` |
| Retry a remote dependency | Exponential backoff with [jitter](glossary.md#jitter) | `jittered` in `internal/agent/agent.go` |

Two rules carry most of the weight.

**Joined lifetimes.** When a `Run` returns, nothing it started is still
running. A goroutine that outlives its starter keeps using resources the
starter already released. The coordinator's task handlers once outlived `Run`
and could use a [gRPC](glossary.md#grpc) client that the reconnect loop had closed. If a goroutine
must outlive the call, give it a supervisor with its own `Run` instead of a bare
`go`. `internal/agent/lifetime_test.go` holds the agent's contract.

**Jitter every backoff.** Backoff without jitter turns one control-plane
restart into a synchronised fleet-wide reconnect. Two
identical reconnect loops with only one jittered is the failure this rule
exists to prevent.

## Store transport

Every store that talks to an external data plane over HTTP goes through one
breaker-guarded transport, `internal/store/chclient`. It owns:

- the hardened TLS client;
- a circuit breaker **per data-plane endpoint**, so one down silo never trips
  another's writes;
- the bounded response read (`MaxResponseBytes`, 64 MiB);
- the classification of an upstream fault. A 5xx or 429 response is the
  upstream's problem and trips the breaker. A 4xx is the caller's and does not,
  so one malformed sample cannot take ingestion down.

The ClickHouse-backed stores (flowstore, otelstore, pathstore, ebpfstore and
endpointstore) use it. The remote-write writer in `internal/store/tsdb` first
kept a parallel breaker and its own copy of the classification, so the
per-endpoint fix reached the silos and not the metrics path. It now uses
`chclient` too, and its admin-API calls for erasure (`DeleteTenant` and its
verification query) now go through the same breaker (`promDo` in
`internal/store/tsdb/prometheus.go`); they once bypassed it.
`internal/store/tsdb/breaker_parity_test.go` drives the same
fault sequence through both and requires the same breaker state. Asserting each
path alone is how they drifted.

Stores keep their own DDL, routing, tenant scoping and SQL. `chclient` owns only
wire transport and decoding. A new HTTP-backed store belongs on it, because a
second transport is a second place for a resilience fix to be forgotten.

## Load/perf harness

`internal/perf` is a reusable load and performance harness. It gives a cheap,
repeatable baseline that runs in CI. It is not a soak test. It catches a
scaling regression, including the cost of pooled tenancy, early. Two pure
drivers exercise the core path. [Performance baseline](perf-baseline.md) holds
the recorded numbers and thresholds.

- **`DriveIngest`** (`internal/perf/ingest.go`) publishes probe results through
  the in-memory bus, the pipeline consumer and the in-memory [TSDB](glossary.md#tsdb) (time-series database). It measures
  end-to-end throughput and publish latency, and checks that every result
  arrives with its series tagged with the right tenant. The example run above
  is this driver.
- **`drivePooled`** (`internal/perf/pooled.go`, exercised by `TestPooledMultiTenant`) runs tenant-scoped queries
  concurrently across many tenants that share the pooled Postgres stores. It
  asserts isolation under load (each query returns exactly its own tenant's
  rows) and a bounded p95. The p95 is the 95th-percentile latency, what the
  slowest one query in twenty experiences. A pooled-cardinality or row-security
  cost problem would surface here first.

`Baseline` (`internal/perf/baseline.go`) holds the floors and ceilings that the
CI `perf-smoke` job asserts. The larger L, XL and XXL scale gate and the
fairness work build on the same harness ([Scale gate](scale-gate.md)).

## Engineering eval smoke

The provider journey has one deliberate precondition: a deployment must attach
the [provider plane](glossary.md#provider-plane) through the edition seam. A
community or otherwise unlicensed build keeps returning a plain 404 for
`/provider/*`. Think of it as a door that does not exist in that build, not a
locked door with a sales message behind it.

For an engineering evaluation, use a disposable local stack and an MSP-tier
eval licence issued for that evaluation. Do not weaken `internal/license`, do
not make core import `ee/`, and do not use `PROBECTL_ALLOW_KEYLESS_DEV` for a
provider-plane smoke. [Configuration](configuration.md) is the home for each
key. The runtime preconditions are:

- `PROBECTL_LICENSE_FILE` points at an offline-signed licence whose feature set
  includes `provider_plane`.
- `PROBECTL_ENVELOPE_KEY` is set, because provider [TOTP](glossary.md#totp) (time-based one-time password) secrets are sealed at
  rest.
- `PROBECTL_PROVIDER_BOOTSTRAP_TOKEN` is set for the first operator bootstrap.
- `PROBECTL_AUDIT_WORM_DIR` points at a durable absolute directory. The plane
  refuses admission until provider and [break-glass](glossary.md#break-glass)
  audit rows have a signed [WORM](glossary.md#worm) (write-once) export. The signing key is
  generated at `PROBECTL_WORM_SIGNING_KEY_FILE` on first start unless
  `PROBECTL_WORM_SIGNING_KEY` is injected.
- `PROBECTL_IR_PUBLIC_KEY_DIR` points at the operator-owned incident-response
  (IR) public keyring (an absolute path, created empty on first start).
  Break-glass attribution is sealed to `<tenant-uuid>.pem` in that directory,
  and a grant for a tenant whose key is absent is refused with
  `409 ir_key_unavailable` (`ee/provider/handler.go`). Mint the pair with
  `probectl audit ir-keygen <tenant-id>` and install the public half with
  `probectl-control ir-key-install <tenant-id>`. The install command reads
  stdin, so it works through `kubectl exec -i` on the shell-less image. See
  [Audit](audit.md).
- The database migrations have run, including the provider tables and the
  `probectl_provider` role grants.

The shipped deploys wire the last two for you. Compose does it with
`deploy/compose/provider.yml` layered over `probectl.yml` and `license.yml`
(evaluation-grade, on the persistent volume). [Helm](glossary.md#helm) does it in the multitenant
profile (`values-multitenant.yaml`). A missing setting is reported by name at
startup instead of a crash loop.

The quick smoke has two halves. Both passed at this commit (`ok` for each
package):

```sh
go test ./internal/control -run TestProviderPlaneMountSeam -count=1
go test ./ee/provider -run 'TestProviderLifecycle|TestProviderOpenAPIMatchesRoutes' -count=1
cd web && npm test -- src/test/provider-console.test.tsx
```

The first command proves the hidden-unlicensed contract from core. Without an
attached provider handler, `/provider/*` is indistinguishable from any unknown
route. With one attached, core dispatches without knowing any `ee/` type. The
second command proves the provider-enabled onboarding path: bootstrap, [MFA](glossary.md#mfa) (multi-factor authentication)
enrolment and login, tenant lifecycle, licence-band enforcement, audit records
and provider OpenAPI parity. The web command proves the console renders both
states: "Provider plane not enabled" when the API is hidden, and the operator
surfaces when it is available. *(The web test was not run for this page.)*

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| `make run` exits at once naming `PROBECTL_DATABASE_URL` or `PROBECTL_SESSION_HMAC_KEY` | The control plane has no configuration | Follow [Getting started from source](getting-started-from-source.md), or use `make first-data` |
| An integration test fails to connect, or skips | The dev stack is not up, or the connection variables point elsewhere | `make compose-up`, or export `PROBECTL_DATABASE_URL` |
| `make lint-go` cannot find `golangci-lint` | The pinned linter is not installed | `make tools` |
| `make proto` says `buf not installed` | buf is missing | `make proto-tools` |
| `make sdk-gate` or `make proto-gate` fails with a diff | A generated file is stale | Run `make sdk` or `make proto` and commit the result |
| `make ebpf-agent` says clang or bpftool is required | The live loader build needs Linux, clang, bpftool and a kernel with [BTF](glossary.md#btf) type information | Build on Linux, or use the fixture agent ([Building the eBPF agent](ebpf-agent-build.md#building)) |
| `make web-rendered-a11y` rejects a theme name | `PROBECTL_A11Y_THEMES` holds an unknown or empty theme | Use `light`, `dark`, or `light,dark` |
| A docs change fails `go test ./docs/` | A link, anchor or opening card is wrong | See [Docs style guide](style-guide.md#checks) |

To write or change documentation, follow the [Docs style guide](style-guide.md).
