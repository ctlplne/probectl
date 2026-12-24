# Dependency policy

> - **Kind:** Reference
> - **What it is:** The rules for every third-party input probectl builds with or ships (libraries, compilers, base images, and actions that run in continuous integration, or CI), where each exact pin is written, and which gate fails when a pin floats.
> - **Why it exists:** probectl is self-hosted software that handles [tenant](glossary.md#tenant) data, and its [eBPF](glossary.md#ebpf) agent loads code into the kernel. A dependency that nobody reviewed, or that changed without notice, is a security and availability risk. One page that maps the pins to the gates that enforce them lets a reviewer check the posture without reading every workflow.
> - **Use it when:** You add or bump a dependency, a pin gate fails, a scanner reports an advisory, an auditor asks how third-party code is controlled, or you pin images for a production deployment.
> - **Read before:** [Go toolchain provenance](build/toolchain.md), for the one home of the Go compiler pin.
> - **Read after:** [Releasing](releasing.md), for how a release signs and publishes its artifacts, and [Third-party licenses](third-party-licenses.md), for the generated inventory of what ships.

## How the policy works

The **supply chain** is everything that flows into a build from outside:
libraries, compilers, base images and CI actions. It is code you run but did
not write. A floating reference, such as `@latest`, an image tag, or a
loosely ranged package version, lets that code change without anyone
reviewing the change. probectl allows none.

Three mechanisms carry the policy:

- A **checksum** is a fingerprint of a file's exact bytes. Change one bit and
  the fingerprint changes, so a verified download is the published one.
- A **lockfile** records the resolved version and checksum of every package in
  a dependency tree, so an install reproduces the recorded set instead of
  resolving whatever is newest.
- A **digest pin** names a container image by the hash of its content
  (`@sha256:...`, a [SHA-256](glossary.md#sha-256) digest) instead of a tag.
  A registry owner can re-point a tag. Nobody can re-point a digest.

Go downloads are verified against the Go checksum database, and tools are
installed as Go modules, never by piping a download into a shell
([`Makefile`](../Makefile) notes this at its tool install step). A person
upgrades a pin on purpose. A bot proposes the change, a person
reviews it, and the full test gates run before it merges.

## Where each pin lives

| Input | Pin | Written in | Enforced by |
| --- | --- | --- | --- |
| Go modules | exact versions, plus a checksum for each in `go.sum` | [`go.mod`](../go.mod), [`go.sum`](../go.sum) | `go build` fails on a checksum mismatch |
| Go compiler | the `go` directive carries an exact patch | see [Go toolchain provenance](build/toolchain.md), the one home of the pin | the checks that page lists |
| Dev and code-generation tools (buf, `protoc-gen-go`, `protoc-gen-go-grpc`, golangci-lint, govulncheck) | exact `vX.Y.Z` versions, installed as Go modules | the version block near the top of the [`Makefile`](../Makefile) and the workflow install steps | the supply-pins gate refuses a `go install` without an exact `@vX.Y.Z`; the `proto` CI job fails when committed generated code differs from what the pinned plugins produce |
| GitHub Actions | a full 40-character commit SHA, not a tag | [`.github/workflows/`](../.github/workflows) | [`scripts/check_action_pins.sh`](../scripts/check_action_pins.sh), run in the `action-pins` job |
| Container images and Dockerfile `# syntax=` frontends | `@sha256:` digests | [`deploy/docker/`](../deploy/docker), [`deploy/compose/`](../deploy/compose), [`deploy/helm/`](../deploy/helm), [`test/install-lab/`](../test/install-lab), [`.github/workflows/`](../.github/workflows) | the supply-pins gate |
| npm (`web/`, `browser-worker/`) | exact direct versions in `package.json`, resolved integrity records in `package-lock.json`, installed with `npm ci` | [`web/package.json`](../web/package.json), [`browser-worker/package.json`](../browser-worker/package.json) | the supply-pins gate refuses range syntax in a direct manifest; the npm audit policy gates advisories |
| Python analyzer | exact `==` pins in `pyproject.toml`; hash-locked `requirements.lock` (runtime), `requirements-dev.lock` (tests and tools), and `requirements-build.lock` (build backend) | [`analyzer/pyproject.toml`](../analyzer/pyproject.toml) | the supply-pins and build-lock gates; the CI lock drift check (see [Operator pinning](#operator-pinning)) |
| License tooling (`reuse`) | one digest-pinned `fsfe/reuse` 6.2.0 image (`REUSE_IMAGE`) | [`scripts/check_reuse_licensing.sh`](../scripts/check_reuse_licensing.sh) | the reuse gate itself; Renovate keeps the digest current |
| Node and npm | Node 26.12.1, npm 11.20.0 | `engines` and `packageManager` in both `package.json` files; `setup-node` steps in CI | `TestWebToolchainConsumersAgree`, `TestWebNodeImageMatchesTheDockerfile` (see [npm lockfiles and the Node toolchain](#npm-lockfiles-and-the-node-toolchain)) |

### The supply-pins gate

[`scripts/check_supply_pins.sh`](../scripts/check_supply_pins.sh) is the
backstop. It scans the repository and fails the build on any of these:

| It refuses | Where it looks |
| --- | --- |
| a `:latest` image reference (a line may opt out with a `# local-dev-ok` comment) | `deploy/` |
| a tag-only `image:` value, including camelCase `<name>Image:` keys such as a sidecar's `fooImage:` (a line may opt out with `# tag-only-ok`) | `deploy/helm` |
| a primary [Helm](glossary.md#helm) image contract that is not digest-based | the control-plane chart's values, helper and schema |
| a tag-only production Compose `PROBECTL_IMAGE` default | `deploy/compose` |
| a mutable scalar or nested job `container:`, service or matrix `image:` value, or an image expression it cannot resolve | `.github/workflows` |
| a Dockerfile `# syntax=docker/dockerfile` frontend without a digest | Dockerfiles |
| a tag-only or build-argument-selected installer-lab base image | `test/install-lab/` Dockerfiles and `lab.sh` |
| a `go install` without an exact `@vX.Y.Z` | workflows and the `Makefile` |
| a `pip install` without exact `==` pins, `--require-hashes`, `--no-deps` or a `-r *.lock` file | workflows and the `Makefile` |
| a range (`^`, `~`, `>=` and similar) in a direct npm manifest or in the analyzer `pyproject.toml` | `web/`, `browser-worker/`, `analyzer/` |
| an unpinned clang or LLVM, or an unpinned eBPF toolchain install | the eBPF build path and workflows |

A lockfile pins the resolved bytes, but the manifest still states upgrade
intent. That is why the gate checks manifests for ranges as well. The CI step
runs the gate's own self-test first, so a gate that has stopped catching
failures goes red before it can report a clean tree.

Run both, and the sibling action-pin check, from the repository root:

```sh
./scripts/check_supply_pins.sh SELFTEST
./scripts/check_supply_pins.sh
./scripts/check_action_pins.sh
```

At this commit they print:

```text
supply-pins SELFTEST: OK
supply-pins gate: OK (no :latest, no unpinned installs/manifests, immutable Helm/workflow/BuildKit/install-lab images)
check_action_pins: every workflow action is SHA-pinned.
```

When the gate fails, it lists each offending line under a heading such as
`FORBIDDEN :latest image ref`, `TAG-ONLY image ref under deploy/helm` or
`UNPINNED npm manifest dependency`, and ends with
`supply-pins gate FAILED — pin the inputs above (docs/dependency-policy.md).`
Fix the pin, not the gate.

## Upgrades and advisories

### Bots propose, people merge

Two bots open pull requests. Neither merges. A person reads the release
notes, reviews the change and merges it.

- [`.github/dependabot.yml`](../.github/dependabot.yml) tracks `gomod` (`/` and
  `/test`), `npm` (`/web` and `/browser-worker`), `pip` (`/analyzer`),
  `docker` (`/deploy/docker` and `/browser-worker`) and `github-actions`
  (`/`). Each location checks weekly, staggered by day and time (Monday for
  Go, Tuesday for npm, Wednesday for Python, Thursday for Docker, Friday for
  Actions), with at most two open version-update pull requests.
- [`.github/renovate.json`](../.github/renovate.json) tracks the digest-pinned
  image references in the Compose files, the Helm values files, the
  reuse script. Dependabot alone owns Dockerfile FROM updates under
  `deploy/docker`, `browser-worker` and `test/install-lab`, so the two bots do not overlap.
- `TestDependencyBotsCoverEveryLockfileAndDigestLocation`
  ([`dependency_bots_test.go`](../internal/cipolicy/dependency_bots_test.go))
  fails when a lockfile location or a digest location has no bot entry. A new
  lockfile cannot land without one.

Grouping differs by ecosystem. The `gomod`, `npm` and `pip` entries each have
one `routine-version-updates` group for minor and patch version updates.
The `docker` entries have no group. The `github-actions` entry has two:
`codeql-action`, and `routine-setup-actions` (`actions/setup-*` and
`actions/cache`, minor and patch). These stay out of the routine group, so each
gets its own pull request and its own review. Go: `golang.org/x/crypto`,
`x/net`, `x/oauth2`, go-oidc, go-jose, pgx, nats, franz-go, grpc, protobuf,
yaml and `cilium/ebpf`. npm: `*playwright*`, `react-router*`, `@vitejs/*`,
`vite`, `rolldown`, `rollup`, `*jose*` and `*crypto*`. Python: `websockets`,
`cryptography`, `pyopenssl` and `pyjwt`. Major updates are never in a routine
group. The CodeQL actions keep one coordinated group, because CodeQL's init
step writes a configuration that its analyze step refuses across versions.
Leaving a package out of a group does not ignore it. The `exclude-patterns`
in the file above are the authority.

The config comment says security updates stay separate from routine updates
and are prioritized. The two-PR limit applies to version updates.

Every update, grouped or not, passes the same gates as any change: unit and
integration tests, the isolation suites, fuzz smoke tests and, where the
change touches eBPF, the kernel matrix. [CI pipeline](ci-pipeline.md) lists
the jobs.

### Patch targets

These are the targets from the day an advisory or a dependency pull request
opens to the day the fix merges:

| Severity | Target |
| --- | --- |
| Critical | `Critical 7 days` |
| High | `High 30 days` |
| Medium and Low | `Medium/Low 90 days`, best effort, at the next regular review |

For an unchanged pin that turns red, the clock starts at the advisory date.
A security bump goes ahead of routine work. No gate measures these targets.
They are a commitment that a person keeps, and a test only checks that this
page states them.

### Scanners

Scanners catch a new advisory against a pin that did not change.

| Scanner | Runs | Fails on |
| --- | --- | --- |
| `govulncheck`, call level and module level | the `dependency-scan` CI job on every pull request and push to `main`, through [`govulncheck_packages.sh`](../scripts/govulncheck_packages.sh) | a vulnerability the code reaches; and, from the module-level gate, any advisory that has a fixed version in a module a shipped release binary contains, even when no call reaches it |
| `govulncheck`, call level only | weekly in [`security-scan.yml`](../.github/workflows/security-scan.yml) (`govulncheck ./...`) | a vulnerability the code reaches |
| `pip-audit==2.10.1` with a complete-lock receipt checker | the `dependency-scan` CI job on each pull request and main push; also weekly and on demand in `security-scan.yml` | any advisory in either hash-locked Python analyzer dependency set, or an incomplete/changed scan receipt; both raw JSON reports are retained |
| Trivy filesystem scan | the same two places | a fixable High or Critical finding in a lockfile |
| `npm audit`, through the policy checker | the `web` CI job; weekly in `security-scan.yml` (web and `browser-worker`) | a Critical advisory, or a High advisory the policy does not accept |
| Trivy image scan | the image-scan CI job | fixable High and Critical findings, including the browser-agent image |
| Trivy release image scan | each release image job, on the exact OCI archive before version tags are published | the same severity policy on both amd64 and arm64 |

`security-scan.yml` runs on pushes to `main`, on a Monday schedule and on
demand. It uploads each scanner's raw output as a build artifact. It also runs
a CodeQL coverage check, which fails when the repository's analysis has quietly
stopped covering a product language.

The two `govulncheck` jobs differ. The weekly job is call level: it fails only
when the code reaches a vulnerable function. The per-pull-request job also runs
`module_level_gate`, which scans each shipped release binary with
`govulncheck -scan module` and fails when an advisory has a newer fixed version
to upgrade to. It tolerates an advisory with no fix anywhere
([`govulncheck_packages.sh`](../scripts/govulncheck_packages.sh)). The version
floor below is a narrower, named check and does not replace either scan.

### Version floor for `golang.org/x/net`

The effective `golang.org/x/net` release must be at least `v0.64.0`. `v0.62.0`
fixed [GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860) and
[GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866) in its HTML parser and
renderer, and `v0.64.0` fixes
[GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) and
[GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) in its
internationalized-name handling and trailer forwarding. `TestGoNetReleaseIncludesHTMLSecurityFixes`
([`patched_net_dependency_test.go`](../internal/cipolicy/patched_net_dependency_test.go))
resolves the module as `go` selects it, and fails on a `replace` directive or
on a version below the floor. [`go.mod`](../go.mod) holds the selected
version.

### npm audit policy

`npm audit` output goes through
[`scripts/check_npm_audit_policy.mjs`](../scripts/check_npm_audit_policy.mjs),
which reads [`docs/security/npm-audit-policy.json`](security/npm-audit-policy.json).
The rules:

- A Critical advisory always fails. No exception can cover it.
- A High advisory fails unless an unexpired exception covers it.
- An exception must match the exact complete set of High advisories, each
  advisory's affected range, and the installed version, for every package it
  names. When a version or a range changes, the old risk decision stops
  applying and the advisory fails again.
- An exception carries `max_severity` and `expires_at`. The strength-controls
  gate requires the `advisory_ranges`, `max_severity` and `expires_at` keys in
  the file.
- A production exception also needs a `guard`, an offline check that proves
  the risky code path is absent.
- A **standing** exception covers only development-only packages. It may stay
  dormant while its advisory is absent. It cannot cover a production package,
  and once it expires it cannot cover an advisory that is present.
- The production audit (`npm audit --omit=dev`) runs through the same checker
  with `--omit-dev`. The full audit owns freshness of the development-only
  exceptions. Production stays independently gated.
- A missing or malformed audit report fails the run.

At this commit the policy file holds one exception:
`SUPPLY-f205d4eb-brace-expansion-build-only`, a standing, development-only
exception for `brace-expansion@1.1.16` against `GHSA-mh99-v99m-4gvg`
(affected range `<=5.0.7`), which expires `2027-09-30`. It is dormant: the lock
resolves `brace-expansion` to 5.0.12, and `web/package.json` pins that version
under `overrides`. It accepts no present finding. The
`GHSA-qwww-vcr4-c8h2` (a GitHub Security Advisory ID, for React Router) and `GHSA-fx2h-pf6j-xcff` (Vite)
exceptions that earlier versions of this page recorded are gone from the file:
the lock now resolves `react-router` 7.18.7 and `vite` 8.4.0. The file is the
one home for exception text and dates. Do not copy exception details onto
other pages.

Run the checker's offline self-test with:

```sh
node scripts/check_npm_audit_policy.mjs --selftest
```

At this commit it prints `npm audit policy selftest: OK`.

## Risk register: pre-1.0 dependencies on privileged paths

Most dependencies are stable, post-1.0 libraries. Two sit on sensitive paths
and carry an explicit note.

### `cilium/ebpf`

The eBPF agent loads kernel programs through `cilium/ebpf`, a pure-Go library
that has not reached 1.0. Its [API](glossary.md#api) (application programming interface) can change between minor versions.
[`go.mod`](../go.mod) holds the pinned version (`v0.22.0` at this commit). It
sits on probectl's most privileged path: the `bpf()` system call and the
`CAP_BPF` [Linux capability](glossary.md#linux-capability), which permits
loading eBPF programs.

The risk is accepted for these reasons:

- It loads programs from pure Go, and the eBPF agent image builds with
  `CGO_ENABLED=0` ([`Dockerfile.ebpf`](../deploy/docker/Dockerfile.ebpf)).
  *(Why the project chose it over a libbpf binding is not recorded in the
  repository, so this page makes no claim about other users of the library.)*
- Pre-1.0 here means an unstable API, not an unstable safety boundary. The
  kernel verifier, the in-kernel static checker every program must pass, sets
  what a loaded program may do. probectl's programs are observe-only, and a
  test enforces that independently of the library
  ([`observeonly_test.go`](../internal/ebpf/observeonly_test.go)).
- A bad upgrade costs the availability of the eBPF plane (programs fail to
  load), not data or privilege. The agent reports the failure and does not
  crash the host.

Controls that bound the risk:

1. **Exact pin.** `go.mod` names one version and `go.sum` carries its checksum.
2. **Kernel matrix.** The `ebpf-kernel-matrix` CI job boots each supported long-term-support
   (LTS) kernel under the QEMU emulator, then loads and attaches the real programs. A library
   break fails there, not on a customer's host. The job runs on x86-64 only.
   [CI pipeline](ci-pipeline.md) records that arm64 is compile-verified, not
   live-verified.
3. **Digest-verified objects.** The loader checks each embedded BPF object's
   digest before any kernel call, and refuses a tampered or stale object
   ([`integrity.go`](../internal/ebpf/integrity.go),
   [`trustboundary_test.go`](../internal/ebpf/trustboundary_test.go)).
4. **Dependabot isolation.** `cilium/ebpf` is excluded from the routine update
   group, so every bump is a separate pull request.
5. **Upgrade rule.** Read the release notes for verifier and loader changes.
   Require the kernel matrix, fuzz smoke tests and the agent overhead
   benchmark to pass.
6. **1.0 watch.** When the library tags v1, move to it in its own pull request
   and remove this section.

### Other notable pins

- `gosnmp` reads replies from polled devices, which are untrusted input.
  `FuzzSNMPPoll` ([`snmp_fuzz_test.go`](../internal/device/snmp_fuzz_test.go))
  feeds it hostile responses, and a malformed reply must not panic the agent.
  The pinned version is in `go.mod`.
- [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) protocol) ingest bodies are fuzzed for parse safety by `FuzzOTLPPayload`
  ([`receiver_fuzz_test.go`](../internal/otel/otlp/receiver_fuzz_test.go)).
- The [OpenTelemetry](glossary.md#opentelemetry) protocol buffers (`go.opentelemetry.io/proto/otlp`) are
  the wire schema for OTLP ingest. The `proto` CI job's
  breaking-change check governs probectl's own schemas, not this module.

## Licenses, the Grafana boundary and test counterparties

probectl's product must stay complete without a separately licensed
application. Native screens, APIs and workflows are authoritative. A client
that speaks an open protocol is welcome, but it stays operator-supplied and
optional, and an integration must not become a required runtime.

For third-party code, prefer MIT and equivalent permissive licenses (BSD, ISC,
Apache-2.0, 0BSD). [Editions and licensing](editions.md) covers the licenses
probectl itself ships under. A non-permissive runtime dependency is an
architecture and commercial-distribution decision. It needs explicit approval
from the product owner and a license review before it enters a build, CI,
packaging, Compose, Helm or the air-gap bundle.

[Grafana](glossary.md#grafana) is the worked boundary example.
`/v1/grafana` is probectl's own tenant-safe, Prometheus-compatible [HTTP](glossary.md#http) (Hypertext Transfer Protocol) API.
It is not a Grafana code dependency. The files under `deploy/grafana/` are
optional configuration examples for operators who already run Grafana.
Build a probectl surface natively rather than bundling or pinning an AGPL,
GPL, SSPL or BSL dashboard product to complete or test it; the license gate
below is the check on that rule. No
Grafana image, plugin or license is part of the probectl distribution.

[`scripts/check_dependency_license_policy.sh`](../scripts/check_dependency_license_policy.sh),
run by `make third-party-gate` in the `packaging-smoke` CI job, enforces two
rules:

1. In the generated [third-party inventory](third-party-licenses.md), no row
   whose scope contains `runtime` may carry a license that matches `UNKNOWN`,
   `AGPL`, `GPL`, `LGPL`, `SSPL`, `BUSL`, `BSL`, `COMMONS CLAUSE`,
   `ELASTIC LICENSE` or `PROPRIETARY`.
2. No Grafana image reference (`grafana/grafana` or `grafana/grafana-enterprise`)
   may appear in `.github`, `deploy`, `scripts`, the `Makefile` or `test`,
   apart from the one pin file below.

The gate needs `rg` (ripgrep). Without it, the gate exits with an error
instead of reporting a clean scan it never ran. Check it with:

```sh
SELFTEST=1 ./scripts/check_dependency_license_policy.sh
./scripts/check_dependency_license_policy.sh
```

At this commit they print:

```text
dependency-license-policy SELFTEST: OK (planted AGPL + Grafana runtime rejected; only the digest-pinned test counterparty is allowed)
dependency-license-policy: OK (no unapproved strong-copyleft runtime; no Grafana runtime outside the pinned test counterparty)
```

### Test counterparties

One exception is approved by the product owner (2026-12-04): a stock Grafana
may run in CI as a **test counterparty**, so the datasource API is proven
against the real client. The terms are narrow, and the gate enforces them:

- It runs as a separate, disposable container that the test talks to over HTTP.
  No Grafana code is imported, linked, vendored, copied or modified.
- It is pinned by digest in exactly one file,
  [`test/grafana/compose.yml`](../test/grafana/compose.yml). Any other Grafana
  image reference anywhere in the repository fails the gate, and so does a
  tag-only reference inside that file.
- It never enters a build, an image, a chart, Compose, [Terraform](glossary.md#terraform), the
  deployment bundle or the air-gap bundle, and no customer installs it.

[Ecosystem integrations](ecosystem-integrations.md) shows the datasource setup
the counterparty proves.

## Adding a dependency

The default answer is no. A new dependency has to clear all of these:

- It has a maintained upstream.
- Its license fits the rules above and [Editions and licensing](editions.md).
- It has no phone-home behavior, which is a
  [non-negotiable](../CONTRIBUTING.md#non-negotiables).
- The pull request names what it replaces.

Crypto never comes from a new dependency. It goes through `internal/crypto`
only, so a module validated under the Federal Information Processing Standards ([FIPS](glossary.md#fips)) can be compiled in. A CI lint guard rejects
cryptographic primitive imports elsewhere. Open the design discussion before
writing the code (see [Contributing](../CONTRIBUTING.md)).

## Operator pinning

The repository pins what it controls. Pin what you deploy.

**Images.** Shipped production Compose and the primary control-plane
[Helm](glossary.md#helm) chart require digest-pinned workload images. A
tag-only control image fails closed. The Dockerfiles digest-pin their base
images. Resolve the digest of the signed release, or of your approved mirror,
before you deploy:

```sh
docker inspect --format='{{index .RepoDigests 0}}' <image>
```

The privileged eBPF agent chart goes further:

- It refuses to render unless `image.tag` ends in `@sha256:` followed by a
  64-character digest ([`daemonset.yaml`](../deploy/helm/probectl-agent/templates/daemonset.yaml)).
  `image.allowTagOnly=true` is an explicit [break-glass](glossary.md#break-glass) for private registries
  you have already verified.
- It renders a Kyverno `ImageValidatingPolicy` by default. At admission, the
  policy checks that the image carries a digest and that the digest carries a
  [cosign](glossary.md#sigstore) signature from the probectl release workflow
  identity. It checks whatever `image.repository` you deploy, mirrors
  included. Install the policy before the [DaemonSet](glossary.md#daemonset).
  [Image admission](ops/image-admission.md) has the install order.
- Turning the policy off (`admission.imageIntegrity.enabled=false`) fails to
  render unless `admission.imageIntegrity.acceptedRisk` names the replacement
  control. Combining `image.allowTagOnly=true` with the policy enabled also
  fails to render ([`image-integrity-policy.yaml`](../deploy/helm/probectl-agent/templates/image-integrity-policy.yaml)).
- [`probectl-agent-image-integrity.kyverno.yaml`](../deploy/admission/probectl-agent-image-integrity.kyverno.yaml)
  is the same policy as one manifest, for clusters that manage admission
  separately from the workload chart.

**Analyzer image.** The [BGP](glossary.md#bgp) (Border Gateway Protocol) analyzer image pins its Python base with the
`PYTHON_VERSION` argument and a `@sha256:` digest on the `FROM` line of
[`Dockerfile.bgp-analyzer`](../deploy/docker/Dockerfile.bgp-analyzer).

**Python (the analyzer).** The runtime lock is
[`analyzer/requirements.lock`](../analyzer/requirements.lock). The test and
tool lock is [`analyzer/requirements-dev.lock`](../analyzer/requirements-dev.lock).
The editable-install build backend is pinned in `pyproject.toml` and
[`analyzer/requirements-build.lock`](../analyzer/requirements-build.lock).
CI installs the locks with `pip install --require-hashes`, then installs the
local analyzer with `--no-build-isolation --no-deps`; pip's default isolated
build would resolve build dependencies outside the hash lock. The dev lock is
generated with `uv pip compile pyproject.toml --extra dev --generate-hashes`.
The CI drift check recompiles the lock with a pinned `uv` and diffs it against
the committed file. When the check fails, regenerate with `--upgrade`. Without
it, `uv` keeps the committed pins and the drift stays. The tools that run
outside the lock (`ruff`, `black`, `pyyaml`, `uv`) carry exact pins in the
workflow. The advisory gate scans all three locks, checks the exact package/version
set against each receipt, and rejects any recorded advisory. This also covers
development tools, which execute in CI even though they do not ship in the
analyzer image.

## Software bill of materials and license inventory

A software bill of materials ([SBOM](glossary.md#sbom)) is a parts list of a
piece of software: every dependency and its version. A security team searches
it the day an advisory appears.

- **Every CI run** builds a CycloneDX SBOM of the Go module graph
  (`probectl-sbom.cdx.json`) in the `sbom` job, using `cyclonedx-gomod`
  installed at an exact version, and uploads it as a build artifact kept for
  90 days. The job is informational and is not a merge gate.
- **Every release** also ships a signed [SPDX](glossary.md#spdx) (Software Package Data Exchange) SBOM as a
  release asset. [Releasing](releasing.md) describes it.
- **The license inventory** is [Third-party licenses](third-party-licenses.md)
  plus [`NOTICE`](../NOTICE). [`scripts/gen_third_party.sh`](../scripts/gen_third_party.sh)
  generates both from the Go module graph, the `web/` and `browser-worker/`
  npm lockfiles, the Python analyzer lock and the vendored-asset manifest. The
  `dependency-scan` CI job regenerates them and fails on a diff, so a
  dependency change cannot leave the inventory stale. Release and
  [air-gap](glossary.md#air-gap) evidence carries the same inventory, so an
  offline operator can check whether probectl ships a given package.

## npm lockfiles and the Node toolchain

Node 26.12.1 with npm 11.20.0 is the product toolchain. Both `package.json`
files declare `engines` (`node` `>=26 <27`, `npm` `>=11 <12`) and
`packageManager` (`npm@11.20.0`). CI and release jobs select Node 26.12.1. The
digest-pinned `node:26-bookworm-slim` image supplies the web Docker build and
the lockfile helpers. `TestWebToolchainConsumersAgree` and
`TestWebNodeImageMatchesTheDockerfile`
([`web_lock_test.go`](../internal/cipolicy/web_lock_test.go)) fail when the
consumers drift apart.

Regenerate and check the web lock with the pinned toolchain:

```sh
scripts/web_npm.sh install --package-lock-only   # regenerate the web lock
scripts/check_web_lock.sh                        # validate with the pinned npm
```

[`check_web_lock.sh`](../scripts/check_web_lock.sh) runs `npm ci --dry-run`
under the pinned npm, because a lock can pass `npm audit` and the test suite
and still fail to install. It catches two shapes: a node the dependency tree
needs but the lock lacks (`EUSAGE`), and platform binaries recorded as
required (`REQUIRED_PLATFORM_BINARY`), which failed with `EBADPLATFORM` under
npm 10. npm 11 accepts some such locks, so the script also checks platform
optionality itself. Its `SELFTEST=1` mode plants both shapes and proves each is
rejected. A toolchain upgrade must pass clean installs and these
checks, and must never weaken them to accept a lock.

The web development toolchain (Vitest, Vite and the rest) is pinned in
[`web/package.json`](../web/package.json) and
[`web/package-lock.json`](../web/package-lock.json), which own those versions.
These tools run tests and build CSS and are not part of the shipped product.

Never validate a lock against a `node_modules` directory that already exists.
Run a real `npm ci`, then the typecheck, lint, format, unit and coverage tests,
the production build and the rendered accessibility checks in both themes. The
helpers mount `node_modules` on a temporary filesystem so a container install
cannot touch the host copy.

The browser-agent image combines that Node image with a digest-pinned
Playwright Chromium image. Chromium's version does not change with a Node
upgrade. The image removes npm, npx, Corepack and Yarn after it installs its
locked dependencies. It also upgrades named Ubuntu packages to exact versions
(`GNUPG_VERSION`, `OPENSSL_VERSION`, `TIFF_VERSION`, `DBUS_VERSION`,
`GLIBC_VERSION`, `SHADOW_VERSION`) from one dated snapshot of Ubuntu's own signed
archive (`UBUNTU_SNAPSHOT`) over HTTPS (HTTP over [TLS](glossary.md#tls)). Nothing
unreviewed is installed, and a checkout of an older release can still build the image:
the archive itself drops a version as soon as a newer one is out. The image scan of CI
says when a newer package fixes a vulnerability; raise the date and the versions
together then. The `ARG` block in
[`Dockerfile.browser-agent`](../deploy/docker/Dockerfile.browser-agent) lists
the Common Vulnerabilities and Exposures (CVE) identifiers those pins fix.

## Failure modes

| You see | It means | What to do |
| --- | --- | --- |
| `supply-pins gate FAILED` with a heading and lines | a floating reference | pin the named lines; never edit the gate |
| `check_action_pins` lists a workflow line | an action named by tag | replace the tag with its full commit SHA and keep the tag as a trailing comment |
| `go build` reports a checksum mismatch | a module's bytes differ from `go.sum` | stop and find out why; do not delete the `go.sum` line |
| the `proto` job reports drift | generated code does not match the pinned plugins | regenerate in the same commit as the tool bump |
| npm audit policy reports a failure for a High advisory | no unexpired exception matches the exact advisory, range and version | upgrade the package; add an exception only with the product owner's approval, and set an expiry |
| dependency-license-policy names a runtime package | its detected license is on the blocked list | get approval and a license review, or remove the package |
| dependency-license-policy exits with `ripgrep (rg) is required` | the scan could not run | install `rg`; the gate refuses to pass blind |
| Helm refuses to render the eBPF agent chart | the image is tag-only, or the policy and break-glass flags conflict | set `image.tag` to `<version>@sha256:<digest>` |
| the CI lock drift check fails for the analyzer | `requirements-dev.lock` no longer matches `pyproject.toml` | regenerate with `uv pip compile ... --upgrade`, under the Python and `uv` versions the CI message names |
