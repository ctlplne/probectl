# Go toolchain provenance

> - **Kind:** Reference
> - **What it is:** The record of which Go compiler probectl builds with, where the pin is written, and how a build checks that the compiler is the official upstream release.
> - **Why it exists:** A compiler that nobody can trace is a supply-chain risk, and a loose version number makes the vulnerability scanner report fixed bugs as open. One exact pin, kept the same in every file that names it, makes builds repeatable and scans honest.
> - **Use it when:** You bump the Go version, a [FIPS](../glossary.md#fips) or offline build refuses to start, `govulncheck` reports a standard-library finding, or a reviewer asks where the compiler comes from.
> - **Read before:** [Development](../development.md), for how to build on your machine.
> - **Read after:** [Dependency policy](../dependency-policy.md), for how every other third-party input is pinned and reviewed.

## What a toolchain is

When you run `go build`, something has to be the Go compiler. A **toolchain**
is that something as one versioned unit: the compiler, the standard library and
the `go` tool, released together under one version number. A Go version has
three numbers, `MAJOR.MINOR.PATCH`. The patch number is the one that carries
only fixes.

probectl builds with the official upstream Go release, pinned to one exact
patch version: `1.26.11`. The repository has no custom, forked or vendored
compiler. Anyone auditing a build can reproduce it from the public upstream
release.

## Where the pin is written

The version is named in several files that must agree. This table is the one
home for the pin. Other pages link here.

| File | Line | What it sets |
| --- | --- | --- |
| [`go.mod`](../../go.mod) | `go 1.26.11` | The language and version floor for the main module. |
| [`test/go.mod`](../../test/go.mod) | `go 1.26.11` and `toolchain go1.26.11` | The same for the integration-test module. |
| [`go.work`](../../go.work) | `go 1.26.11` and `toolchain go1.26.11` | The workspace file that ties the two modules together for local builds. |
| [`ci.yml`](../../.github/workflows/ci.yml), [`release.yml`](../../.github/workflows/release.yml), [`nightly.yml`](../../.github/workflows/nightly.yml), [`security-scan.yml`](../../.github/workflows/security-scan.yml), [`ci-speed-prefix-qualification.yml`](../../.github/workflows/ci-speed-prefix-qualification.yml) | `GO_VERSION: "1.26.11"` | The version `actions/setup-go` installs. |
| [`codeql.yml`](../../.github/workflows/codeql.yml) | `go-version: "1.26.11"` (line 64) | A literal in the analysis job, not `GO_VERSION`. |
| [`endpoint-package-standins.yml`](../../.github/workflows/endpoint-package-standins.yml), [`routing-transfer.yml`](../../.github/workflows/routing-transfer.yml) | `go-version-file: go.mod` | These two read the version from `go.mod`, so a bump needs no edit here. |
| [`deploy/docker/Dockerfile`](../../deploy/docker/Dockerfile), [`Dockerfile.bgp-analyzer`](../../deploy/docker/Dockerfile.bgp-analyzer), [`Dockerfile.browser-agent`](../../deploy/docker/Dockerfile.browser-agent) | `ARG GO_VERSION=1.26.11` | The Go version of each image builder stage. The main builder image is also pinned by digest. |
| [`deploy/docker/Dockerfile.ebpf`](../../deploy/docker/Dockerfile.ebpf) | `ARG GO_VERSION=1.26.11` at lines 20 and 25 | Two stages each declare the argument, so change both lines. |
| [`scripts/ebpf-kernel-lane.sh`](../../scripts/ebpf-kernel-lane.sh) (line 111), [`scripts/kyverno_admission_smoke.sh`](../../scripts/kyverno_admission_smoke.sh) (line 204) | `golang:1.26.11-bookworm@sha256:...` | A builder image pinned by tag and digest. The kyverno script also names the version in a comment at line 78. |
| [`scripts/govulncheck_packages.sh`](../../scripts/govulncheck_packages.sh) (line 35), [`scripts/ci_integration_inventory_compare.py`](../../scripts/ci_integration_inventory_compare.py) (line 255) | `go 1.26.11` and `"go_version": "1.26.11"` | Self-test literals. They are test inputs, but a bump should keep them equal to the pin. |

A bump changes every row above except the two that read `go.mod`. Complete CI on the exact resulting
commit qualifies it (see [CI qualification](ci-qualification.md)).

## How a build gets the compiler

1. **Acquisition.** A `go` directive that names a version newer than the
   installed `go` triggers Go's *toolchain management*: since Go 1.21 the
   installed `go` tool can fetch and run a different, newer toolchain on demand.
   It downloads the named toolchain through the Go module proxy, as it does for
   any module, and verifies it against the public Go checksum database, an
   append-only public ledger of the hash of every published module and
   toolchain. A swapped or corrupted toolchain fails that checksum and does not
   run. This is Go's own behaviour *(unverified here: it is defined by Go, not
   by this repository; the `go.mod` header comment records the intent as
   "sumdb-verified on download")*.
2. **Pinning.** The directive names the exact patch, not a loose `1.26`, so
   every developer machine resolves to the same compiler. A machine running an
   older Go fetches and checks `1.26.11` before it compiles anything. The
   workflows that build and gate shipped artifacts install the same patch
   through `GO_VERSION`.
3. **The `GOTOOLCHAIN=local` modes.** Some builds forbid any download. They set
   `GOTOOLCHAIN=local`, so whatever Go is installed is the only Go. The FIPS
   distribution build (`make build-fips`, [`Makefile`](../../Makefile)), the
   main image builder ([`Dockerfile`](../../deploy/docker/Dockerfile)), the
   `codeql.yml` analysis and `scripts/kyverno_admission_smoke.sh` all use it.
   An offline or air-gapped build works the same way: with no network there is
   no toolchain download, so the local Go must already satisfy the floor or the
   build refuses.

## Why it is built this way

**Exact-patch pinning keeps `govulncheck` honest.** `govulncheck`, Go's
official vulnerability scanner, attributes standard-library findings by Go
version. A bare `go 1.26` scans as `1.26.0` and would report every
already-patched standard-library vulnerability. Naming `1.26.11` makes the scan
reflect the real, patched toolchain. The comment at the top of `go.mod` says
the same.

**`go.work` carries an explicit `toolchain` line.** The patched standard
library is the minimum every build must use. `go.work` must not name an older
Go than the modules' `go.mod`. Go rejects such a workspace whenever it cannot
fetch a newer toolchain, and under `GOTOOLCHAIN=local` it never can. A
`go.work` that said `go 1.26` broke the `build-fips` CI job once. The comment
in `go.work` records that failure (SUPPLY-007). Keep the `go` and `toolchain`
lines of `go.work` in step with `go.mod`.

**`1.26.11` is pinned forward on purpose.** The pin carries the upstream
standard-library security fixes released up to that patch. The comment in
[`go.work`](../../go.work) lists the advisories each recent patch fixed, for
example `GO-2026-6809` in 1.26.10 and `GO-2026-6859` in 1.26.11, and is the
single place that list is kept. The list grows with every bump, so this page
does not copy it. To see what a Go release fixed, run `govulncheck` against it
with `make vuln` ([`Makefile`](../../Makefile)); the `security-scan.yml`
workflow runs the same scan weekly.

## What to check after a bump

1. Change every row of [the table](#where-the-pin-is-written) to the same patch.
2. Run `make vuln` to confirm no standard-library finding remains.
3. Run `make build-fips`. It runs under `GOTOOLCHAIN=local`, so it fails fast
   when `go.work` and `go.mod` disagree.
4. Dispatch a [complete CI qualification](ci-qualification.md) on the exact
   commit.
