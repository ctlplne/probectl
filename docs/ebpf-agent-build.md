# Building the eBPF agent and its kernel-matrix CI

## Kernel-matrix CI

Static checks aren't enough for kernel code, so the `ebpf-kernel-matrix` CI job
actually **loads and attaches** every BPF program on real LTS kernels (LTS —
long-term support — the kernel lines distros actually ship; the images are
digest-pinned, i.e. referenced by cryptographic hash rather than a floating tag)
under **QEMU** — a machine emulator that boots a complete kernel inside an
ephemeral VM — via `vimto`, a small tool that runs a Go test suite inside such a
booted kernel. It runs the live smoke: l4flow raw-tracepoint attach (as root and
again as the systemd unit's non-root identity, `TestLiveNonRootL4Attach`),
sslsniff uprobe attach (consented + scoped), one full agent flush cycle, with
object-digest verification on the load path. The images are `ghcr.io/cilium/ci-kernels`.

The matrix is **5.15** and **6.6** on x86_64, plus a **hardened
entry** on x86_64 that raises kernel lockdown to **integrity** inside the
ephemeral VM (`TestLiveHardenedLockdownIntegrity`, gated on
`PROBECTL_TEST_SET_LOCKDOWN=integrity`) and proves load+attach still works there
while the probe reports the mode truthfully (confidentiality is the blocking mode;
the test skips loudly if the CI kernel lacks the lockdown LSM — a secure-boot
distro-kernel image is the remaining infrastructure gap).

**Reproducing a matrix row locally, without KVM.** `make ebpf-kernel-lane
KERNEL=5.15 RUN=TestLiveInboundEdgeOrientation` (`scripts/ebpf-kernel-lane.sh`)
boots the row's kernel with the same vimto, under QEMU's software emulation
(TCG, `VIMTO_DISABLE_KVM=1`) inside a Docker container, so a matrix failure can
be debugged on a laptop — macOS Docker Desktop included. On an amd64 host it uses
the row's digest-pinned image from `ci.yml`; on an arm64 host it uses the same
ci-kernels series' arm64 build, pinned in the script, because the CI digests are
amd64-only manifests. The guest gets 256M, the size the CI matrix boots (vimto's
default 128M leaves too little free for the ring buffer and for the non-root
attach's second test process; `PROBECTL_EBPF_LANE_MEMORY` overrides it). A boot takes seconds and the full `TestLive` set about two
minutes on an arm64 Mac. It is a reproduction lane, not evidence: the CI job
still requires KVM, and it does not change the arm64 claim below.

One arch nuance worth knowing: the live QEMU boot needs KVM (the kernel's
hardware-assisted virtualization, which lets the VM run at near-native speed
instead of instruction-by-instruction emulation) for usable speed, and vimto does
not emulate cross-arch — so an arm64 row cannot ride a hosted x86_64 runner. If
`/dev/kvm` is missing the job fails rather than falling back to compile-only
coverage. Bump the matrix when adopting a new LTS.

**arm64 eBPF is compile-verified, not live-verified** (decision D-13, 2026-09-19).
The BPF objects are built for arm64 by the same pinned clang/llvm/bpftool
toolchain, the `probectl-ebpf-agent_linux_arm64` binary is built with `-tags ebpf`
and the release gate refuses a fixture-only build — so the arm64 agent is proven to
COMPILE and to carry the live CO-RE loader. What is NOT proven on arm64 is the
kernel verifier accepting the programs and the attach succeeding: that needs a
self-hosted Linux/ARM64 runner with a `kvm` label, which does not exist for this
repository. The row was removed rather than left queued forever, because a job that
never starts means the whole CI run never reaches a conclusion and every release
tag times out waiting for it. Do not describe arm64 eBPF as live-load-proven until
that runner exists and the row is back.

## Building

| Build | Command | Source | Needs |
|---|---|---|---|
| Default (any OS) | `make build` | FixtureSource / stub | nothing extra |
| Live eBPF (Linux) | `make ebpf-agent` | CO-RE loader | clang + bpftool + a BTF kernel (libbpf BPF headers are vendored in-repo under `internal/ebpf/bpf/headers/` — no `libbpf-dev` needed) |

Release builds do not rely on the GitHub runner's live apt repository state for
the compiler path. `deploy/docker/Dockerfile.ebpf` exposes a named
`ebpf-toolchain` stage with a digest-pinned Go/Debian base, Debian snapshot
`20260702T000000Z`, and exact `clang-14`, `llvm-14`, and `bpftool` package
versions. CI and release run BPF generation through
`scripts/run-ebpf-toolchain.sh`, and downloadable releases include a signed
`probectl_<version>_ebpf-toolchain.txt` receipt beside the binaries and SBOM.
The receipt also records the build host's kernel BTF (`btf_kernel`,
`btf_sha256`): `vmlinux.h` is dumped from it, so it is an input of the object
bytes. `probectl-ebpf-agent bpf-manifest` prints the build-time digest manifest
beside the digest of each object the binary links, without loading anything.
Before a release is published, `scripts/release_ebpf_integrity.sh` proves the
signed agent is verifiable, regenerates byte for byte from the tagged source,
and loads on the runner's kernel with the object its manifest names (see
[releasing.md](releasing.md)).

**The shipped artifacts are live builds.** Fixture mode is dev/test-only. The
shipped agent image is the live `-tags ebpf` build: `deploy/docker/Dockerfile.ebpf`
runs the same `bpf2go` + digest-generation path (`bpf2go` is the `cilium/ebpf`
generator that compiles the C with `clang` and embeds the resulting BPF object
into Go source). The downloadable `probectl-ebpf-agent_linux_{amd64,arm64}`
binaries use the same generator path through `scripts/build-release-binaries.sh`
instead of the plain cross-compile loop, and the deb/rpm package job checks that
same binary before wrapping it. The CI/release gates **fail unless Go build
metadata records `-tags=ebpf`** — so a fixture-only image, binary, or package
cannot ship unnoticed.

**Trust boundary (decided):** operator-supplied BPF objects are deliberately **not
supported**. The chain is: source → `bpf2go` (pinned `clang`) → objects **embedded
in the binary** → a SHA-256 manifest baked at the same build → `VerifyObjectDigest`
before any kernel load → the binary/image **cosign-signed** at release (cosign is
the Sigstore artifact-signing tool — the signature proves the artifact came from
this repo's release workflow). The release signature covers the objects +
manifest *together*, so a swapped object can't ride a signed binary. A static gate (`TestNoOperatorSuppliedBPFObjectPath`) trips if
anyone adds a filesystem/env object-load path.

The live build regenerates `vmlinux.h` (a generated header containing the
kernel's type definitions, dumped from its BTF) from the running kernel, runs
`bpf2go`, and writes the SHA-256 manifest (`gendigests` → `bpf_digests_ebpf.go`)
that the loaders verify before **any** kernel load — an object that does not
match its same-build manifest (swapped, corrupted, or left behind by an un-run
generator) refuses to load. Be precise about what each control proves: the
digest proves **generator freshness and binary self-consistency** (the manifest
comes from the same build, so a rebuild produces a matching one); tamper
protection for the *shipped* artifact is the **cosign release signature** above,
which covers objects + manifest + binary together.
The `cilium/ebpf` loader dependency is already pinned in
`go.mod`; only the `-tags ebpf` files import it, so the default build never
compiles or links it. On the build host:

```sh
make ebpf-agent                    # bpftool + bpf2go + go build -tags ebpf
```

A single wrapper, `internal/ebpf/gen_bpf.sh`, is the one place the `bpf2go` flags
and the arch-compat shim live — `make ebpf-agent`, the Dockerfile, the CI jobs, and
`go generate` all route through it, so a build change touches one file instead of
drifting across many. Release downloads add one more wrapper around the same path:

```sh
VERSION=v0.1.0 COMMIT="$(git rev-parse HEAD)" bash scripts/build-release-binaries.sh
go version -m dist/probectl-ebpf-agent_v0.1.0_linux_amd64 | grep -E 'build[[:space:]]+-tags=.*ebpf'
```

The generated bindings (`l4flow_bpfel.go`, `bpf/vmlinux.h`) carry
`//go:build ebpf`, are git-ignored, and are regenerated per build.
