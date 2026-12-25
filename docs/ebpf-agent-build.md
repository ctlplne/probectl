# Building the eBPF agent and its kernel-matrix CI

> - **Kind:** Reference
> - **What it is:** How the live [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) agent is built from C source to a signed binary, and how the `ebpf-kernel-matrix` job loads its programs on real Linux kernels in continuous integration (CI).
> - **Why it exists:** Kernel code cannot be proven by reading it or compiling it. The kernel's verifier decides at load time, so the build must be repeatable and CI must load every program on real kernels.
> - **Use it when:** You build the agent, change the BPF (Berkeley Packet Filter) C code or the build scripts, a `ebpf-kernel-matrix` row fails, or you need to reproduce a kernel failure on a laptop.
> - **Read before:** [eBPF host agent](ebpf-agent.md), for what the agent observes and the privileges it needs.
> - **Read after:** [CI pipeline overview](ci-pipeline.md), for where these jobs sit among the others, and [Releasing probectl](releasing.md#the-ebpf-integrity-proof), for the proof a release must pass.

## The idea

The eBPF agent is a Go program that loads small programs into the Linux
kernel. The programs are written in C, compiled to a kernel-loadable object,
and embedded in the agent binary. That creates two build problems.

1. **The agent has two builds.** A plain `go build` gives a *fixture* agent
   that replays recorded events and needs no kernel pieces. The *live* agent
   (`-tags ebpf`) carries the loader and the compiled objects. A live agent
   that is secretly a fixture agent would look healthy and observe nothing,
   so the build and the release check which one they produced.
2. **Kernels differ.** The kernel's verifier accepts or rejects a program
   when it is loaded, on that kernel. Only loading on real kernels shows
   whether it works.

This page covers the [Building](#building) side first, then the
[Kernel-matrix CI](#kernel-matrix-ci) side.

## Building

### The two builds

| Build | Command | Source | Needs |
| --- | --- | --- | --- |
| Default, any OS | `make build` | The stub source, with no `-tags ebpf` | Nothing beyond Go. Only `-tags ebpf` files import the `cilium/ebpf` loader, so the default build never compiles or links it ([`compiled_noebpf.go`](../internal/ebpf/compiled_noebpf.go)). |
| Live, Linux | `make ebpf-agent` | The [CO-RE](glossary.md#co-re) (compile once, run everywhere) loader | `clang`, `bpftool` and a kernel that publishes [BTF](glossary.md#btf) at `/sys/kernel/btf/vmlinux`. The libbpf BPF headers are vendored under [`internal/ebpf/bpf/headers/`](../internal/ebpf/bpf/headers/VENDOR.md), so no `libbpf-dev` package is needed. |

[CO-RE](glossary.md#co-re) is what lets one compiled object run on many
kernels. The build dumps your kernel's type definitions to a header
(`vmlinux.h`), and the loader adjusts the object to the target kernel's BTF
at load time.

### What `make ebpf-agent` does

The target ([`Makefile`](../Makefile), `ebpf-agent`) runs four steps in order:

1. **Dump kernel types.** `bpftool btf dump file /sys/kernel/btf/vmlinux format c`
   writes `internal/ebpf/bpf/vmlinux.h` from the build host's own BTF. The
   target stops first if `clang` or `bpftool` is missing.
2. **Compile the objects.** [`internal/ebpf/gen_bpf.sh`](../internal/ebpf/gen_bpf.sh)
   runs `bpf2go` for `l4flow` (the connection program, which attaches to a kernel tracepoint, a fixed hook point in kernel code, one object
   for all architectures) and `sslsniff` (a uprobe program, which hooks a function in a user-space library; the [TLS](glossary.md#tls) (Transport Layer Security) library program; its
   register layout differs per architecture, so it is built for one target
   architecture). `bpf2go` is the `cilium/ebpf` generator that compiles the C
   with `clang` and embeds the object in Go source.
3. **Write the digest manifest.** `go run ./gendigests .` in `internal/ebpf`
   writes a [SHA-256](glossary.md#sha-256) manifest of every `*_bpfel.o`
   object to `bpf_digests_ebpf.go`
   ([`gendigests/main.go`](../internal/ebpf/gendigests/main.go)).
4. **Build the binary.** `go build -tags ebpf` writes
   `probectl-ebpf-agent` under the build directory.

```sh
make ebpf-agent
```

On success the last line printed is `built <bin-dir>/probectl-ebpf-agent
(eBPF loader enabled)`. This page shows no output from the build: it needs
Linux, `clang` and `bpftool`.

[`gen_bpf.sh`](../internal/ebpf/gen_bpf.sh) is the one place the `bpf2go`
flags live. `make ebpf-agent`, the Dockerfile, the CI jobs and
`go generate` all call it, so a build change touches one file
(`TestGenBpfScript` in [`gen_bpf_test.go`](../internal/ebpf/gen_bpf_test.go)
guards its three load-bearing parts). It does three jobs:

- It selects the compiler: `clang-14` by default, overridable with `CLANG`.
  If the pinned compiler is missing it prints a warning and falls back to an
  unpinned `clang`, because a silent fallback would break reproducible
  digests.
- It compiles against the vendored headers (`-I./bpf/headers`) instead of the
  host's libbpf.
- It checks whether the dumped `vmlinux.h` already defines
  `struct user_pt_regs`. If it does (a native arm64 host), it sets
  `-DPROBECTL_VMLINUX_HAS_USER_PT_REGS` so the compatibility shim steps aside.
  If it does not (an x86 host building the arm64 object), the shim supplies
  the struct.

The build writes files that git ignores
([`internal/ebpf/.gitignore`](../internal/ebpf/.gitignore)): `bpf/vmlinux.h`,
`*_bpfel.go`, `*_bpfeb.go`, `*_bpfel.o`, `*_bpfeb.o` and
`bpf_digests_ebpf.go`. They are regenerated on every build, and the default
build needs none of them.

### The pinned toolchain

A distro `clang` changes between rebuilds, and a different compiler yields
different object bytes, which would break the digests below. So release and
CI builds run the compiler in a named stage of
[`deploy/docker/Dockerfile.ebpf`](../deploy/docker/Dockerfile.ebpf),
`ebpf-toolchain`. It pins the compiler path at three layers:

| Layer | Pin in `Dockerfile.ebpf` |
| --- | --- |
| Base image | A Go and Debian `bookworm` image, referenced by digest. The Go version is the repository pin in [Go toolchain provenance](build/toolchain.md). |
| Package archive | Debian snapshot `DEBIAN_SNAPSHOT=20260702T000000Z`, an immutable dated copy of the archive. |
| Packages | `clang-14` `1:14.0.6-12`, `llvm-14` `1:14.0.6-12`, `bpftool` `7.1.0+6.1.174-1`. |

The stage also writes `/usr/local/share/probectl/ebpf-toolchain.txt`, a
receipt that lists these pins. [`scripts/run-ebpf-toolchain.sh`](../scripts/run-ebpf-toolchain.sh)
builds that stage, then runs your command inside it as your own user, with
the repository at `/src` and the host's `/sys/kernel/btf` mounted read-only.
The `ebpf-kernel-matrix` job, the shipped-agent receipt in the `integration`
job and the release job all generate objects this way.

The BTF is a real input. The objects come from `vmlinux.h`, so another
kernel's BTF produces different bytes from the same source. For that reason
the signed release file `probectl_<version>_ebpf-toolchain.txt` records `btf_kernel` and `btf_sha256`.
[`build-release-binaries.sh`](../scripts/build-release-binaries.sh) copies the toolchain receipt to that name (line 133) and appends the two BTF lines (line 143), and `release.yml` asserts the file exists.

### The shipped artifacts are live builds

Fixture mode is for development and tests. Every shipped form of the agent
is built with `-tags ebpf`, and each path checks that.

| Artifact | How it is built | Check that it is live |
| --- | --- | --- |
| Container image | `Dockerfile.ebpf` runs `gen_bpf.sh` and `gendigests` for the image's target architecture, then `go build -tags ebpf`. It needs a readable `/sys/kernel/btf/vmlinux` in the build container and stops with a message if it is missing. | The `ebpf-image-live` CI job builds the image, copies out the binary and requires `go version -m` to show `-tags=...ebpf` ([`ci.yml`](../.github/workflows/ci.yml)). |
| Downloadable binaries `probectl-ebpf-agent_<version>_linux_{amd64,arm64}` | [`scripts/build-release-binaries.sh`](../scripts/build-release-binaries.sh), `build_ebpf_binary`, runs the same dump, `gen_bpf.sh` and `gendigests` steps for each architecture. | `assert_ebpf_buildinfo` fails the release if the build info lacks the `ebpf` tag: "refusing to release a fixture-only eBPF agent". |
| `.deb` and `.rpm` packages | The `packages` job in [`release.yml`](../.github/workflows/release.yml) wraps the signed binary. | The step "Assert packaged eBPF binary is live" repeats the build-info check before packaging. |

To run the release check yourself on a binary:

```sh
VERSION=v0.1.0 COMMIT="$(git rev-parse HEAD)" bash scripts/build-release-binaries.sh
go version -m dist/probectl-ebpf-agent_v0.1.0_linux_amd64 | grep -E 'build[[:space:]]+-tags=.*ebpf'
```

The first command builds every shipped binary, so run it inside the pinned
toolchain (`bash scripts/run-ebpf-toolchain.sh bash scripts/build-release-binaries.sh`,
as `release.yml` does). The second prints a `build -tags=...` line only for a
live build.

### Trust boundary and the digest manifest

probectl does not support operator-supplied BPF objects. The chain is: C
source, then `bpf2go` with the pinned `clang`, then objects **embedded in the
binary**, then a SHA-256 manifest baked at the same build, then
`verifyObjectDigest` before any kernel load, then a [cosign](glossary.md#sigstore)
signature on the binary and image at release. `TestNoOperatorSuppliedBPFObjectPath`
([`trustboundary_test.go`](../internal/ebpf/trustboundary_test.go)) fails the
build if any code under `internal/ebpf` adds a filesystem or environment path
for loading an object.

Be exact about what each control proves:

- The digest proves **generator freshness and binary self-consistency**. The
  manifest comes from the same-build manifest step, so a rebuild produces a
  matching one. An object that does not match its manifest (swapped, corrupted
  or left behind by an un-run generator) refuses to load.
- Tamper protection for the *shipped* artifact is the **cosign release
  signature**. It covers the objects, the manifest and the binary together, so
  a swapped object cannot ride a signed binary.

[eBPF host agent](ebpf-agent.md#trust-boundary-how-the-bpf-objects-are-verified)
walks the chain step by step. [Releasing probectl](releasing.md#the-ebpf-integrity-proof)
describes the three release checks (signed, fresh, loaded) that
[`scripts/release_ebpf_integrity.sh`](../scripts/release_ebpf_integrity.sh) runs.

To list the objects a binary links and their digests without loading anything,
run its `bpf-manifest` subcommand. On a fixture build it refuses, because an
empty manifest must never read as a clean one. This is the real output from
this checkout:

```sh
go run ./cmd/probectl-ebpf-agent bpf-manifest
```

```text
probectl-ebpf-agent bpf-manifest: this build links no BPF object (it is not the -tags ebpf Linux build)
exit status 1
```

The `exit status 1` line is printed by `go run`. The refusal is tested in
[`bpf_manifest_test.go`](../cmd/probectl-ebpf-agent/bpf_manifest_test.go). A
live build prints one JSON object, `{"objects":[...]}`, where each entry has `name`, `manifest_sha256` and `embedded_sha256` (the digest of the bytes linked into the binary; empty for the other architecture's TLS object). It then exits non-zero if an embedded object does not match its manifest row ("the agent refuses to load it"), or if the manifest covers no object the binary links ([`main.go`](../cmd/probectl-ebpf-agent/main.go), `runBPFManifest`).

## Kernel-matrix CI

Static checks and compiling are not enough for kernel code. The
`ebpf-kernel-matrix` job **loads and attaches** every BPF program on real
long-term-support (LTS) kernels. It uses two tools:

- **QEMU**, a machine emulator that boots a whole kernel in a throwaway
  virtual machine (VM).
- **`vimto`**, a small tool that boots a kernel under QEMU and runs a Go test
  binary inside it. The job installs `lmb.io/vimto@v0.4.0`.

The kernel images are `ghcr.io/cilium/ci-kernels`, each referenced by digest
(a cryptographic hash) rather than a floating tag, so a row always boots the
same kernel.

### What the job does

The job is defined in [`ci.yml`](../.github/workflows/ci.yml) as
`ebpf-kernel-matrix`. Its steps, in order:

1. Install QEMU on the hosted `ubuntu-latest` runner. The packages are cached
   because the package mirror was slow enough to exhaust the step limit.
2. Generate the BPF objects inside the pinned toolchain
   (`scripts/run-ebpf-toolchain.sh`): dump `vmlinux.h`, run `gen_bpf.sh`, run
   `gendigests`.
3. Run `govulncheck` on the `-tags ebpf` packages. The ordinary vulnerability
   scan cannot load those packages without the generated objects.
4. Check for `/dev/kvm` and **fail the job if it is missing**. KVM is the
   kernel's hardware-assisted virtualization. Without it the VM would emulate
   every instruction, far too slowly. A missing device is an infrastructure
   failure, never a green compile-only pass.
5. Run `go test -tags ebpf -exec "vimto -memory size=256M -smp cpus=2 -kernel <image> -sudo exec --" -run <regex> ./internal/ebpf/`.
   `-exec` makes `go test` hand the compiled test binary to `vimto`, which
   boots the kernel and runs the binary inside it as root.

The guest gets 256 MiB instead of the `vimto` default of 128 MiB. The non-root test starts a second copy of the test binary, and in 128 MiB the 5.15 guest was killed ([`ci.yml`](../.github/workflows/ci.yml), the comment above the step). The local lane script adds a second reason: on an arm64 6.6 guest the [L4](glossary.md#l4-and-l7) (layer 4, transport) ring buffer could not be created in the little memory left. It gets two CPUs instead of one, because some of what the agent does it does for each CPU: `TestLiveTracefsProbeRunsOnEveryCPU` attaches a counter the way the agent attaches under its two capabilities and calls it from every CPU.

### The rows

[CI pipeline overview](ci-pipeline.md#4-ebpf) lists the matrix rows and what
each proves: two LTS kernels (5.15 and 6.6) and a hardened 6.6 row, all on
x86_64. The tests behind them live in [`internal/ebpf`](../internal/ebpf/):

| Test | What it proves |
| --- | --- |
| `TestLiveLoadAttachL4Flow`, `TestLiveIPv6Flow`, `TestLiveBytePacketCounters` | The L4 tracepoint program loads, attaches and counts flows and bytes. |
| `TestLiveLoadAttachSslsniff`, `TestLiveGnuTLSAttach`, `TestLiveScopeAllowlistAttach` | The TLS library probes attach. They need [tenant](glossary.md#tenant) consent and a workload scope in the config. They skip, with a message, when the VM root file system lacks what they need: a supported TLS library, or the `openssl` binary. |
| `TestLiveNonRootL4Attach` | The L4 attach works as the [systemd](glossary.md#systemd) unit's non-root identity (uid 65534) with only the [Linux capabilities](glossary.md#linux-capability) `CAP_BPF` (load BPF programs) and `CAP_PERFMON` (attach them to performance hooks), and with tracefs hidden. It fails, not skips, if `unshare`, `setpriv` or `mount` is missing. |
| `TestLiveInboundEdgeOrientation` | Inbound connections to a listening port yield one client-to-server edge keyed on the listen port, attributed to the listening process. |
| `TestLiveAgentBoot` | One full agent run with a 200 ms flush interval publishes through an in-memory bus. |
| `TestLiveHardenedLockdownIntegrity` | Load and attach still work with kernel lockdown at `integrity`, and the capability probe reports the mode truthfully. |

Every load goes through `verifyObjectDigest`, so the digest check runs on
every row.

The lockdown test runs only when `PROBECTL_TEST_SET_LOCKDOWN=integrity` is set,
so the ordinary rows never change their VM. It writes `integrity` to
`/sys/kernel/security/lockdown`, a one-way change that is safe only in a
throwaway VM. It skips, with a message, if the kernel has no lockdown module
or the write fails. A kernel from a secure-boot distribution is the remaining
coverage gap named in the test's skip message.

### Reproduce a row on your laptop, without KVM

```sh
make ebpf-kernel-lane KERNEL=5.15 RUN=TestLiveInboundEdgeOrientation
```

`make ebpf-kernel-lane` calls [`scripts/ebpf-kernel-lane.sh`](../scripts/ebpf-kernel-lane.sh)
(defaults: `KERNEL=5.15`, `RUN=TestLive`). It needs Docker and does this:

1. Picks the kernel image. On an amd64 host it reads the row's digest-pinned
   image from `ci.yml`, so the lane cannot drift from CI. On an arm64 host it
   uses the same `ci-kernels` series' arm64 build, pinned in the script,
   because the CI digests are amd64-only. `KERNEL` also accepts a full image
   reference.
2. Generates the BPF objects with the pinned toolchain unless they already
   exist (`GEN=1` forces it).
3. Builds a small lane image: the repository's pinned Go, QEMU,
   `iproute2`, `util-linux` and the same `vimto` version.
4. Runs the same `go test -tags ebpf -exec "vimto ..."` command as CI, with
   `VIMTO_DISABLE_KVM=1` so QEMU emulates in software. The guest has two CPUs
   and 256 MiB of memory; `PROBECTL_EBPF_LANE_MEMORY` overrides the memory.
5. Passes `PROBECTL_TEST_SET_LOCKDOWN` through, so the lockdown row reproduces
   with `PROBECTL_TEST_SET_LOCKDOWN=integrity scripts/ebpf-kernel-lane.sh 6.6 TestLiveHardenedLockdown`.

The script's header records measurements from an arm64 Mac with Docker
Desktop: a VM boot takes about 6 seconds, and the
`TestLiveInboundEdgeOrientation` plus `TestLiveNonRootL4Attach` pair about 40
seconds. The lane is a reproduction tool, not evidence: the CI job still
requires KVM. When you adopt a new LTS kernel, change the row in `ci.yml` and
the arm64 pin in the script.

### arm64 is compile-verified, not live-verified

A decision on 2026-09-19 removed the arm64 row. [CI pipeline overview](ci-pipeline.md#4-ebpf)
records the decision and why. In short, `vimto` does not emulate across
architectures, so a live arm64 row needs a self-hosted Linux/ARM64 runner with
a `kvm` label. This repository has none. A queued job that never starts
stops the whole run from reaching a conclusion, and every release tag timed
out waiting for it.

What arm64 has instead:

- The same pinned toolchain builds the BPF objects for arm64 (`TARGETARCH` in
  `Dockerfile.ebpf`, the `ARCHES` loop in `build-release-binaries.sh`).
- The release builds `probectl-ebpf-agent_<version>_linux_arm64` with
  `-tags ebpf`, and the build-info check refuses a fixture-only build.

So the arm64 agent is proven to compile and to carry the live CO-RE loader.
It is **not** proven that the kernel verifier accepts the programs or that
the attach succeeds on arm64. Do not describe arm64 eBPF as live-load-proven
until the runner exists and the row is back. To restore it, follow the comment
above the job in `ci.yml`: attach an ARM64 runner with `/dev/kvm` and the
`kvm` label, add one matrix entry that reuses the 6.6 image, and update this
page, [CI pipeline overview](ci-pipeline.md) and the
[agent security whitepaper](security/agent-whitepaper.md) in the same change.

### Failure modes

| You see | Cause | Fix |
| --- | --- | --- |
| `no /dev/kvm on <arch> runner` | The runner has no KVM. | Use a runner with `/dev/kvm`. The job never falls back to compile-only. |
| `bpftool: command not found` in the toolchain step | A login shell dropped `/usr/sbin` from `PATH`. | Run the toolchain with `bash -c`, not `bash -lc`, as `ci.yml` does. |
| `gen_bpf.sh: bpf/vmlinux.h missing` | The `bpftool btf dump` step did not run. | Dump `vmlinux.h` first. |
| `exec: guest: signal: killed` | The guest ran out of memory. | Keep `size=256M` or more. |
| `BPF object ... digest mismatch` at load | The object and the manifest come from different builds. | Run `bpf2go` and `gendigests` together, or use `make ebpf-agent`. |
| `TestLiveHardenedLockdownIntegrity` skipped | The kernel has no lockdown module, or the write failed. | Expected on a kernel without the module. |
