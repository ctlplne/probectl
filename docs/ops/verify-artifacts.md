# Verify release artifacts

> - **Kind:** How-to
> - **What it is:** The procedure for checking, by hand with [cosign](../glossary.md#sigstore) (the command-line tool of [Sigstore](../glossary.md#sigstore)), that a probectl binary, checksum list, [Helm](../glossary.md#helm) chart, container image or software bill of materials ([SBOM](../glossary.md#sbom)) was signed by this repository's release workflow.
> - **Why it exists:** A download's file name proves nothing. A signature pinned to the release workflow's identity shows who produced the bytes, and a missing signature tells you not to trust them. Older releases carry no signatures, so this page also records what each published release holds.
> - **Use it when:** You are about to run a probectl binary, install a chart or an image, or approve a download for your estate, and you want proof of where it came from.
> - **Read before:** [Install across many sites](install-front-door.md) — the installer checks these signatures for you; read it first if you install through the deployment bundle.
> - **Read after:** [Admit only signed, digest-pinned images on Kubernetes](image-admission.md) — make a cluster enforce the image check you ran by hand, and [Air-gapped install](air-gap.md) — carry a verified bundle into an isolated network.

## What the release signs

A release starts when someone pushes a `v*` tag. [Releasing](../releasing.md#how-the-pipeline-works)
holds the stages and the tag-only rule. The `release` workflow
([`release.yml`](../../.github/workflows/release.yml)) builds the
artifacts, signs them, and verifies its own signatures before it publishes
(each signing step is followed by a `cosign verify` or `cosign verify-blob`
step in the same job).

The signing is **keyless**: the workflow holds no private key. Each signing job
asks GitHub for an identity token
([OIDC](../glossary.md#sso), OpenID Connect) by requesting the `id-token: write`
permission (`release.yml` line 404 for the binaries job). The workflow
signs with `cosign sign-blob --yes` and no `--key` (line 507), and writes the
signing certificate next to the signature as a `.pem` (Privacy-Enhanced Mail, the
text format for certificates and keys) file. The comment at lines
495-498 describes these as keyless Sigstore/Fulcio signatures whose `.pem` holds
this repository's release workflow as the identity, which verifiers pin.

You therefore check two values, not a key:

| Value | What you pin | Where the repository fixes it |
| --- | --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` | [`release.yml`](../../.github/workflows/release.yml) line 515; [`install_bundle.go`](../../internal/cli/install_bundle.go) line 38 |
| Identity | `https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/<tag>` | [`install_bundle.go`](../../internal/cli/install_bundle.go) lines 63-67 |

The workflow's own checks and the recipes below use `--certificate-identity`
with the exact release tag. A signature from another tag of the same workflow
does not verify.
A fork or a different workflow in the same repository fails the identity
check. Changed bytes fail the detached signature unless the trusted workflow
signs those new bytes under the same tag identity.

A passing check is no guarantee that the software is free of defects. It shows
only which workflow signed the bytes you hold.

### What gets signed

| Artifact | Signed with | What you download | Job and lines in `release.yml` |
| --- | --- | --- | --- |
| Binaries, `checksums.txt`, the SBOM and the [eBPF](../glossary.md#ebpf) toolchain receipt | `cosign sign-blob --yes` | `<file>.sig` and `<file>.pem` beside each file | `binaries`, 511-518 |
| Helm chart packages `probectl-<version>.tgz` and `probectl-agent-<version>.tgz` | `cosign sign-blob --yes` | `.sig` and `.pem` beside each package | `publish-chart`, 650 and 684 |
| The same two charts as Open Container Initiative (OCI) artifacts in GHCR (GitHub Container Registry), by digest | `cosign sign --yes` on `ghcr.io/ctlplne/charts/<chart>@sha256:<digest>` | `probectl-<version>.chart-digest.txt` and `probectl-agent-<version>.chart-digest.txt` name that reference; they carry no `.sig` of their own | `publish-chart`, 670-672, 695-697 and 706-710 |
| `.deb` and `.rpm` (Debian and Red Hat package formats) [sensor](../glossary.md#sensor) packages | `cosign sign-blob --yes` | `.sig` and `.pem` beside each package | `packages`, 810-817 |
| The deployment bundle and the two air-gap bundles | `cosign sign-blob --yes` | `.sig` and `.pem` beside each `.tar.gz` | `airgap-bundle`, 913-926 |
| Container images, by digest | `cosign sign --yes` | stored in the registry beside the image | `images`, 332 |
| An [SPDX](../glossary.md#spdx) (Software Package Data Exchange) SBOM of each image | `cosign attest --yes --type spdxjson` | stored in the registry beside the image | `images`, 365-375 |
| Build provenance for everything in `dist/` | `actions/attest-build-provenance` | a GitHub attestation, not a `.sig` and `.pem` pair | `binaries`, 502-505 |

The `binaries` job builds the ten image-backed Go programs plus the offline
`probectl-license` verifier that
[Releasing](../releasing.md#binaries-packages-and-bundles) lists
([`build-release-binaries.sh`](../../scripts/build-release-binaries.sh) lines
18-19). Each file is named `<program>_<tag>_linux_<arch>` (line 151). The
endpoint agent also comes for Windows laptops, as
`probectl-endpoint_<tag>_windows_<arch>.exe`, and verifies the same way. The
license tool `probectl-license` is on that list and in the air-gap bundle. Its
presence supplies local `verify` and `inspect`; no private signing key ships.

`checksums.txt` is written at build time from `probectl*` and
`terraform-provider-probectl_*` in `dist/` (line 175). The SBOM, packages,
charts and bundles are produced later, so `checksums.txt` does not list them;
their `.sig` and `.pem` files are their only proof.

### The transparency log

Sigstore keeps a public, append-only record called a transparency log; its
implementation is named Rekor. The repository shows the log in two places. The
[Kubernetes](../glossary.md#kubernetes) admission policy's default attestor checks Rekor
([Admit only signed, digest-pinned images on Kubernetes](image-admission.md#who-signs-the-images)).
The air-gap builder looks up a log proof for each signature when it builds a
bundle, so the isolated side can check it offline
([`airgap-bundle.sh`](../../scripts/airgap-bundle.sh) lines 97-109). The
release workflow itself sets no Rekor option and prints no log entry, so this
page does not state that any one artifact has an entry. The recipes below use
cosign's default behaviour. The detached `.sig` and `.pem` files carry no offline
log proof, so the air-gap bundle builds a separate one where the log is
reachable ([`airgap-bundle.sh`](../../scripts/airgap-bundle.sh) lines 97-99;
[Air-gapped install](air-gap.md#how-it-works)).

## What each published release carries

What the GitHub releases and GHCR hold **today** — not what the release workflow
is capable of. The two are different, and only this table is safe to plan
against.

| Release | Binaries + `checksums.txt` | Helm chart | Container images |
|---|---|---|---|
| v0.1, v0.1.0, v0.2.1, v0.3.0, v0.4.0 | published, **unsigned** (no `.sig`/`.pem` assets) | not published | published, **no cosign signature** |
| v0.5.0 | published and **cosign-signed** — 48 assets: 16 artifacts, 16 `.sig`, 16 `.pem` | not published | published, **no cosign signature** |
| v0.6.0 … v0.6.4 | **not published** | not published | not published |
| **v0.6.5** | published and **cosign-signed** — 99 assets: 33 artifacts, 33 `.sig`, 33 `.pem`. Flagged a **pre-release**, with its 58-gap count in the notes | pushed to `ghcr.io/ctlplne/charts/probectl:0.6.5`, **not signed by digest and not attached to the release** | published; carry buildx SLSA provenance + SBOM attestations, **not cosign-signed** (pushed before image signing was wired — see "Images"). Verify by digest; do not assume a cosign signature |
| v0.6.6 | **not published** | not published | not published |
| **v0.7.0** | published and cosign-signed; the release has 140 assets, including the air-gap bundle | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| v0.7.1 | **not published** | not published | not published |
| **v0.7.2** | published and cosign-signed; 140 assets, including the new `probectl install` CLI and air-gap bundle | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.3** | published and cosign-signed; 140 assets, including the `probectl install` CLI and air-gap bundle | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.4** | published and cosign-signed; 143 assets, adding the signed deployment bundle `probectl-deploy-0.7.4.tar.gz` that the [install front door](install-front-door.md) starts from, beside the air-gap bundle | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.5** | published and cosign-signed; 137 assets. **No deployment bundle and no air-gap bundle**: the release's air-gap bundle job failed, so start an install from v0.7.6 or later | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.6** | published and cosign-signed; 146 assets, including `probectl-deploy-0.7.6.tar.gz` and the air-gap bundle in amd64 (`probectl-airgap-0.7.6.tar.gz`) and arm64 (`probectl-airgap-0.7.6-arm64.tar.gz`) builds | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.7** | published and cosign-signed; 146 assets, including `probectl-deploy-0.7.7.tar.gz` and the amd64 and arm64 air-gap bundles | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| v0.7.8 | **not published**: the release stopped at its root-cause evaluation check, before anything was built | not published | not published |
| v0.7.9 | **not published**: the release stopped at the signed eBPF agent's load proof, so no GitHub release, binaries or packages exist | not published | **Pushed without a release** as `0.7.9`, and `latest` moved to them. All 12 public component images are signed by digest; 11 carry SPDX attestations, and `probectl-browser-agent` has none (its SBOM step failed on a network error). The anonymous pull and verification job did not run |
| **v0.7.10** | published and cosign-signed; 152 assets: v0.7.7's 146 plus the offline license verifier `probectl-license` for amd64 and arm64, each with its `.sig` and `.pem`. Includes `probectl-deploy-0.7.10.tar.gz` and the amd64 and arm64 air-gap bundles | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.11** | published and cosign-signed; 158 assets: v0.7.10's 152 plus the endpoint agent for Windows on amd64 and arm64, each with its `.sig` and `.pem`. Includes `probectl-deploy-0.7.11.tar.gz` and the amd64 and arm64 air-gap bundles. The first release whose page became public only when every part existed | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.12** | published and cosign-signed; 161 assets: v0.7.11's 158 plus the [trial](../getting-started.md#path-a-try-it-on-your-computer) `probectl-trial.tar.gz` with its `.sig` and `.pem`. Includes `probectl-deploy-0.7.12.tar.gz` and the amd64 and arm64 air-gap bundles | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.13** | published and cosign-signed; 161 assets, the same as v0.7.12 | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.14** | published and cosign-signed; 161 assets, the same as v0.7.12 | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |
| **v0.7.15** | published and cosign-signed; 164 assets: v0.7.14's 161 plus the [server](../server-install.md) `probectl-server.tar.gz` with its `.sig` and `.pem` | Both chart packages and their OCI digests are signed | Public component images are signed by digest with SPDX attestations; the anonymous pull and verification job passed |

v0.6.5 through v0.7.4 were published under a rule that flagged any release with
acknowledged capability gaps as a pre-release. That rule ended on 2026-12-04:
v0.7.4 and every later release are full releases, the newest (v0.7.15) is
GitHub's **Latest**, and the older four keep their pre-release flag. The GHCR `:latest` image tag is a separate mutable pointer.
Up to v0.7.10 the images job moved it before the rest of the release existed,
so the failed v0.7.9 run left it on images that belong to no release for a
time. From v0.7.11 the release's last job moves it, together with making the
release page public, and a release that fails leaves both where they were. To
install, choose an explicit release and verify its signature and checksum below.

**v0.6.5 is a partial release, and the gaps are specific.** Its binaries,
checksums and SBOM are signed and verifiable exactly as described below. Its
images are **not** cosign-signed — they were pushed before image signing was
wired into the release workflow, so they carry buildx SLSA provenance + SBOM
attestations but no cosign signature (verify them as described under "Images").
Image signing runs from the first release cut after that wiring landed. Three
further things this release does not carry:

- **No signed chart.** The chart reached GHCR, but the job then failed reading
  helm's own output — helm reports the pushed digest on stderr and the workflow
  captured stdout only — so `cosign sign` never ran against the chart
  digest and no `.tgz`/`.sig`/`.pem` was attached. Verify the chart at this
  version by digest only if you pulled it yourself; there is no signature to check.
- **Only 6 of 10 deb/rpm packages.** `deb/rpm packages (ebpf-agent)` failed on a
  missing packaging file and fail-fast canceled the remaining legs.
- **No air-gap bundle.** It requires the chart job, so it was skipped.

**`latest` moved to v0.6.5 against the rule in force at the time.** A release
flagged a pre-release was not meant to become the default pull;
`docker/metadata-action` has two routes to that tag and only one of them was
gated. That is fixed, and `latest` has moved on since. Pin the digest, as the
install docs already tell you to.

Treat a missing `.sig` as **"this is not signed"**, never as "the signature is
somewhere else, proceed anyway".

## Verify a download by hand

The running example verifies the `probectl-control` binary for `linux/amd64`
from release v0.7.15. Replace the tag with a release the table above lists as
cosign-signed. Run every block in the same shell.

You need `cosign` ([installation guide](https://docs.sigstore.dev/cosign/system_config/installation/)),
`gh` (GitHub's command-line tool), and `sha256sum`.

```sh
TAG=v0.7.15
BIN=probectl-control_${TAG}_linux_amd64   # use linux_arm64 on ARM64
ISSUER="https://token.actions.githubusercontent.com"
IDENTITY="https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}"

gh release download "$TAG" --repo ctlplne/probectl \
  --pattern "${BIN}*" --pattern 'checksums.txt*'
```

The `${BIN}*` pattern matches three files: the binary, `<binary>.sig` (the
signature) and `<binary>.pem` (the signing certificate). The `checksums.txt*`
pattern fetches the checksum list and its own `.sig` and `.pem`. The release
page lists these names (output of `gh release view v0.7.15 --json assets`,
filtered to the checksum and control-plane files):

```text
checksums.txt
checksums.txt.pem
checksums.txt.sig
probectl-control_v0.7.15_linux_amd64
probectl-control_v0.7.15_linux_amd64.pem
probectl-control_v0.7.15_linux_amd64.sig
probectl-control_v0.7.15_linux_arm64
probectl-control_v0.7.15_linux_arm64.pem
probectl-control_v0.7.15_linux_arm64.sig
```

If a `.sig` or `.pem` is missing, stop. The release is unsigned (see the table
above), and no recipe on this page can verify it.

### Step 1: check the binary's signature

```sh
cosign verify-blob \
  --certificate "${BIN}.pem" \
  --signature   "${BIN}.sig" \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "$BIN"
```

**What it does.** `cosign verify-blob` checks that the signature matches the
file, that the certificate in the `.pem` file signed it, and that the
certificate names the issuer and identity you passed. **What you should see.**
The command exits with status 0. Any other status means do not run the binary:
the repository's own scripts treat a non-zero exit as a failed verification
([`install.sh`](../../deploy/agent/install.sh) lines 84-91). This page shows no
`cosign` output because `cosign` is not installed on the machine that wrote
it.

### Step 2: check the checksum list

```sh
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature   checksums.txt.sig \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

The first command proves the list is the release's. The second hashes every
listed file that is present in the current directory
([SHA-256](../glossary.md#sha-256)) and compares it with the list. The
`--ignore-missing` flag skips the files you did not download. The air-gap
builder runs this same `sha256sum` command and relies on its exit status
([`airgap-bundle.sh`](../../scripts/airgap-bundle.sh) line 252). The binary
you verified in Step 1 is also in the list, so a mismatch here means your copy
differs from the signed list.

### Step 3 (eBPF agent only): check the build and the object digests

For `probectl-ebpf-agent`, set `BIN` to its verified download and read its Go
build information:

```sh
go version -m "$BIN" | grep -E 'build[[:space:]]+-tags=.*ebpf'
```

The release workflow runs the same check before it signs the download and
before it wraps the binary into `.deb` and `.rpm` packages
([`build-release-binaries.sh`](../../scripts/build-release-binaries.sh) lines
76-85; [`release.yml`](../../.github/workflows/release.yml) lines 739-746). No
match means the file is the fixture-only build, the "fixture-only replayer (dev/test mode)" that
`release.yml` lines 238-240 name, not a build that loads
[eBPF](../glossary.md#ebpf) programs, so do not install it as the live host
agent.

From v0.7.5, the release workflow also proves three things about the signed
eBPF agent, after signing and before it publishes
([`release_ebpf_integrity.sh`](../../scripts/release_ebpf_integrity.sh) lines
8-26; `release.yml` lines 530-538):

1. The signatures verify with the `cosign verify-blob` form above.
2. The BPF objects embedded in each signed binary are byte for byte what the
   tagged source regenerates in the pinned toolchain.
3. The signed amd64 binary loads on the build runner's kernel while holding
   only the `CAP_BPF` and `CAP_PERFMON` [capabilities](../glossary.md#linux-capability).

A release whose agent fails any of the three is not published (the step
precedes `Create GitHub release`, lines 540-592). The script first appears in
tag v0.7.5, so v0.7.4 and earlier were not checked this way.

You can print the same digests yourself. The `bpf-manifest` subcommand writes
each BPF object's build-time digest beside the digest of the bytes the binary
links, loads nothing, and exits non-zero on a mismatch
([`main.go`](../../cmd/probectl-ebpf-agent/main.go) line 53; a build without
the eBPF loader links no object and fails, per
[`bpf_manifest_test.go`](../../cmd/probectl-ebpf-agent/bpf_manifest_test.go)):

```sh
chmod +x "$BIN" && "./$BIN" bpf-manifest
```

Regenerating the objects yourself reproduces those digests only against the
same kernel [BTF](../glossary.md#btf) the release used. The signed receipt
`probectl_<tag>_ebpf-toolchain.txt` records the kernel as `btf_kernel` and
`btf_sha256`, next to the pinned compiler versions
([`build-release-binaries.sh`](../../scripts/build-release-binaries.sh) lines
132-146). On another kernel the same source compiles to different bytes, so a
different digest there is not evidence of tampering. The signature is.

## Helm charts

The release signs each chart package as a file and each pushed OCI chart by its
immutable digest (table above). The package check uses the same recipe as a
binary:

```sh
CHART="probectl-${TAG#v}.tgz"
gh release download "$TAG" --repo ctlplne/probectl \
  --pattern "${CHART}*" --pattern "probectl-${TAG#v}.chart-digest.txt"
cosign verify-blob \
  --certificate "${CHART}.pem" \
  --signature   "${CHART}.sig" \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "$CHART"
```

For the OCI chart, the digest file holds one line, the reference
`ghcr.io/ctlplne/charts/probectl@sha256:<digest>`
(`release.yml` lines 660-661). The file is not signed. The trust comes from
verifying the reference it names:

```sh
cosign verify \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "$(cat "probectl-${TAG#v}.chart-digest.txt")"
```

Check both before you install from the chart. Swap `probectl-agent` for
`probectl` in the file names to check the agent chart. The air-gap bundle
carries the same signed package bytes and refuses to build when a `.sig` or
`.pem` is missing
([`airgap-bundle.sh`](../../scripts/airgap-bundle.sh) lines 75-87 and 219-224).

For the Argo CD examples, complete the OCI digest verification above before
you approve a change to either `targetRevision`. The two Argo sources and Flux
`ref.digest` must name the same verified chart bytes. Argo CD does not repeat
that signature check during reconciliation; its digest pin prevents a registry
tag move from changing the approved bytes.

## Images

The release workflow signs every public container image by its immutable
digest and verifies the signature before the job ends (`release.yml` lines
316-325). The v0.7.0 images carry those signatures; the earlier images in the
table do not. Because the tag is mutable, resolve the digest you will deploy
and verify that exact reference:

```sh
IMG="ghcr.io/ctlplne/probectl-control:${TAG#v}"
DIGEST="$(docker buildx imagetools inspect "$IMG" | awk '/^Digest:/ {print $2; exit}')"
cosign verify \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "ghcr.io/ctlplne/probectl-control@${DIGEST}"
```

The image tag is the version without the `v` (`type=semver,pattern={{version}}`,
line 282). The `awk` line reads the `Digest:` line the same way
[`airgap-bundle.sh`](../../scripts/airgap-bundle.sh) does (line 181).

Each signed digest also carries an SPDX SBOM attestation: a signed statement
attached to the image. Check it with the same flags:

```sh
cosign verify-attestation --type spdxjson \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "ghcr.io/ctlplne/probectl-control@${DIGEST}" >/dev/null
```

(`release.yml` lines 354-364 create and self-verify it.) Separately, the build
asks BuildKit for its own provenance and SBOM (`provenance: true`,
`sbom: true`, lines 310-311). BuildKit stores them inside the image index, where
only a tool that knows its layout finds them (lines 326-327). The partner-only
`probectl-control-ee` image is the one image the release's anonymous pull check
skips by design ([`release_anonymous_pull_smoke.sh`](../../scripts/release_anonymous_pull_smoke.sh)
line 46).

For Kubernetes, the agent chart can make the cluster refuse any pod whose image
lacks a valid signature. That behaviour, its mirror setup and its denial
messages live in
[Admit only signed, digest-pinned images on Kubernetes](image-admission.md#image-integrity-admission-kubernetes),
not here.

## SBOM

Each signed release also publishes `probectl_<tag>_sbom.spdx.json`, an SPDX
JSON software bill of materials for the shipped files in `dist/`, generated by
`syft` at release time (`release.yml` lines 469-479). It is an ingredients list
for those artifacts, not an inventory of every development dependency in the
source tree (the comment at lines 462-468 records that an earlier scan of the
whole tree listed 499 web development dependencies that never ship). It ships
with its own `.sig` and `.pem`, and verifies with the same `cosign verify-blob`
command as a binary:

```sh
SBOM="probectl_${TAG}_sbom.spdx.json"
gh release download "$TAG" --repo ctlplne/probectl --pattern "${SBOM}*"
cosign verify-blob \
  --certificate "${SBOM}.pem" \
  --signature   "${SBOM}.sig" \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity    "$IDENTITY" \
  "$SBOM"
```

`syft` alone writes `NOASSERTION` as the declared license of probectl's own
package, because a Go binary carries no license text. A release step fills in
the real licenses of the first-party files each binary links, read from
[`REUSE.toml`](../../REUSE.toml): `BUSL-1.1` for the core, plus
`LicenseRef-Probectl-Commercial` for an `ee/` build, and any other license the file
map assigns to a linked file
([`cmd/probectl-sbom-license/main.go`](../../cmd/probectl-sbom-license/main.go)
lines 21-31, run by
[`sbom_declare_licenses.sh`](../../scripts/sbom_declare_licenses.sh); the image
SBOM attestations get the same step, `release.yml` lines 350-353). Third-party
packages keep the licenses `syft` detected.

## Check the license trust anchor

A [control plane](../glossary.md#control-plane) accepts a commercial license file only if the build carries the
vendor's public key. Confirm it on the binary you are about to deploy:

```sh
chmod +x "$BIN" && "./$BIN" version
```

For `probectl-control`, the command prints its version and a count of license
trust anchors
([`builders.go`](../../cmd/probectl-control/builders.go) lines 753-758). This is
the real output of a build from source at this commit
(`go run ./cmd/probectl-control version`); a release binary prints its own
version and commit in the first line:

```text
probectl-control 0.0.0-dev (commit unknown, built unknown, go1.26.11 darwin/arm64)
license trust anchors: 1
```

The release workflow asserts the count is at least 1 before it signs
(`release.yml` lines 453-461). A count of `0` is a keyless build that runs
Community only. [Editions](../editions.md#trust-anchor-build-time-only) explains
what the anchor does, and `GET /v1/editions` serves the same number as
`trust_anchors`.

## The installers verify for you

You do not have to run `cosign verify-blob` for every file. These installers do
it and fail closed: a missing `cosign`, a missing signature or certificate file,
or a failed check stops the install before anything lands on the host.

| Installer | What it checks | Identity it pins | If the check fails | Break-glass |
| --- | --- | --- | --- | --- |
| [`install.sh`](../../deploy/agent/install.sh) (eBPF agent on a VM or bare-metal host) | `<binary>.sig` and `<binary>.pem` next to the binary (or `PROBECTL_COSIGN_SIG` and `PROBECTL_COSIGN_CERT`), on a private staging copy it then installs from | Exact `release.yml@refs/tags/<tag>` supplied independently with `--release-tag vX.Y.Z` | Refuses to install when the expected tag, `cosign`, the files, or a matching signature is missing | `--no-verify` plus `PROBECTL_UNVERIFIED_INSTALL_ACK=allow-unsigned-cap-bpf-code`; a non-default issuer or identity regex needs `PROBECTL_COSIGN_IDENTITY_OVERRIDE_ACK=allow-custom-cosign-identity` |
| [Ansible](../glossary.md#ansible) role `probectl_agents`, `package_url` method | Downloads the package's `.sig` and `.pem`, runs `cosign verify-blob` before the package task ([`main.yml`](../../deploy/ansible/roles/probectl_agents/tasks/main.yml)) | Default regex pins the exact escaped `v{{ probectl_version }}` release tag ([`defaults/main.yml`](../../deploy/ansible/roles/probectl_agents/defaults/main.yml)) | The play fails before install | Set `probectl_verify_cosign` to false (default true) |
| Ansible role, `airgap` method | Requires the package, its `.sig` and `.pem` (presence only), `<package>.sigstore.json` and `trusted-root.json`, then runs `cosign verify-blob --offline --new-bundle-format --trusted-root ... --bundle <package>.sigstore.json` ([`main.yml`](../../deploy/ansible/roles/probectl_agents/tasks/main.yml), lines 346-393); also checks the digest in the signed bundle ledger (lines 320-339) | The same two variables | The play fails before the package manager runs | The same variable |
| `probectl install bundle verify` | `cosign verify-blob --offline` on `bundle.json`, then the SHA-256 of every file ([`install_bundle.go`](../../internal/cli/install_bundle.go) lines 177-196 and 243-290) | The exact tag identity, `release.yml@refs/tags/v<version>` (lines 63-67) | `bundle signature did not verify for signer <identity>` (line 268); a missing proof file is refused by name (line 251) | None. The `--signer-identity` flag replaces the official identity with the exact identity of a private build pipeline ([`install.go`](../../internal/cli/install.go) line 176) |

The bundle flow, step by step, is in
[Install across many sites](install-front-door.md#step-1-download-and-verify-the-bundle)
and [Air-gapped install](air-gap.md#how-it-works).

## When a check fails

| You see | It means | You do |
| --- | --- | --- |
| No `.sig` or `.pem` asset for your tag | The release predates signing, or its signing job did not run (table above) | Do not install it. Choose a release the table lists as cosign-signed. |
| `cosign verify-blob` exits non-zero | The file, signature or certificate does not match the issuer and identity you pinned | Delete the download. Do not run it. Check that `TAG` is the tag you downloaded. |
| `install.sh: --verify requires cosign on PATH` | `cosign` is not installed ([`install.sh`](../../deploy/agent/install.sh) line 76) | Install `cosign`, then rerun. |
| `install.sh: COSIGN VERIFICATION FAILED for <binary> — refusing to install` | The binary does not verify (line 90) | Treat the binary as untrusted. Fetch it again from the release. |
| `bundle signature did not verify for signer <identity>` | The extracted bundle's signed list does not verify offline ([`install_bundle.go`](../../internal/cli/install_bundle.go) line 268) | Re-download the archive and verify it again on a connected machine. |
| `sha256sum` reports a mismatch | Your copy differs from the signed list | Download the file again. If it still differs, do not run it. |

A later job can still fail after an earlier job uploaded an asset or pushed an
image, so a visible asset does not prove the whole release completed. Treat the
completed workflow run, including its `anonymous pull + verify smoke` job
(`release.yml` lines 366-399), as the release-level signal, and run the
identity and checksum checks above on the files you deploy.
