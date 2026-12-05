# Verifying release artifacts

## What this is

Before you run a probectl binary or trust a release, you want proof that *this
repository's release workflow* built it — not a fork, not a tampered copy. This
page is how you check that proof. An **artifact** is anything a release ships —
a binary, a checksum manifest, an SBOM — and a **signature** is the
cryptographic mark that lets you verify who produced it.

Releases from **v0.5.0** onward sign every binary and the `checksums.txt`
manifest with **cosign keyless** (Sigstore); earlier releases predate signing and
carry no `.sig`/`.pem` at all. Check *What each published release carries* below
before you run a recipe — a recipe cannot verify a signature the release does not
ship. "Keyless" means there is no long-lived private key to
leak: the release workflow signs using its GitHub OIDC identity (the
machine-checkable "who am I" token GitHub issues to a running workflow),
Sigstore's Fulcio issues a **short-lived certificate** bound to that identity
(the `.pem` next to each artifact), and the signature is recorded in the public
**Rekor** transparency log. Fulcio is a notary who checks the workflow's ID and
stamps a certificate valid for minutes; Rekor is the public ledger every stamp
lands in, so a stamp can't be quietly forged or backdated later. What you
verify, then, is the *identity that signed* — that the artifact came from
`ctlplne/probectl`'s `release.yml` running on a release tag — and
nothing else. The distinction matters: any seal proves a letter was sealed; the
crest on the wax tells you *whose hand* sealed it, and the crest is what you
check here.

Each release ships, per artifact: the artifact itself, `<artifact>.sig`,
`<artifact>.pem`, plus one `checksums.txt` (a manifest of every artifact's
SHA-256 **checksum** — a fingerprint that changes if even one byte changes —
itself signed the same way).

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

v0.6.5 through v0.7.4 were published under a rule that flagged any release with
acknowledged capability gaps as a pre-release. That rule ended on 2026-12-04:
v0.7.4 and every later release are full releases, the newest (v0.7.7) is
GitHub's **Latest**, and the older four keep their pre-release flag. The GHCR `:latest` image tag is a separate mutable pointer:
it follows the newest release. To install, choose an explicit
release and verify its signature and checksum below.

**v0.6.5 is a partial release, and the gaps are specific.** Its binaries,
checksums and SBOM are signed and verifiable exactly as described below. Its
images are **not** cosign-signed — they were pushed before image signing was
wired into the release workflow, so they carry buildx SLSA provenance + SBOM
attestations but no cosign signature (verify them as described under "Images").
Image signing runs from the first release cut after that wiring landed. Three
further things this release does not carry:

- **No signed chart.** The chart reached GHCR, but the job then failed reading
  helm's own output — helm reports the pushed digest on stderr and the workflow
  captured stdout only (DPR-258) — so `cosign sign` never ran against the chart
  digest and no `.tgz`/`.sig`/`.pem` was attached. Verify the chart at this
  version by digest only if you pulled it yourself; there is no signature to check.
- **Only 6 of 10 deb/rpm packages.** `deb/rpm packages (ebpf-agent)` failed on a
  missing packaging file (DPR-259) and fail-fast canceled the remaining legs.
- **No air-gap bundle.** It requires the chart job, so it was skipped.

**`latest` moved to v0.6.5 against the rule in force at the time.** A release
flagged a pre-release was not meant to become the default pull;
`docker/metadata-action` has two routes to that tag and only one of them was
gated (DPR-257, fixed). If you pull `ghcr.io/ctlplne/probectl-*:latest` today
you still get v0.6.5, which carries 58 acknowledged evidence gaps. Pin the digest, as the install docs already tell you to.

Treat a missing `.sig` as **"this is not signed"**, never as "the signature is
somewhere else, proceed anyway".

## Verify (copy-paste)

```sh
# 0. Install cosign: https://docs.sigstore.dev/cosign/system_config/installation/
TAG=v0.7.3   # use a completed release listed in the table above
BIN=probectl_${TAG}_linux_amd64   # choose linux_arm64 on ARM64
BASE=https://github.com/ctlplne/probectl/releases/download/${TAG}

curl -fsSLO ${BASE}/${BIN} -O ${BASE}/${BIN}.sig -O ${BASE}/${BIN}.pem \
     -O ${BASE}/checksums.txt -O ${BASE}/checksums.txt.sig -O ${BASE}/checksums.txt.pem

# 1. The signature must chain to THIS repo's release workflow on a release tag.
cosign verify-blob \
  --certificate ${BIN}.pem \
  --signature   ${BIN}.sig \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
  ${BIN}

# 2. Same check for the manifest, then verify the binary's checksum against it.
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature   checksums.txt.sig \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Both `cosign verify-blob` calls print `Verified OK`, and `sha256sum -c` prints
`<artifact>: OK`. **Anything else: do not run the binary.**

For `probectl-ebpf-agent`, set `BIN` to its verified download and also inspect
the Go build metadata after signature and checksum verification:

```sh
go version -m ${BIN} | grep -E 'build[[:space:]]+-tags=.*ebpf'
```

The release workflow performs the same check before signing the download and
before wrapping it into deb/rpm packages; no match means the binary is the
fixture-only build and must not be installed as the live host agent.

From v0.7.5, the release workflow also proves three
things about the eBPF agent together, after signing and before it publishes
(`scripts/release_ebpf_integrity.sh`): the signatures verify with the commands
above; the BPF objects embedded in each signed binary are byte for byte what
the tagged source regenerates in the pinned toolchain; and the signed amd64
binary loads on the build runner's kernel with only `CAP_BPF` + `CAP_PERFMON`,
handing the kernel the object its manifest names. A release whose agent fails
any of the three is not published. v0.7.4 and earlier were not checked this
way.

You can read the manifest of a verified download yourself. It prints each BPF
object's build-time digest beside the digest of the bytes the binary links,
loads nothing, and exits non-zero if they differ:

```sh
chmod +x ${BIN} && ./${BIN} bpf-manifest
```

Regenerating the objects yourself reproduces those digests only against the
same kernel BTF the release was built with: the signed
`probectl_${TAG}_ebpf-toolchain.txt` receipt records it as `btf_kernel` and
`btf_sha256`, beside the pinned compiler versions. On another kernel the same
source compiles to different object bytes, so a different digest there is not
evidence of tampering; the signature is.

### What the identity pin actually proves

The `--certificate-identity` flag says: Fulcio bound this signing certificate
to the workflow `release.yml` in `ctlplne/probectl`, running for the **exact**
`TAG` you selected, authenticated by GitHub's OIDC issuer. A fork, a different
workflow in the same repo, another release tag, or a re-signed binary all fail
that exact identity check —
which is exactly the guarantee you want.

## License trust anchor

A control plane can only accept a commercial license file if the build carries
the vendor's public key. Confirm it on the binary you are about to deploy:

```sh
./probectl-control version      # whichever control-plane binary you are deploying
# probectl-control <version> (commit …)
# license trust anchors: 1      ← 0 means a keyless build: Community only
```

The same number is served as `trust_anchors` by `GET /v1/editions` once the
control plane is running (Admin → Editions in the UI).

## Helm chart

The release also signs the packaged Helm chart as a blob and signs the pushed OCI
chart artifact by immutable digest. v0.7.0 published both forms with signatures.
Check the table above before choosing a tag; the recipe uses the signed release
asset:

```sh
TAG=v0.7.3
CHART=probectl-${TAG#v}.tgz
BASE=https://github.com/ctlplne/probectl/releases/download/${TAG}

curl -fsSLO ${BASE}/${CHART} -O ${BASE}/${CHART}.sig -O ${BASE}/${CHART}.pem
cosign verify-blob \
  --certificate ${CHART}.pem \
  --signature   ${CHART}.sig \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
  ${CHART}
```

For the OCI chart, verify the digest the release recorded:

```sh
curl -fsSLO ${BASE}/probectl-${TAG#v}.chart-digest.txt
CHART_REF="$(cat probectl-${TAG#v}.chart-digest.txt)"
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
  "${CHART_REF}"
```

Both checks must verify before you install from the chart. The air-gap bundle
uses the same signed chart package bytes and refuses to build when the `.sig` or
`.pem` files are absent.

## SBOM

Each signed release also publishes `probectl_<tag>_sbom.spdx.json` — an SPDX-JSON
**software bill of materials** for the shipped binaries in `dist/`, generated by
syft at release time. It is an ingredients list for those artifacts, rather than
an inventory of every development dependency in the source checkout. It ships
with its own `.sig` and `.pem` and verifies with
the **same** `cosign verify-blob` invocation as any binary above. Feed it
straight into your SCA / license tooling.

Each binary's probectl package (`pkg:golang/github.com/ctlplne/probectl`)
declares its real license in `licenseDeclared`. syft alone would write
`NOASSERTION` there, because a Go binary carries no license text. The release
fills in the licenses of the first-party files that binary links, read from
[`REUSE.toml`](../../REUSE.toml): `BUSL-1.1` for the core, plus
`LicenseRef-Probectl-Commercial` for an `ee/` build (defined in the SBOM with
the text of `ee/LICENSE`), plus `Apache-2.0` where the vendored gNMI code is
linked. The image SBOM attestations declare the same way. Third-party packages
keep the licenses syft detected; probectl never edits them
(`cmd/probectl-sbom-license`, `scripts/sbom_declare_licenses.sh`).

The release workflow signs container images by immutable digest and verifies
them before the workflow succeeds. The v0.7.0 images carry those signatures;
the earlier images in the table do not. Resolve the digest you will deploy and
verify that exact reference:

```sh
TAG=v0.7.3
IMG=ghcr.io/ctlplne/probectl-ebpf-agent:${TAG#v}
DIGEST="$(docker buildx imagetools inspect "$IMG" --format '{{.Manifest.Digest}}')"
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
  "ghcr.io/ctlplne/probectl-ebpf-agent@${DIGEST}"
```

Images also carry SLSA provenance + SBOM attestations — an **attestation** is a
signed statement attached to the image, and **provenance** is the one that says
*how and where* it was built (`docker buildx` with `provenance: true,
sbom: true`). Inspect them with `docker buildx imagetools inspect`.

## The release self-checks too

The release workflow runs `cosign verify-blob` on its **own** signed downloads,
including the packaged Helm chart, and `cosign verify` on pushed image and chart
digests. A later job can still fail after an earlier job uploaded an asset or
pushed an image. Treat the **completed green workflow** and its anonymous-pull
smoke as the release-level signal, then run the exact identity and checksum
checks above on the artifacts you will deploy. A visible asset by itself does
not prove the entire release completed.

## The installers verify for you (SUPPLY-002)

You don't have to run `cosign verify-blob` by hand — the installers do it,
fail-closed, before anything lands on the host:

- **`install.sh`**: before copying the eBPF agent binary into place it runs the
  exact `cosign verify-blob` check above, pinned to the probectl release-workflow
  identity. It looks for `<binary>.sig` + `<binary>.pem` next to the binary
  (override with `PROBECTL_COSIGN_SIG` / `PROBECTL_COSIGN_CERT`). If cosign is
  missing, the signature/cert are absent, or verification fails, it refuses to
  install — an unsigned or tampered binary never reaches `/usr/local/bin`.
  `--no-verify` is break-glass only and requires
  `PROBECTL_UNVERIFIED_INSTALL_ACK=allow-unsigned-cap-bpf-code`.

- **The Ansible role** (`probectl_agents`), `package_url` install method: when
  `probectl_verify_cosign: true` (the default) it downloads the package's `.sig`
  and `.pem`, runs `cosign verify-blob` (identity pinned via
  `probectl_cosign_identity_regexp`), and only installs if it passes. A
  tampered package fails the play *before* the install task runs.

- **The Ansible role**, `airgap` install method: it verifies the copied local
  package with the bundled `<package>.sig` and `<package>.pem` before invoking
  the package manager. This is the offline equivalent of the `package_url`
  verifier: a tampered USB/mirror copy stops before install.

`apt`/`yum` repo installs rely instead on the repository's own signed-metadata
trust (the `signed-by=` keyring), which apt/dnf enforce on every fetch.

For Kubernetes, the privileged eBPF-agent Helm chart renders the Kyverno
image-integrity policy by default. In clusters that manage admission separately,
apply the standalone GitOps form at
`deploy/admission/probectl-agent-image-integrity.kyverno.yaml`. Either path
enforces digest references plus the same keyless release workflow identity for
the privileged eBPF-agent image at admission time.

Exactly what the chart's `ImageValidatingPolicy` enforces (RTO-12), for every
pod whose container, initContainer or ephemeral-container image matches
`<image.repository>*` or `*/ctlplne/probectl-ebpf-agent*`:

| Pod image | Admission |
| --- | --- |
| `<repo>:<tag>@sha256:<d>`, `<d>` signed by the attestor | admitted |
| a digest with no signature | denied: `image signature not verified by the configured attestor`, naming the image |
| a digest signed by another key / identity | denied: the same message, naming the image |
| a tag with no digest | denied: `does not have a digest` |
| any of the above while Kyverno cannot answer | denied: `failed calling webhook` (`failurePolicy: Fail`) |

The attestor is the `release.yml` tag workflow's keyless identity (`issuer`,
`subjectRegExp`, Rekor at `rekorURL`) unless `admission.imageIntegrity.publicKey`
replaces it. **A mirrored registry** needs no policy edit: set
`image.repository` to the mirror (with its registry host, e.g.
`registry.corp.example:5443/mirror/probectl-ebpf-agent`) and the chart derives
the verified reference from it. Copy the signatures along with the image
(`cosign copy ghcr.io/ctlplne/probectl-ebpf-agent@sha256:<d> <mirror>/probectl-ebpf-agent@sha256:<d>`)
to keep the keyless identity, or — if the mirror re-signs after verifying
upstream, or cannot reach Rekor — set `admission.imageIntegrity.publicKey` to the
mirror's PEM public key (and `ignoreTlog: true` only for a signer with no
transparency log). The standalone manifest is static: render it from the chart
(`--show-only templates/image-integrity-policy.yaml`) for a mirror with a
different path. Install order, GitOps and the Kyverno caveats:
[Image-integrity admission](../deploying-agents.md#image-integrity-admission-kubernetes).
