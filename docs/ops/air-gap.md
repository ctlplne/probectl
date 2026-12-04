# Air-gapped install (OPS-003)

> **Start with the [install front door](install-front-door.md#air-gap-install).**
> Carry this bundle across, extract it, set `"mode": "airgap"`, and
> `./probectl install` deploys the sensors from it with no route out: it
> verifies the bundle's signed ledger offline and every file against it. This
> page is the [advanced operation](../advanced-operations.md) underneath: how
> the bundle is built and verified, and how to load images and install the
> control plane offline by hand.

probectl is built to run in networks with no internet egress (the sovereignty
posture — telemetry never leaves the operator's network, and there is no
phone-home). A release that completes the air-gap bundle job publishes one
signed tarball you carry across the air gap; everything installs from it
offline. **Not every release carries the bundle** — it depends on the chart,
image, binary and package jobs all succeeding — so set `version` below to a
release whose assets actually include `probectl-airgap-<version>.tar.gz`; see
`docs/ops/verify-artifacts.md` for which releases do (v0.6.5, for example, did
not — its chart job failed, so the bundle was skipped).

## Acquiring the bundle (connected side)

```sh
# Use a completed release whose assets include the air-gap tarball (see
# docs/ops/verify-artifacts.md); it is not guaranteed on every tag.
version="${version:-0.7.4}"
gh release download "v${version}" --repo ctlplne/probectl \
  --pattern "probectl-airgap-${version}.tar.gz*"
cosign verify-blob \
  --certificate "probectl-airgap-${version}.tar.gz.pem" \
  --signature "probectl-airgap-${version}.tar.gz.sig" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v${version}" \
  "probectl-airgap-${version}.tar.gz"
```

The release workflow waits for every signed image, chart, Linux binary, deb, and
rpm job, downloads those release assets, and runs the builder. The builder
verifies before it bundles. By default it requires `cosign` and
refuses to package the Helm chart, release binaries, packages, or images unless
their signatures chain to the probectl release workflow. A break-glass bundle is
possible only with `PROBECTL_AIRGAP_VERIFY_COSIGN=0` plus
`PROBECTL_AIRGAP_UNVERIFIED_ACK=allow-unverified-airgap-artifacts`; record that
as an operator exception because those bytes can install privileged agents.

Maintainers can reproduce the assembly from a checkout with the current bundle
builder. An empty checkout is not enough: first acquire the signed release
inputs into `dist/`, then run the builder, which also pulls the tagged images
from GHCR. For v0.7.0 specifically, use a checkout containing the updated
builder and Ansible role; the original tagged checkout predates their offline
proof files:

```sh
version="${version:?set to the release tag you are assembling the bundle for}"
mkdir -p dist
gh release download "v${version}" --repo ctlplne/probectl --dir dist
DIST=dist make airgap-bundle VERSION="${version}"
# → probectl-airgap-${version}.tar.gz
```

The bundle contains:

- `probectl` — the launcher for the bundled installer CLI, and `bundle.json`
  with `bundle.json.sigstore.json` — the signed ledger of every file in the
  bundle (path, size and SHA-256) and of every image digest.
  `./probectl install bundle verify` checks the signature offline and then
  every file; `probectl install` repeats that before each step. The same
  release also publishes `probectl-deploy-<version>.tar.gz`: this bundle
  without `images/` and with only the installer CLI in `bin/`, for connected
  installs.
- `terraform/modules/` and `rmm/` — the cloud vantage modules and the RMM site
  script the installer prepares kits from.

- `images/` — every public component image of the release (the core-only
  edition; the partner-only `probectl-control-ee` image is not in the public
  kit), `docker save`d from the cosign-verified immutable digest, one archive
  per component named `<component>_linux_<arch>.tar`. A bundle holds one
  architecture: `probectl-airgap-<version>.tar.gz` has amd64 images and
  `probectl-airgap-<version>-arm64.tar.gz` (from v0.7.5) has arm64 images.
  Everything else in the two bundles is the same. The builder checks each
  archive on disk and refuses to publish one whose bytes are not the
  architecture its name says.
- `IMAGE-VERIFICATION.txt` — the component → digest ledger verified before the
  image tarballs were written.
- `charts/` — both signed, packaged, versioned Helm charts (`probectl` and
  `probectl-agent`) plus `.sig`/`.pem`
  evidence (appVersion == the release tag, OPS-001). When present, the
  `*.chart-digest.txt` file records the cosign-verified OCI chart digest that was
  pushed by the release workflow.
- `bin/` — the cross-compiled static agent/control binaries plus their `.sig`
  and `.pem` files.
- `checksums.txt` (+ `.sig`/`.pem`) — the signed SHA-256 ledger; the builder
  refuses to write the kit unless it lists every bundled binary.
- `packages/` — signed `.deb`/`.rpm` packages plus their `.sig` and `.pem`
  files, and a `.sigstore.json` bundle per package containing the verified
  transparency-log proof for offline checks.
- `trusted-root.json` — the TUF-verified public Sigstore trust root captured
  on the connected side; the far side verifies each package bundle against it
  without contacting Sigstore.
- `packaging/` — the deb/rpm, systemd units, and Ansible role (OPS-004) for
  host installs.
- `MANIFEST.txt` — image, chart, binary, and package digests so the far side can
  confirm nothing was swapped in transit.
- `INSTALL.md` — this file.

## Installing (air-gapped side)

1. **Verify the manifest** against your expected digests. The connected-side
   bundle builder already ran `cosign verify` / `cosign verify-blob`; rerun the
   chart, package, and binary checks from docs/ops/verify-artifacts.md if your
   policy requires verification after transfer too.
2. **Load the images** into your in-cluster registry (or each node's runtime):
   ```
   # every archive in a bundle is the bundle's one architecture
   for t in images/*.tar; do docker load -i "$t"; done
   # then docker tag + push to your internal registry, and set image.repository
   ```
3. **Install the control plane** from the bundled chart, pointing image
   repositories at your internal registry:
   ```
   helm install probectl charts/probectl-${version}.tgz \
     -f your-values.yaml \
     --set image.repository=registry.internal/probectl-control \
     --set-string image.digest='sha256:<internal-mirror-digest>'
   ```
   Use the digest produced by the internal registry after the verified image is
   pushed. The chart rejects a tag-only or missing digest.

   **What `your-values.yaml` must contain.** The chart fails closed on every
   security-critical value, so an install missing one refuses rather than
   starting weakened — and on the far side of an air gap you cannot look the list
   up. This is the minimum (DPR-142):

   ```yaml
   database:
     url: postgres://probectl@postgres.internal:5432/probectl?sslmode=verify-full
   control:
     trustedProxies: ["10.244.0.0/16"]    # replace with the ingress controller pod CIDR
     tls:
       existingSecret: probectl-tls        # tls.crt / tls.key / ca.crt
   ingress:
     backendTLS:
       serverName: probectl.internal       # must match a SAN on that certificate
       trustSecret: probectl-internal-ca
   secrets:
     existingSecret: probectl-secrets      # or secrets.envelopeKey, a base64 32-byte KEK
   ```

   Set `control.trustedProxies` to the actual ingress controller pod CIDR,
   not the example range or a catch-all network. This lets login throttling
   identify the client behind the trusted ingress; without it, the chart
   refuses to render. The referenced database, TLS certificates and Secrets
   must already exist inside the isolated network.

   With those plus the two `--set` flags above, the chart renders with
   **no network access at all** — verified inside a container with no route
   to anywhere. Rendering validates the manifests; installation additionally
   requires the internal Kubernetes API, preloaded images and those local
   services and Secrets.
4. **Install agents** from `packaging/` (deb/rpm via the Ansible role, or the
   binaries in `bin/`), then enroll them against the control plane. The Ansible
   `airgap` method verifies the local package's standard Sigstore bundle and
   `trusted-root.json` **offline** before the package manager sees it; a
   missing or tampered proof fails the play. The connected-side builder makes
   these bundles even for a release that published only detached `.sig`/`.pem`
   assets. Older already-published air-gap archives without offline bundles
   need reassembly from signed release inputs using the updated builder before
   this installer can consume them.

Nothing in this procedure reaches the internet. Open-data/threat-intel feeds are
optional and degrade gracefully when unreachable (guardrail 10), so an air-gapped
deployment runs fully without them.
