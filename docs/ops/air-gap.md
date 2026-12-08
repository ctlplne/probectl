# Air-gapped install

> - **Kind:** How-to
> - **What it is:** The procedure to install and run probectl on a network with no internet access, from one signed offline bundle: verify it, load its container images into your own registry, install the [control plane](../glossary.md#control-plane) with [Helm](../glossary.md#helm), install the agents, and know what the running system does and does not fetch.
> - **Why it exists:** Inside an [air gap](../glossary.md#air-gap) you cannot download a chart, an image or a package, and you cannot look up a missing value. The bundle carries everything, and this page lists the values the chart refuses to start without, so nothing has to be fetched or guessed after the bundle crosses the gap.
> - **Use it when:** You install the control plane by hand on an isolated [Kubernetes](../glossary.md#kubernetes) cluster, you load images into an internal registry, you need to verify a bundle after transport, or you want to know what probectl contacts when it has no route out.
> - **Read before:** [Install probectl: start here](install-front-door.md#air-gap-install) — the supported path, where `probectl install` does most of this for you, and [Verify release artifacts](verify-artifacts.md), for which releases carry a bundle.
> - **Read after:** [Advanced operations](../advanced-operations.md) — the other manual procedures, and [Configuration](../configuration.md) — every key named below.

## How it works

An air-gapped install has two sides. The **connected side** is a machine with
internet access, where you download and check one archive. The **isolated
side** is your network with no route out, where you unpack the archive and
install from it. Nothing on the isolated side downloads anything.

The archive is the **air-gap bundle**, `probectl-airgap-<version>.tar.gz`. The
release workflow builds it in its `airgap-bundle` job
([`release.yml`](../../.github/workflows/release.yml)), which waits for the
image, binary, chart and package jobs (`needs: [images, binaries,
publish-chart, packages]`). It runs
[`scripts/airgap-bundle.sh`](../../scripts/airgap-bundle.sh), which does these
steps in order:

1. **Images.** For each public component it pulls the release tag, reads the
   immutable digest, and runs `cosign verify` on that digest. It refuses the
   build if the tag resolves to any other digest when it saves the image. It
   then saves the image with `docker save` for one architecture and reads the
   architecture back out of the archive; it refuses an archive whose bytes are
   not the architecture the file name says.
2. **Signed artifacts.** It copies the two Helm charts, the 20 Linux binaries
   (10 components for `amd64` and `arm64`) and the 20 `.deb` and `.rpm`
   packages, and runs `cosign verify-blob` on each against the release
   workflow's identity. It refuses to continue if a signature, a certificate
   or a package is missing, or if the signed `checksums.txt` does not list
   every binary.
3. **Offline proofs.** On the connected side, where the [Sigstore](../glossary.md#sigstore) transparency
   log is reachable, it builds a standard Sigstore bundle
   (`<file>.sigstore.json`) for each signed file and checks it with
   `cosign verify-blob --offline`. It stores the public Sigstore trust root,
   read after `cosign initialize`, as `trusted-root.json`. The isolated side
   can then verify a file with no network.
4. **Ledger.** It runs `probectl install bundle seal` to write `bundle.json`,
   a ledger of the path, size and [SHA-256](../glossary.md#sha-256) of every file, then signs the ledger
   with `cosign sign-blob`, folds signature, certificate and transparency
   proof into `bundle.json.sigstore.json`, and runs `probectl install bundle
   verify` on the result before it archives anything.

The workflow then signs the outer `.tar.gz` with a `.sig` and a `.pem` file,
so you have two trust checks: the signature on the archive (connected side)
and the signed ledger inside it (isolated side).

The same job also builds `probectl-deploy-<version>.tar.gz`, the same tree
without `images/`, without `MANIFEST.txt` and with only the installer
command-line program (CLI) in `bin/`, for installs that can reach the
internet. It builds the air-gap bundle twice: `probectl-airgap-<version>.tar.gz`
holds `amd64` image archives and `probectl-airgap-<version>-arm64.tar.gz`
holds `arm64` ones. Both architectures in one archive would pass the 2 GiB
release-asset limit (comment in `release.yml`).

### What is in the bundle

| Path | What it holds |
| --- | --- |
| `probectl` | Launcher. It runs the installer CLI built for this machine's architecture from `bin/` and points it at the bundle. |
| `bundle.json`, `bundle.json.sigstore.json` | The signed ledger of every file (path, size, SHA-256) and of every image digest. |
| `images/` | One `docker save` archive per public component, `<component>_linux_<arch>.tar`, 12 of them. The partner-only `probectl-control-ee` image is not included. |
| `IMAGE-VERIFICATION.txt` | `<component> <registry>/<component>@sha256:<digest>`, one per image: the digest `cosign verify` accepted. |
| `charts/` | The signed `probectl` and `probectl-agent` charts as `<chart>-<version>.tgz`, with their `.sig` (signature), `.pem` (signing certificate in PEM, Privacy-Enhanced Mail, text format) and `.sigstore.json` (offline proof) files. A `<chart>-<version>.chart-digest.txt` file records the OCI (Open Container Initiative) registry digest of the chart when the release has one. |
| `bin/` | The 20 signed static binaries, `<component>_v<version>_linux_<arch>`, each with `.sig`, `.pem` and `.sigstore.json`. |
| `packages/` | The 20 signed `.deb` and `.rpm` agent packages, each with `.sig`, `.pem` and `.sigstore.json`. |
| `checksums.txt` (and `.sig`, `.pem`, `.sigstore.json`) | The signed SHA-256 list of the release binaries. |
| `trusted-root.json` | The Sigstore public trust root captured on the connected side. |
| `packaging/` | Package and [systemd](../glossary.md#systemd) material, plus `packaging/ansible/`: the [Ansible](../glossary.md#ansible) role and playbooks that install agents. |
| `terraform/modules/` and `rmm/` | The cloud vantage modules and the [RMM](../glossary.md#rmm) site script that the installer prepares kits from. `rmm/` appears when the builder has the script. |
| `evidence/` | `NOTICE` and `third-party-licenses.md`, the attribution inventory, readable offline. |
| `MANIFEST.txt` | Human-readable digests of images, image archives, charts, binaries, packages and evidence. |
| `INSTALL.md` | A standalone copy of this procedure. Repository links become plain labels so the instructions read without broken links inside the bundle. |

The layout comes from `scripts/airgap-bundle.sh`. The gate
[`scripts/check_airgap_bundle.sh`](../../scripts/check_airgap_bundle.sh) builds
a fixture bundle with stubbed `docker` and `cosign` and asserts it: 12 image
archives, 22 binaries, 2 charts, 20 packages, a sealed and signed ledger on
both bundles, and an `arm64` bundle that holds only `arm64` archives.

Not every release carries a bundle. It exists only when the image, binary,
chart and package jobs all succeed. v0.7.5 has none, for example. Take the
release list from [Verify release artifacts](verify-artifacts.md#what-each-published-release-carries)
and choose a release whose assets include `probectl-airgap-<version>.tar.gz`.

## Worked example

This example installs release 0.7.7 onto a Kubernetes cluster whose internal
registry is `registry.example.com`. The assets of that release include
`probectl-airgap-0.7.7.tar.gz`, its `-arm64` twin and their `.sig` and `.pem`
files (checked with `gh release view v0.7.7 --json assets`).

### Prerequisites

Connected side: `gh` (GitHub command-line tool) and `cosign`. Isolated side:

- `cosign`. `install bundle verify` stops without it, and the bundle does not
  carry it ([`install_bundle.go`](../../internal/cli/install_bundle.go)), so
  carry its binary across with the bundle;
- `docker`, or another runtime that loads `docker save` archives (Step 3);
- `helm` and `kubectl` (Step 5);
- `ansible-playbook` and `ssh`, if you install Linux agents with the role
  (Step 6).

[Install probectl: start here](install-front-door.md#what-you-need) lists the
same tools for the installer and what its preflight reports. This page does
not restate it.

### Step 1: download and verify on the connected side

```sh
version="${version:?set to a release whose assets include probectl-airgap-<version>.tar.gz}"
gh release download "v${version}" --repo ctlplne/probectl \
  --pattern "probectl-airgap-${version}.tar.gz*"
cosign verify-blob \
  --certificate "probectl-airgap-${version}.tar.gz.pem" \
  --signature "probectl-airgap-${version}.tar.gz.sig" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v${version}" \
  "probectl-airgap-${version}.tar.gz"
```

For `arm64` nodes, add `-arm64` after `${version}` in five places: the
`--pattern` value (`probectl-airgap-${version}-arm64.tar.gz*`), the `.pem` and
`.sig` file names, the archive name in the last line, and, in Step 2, the
`tar` file name and the `cd` directory. The `arm64` archive extracts to
`probectl-airgap-${version}-arm64`
([`release.yml`](../../.github/workflows/release.yml) names the output
`OUT="probectl-airgap-${version}-arm64"`). The identity URL does not change.

`cosign verify-blob` checks that the archive was signed by the probectl release
workflow at tag `v${version}`; that proves the archive is the release's. Carry
the verified `.tar.gz` across the gap. [Verify release artifacts](verify-artifacts.md)
explains what the identity pin proves.

### Step 2: verify the bundle on the isolated side

```sh
tar -xzf "probectl-airgap-${version}.tar.gz"
cd "probectl-airgap-${version}"
./probectl install bundle verify
```

`install bundle verify` checks the signature on `bundle.json` against the trust
root in the bundle without any network, then the SHA-256 of every file
([`install_bundle.go`](../../internal/cli/install_bundle.go)). A changed,
missing or extra file, and a link, are each refused by name. The launcher needs
a Linux host on `amd64` or `arm64` (`deploy/packaging/bundle/probectl`). The
success line starts `bundle verified: probectl <version> (airgap),` and then
gives the file count and the number of pinned images
([`install.go`](../../internal/cli/install.go)). On the air-gap bundle the kind
reads `airgap`. This page shows no sample counts because none were recorded for
this bundle; [the front door](install-front-door.md#step-1-download-and-verify-the-bundle)
shows the full line for a test bundle.

Run outside an extracted bundle, with no `--bundle DIR`, the command stops
(output recorded from this commit):

```text
install bundle verify: run ./probectl from the extracted bundle, or pass --bundle DIR
```

To re-check one file by hand, for example a package your policy says to check
again after transport, use the builder's own offline command:

```sh
cosign verify-blob --offline --new-bundle-format \
  --trusted-root trusted-root.json \
  --bundle packages/probectl-agent_${version}_amd64.deb.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/v${version}$" \
  packages/probectl-agent_${version}_amd64.deb
```

`IMAGE-VERIFICATION.txt` and `MANIFEST.txt` list the digests the connected
side verified. Compare them with your expected digests if your policy asks.

### Step 3: load the images into your registry

Every archive in a bundle holds the bundle's one architecture.

```sh
for t in images/*.tar; do docker load -i "$t"; done
```

Each archive carries the tag it was saved under, `ghcr.io/ctlplne/<component>:<version>`
(`IMAGE_PREFIX` in `release.yml` and `scripts/airgap-bundle.sh`). Tag each image
for your registry and push it, for example `docker tag
ghcr.io/ctlplne/probectl-control:${version} registry.example.com/probectl-control:${version}`
and `docker push registry.example.com/probectl-control:${version}`. Then read
the digest your registry reports for the pushed image and use it in Step 5. The
chart pins by digest. *(unverified: whether a re-pushed image keeps the digest
in `IMAGE-VERIFICATION.txt` is not tested here, so use the registry's digest.)* A node runtime that loads
archives directly instead of a registry works the same way: pin the digest that
runtime reports.

### Step 4: write the minimum values file

The chart fails closed on every security-critical value: it refuses to render
when one is missing, and the isolated side cannot look the list up. This is the minimum
(the refusals are in
[`secret.yaml`](../../deploy/helm/probectl/templates/secret.yaml) for
`database.url` and `secrets.envelopeKey`,
[`configmap.yaml`](../../deploy/helm/probectl/templates/configmap.yaml) for
`control.trustedProxies`,
[`deployment.yaml`](../../deploy/helm/probectl/templates/deployment.yaml) for
`control.tls.existingSecret` and
[`ingress.yaml`](../../deploy/helm/probectl/templates/ingress.yaml) for the
`backendTLS` server name and trust Secret):

   ```yaml
   database:
     url: postgres://probectl@postgres.example.com:5432/probectl?sslmode=verify-full
   control:
     trustedProxies: ["10.244.0.0/16"]    # replace with the ingress controller pod CIDR
     tls:
       existingSecret: probectl-tls        # tls.crt / tls.key / ca.crt
   ingress:
     backendTLS:
       serverName: probectl.example.com    # must match a SAN on that certificate
       trustSecret: probectl-internal-ca
   secrets:
     existingSecret: probectl-secrets      # or secrets.envelopeKey, a base64 32-byte KEK
   networkPolicy:
     egressTo:
       - to:
           - ipBlock: { cidr: 10.0.0.0/8 } # replace with the database peer CIDR
         ports:
           - { protocol: TCP, port: 5432 }
   ```

In the block, [KEK](../glossary.md#envelope-encryption) means key-encryption key, [CIDR](../glossary.md#prefix) (Classless Inter-Domain
Routing) means an address range such as `10.244.0.0/16`, and SAN (Subject
Alternative Name) means a host name inside a certificate. Set
`control.trustedProxies` to the real ingress controller pod network, not
the example range and not a catch-all. Replace the example egress CIDR with
the database peer and add every other required bus, [IdP](../glossary.md#idp), [TSDB](../glossary.md#tsdb), store, [SIEM](../glossary.md#siem) and
feed peer and port; the chart refuses an empty egress list. Login throttling uses it to find the
client behind your trusted ingress. The database, the [TLS](../glossary.md#tls) Secrets and the
`probectl-secrets` Secret must already exist inside the isolated network;
`helm` creates none of them. The key meanings are in
[Configuration](../configuration.md).

The gate [`scripts/check_airgap_docs_helm.sh`](../../scripts/check_airgap_docs_helm.sh)
extracts the first `yaml` block of this page and renders the chart with it, so
this block cannot drift from the chart. It prints `air-gap docs: documented
minimum values render`; it renders manifests offline and does not install.

### Step 5: install the control plane

```sh
helm install probectl charts/probectl-${version}.tgz \
  -f your-values.yaml \
  --set image.repository=registry.example.com/probectl-control \
  --set-string image.digest='sha256:<digest-your-registry-reported>'
```

The chart rejects a tag-only or missing digest, and a digest that is not
`sha256:` plus 64 lowercase hexadecimal characters
([`_helpers.tpl`](../../deploy/helm/probectl/templates/_helpers.tpl)). Image digest checks
are in [`_helpers.tpl`](../../deploy/helm/probectl/templates/_helpers.tpl).
Rendering needs no network. Installing additionally needs the cluster's own [API](../glossary.md#api) server,
the loaded images and the Secrets and database from step 4.

To check the result, run `helm status probectl` and probe the control plane's
`/readyz` over HTTPS with your [CA](../glossary.md#ca), the check the installer uses
([front door](install-front-door.md#deploy-the-control-plane)). This page
records no output for either.

If you let the installer deploy the control plane instead, set
`control.image_digest` in the intent to the same registry digest and use the
air-gap bundle: `probectl install` refuses an air-gap Kubernetes control plane
from the deployment bundle, and refuses one with no `control.image_digest`
([`install_plan.go`](../../internal/cli/install_plan.go),
[`install_paths.go`](../../internal/cli/install_paths.go)).

### Step 6: install the agents

Install agents from `packaging/` with the Ansible role, or by hand from the
packages in `packages/` (`.deb` for Debian-family and `.rpm` for Red Hat-family
systems) and the binaries in `bin/`, then enroll each agent with a one-time
token ([Agent enrollment](../agent/enrollment.md#enrolling-an-agent)):

```sh
probectl-agent enroll --server https://control.example.com:8443 --token-stdin \
  --expected-tenant <tenant-uuid> --dir /var/lib/probectl-agent/identity \
  --ca-file ca.crt
```

The role's `airgap` method
([`tasks/main.yml`](../../deploy/ansible/roles/probectl_agents/tasks/main.yml))
stages the package, its `.sigstore.json` proof and `trusted-root.json`, and
verifies the package offline before the package manager sees it. A missing or
tampered proof fails the play. With `probectl install`, set `"mode": "airgap"`
in the intent. The cosign check on each host runs only when `"host_cosign":
true` is set, and it is off by default
([`install_plan.go`](../../internal/cli/install_plan.go)); without it, each
host checks the package against the signed ledger's SHA-256.
[The front door](install-front-door.md#air-gap-install) describes both.

### Step 7: add a license, if you have one

No license file means the Community edition, which is the full core. For an
Enterprise or [MSP](../glossary.md#msp) license, create a Secret that holds the file and name it with
the chart value `license.existingSecret`; the chart mounts it and sets
`PROBECTL_LICENSE_FILE`
([`values.yaml`](../../deploy/helm/probectl/values.yaml)). The control plane
checks the Ed25519 signature locally against public keys linked into its binary
at build time ([`license.go`](../../internal/license/license.go)), so
verification needs no network. Before starting the control plane, use the
matching architecture's signed `bin/probectl-license_<tag>_linux_<arch>` from
the air-gap bundle to check the file against that build's baked public keys:

```sh
./bin/probectl-license_<tag>_linux_<arch> verify -file /secure/license.json
```

Replace `<tag>` and `<arch>` with the bundle's release tag and host
architecture. `inspect` only prints claims; it does not verify the signature.
An invalid file still stops the control plane because `license.Load` returns
an error. What expiry
does is in [Editions](../editions.md#runtime-states-the-expiry-ladder), and
[Configuration](../configuration.md#editions--license) lists the keys. To check
it worked, read the license state on **Admin → Editions** or `GET /v1/editions`
([Configuration](../configuration.md#editions--license)); this page records no
output.

## What runs offline

| Part | Offline behaviour | Evidence |
| --- | --- | --- |
| Licensing | Local signature check, no contact with any vendor service. | [`license.go`](../../internal/license/license.go) |
| AI assistant | The default provider needs no network ([Configuration](../configuration.md), `PROBECTL_AI_MODEL_PROVIDER`). A remote endpoint is refused at startup unless `PROBECTL_AI_EGRESS_ACK` is set; the gate applies to non-loopback endpoints, and a loopback `ollama` model works offline ([`config.go`](../../internal/config/config.go)). | [`model_builtin.go`](../../internal/ai/model_builtin.go), `PROBECTL_AI_MODEL_PROVIDER` in [Configuration](../configuration.md), [Remote AI egress](../ai-egress.md) |
| Threat-intel feeds | Off by default; the default is in [Configuration](../configuration.md#threat-intel-enrichment). When you turn them on, point `PROBECTL_THREATINTEL_MIRROR` at a local directory or an operator-hosted `https://` mirror: each feed loads from `<base>/<feed-name>` and no public URL is contacted. Fetched bodies stay untrusted, and a failed refresh keeps the last good indicators. | [`mirror.go`](../../internal/opendata/mirror.go), [Configuration](../configuration.md#threat-intel-enrichment) |
| Outage feeds | Same mirror mechanism through `PROBECTL_OUTAGE_MIRROR`. | [Configuration](../configuration.md#collective-internet-outage-view) |
| [IP](../glossary.md#ip) enrichment | A source that is disabled, fails or times out is logged and skipped; enrichment never fails because a dataset is unavailable. Team Cymru [ASN](../glossary.md#asn) lookups make outbound [DNS](../glossary.md#dns) queries; their default is in [Configuration](../configuration.md). Operator-supplied local files (`PROBECTL_FLOW_ENRICH_ASN_FILE`, `PROBECTL_FLOW_ENRICH_GEOIP_DB`) need no network. | [`enricher.go`](../../internal/opendata/enricher.go), [Configuration](../configuration.md) |

A mirror directory serves only files inside itself: a request path that climbs
out with `..` is refused, and a missing file is a failed refresh, not a crash
([`mirror.go`](../../internal/opendata/mirror.go)). Where this page says a
feature degrades, the test or code named above is the proof; this page does not
list every feed. [Open-data sources](../opendata-sources.md) covers the
service-range and [RPKI](../glossary.md#rpki) feeds.

## When it goes wrong

| You see | Cause | What to do |
| --- | --- | --- |
| `install bundle verify` names a file | That file changed, is missing or was added after the bundle was signed. | Copy the archive across again and re-run Step 1. Do not edit files inside the bundle. |
| `helm template` or `helm install` stops and lists a missing value | A security-critical value from Step 4 is unset. | Set the value it names. The chart refuses on purpose. |
| The chart rejects `image.digest` | The digest is missing, is a tag, or is not `sha256:` plus 64 lowercase hexadecimal characters. | Use the digest your registry reports. |
| `air-gap control plane: set control.image_digest ...` from `probectl install` | `mode` is `airgap` and the intent has no `control.image_digest`. | Set it to the registry digest from Step 3. |
| `an air-gap Kubernetes control plane needs the air-gap bundle, which carries the image archives` | You used the deployment bundle. | Use `probectl-airgap-<version>.tar.gz`. |
| A package fails at the Ansible `airgap` method | Its `.sigstore.json` proof or `trusted-root.json` is missing or does not match. | Stage both from the bundle again. |
| The control plane exits at startup naming the license | `PROBECTL_LICENSE_FILE` is set, but the file is missing, oversized or invalid. | Fix the file or unset the key. See [Configuration](../configuration.md#editions--license). |

## Build the bundle yourself

A maintainer can reproduce the assembly. An empty checkout is not enough: first
download the signed release assets into `dist/`, then run the builder, which
also pulls the tagged images from the registry named by `IMAGE_PREFIX` (default
`ghcr.io/ctlplne`):

```sh
version="${version:?set to the release tag you are assembling the bundle for}"
mkdir -p dist
gh release download "v${version}" --repo ctlplne/probectl --dir dist
DIST=dist make airgap-bundle VERSION="${version}"
```

The builder requires `cosign` and refuses to package anything whose signature
does not chain to the release workflow. A [break-glass](../glossary.md#break-glass) build is possible only
with both `PROBECTL_AIRGAP_VERIFY_COSIGN=0` and
`PROBECTL_AIRGAP_UNVERIFIED_ACK=allow-unverified-airgap-artifacts`. Record it as
an operator exception: those bytes can install privileged agents. Such a build
has no signed ledger, so `probectl install` refuses it (`scripts/airgap-bundle.sh`
prints that the ledger is unsigned). Set `PROBECTL_AIRGAP_IMAGE_ARCH=arm64` for
the `arm64` image archives and `PROBECTL_BUNDLE_KINDS=airgap` or `deploy` to
build one bundle kind.

Steps 2 to 7 run on the isolated side and reach nothing outside it. Step 1 and
this section run on the connected side and do reach GitHub, the image registry
and the Sigstore trust root. probectl has no phone-home
([Configuration](../configuration.md#editions--license) covers the license check
that could have been one): an air-gapped deployment runs without any optional
feed.
