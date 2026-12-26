# Releasing probectl

> - **Kind:** How-to
> - **What it is:** The procedure for cutting a probectl release: how a version number is chosen, what you check before you push a tag, what the release pipeline does after the push, and what it refuses to publish.
> - **Why it exists:** A release is one `git push` of a tag, and nothing waits for a person after it. The checks you run before the push, and the gates in the pipeline, are the only things between a commit and public artifacts. You need to know which gates exist and which ones you must satisfy first.
> - **Use it when:** You cut a release, you read a failed release run, or you need to know what a release contains and why a tag was refused.
> - **Read before:** [CI pipeline](ci-pipeline.md), for the checks that must be green on the commit you tag, and [Main Ruleset](ops/branch-protection.md), for direct-push and release limits.
> - **Read after:** [Verify release artifacts](ops/verify-artifacts.md), to check what the release published, and [Upgrade notes](upgrade-notes.md), for the operator steps a release adds.

## What a release is

A probectl release is **one git tag**: a named pointer to one exact commit.
You push the tag, and the workflow
[`.github/workflows/release.yml`](../.github/workflows/release.yml) builds,
signs and publishes everything. You never build or upload an artifact by hand.

The workflow publishes seven kinds of output:

- container images, one image name per component, each carrying both CPU
  architectures;
- cross-compiled binaries (built on one machine for another platform) with a
  checksum list;
- a software bill of materials ([**SBOM**](glossary.md#sbom)): a machine-readable parts list of
  what an artifact contains;
- two [Helm](glossary.md#helm) charts;
- `.deb` and `.rpm` [sensor](glossary.md#sensor) packages;
- the deployment bundle and two offline bundles that carry the container images;
- a GitHub Release page that ties them together.

Every signature is made with [Sigstore](glossary.md#sigstore) **keyless**
signing, so no long-lived private key exists to steal. [How the signing
works](#signing-and-provenance) is below, and
[Verify release artifacts](ops/verify-artifacts.md) is the home for checking it.

## How the pipeline works

Pushing a `v*` tag starts `release.yml`. You can also start it by hand with
`workflow_dispatch`, but only against a tag: the first job refuses a branch
ref, because every later job names its artifacts after `github.ref_name`
([`release.yml`](../.github/workflows/release.yml) lines 61-68).

The jobs run in four stages. A job in a later stage does not start until the
jobs it needs have passed.

| Stage | Job | What it does | What it refuses |
| --- | --- | --- | --- |
| 1. Gates | `require-green-ci` | Looks up the latest `main` push `ci.yml` run for the exact tagged commit, polls it for up to 60 attempts of 30 seconds, then checks the builtin root-cause evaluation report from that run. | A commit whose main-push `ci` run is red or absent, or a ref that is not a tag. A green PR or manual run cannot qualify. |
| 1. Gates | `completeness-release-gate` (shown as "capability ledger verdict") | Runs [`scripts/release_completeness_verdict.sh`](../scripts/release_completeness_verdict.sh). See [The completeness gate](#the-completeness-gate). | A non-0.x tag with any acknowledged gap, and any tag when the ledger itself is invalid. |
| 1. Gates | `components-match-makefile` | Compares the Makefile `BINARIES` list plus the analyzer, browser agent and [BMP](glossary.md#bmp) ([BGP](glossary.md#bgp) Monitoring Protocol) listener images against the list this workflow publishes. | A component that the Makefile builds and the workflow does not publish. |
| 1. Gates | `license-trust-anchor` | Runs `scripts/check_license_trust_anchor.sh --release`. | A tree with no committed license public key and no `PROBECTL_LICENSE_PUBKEYS_B64` repository variable. |
| 2. Build and sign | `images` (one leg per component) | Builds a two-architecture image, pushes it under its version tag, signs its digest, attaches an SBOM attestation. | A push of the `latest` image tag. |
| 2. Build and sign | `binaries` | Builds the web UI, cross-compiles the binaries, writes `checksums.txt` and the SBOM, signs and re-verifies every file, proves the [eBPF](glossary.md#ebpf) agent, creates the GitHub Release as a draft. | A control-plane binary with no license trust anchor, a missing signature, or a failed eBPF integrity check. |
| 3. Publish | `publish-chart` | Packages, signs and pushes the two Helm charts to the GitHub container registry (GHCR) as Open Container Initiative (OCI) artifacts. | A chart whose `appVersion` is not the tag. |
| 3. Publish | `packages` | Builds and signs `.deb` and `.rpm` packages for five sensor programs on two architectures. | A package input whose signature does not verify, or an eBPF binary built without the `ebpf` tag. |
| 3. Publish | `airgap-bundle` | Assembles the deployment bundle and the two offline image bundles from the signed inputs, signs the archives, opens the deployment bundle with its own installer. | Any input that does not verify. |
| 3. Publish | `anonymous-pull-smoke` | With an empty credential store, pulls every image and both charts and verifies each signature. | A package that GHCR holds as private. |
| 3. Publish | `first-start` | On an empty machine, takes the trial and the server download of this release through what their pages say, with the images pushed by this run ([`trial_drill.sh`](../scripts/trial_drill.sh), [`one_server_drill.sh`](../scripts/one_server_drill.sh)). | A trial or a server that does not start, measure, survive a restart, restore a backup or go away again. |
| 4. Make public | `publish-release` | Runs [`scripts/release_publish.sh`](../scripts/release_publish.sh): makes the draft release public, then moves the `latest` image tag to it. | To start while any other job has not passed. |

**A release is public only when all of it exists.** Until the last job, the
release page is a draft that only maintainers can see, and `latest` still names
the previous release. When a job fails, fix the cause and re-run the failed
jobs: the ones waiting on them follow. The images and charts are already in
GHCR under their version by then, but nothing points anyone at them.

The job graph is in [`release.yml`](../.github/workflows/release.yml); the
`needs:` line of each job is the source for the stages above.

The publishing jobs (`images`, `binaries`, `publish-chart`, `packages`,
`airgap-bundle`, `publish-release`) run under the `release` GitHub Environment. The workflow
comments say the Environment accepts `v*` tags only and has no required
reviewer, so **no person approves a release after the tag is pushed**
([`release.yml`](../.github/workflows/release.yml) lines 211-216). The
Environment setting lives on GitHub and not in this repository, so the page
cannot prove it *(unverified here: the setting is outside the repository)*.
[Main Ruleset](ops/branch-protection.md) explains why `require-green-ci`
still holds after direct pushes land. The continuous integration (CI) jobs behind a green `ci` run are listed
in [CI pipeline](ci-pipeline.md); this page does not repeat them.

## The completeness gate

probectl keeps a **capability ledger**: a table in
[`capabilities.yaml`](../capabilities.yaml) that gives every shipped
capability a proof for each of ten wiring cells (the spine). A cell either has
a real proof, or is approved as "none by design", or is an **acknowledged
gap**: a declared not-done cell. The gate asks whether any gaps remain.

`completeness-release-gate` runs `make completeness-release-gate`, which runs
`go run ./cmd/probectl-completeness -require-complete`. That command exits
non-zero while any gap remains and prints every blocking row. The script then
reads the gap count from the line `incomplete (N acknowledged gap(s)`, and
decides what the tag may do:

| Ledger | Tag | Result | Outputs |
| --- | --- | --- | --- |
| Complete | `v1.0.0`, `v0.7.8` | Publishes a full release. | `gaps=0`, `prerelease=false` |
| Complete | `v1.0.0-rc.1`, `v0.7.0-beta.1` | Publishes a **pre-release**. | `gaps=0`, `prerelease=true` |
| Gaps | `v0.*` (for example `v0.7.8`) | Publishes a full release. The release page states the gap count. | `gaps=N`, `prerelease=false` |
| Gaps | `v0.*-suffix` (for example `v0.7.0-rc.1`) | Publishes a pre-release that states the gap count. | `gaps=N`, `prerelease=true` |
| Gaps | any other tag (`v1.0.0`, `v2.3.1`, `v1.0.0-beta.1`) | Refused. | none for the refusal |
| The gate fails and the output has no gap count (an invalid registry, a broken toolchain) | any tag, including `v0.*` | Refused. | none |

So **a release does not refuse a `v0.*` tag below 100% spine coverage**: it
publishes and says how many gaps remain. It refuses a tag from `v1` upward
while any gap remains. The rule that decides this is the `case` on the tag in
[`release_completeness_verdict.sh`](../scripts/release_completeness_verdict.sh)
(`v0 | v0.*` passes, every other tag is refused).

A **pre-release** is only a tag with a semver suffix (`-rc.1`, `-beta.2`).
GitHub flags it a pre-release, it never becomes GitHub's **Latest**, and it
never moves the `latest` image tag, even when the ledger is complete.

A 0.x release with gaps used to be flagged a pre-release, which kept GitHub's
**Latest** and the `latest` image tag on an old release while newer ones
shipped. The script header records the change of 2026-12-04
([`release_completeness_verdict.sh`](../scripts/release_completeness_verdict.sh)
lines 20-28); [Verify release artifacts](ops/verify-artifacts.md#what-each-published-release-carries)
lists which releases carry which flag.

The script has a self-test that plants each case. Run it on any machine, with
no network:

```sh
SELFTEST=1 bash scripts/release_completeness_verdict.sh
```

The last line of its real output at commit `a3a21bc`:

```text
release_completeness_verdict SELFTEST: OK (a gapped 0.x tag publishes a release that states its gaps; only a vX.Y.Z-suffix tag is a pre-release; every other gapped tag and every non-gap failure is refused)
```

To see the real ledger verdict for the commit you are about to tag, run the
gate yourself. At commit `a3a21bc` it reports one gap:

```text
completeness-gate: incomplete (1 acknowledged gap(s); 719/720 spine cells covered)
```

With that ledger, a `v0.*` tag publishes and its notes say "1 acknowledged
evidence gap(s)"; a `v1.0.0` tag would be refused. The page is written
by [`release_page.sh`](../scripts/release_page.sh), which the job `binaries` runs.

## Versioning

probectl uses Semantic Versioning with a `v` prefix on the tag:
`vMAJOR.MINOR.PATCH`.

| Part | Changes when |
| --- | --- |
| MAJOR | an application programming interface ([API](glossary.md#api)), configuration or migration change is incompatible |
| MINOR | a feature is added and nothing breaks |
| PATCH | a fix is added and nothing breaks |

While the project is below 1.0, MAJOR stays `0` and MINOR carries the feature
weight, so a breaking change before 1.0 bumps MINOR. A pre-release adds a
suffix, for example `v0.2.0-rc.1`. The current source version is the one line
in the repository-root [`VERSION`](../VERSION) file, `0.7.15`.

Four things must agree with that version, and gates check each:

- **Binaries.** The Makefile and
  [`scripts/build-release-binaries.sh`](../scripts/build-release-binaries.sh)
  write the version into every binary at link time (the linker flag `-X`
  sets `internal/version.Version`). A running binary reports it from the
  `version` command, the [Terraform](glossary.md#terraform) provider prints it before it starts its
  plugin handshake, and the [control plane](glossary.md#control-plane) serves it at the `/version`
  [HTTP](glossary.md#http) (Hypertext Transfer Protocol) route ([`openapi.json`](../internal/control/openapi.json)).
- **OpenAPI.** `info.version` in
  [`internal/control/openapi.json`](../internal/control/openapi.json) must equal
  `VERSION` exactly. The REST API major lives in the URL (`/v1/...`), so a
  client reads `info.version` as the release that produced the schema and the
  path as the API major. `make openapi-gate` rejects drift.
- **Charts.** `publish-chart` refuses a release whose `deploy/helm/probectl` or
  `deploy/helm/probectl-agent` `appVersion` differs from the tag.
- **Older tags.** [`scripts/check_version_consistency.sh`](../scripts/check_version_consistency.sh)
  compares `VERSION` numerically with the greatest stable `vMAJOR.MINOR.PATCH`
  tag reachable from `HEAD` and rejects a version older than an existing
  release. The CI checkout that runs it fetches the full tag history, so a
  shallow clone cannot hide the floor.

`make print-version` prints the version that `make build` will stamp. On an
untagged commit Make reads `VERSION`. On an exact `v...` tag the tag wins.
An empty or malformed value stops Make before it links anything, so the
resolution fails closed. The consistency gate plants the untagged, exact-tag,
empty and malformed cases against this resolver
([`Makefile`](../Makefile) lines 25-41).

## What a release publishes

### Images

`images` builds one image per component for `linux/amd64` and `linux/arm64`,
pushes it to `ghcr.io/ctlplne/<component>`, and tags it with the version
without the `v` (`0.7.15`). `publish-release` later points `latest` at it, except
for a semver pre-release tag.

| Component | Dockerfile |
| --- | --- |
| `probectl-control`, `probectl-agent`, `probectl-endpoint`, `probectl-flow-agent`, `probectl-device-agent`, `probectl-cloud-metrics`, `probectl-bmp-listener`, `terraform-provider-probectl`, `probectl` (the command-line client) | `deploy/docker/Dockerfile` |
| `probectl-ebpf-agent` | `deploy/docker/Dockerfile.ebpf`, which builds the live [eBPF](glossary.md#ebpf) loader (`-tags ebpf`) instead of the fixture replayer |
| `probectl-bgp-analyzer` | `deploy/docker/Dockerfile.bgp-analyzer` |
| `probectl-browser-agent` | `deploy/docker/Dockerfile.browser-agent` |

That is 12 public components. A thirteenth image, `probectl-control-ee`, is
the control plane built with the `ee/` code, for partners under written
evaluation terms. The workflow builds and signs it like the others, and the
anonymous pull smoke skips it by design
([`release_anonymous_pull_smoke.sh`](../scripts/release_anonymous_pull_smoke.sh)
line 46).

Every image carries a build provenance record and an SBOM attestation from the
build, is signed by immutable digest, and gets one more SBOM attached as a
signed attestation. [How signing works](#signing-and-provenance) explains the
terms.

### Binaries, packages and bundles

| Asset | Contents | Built by |
| --- | --- | --- |
| `<program>_<tag>_linux_<arch>` | The ten programs in the Makefile `BINARIES` list plus the offline `probectl-license` tool, for `linux/amd64` and `linux/arm64`. The BGP analyzer and browser agent ship as images only. | `binaries` |
| `probectl-endpoint_<tag>_windows_<arch>.exe` | The [endpoint agent](endpoint-deploy.md#add-one-laptop-from-the-console) for Windows laptops, x64 and Arm64. It has the same signature files as the others, but no Windows publisher certificate. | `binaries` |
| `checksums.txt` | A [SHA-256](glossary.md#sha-256) line for every `probectl*` and `terraform-provider-probectl_*` file, so a downloader can recompute the fingerprint and prove the bytes arrived unaltered. | `binaries` |
| `probectl_<tag>_sbom.spdx.json` | An SBOM in [SPDX](glossary.md#spdx) (Software Package Data Exchange) JSON, generated over the files in `dist/` that the release ships. | `binaries` |
| `probectl_<tag>_ebpf-toolchain.txt` | The pinned compiler receipt for the eBPF agent, with the kernel [BTF](glossary.md#btf) (BPF Type Format) it was built against. | `binaries` |
| `.sig` and `.pem` beside every file above | The signature and its certificate. | `binaries` |
| `probectl-<version>.tgz`, `probectl-agent-<version>.tgz`, `*.chart-digest.txt` | The two Helm charts and the OCI digest each was pushed under, with `.sig` and `.pem` for each package. | `publish-chart` |
| `.deb` and `.rpm`, one package named `probectl-<agent>` per program and architecture | Sensor packages for `agent`, `ebpf-agent`, `flow-agent`, `device-agent` and `endpoint`, each on both architectures, with `.sig` and `.pem`. | `packages` |
| `probectl-deploy-<version>.tar.gz` | The deployment bundle that [Install probectl](ops/install-front-door.md) starts from. | `airgap-bundle` |
| `probectl-trial.tar.gz` | The [trial](getting-started.md) for one computer, from v0.7.12 on: its script and compose files, which name this release's images. The file name has no version, so `releases/latest/download/probectl-trial.tar.gz` always leads to the newest. With `.sig` and `.pem`. | `airgap-bundle` |
| `probectl-server.tar.gz` | What [one server](server-install.md) needs, from v0.7.15 on: a script and the production compose files, which name this release's images. Its file name has no version either. With `.sig` and `.pem`. | `airgap-bundle` |
| `probectl-airgap-<version>.tar.gz` and `probectl-airgap-<version>-arm64.tar.gz` | The deployment bundle's contents plus the container images as archives, amd64 in the first file and arm64 in the second, because both together would pass the 2 GiB release-asset limit. [Install probectl](ops/install-front-door.md) says when to choose them. | `airgap-bundle` |

The build refuses a downloadable control-plane binary that still embeds the
placeholder web page, so the binary you download carries the real web UI
([`build-release-binaries.sh`](../scripts/build-release-binaries.sh),
`assert_control_ui_bundled`).

### The license trust anchor

A control plane accepts a commercial license file only if a public key it was
built with signs that file. The committed
`internal/license/trusted_keys/*.pub` files, plus the optional
`PROBECTL_LICENSE_PUBKEYS_B64` repository variable, are those keys. A release
with none would ship control planes that refuse every license file, so two
checks stop it:

- `license-trust-anchor` refuses to start any build from a tree with no key.
  Check it before you tag: `bash scripts/check_license_trust_anchor.sh
  --release`. At commit `a3a21bc` it prints
  `license-trust-anchor: OK (1 anchor(s), --release)`.
- `binaries` runs the built `probectl-control version` and requires
  `license trust anchors: N` with `N` of at least 1. [Editions](editions.md#trust-anchor-build-time-only)
  explains why the anchor is build-time only.

### The eBPF integrity proof

The eBPF agent is the one binary the release also runs. `binaries` builds it
with the pinned toolchain in `scripts/run-ebpf-toolchain.sh`: it regenerates
`vmlinux.h`, runs `internal/ebpf/gen_bpf.sh` and `gendigests`, builds with
`-tags ebpf`, and fails if `go version -m` does not record the tag. After
signing, and before the GitHub Release is created, the job runs
[`scripts/release_ebpf_integrity.sh dist`](../scripts/release_ebpf_integrity.sh).
It fails the release unless all three hold:

1. **Signed.** Both binaries and the toolchain receipt pass the documented
   `cosign verify-blob` check for `release.yml` on this exact tag.
2. **Fresh.** A clean `git archive` of the tagged commit, regenerated in the
   pinned toolchain against the runner's kernel BTF, reproduces byte for byte
   the BPF objects embedded in each signed binary, and the digest manifest the
   signed amd64 binary prints (`probectl-ebpf-agent bpf-manifest`) is exactly
   those digests. The signed receipt records the BTF (`btf_kernel`,
   `btf_sha256`), because another kernel's BTF produces other bytes from the
   same source.
3. **Loaded.** The signed amd64 binary, holding only `CAP_BPF` and
   `CAP_PERFMON`, loads and attaches on the runner's kernel, and the digest of
   the object it handed to the kernel is its manifest's digest.

The arm64 binary is covered by checks 1 and 2: the script reads its embedded
objects from the file and does not run it on the amd64 runner. Check 3 loads
the flow object. The [TLS](glossary.md#tls) (Transport Layer Security) object needs [tenant](glossary.md#tenant) consent and a control-plane
channel that a release job does not have, so only its bytes and manifest row
are proven (check 2). The `packages` job repeats the `go version -m` check
before it wraps the binary, so a package cannot ship the fixture-only loader.
[eBPF agent build](ebpf-agent-build.md) is the home for the build itself.

### Signing and provenance

A **signature** proves who produced a file. **Keyless** signing means the
workflow holds no signing key. Each signing job asks GitHub for a short-lived
identity token ([OIDC](glossary.md#sso), OpenID Connect). Sigstore's
certificate authority, Fulcio, issues a signing certificate that lives
minutes. `cosign sign-blob` writes the signature (`.sig`) and the certificate
(`.pem`) beside the file. For an image, `cosign sign` stores the signature in
the registry against the image digest. A verifier later trusts the recorded
identity, which is this repository's `release.yml` at a tag, and not a key that
could have been copied.

**Provenance** is a signed build receipt: which workflow, on which commit,
produced these bytes. Images get it from the build step (`provenance: true`).
The files in `dist/` get a GitHub build-provenance attestation
(`actions/attest-build-provenance`). An **attestation** is a signed statement
attached to an artifact, so a cluster or an auditor can demand it before it
trusts the artifact. Image SBOM attestations are made with `syft` over both
`linux/amd64` and `linux/arm64` and attached with `cosign attest --type spdxjson`, so
`cosign verify-attestation --type spdxjson` checks it without knowing the
BuildKit layout. BuildKit is the Docker build engine that makes the image and its
build-time attestations.

Each signing step is followed, in the same job, by a verify step that pins
`release.yml` on a tag, so a release that cannot be verified fails the build.
[Verify release artifacts](ops/verify-artifacts.md) is the home for the
identity values, the file-by-file table of what is signed, and the commands a
downloader runs.

The release job builds a local multi-architecture OCI archive, scans both
architectures with Trivy, then copies that exact archive to each public tag
with digest preservation. A finding blocks publication before any release tag
is pushed to the registry. Dependency and image vulnerability scans also run in
CI on every pull request
(`dependency-scan`, `image-scan`) and weekly, Mondays 05:17 UTC, in
[`security-scan.yml`](../.github/workflows/security-scan.yml), so a vulnerable
pin shows up when no release is in flight.

## Cut a release

The example follows `v0.7.15`, the newest published release. Its commit,
`a33c20c`, is dated 2026-12-26 20:00:56 +0530; the release before it,
`v0.7.14`, is dated 2026-12-25 23:17:47 +0530
(`git log -1 --format=%ci <tag>`). Not every tag becomes a release: `v0.7.8`
and `v0.7.9` stopped before one was created, and
[verify-artifacts.md](ops/verify-artifacts.md) records what each left.

**Before you start.** Get the commit green on `main` first. The release does
not build unless the whole `ci.yml` workflow has concluded green on the exact
commit you tag, and a tag push does not start CI. Then confirm the license
trust anchor with the command in [the license trust
anchor](#the-license-trust-anchor).

1. **Bump the version.** Set `VERSION`, the Helm `appVersion` in both charts,
   the Compose image example and `info.version` in `openapi.json` to the new
   number in one commit.
   [`check_version_consistency.sh`](../scripts/check_version_consistency.sh)
   checks only `VERSION`, `deploy/helm/probectl/Chart.yaml`, the Compose tag
   and `info.version`. It does not read the `probectl-agent` chart, so a stale
   `deploy/helm/probectl-agent/Chart.yaml` `appVersion` passes CI and fails
   late: `publish-chart` refuses it after you have pushed the tag. Check that
   file by hand before you tag.

2. **Preview the notes.** The script groups every non-merge commit by its
   Conventional Commit type and shows an `Other changes` section for any
   commit that has no recognized type, so nothing is dropped. Start it where
   the release's own notes start: at the newest published release, not the
   nearest tag.

   ```sh
   since="$(gh release list --exclude-drafts --exclude-pre-releases --limit 1 \
     --json tagName --jq '.[0].tagName')"
   bash scripts/release_notes.sh "$since" HEAD
   ```

   For `v0.7.15` the equivalent call is
   `bash scripts/release_notes.sh v0.7.14 v0.7.15`. Its real first lines:

   ```text
   <!-- generated by scripts/release_notes.sh v0.7.14..v0.7.15; 57 non-merge commits -->
   ### Features

   - feat(alerts): the summary by mail tells of the lines, the routers and the costs
   - feat(tests): since when it works, what is usual, and a name of its own
   ```

   For `v0.7.10` it started at `v0.7.7`, because neither tag between them
   published.

3. **Check CI.** Confirm the `ci` run on the commit is green. The one run
   covers every gate; [CI pipeline](ci-pipeline.md) lists them.

4. **Sign the tag and push it.** Your Git signing key must be configured.

   ```sh
   TAG="v$(cat VERSION)"
   git tag -s "$TAG" -m "probectl $TAG"
   git tag -v "$TAG"
   git push origin "$TAG"
   ```

   `v0.7.15` is an annotated tag that carries an [SSH](glossary.md#ssh) signature
   (`git cat-file tag v0.7.15`).

5. **Watch the run.** The push is the last manual step. A release stops only
   at its own checks: green CI on that commit, the completeness gate, the
   license trust anchor, the signature checks and the eBPF integrity proof.
   The page is a draft until the last job, `publish-release`, makes it public.
   When it finishes, confirm that the images and their attestations appear
   under the repository's Packages, and that the release assets include the
   `.sig` and `.pem` files. The `anonymous-pull-smoke` job does the pull and
   verify for you.

6. **Read the page.** The workflow writes it with
   [`release_page.sh`](../scripts/release_page.sh). It begins with the file that a
   visitor needs, and a semver pre-release says first that it is one. Then it says what
   is new, out of the commits that step 2 previews: features and fixes stand open, the
   rest folds. That part starts at the newest published release, not the nearest tag, so
   a tag whose release never published does not hide the changes made before it. Then
   comes how well the release is proven: the count of gaps, with the word that signing
   is unaffected, and the scores of the builtin root-cause evaluation
   ([below](#root-cause-evaluation)). `make release-notes-gate` writes such a page on
   every CI run, so its first use is not a release.

### What the maintainer sees go wrong

| Symptom | Cause | What to do |
| --- | --- | --- |
| `require-green-ci` fails with "no ci run exists" | You tagged a commit without a `main` push `ci` run. | Push the commit to `main` first, then tag a commit that ran. |
| `require-green-ci` fails with "ci concluded" | The `ci` run for that commit is red. | Fix `main`, then tag a green commit. |
| `require-green-ci` times out | `ci` was still running after 30 minutes. | Re-dispatch against the tag when `ci` finishes. |
| `require-green-ci` fails with `RCA release gate` | The tagged commit's root-cause evaluation fell more than five points below the committed baseline. The `rca-eval` job in `ci` runs the same check, so that commit's `ci` run is red too. | Fix `main`, then tag a green commit with the next version. Leave the failed tag where it is: nothing was published under it. |
| The run says "release must run against a TAG ref" | You dispatched the workflow from a branch. | Dispatch against the tag: `gh workflow run release.yml --ref vX.Y.Z`. |
| `capability ledger verdict` fails on a non-0.x tag | A gap remains in the ledger. | Close the gap rows the job printed, or tag a `v0.*` version. |
| `capability ledger verdict` fails on every tag | The registry is invalid or the toolchain broke; there is no gap count. | Fix `capabilities.yaml` and run `make completeness-release-gate`. |
| `license trust anchor present` fails | No `.pub` key is committed and the repository variable is empty. | Add a key or set the variable; check with `check_license_trust_anchor.sh --release`. |
| `binaries` fails at `Prove the signed eBPF agent is fresh and loads` | The signed agent did not start, load or attach on the runner's kernel; the lines after the error say why. `v0.7.9` stopped here: the script set a metrics address, and the agent accepts one only with a TLS certificate and key. | The step runs the tagged commit's script, so fix `main`, then tag a green commit with the next version. |
| A step fails downloading a tool, for example `Install syft` with `HTTP status=000` | A network failure between the runner and the download host. | Re-run the failed jobs: `gh run rerun <run-id> --failed`. The release names nothing by attempt number, so the failed jobs and the ones waiting on them run again. |
| `anonymous pull + verify smoke` fails | GitHub created a package as private on its first push. | Make the package public, then re-run the failed job. |
| `publish-chart` fails on `appVersion` | A chart `appVersion` is not the tag. | Bump the chart before tagging. |
| A cause outside the repository stopped the jobs (for example an account billing hold) | A tag push fires once. | Dispatch the workflow against the same tag; no need to delete and re-push the tag. |
| The release page stays a draft | A job before `publish-release` has not passed. | Fix that job and re-run the failed jobs. If the tag has to be given up, delete the draft with `gh release delete vX.Y.Z` and cut the next version; leave the tag. |

A package that GHCR holds as private cannot be pulled without credentials.
Compose cannot repair that at startup, so the install docs tell a reader to
authenticate (`docker login ghcr.io` with the `read:packages` scope) or to use
a mirrored `PROBECTL_IMAGE`.

### Production deploys use digests, not tags

The `latest` and version tags move or may be re-read, so a production deploy
pins the image by digest. Compose requires a digest-pinned `PROBECTL_IMAGE`
([`deploy/compose/probectl.yml`](../deploy/compose/probectl.yml)), and Helm
requires the signed digest in `image.digest`
([`_helpers.tpl`](../deploy/helm/probectl/templates/_helpers.tpl) line 52).
[Dependency policy](dependency-policy.md) is the home for the pinning rules.

## Root-cause evaluation

Release notes report the builtin model's answer accuracy and mean citation
precision on the tagged commit, plus the number of published citations and
expected abstentions. The evaluated scenarios include controlled network lab
[incidents](glossary.md#incident) and records from the shipped test stack. Each case uses a synthetic
or de-identified fixture. Accuracy is the fraction of positive scenarios whose
answer names the expected observation. Citation precision measures how many
cited evidence items are relevant. The gate also checks that all citations
resolve to evidence in their own answer.

The release checks the exact tagged CI run's report. Both scores must stay
within five percentage points of the measured builtin baseline on the full
suite and on the same historical scenarios. Ordinary CI keeps the 0.85
absolute floors and also runs this release check, so a commit that would stop
a release fails its own CI run instead. The case list and baseline observation
are committed beside the evaluator.

To reproduce the scores, check out the release tag and run

```bash
PROBECTL_RCA_EVAL_COMMIT="$(git rev-parse HEAD)" PROBECTL_RCA_EVAL_REPORT="$PWD/rca-eval-report.json" \
  go test -count=1 -run '^TestRCAEval$' ./internal/ai/eval
python3 scripts/check_rca_release.py --report rca-eval-report.json \
  --baseline internal/ai/eval/release-baseline.json --sha "$(git rev-parse HEAD)"
```
