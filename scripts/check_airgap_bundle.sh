#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Deterministic, network-free success-path test for the air-gap release bundle.
# Docker and cosign are strict local stubs, while the fixture contains the full
# release matrix: 12 images, 20 Linux binaries, 2 charts and 20 deb/rpm packages.
# It first checks that the bundle's component lists are the release's own.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bundle_script="${repo_root}/scripts/airgap-bundle.sh"
# G1: the bundle's lists must be the release's lists. COMPONENTS is release.yml's
# images matrix less the partner-only images; BINARY_COMPONENTS is what
# build-release-binaries.sh builds. A component added to the release and not to
# the bundle (bmp-listener, until G1) fails here.
release_images() {
  sed -n '/^  images:/,/^  [a-z][a-z0-9-]*:$/p' "${repo_root}/.github/workflows/release.yml" |
    awk '/^ *component:$/ {list=1; next}
         list && /^ *- [a-z]/ {sub(/^ *- /, ""); print; next}
         list && !/^ *- / {list=0}
         /^ *- component: / {sub(/^ *- component: /, ""); print}' |
    grep -vx 'probectl-control-ee' | sort -u
}
script_list() { # <file> <VAR>
  sed -nE "s/^$2=\"\\$\{$2:-([^}]*)\}\"$/\1/p; s/^$2=\"([^\$\"]*)\"$/\1/p" "$1" | head -1 | tr ' ' '\n' | grep . | sort -u
}
want_images="$(release_images)"
have_images="$(script_list "$bundle_script" COMPONENTS)"
want_bins="$(script_list "${repo_root}/scripts/build-release-binaries.sh" BINARIES)"
have_bins="$(script_list "$bundle_script" BINARY_COMPONENTS)"
[ -n "$want_images" ] && [ -n "$want_bins" ] || { echo "airgap gate: could not read the release component lists" >&2; exit 1; }
grep -qx 'probectl-license' <<<"$want_bins" || {
  echo "airgap gate: the offline license verifier is missing from release binaries" >&2
  exit 1
}
[ "$want_images" = "$have_images" ] || {
  echo "airgap gate: airgap-bundle.sh COMPONENTS != release.yml images (less partner-only):" >&2
  diff <(printf '%s\n' "$want_images") <(printf '%s\n' "$have_images") >&2 || true
  exit 1
}
[ "$want_bins" = "$have_bins" ] || {
  echo "airgap gate: airgap-bundle.sh BINARY_COMPONENTS != build-release-binaries.sh BINARIES:" >&2
  diff <(printf '%s\n' "$want_bins") <(printf '%s\n' "$have_bins") >&2 || true
  exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fixture="${tmp}/fixture"
dist="${fixture}/dist"
stub="${tmp}/bin"
log="${tmp}/calls.log"
version="9.9.9"
tag="v${version}"
bundle_name="probectl-airgap-${version}"
deploy_name="probectl-deploy-${version}"

mkdir -p \
  "$dist" \
  "$stub" \
  "$fixture/scripts" \
  "$fixture/docs/ops" \
  "$fixture/deploy/packaging/bundle" \
  "$fixture/deploy/terraform/modules/aws-vantage/tests" \
  "$fixture/deploy/ansible/playbooks" \
  "$fixture/deploy/ansible/roles/probectl_agents/tasks"

# The production builder regenerates and copies the committed attribution
# inventory. This local fixture supplies a deterministic generator and content;
# dependency-inventory correctness remains owned by third-party-gate.
printf 'fixture notice\n' > "$fixture/NOTICE"
printf '# Fixture third-party inventory\n' > "$fixture/docs/third-party-licenses.md"
cp "${repo_root}/docs/ops/air-gap.md" "$fixture/docs/ops/air-gap.md"
printf 'fixture packaging\n' > "$fixture/deploy/packaging/README"
printf '%s\n' '---' > "$fixture/deploy/ansible/roles/probectl_agents/tasks/main.yml"
# The installer's own inputs: the real launcher, one playbook, one Terraform
# module (with a tests/ directory that must NOT ship).
cp "${repo_root}/deploy/packaging/bundle/probectl" "$fixture/deploy/packaging/bundle/probectl"
printf '%s\n' '---' > "$fixture/deploy/ansible/playbooks/install.yml"
printf '# fixture module\n' > "$fixture/deploy/terraform/modules/aws-vantage/main.tf"
printf '# fixture test\n' > "$fixture/deploy/terraform/modules/aws-vantage/tests/x.tftest.hcl"
printf '%s\n' \
  '#!/bin/sh' \
  'set -eu' \
  'test -s NOTICE' \
  'test -s docs/third-party-licenses.md' \
  > "$fixture/scripts/gen_third_party.sh"
chmod +x "$fixture/scripts/gen_third_party.sh"

# cosign records every verification and writes deterministic offline proof
# fixtures; it never reaches Sigstore or the host's TUF cache.
cat > "$stub/cosign" <<'SH'
#!/bin/sh
set -eu
printf 'cosign %s\n' "$*" >> "${AIRGAP_TEST_LOG:?}"
if [ "$1" = initialize ]; then
  root="$HOME/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets"
  mkdir -p "$root"
  printf '{"fixture":"trusted-root"}\n' > "$root/trusted_root.json"
fi
if [ "$1" = bundle ] && [ "$2" = create ]; then
  while [ "$#" -gt 0 ]; do
    if [ "$1" = --out ]; then
      printf '{"fixture":"offline-bundle"}\n' > "$2"
      break
    fi
    shift
  done
fi
SH
chmod +x "$stub/cosign"

# The sealing CLI is a stub here: fixture "binaries" are text, and the real
# seal/verify logic is owned by the Go tests in internal/cli. This gate proves
# the builder calls seal, then signs, then verifies, for both bundles.
cat > "$stub/probectl-seal" <<'SH'
#!/bin/sh
set -eu
printf 'probectl %s\n' "$*" >> "${AIRGAP_TEST_LOG:?}"
if [ "$1 $2 $3" = "install bundle seal" ]; then
  shift 3
  while [ "$#" -gt 0 ]; do
    if [ "$1" = --dir ]; then printf '{"fixture":"ledger"}\n' > "$2/bundle.json"; fi
    shift
  done
fi
SH
chmod +x "$stub/probectl-seal"

# docker simulates pulls, immutable digest resolution, and docker-save archives.
cat > "$stub/docker" <<'SH'
#!/bin/sh
set -eu
printf 'docker %s\n' "$*" >> "${AIRGAP_TEST_LOG:?}"
if [ "${1:-}" = "pull" ]; then
  # Real pulls report the digest the reference resolved to.
  echo "Digest: ${AIRGAP_TEST_PULL_DIGEST:-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
  exit 0
fi
if [ "${1:-}" = "image" ] && [ "${2:-}" = "inspect" ]; then
  printf '%s@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' "$3"
  exit 0
fi
if [ "${1:-}" = "tag" ]; then
  exit 0
fi
if [ "${1:-}" = "save" ] && [ "${2:-}" = "--help" ]; then
  echo "      --platform string   Save only the given platform variant"
  exit 0
fi
if [ "${1:-}" = "save" ]; then
  # A real archive shape: manifest.json naming a config blob that records the
  # architecture, so the bundle script's on-disk architecture check is exercised.
  [ "${2:-}" = "--platform" ] || exit 2
  arch="${3#linux/}"
  [ "${AIRGAP_TEST_SAVE_ARCH:-}" = "" ] || arch="$AIRGAP_TEST_SAVE_ARCH"
  shift 4
  [ "${1:-}" = "-o" ] || exit 2
  out="${2:?output path}"
  work="$(mktemp -d)"
  mkdir -p "$work/blobs"
  printf '{"architecture":"%s","os":"linux"}' "$arch" > "$work/blobs/config.json"
  printf '[{"Config":"blobs/config.json","RepoTags":[],"Layers":[]}]' > "$work/manifest.json"
  tar -cf "$out" -C "$work" manifest.json blobs/config.json
  rm -rf "$work"
  exit 0
fi
exit 2
SH
chmod +x "$stub/docker"

write_signed_fixture() {
  local path="$1"
  printf 'fixture bytes for %s\n' "$(basename "$path")" > "$path"
  printf 'fixture signature\n' > "${path}.sig"
  printf 'fixture certificate\n' > "${path}.pem"
}

for chart in probectl probectl-agent; do
  write_signed_fixture "$dist/${chart}-${version}.tgz"
  printf 'ghcr.io/fixture/charts/%s@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' "$chart" \
    > "$dist/${chart}-${version}.chart-digest.txt"
done

binary_components="$want_bins"
for arch in amd64 arm64; do
  for component in $binary_components; do
    write_signed_fixture "$dist/${component}_${tag}_linux_${arch}"
  done
done

package_agents="agent ebpf-agent flow-agent device-agent endpoint"
for arch in amd64 arm64; do
  for agent in $package_agents; do
    write_signed_fixture "$dist/probectl-${agent}_${version}_${arch}.deb"
    rpm_arch="x86_64"
    [ "$arch" = arm64 ] && rpm_arch="aarch64"
    write_signed_fixture "$dist/probectl-${agent}-${version}-1.${rpm_arch}.rpm"
  done
done

# The same globs build-release-binaries.sh checksums, so the fixture ledger
# lists every binary the way a real release does.
(cd "$dist" && sha256sum probectl*_linux_* terraform-provider-probectl_* > checksums.txt)
printf 'fixture signature\n' > "$dist/checksums.txt.sig"
printf 'fixture certificate\n' > "$dist/checksums.txt.pem"

(
  cd "$fixture"
  PATH="$stub:$PATH" \
    HOME="$tmp/home" \
    AIRGAP_TEST_LOG="$log" \
    VERSION="$version" \
    DIST="$dist" \
    OUT="$bundle_name" \
    PROBECTL_BUNDLE_SIGN=1 \
    PROBECTL_BUNDLE_CLI="$stub/probectl-seal" \
    IMAGE_PREFIX="registry.invalid/probectl" \
    bash "$bundle_script"
)

bundle="${fixture}/${bundle_name}"
archive="${bundle}.tar.gz"
test -s "$archive"
test -s "$bundle/MANIFEST.txt"
test -s "$bundle/IMAGE-VERIFICATION.txt"
test -s "$bundle/charts/probectl-${version}.tgz"
test -s "$bundle/charts/probectl-agent-${version}.tgz"
test -s "$bundle/bin/probectl-bmp-listener_${tag}_linux_amd64"
test -s "$bundle/bin/terraform-provider-probectl_${tag}_linux_arm64"
test -s "$bundle/bin/probectl_${tag}_linux_amd64"
test -s "$bundle/bin/probectl-control_${tag}_linux_arm64"
test -s "$bundle/packages/probectl-agent_${version}_amd64.deb"
test -s "$bundle/packages/probectl-agent_${version}_amd64.deb.sigstore.json"
test -s "$bundle/packages/probectl-endpoint-${version}-1.aarch64.rpm"
test -s "$bundle/trusted-root.json"
test -s "$bundle/packaging/ansible/roles/probectl_agents/tasks/main.yml"
test -s "$bundle/evidence/NOTICE"
test -s "$bundle/evidence/third-party-licenses.md"
test -s "$bundle/INSTALL.md"
grep -q '## Worked example' "$bundle/INSTALL.md"
if grep -Fq '](' "$bundle/INSTALL.md"; then
  echo "airgap gate: INSTALL.md contains a link that cannot resolve offline" >&2
  exit 1
fi

# The deployment bundle: the same verified inputs without the image archives,
# with only the installer CLI in bin/, and with its own signed ledger.
deploy="${fixture}/${deploy_name}"
test -s "${deploy}.tar.gz"
for b in "$bundle" "$deploy"; do
  test -x "$b/probectl"
  test -s "$b/bundle.json"
  test -s "$b/bundle.json.sigstore.json"
  test ! -e "$b/bundle.json.sig"
  test -s "$b/terraform/modules/aws-vantage/main.tf"
  test ! -e "$b/terraform/modules/aws-vantage/tests"
  test -s "$b/packaging/ansible/playbooks/install.yml"
  test -s "$b/trusted-root.json"
  test -s "$b/IMAGE-VERIFICATION.txt"
  if grep -Fq '](' "$b/INSTALL.md"; then
    echo "airgap gate: ${b}/INSTALL.md contains a link that cannot resolve offline" >&2
    exit 1
  fi
done
test ! -e "$deploy/images"
test ! -e "$deploy/MANIFEST.txt"
test -s "$deploy/charts/probectl-${version}.tgz"
test -s "$deploy/packages/probectl-agent_${version}_amd64.deb"
test -s "$deploy/bin/probectl_${tag}_linux_amd64"
test -s "$deploy/bin/probectl_${tag}_linux_arm64"
other_bins="$(find "$deploy/bin" -type f ! -name "probectl_${tag}_linux_*" | wc -l | tr -d '[:space:]')"
[ "$other_bins" -eq 0 ] || { echo "airgap gate: the deployment bundle must carry only the installer CLI in bin/" >&2; exit 1; }
for kind in deploy airgap; do
  grep -q "probectl install bundle seal --dir .* --version ${version} --kind ${kind}\$" "$log" || {
    echo "airgap gate: the ${kind} bundle ledger was not sealed" >&2; exit 1; }
done
[ "$(grep -c 'cosign sign-blob --yes .*bundle.json' "$log")" -eq 2 ] || { echo "airgap gate: both bundle ledgers must be signed" >&2; exit 1; }
[ "$(grep -c 'probectl install bundle verify --bundle ' "$log")" -eq 2 ] || { echo "airgap gate: both signed bundles must pass the installer's own verification" >&2; exit 1; }

image_count="$(find "$bundle/images" -type f -name '*.tar' | wc -l | tr -d '[:space:]')"
binary_count="$(find "$bundle/bin" -type f ! -name '*.sig' ! -name '*.pem' ! -name '*.sigstore.json' | wc -l | tr -d '[:space:]')"
package_count="$(find "$bundle/packages" -type f ! -name '*.sig' ! -name '*.pem' ! -name '*.sigstore.json' | wc -l | tr -d '[:space:]')"
[ "$image_count" -eq 12 ] || { echo "airgap success fixture: image count $image_count != 12" >&2; exit 1; }
[ "$binary_count" -eq 22 ] || { echo "airgap success fixture: binary count $binary_count != 22" >&2; exit 1; }
[ "$package_count" -eq 20 ] || { echo "airgap success fixture: package count $package_count != 20" >&2; exit 1; }

grep -q '^image archives:$' "$bundle/MANIFEST.txt"
grep -q 'probectl-control_linux_amd64.tar' "$bundle/MANIFEST.txt"
grep -qx 'docker pull --platform linux/amd64 registry.invalid/probectl/probectl-control:9.9.9' "$log"
grep -q 'docker save --platform linux/amd64 registry.invalid/probectl/probectl-control:9.9.9' "$log"
grep -q "probectl_${tag}_linux_amd64" "$bundle/MANIFEST.txt"
grep -q "probectl-license_${tag}_linux_amd64" "$bundle/MANIFEST.txt"
grep -q "probectl-endpoint-${version}-1.aarch64.rpm" "$bundle/MANIFEST.txt"
grep -q 'cosign verify-blob' "$log"
grep -Fq -- '--certificate-identity https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v9.9.9' "$log" || {
  echo "airgap gate: constituent signatures are not pinned to the exact release tag" >&2; exit 1; }
grep -q 'cosign verify-blob --offline --new-bundle-format' "$log"
grep -q 'cosign verify --certificate-oidc-issuer' "$log"
grep -q 'docker pull registry.invalid/probectl/probectl-control:9.9.9' "$log"
grep -q 'docker pull registry.invalid/probectl/probectl-bmp-listener:9.9.9' "$log"
# DPR-212: NOT `tar -tzf … | grep -q …`. grep -q exits at its first match and
# closes the pipe, GNU tar is still writing the rest of a 4,000-entry listing,
# and under `set -o pipefail` the SIGPIPE (exit 141, "tar: stdout: write error")
# takes the whole gate down. It passes on macOS, where bsdtar and the pipe buffer
# behave differently — which is exactly why CI saw it and a developer did not.
# Read the listing once, then search it.
archive_listing="$(tar -tzf "$archive")"
grep -q "${bundle_name}/MANIFEST.txt" <<<"$archive_listing"

# Fail closed when the signed ledger omits a bundled binary (the old probectl*
# glob left terraform-provider-probectl out of checksums.txt).
cp "$dist/checksums.txt" "$tmp/checksums.full"
grep -v 'terraform-provider-probectl_' "$dist/checksums.txt" > "$tmp/checksums.partial"
cp "$tmp/checksums.partial" "$dist/checksums.txt"
rm -rf "$bundle" "$archive"
if (
  cd "$fixture"
  PATH="$stub:$PATH" HOME="$tmp/home" AIRGAP_TEST_LOG="$log" VERSION="$version" DIST="$dist" \
    PROBECTL_BUNDLE_CLI="$stub/probectl-seal" \
    OUT="$bundle_name" IMAGE_PREFIX="registry.invalid/probectl" bash "$bundle_script"
) >"$tmp/partial.log" 2>&1; then
  echo "airgap gate: a checksums.txt missing terraform-provider-probectl still built a bundle" >&2
  exit 1
fi
grep -q 'does not list terraform-provider-probectl_' "$tmp/partial.log" || {
  echo "airgap gate: partial-ledger refusal did not name the missing binary" >&2; cat "$tmp/partial.log" >&2; exit 1; }

# The arm64 air-gap bundle: same inputs, arm64 image archives, its own name.
# v0.7.4 shipped amd64 image bytes only, found after crossing the air gap.
cp "$tmp/checksums.full" "$dist/checksums.txt"
arm_name="${bundle_name}-arm64"
(
  cd "$fixture"
  PATH="$stub:$PATH" HOME="$tmp/home" AIRGAP_TEST_LOG="$log" VERSION="$version" DIST="$dist" \
    PROBECTL_BUNDLE_CLI="$stub/probectl-seal" PROBECTL_BUNDLE_KINDS=airgap PROBECTL_AIRGAP_IMAGE_ARCH=arm64 \
    OUT="$arm_name" IMAGE_PREFIX="registry.invalid/probectl" bash "$bundle_script"
) >"$tmp/arm64.log" 2>&1 || { echo "airgap gate: the arm64 air-gap bundle did not build" >&2; cat "$tmp/arm64.log" >&2; exit 1; }
test -s "${fixture}/${arm_name}.tar.gz"
arm_images="$(find "${fixture}/${arm_name}/images" -type f -name '*_linux_arm64.tar' | wc -l | tr -d '[:space:]')"
[ "$arm_images" -eq 12 ] || { echo "airgap gate: arm64 bundle has $arm_images arm64 image archives, want 12" >&2; exit 1; }
[ -z "$(find "${fixture}/${arm_name}/images" -type f ! -name '*_linux_arm64.tar')" ] || { echo "airgap gate: arm64 bundle holds a non-arm64 image archive" >&2; exit 1; }
grep -q 'docker save --platform linux/arm64 registry.invalid/probectl/probectl-control:9.9.9' "$log"

# Fail closed when the tag no longer resolves to the verified digest at save time.
rm -rf "${fixture:?}/${arm_name}" "${fixture}/${arm_name}.tar.gz"
if (
  cd "$fixture"
  PATH="$stub:$PATH" HOME="$tmp/home" AIRGAP_TEST_LOG="$log" VERSION="$version" DIST="$dist" \
    PROBECTL_BUNDLE_CLI="$stub/probectl-seal" PROBECTL_BUNDLE_KINDS=airgap PROBECTL_AIRGAP_IMAGE_ARCH=arm64 \
    AIRGAP_TEST_PULL_DIGEST=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
    OUT="$arm_name" IMAGE_PREFIX="registry.invalid/probectl" bash "$bundle_script"
) >"$tmp/moved.log" 2>&1; then
  echo "airgap gate: a tag that moved after verification still built a bundle" >&2
  exit 1
fi
grep -q "for linux/arm64 resolved to 'sha256:bbbb" "$tmp/moved.log" || {
  echo "airgap gate: moved-tag refusal did not name the digest" >&2; cat "$tmp/moved.log" >&2; exit 1; }

# Fail closed when a saved image archive is not the architecture its name claims.
rm -rf "${fixture:?}/${arm_name}" "${fixture}/${arm_name}.tar.gz"
if (
  cd "$fixture"
  PATH="$stub:$PATH" HOME="$tmp/home" AIRGAP_TEST_LOG="$log" VERSION="$version" DIST="$dist" \
    PROBECTL_BUNDLE_CLI="$stub/probectl-seal" PROBECTL_BUNDLE_KINDS=airgap PROBECTL_AIRGAP_IMAGE_ARCH=arm64 \
    AIRGAP_TEST_SAVE_ARCH=amd64 \
    OUT="$arm_name" IMAGE_PREFIX="registry.invalid/probectl" bash "$bundle_script"
) >"$tmp/wrongarch.log" 2>&1; then
  echo "airgap gate: an arm64 image archive holding amd64 bytes still built a bundle" >&2
  exit 1
fi
grep -q "_linux_arm64.tar holds architecture 'amd64', expected arm64" "$tmp/wrongarch.log" || {
  echo "airgap gate: wrong-architecture refusal did not name the archive" >&2; cat "$tmp/wrongarch.log" >&2; exit 1; }

echo "airgap success gate: OK (deployment + air-gap bundles sealed, signed and self-verified; 12 verified amd64 image archives and an arm64 bundle with 12 arm64 ones, ${binary_count} signed binaries, 2 signed charts, 20 signed packages, complete signed checksum ledger, lists match the release)"
