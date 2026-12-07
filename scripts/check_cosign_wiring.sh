#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# check_cosign_wiring.sh (SUPPLY-002) — assert cosign verification is actually
# WIRED into the installers, not just claimed. Fails if:
#   - install.sh lost its default verify path or the cosign verify-blob invocation,
#   - the Ansible role lost the package_url task block or its cosign step,
#   - probectl_verify_cosign has no usage in the role tasks,
#   - install.sh does NOT fail closed by default when cosign is missing,
#   - install.sh does NOT fail closed when the signature is absent,
#   - install.sh allows --no-verify without the explicit privileged-code ack.
#   - the air-gap bundle or Ansible air-gap package path can bypass cosign,
#   - release images are not signed by immutable digest,
#   - the shipped privileged-agent admission policy is no longer a
#     policies.kyverno.io/v1 ImageValidatingPolicy that verifies the digest and
#     the keyless release-workflow signature of every matching image, denies,
#     and fails closed (RTO-12),
#   - the privileged agent chart renders any image other than the verified
#     agent image (the former busybox seccomp installer is unsigned) (RTO-12).
#   - a shipped default identity regex trusts a same-named repository fork.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
INSTALL=deploy/agent/install.sh
TASKS=deploy/ansible/roles/probectl_agents/tasks/main.yml
AIRGAP=scripts/airgap-bundle.sh
RELEASE=.github/workflows/release.yml
ADMISSION=deploy/admission/probectl-agent-image-integrity.kyverno.yaml

check_identity_regexp() {
  local regexp="$1"
  local label="${2:-cosign identity}"
  local official="https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v1.2.3"
  local fork="https://github.com/attacker/probectl/.github/workflows/release.yml@refs/tags/v1.2.3"

  [[ "$official" =~ $regexp ]] ||
    { echo "${label}: official release workflow identity was rejected" >&2; return 1; }
  if [[ "$fork" =~ $regexp ]]; then
    echo "${label}: same-named repository fork was trusted" >&2
    return 1
  fi
}

check_package_binary_verification() {
  local section="$1"
  local label="${2:-release packages job}"
  local section_failed=0
  local installer_line
  local fetch_line
  local verify_line
  local nfpm_line

  grep -Fq -- '--pattern "${binary}"' <<<"$section" ||
    { echo "${label}: release binary is not downloaded by exact asset name" >&2; section_failed=1; }
  grep -Fq -- '--pattern "${binary}.sig"' <<<"$section" ||
    { echo "${label}: release binary signature is not downloaded" >&2; section_failed=1; }
  grep -Fq -- '--pattern "${binary}.pem"' <<<"$section" ||
    { echo "${label}: release binary certificate is not downloaded" >&2; section_failed=1; }
  grep -Fq 'cosign verify-blob' <<<"$section" ||
    { echo "${label}: downloaded release binary is not verified" >&2; section_failed=1; }
  grep -Fq -- '--certificate "${binary}.pem"' <<<"$section" ||
    { echo "${label}: verification does not bind the downloaded certificate" >&2; section_failed=1; }
  grep -Fq -- '--signature "${binary}.sig"' <<<"$section" ||
    { echo "${label}: verification does not bind the downloaded signature" >&2; section_failed=1; }
  grep -Fq -- '--certificate-oidc-issuer "https://token.actions.githubusercontent.com"' <<<"$section" ||
    { echo "${label}: verification does not pin the GitHub OIDC issuer" >&2; section_failed=1; }
  grep -Fq -- '--certificate-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}"' <<<"$section" ||
    { echo "${label}: verification does not pin this repository release workflow" >&2; section_failed=1; }

  installer_line="$(grep -nF 'sigstore/cosign-installer@' <<<"$section" | head -n1 | cut -d: -f1 || true)"
  fetch_line="$(grep -nF 'name: Fetch release binaries' <<<"$section" | head -n1 | cut -d: -f1 || true)"
  verify_line="$(grep -nF 'name: Verify release binary package input' <<<"$section" | head -n1 | cut -d: -f1 || true)"
  nfpm_line="$(grep -nF 'name: Install nfpm' <<<"$section" | head -n1 | cut -d: -f1 || true)"
  if [[ -z "$installer_line" || -z "$fetch_line" || -z "$verify_line" || -z "$nfpm_line" ]] ||
     (( installer_line >= verify_line || fetch_line >= verify_line || verify_line >= nfpm_line )); then
    echo "${label}: cosign install and binary fetch/verify must all precede nfpm installation" >&2
    section_failed=1
  fi

  [[ "$section_failed" -eq 0 ]]
}

# check_admission FILE (RTO-12) — the standalone policy is a policies.kyverno.io/v1
# ImageValidatingPolicy (Kyverno 1.19 deprecates the kyverno.io/v1 ClusterPolicy
# verifyImages form) that requires a digest and the keyless release-workflow
# signature on every matching image, denies, and fails closed.
check_admission() {
  local f="$1" bad=0
  grep -qx 'apiVersion: policies.kyverno.io/v1' "$f" && grep -qx 'kind: ImageValidatingPolicy' "$f" \
    || { echo "admission: not a policies.kyverno.io/v1 ImageValidatingPolicy"; bad=1; }
  if grep -Eq '^kind: ClusterPolicy$|^[^#]*verifyImages:' "$f"; then echo "admission: the deprecated ClusterPolicy verifyImages form is back"; bad=1; fi
  grep -Fq 'verifyImageSignatures(i, [attestors.probectl]) > 0' "$f" || { echo "admission: Kyverno image signature validation missing"; bad=1; }
  grep -Fq 'images.containers + images.initContainers + images.ephemeralContainers' "$f" || { echo "admission: not every container image (initContainers included) is verified"; bad=1; }
  grep -Eq '^ +verifyDigest: true$' "$f" || { echo "admission: digest verification is not enforced"; bad=1; }
  grep -Eq '^ +required: true$' "$f" || { echo "admission: signature verification is not required"; bad=1; }
  grep -q 'keyless:' "$f" || { echo "admission: keyless release identity verifier missing"; bad=1; }
  grep -q 'token.actions.githubusercontent.com' "$f" || { echo "admission: GitHub OIDC issuer pin missing"; bad=1; }
  grep -Fq 'release\\.yml@refs/tags' "$f" || { echo "admission: release workflow tag identity pin missing"; bad=1; }
  grep -q 'probectl-ebpf-agent' "$f" || { echo "admission: policy does not target the privileged eBPF agent"; bad=1; }
  # Deny (enforce) and an unreachable Kyverno refuses rather than admits.
  [ "$(grep -A1 -E '^ +validationActions:$' "$f" | grep -Ev '^ *#' | sed -n 2p | tr -d ' ')" = '-Deny' ] \
    || { echo "admission: policy does not deny (validationActions [Deny])"; bad=1; }
  grep -Eq '^ +failurePolicy: Fail$' "$f" || { echo "admission: policy does not fail closed (failurePolicy: Fail)"; bad=1; }
  if grep -Eq '^[^#]*validationFailureAction:' "$f"; then echo "admission: deprecated validationFailureAction is back"; bad=1; fi
  return "$bad"
}

# check_agent_chart_images DIR (RTO-12) — every container the privileged agent
# chart renders runs the agent image (image.repository, digest-pinned), which
# the image-integrity policy verifies. A separate image — the former busybox
# seccomp installer has no cosign signature — would run unverified.
AGENT_TEMPLATES=deploy/helm/probectl-agent/templates
check_agent_chart_images() {
  local dir="$1" bad=0 line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    echo "agent chart: ${line%%:*} renders an image the image-integrity policy does not verify: ${line#*:}"; bad=1
  done < <(grep -HE '^ +image: ' "$dir"/*.yaml | grep -vE '^[^:]+: +image: "\{\{ \.Values\.image\.repository \}\}:\{\{ \$imageTag \}\}"$' | sed -E 's/:[[:space:]]+image:/: image:/' || true)
  if grep -Eq '^ +[a-zA-Z]+Image:' deploy/helm/probectl-agent/values.yaml 2>/dev/null && [ "$dir" = "$AGENT_TEMPLATES" ]; then
    echo "agent chart: values.yaml carries a separate *Image: value"; bad=1
  fi
  return "$bad"
}

if [[ "${1:-}" == "SELFTEST" ]]; then
  if ! check_identity_regexp \
    '^https://github.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/' \
    "cosign-wiring SELFTEST official identity"; then
    exit 1
  fi
  if check_identity_regexp \
    '^https://github.com/[^/]+/probectl/\.github/workflows/release\.yml@refs/tags/' \
    "cosign-wiring SELFTEST planted wildcard" >/dev/null 2>&1; then
    echo "cosign-wiring SELFTEST: wildcard-owner identity was accepted" >&2
    exit 1
  fi
  read -r -d '' valid_packages_fixture <<'YAML' || true
      - uses: sigstore/cosign-installer@0000000000000000000000000000000000000000
      - name: Fetch release binaries
        run: |
          binary="probectl-agent_v0.0.0_linux_amd64"
          gh release download v0.0.0 \
            --pattern "${binary}" \
            --pattern "${binary}.sig" \
            --pattern "${binary}.pem"
      - name: Verify release binary package input
        run: |
          binary="dist/probectl-agent_v0.0.0_linux_amd64"
          cosign verify-blob \
            --certificate "${binary}.pem" \
            --signature "${binary}.sig" \
            --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
            --certificate-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}" \
            "${binary}"
      - name: Install nfpm
        run: go install example.invalid/nfpm
      - name: Build packages
        run: nfpm package
YAML
  if ! check_package_binary_verification "$valid_packages_fixture" "cosign-wiring SELFTEST fixture"; then
    echo "cosign-wiring SELFTEST: valid verify-before-nfpm fixture was rejected" >&2
    exit 1
  fi
  planted_packages_fixture="${valid_packages_fixture/cosign verify-blob/cosign skipped-blob}"
  if check_package_binary_verification "$planted_packages_fixture" "cosign-wiring SELFTEST planted regression" >/dev/null 2>&1; then
    echo "cosign-wiring SELFTEST: package input without cosign verify-blob was accepted" >&2
    exit 1
  fi
  planted_tag_fixture="$(sed 's|refs/tags/${GITHUB_REF_NAME}|refs/tags/v0.0.1|' <<<"$valid_packages_fixture")"
  if check_package_binary_verification "$planted_tag_fixture" "cosign-wiring SELFTEST wrong tag" >/dev/null 2>&1; then
    echo "cosign-wiring SELFTEST: package input accepted another release tag" >&2
    exit 1
  fi
  planted_order_fixture="$(awk '
    /- name: Verify release binary package input/ {
      print "      - name: Install nfpm"
      print "        run: go install example.invalid/nfpm"
    }
    { print }
  ' <<<"$valid_packages_fixture")"
  if check_package_binary_verification "$planted_order_fixture" "cosign-wiring SELFTEST planted order regression" >/dev/null 2>&1; then
    echo "cosign-wiring SELFTEST: package input verification after nfpm installation was accepted" >&2
    exit 1
  fi
  # RTO-12: the shipped admission policy passes, and each planted regression fails.
  check_admission "$ADMISSION" >/dev/null || { echo "cosign-wiring SELFTEST: the shipped admission policy is rejected" >&2; exit 1; }
  admission_plant="$(mktemp)"
  for plant in 's/^    - Deny$/    - Audit/' 's/^  failurePolicy: Fail$/  failurePolicy: Ignore/' \
      's/^kind: ImageValidatingPolicy$/kind: ClusterPolicy/' 's/^    verifyDigest: true$/    verifyDigest: false/' \
      's/images.containers + images.initContainers + images.ephemeralContainers/images.containers/g' \
      's/^    required: true$/    required: false/'; do
    sed "$plant" "$ADMISSION" > "$admission_plant"
    if check_admission "$admission_plant" >/dev/null 2>&1; then
      echo "cosign-wiring SELFTEST: planted admission regression '$plant' was accepted" >&2; rm -f "$admission_plant"; exit 1
    fi
  done
  rm -f "$admission_plant"
  # RTO-12: the agent chart renders only the verified agent image; a planted
  # busybox installer is caught.
  check_agent_chart_images "$AGENT_TEMPLATES" >/dev/null || { echo "cosign-wiring SELFTEST: the shipped agent chart is rejected" >&2; exit 1; }
  images_plant="$(mktemp -d)"
  cp "$AGENT_TEMPLATES"/*.yaml "$images_plant/"
  printf '      initContainers:\n        - name: install-seccomp-profile\n          image: "busybox:1.36@sha256:%s"\n' "$(printf '0%.0s' $(seq 1 64))" >> "$images_plant/daemonset.yaml"
  if check_agent_chart_images "$images_plant" >/dev/null 2>&1; then
    echo "cosign-wiring SELFTEST: a planted unsigned busybox installer image was accepted" >&2; rm -rf "$images_plant"; exit 1
  fi
  rm -rf "$images_plant"
  echo "cosign-wiring SELFTEST: OK"
  exit 0
fi

# 1) static: the verification code exists (not a dead variable / false claim).
grep -q -- '--verify' "$INSTALL"            || { echo "install.sh: missing --verify path"; fail=1; }
grep -q -- '--no-verify' "$INSTALL"         || { echo "install.sh: missing explicit --no-verify break-glass"; fail=1; }
grep -q 'VERIFY="${PROBECTL_VERIFY_COSIGN:-1}"' "$INSTALL" || { echo "install.sh: cosign verification is not default-on"; fail=1; }
grep -q 'PROBECTL_UNVERIFIED_INSTALL_ACK' "$INSTALL" || { echo "install.sh: missing unverified-install acknowledgment"; fail=1; }
grep -q 'cosign verify-blob' "$INSTALL"     || grep -q 'cosign \\' "$INSTALL" || { echo "install.sh: missing cosign verify-blob"; fail=1; }
# ING-36: the verified bytes must be the installed bytes — install from the
# private staging snapshot, never re-read ${BIN} after verifying it (TOCTOU).
grep -q 'VERIFIED_SRC="${STAGE}"' "$INSTALL" || { echo "install.sh: missing TOCTOU-safe staging snapshot (ING-36)"; fail=1; }
grep -q 'install -m 0755 "${VERIFIED_SRC}"' "$INSTALL" || { echo "install.sh: does not install the verified staged bytes (ING-36 TOCTOU)"; fail=1; }
grep -q 'PROBECTL_COSIGN_IDENTITY_OVERRIDE_ACK' "$INSTALL" || { echo "install.sh: cosign identity/issuer override is not ack-gated (ING-36)"; fail=1; }
grep -Fq 'COSIGN_IDENTITY_FLAGS=(--certificate-identity "$DEFAULT_COSIGN_IDENTITY")' "$INSTALL" || { echo "install.sh: default identity is not bound to the requested release tag"; fail=1; }
grep -Fq 'refs/tags/${RELEASE_TAG}' "$INSTALL" || { echo "install.sh: requested release tag does not reach the cosign identity"; fail=1; }
grep -Fq 'probectl_version | regex_escape' deploy/ansible/roles/probectl_agents/defaults/main.yml || { echo "ansible: release identity is not bound to escaped requested version"; fail=1; }
grep -Fq 'probectl_version is match(' "$TASKS" || { echo "ansible: package release version is not validated"; fail=1; }
# ING-36 functional: overriding the pinned identity without the ack must refuse.
override_out="$(PROBECTL_COSIGN_IDENTITY_REGEXP='^https://github.com/attacker/' bash "$INSTALL" --verify --release-tag v1.2.3 /nonexistent-bin 2>&1 || true)"
if ! grep -q 'moves the trust anchor' <<<"$override_out"; then
  echo "install.sh: identity override without the ack was NOT refused (ING-36): $override_out"; fail=1
fi
override_ack_out="$(PROBECTL_COSIGN_IDENTITY_REGEXP='^https://github.com/attacker/' PROBECTL_COSIGN_IDENTITY_OVERRIDE_ACK=allow-custom-cosign-identity bash "$INSTALL" --verify --release-tag v1.2.3 /nonexistent-bin 2>&1 || true)"
if grep -q 'moves the trust anchor' <<<"$override_ack_out"; then
  echo "install.sh: identity override ack did not unblock the override gate (ING-36)"; fail=1
fi
for identity_source in "$INSTALL" "$AIRGAP" deploy/ansible/roles/probectl_agents/defaults/main.yml; do
  if grep -Fq '[^/]+/probectl' "$identity_source"; then
    echo "${identity_source}: default cosign identity trusts an arbitrary repository owner"; fail=1
  fi
  grep -Fq 'github.com/ctlplne/probectl/' "$identity_source" ||
    { echo "${identity_source}: default cosign identity is not pinned to the official repository"; fail=1; }
done
grep -q "install_method == 'package_url'" "$TASKS" || { echo "ansible: package_url task block missing"; fail=1; }
grep -q 'cosign' "$TASKS"                   || { echo "ansible: no cosign step in the role"; fail=1; }
grep -q 'verify-blob' "$TASKS"              || { echo "ansible: no cosign verify-blob in the role"; fail=1; }
grep -q 'probectl_verify_cosign' "$TASKS"   || { echo "ansible: probectl_verify_cosign referenced nowhere in tasks (dead variable)"; fail=1; }
grep -q "install_method == 'airgap'" "$TASKS" || { echo "ansible: airgap task block missing"; fail=1; }
grep -q 'probectl_airgap_pkg_path' "$TASKS" || { echo "ansible: airgap package path is not resolved once for verify+install"; fail=1; }
grep -q 'cosign verify-blob for the local air-gap package' "$TASKS" || { echo "ansible: airgap package cosign verify task missing"; fail=1; }
grep -q '{{ probectl_airgap_pkg_path }}.sig' "$TASKS" || { echo "ansible: airgap .sig file is not required"; fail=1; }
grep -q '{{ probectl_airgap_pkg_path }}.pem' "$TASKS" || { echo "ansible: airgap .pem file is not required"; fail=1; }

airgap_verify_line="$(grep -n 'cosign verify-blob for the local air-gap package' "$TASKS" | head -n1 | cut -d: -f1 || true)"
airgap_install_line="$(grep -n 'Install from the air-gap bundle' "$TASKS" | head -n1 | cut -d: -f1 || true)"
if [[ -z "$airgap_verify_line" || -z "$airgap_install_line" || "$airgap_verify_line" -ge "$airgap_install_line" ]]; then
  echo "ansible: airgap cosign verification must appear before the package install task"; fail=1
fi

grep -q 'PROBECTL_AIRGAP_VERIFY_COSIGN:-1' "$AIRGAP" || { echo "airgap: cosign verification is not default-on"; fail=1; }
grep -q 'PROBECTL_AIRGAP_UNVERIFIED_ACK' "$AIRGAP" || { echo "airgap: missing explicit unverified-bundle acknowledgment"; fail=1; }
grep -q 'cosign verify-blob' "$AIRGAP" || { echo "airgap: missing signed binary/package verify-blob"; fail=1; }
grep -q 'cosign verify' "$AIRGAP" || { echo "airgap: missing image signature verification"; fail=1; }
grep -q 'IMAGE-VERIFICATION.txt' "$AIRGAP" || { echo "airgap: missing image verification manifest"; fail=1; }
grep -q 'OUT/packages' "$AIRGAP" || { echo "airgap: signed deb/rpm packages are not bundled"; fail=1; }
grep -q 'DIST="${DIST:-dist}"' "$AIRGAP" || { echo "airgap: release artifact directory is not overridable for self-tests"; fail=1; }
grep -q 'chart_pkg="${DIST}/${chart}-${VERSION_NO_V}.tgz"' "$AIRGAP" || { echo "airgap: signed chart package is not sourced from release artifacts"; fail=1; }
grep -q '^CHARTS="probectl probectl-agent"$' "$AIRGAP" || { echo "airgap: both release charts (probectl, probectl-agent) must be bundled"; fail=1; }
grep -q 'copy_signed "$chart_pkg" "$OUT/charts"' "$AIRGAP" || { echo "airgap: chart package does not use the signed-artifact copy path"; fail=1; }
grep -q 'chart-digest.txt' "$AIRGAP" || { echo "airgap: chart OCI digest evidence is not bundled when present"; fail=1; }
if grep -q 'helm package deploy/helm/probectl' "$AIRGAP"; then
  echo "airgap: chart is locally re-packaged instead of using signed release bytes"; fail=1
fi

grep -q 'cosign sign --yes "${IMAGE_REF}"' "$RELEASE" || { echo "release: image digest cosign signing is missing"; fail=1; }
grep -q 'steps.publish.outputs.digest' "$RELEASE" || { echo "release: image signing is not tied to the scanned immutable digest"; fail=1; }
grep -q 'skopeo copy --all --preserve-digests' "$RELEASE" || { echo "release: scanned OCI archive is not copied without mutation"; fail=1; }
grep -q 'cosign verify' "$RELEASE" || { echo "release: image signature self-verify step is missing"; fail=1; }
grep -q 'chart_pkg="probectl-${tag}.tgz"' "$RELEASE" || { echo "release: chart package path is not explicit"; fail=1; }
grep -q 'cosign sign-blob --yes' "$RELEASE" || { echo "release: chart package sign-blob is missing"; fail=1; }
grep -q 'cosign verify-blob' "$RELEASE" || { echo "release: chart package self-verify is missing"; fail=1; }
grep -q 'chart_ref="ghcr.io/${GITHUB_REPOSITORY_OWNER}/charts/probectl@${chart_digest}"' "$RELEASE" || { echo "release: chart OCI digest reference is not immutable"; fail=1; }
grep -q 'cosign sign --yes "$chart_ref"' "$RELEASE" || { echo "release: chart OCI digest signing is missing"; fail=1; }
grep -Fq 'probectl-*.chart-digest.txt' "$RELEASE" || { echo "release: chart digest evidence is not attached to the GitHub release"; fail=1; }
packages_release_section="$(awk '/^  packages:/{in_pkg=1} /^  airgap-bundle:/{in_pkg=0} in_pkg{print}' "$RELEASE")"
grep -q 'id-token: write' <<<"$packages_release_section" || { echo "release: package job lacks id-token: write for keyless cosign"; fail=1; }
grep -q 'sigstore/cosign-installer@' <<<"$packages_release_section" || { echo "release: package job signs with cosign but never installs it"; fail=1; }
grep -q 'cosign sign-blob --yes' <<<"$packages_release_section" || { echo "release: package sign-blob step is missing"; fail=1; }
grep -q 'all packages verify' <<<"$packages_release_section" || { echo "release: package signature self-verify gate is missing"; fail=1; }
if ! check_package_binary_verification "$packages_release_section"; then
  fail=1
fi

airgap_release_section="$(awk '/^  airgap-bundle:/{in_airgap=1} in_airgap{print}' "$RELEASE")"
grep -Fq 'needs: [images, binaries, publish-chart, packages]' <<<"$airgap_release_section" || { echo "release: air-gap job does not wait for every signed constituent"; fail=1; }
grep -q 'gh release download' <<<"$airgap_release_section" || { echo "release: air-gap job does not acquire signed release inputs"; fail=1; }
grep -q 'bash scripts/airgap-bundle.sh' <<<"$airgap_release_section" || { echo "release: air-gap builder is not executed"; fail=1; }
grep -Fq 'PROBECTL_COSIGN_IDENTITY="https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}"' <<<"$airgap_release_section" || { echo "release: air-gap constituent verification is not pinned to the exact tag"; fail=1; }
grep -q 'cosign sign-blob --yes' <<<"$airgap_release_section" || { echo "release: outer air-gap archive is not signed"; fail=1; }
grep -q 'cosign verify-blob' <<<"$airgap_release_section" || { echo "release: outer air-gap archive signature is not self-verified"; fail=1; }
grep -Fq 'probectl-airgap-*.tar.gz' <<<"$airgap_release_section" || { echo "release: air-gap archive is not attached to the GitHub release"; fail=1; }

check_admission "$ADMISSION" || fail=1
check_agent_chart_images "$AGENT_TEMPLATES" || fail=1

# 2) functional fail-closed checks on install.sh (no real cosign needed).
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
printf '#!/bin/true\n' > "$tmp/bin"; chmod +x "$tmp/bin"

# (a) cosign missing on PATH -> must refuse by DEFAULT before installing.
if PATH="/usr/bin:/bin" bash "$INSTALL" --release-tag v1.2.3 "$tmp/bin" >/dev/null 2>&1; then
  echo "install.sh SUCCEEDED by default with cosign absent (must fail closed)"; fail=1
fi

# (b) cosign present but the signature file absent -> must refuse. Stub a cosign
#     on PATH so the 'command -v cosign' check passes; the missing .sig must stop
#     it before any verify call.
stub="$tmp/path"; mkdir -p "$stub"
printf '#!/bin/sh\nexit 0\n' > "$stub/cosign"; chmod +x "$stub/cosign"
printf '#!/bin/sh\nexit 0\n' > "$stub/id"; chmod +x "$stub/id"  # not used; real id is fine
cat > "$stub/docker" <<'SH'
#!/bin/sh
set -eu
if [ "${1:-}" = "pull" ]; then
  echo "Digest: sha256:0000000000000000000000000000000000000000000000000000000000000000"
  exit 0
fi
if [ "${1:-}" = "image" ] && [ "${2:-}" = "inspect" ]; then
  printf '%s@sha256:0000000000000000000000000000000000000000000000000000000000000000\n' "$3"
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
  # The bundle script checks the saved archive's architecture on disk, so the
  # stand-in writes a real archive: manifest.json naming a config blob.
  out=""
  arch="amd64"
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-o" ]; then
      shift
      out="$1"
    elif [ "$1" = "--platform" ]; then
      shift
      arch="${1#linux/}"
    fi
    shift || true
  done
  [ -n "$out" ] || exit 2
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
if PATH="$stub:/usr/bin:/bin" PROBECTL_COSIGN_SIG="$tmp/missing.sig" \
     bash "$INSTALL" --release-tag v1.2.3 "$tmp/bin" >/dev/null 2>&1; then
  echo "install.sh SUCCEEDED with the signature absent (must fail closed)"; fail=1
fi

# (b2) a certificate from an older release must not authorize a requested
# newer release. This fake verifier checks the identity flag without executing
# the binary or installing anything.
mkdir -p "$tmp/tag-path"
cat > "$tmp/tag-path/cosign" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
identity=''; certificate=''
while (($#)); do
  case "$1" in
    --certificate-identity) identity="$2"; shift 2 ;;
    --certificate) certificate="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n "$identity" && "$(cat "$certificate")" == "$identity" ]]
SH
chmod +x "$tmp/tag-path/cosign"
printf 'signed fixture\n' > "$tmp/tag-bin"
printf 'sig\n' > "$tmp/tag-bin.sig"
printf '%s\n' 'https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v1.2.2' > "$tmp/tag-bin.pem"
tag_log="$tmp/tag.log"
PATH="$tmp/tag-path:/usr/bin:/bin" bash "$INSTALL" "$tmp/tag-bin" > "$tag_log" 2>&1 && fail=1
if ! grep -q 'requires --release-tag' "$tag_log"; then
  echo "install.sh did not refuse a verified install with no independent release tag"; fail=1
fi
PATH="$tmp/tag-path:/usr/bin:/bin" bash "$INSTALL" --release-tag v1.2.3 "$tmp/tag-bin" > "$tag_log" 2>&1 && fail=1
if grep -q 'cosign verification OK' "$tag_log"; then
  echo "install.sh accepted an older release signature for the requested tag"; fail=1
fi
printf '%s\n' 'https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v1.2.3' > "$tmp/tag-bin.pem"
PATH="$tmp/tag-path:/usr/bin:/bin" bash "$INSTALL" --release-tag v1.2.3 "$tmp/tag-bin" > "$tag_log" 2>&1 && fail=1
if ! grep -q 'cosign verification OK' "$tag_log" || ! grep -q 'run as root' "$tag_log"; then
  echo "install.sh refused a matching release signature before root preflight"; fail=1
fi

# (c) --no-verify is break-glass, not a silent bypass.
if PATH="$stub:/usr/bin:/bin" bash "$INSTALL" --no-verify "$tmp/bin" >/dev/null 2>&1; then
  echo "install.sh --no-verify SUCCEEDED without PROBECTL_UNVERIFIED_INSTALL_ACK (must fail closed)"; fail=1
fi

# (d) the acknowledged break-glass path must be explicit and auditable. Running
# as non-root should get past the unverified-install refusal, then stop at the
# root preflight instead of installing anything.
breakglass_log="$tmp/breakglass.log"
if PATH="$stub:/usr/bin:/bin" \
   PROBECTL_UNVERIFIED_INSTALL_ACK=allow-unsigned-cap-bpf-code \
   bash "$INSTALL" --no-verify "$tmp/bin" >"$breakglass_log" 2>&1; then
  echo "install.sh --no-verify with acknowledgment unexpectedly succeeded as non-root"; fail=1
elif ! grep -q 'BREAK-GLASS' "$breakglass_log" || ! grep -q 'run as root' "$breakglass_log"; then
  echo "install.sh --no-verify acknowledgment did not reach the audited root preflight"; fail=1
fi

# (e) the air-gap builder must fail before producing a bundle when the signed
#     chart package is missing its detached signature material.
airgap_dist="$tmp/airgap-dist"
mkdir -p "$airgap_dist"
printf 'chart bytes\n' > "$airgap_dist/probectl-0.0.0.tgz"
airgap_log="$tmp/airgap.log"
airgap_home="$tmp/airgap-home"
mkdir -p "$airgap_home/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets"
printf '{"fixture":"trusted-root"}\n' > "$airgap_home/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"
if PATH="$stub:/usr/bin:/bin" HOME="$airgap_home" VERSION=0.0.0 OUT="$tmp/probectl-airgap-0.0.0" DIST="$airgap_dist" \
     bash "$AIRGAP" >"$airgap_log" 2>&1; then
  echo "airgap bundle SUCCEEDED without chart signature material (must fail closed)"; fail=1
elif ! grep -q 'missing signature .*probectl-0.0.0.tgz.sig' "$airgap_log"; then
  echo "airgap bundle failed for the wrong reason; expected missing chart signature"; fail=1
fi

# The trust root itself is mandatory. Use a second isolated HOME so a cached
# developer root cannot make this negative test pass accidentally.
airgap_no_root_home="$tmp/airgap-no-root-home"
mkdir -p "$airgap_no_root_home"
if PATH="$stub:/usr/bin:/bin" HOME="$airgap_no_root_home" VERSION=0.0.0 OUT="$tmp/probectl-airgap-no-root" DIST="$airgap_dist" \
     bash "$AIRGAP" >"$airgap_log" 2>&1; then
  echo "airgap bundle SUCCEEDED without a TUF-verified Sigstore trust root"; fail=1
elif ! grep -q 'TUF-verified Sigstore trusted root unavailable' "$airgap_log"; then
  echo "airgap bundle failed for the wrong reason; expected missing trust root"; fail=1
fi

# (f) The full success path runs without Docker, Sigstore, a registry, or any
# network. Its strict stubs validate the complete release matrix and manifest.
bash scripts/check_airgap_bundle.sh

if [[ $fail -ne 0 ]]; then
  echo
  echo "cosign-wiring gate FAILED (SUPPLY-001/002): cosign verification is not wired in / not fail-closed."
  exit 1
fi
echo "cosign-wiring gate: OK (install.sh, airgap bundle, Ansible package_url/airgap, image signing, and admission policy are fail-closed)"
