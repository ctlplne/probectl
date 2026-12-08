#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# airgap-bundle.sh (OPS-003) — assemble a single, self-contained tarball an
# operator can carry into an air-gapped network and install offline: all
# digest-pinned, cosign-verified images (docker save), the packaged Helm chart,
# signed release binaries/packages + their signatures, and the offline install
# docs.
# Makes the docs/architecture.md "air-gapped bundle" claim true.
#
# The same run also writes the DEPLOYMENT bundle (probectl-deploy-<version>):
# the same tree without the image archives and without the binaries a customer
# does not run by hand. It is the one download `probectl install` needs. Both
# trees carry bundle.json, a digest ledger of every file, which the release
# workflow signs (PROBECTL_BUNDLE_SIGN=1) and the installer verifies before it
# uses anything.
#
#   VERSION=0.6.0 DIST=dist ./scripts/airgap-bundle.sh
#   PROBECTL_BUNDLE_KINDS=deploy ...   # deployment bundle only: no image pulls
set -euo pipefail

VERSION="${VERSION:?set VERSION (e.g. 0.6.0)}"
VERSION_NO_V="${VERSION#v}"
TAG="${TAG:-v${VERSION#v}}"
IMAGE_PREFIX="${IMAGE_PREFIX:-ghcr.io/ctlplne}"
OUT="${OUT:-probectl-airgap-${VERSION}}"
DEPLOY_OUT="${DEPLOY_OUT:-probectl-deploy-${VERSION_NO_V}}"
BUNDLE_KINDS="${PROBECTL_BUNDLE_KINDS:-airgap deploy}"
BUNDLE_SIGN="${PROBECTL_BUNDLE_SIGN:-0}"
case " ${BUNDLE_KINDS} " in *" airgap "*) WANT_AIRGAP=1 ;; *) WANT_AIRGAP=0 ;; esac
case " ${BUNDLE_KINDS} " in *" deploy "*) WANT_DEPLOY=1 ;; *) WANT_DEPLOY=0 ;; esac
[ "$WANT_AIRGAP" = 1 ] || [ "$WANT_DEPLOY" = 1 ] || { echo "airgap: PROBECTL_BUNDLE_KINDS must name airgap, deploy or both" >&2; exit 1; }
DIST="${DIST:-dist}"
COMPONENTS="probectl-control probectl-agent probectl-ebpf-agent probectl-endpoint probectl-flow-agent probectl-device-agent probectl-cloud-metrics probectl-bgp-analyzer probectl-browser-agent probectl-bmp-listener terraform-provider-probectl probectl"
BINARY_COMPONENTS="probectl-control probectl-agent probectl-ebpf-agent probectl-endpoint probectl-flow-agent probectl-device-agent probectl-cloud-metrics terraform-provider-probectl probectl probectl-bmp-listener probectl-license"
# Both lists track the release: check_airgap_bundle.sh compares COMPONENTS with
# release.yml's images matrix (less partner-only images) and BINARY_COMPONENTS
# with build-release-binaries.sh, so a new component cannot be left out again.
CHARTS="probectl probectl-agent"
RELEASE_ARCHES="amd64 arm64"
# The architecture of the image archives in an air-gap bundle (binaries and
# packages always cover every release architecture).
IMAGE_ARCH="${PROBECTL_AIRGAP_IMAGE_ARCH:-amd64}"
case " $RELEASE_ARCHES " in
  *" $IMAGE_ARCH "*) ;;
  *) echo "airgap: PROBECTL_AIRGAP_IMAGE_ARCH must be one of: $RELEASE_ARCHES" >&2; exit 1 ;;
esac
EXPECTED_PACKAGE_COUNT=20 # 5 packaged agents × 2 architectures × deb+rpm.
VERIFY_COSIGN="${PROBECTL_AIRGAP_VERIFY_COSIGN:-1}"
UNVERIFIED_ACK_VALUE="allow-unverified-airgap-artifacts"
COSIGN_ISSUER="${PROBECTL_COSIGN_ISSUER:-https://token.actions.githubusercontent.com}"
# A certificate from another release of the same workflow must not authorize
# bytes named for this tag. Exact identity wins when release.yml passes it.
COSIGN_IDENTITY="${PROBECTL_COSIGN_IDENTITY:-https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}}"
COSIGN_IDENTITY_FLAGS=(--certificate-identity "${COSIGN_IDENTITY}")
if [ -z "${PROBECTL_COSIGN_IDENTITY:-}" ] && [ -n "${PROBECTL_COSIGN_IDENTITY_REGEXP:-}" ]; then
  COSIGN_IDENTITY_FLAGS=(--certificate-identity-regexp "${PROBECTL_COSIGN_IDENTITY_REGEXP}")
fi

case "${VERIFY_COSIGN}" in
  1|true|TRUE|yes|YES) VERIFY_COSIGN=1 ;;
  0|false|FALSE|no|NO) VERIFY_COSIGN=0 ;;
  *) echo "airgap: PROBECTL_AIRGAP_VERIFY_COSIGN must be true/false" >&2; exit 1 ;;
esac

if [ "${VERIFY_COSIGN}" = "1" ]; then
  command -v cosign >/dev/null 2>&1 || {
    echo "airgap: cosign is required to build a verified bundle; refusing unsigned air-gap artifacts" >&2
    exit 1
  }
else
  if [ "${PROBECTL_AIRGAP_UNVERIFIED_ACK:-}" != "${UNVERIFIED_ACK_VALUE}" ]; then
    echo "airgap: refusing to build an unverified bundle." >&2
    echo "airgap: set PROBECTL_AIRGAP_VERIFY_COSIGN=1 (default), or for break-glass set:" >&2
    echo "airgap:   PROBECTL_AIRGAP_UNVERIFIED_ACK=${UNVERIFIED_ACK_VALUE}" >&2
    exit 1
  fi
  echo "airgap: BREAK-GLASS - building WITHOUT cosign verification; record out-of-band evidence." >&2
fi

verify_blob() {
  file="$1"
  [ -f "$file" ] || { echo "airgap: missing artifact $file" >&2; exit 1; }
  [ "${VERIFY_COSIGN}" = "1" ] || return 0
  [ -f "${file}.sig" ] || { echo "airgap: missing signature ${file}.sig" >&2; exit 1; }
  [ -f "${file}.pem" ] || { echo "airgap: missing certificate ${file}.pem" >&2; exit 1; }
  cosign verify-blob \
    --certificate "${file}.pem" \
    --signature "${file}.sig" \
    --certificate-oidc-issuer "${COSIGN_ISSUER}" \
    "${COSIGN_IDENTITY_FLAGS[@]}" \
    "$file" >/dev/null
}

copy_signed() {
  src="$1"
  dest_dir="$2"
  verify_blob "$src"
  cp "$src" "$dest_dir/"
  [ -f "${src}.sig" ] && cp "${src}.sig" "$dest_dir/"
  [ -f "${src}.pem" ] && cp "${src}.pem" "$dest_dir/"
  if [ "${VERIFY_COSIGN}" = "1" ]; then
    # v0.7.0 publishes detached sig/pem but no offline Rekor proof. Synthesize
    # the standard Sigstore bundle on the CONNECTED side, where Rekor is
    # reachable. The far side verifies its inclusion proof without egress.
    bundle="${dest_dir}/$(basename "$src").sigstore.json"
    cosign bundle create --artifact "$src" --signature "${src}.sig" \
      --certificate "${src}.pem" --out "$bundle" >/dev/null
    cosign verify-blob --offline --new-bundle-format \
      --trusted-root "$OUT/trusted-root.json" --bundle "$bundle" \
      --certificate-oidc-issuer "${COSIGN_ISSUER}" \
      "${COSIGN_IDENTITY_FLAGS[@]}" \
      "$src" >/dev/null
  fi
}

verify_image() {
  # Its own variable: the caller's loop keeps the release tag in `ref`, and
  # overwriting it with the digest handed the save step a digest where it
  # needs the tag (the v0.7.5 air-gap job failed on exactly that).
  local verify_ref="$1"
  [ "${VERIFY_COSIGN}" = "1" ] || return 0
  cosign verify \
    --certificate-oidc-issuer "${COSIGN_ISSUER}" \
    "${COSIGN_IDENTITY_FLAGS[@]}" \
    "$verify_ref" >/dev/null
}

# image_archive_arch prints the architecture recorded in a saved image archive:
# the config blob its manifest.json names. It reads the bytes on disk, so it
# does not depend on what the local daemon believes it saved.
image_archive_arch() {
  local archive="$1" config
  config="$(tar -xOf "$archive" manifest.json | tr -d '\n' | sed -n 's/.*"Config":"\([^"]*\)".*/\1/p')"
  [ -n "$config" ] || return 1
  tar -xOf "$archive" "$config" | tr -d '\n' | sed -n 's/.*"architecture":"\([^"]*\)".*/\1/p'
}

# save_platform_image writes images/<component>_linux_<arch>.tar holding that
# one platform of the verified image. It pulls the release tag for that
# platform and refuses unless that pull resolved the verified digest, then
# saves it. Pulling by tag works on both Docker image stores: the classic
# store (GitHub's runners) refuses a per-platform pull by digest once the tag
# is present ("cannot overwrite digest") and refuses to re-tag a digest
# reference. It fails closed when the archive on disk is not the architecture
# its name claims.
save_platform_image() {
  local component="$1" verified="$2" tagged="$3" arch="$4" archive pulled got
  case "$tagged" in
    *@*) echo "airgap: save_platform_image needs the release tag, got the digest reference ${tagged}" >&2; exit 1 ;;
  esac
  archive="$OUT/images/${component}_linux_${arch}.tar"
  # The pull reports the digest the tag resolved to. That line, not the local
  # store's RepoDigests, is the check: the classic store attaches an index
  # digest to only one local platform image.
  pulled="$(docker pull --platform "linux/${arch}" "$tagged" | sed -n 's/^Digest: //p' | tail -1)"
  if [ "${verified##*@}" != "$pulled" ]; then
    echo "airgap: ${tagged} for linux/${arch} resolved to '${pulled:-nothing}', not the verified ${verified##*@}" >&2
    exit 1
  fi
  docker save --platform "linux/${arch}" "$tagged" -o "$archive" 2>/dev/null ||
    docker save "$tagged" -o "$archive"
  got="$(image_archive_arch "$archive" || true)"
  if [ "$got" != "$arch" ]; then
    echo "airgap: ${archive} holds architecture '${got:-unknown}', expected ${arch}" >&2
    exit 1
  fi
}

rm -rf "$OUT" && mkdir -p "$OUT/images" "$OUT/charts" "$OUT/bin" "$OUT/packages" "$OUT/evidence"
echo "airgap: bundling probectl ${VERSION} -> ${OUT}/" >&2

# 1. Images - pull the release tag, resolve its immutable digest, verify that
#    digest with cosign, then save the verified digest bytes. The far side gets
#    the exact digest ledger in IMAGE-VERIFICATION.txt; a retagged mirror cannot
#    silently alter what was bundled.
: > "$OUT/IMAGE-VERIFICATION.txt"
for c in $COMPONENTS; do
  ref="${IMAGE_PREFIX}/${c}:${VERSION}"
  echo "  image: $ref" >&2
  if [ "$WANT_AIRGAP" = 1 ]; then
    docker pull "$ref" >/dev/null
    digest_ref="$(docker image inspect "$ref" --format '{{ index .RepoDigests 0 }}' 2>/dev/null || true)"
  else
    # Deployment bundle only: it pins digests and carries no image bytes, so
    # resolve the registry's immutable index digest without pulling layers.
    digest_ref="${IMAGE_PREFIX}/${c}@$(docker buildx imagetools inspect "$ref" 2>/dev/null | awk '/^Digest:/ {print $2; exit}')"
  fi
  case "$digest_ref" in
    *@sha256:*) ;;
    *) echo "airgap: ${ref} did not resolve to an immutable digest" >&2; exit 1 ;;
  esac
  verify_image "$digest_ref"
  printf '%s %s\n' "$c" "$digest_ref" >> "$OUT/IMAGE-VERIFICATION.txt"
  [ "$WANT_AIRGAP" = 1 ] || continue
  # An air-gap bundle carries the images of ONE architecture, named in each
  # archive: the far side cannot pull what is missing, and a plain
  # `docker save` keeps whatever platform the builder happens to hold. Both
  # architectures in one bundle would pass the 2 GiB release-asset limit, so
  # the release builds this bundle once per architecture.
  save_platform_image "$c" "$digest_ref" "$ref" "$IMAGE_ARCH"
done

# 2. Release artifacts. The release jobs produce these into $DIST, each with
#    <artifact>.sig + <artifact>.pem. Missing signatures fail closed before the
#    bundle is written.
if [ ! -d "$DIST" ]; then
  echo "airgap: dist/ is required and must contain signed release artifacts" >&2
  exit 1
fi
if [ "${VERIFY_COSIGN}" = "1" ]; then
  # Cosign v2.5.3 (release.yml's pinned installer) stores the TUF-verified
  # Sigstore public trust root here. It does not support the later
  # `trusted-root create --with-default-services` shortcut.
  cosign initialize >/dev/null
  trusted_root="${HOME}/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"
  [ -s "$trusted_root" ] || { echo "airgap: TUF-verified Sigstore trusted root unavailable" >&2; exit 1; }
  cp "$trusted_root" "$OUT/trusted-root.json"
fi

# 3. Helm chart. The chart package is signed by release.yml, self-verified after
#    signing, and pushed as a cosign-signed OCI artifact. The air-gap bundle
#    carries the same signed package bytes; it never re-packages an unsigned chart
#    locally because that would bypass the release identity proof.
for chart in $CHARTS; do
  chart_pkg="${DIST}/${chart}-${VERSION_NO_V}.tgz"
  copy_signed "$chart_pkg" "$OUT/charts"
  chart_digest="${DIST}/${chart}-${VERSION_NO_V}.chart-digest.txt"
  [ -f "$chart_digest" ] && cp "$chart_digest" "$OUT/charts/"
done

# 4. Binaries and packages. Check the complete release matrix, not merely "at
# least one": a partial air-gap kit is worse than a loud release failure because
# the missing architecture is discovered only after crossing the air gap.
for arch in $RELEASE_ARCHES; do
  for component in $BINARY_COMPONENTS; do
    binary="${DIST}/${component}_${TAG}_linux_${arch}"
    copy_signed "$binary" "$OUT/bin"
  done
done

copied_package_count=0
for f in "${DIST}"/*.deb "${DIST}"/*.rpm; do
  [ -e "$f" ] || continue
  case "$f" in *.sig|*.pem) continue;; esac
  copy_signed "$f" "$OUT/packages"
  copied_package_count=$((copied_package_count + 1))
done
[ "$copied_package_count" -eq "$EXPECTED_PACKAGE_COUNT" ] || {
  echo "airgap: expected ${EXPECTED_PACKAGE_COUNT} signed deb/rpm packages, found ${copied_package_count}" >&2
  exit 1
}

# The signed checksums are required, and every bundled binary must be listed in
# them: an artifact the far side cannot check against the signed ledger fails
# here, before the gap, not after it.
copy_signed "${DIST}/checksums.txt" "$OUT"
(cd "$DIST" && sha256sum --ignore-missing -c checksums.txt >/dev/null)
for arch in $RELEASE_ARCHES; do
  for component in $BINARY_COMPONENTS; do
    grep -q "  ${component}_${TAG}_linux_${arch}\$" "${DIST}/checksums.txt" || {
      echo "airgap: signed checksums.txt does not list ${component}_${TAG}_linux_${arch}" >&2
      exit 1
    }
  done
done

# 5. Human-readable third-party license inventory. This travels with the
#    air-gap bundle beside the signed artifacts so an offline operator can
#    inspect attribution without reaching back to GitHub or npm/PyPI.
./scripts/gen_third_party.sh >/dev/null
cp NOTICE "$OUT/evidence/NOTICE"
cp docs/third-party-licenses.md "$OUT/evidence/third-party-licenses.md"

# 6. Signatures + the offline procedure.
cp -r deploy/packaging "$OUT/packaging" 2>/dev/null || true
cp -r deploy/ansible "$OUT/packaging/ansible"
# INSTALL.md must be usable after the archive crosses an air gap. The source
# page links to repository files that do not travel in this bundle; preserve
# their readable labels but remove the dead Markdown destinations.
python3 - docs/ops/air-gap.md "$OUT/INSTALL.md" <<'PY'
import re
import sys
from pathlib import Path

source = Path(sys.argv[1]).read_text()
standalone = re.sub(r'(?<!!)\[([^]]+)\]\(([^)]+)\)', lambda match: match.group(1), source)
if '](' in standalone:
    raise SystemExit('airgap: INSTALL.md still contains a repository link')
Path(sys.argv[2]).write_text(
    '<!-- Standalone offline copy: repository link labels are plain text. -->\n\n' + standalone
)
PY

# 7. Manifest with digests so the far side can verify nothing was swapped.
{
  echo "probectl air-gap bundle ${VERSION}"
  echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "images:"
  sed 's/^/  /' "$OUT/IMAGE-VERIFICATION.txt"
  echo "image archives:"
  (cd "$OUT/images" && sha256sum *.tar 2>/dev/null || true) | sed 's/^/  /'
  echo "charts:"
  (cd "$OUT/charts" && sha256sum * 2>/dev/null || true) | sed 's/^/  /'
  echo "binaries:"
  (cd "$OUT/bin" && sha256sum * 2>/dev/null || true) | sed 's/^/  /'
  echo "packages:"
  (cd "$OUT/packages" && sha256sum * 2>/dev/null || true) | sed 's/^/  /'
  echo "evidence:"
  (cd "$OUT/evidence" && sha256sum NOTICE third-party-licenses.md 2>/dev/null || true) | sed 's/^/  /'
  if [ -f "$OUT/trusted-root.json" ]; then
    echo "sigstore trust root:"
    (cd "$OUT" && sha256sum trusted-root.json) | sed 's/^/  /'
  fi
} > "$OUT/MANIFEST.txt"

# 8. The installer's own inputs: the Terraform modules for cloud vantage
#    points, the RMM site script (commercial, MSP tier), and the launcher that
#    runs the bundled CLI for this controller's architecture.
mkdir -p "$OUT/terraform"
cp -r deploy/terraform/modules "$OUT/terraform/modules"
find "$OUT/terraform" -type d -name tests -prune -exec rm -rf {} +
if [ -f ee/rmm/install-linux.sh ]; then
  mkdir -p "$OUT/rmm"
  cp ee/rmm/install-linux.sh "$OUT/rmm/install-linux.sh"
fi
cp deploy/packaging/bundle/probectl "$OUT/probectl"
chmod 0755 "$OUT/probectl"
for arch in $RELEASE_ARCHES; do
  chmod 0755 "$OUT/bin/probectl_${TAG}_linux_${arch}"
done

# 9. Seal and (in the release workflow) sign the digest ledger, then prove the
#    result with the installer's own verification before anything is archived.
#    The sealing CLI is the release's own verified linux binary unless a caller
#    names another build of the same source (the fixture gate does).
if [ -n "${PROBECTL_BUNDLE_CLI:-}" ]; then
  bundle_cli="${PROBECTL_BUNDLE_CLI}"
else
  case "$(uname -m)" in
    x86_64|amd64) bundle_cli="$OUT/bin/probectl_${TAG}_linux_amd64" ;;
    aarch64|arm64) bundle_cli="$OUT/bin/probectl_${TAG}_linux_arm64" ;;
    *) echo "airgap: no bundled CLI for $(uname -m); set PROBECTL_BUNDLE_CLI" >&2; exit 1 ;;
  esac
fi

seal_bundle() { # <dir> <kind>
  dir="$1"
  kind="$2"
  $bundle_cli install bundle seal --dir "$dir" --version "$VERSION_NO_V" --kind "$kind"
  if [ "$BUNDLE_SIGN" = "1" ]; then
    [ "${VERIFY_COSIGN}" = "1" ] || { echo "airgap: refusing to sign a bundle built without verification" >&2; exit 1; }
    # Sign keyless, then fold signature, certificate and transparency proof
    # into one standard Sigstore bundle the far side verifies without egress.
    cosign sign-blob --yes \
      --output-signature "$dir/bundle.json.sig" \
      --output-certificate "$dir/bundle.json.pem" \
      "$dir/bundle.json" >/dev/null
    cosign bundle create --artifact "$dir/bundle.json" --signature "$dir/bundle.json.sig" \
      --certificate "$dir/bundle.json.pem" --out "$dir/bundle.json.sigstore.json" >/dev/null
    rm -f "$dir/bundle.json.sig" "$dir/bundle.json.pem"
    $bundle_cli install bundle verify --bundle "$dir" >&2
  else
    echo "airgap: ${dir}/bundle.json is UNSIGNED (PROBECTL_BUNDLE_SIGN!=1); probectl install will refuse it" >&2
  fi
}

if [ "$WANT_DEPLOY" = 1 ]; then
  rm -rf "$DEPLOY_OUT" && mkdir -p "$DEPLOY_OUT/bin"
  for entry in "$OUT"/*; do
    case "$(basename "$entry")" in
      images|bin|MANIFEST.txt|bundle.json*) ;;
      *) cp -r "$entry" "$DEPLOY_OUT/" ;;
    esac
  done
  # Only the installer CLI travels in the deployment bundle. Sensors install
  # from the signed packages; the control plane installs from the signed chart
  # and the digest-pinned images recorded in IMAGE-VERIFICATION.txt.
  cp "$OUT"/bin/probectl_"${TAG}"_linux_* "$DEPLOY_OUT/bin/"
  seal_bundle "$DEPLOY_OUT" deploy
  tar -czf "${DEPLOY_OUT}.tar.gz" -C "$(dirname "$DEPLOY_OUT")" "$(basename "$DEPLOY_OUT")"
  echo "airgap: wrote ${DEPLOY_OUT}.tar.gz" >&2
fi

if [ "$WANT_AIRGAP" = 1 ]; then
  seal_bundle "$OUT" airgap
  tar -czf "${OUT}.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")"
  echo "airgap: wrote ${OUT}.tar.gz" >&2
fi
