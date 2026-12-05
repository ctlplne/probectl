#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# packaging-smoke.sh (OPS-002) — build a deb + an rpm from a stand-in binary for
# EVERY agent release.yml packages, exactly as release.yml does, and assert both
# artifacts appear with the NUMERIC package version. nfpm previously only ran at
# tag time, so a broken nfpm.yaml (the ${VAR}-in-src expansion bug + the v-prefix
# mismatch) shipped undetected.
#
# DPR-259: it then only ran for ONE agent — `agent`, chosen because it "has a
# complete unit+config+scripts set" — so it could not see that
# deploy/packaging/config/ebpf-agent.yaml did not exist. v0.6.5 failed at
# `deb/rpm packages (ebpf-agent)` with `matching
# "./deploy/packaging/config/ebpf-agent.yaml": file does not exist`, which also
# means the shipped unit would have started a binary pointing at a missing
# --config. The agent list is now DERIVED from release.yml's matrix, so adding an
# agent there extends this gate instead of quietly widening the blind spot.
set -euo pipefail

command -v nfpm >/dev/null || { echo "::error::nfpm not installed"; exit 1; }
command -v envsubst >/dev/null || { echo "::error::envsubst (gettext-base) not installed"; exit 1; }

# The agents to cover. Default: every agent in release.yml's packages matrix,
# read from the workflow so the two cannot drift. AGENT= still overrides for a
# single-agent run.
release_matrix_agents() {
  sed -n '/^  packages:/,/^  [a-z]/p' .github/workflows/release.yml |
    sed -n 's/^ *agent: \[\(.*\)\] *$/\1/p' |
    tr -d ' ' | tr ',' '\n' | grep .
}
if [ -n "${AGENT:-}" ]; then
  AGENTS="$AGENT"
else
  AGENTS="$(release_matrix_agents)"
  [ -n "$AGENTS" ] || { echo "::error::OPS-002: could not read the packages matrix from release.yml"; exit 1; }
fi
ARCH="${ARCH:-amd64}"
FILE_TAG="${FILE_TAG:-v9.9.9}"            # v-prefixed (as release names binaries); clean numeric so deb/rpm don't normalize it
PKG_VERSION="${FILE_TAG#v}"               # numeric, valid deb/rpm version
export ARCH FILE_TAG PKG_VERSION

built=""
for AGENT in $AGENTS; do
  export AGENT
  work="$(mktemp -d)"
  mkdir -p "$work/dist"
  # Stand-in for the real release binary, named precisely as release.yml writes it.
  printf '#!/bin/true\n' > "$work/dist/probectl-${AGENT}_${FILE_TAG}_linux_${ARCH}"

  # SUP-05: render the maintainer scripts per agent (postinstall/preremove bake
  # in ${AGENT} so each package only ever touches its own unit) and point nfpm
  # at them via ${PROBECTL_SCRIPTS}. Shipping the raw templates would embed a
  # literal ${AGENT} in the deb/rpm scriptlets.
  PROBECTL_SCRIPTS="$work/scripts"
  mkdir -p "$PROBECTL_SCRIPTS"
  for s in preinstall postinstall preremove; do
    envsubst '${AGENT}' < "deploy/packaging/scripts/$s.sh" > "$PROBECTL_SCRIPTS/$s.sh"
  done
  export PROBECTL_SCRIPTS

  rendered="$work/nfpm.rendered.yaml"
  envsubst '${AGENT} ${ARCH} ${FILE_TAG} ${PKG_VERSION} ${PROBECTL_SCRIPTS}' \
    < deploy/packaging/nfpm.yaml > "$rendered"

  # nfpm resolves contents.src relative to CWD. Render through a second file
  # instead of in-place editing: BSD sed (macOS) requires a backup suffix while
  # GNU sed (CI/Linux) does not, so that form made this gate platform-specific.
  absolute_rendered="$work/nfpm.absolute.yaml"
  sed "s#\./dist/#${work}/dist/#g" "$rendered" > "$absolute_rendered"
  mv "$absolute_rendered" "$rendered"

  for pkg in deb rpm; do
    nfpm package -f "$rendered" -p "$pkg" -t "$work/dist"
  done

  deb="$(ls "$work"/dist/probectl-"${AGENT}"_"${PKG_VERSION}"_*.deb 2>/dev/null || true)"
  rpm="$(ls "$work"/dist/probectl-"${AGENT}"-"${PKG_VERSION}"-*.rpm 2>/dev/null || true)"
  [ -n "$deb" ] || { echo "::error::OPS-002: ${AGENT}: no .deb with numeric version ${PKG_VERSION} produced"; rm -rf "$work"; exit 1; }
  [ -n "$rpm" ] || { echo "::error::OPS-002: ${AGENT}: no .rpm with numeric version ${PKG_VERSION} produced"; rm -rf "$work"; exit 1; }

  # RTO-22: install the deb and prove the conffile is readable by the User= the
  # unit runs as — a root:root 0640 config makes every packaged agent die with
  # "read config: permission denied". (Debian host only; the postinstall's
  # systemctl calls are already guarded for a non-systemd environment.)
  if command -v dpkg >/dev/null 2>&1; then
    SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
    $SUDO dpkg -i "$deb" >/dev/null 2>&1 || true
    if ! $SUDO runuser -u "probectl-${AGENT}" -- test -r "/etc/probectl/${AGENT}.yaml" 2>/dev/null \
         && ! $SUDO su -s /bin/sh "probectl-${AGENT}" -c "test -r /etc/probectl/${AGENT}.yaml" 2>/dev/null; then
      echo "::error::RTO-22: /etc/probectl/${AGENT}.yaml is not readable by its own probectl-${AGENT} account — the packaged agent would fail with 'read config: permission denied'"
      $SUDO dpkg -r "probectl-${AGENT}" >/dev/null 2>&1 || true
      rm -rf "$work"; exit 1
    fi
    $SUDO dpkg -r "probectl-${AGENT}" >/dev/null 2>&1 || true
  fi

  built="${built}${built:+ }${AGENT}"
  rm -rf "$work"
done
echo "packaging smoke OK for $(printf '%s\n' $AGENTS | wc -l | tr -d ' ') agent(s): ${built}"
