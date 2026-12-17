#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

# Installs the probectl canary package on a stock image at first boot (blind
# test G5): download over HTTPS, refuse anything whose SHA-256 is not the one
# Terraform pinned from the verified release, install, and leave the service
# off; enrollment starts it once the VM holds its tenant identity.
set +x
set +v
set -euo pipefail
umask 077

fail() {
    printf '%s\n' "probectl vantage install: $1" >&2
    exit 1
}

[[ $EUID == 0 ]] || fail "run as root at first boot"
[[ $# == 2 ]] || fail "usage: install <https-url> <sha256>"
url=$1
sum=$2
[[ "$url" == https://* ]] || fail "the package URL must be HTTPS"
[[ "$sum" =~ ^[0-9a-f]{64}$ ]] || fail "the package SHA-256 must be 64 lowercase hex characters"
case "$url" in
    *.deb) kind=deb ;;
    *.rpm) kind=rpm ;;
    *) fail "the package must be a .deb or .rpm" ;;
esac

# A rerun after the package is installed does nothing.
[[ -x /usr/bin/probectl-agent ]] && exit 0

scratch=$(mktemp -d /run/probectl-vantage-package.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
package="$scratch/probectl-agent.$kind"
ok=0
for attempt in {1..5}; do
    if curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
        --max-filesize 268435456 --connect-timeout 10 --max-time 300 -o "$package" -- "$url"; then
        ok=1
        break
    fi
    [[ $attempt == 5 ]] || sleep 5
done
[[ $ok == 1 ]] || fail "could not download the package"
printf '%s  %s\n' "$sum" "$package" | sha256sum --check --status - || fail "the package does not match its pinned SHA-256"
if [[ $kind == deb ]]; then
    dpkg -i -- "$package"
else
    rpm -i -- "$package"
fi
[[ -x /usr/bin/probectl-agent ]] || fail "the package did not install /usr/bin/probectl-agent"
systemctl disable --now probectl-agent.service >/dev/null 2>&1 || true
