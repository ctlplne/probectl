#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

# release_publish.sh — the last step of a release: make the draft public, then
# move the `latest` image tag to it. release.yml runs it once every image,
# chart, package and bundle is ready, so a release that fails earlier leaves
# nothing public that points at it. Running it again is safe.
#
#   PRERELEASE=false scripts/release_publish.sh <registry/owner> <tag>
#
# The page goes first: if a `latest` tag then fails to move, it still names the
# previous complete release. A pre-release never takes `latest`.
set -euo pipefail
cd "$(dirname "$0")/.."

prefix="${1:-}"
tag="${2:-}"
if [ -z "$prefix" ] || [ -z "$tag" ]; then
  echo "usage: PRERELEASE=true|false release_publish.sh <registry/owner> <tag>" >&2
  exit 2
fi
case "${PRERELEASE:-}" in
  true | false) ;;
  *) echo "::error::PRERELEASE must be true or false, got '${PRERELEASE:-}'" >&2; exit 2 ;;
esac
repo="${GITHUB_REPOSITORY:-ctlplne/probectl}"

if [ "$PRERELEASE" = true ]; then
  gh release edit "$tag" --repo "$repo" --draft=false
  echo "published pre-release ${tag}; latest is unchanged"
  exit 0
fi
gh release edit "$tag" --repo "$repo" --draft=false --latest
images="$(bash scripts/release_images.sh)"
for image in $images; do
  crane tag "${prefix}/${image}:${tag#v}" latest
done
echo "published ${tag}; latest now names it on $(wc -w <<<"$images" | tr -d ' ') images"
