#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

# release_images.sh — the images a release publishes, one per line, read from
# release.yml's images matrix: the plain component list plus every include
# entry. A new image is therefore covered the day it is added to the matrix.
set -euo pipefail
cd "$(dirname "$0")/.."

images="$(sed -n '/^  images:/,/^  [a-z][a-z0-9-]*:$/p' .github/workflows/release.yml |
  awk '/^ *component:$/ {list=1; next}
       list && /^ *- [a-z]/ {sub(/^ *- /, ""); print; next}
       list && !/^ *- / {list=0}
       /^ *- component: / {sub(/^ *- component: /, ""); print}' |
  sort -u)"
[ -n "$images" ] || { echo "::error::could not read the images matrix from release.yml" >&2; exit 1; }
printf '%s\n' "$images"
