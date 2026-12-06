#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
set -euo pipefail

lock=${1:?usage: python_audit_report.sh LOCK REPORT}
report=${2:?usage: python_audit_report.sh LOCK REPORT}
rm -f "$report"
# pip-audit exits nonzero for advisories. Always preserve its JSON, then let
# the strict gate verify every pinned package and reject advisory records.
if pip-audit --no-deps --disable-pip -r "$lock" -f json -o "$report"; then
  :
else
  echo "pip-audit returned a nonzero verdict; checking its receipt" >&2
fi
python3 scripts/check_python_audit.py --lock "$lock" --audit "$report"
