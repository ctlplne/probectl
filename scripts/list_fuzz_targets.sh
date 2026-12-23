#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Discover Go fuzz targets under core and commercial packages. This is
# intentionally dependency-free so CI can use it before any project tooling is
# installed.
set -euo pipefail

mode="${1:-table}"

discover() {
  local roots=(internal)
  if [ -d ee ]; then
    roots+=(ee)
  fi
  # One pass over the tree: a process for each test file took most of a minute on a busy machine.
  grep -rEo --include='*_test.go' '^[[:space:]]*func Fuzz[A-Za-z0-9_]+[[:space:]]*\(' "${roots[@]}" |
    sed -nE $'s#^(.*)/[^/:]+:[[:space:]]*func (Fuzz[A-Za-z0-9_]+).*#./\\1\t\\2#p' | sort -u -k1,1 -k2,2
}

# The nightly count budget for a target ("<N>x"), or empty when the target is
# not calibrated in docs/fuzz/nightly_budget.tsv (the workflow then falls back
# to its duration budget).
budget_for() {
  local budgets
  budgets="$(dirname "$0")/../docs/fuzz/nightly_budget.tsv"
  [ -f "$budgets" ] || return 0
  awk -F'\t' -v n="$1" '!/^#/ && $1 == n { print $3 "x"; exit }' "$budgets"
}

emit_matrix() {
  local first=1
  printf '['
  while IFS=$'\t' read -r pkg name; do
    if [ "$first" -eq 0 ]; then
      printf ','
    fi
    first=0
    printf '{"pkg":"%s","name":"%s","fuzztime":"%s"}' "$pkg" "$name" "$(budget_for "$name")"
  done
  printf ']\n'
}

case "$mode" in
  table)
    discover
    ;;
  --count)
    discover | wc -l | tr -d '[:space:]'
    printf '\n'
    ;;
  --json)
    discover | emit_matrix
    ;;
  --github-output)
    printf 'matrix='
    discover | emit_matrix
    ;;
  *)
    echo "usage: $0 [table|--count|--json|--github-output]" >&2
    exit 2
    ;;
esac
