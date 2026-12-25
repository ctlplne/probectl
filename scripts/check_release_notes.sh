#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Regression fixture for exhaustive release-note accounting, and for the page that a
# release shows. It builds a tiny local git history so no network or
# repository-history assumption is involved.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
generator="${repo_root}/scripts/release_notes.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git -C "$tmp" init -q
git -C "$tmp" config user.name "probectl release fixture"
git -C "$tmp" config user.email "release-fixture@probectl.invalid"

commit_subject() {
  local subject="$1"
  git -C "$tmp" commit --allow-empty -q -m "$subject"
}

commit_subject "chore: fixture baseline"
git -C "$tmp" tag v1.0.0
commit_subject "feat(core): add fixture feature"
commit_subject "Delete docs/audit/ebpf-capture-redaction.md"
commit_subject "fix: preserve fixture output"

output="$tmp/notes.md"
(
  cd "$tmp"
  bash "$generator" v1.0.0 HEAD > "$output"
)

expected="$(git -C "$tmp" rev-list --no-merges --count v1.0.0..HEAD)"
actual="$(grep -c '^- ' "$output")"
[ "$actual" -eq "$expected" ] || {
  echo "release notes gate: output accounts for ${actual}/${expected} commits" >&2
  cat "$output" >&2
  exit 1
}

for subject in \
  "feat(core): add fixture feature" \
  "Delete docs/audit/ebpf-capture-redaction.md" \
  "fix: preserve fixture output"; do
  count="$(grep -Fxc -- "- ${subject}" "$output" || true)"
  [ "$count" -eq 1 ] || {
    printf 'release notes gate: %q appears %s times; want exactly 1\n' "$subject" "$count" >&2
    exit 1
  }
done

awk '
  /^### / { section = $0 }
  /feat\(core\): add fixture feature/ && section == "### Features" { feature = 1 }
  /Delete docs\/audit\/ebpf-capture-redaction.md/ && section == "### Other changes" { other = 1 }
  END { exit !(feature && other) }
' "$output" || {
  echo "release notes gate: conventional/unconventional section assignment is wrong" >&2
  cat "$output" >&2
  exit 1
}

# page NAME=VALUE...: the page of v1.1.0 on that history, with the gates' numbers changed as named.
page() {
  (cd "$tmp" && env GITHUB_REPOSITORY=ctlplne/probectl GAPS=0 PRERELEASE=false RCA_ANSWER_ACCURACY=94.12 RCA_CITATION_PRECISION=95.10 \
    RCA_SCENARIOS=37 RCA_POSITIVE=34 RCA_ABSTENTIONS=3 RCA_RESOLVED=104 "$@" bash "${repo_root}/scripts/release_page.sh" v1.1.0 v1.0.0)
}
says() { # says WHAT TEXT: the page on standard input has that line. It reads all of it: -q would end its writer.
  grep -Fx -- "$2" > /dev/null || { printf 'release page gate: %s: no line %q\n' "$1" "$2" >&2; exit 1; }
}
page > "$tmp/page.md"
[ "$(head -1 "$tmp/page.md")" = "### Which file do I need?" ] || { echo "release page gate: the page must begin with the file to take" >&2; exit 1; }
says "the trial" "curl -fsSL https://github.com/ctlplne/probectl/releases/download/v1.1.0/probectl-trial.tar.gz | tar xz" < "$tmp/page.md"
awk '/^<details>/ {exit} {print}' "$tmp/page.md" > "$tmp/open.md"
says "what a user meets" "- **core**: add fixture feature" < "$tmp/open.md"
if grep -q "Delete docs/audit" "$tmp/open.md"; then echo "release page gate: only what a user meets stands open" >&2; exit 1; fi
awk '/^<details>/ {on = 1} on' "$tmp/page.md" | says "the rest" "- Delete docs/audit/ebpf-capture-redaction.md"
says "the proof" "> probectl's capability ledger is **100% complete** at this tag: every shipped" < "$tmp/page.md"
page GAPS=2 | says "gaps" "> probectl's capability ledger records **2 acknowledged evidence gap(s)** at this tag."
page PRERELEASE=true | says "a pre-release" "> recommended build and does not move \`latest\`."
if page RCA_RESOLVED= > /dev/null 2>&1; then echo "release page gate: a page without the numbers of its gates was written" >&2; exit 1; fi
# Every file that the page names must be one that the workflow attaches.
for file in $(grep -oE 'releases/download/v1\.1\.0/[^)[:space:]]+' "$tmp/page.md" | sed 's#.*/##; s/1\.1\.0/${version}/' | sort -u); do
  grep -Fq "$file" "${repo_root}/.github/workflows/release.yml" || { echo "release page gate: the workflow never makes $file" >&2; exit 1; }
done

echo "release notes gate: OK (${actual} fixture commits, each emitted exactly once; the release page names its files, what is new and its proof)"
