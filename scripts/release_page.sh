#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# release_page.sh TAG [PREVIOUS]: what the page of a release says, as Markdown on standard output. The commit
# that is checked out becomes TAG. The page begins with what a visitor needs, the right file, then says what
# is new since PREVIOUS, then how well it is proven. The release workflow hands over the numbers of its gates
# in the environment. Without PREVIOUS, the page does not say what is new.
#
# Those numbers are GAPS, PRERELEASE (true or false), RCA_ANSWER_ACCURACY, RCA_CITATION_PRECISION, RCA_SCENARIOS,
# RCA_POSITIVE, RCA_ABSTENTIONS and RCA_RESOLVED. A page without one of them is not written.
#
# scripts/check_release_notes.sh runs it on a small history, because a release is the only other place that does.
set -euo pipefail

tag="${1:?usage: scripts/release_page.sh TAG [PREVIOUS]}"
previous="${2:-}"
version="${tag#v}"
repository="https://github.com/${GITHUB_REPOSITORY:-ctlplne/probectl}"
files="${repository}/releases/download/${tag}"

if [ "${PRERELEASE:?}" = true ]; then
  cat <<'EOF'
> **Pre-release.** This tag carries a semver pre-release suffix, so it is not the
> recommended build and does not move `latest`.

EOF
fi

cat <<EOF
### Which file do I need?

**To try it on your computer**, with Docker on a Mac or a Linux machine, these two lines
fetch what they need:

\`\`\`sh
curl -fsSL ${files}/probectl-trial.tar.gz | tar xz
./probectl-trial/trial.sh
\`\`\`

**To run it for good on one server** that others reach, with Docker:

\`\`\`sh
curl -fsSL ${files}/probectl-server.tar.gz | tar xz
cd probectl-server && ./server.sh
\`\`\`

It asks four questions. [The guide](https://docs.probectl.com/server-install) says what they are for.

**To install it on Kubernetes or at many sites**, [probectl-deploy-${version}.tar.gz](${files}/probectl-deploy-${version}.tar.gz).
Where there is no internet, [probectl-airgap-${version}.tar.gz](${files}/probectl-airgap-${version}.tar.gz)
or [the same for arm64](${files}/probectl-airgap-${version}-arm64.tar.gz).
[The guide](https://docs.probectl.com/ops/install-front-door) goes through it step by step.

**Before an update**, read the [upgrade notes](https://docs.probectl.com/upgrade-notes).
Every file is signed: [how to check it](https://docs.probectl.com/ops/verify-artifacts).

EOF

# What is new comes from the subjects of the commits: "feat(alerts): choose a test" reads as "**alerts**: choose a
# test". What a user meets stands open, the rest folds. GitHub would write to the owner of a name after an @.
if [ -n "$previous" ]; then
  notes="$(bash "$(dirname "${BASH_SOURCE[0]}")/release_notes.sh" "$previous" HEAD |
    sed -E 's/^- [a-z]+\(([^)]*)\)!?: +/- **\1**: /; s/^- [a-z]+!?: +/- /; s/@([A-Za-z0-9])/@<!-- -->\1/g')"
  met='^### (Features|Fixes|Performance)$'
  printf '## What is new since %s\n\n' "$previous"
  awk -v met="$met" '/^### / {on = $0 ~ met} on' <<<"$notes"
  rest="$(awk -v met="$met" '/^### / {on = $0 !~ met} on' <<<"$notes")"
  [ -z "$rest" ] || printf '<details>\n<summary>Everything else</summary>\n\n%s\n\n</details>\n\n' "$rest"
fi

echo "## How well it is proven"
echo
if [ "${GAPS:?}" != 0 ]; then
  cat <<EOF
> probectl's capability ledger records **${GAPS} acknowledged evidence gap(s)** at this tag.
> Every gap is a declared not-done cell in \`capabilities.yaml\`, not an unknown: run
> \`make completeness-release-gate\` on this tag for the row-by-row list, or read the
> \`capability-completeness-ledger\` artifact on this run. Artifact signing and
> verification are unaffected -- see docs/ops/verify-artifacts.md.
EOF
else
  cat <<'EOF'
> probectl's capability ledger is **100% complete** at this tag: every shipped
> capability has concrete proof or an approved none-by-design disposition for all
> ten wiring-spine cells.
EOF
fi
cat <<EOF

### Builtin root-cause evaluation

- Answer accuracy **${RCA_ANSWER_ACCURACY:?}%** across ${RCA_POSITIVE:?} positive scenarios.
- Citation precision **${RCA_CITATION_PRECISION:?}%** across the same positive scenarios.
- All ${RCA_RESOLVED:?} published citations resolved. The ${RCA_SCENARIOS:?} scenarios included ${RCA_ABSTENTIONS:?} expected abstentions.
- [Reproduce the evaluation](${repository}/blob/$(git rev-parse HEAD)/docs/releasing.md#root-cause-evaluation).
EOF
