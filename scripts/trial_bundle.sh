#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Packs the trial for people who have no checkout: the script, its compose files and what they mount,
# with the name of the release whose finished images it downloads.
#
#   scripts/trial_bundle.sh 0.7.12              writes probectl-trial.tar.gz here
#   scripts/trial_bundle.sh 0.7.12 out.tar.gz   writes that file
#
# The file name has no version, so one address always leads to the newest trial:
# https://github.com/ctlplne/probectl/releases/latest/download/probectl-trial.tar.gz
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

version="${1:?usage: scripts/trial_bundle.sh VERSION [FILE]}"
out="${2:-probectl-trial.tar.gz}"
[[ "${version#v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "trial_bundle: not a version: $version" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/probectl-trial"
mkdir "$root"
# Only what git knows: a checkout can hold somebody's own settings and certificates beside these files.
git ls-files LICENSE scripts/trial.sh 'deploy/compose/eval*.yml' 'deploy/compose/trial*' deploy/compose/dex-demo.yaml \
  deploy/compose/provision-app-login.sql deploy/compose/prod/prometheus.yml internal/ebpf/testdata/flows.json > "$work/files"
tar -cf - -T "$work/files" | tar -xf - -C "$root"
printf '%s\n' "${version#v}" > "$root/deploy/compose/release"
cat > "$root/trial.sh" <<'EOF'
#!/usr/bin/env bash
PROBECTL_TRIAL_COMMAND="$0" exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scripts/trial.sh" "$@"
EOF
chmod 0755 "$root/trial.sh"
cat > "$root/README.txt" <<EOF
probectl ${version#v}, a trial for this computer. It needs Docker.

  ./trial.sh           start it. It prints the address and how to sign in
  ./trial.sh samples   add routers, a laptop and a shop that send sample data
  ./trial.sh stop      stop it and keep the data
  ./trial.sh down      remove it with everything it stored

Only this computer can reach it, and it sends nothing about you or your network anywhere.
More: https://docs.probectl.com/getting-started
EOF
# macOS adds its own files to an archive unless told not to.
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out" -C "$work" probectl-trial
echo "trial_bundle: $out, $(wc -c < "$out" | tr -d ' ') bytes, for release ${version#v}"
