#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Packs what one server needs for people who have no checkout: the script, its compose files and what they
# mount, with the name of the release whose finished images it downloads.
#
#   scripts/server_bundle.sh 0.7.14              writes probectl-server.tar.gz here
#   scripts/server_bundle.sh 0.7.14 out.tar.gz   writes that file
#
# The file name has no version, so one address always leads to the newest one:
# https://github.com/ctlplne/probectl/releases/latest/download/probectl-server.tar.gz
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

version="${1:?usage: scripts/server_bundle.sh VERSION [FILE]}"
out="${2:-probectl-server.tar.gz}"
[[ "${version#v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "server_bundle: not a version: $version" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/probectl-server"
mkdir "$root"
# Only what git knows: a checkout can hold somebody's own settings and certificates beside these files.
git ls-files LICENSE scripts/server.sh deploy/compose/probectl.yml deploy/compose/probectl.prod.yml deploy/compose/agents.yml \
  deploy/compose/server.yml deploy/compose/server-devices.yml deploy/compose/license.yml deploy/compose/mcp.yml deploy/compose/prod deploy/compose/clickhouse-backups.xml \
  'deploy/compose/provision-*.sql' > "$work/files"
tar -cf - -T "$work/files" | tar -xf - -C "$root"
printf '%s\n' "${version#v}" > "$root/deploy/compose/release"
cat > "$root/server.sh" <<'EOF'
#!/usr/bin/env bash
PROBECTL_SERVER_COMMAND="$0" exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scripts/server.sh" "$@"
EOF
chmod 0755 "$root/server.sh"
cat > "$root/README.txt" <<EOF
probectl ${version#v}, for one server that other computers reach. It needs Docker, 4 GB of memory and 20 GB of disk.

  ./server.sh          start it. It asks four questions, and prints the address and how to sign in
  ./server.sh status   what runs, and how much room is left
  ./server.sh keys     the keys of the server, to keep somewhere else
  ./server.sh help     everything else

It sends nothing about you or your network anywhere.
More: https://docs.probectl.com/server-install
EOF
# macOS adds its own files to an archive unless told not to.
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out" -C "$work" probectl-server
echo "server_bundle: $out, $(wc -c < "$out" | tr -d ' ') bytes, for release ${version#v}"
