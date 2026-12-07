#!/usr/bin/env bash
#
# restore_postgres.sh <dump-file> — restore a scripts/backup_postgres.sh
# sealed dump (U-030). Authenticates the dump and its bound roles companion
# before any superuser SQL or destructive database command.
#
# RTO-15: a plain `pg_dump` logical dump does NOT carry the cluster's ROLES, so
# restoring onto a BRAND-NEW Postgres cluster (the real disaster-recovery case —
# a fresh box with only the bootstrap superuser) failed: the dump's objects,
# GRANTs and RLS policies reference the `probectl` role, and `CREATE DATABASE …
# OWNER probectl` / connecting as `probectl` cannot even run when that role does
# not exist yet. We therefore RECREATE the application role from the operator's
# own credentials (never from the dump — a dumped password hash would be a
# backup-exfil risk) as the bootstrap SUPERUSER before touching the database.
#
# DESTRUCTIVE: the existing database is dropped. The full procedure and RTO
# expectations are in docs/ops/backup-restore.md.
#
# Env:
#   COMPOSE_FILE (deploy/compose/dev.yml), PG_SERVICE (postgres)
#   PGUSER / PGDATABASE (probectl)          — the application role + database
#   PGSUPERUSER (defaults to PGUSER)        — the target cluster's BOOTSTRAP superuser.
#                                             probectl's own compose/Helm Postgres is
#                                             initdb'd with probectl AS the superuser (there
#                                             is no separate `postgres` role), so the default
#                                             is correct there; set this to the real bootstrap
#                                             role (e.g. postgres) only when the DR target
#                                             cluster's superuser differs.
#   PGAPPPASSWORD                           — password to (re)create PGUSER with on a
#                                             fresh cluster; defaults to PGUSER
#   PROBECTL_PG_EXEC                        — override the exec wrapper (testing):
#                                             a command prefix that runs its args
#                                             inside the target Postgres container
#   PROBECTL_RESTORE_ROLES_PBK              — explicit sealed roles path; defaults
#                                             to `<dump-arg>.roles.pbk`.
#   PROBECTL_CONTROL_BIN                    — backup-open executable.
#   PROBECTL_BACKUP_KEY_FILE                — existing backup KEK file, or use
#                                             PROBECTL_ENVELOPE_KEY_FILE / env KEK.
#   PROBECTL_PLAINTEXT_RESTORE_ACK          — explicit break-glass for an unsealed
#                                             `.dump` and `.roles.sql` pair.
set -euo pipefail
umask 077

COMPOSE_FILE="${COMPOSE_FILE:-deploy/compose/dev.yml}"
PG_SERVICE="${PG_SERVICE:-postgres}"
PGUSER="${PGUSER:-probectl}"
PGDATABASE="${PGDATABASE:-probectl}"
PGSUPERUSER="${PGSUPERUSER:-${PGUSER}}"
PGAPPPASSWORD="${PGAPPPASSWORD:-${PGUSER}}"
PCTL_BIN="${PROBECTL_CONTROL_BIN:-probectl-control}"
KEY_FILE="${PROBECTL_BACKUP_KEY_FILE:-${PROBECTL_ENVELOPE_KEY_FILE:-}}"
DUMP="${1:?usage: restore_postgres.sh <dump-file>}"

for ident in "${PGUSER}" "${PGDATABASE}" "${PGSUPERUSER}"; do
  if [[ ! "${ident}" =~ ^[A-Za-z_][A-Za-z_0-9]*$ ]]; then
    echo "restore_postgres: database role/name must be a simple SQL identifier" >&2
    exit 1
  fi
done
if [ -n "${PROBECTL_RESTORE_ROLES_SQL:-}" ]; then
  echo "restore_postgres: unsealed PROBECTL_RESTORE_ROLES_SQL is no longer accepted; use PROBECTL_RESTORE_ROLES_PBK" >&2
  exit 1
fi
test -s "${DUMP}" || { echo "restore_postgres: no dump at ${DUMP}" >&2; exit 1; }
test -s "${DUMP}.sha256" || { echo "restore_postgres: missing checksum sidecar ${DUMP}.sha256" >&2; exit 1; }
(cd "$(dirname "${DUMP}")" && sha256sum -c "$(basename "${DUMP}").sha256" >/dev/null)
echo "restore_postgres: checksum verified"

case "${DUMP}" in
  *.dump.pbk)
    ROLES_FILE="${PROBECTL_RESTORE_ROLES_PBK:-${DUMP}.roles.pbk}"
    test -s "${ROLES_FILE}" || { echo "restore_postgres: missing sealed roles companion ${ROLES_FILE}" >&2; exit 1; }
    test -s "${ROLES_FILE}.sha256" || { echo "restore_postgres: missing roles checksum sidecar" >&2; exit 1; }
    (cd "$(dirname "${ROLES_FILE}")" && sha256sum -c "$(basename "${ROLES_FILE}").sha256" >/dev/null)
    if ! command -v "${PCTL_BIN}" >/dev/null 2>&1; then
      echo "restore_postgres: backup-open executable unavailable" >&2
      exit 1
    fi
    open_cmd=("${PCTL_BIN}" backup-open)
    if [ -n "${KEY_FILE}" ]; then open_cmd+=(--key-file "${KEY_FILE}"); fi
    # Verify immutable private ciphertext copies. No plaintext dump lands on disk.
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/probectl-pg-restore.XXXXXXXX")"
    trap 'rm -rf "${WORK_DIR}"' EXIT
    cat < "${DUMP}" > "${WORK_DIR}/dump.pbk"
    cat < "${ROLES_FILE}" > "${WORK_DIR}/roles.pbk"
    "${open_cmd[@]}" < "${WORK_DIR}/dump.pbk" > /dev/null
    ROLES_HEADER="$("${open_cmd[@]}" < "${WORK_DIR}/roles.pbk" | sed -n '1p')"
    dump_hash="$(sha256sum "${WORK_DIR}/dump.pbk" | awk '{print $1}')"
    if [ "${ROLES_HEADER}" != "-- probectl-dump-sha256=${dump_hash}" ]; then
      echo "restore_postgres: roles companion does not match the authenticated dump" >&2
      exit 1
    fi
    ;;
  *.dump)
    if [ "${PROBECTL_PLAINTEXT_RESTORE_ACK:-}" != "allow-plaintext-tenant-restore" ]; then
      echo "restore_postgres: unsealed dump requires PROBECTL_PLAINTEXT_RESTORE_ACK=allow-plaintext-tenant-restore" >&2
      exit 1
    fi
    ROLES_FILE="${DUMP}.roles.sql"
    test -s "${ROLES_FILE}" && test -s "${ROLES_FILE}.sha256" || { echo "restore_postgres: missing plaintext roles companion or checksum" >&2; exit 1; }
    (cd "$(dirname "${ROLES_FILE}")" && sha256sum -c "$(basename "${ROLES_FILE}").sha256" >/dev/null)
    dump_hash="$(sha256sum "${DUMP}" | awk '{print $1}')"
    IFS= read -r ROLES_HEADER < "${ROLES_FILE}"
    if [ "${ROLES_HEADER}" != "-- probectl-dump-sha256=${dump_hash}" ]; then
      echo "restore_postgres: plaintext roles companion does not match dump" >&2
      exit 1
    fi
    echo "restore_postgres: WARNING restoring plaintext break-glass artifacts" >&2
    ;;
  *) echo "restore_postgres: expected a sealed .dump.pbk artifact" >&2; exit 1 ;;
esac

# pg_exec runs its arguments inside the target Postgres container. The default
# uses the dev compose stack; PROBECTL_PG_EXEC overrides it (e.g. a standalone
# `docker exec <container>` for the fresh-cluster restore drill).
if [ -n "${PROBECTL_PG_EXEC:-}" ]; then
  # shellcheck disable=SC2206
  PG_EXEC=(${PROBECTL_PG_EXEC})
else
  PG_EXEC=(docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}")
fi

# psql as the bootstrap superuser (connects to the always-present `postgres` db).
psql_super() {
  "${PG_EXEC[@]}" psql -U "${PGSUPERUSER}" -d postgres -v ON_ERROR_STOP=1 -qAt "$@"
}

# RTO-15: recreate the application ROLES FIRST, as the superuser, so a fresh
# cluster has every role the dump's objects / GRANTs / RLS policies reference. A
# logical pg_dump carries NONE of them (roles are cluster globals), so without
# this a brand-new-cluster restore aborted on the first `CREATE POLICY … TO
# probectl_app`. backup_postgres.sh writes a sealed companion `<dump>.roles.pbk`
# (pg_dumpall --roles-only --no-role-passwords, probectl* only — no password
# hashes leave the source), which recreates probectl + probectl_app + the other
# NOLOGIN RLS/auth roles with their exact attributes. We then set the LOGIN
# role's password from the operator's own credentials (PGAPPPASSWORD) so the app
# can connect. The sealed companion is authenticated and bound to this dump.
pw_esc="${PGAPPPASSWORD//\'/\'\'}"
if [[ "${DUMP}" == *.dump.pbk ]]; then
  "${open_cmd[@]}" < "${WORK_DIR}/roles.pbk" | psql_super
else
  psql_super < "${ROLES_FILE}"
fi
psql_super -c "ALTER ROLE \"${PGUSER}\" LOGIN PASSWORD '${pw_esc}'"
echo "restore_postgres: applied authenticated roles from ${ROLES_FILE}"

# Drop + recreate the database as the superuser, owned by the app role.
psql_super -c "DROP DATABASE IF EXISTS \"${PGDATABASE}\" WITH (FORCE)"
psql_super -c "CREATE DATABASE \"${PGDATABASE}\" OWNER \"${PGUSER}\""

# Restore the logical dump. --no-owner (ownership is re-established by the role
# recreation above + the database owner); run as the superuser so GRANT/role
# statements in the dump apply against the just-created role.
if [[ "${DUMP}" == *.dump.pbk ]]; then
  "${open_cmd[@]}" < "${WORK_DIR}/dump.pbk" | "${PG_EXEC[@]}" pg_restore -U "${PGSUPERUSER}" -d "${PGDATABASE}" --no-owner --role="${PGUSER}" --exit-on-error
else
  "${PG_EXEC[@]}" pg_restore -U "${PGSUPERUSER}" -d "${PGDATABASE}" --no-owner --role="${PGUSER}" --exit-on-error < "${DUMP}"
fi

echo "restore_postgres: restored ${PGDATABASE} from ${DUMP}"
