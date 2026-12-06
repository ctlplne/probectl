#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
#
# secrets-init — the root one-shot of the durable production Compose profile
# (deploy/compose/probectl.prod.yml, beta gate G2). It runs on every `up`,
# after certgen, and before any backing service starts:
#
#   * installs a per-service copy of the certgen TLS bundle that only that
#     service's uid can read (NATS root, ClickHouse 101, Prometheus 65534) —
#     the same move the Postgres service makes for its own key;
#   * writes NATS subject ACLs, the Prometheus web config and the promtool
#     healthcheck client config (TLS + bcrypt password verifiers generated
#     here, so plaintext passwords are not stored in service config files);
#   * writes the control plane's ClickHouse and Prometheus credentials as
#     owner-only 0600 JSON files (PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE, the
#     reader login's PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE, and
#     PROBECTL_TSDB_BASIC_AUTH_FILE) owned by the control image user (65532);
#   * hands the WORM audit-export volume to the control image user.
#
# Every password is validated first and the script fails closed on a missing
# or unsafe value: they are spliced into JSON, YAML, SQL and the NATS config,
# so only [A-Za-z0-9._~-] is accepted (generate with: openssl rand -hex 24).
# No value is ever printed.
set -euo pipefail
umask 077

CERTS=/certs
OUT=/out
CONTROL_UID=65532

die() {
  echo "secrets-init: $*" >&2
  exit 1
}

require_secret() { # require_secret <ENV_NAME>
  local name="$1" value="${!1:-}"
  [ -n "$value" ] || die "$name is empty; set it in deploy/compose/.env (openssl rand -hex 24)"
  [ "${#value}" -ge 16 ] || die "$name is shorter than 16 characters (openssl rand -hex 24)"
  case "$value" in
    *[!A-Za-z0-9._~-]*) die "$name may contain only letters, digits, '.', '_', '~' and '-' (openssl rand -hex 24)" ;;
  esac
}

for name in NATS_PASSWORD CLICKHOUSE_CONTROL_PASSWORD CLICKHOUSE_READER_PASSWORD PROMETHEUS_CONTROL_PASSWORD; do
  require_secret "$name"
done
[ "${#NATS_PASSWORD}" -ge 32 ] || die "NATS_PASSWORD is shorter than 32 characters (openssl rand -hex 24)"

for f in tls.crt tls.key ca.crt; do
  [ -s "$CERTS/$f" ] || die "$CERTS/$f is missing or empty; certgen (or PROBECTL_TLS_DIR) must provide the full bundle"
done

own_dir() { # own_dir <dir> <uid> <gid> — the volume root itself, created or not
  install -d "$1"
  chown "$2:$3" "$1"
  chmod 0700 "$1"
}

install_bundle() { # install_bundle <dir> <uid> <gid>
  local dir="$1" uid="$2" gid="$3"
  own_dir "$dir" "$uid" "$gid"
  install -o "$uid" -g "$gid" -m 0644 "$CERTS/tls.crt" "$dir/tls.crt"
  install -o "$uid" -g "$gid" -m 0644 "$CERTS/ca.crt" "$dir/ca.crt"
  install -o "$uid" -g "$gid" -m 0600 "$CERTS/tls.key" "$dir/tls.key"
}

write_private() { # write_private <path> <uid> <gid>  (content on stdin)
  local path="$1" uid="$2" gid="$3" tmp
  tmp="$(mktemp "$(dirname "$path")/.tmp.XXXXXX")"
  cat >"$tmp"
  chown "$uid:$gid" "$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$path"
}

# docs/guardrails.md G7-12: each backing service serves TLS from its own copy.
install_bundle "$OUT/nats" 0 0
install_bundle "$OUT/clickhouse" 101 101
install_bundle "$OUT/prometheus" 65534 65534

# NATS and Prometheus store bcrypt verifiers, never reusable plaintext
# passwords, in generated server configs. crypt(3) is verified before use.
bcrypt_hash_secret() { # bcrypt_hash_secret <password>
  BCRYPT_SECRET="$1" perl -e '
  open(my $u, "<", "/dev/urandom") or die "urandom: $!\n";
  read($u, my $raw, 22) == 22 or die "urandom: short read\n";
  close($u);
  my @alphabet = (".", "/", "A" .. "Z", "a" .. "z", "0" .. "9");
  my @last = (".", "O", "e", "u");
  my $salt = join("", map { $alphabet[ord($_) & 63] } split(//, substr($raw, 0, 21)))
    . $last[ord(substr($raw, 21, 1)) & 3];
  my $pw = $ENV{BCRYPT_SECRET};
  my $hash = crypt($pw, "\$2b\$12\$" . $salt);
  defined($hash) && length($hash) == 60 && substr($hash, 0, 7) eq "\$2b\$12\$"
    && crypt($pw, $hash) eq $hash or die "bcrypt is unavailable in this libc\n";
  print $hash;
  ' || die "could not compute a bcrypt password verifier"
}

# docs/guardrails.md G7-1, G7-12: each direct-bus collector receives only its
# own tenant lane principal. The
# control login stays private to the control plane. The broker ACL denies
# sibling subjects and all JetStream administration to tenant principals.
declare -A seen_nats_tenants=()
declare -A seen_nats_passwords=()
tenant_users=()
if [ -n "${NATS_TENANT_CREDENTIALS:-}" ]; then
  [[ "$NATS_TENANT_CREDENTIALS" != ,* && "$NATS_TENANT_CREDENTIALS" != *, && "$NATS_TENANT_CREDENTIALS" != *,,* ]] ||
    die "NATS_TENANT_CREDENTIALS has an empty entry"
  IFS=',' read -r -a tenant_users <<<"$NATS_TENANT_CREDENTIALS"
  for entry in "${tenant_users[@]}"; do
    [[ "$entry" == *:* ]] || die "NATS_TENANT_CREDENTIALS entries require namespace:password"
    namespace="${entry%%:*}"
    password="${entry#*:}"
    [[ "$namespace" =~ ^t-[a-z0-9][a-z0-9-]{0,60}$ ]] || die "NATS_TENANT_CREDENTIALS has an invalid tenant namespace"
    [ -z "${seen_nats_tenants[$namespace]:-}" ] || die "NATS_TENANT_CREDENTIALS repeats a tenant namespace"
    seen_nats_tenants["$namespace"]=1
    [ "${#password}" -ge 32 ] || die "NATS_TENANT_CREDENTIALS contains a password shorter than 32 characters"
    case "$password" in
      *[!A-Za-z0-9._~-]*) die "NATS_TENANT_CREDENTIALS password has unsafe characters" ;;
    esac
    [ "$password" != "$NATS_PASSWORD" ] || die "NATS_TENANT_CREDENTIALS reuses the control password"
    [ -z "${seen_nats_passwords[$password]:-}" ] || die "NATS_TENANT_CREDENTIALS repeats a password"
    seen_nats_passwords["$password"]=1
  done
fi
control_nats_hash="$(bcrypt_hash_secret "$NATS_PASSWORD")" || die "could not hash NATS control password"
{
  printf 'authorization {\n  timeout: 5\n  users: [\n'
  printf '    {user: "probectl-control", password: "%s"}' "$control_nats_hash"
  for entry in "${tenant_users[@]}"; do
    namespace="${entry%%:*}"
    password="${entry#*:}"
    user="tenant-$namespace"
    tenant_hash="$(bcrypt_hash_secret "$password")" || die "could not hash NATS tenant password"
    printf ',\n    {user: "%s", password: "%s", permissions: {publish: ["probectl.%s.>"], subscribe: ["_INBOX.%s.>"]}}' \
      "$user" "$tenant_hash" "$namespace" "$user"
  done
  printf '\n  ]\n}\n'
} | write_private "$OUT/nats/authorization.conf" 0 0

prom_hash="$(bcrypt_hash_secret "$PROMETHEUS_CONTROL_PASSWORD")" || die "could not hash Prometheus password"

write_private "$OUT/prometheus/web.yml" 65534 65534 <<EOF
tls_server_config:
  cert_file: /run/probectl-prometheus/tls.crt
  key_file: /run/probectl-prometheus/tls.key
  min_version: TLS12
basic_auth_users:
  probectl: '${prom_hash}'
EOF

write_private "$OUT/prometheus/health-client.yml" 65534 65534 <<EOF
basic_auth:
  username: probectl
  password: '${PROMETHEUS_CONTROL_PASSWORD}'
tls_config:
  ca_file: /run/probectl-prometheus/ca.crt
  server_name: prometheus
EOF

# The control plane's datastore credentials (owner-only, regular files; the
# loader refuses anything but 0600).
own_dir "$OUT/control" "$CONTROL_UID" "$CONTROL_UID"
printf '{"username":"probectl","password":"%s"}\n' "$CLICKHOUSE_CONTROL_PASSWORD" |
  write_private "$OUT/control/clickhouse-basic-auth.json" "$CONTROL_UID" "$CONTROL_UID"
# DPR-285: every tenant read runs as the SELECT-only reader the row policy
# binds (clickhouse-init.sh provisions it with the same password).
printf '{"username":"probectl_reader","password":"%s"}\n' "$CLICKHOUSE_READER_PASSWORD" |
  write_private "$OUT/control/clickhouse-reader-basic-auth.json" "$CONTROL_UID" "$CONTROL_UID"
printf '{"username":"probectl","password":"%s"}\n' "$PROMETHEUS_CONTROL_PASSWORD" |
  write_private "$OUT/control/prometheus-basic-auth.json" "$CONTROL_UID" "$CONTROL_UID"

# The signed WORM audit-export directory (PROBECTL_AUDIT_WORM_DIR) is its own
# named volume; the read-only, capability-free control plane must own it.
own_dir "$OUT/audit-worm" "$CONTROL_UID" "$CONTROL_UID"

# Keep only WORM/IR material in the worker's shared volume. Existing
# installations used controldata for these files; copy once before key-init
# so an upgrade cannot silently rotate the signing identity.
own_dir "$OUT/audit-keys" "$CONTROL_UID" "$CONTROL_UID"
legacy_worm_key=/legacy-control/worm-signing-ed25519.pem
new_worm_key="$OUT/audit-keys/worm-signing-ed25519.pem"
[ ! -L "$legacy_worm_key" ] && [ ! -L "$new_worm_key" ] || die "WORM signing key path must not be a symlink"
if [ -f "$legacy_worm_key" ]; then
  if [ -f "$new_worm_key" ]; then
    cmp -s "$legacy_worm_key" "$new_worm_key" || die "legacy and audit-keys WORM signing keys differ"
  else
    install -o "$CONTROL_UID" -g "$CONTROL_UID" -m 0600 "$legacy_worm_key" "$new_worm_key"
  fi
fi
own_dir "$OUT/audit-keys/ir-keys" "$CONTROL_UID" "$CONTROL_UID"
if [ -d /legacy-control/ir-keys ]; then
  for legacy_ir_key in /legacy-control/ir-keys/*.pem; do
    [ -f "$legacy_ir_key" ] || continue
    [ ! -L "$legacy_ir_key" ] || die "IR public key path must not be a symlink"
    key_name="${legacy_ir_key##*/}"
    new_ir_key="$OUT/audit-keys/ir-keys/$key_name"
    if [ -f "$new_ir_key" ]; then
      cmp -s "$legacy_ir_key" "$new_ir_key" || die "legacy and audit-keys IR public keys differ"
    else
      install -o "$CONTROL_UID" -g "$CONTROL_UID" -m 0600 "$legacy_ir_key" "$new_ir_key"
    fi
  done
fi

echo "secrets-init: service TLS bundles, NATS ACLs, Prometheus web config and control credentials installed"
