#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

# Start an isolated TLS NATS server from the production Compose config and
# secrets initializer. The rest integration lane runs the real broker ACL test
# against it; selftest does the same locally. Only this script's named container
# and temporary directory are ever removed.
set -euo pipefail
cd "$(dirname "$0")/.."

RUNNER_TEMP="${RUNNER_TEMP:-/tmp}"
state_dir="$RUNNER_TEMP/probectl-nats-acl-state-$UID"
state_file="$state_dir/state"

die() { echo "nats tenant ACL fixture: $*" >&2; exit 1; }

stop_fixture() {
  [ -f "$state_file" ] || return 0
  local name fixture
  name="$(sed -n '1p' "$state_file")"
  fixture="$(sed -n '2p' "$state_file")"
  case "$name" in probectl-nats-acl-[0-9]*) ;; *) die "unsafe container state" ;; esac
  [ "$(basename "$fixture")" != "" ] || die "empty fixture path"
  case "$(basename "$fixture")" in probectl-nats-acl.*) ;; *) die "unsafe fixture state" ;; esac
  docker rm -f "$name" >/dev/null 2>&1 || true
  # Linux Docker writes root-owned 0600 files. Hand only this fixture back to
  # the current user before removing it; no other host path is touched.
  docker run --rm -v "$fixture:/fixture" --entrypoint chown postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae \
    -R "$(id -u):$(id -g)" /fixture >/dev/null 2>&1 || true
  rm -rf "$fixture"
  rm -f "$state_file"
  rmdir "$state_dir" 2>/dev/null || true
}

run_init() {
  local entries="$1"
  docker run --rm -v "$fixture/certs:/certs:ro" -v "$fixture/out:/out" \
    -v "$PWD/deploy/compose/prod/secrets-init.sh:/prod/secrets-init.sh:ro" \
    -e NATS_PASSWORD="$control_pass" -e NATS_TENANT_CREDENTIALS="$entries" \
    -e CLICKHOUSE_CONTROL_PASSWORD="$ch_control_pass" \
    -e CLICKHOUSE_READER_PASSWORD="$ch_reader_pass" \
    -e PROMETHEUS_CONTROL_PASSWORD="$prom_pass" \
    postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae bash /prod/secrets-init.sh >/dev/null
}

start_fixture() {
  [ ! -e "$state_file" ] || die "fixture state already exists; run stop first"
  mkdir -p "$state_dir"
  fixture="$(mktemp -d "$RUNNER_TEMP/probectl-nats-acl.XXXXXXXX")"
  local name="probectl-nats-acl-$$"
  fixture_name="$name"
  printf '%s\n%s\n' "$name" "$fixture" > "$state_file"
  chmod 0600 "$state_file"
  mkdir -p "$fixture/certs" "$fixture/out"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$fixture/certs/tls.key" -out "$fixture/certs/tls.crt" \
    -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
  cp "$fixture/certs/tls.crt" "$fixture/certs/ca.crt"
  chmod 0600 "$fixture/certs/tls.key"
  control_pass="$(openssl rand -hex 24)"
  # Exercise the accepted 32-character boundary; operators use 48 hex chars.
  a_pass="$(openssl rand -hex 16)"
  b_pass="$(openssl rand -hex 24)"
  ch_control_pass="$(openssl rand -hex 24)"
  ch_reader_pass="$(openssl rand -hex 24)"
  prom_pass="$(openssl rand -hex 24)"

  local short_pass
  short_pass="$(printf '%s' "$a_pass" | cut -c1-31)"
  if run_init "t-a:$short_pass" >/dev/null 2>&1; then
    die "31-character tenant password was accepted"
  fi
  if run_init "t-a:$control_pass" >/dev/null 2>&1; then
    die "tenant reused the control password"
  fi
  if run_init "t-a:$a_pass,t-b:$a_pass" >/dev/null 2>&1; then
    die "two tenants reused one password"
  fi
  if run_init "bad:$a_pass" >/dev/null 2>&1; then
    die "malformed tenant namespace was accepted"
  fi
  run_init "t-a:$a_pass,t-b:$b_pass"

  docker run --rm \
    -v "$PWD/deploy/compose/prod/nats.conf:/etc/nats/probectl.conf:ro" \
    -v "$fixture/out/nats:/run/probectl-nats:ro" \
    -v "$fixture/out/nats:/etc/nats/secrets:ro" \
    nats:2.11-alpine@sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00 --config /etc/nats/probectl.conf -t >/dev/null
  docker run -d --rm --name "$name" -p 127.0.0.1::4222 \
    -v "$PWD/deploy/compose/prod/nats.conf:/etc/nats/probectl.conf:ro" \
    -v "$fixture/out/nats:/run/probectl-nats:ro" \
    -v "$fixture/out/nats:/etc/nats/secrets:ro" \
    nats:2.11-alpine@sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00 --config /etc/nats/probectl.conf >/dev/null
  local ready=0
  for _ in $(seq 1 30); do
    if docker exec "$name" wget -qO- http://127.0.0.1:8222/healthz >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  [ "$ready" -eq 1 ] || { docker logs "$name" >&2; die "broker did not become ready"; }
  local port
  port="$(docker port "$name" 4222/tcp | head -n 1 | awk -F: '{print $NF}')"
  [[ "$port" =~ ^[0-9]+$ ]] || die "could not read the loopback broker port"
  test_url="tls://localhost:$port"
  test_ca="$fixture/certs/ca.crt"

  if [ -n "${GITHUB_ENV:-}" ]; then
    {
      printf 'PROBECTL_TEST_NATS_TENANT_URL=%s\n' "$test_url"
      printf 'PROBECTL_TEST_NATS_TENANT_CA=%s\n' "$test_ca"
      printf 'PROBECTL_TEST_NATS_CONTROL_PASSWORD=%s\n' "$control_pass"
      printf 'PROBECTL_TEST_NATS_TENANT_A_PASSWORD=%s\n' "$a_pass"
    } >> "$GITHUB_ENV"
  fi
  echo "nats tenant ACL fixture: production config valid; two tenant credentials provisioned"
}

case "${1:-}" in
  start) start_fixture ;;
  stop) stop_fixture ;;
  selftest)
    trap stop_fixture EXIT
    start_fixture
    PROBECTL_TEST_NATS_TENANT_URL="$test_url" \
      PROBECTL_TEST_NATS_TENANT_CA="$test_ca" \
      PROBECTL_TEST_NATS_CONTROL_PASSWORD="$control_pass" \
      PROBECTL_TEST_NATS_TENANT_A_PASSWORD="$a_pass" \
      go test -tags integration ./internal/bus \
        -run '^TestNATSTenantPrincipalCannotCrossBrokerLane$' -count=1
    old_a_pass="$a_pass"
    a_pass="$(openssl rand -hex 24)"
    run_init "t-a:$a_pass,t-b:$b_pass"
    docker exec "$fixture_name" nats-server -t -c /etc/nats/probectl.conf >/dev/null
    docker restart "$fixture_name" >/dev/null
    local_ready=0
    for _ in $(seq 1 30); do
      if docker exec "$fixture_name" wget -qO- http://127.0.0.1:8222/healthz >/dev/null 2>&1; then
        local_ready=1
        break
      fi
      sleep 1
    done
    [ "$local_ready" -eq 1 ] || die "rotated broker did not become ready"
    # Docker can reassign an automatically published host port on restart.
    rotated_port="$(docker port "$fixture_name" 4222/tcp | head -n 1 | awk -F: '{print $NF}')"
    [[ "$rotated_port" =~ ^[0-9]+$ ]] || die "could not read rotated broker port"
    test_url="tls://localhost:$rotated_port"
    if ! PROBECTL_TEST_NATS_TENANT_URL="$test_url" \
      PROBECTL_TEST_NATS_TENANT_CA="$test_ca" \
      PROBECTL_TEST_NATS_CONTROL_PASSWORD="$control_pass" \
      PROBECTL_TEST_NATS_TENANT_A_PASSWORD="$a_pass" \
      PROBECTL_TEST_NATS_TENANT_A_OLD_PASSWORD="$old_a_pass" \
      go test -tags integration ./internal/bus \
        -run '^TestNATSTenantPrincipalCannotCrossBrokerLane$' -count=1; then
      docker logs "$fixture_name" --tail 40 >&2 || true
      die "rotated broker ACL regression failed"
    fi
    ;;
  *) die "usage: $0 start|stop|selftest" ;;
esac
