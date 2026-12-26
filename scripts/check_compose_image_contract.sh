#!/usr/bin/env bash
# check_compose_image_contract.sh — OPS-001 guard for the shipped Compose image.
#
# The shipped all-in-one compose file points certgen + control at one immutable
# release image, or fails closed until the operator supplies one. This gate keeps
# five things true:
#   1. both services use the same digest-pinned image contract,
#   2. install docs wire the hard preflight before compose up,
#   3. install docs say public core images pull anonymously, diagnose a 401,
#      and explain private-mirror credentials / PROBECTL_IMAGE override,
#   4. an optional anonymous-pull smoke uses the exact compose image and a clean
#      Docker credential directory,
#   5. certgen invokes the distroless control binary directly, without /bin/sh.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
err() {
  echo "::error::compose-image-contract: $*" >&2
  fail=1
}

extract_default_images() {
  local root="$1"
  (grep -oE '\$\{PROBECTL_IMAGE:-[^}]+' "$root/deploy/compose/probectl.yml" || true) \
    | sed 's/.*:-//' \
    | sort -u
}

run_checks() {
  local root="$1"
  local images image_count required_refs version expected_prefix expected_placeholder certgen

  local image=""
  if [ ! -f "$root/VERSION" ]; then
    err "VERSION is required to validate the Compose release image"
    version=""
  else
    version="$(tr -d '[:space:]' < "$root/VERSION")"
  fi
  if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    err "VERSION must contain one stable MAJOR.MINOR.PATCH version, got: ${version:-<empty>}"
  fi
  expected_prefix="ghcr.io/ctlplne/probectl-control:${version}@sha256:"
  expected_placeholder="${expected_prefix}<release-digest>"

  images="$(extract_default_images "$root")"
  image_count="$(printf '%s\n' "$images" | sed '/^$/d' | wc -l | tr -d ' ')"
  required_refs="$(grep -c '\${PROBECTL_IMAGE:?' "$root/deploy/compose/probectl.yml" || true)"
  if [ "$image_count" -eq 0 ]; then
    # Every first-party service that runs the control image must either share
    # one digest default or fail closed on PROBECTL_IMAGE. TEN-01 added the
    # `migrate` one-shot alongside certgen+control, so there are at least two
    # fail-closed refs and may be more; a mutable default on any of them trips
    # the image_count branches above instead.
    if [ "$required_refs" -lt 2 ]; then
      err "deploy/compose/probectl.yml must either use one digest default or require PROBECTL_IMAGE for every first-party service (certgen, migrate, control); found $required_refs required refs"
    fi
  elif [ "$image_count" -ne 1 ]; then
    err "deploy/compose/probectl.yml must have exactly one PROBECTL_IMAGE default when a default exists; found $image_count"
  else
    image="$(printf '%s\n' "$images" | sed -n '1p')"
  fi

  if [ -n "$image" ]; then
    local ref_count
    ref_count="$(grep -F "\${PROBECTL_IMAGE:-$image}" "$root/deploy/compose/probectl.yml" | wc -l | tr -d ' ')"
    if [ "$ref_count" -ne 2 ]; then
      err "certgen and control must both use the exact compose image ($image); found $ref_count refs"
    fi

    case "$image" in
      "$expected_prefix"*) ;;
      *) err "compose default must be the VERSION-matched digest-pinned release ($expected_prefix...), got: $image" ;;
    esac

    grep -Fq "$image" "$root/docs/install.md" \
      || err "docs/install.md must name the exact compose image ($image)"
    grep -Fq "$image" "$root/deploy/compose/.env.example" \
      || err "deploy/compose/.env.example must show the exact compose image override ($image)"
  else
    grep -Fq 'no mutable image default' "$root/docs/install.md" \
      || err "docs/install.md must say production Compose has no mutable image default"
    grep -Fq "PROBECTL_IMAGE=$expected_placeholder" "$root/deploy/compose/.env.example" \
      || err "deploy/compose/.env.example must show the VERSION-matched digest placeholder ($expected_placeholder)"
    grep -Fq 'PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable' "$root/deploy/compose/.env.example" \
      || err "deploy/compose/.env.example must document the explicit tag-only acknowledgment"
  fi

  # DPR-1360: the demo Dex has a network of its own, so either of the two can be recreated alone,
  # and both come back when the computer starts. In control's network every login was stranded (DPR-025).
  if grep -Eq 'network_mode:.*service:control' "$root/deploy/compose/dex-demo.yml" ||
    ! grep -Eq 'PROBECTL_OIDC_CONNECT_ADDR: *"?dex:' "$root/deploy/compose/dex-demo.yml"; then
    err "deploy/compose/dex-demo.yml must give Dex a network of its own, and lead control there with PROBECTL_OIDC_CONNECT_ADDR (DPR-1360)"
  fi
  grep -Fq 'Public core images should pull anonymously' "$root/docs/install.md" \
    || err "docs/install.md must state that public core images pull anonymously"
  grep -Fq '401 Unauthorized' "$root/docs/install.md" \
    || err "docs/install.md must diagnose a 401 on a public core image"
  grep -Fq 'private mirror or partner-only package needs its own registry credentials' "$root/docs/install.md" \
    || err "docs/install.md must explain credentials for intentionally private packages"
  grep -Fq 'PROBECTL_IMAGE' "$root/docs/install.md" \
    || err "docs/install.md must document the PROBECTL_IMAGE mirror/local override"
  grep -Fq 'compose_image_preflight.sh' "$root/docs/install.md" \
    || err "docs/install.md must document the hard compose image preflight"
  grep -Fq 'Public core images should pull anonymously' "$root/deploy/compose/README.md" \
    || err "deploy/compose/README.md must state that public core images pull anonymously"
  grep -Fq 'A 401 means package visibility' "$root/deploy/compose/README.md" \
    || err "deploy/compose/README.md must diagnose a 401 on a public core image"
  grep -Fq 'private mirrors need their own credentials' "$root/deploy/compose/README.md" \
    || err "deploy/compose/README.md must explain private-mirror credentials"
  grep -Fq 'compose_image_preflight.sh' "$root/deploy/compose/README.md" \
    || err "deploy/compose/README.md must document the hard compose image preflight"
  grep -Fq 'PROBECTL_IMAGE' "$root/deploy/compose/.env.example" \
    || err "deploy/compose/.env.example must document the image override"
  grep -Fq 'compose-prod-up: compose-prod-preflight' "$root/Makefile" \
    || err "Makefile compose-prod-up must depend on compose-prod-preflight"
  [ -f "$root/scripts/compose_image_preflight.sh" ] \
    || err "scripts/compose_image_preflight.sh must exist"

  # Scope to the certgen SERVICE block only — it ends at the next top-level
  # (2-space-indented) key, NOT at `control`. TEN-01 placed the migrate and
  # pg-appuser one-shots between certgen and control, and pg-appuser
  # legitimately overrides its entrypoint (it runs the non-distroless postgres
  # image); a certgen→control range would wrongly fold that in. Mirrors
  # cmd/probectl-control/backup_cli_contract_test.go.
  certgen="$(awk '/^  certgen:[[:space:]]*$/{f=1;print;next} f&&/^  [^ ]/{f=0} f{print}' "$root/deploy/compose/probectl.yml")"
  if [ -z "$certgen" ]; then
    err "deploy/compose/probectl.yml must contain the certgen service"
  else
    grep -Fq '/bin/sh' <<<"$certgen" \
      && err "certgen uses the distroless control image and must not invoke /bin/sh"
    grep -qE '^[[:space:]]+entrypoint:' <<<"$certgen" \
      && err "certgen must keep the distroless image entrypoint (/usr/local/bin/app)"
    grep -Fq 'command: ["gen-cert", "--if-missing", "/certs"]' <<<"$certgen" \
      || err "certgen must directly invoke gen-cert --if-missing /certs"
  fi

  # DPR-008: an operator's certificate directory is env-selectable; a hard-wired
  # named volume would send operators back to "somehow copy files into a Docker
  # volume". It replaces what browsers and agents see and nothing else: the parts
  # of the stack check each other under names like `postgres`, which no
  # company certificate carries.
  tls_front="$(sed -n '/^  control:[[:space:]]*$/,/^volumes:[[:space:]]*$/p' "$root/deploy/compose/probectl.yml" | grep -c -F -- '- ${PROBECTL_TLS_DIR:-certs}:/front:ro' || true)"
  tls_mounts="$(cat "$root/deploy/compose/probectl.yml" "$root/deploy/compose/probectl.prod.yml" 2>/dev/null | grep -c -F -- '- ${PROBECTL_TLS_DIR' || true)"
  [ "$tls_front" -eq 1 ] && [ "$tls_mounts" -eq 1 ] \
    || err "deploy/compose/probectl.yml must mount \${PROBECTL_TLS_DIR:-certs}:/front:ro for control and for nothing else (found $tls_front there, $tls_mounts in all)"
  grep -Fq 'PROBECTL_TLS_CERT_FILE: /front/tls.crt' "$root/deploy/compose/probectl.yml" \
    || err "deploy/compose/probectl.yml must serve the certificate in /front"
  grep -Eq '^PROBECTL_TLS_DIR=' "$root/deploy/compose/.env.example" \
    || err "deploy/compose/.env.example must document PROBECTL_TLS_DIR (bring-your-own certificate directory)"
  grep -Fq 'PROBECTL_TLS_DIR' "$root/docs/install.md" \
    || err "docs/install.md must explain PROBECTL_TLS_DIR for CA-issued certificates"
  # DPR-006: a licensed (Enterprise/MSP) deployment has a shipped install path.
  [ -f "$root/deploy/compose/license.yml" ] \
    || err "deploy/compose/license.yml (license overlay) must exist"
  grep -Fq 'PROBECTL_LICENSE_FILE: /etc/probectl/license.json' "$root/deploy/compose/license.yml" \
    || err "deploy/compose/license.yml must set PROBECTL_LICENSE_FILE for the control service"
  grep -Fq '${PROBECTL_LICENSE_PATH:?' "$root/deploy/compose/license.yml" \
    || err "deploy/compose/license.yml must require PROBECTL_LICENSE_PATH (no silent Community fallback)"
  grep -Eq '^PROBECTL_LICENSE_PATH=' "$root/deploy/compose/.env.example" \
    || err "deploy/compose/.env.example must document PROBECTL_LICENSE_PATH"
  # DPR-017: the production stack must be able to accept an agent.
  [ -f "$root/deploy/compose/agents.yml" ] \
    || err "deploy/compose/agents.yml (agent listener overlay) must exist"
  for key in PROBECTL_AGENT_GRPC_ADDR PROBECTL_AGENT_TLS_CERT_FILE PROBECTL_AGENT_TLS_KEY_FILE PROBECTL_AGENT_TLS_CA_FILE; do
    grep -Fq "$key:" "$root/deploy/compose/agents.yml" \
      || err "deploy/compose/agents.yml must set $key (the listener is all-or-nothing)"
  done
  grep -Fq 'agent-ca init' "$root/docs/install.md" \
    || err "docs/install.md must walk through agent-ca init/export before enabling agents.yml"
  # DPR-011: an MSP license must be startable on the shipped stack.
  [ -f "$root/deploy/compose/provider.yml" ] \
    || err "deploy/compose/provider.yml (provider-plane overlay) must exist"
  grep -Fq 'PROBECTL_AUDIT_WORM_DIR:' "$root/deploy/compose/provider.yml" \
    || err "provider overlay must enable the signed WORM audit directory"
  # The base supplies the single-host evaluation keyring. The durable overlay
  # overrides it to auditkeys; requiring the provider overlay to set it would
  # overwrite that safer path when operators compose all three files.
  grep -Fq 'PROBECTL_IR_PUBLIC_KEY_DIR:' "$root/deploy/compose/probectl.yml" \
    || err "base Compose must provide the provider IR public-key path"
  if [ -f "$root/deploy/compose/probectl.prod.yml" ]; then
    grep -Fq 'PROBECTL_IR_PUBLIC_KEY_DIR: /var/lib/probectl/audit-keys/ir-keys' "$root/deploy/compose/probectl.prod.yml" \
      || err "durable overlay must isolate the provider IR public keys on auditkeys"
  fi
  grep -Fq 'PROBECTL_COMPOSE_OVERLAYS' "$root/Makefile" \
    || err "Makefile compose-prod-up must accept PROBECTL_COMPOSE_OVERLAYS (license.yml)"
  grep -Fq 'license.yml' "$root/docs/install.md" \
    || err "docs/install.md must show how to install a license with deploy/compose/license.yml"
  # DPR-010: every other documented PROBECTL_* key has a shipped, optional,
  # never-committed home (control.env) instead of a hand-edited compose file.
  control_block="$(sed -n '/^  control:[[:space:]]*$/,/^volumes:[[:space:]]*$/p' "$root/deploy/compose/probectl.yml")"
  grep -Fq 'path: ./control.env' <<<"$control_block" \
    || err "deploy/compose/probectl.yml control service must load the optional ./control.env"
  grep -Fq 'required: false' <<<"$control_block" \
    || err "deploy/compose/probectl.yml control.env must be optional (required: false)"

  # RTO-03: the shipped control service must run hardened (docs/guardrails.md
  # G7-12) — an immutable root filesystem, no Linux capabilities, no privilege
  # escalation, and NOT published on every interface. Each of these keeps the
  # default production stack from shipping a writable-root, fully-capable,
  # world-exposed container.
  grep -Eq '^[[:space:]]+read_only:[[:space:]]+true[[:space:]]*$' <<<"$control_block" \
    || err "control service must set read_only: true (RTO-03 container hardening)"
  grep -A3 -E '^[[:space:]]+cap_drop:' <<<"$control_block" | grep -qw ALL \
    || err "control service must cap_drop ALL (RTO-03 container hardening)"
  grep -A3 -E '^[[:space:]]+security_opt:' <<<"$control_block" | grep -qE 'no-new-privileges:[[:space:]]*true' \
    || err "control service must set security_opt no-new-privileges:true (RTO-03 container hardening)"
  # The 8443 publish must bind a specific host interface (a \${PROBECTL_BIND_ADDR}
  # variable, loopback, …) — never an unconditional all-interfaces bind.
  if grep -Eq '^[[:space:]]+-[[:space:]]*"?(0\.0\.0\.0:)?8443:8443"?[[:space:]]*$' <<<"$control_block"; then
    err "control service must not publish 8443 on all interfaces — bind 127.0.0.1 or a \${PROBECTL_BIND_ADDR} variable (RTO-03)"
  fi

  [ -f "$root/deploy/compose/control.env.example" ] \
    || err "deploy/compose/control.env.example must exist"
  grep -Fq 'control.env' "$root/docs/install.md" \
    || err "docs/install.md must explain deploy/compose/control.env for extra PROBECTL_* keys"

  if [ "${PROBECTL_COMPOSE_IMAGE_ANONYMOUS_PULL:-0}" = "1" ]; then
    if [ -z "$image" ]; then
      err "anonymous pull smoke requested, but production Compose has no default image; set PROBECTL_COMPOSE_IMAGE_ANONYMOUS_PULL only for digest-default releases"
    elif ! command -v docker >/dev/null 2>&1; then
      err "anonymous pull smoke requested, but docker is not on PATH"
    else
      local tmp rc
      tmp="$(mktemp -d)"
      set +e
      DOCKER_CONFIG="$tmp" docker pull "$image"
      rc=$?
      set -e
      rm -rf "$tmp"
      if [ "$rc" -ne 0 ]; then
        err "anonymous docker pull failed for exact compose image: $image"
      fi
    fi
  fi

  return "$fail"
}

if [ "${1:-}" = "SELFTEST" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$tmp/deploy/compose" "$tmp/docs" "$tmp/scripts"
  echo '9.8.7' > "$tmp/VERSION"
  echo '# no compose preflight' > "$tmp/Makefile"
  echo '# preflight placeholder' > "$tmp/scripts/compose_image_preflight.sh"
  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  certgen:
    image: ${PROBECTL_IMAGE:-ghcr.io/ctlplne/probectl-control:v0.4.0}
  control:
    image: ${PROBECTL_IMAGE:-ghcr.io/ctlplne/probectl-control:v0.4.0}
YAML
  echo '# missing public-image contract' > "$tmp/docs/install.md"
  echo '# missing public-image contract' > "$tmp/deploy/compose/README.md"
  echo '# missing image override' > "$tmp/deploy/compose/.env.example"
  if run_checks "$tmp" 2>/dev/null; then
    echo "SELFTEST FAILED: bad fixture passed" >&2
    exit 1
  fi

  fail=0
  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  postgres:
    volumes:
      - certs:/certs:ro
  certgen:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    command: ["gen-cert", "--if-missing", "/certs"]
    volumes:
      - certs:/certs
  control:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    environment:
      PROBECTL_TLS_CERT_FILE: /front/tls.crt
      PROBECTL_IR_PUBLIC_KEY_DIR: /var/lib/probectl/ir-keys
    env_file:
      - path: ./control.env
        required: false
    volumes:
      - certs:/certs:ro
      - ${PROBECTL_TLS_DIR:-certs}:/front:ro
    ports:
      - "${PROBECTL_BIND_ADDR:-127.0.0.1}:8443:8443"
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: ["ALL"]
    security_opt:
      - no-new-privileges:true
volumes:
  certs: {}
YAML
  cat > "$tmp/deploy/compose/license.yml" <<'YAML'
services:
  control:
    environment:
      PROBECTL_LICENSE_FILE: /etc/probectl/license.json
    volumes:
      - ${PROBECTL_LICENSE_PATH:?set PROBECTL_LICENSE_PATH}:/etc/probectl/license.json:ro
YAML
  cat > "$tmp/deploy/compose/provider.yml" <<'YAML'
services:
  control:
    environment:
      PROBECTL_AUDIT_WORM_DIR: /var/lib/probectl/audit-worm
YAML
  cat > "$tmp/deploy/compose/agents.yml" <<'YAML'
services:
  control:
    environment:
      PROBECTL_AGENT_GRPC_ADDR: ":9443"
      PROBECTL_AGENT_TLS_CERT_FILE: /certs/tls.crt
      PROBECTL_AGENT_TLS_KEY_FILE: /certs/tls.key
      PROBECTL_AGENT_TLS_CA_FILE: /var/lib/probectl/agent-ca.crt
YAML
  cat > "$tmp/deploy/compose/dex-demo.yml" <<'YAML'
services:
  control:
    environment:
      PROBECTL_OIDC_CONNECT_ADDR: dex:5556
  dex:
    networks: [probectl]
YAML
  cat > "$tmp/docs/install.md" <<'MD'
The shipped compose stack has no mutable image default.
Public core images should pull anonymously. A 401 Unauthorized means package visibility needs repair.
An intentionally private mirror or partner-only package needs its own registry credentials.
Set `PROBECTL_IMAGE` to use a mirror.
Run `bash scripts/compose_image_preflight.sh` before compose up.
Set PROBECTL_TLS_DIR for a CA-issued certificate. Install a license with license.yml.
Other PROBECTL_* keys go in deploy/compose/control.env.
Run agent-ca init and agent-ca export, then enable agents.yml.
MD
  echo '# example' > "$tmp/deploy/compose/control.env.example"
  cat > "$tmp/deploy/compose/README.md" <<'MD'
Public core images should pull anonymously. A 401 means package visibility needs repair;
private mirrors need their own credentials.
Run `bash scripts/compose_image_preflight.sh` before compose up.
MD
  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:9.8.7@sha256:<release-digest>
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
PROBECTL_TLS_DIR=
PROBECTL_LICENSE_PATH=
ENV
  cat > "$tmp/Makefile" <<'MAKE'
PROBECTL_COMPOSE_OVERLAYS ?=
compose-prod-up: compose-prod-preflight
MAKE
  run_checks "$tmp"
  if [ "$fail" -ne 0 ]; then
    echo "SELFTEST FAILED: good fixture failed" >&2
    exit 1
  fi

  expect_fixture_failure() {
    local label="$1"
    fail=0
    if run_checks "$tmp" >/dev/null 2>&1; then
      echo "SELFTEST FAILED: $label fixture passed" >&2
      exit 1
    fi
  }

  # The public-image contract is itself a gate, not just incidental wording in
  # a fixture that also fails for unrelated Compose hardening omissions.
  cp "$tmp/docs/install.md" "$tmp/docs/install.good"
  sed '/Public core images should pull anonymously/d' "$tmp/docs/install.good" > "$tmp/docs/install.md"
  expect_fixture_failure "missing-public-core-guidance"
  mv "$tmp/docs/install.good" "$tmp/docs/install.md"
  cp "$tmp/deploy/compose/README.md" "$tmp/deploy/compose/README.good"
  sed '/private mirrors need their own credentials/d' "$tmp/deploy/compose/README.good" > "$tmp/deploy/compose/README.md"
  expect_fixture_failure "missing-private-mirror-guidance"
  mv "$tmp/deploy/compose/README.good" "$tmp/deploy/compose/README.md"
  cp "$tmp/deploy/compose/dex-demo.yml" "$tmp/deploy/compose/dex-demo.good"
  sed 's/networks: \[probectl\]/network_mode: "service:control"/' "$tmp/deploy/compose/dex-demo.good" > "$tmp/deploy/compose/dex-demo.yml"
  expect_fixture_failure "sign-in-in-the-network-of-control"
  mv "$tmp/deploy/compose/dex-demo.good" "$tmp/deploy/compose/dex-demo.yml"

  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  certgen:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    entrypoint: ["/bin/sh", "-c"]
    command: ["test -f /certs/tls.crt || /usr/local/bin/app gen-cert /certs"]
  control:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
YAML
  expect_fixture_failure "distroless-shell"

  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  postgres:
    volumes:
      - certs:/certs:ro
  certgen:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    command: ["gen-cert", "--if-missing", "/certs"]
    volumes:
      - certs:/certs
  control:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    environment:
      PROBECTL_TLS_CERT_FILE: /front/tls.crt
      PROBECTL_IR_PUBLIC_KEY_DIR: /var/lib/probectl/ir-keys
    env_file:
      - path: ./control.env
        required: false
    volumes:
      - certs:/certs:ro
      - ${PROBECTL_TLS_DIR:-certs}:/front:ro
    ports:
      - "${PROBECTL_BIND_ADDR:-127.0.0.1}:8443:8443"
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: ["ALL"]
    security_opt:
      - no-new-privileges:true
volumes:
  certs: {}
YAML

  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:9.8.6@sha256:<release-digest>
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
PROBECTL_TLS_DIR=
PROBECTL_LICENSE_PATH=
ENV
  expect_fixture_failure "wrong-version"

  # DPR-008: a hard-wired named certs volume must fail the contract.
  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:9.8.7@sha256:<release-digest>
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
PROBECTL_TLS_DIR=
PROBECTL_LICENSE_PATH=
ENV
  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  postgres:
    volumes:
      - certs:/certs:ro
  certgen:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    command: ["gen-cert", "--if-missing", "/certs"]
    volumes:
      - certs:/certs
  control:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    environment:
      PROBECTL_TLS_CERT_FILE: /front/tls.crt
      PROBECTL_IR_PUBLIC_KEY_DIR: /var/lib/probectl/ir-keys
    env_file:
      - path: ./control.env
        required: false
    volumes:
      - certs:/certs:ro
volumes:
  certs: {}
YAML
  expect_fixture_failure "hardwired-certs-volume"

  # DPR-006: a missing license overlay must fail the contract.
  cat > "$tmp/deploy/compose/probectl.yml" <<'YAML'
services:
  postgres:
    volumes:
      - certs:/certs:ro
  certgen:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    command: ["gen-cert", "--if-missing", "/certs"]
    volumes:
      - certs:/certs
  control:
    image: "${PROBECTL_IMAGE:?set PROBECTL_IMAGE}"
    environment:
      PROBECTL_TLS_CERT_FILE: /front/tls.crt
      PROBECTL_IR_PUBLIC_KEY_DIR: /var/lib/probectl/ir-keys
    env_file:
      - path: ./control.env
        required: false
    volumes:
      - certs:/certs:ro
      - ${PROBECTL_TLS_DIR:-certs}:/front:ro
    ports:
      - "${PROBECTL_BIND_ADDR:-127.0.0.1}:8443:8443"
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: ["ALL"]
    security_opt:
      - no-new-privileges:true
volumes:
  certs: {}
YAML
  mv "$tmp/deploy/compose/license.yml" "$tmp/deploy/compose/license.yml.off"
  expect_fixture_failure "missing-license-overlay"
  mv "$tmp/deploy/compose/license.yml.off" "$tmp/deploy/compose/license.yml"

  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:9.8.7
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
ENV
  expect_fixture_failure "tag-only"

  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
ENV
  expect_fixture_failure "missing-image"

  cat > "$tmp/deploy/compose/.env.example" <<'ENV'
# PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:9.8.7@sha256:<release-digest>
# PROBECTL_ALLOW_TAG_IMAGE=i-understand-this-is-mutable
PROBECTL_TLS_DIR=
PROBECTL_LICENSE_PATH=
ENV
  fail=0
  run_checks "$tmp"
  if [ "$fail" -ne 0 ]; then
    echo "SELFTEST FAILED: good fixture did not recover after negative cases" >&2
    exit 1
  fi

  # RTO-03 non-vacuity: the recovered fixture above is fully hardened. Removing
  # any single control hardening key — or widening the 8443 publish to all
  # interfaces — must make the contract fail.
  cp "$tmp/deploy/compose/probectl.yml" "$tmp/harden-good.yml"
  grep -v '^    read_only: true$' "$tmp/harden-good.yml" > "$tmp/deploy/compose/probectl.yml"
  expect_fixture_failure "control-not-read-only"
  grep -v '^    cap_drop: \["ALL"\]$' "$tmp/harden-good.yml" > "$tmp/deploy/compose/probectl.yml"
  expect_fixture_failure "control-no-cap-drop"
  grep -v '^    security_opt:$' "$tmp/harden-good.yml" | grep -v '^      - no-new-privileges:true$' > "$tmp/deploy/compose/probectl.yml"
  expect_fixture_failure "control-no-no-new-privileges"
  sed 's#- "${PROBECTL_BIND_ADDR:-127.0.0.1}:8443:8443"#- "8443:8443"#' "$tmp/harden-good.yml" > "$tmp/deploy/compose/probectl.yml"
  expect_fixture_failure "control-8443-all-interfaces"
  cp "$tmp/harden-good.yml" "$tmp/deploy/compose/probectl.yml"
  fail=0
  run_checks "$tmp"
  if [ "$fail" -ne 0 ]; then
    echo "SELFTEST FAILED: hardened fixture did not recover after RTO-03 negative cases" >&2
    exit 1
  fi

  echo "compose-image-contract SELFTEST: OK"
  exit 0
fi

run_checks "."
if [ "$fail" -ne 0 ]; then
  exit 1
fi
  echo "compose-image-contract: OK (public-core/private-mirror guidance matches the exact compose image)"
