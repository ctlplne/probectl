#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Installer lab: a published control-plane image, systemd "branch hosts" and a
# Linux deployment controller, all as local containers on one private Docker
# network. It exists to run `probectl install` end to end against RELEASED
# artifacts: cold one-site install, a 100-site rollout in waves, failed hosts,
# recovery, upgrade and air-gap. See README.md.
#
#   lab.sh control 0.7.4      start the published control plane + agent listener
#   lab.sh images             build the site and controller images
#   lab.sh sites 100          start site-001..site-100 (debian; every 10th rocky)
#   lab.sh controller         start the controller with the lab directory at /lab
#   lab.sh airgap 3           start air-001..air-003 and a second controller on an
#                             internal network with no route out; the control plane joins it
#   lab.sh destroy            remove everything the lab created
#
# Two settings make the WHOLE lab an air gap, control plane included:
#   PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE=<extracted air-gap bundle>/images/probectl-control_linux_<arch>.tar
#       load the control-plane image from that archive; no registry is asked
#   PROBECTL_INSTALL_LAB_AIRGAP=1
#       the lab network is --internal (no route out, no published ports)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
LAB="${PROBECTL_INSTALL_LAB_DIR:?set PROBECTL_INSTALL_LAB_DIR to a private scratch directory}"
PROJECT="${PROBECTL_INSTALL_LAB_PROJECT:-probectl-install-lab}"
NET="${PROJECT}_probectl"
CONTROL_ARCHIVE="${PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE:-}"
AIRGAP="${PROBECTL_INSTALL_LAB_AIRGAP:-0}"
TENANT="00000000-0000-0000-0000-000000000001"
mkdir -p "$LAB" "$LAB/ssh"
chmod 700 "$LAB"

compose() {
  docker compose -p "$PROJECT" --env-file "$LAB/.env" -f "$repo/deploy/compose/probectl.yml" -f "$LAB/lab.yml" "$@"
}

write_overlay() { # <listener: on|off>
  {
    echo "services:"
    echo "  control:"
    if [ "$1" = on ]; then
      echo "    environment:"
      echo '      PROBECTL_AGENT_GRPC_ADDR: ":9443"'
      echo "      PROBECTL_AGENT_TLS_CERT_FILE: /certs/tls.crt"
      echo "      PROBECTL_AGENT_TLS_KEY_FILE: /certs/tls.key"
      echo "      PROBECTL_AGENT_TLS_CA_FILE: /var/lib/probectl/agent-ca.crt"
    fi
    if [ "$AIRGAP" = 1 ]; then
      echo "    pull_policy: never"
      echo "    ports: !reset []"
      echo "networks:"
      echo "  probectl:"
      echo "    internal: true"
    else
      echo "    ports: !override"
      echo '      - "127.0.0.1:28443:8443"'
    fi
  } > "$LAB/lab.yml"
}

# load_control_archive <version>: load the control-plane image from an air-gap
# bundle's archive and print the reference it was loaded under. The archive was
# checked against the bundle's signed ledger by `install bundle verify`; this
# also refuses an image built for another architecture than this Docker host.
load_control_archive() {
  local version="$1" ref arch host
  ref="$(docker load -i "$CONTROL_ARCHIVE" | sed -n 's/^Loaded image: //p' | tail -1)"
  [ "$ref" = "ghcr.io/ctlplne/probectl-control:${version}" ] || {
    echo "lab: ${CONTROL_ARCHIVE} loaded '${ref:-nothing}', not ghcr.io/ctlplne/probectl-control:${version}" >&2; exit 1; }
  arch="$(docker image inspect "$ref" --format '{{.Architecture}}')"
  host="$(docker info --format '{{.Architecture}}')"
  case "$host" in x86_64) host=amd64 ;; aarch64) host=arm64 ;; esac
  [ "$arch" = "$host" ] || { echo "lab: ${ref} is ${arch}; this Docker host is ${host}" >&2; exit 1; }
  echo "$ref"
}

cmd_control() {
  local version="${1:?version, e.g. 0.7.4}" image
  if [ -n "$CONTROL_ARCHIVE" ]; then
    image="$(load_control_archive "$version")"
  else
    image="ghcr.io/ctlplne/probectl-control:${version}@$(docker buildx imagetools inspect "ghcr.io/ctlplne/probectl-control:${version}" --format '{{.Manifest.Digest}}')"
  fi
  if [ ! -f "$LAB/.env" ]; then
    umask 077
    {
      echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
      echo "POSTGRES_APP_PASSWORD=$(openssl rand -hex 24)"
      echo "POSTGRES_KEY_PASSWORD=$(openssl rand -hex 24)"
      echo "PROBECTL_SESSION_HMAC_KEY=$(openssl rand -hex 32)"
      echo "PROBECTL_TLS_HOSTS=localhost,127.0.0.1,control"
      echo "PROBECTL_BIND_ADDR=127.0.0.1"
      echo "PROBECTL_AUTH_MODE=session"
    } > "$LAB/.env"
  fi
  grep -v '^PROBECTL_IMAGE=' "$LAB/.env" > "$LAB/.env.next"
  echo "PROBECTL_IMAGE=${image}" >> "$LAB/.env.next"
  mv "$LAB/.env.next" "$LAB/.env"
  if [ ! -f "$LAB/agent-ca.done" ]; then
    write_overlay off
    compose up -d --wait control
    mkdir -p -m 700 "$LAB/private"
    # The root key prints once; the lab keeps it only in its private directory.
    compose exec -T control /usr/local/bin/app agent-ca init -if-missing -print-key > "$LAB/private/agent-ca-root.txt" 2>&1
    compose exec -T control /usr/local/bin/app agent-ca export /var/lib/probectl/agent-ca.crt >/dev/null
    touch "$LAB/agent-ca.done"
  fi
  write_overlay on
  compose up -d --wait control
  compose cp control:/certs/ca.crt "$LAB/control-ca.pem" >/dev/null
  if [ ! -s "$LAB/private/api-token" ]; then
    compose exec -T control /usr/local/bin/app bootstrap-admin -tenant "$TENANT" -email operator@lab.example >/dev/null
    local user
    user="$(compose exec -T postgres psql -U probectl -d probectl -At \
      -c "SELECT id FROM users WHERE tenant_id = '${TENANT}'::uuid AND email = 'operator@lab.example' LIMIT 1;")"
    [ -n "$user" ] || { echo "lab: no operator user row" >&2; exit 1; }
    compose exec -T -e PROBECTL_LOG_LEVEL=error control /usr/local/bin/app mcp-token \
      -tenant "$TENANT" -user "$user" -name install-lab > "$LAB/private/api-token"
    chmod 600 "$LAB/private/api-token"
  fi
  echo "lab: control plane ${version} is up; tenant ${TENANT}; CA at $LAB/control-ca.pem"
}

# ensure_key makes the lab's SSH key once: sites trust it and the controller uses it.
ensure_key() {
  [ -f "$LAB/ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$LAB/ssh/id_ed25519" -C probectl-install-lab
}

# trust_key writes the lab key into a site host as root-owned authorized_keys.
# A bind mount would keep the Docker host user's ownership on Linux, and sshd
# refuses an authorized_keys file that root does not own.
trust_key() {
  docker exec -i "$1" sh -c 'install -d -m 700 /root/.ssh && cat > /root/.ssh/authorized_keys &&
    chown root:root /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys' < "$LAB/ssh/id_ed25519.pub"
}

cmd_images() {
  docker build -q -t probectl-install-lab-site:debian --target debian -f "$here/site.Dockerfile" "$here"
  docker build -q -t probectl-install-lab-site:rocky --target rocky -f "$here/site.Dockerfile" "$here"
  docker build -q -t probectl-install-lab-controller -f "$here/controller.Dockerfile" "$here"
  # The packages come from the distributions' current repositories, as on a
  # customer's host. Say which ones this run got.
  docker run --rm --entrypoint dpkg-query probectl-install-lab-site:debian -W > "$LAB/packages-debian.txt"
  docker run --rm --entrypoint rpm probectl-install-lab-site:rocky -qa > "$LAB/packages-rocky.txt"
  docker run --rm --entrypoint dpkg-query probectl-install-lab-controller -W > "$LAB/packages-controller.txt"
}

cmd_sites() {
  local count="${1:?site count}" i name image
  ensure_key
  for i in $(seq 1 "$count"); do
    name="$(printf 'site-%03d' "$i")"
    docker inspect "${PROJECT}-${name}" >/dev/null 2>&1 && continue
    image=probectl-install-lab-site:debian
    [ $((i % 10)) -eq 0 ] && image=probectl-install-lab-site:rocky
    docker run -d --name "${PROJECT}-${name}" --hostname "$name" --network "$NET" --network-alias "$name" \
      --label "probectl.install.lab=${PROJECT}" --privileged --cgroupns=private \
      --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
      --memory 192m "$image" >/dev/null
    trust_key "${PROJECT}-${name}"
  done
  echo "lab: ${count} site hosts are running on ${NET}"
}

cmd_controller() {
  ensure_key
  docker rm -f "${PROJECT}-controller" >/dev/null 2>&1 || true
  docker run -d --name "${PROJECT}-controller" --hostname controller --network "$NET" \
    --label "probectl.install.lab=${PROJECT}" -v "$LAB:/lab" probectl-install-lab-controller >/dev/null
  docker exec "${PROJECT}-controller" sh -c 'mkdir -p -m 700 /root/.ssh && cp /lab/ssh/id_ed25519 /root/.ssh/ && chmod 600 /root/.ssh/id_ed25519'
  echo "lab: controller is running; enter with: docker exec -it ${PROJECT}-controller bash"
}

# An "internal" Docker network has no gateway to the outside: nothing on it can
# reach a registry, a package mirror, Sigstore or GitHub. The control plane is
# attached to it under the same name, so the only things a site can reach are
# the control plane and the controller.
cmd_airgap() {
  local count="${1:?site count}" i name image air="${PROJECT}_airgap"
  ensure_key
  docker network inspect "$air" >/dev/null 2>&1 || docker network create --internal --label "probectl.install.lab=${PROJECT}" "$air" >/dev/null
  docker network connect --alias control "$air" "${PROJECT}-control-1" 2>/dev/null || true
  for i in $(seq 1 "$count"); do
    name="$(printf 'air-%03d' "$i")"
    docker inspect "${PROJECT}-${name}" >/dev/null 2>&1 && continue
    image=probectl-install-lab-site:debian
    [ $((i % 3)) -eq 0 ] && image=probectl-install-lab-site:rocky
    docker run -d --name "${PROJECT}-${name}" --hostname "$name" --network "$air" --network-alias "$name" \
      --label "probectl.install.lab=${PROJECT}" --privileged --cgroupns=private \
      --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
      --memory 192m "$image" >/dev/null
    trust_key "${PROJECT}-${name}"
  done
  docker inspect "${PROJECT}-airgap-controller" >/dev/null 2>&1 || docker run -d --name "${PROJECT}-airgap-controller" \
    --hostname airgap-controller --network "$air" \
    --label "probectl.install.lab=${PROJECT}" -v "$LAB:/lab" probectl-install-lab-controller >/dev/null
  docker cp "$LAB/ssh/id_ed25519" "${PROJECT}-airgap-controller:/root/.ssh-key"
  docker exec "${PROJECT}-airgap-controller" install -D -m 600 /root/.ssh-key /root/.ssh/id_ed25519
  echo "lab: ${count} air-gapped site hosts and ${PROJECT}-airgap-controller are running on ${air} (no route out)"
}

cmd_destroy() {
  docker ps -aq --filter "label=probectl.install.lab=${PROJECT}" | xargs -r docker rm -f >/dev/null
  docker network rm "${PROJECT}_airgap" >/dev/null 2>&1 || true
  [ -f "$LAB/.env" ] && [ -f "$LAB/lab.yml" ] && compose down -v >/dev/null 2>&1 || true
  echo "lab: removed project ${PROJECT}"
}

case "${1:-}" in
  control|images|sites|controller|airgap|destroy) c="$1"; shift; "cmd_$c" "$@" ;;
  *) sed -n '3,23p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
