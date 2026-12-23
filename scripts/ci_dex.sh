#!/usr/bin/env bash
#
# F22: a REAL OIDC identity provider for the integration lane. Starts Dex — the
# self-hosted reference IdP of docs/auth/self-hosted-idp.md, the same
# digest-pinned image as deploy/compose/dex-demo.yml — at
# https://localhost:5556/dex under a THROWAWAY test CA (2-day validity,
# generated per run, never committed), with one deployment client and
# password users for the two-tenant SSO and SCIM/ABAC receipts
# (internal/control/sso_real_idp_integration_test.go,
# internal/control/scim_abac_delegation_integration_test.go).
#
# The client secret is generated per run. The users' password hash is Dex's
# own published example (bcrypt of the word "password", from Dex's
# config-dev.yaml): a public test value, not a credential, and the container is
# bound to loopback.
#
# Exports PROBECTL_TEST_DEX_* via $GITHUB_ENV and writes the same lines to
# <dir>/env for a local `set -a; . <dir>/env; set +a`.
#
# Optional knobs for the black-box release-image e2e (test/e2e, TQ-03), whose
# control plane runs as a container on its own Docker network (all unset = the
# behavior above, unchanged):
#   PROBECTL_TEST_DEX_REDIRECT_URL  the callback URL the client registers
#                                   (default https://localhost:18443/auth/callback)
#   PROBECTL_TEST_DEX_NETWORK       a Docker network Dex also joins, so a
#                                   container on it reaches the issuer in-network
#   PROBECTL_TEST_DEX_HOST          the issuer's host name (default localhost):
#                                   Dex's network alias and a certificate SAN.
#                                   The host side still reaches 127.0.0.1 and
#                                   resolves the name to it itself.
#   PROBECTL_TEST_DEX_PORT          the issuer's port, in the container and on
#                                   loopback alike (default 5556), so a run does
#                                   not collide with another Dex on this host.
set -euo pipefail

dir="${1:-.ci-dex}"
mkdir -p "${dir}"
dir="$(cd "${dir}" && pwd)"
name="${PROBECTL_TEST_DEX_CONTAINER:-probectl-test-dex}"
redirect="${PROBECTL_TEST_DEX_REDIRECT_URL:-https://localhost:18443/auth/callback}"
host="${PROBECTL_TEST_DEX_HOST:-localhost}"
case "${host}" in *[!A-Za-z0-9.-]* | "") echo "PROBECTL_TEST_DEX_HOST must be a DNS name" >&2; exit 2 ;; esac
port="${PROBECTL_TEST_DEX_PORT:-5556}"
case "${port}" in *[!0-9]* | "") echo "PROBECTL_TEST_DEX_PORT must be a port number" >&2; exit 2 ;; esac
issuer="https://${host}:${port}/dex"
sans="DNS:localhost,IP:127.0.0.1"
if [ "${host}" != localhost ]; then sans="DNS:${host},${sans}"; fi

openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "${dir}/ca.key" -out "${dir}/ca.crt" -subj "/CN=probectl-ci-dex-ca" 2>/dev/null
openssl req -newkey rsa:2048 -nodes \
  -keyout "${dir}/server.key" -out "${dir}/server.csr" -subj "/CN=${host}" 2>/dev/null
openssl x509 -req -in "${dir}/server.csr" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" \
  -CAcreateserial -out "${dir}/server.crt" -days 2 \
  -extfile <(printf "subjectAltName=%s" "${sans}") 2>/dev/null
chmod 0644 "${dir}/server.crt" "${dir}/ca.crt"
chmod 0600 "${dir}/server.key" "${dir}/ca.key"

secret="$(openssl rand -hex 24)"
# GitHub prints GITHUB_ENV values in later step environment headers. Mask the
# per-run client secret before Docker or any following step can mention it.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  printf '::add-mask::%s\n' "$secret"
fi
hash='$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W'
user() { # email username userID
  printf '  - email: %s\n    hash: "%s"\n    username: %s\n    userID: %s\n' "$1" "${hash}" "$2" "$3"
}
{
  cat <<YAML
issuer: ${issuer}
storage:
  type: memory
web:
  https: 0.0.0.0:${port}
  tlsCert: /etc/dex/server.crt
  tlsKey: /etc/dex/server.key
oauth2:
  responseTypes: ["code"]
  skipApprovalScreen: true
expiry:
  idTokens: 1h
enablePasswordDB: true
staticClients:
  - id: probectl
    name: probectl integration
    secretEnv: DEX_CLIENT_SECRET
    redirectURIs:
      - ${redirect}
staticPasswords:
YAML
  user ada@acme.example ada 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a01
  user alice@acme.example alice 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a02
  user bob@globex.example bob 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a03
  user mallory@outside.example mallory 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a04
  user carla@acme.example carla 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a05
  user dan@acme.example dan 6a1f4f3e-5d64-4f0e-9b1c-2f8f1d0c1a06
} >"${dir}/config.yaml"

docker rm -f "${name}" >/dev/null 2>&1 || true
docker run -d --name "${name}" -p "127.0.0.1:${port}:${port}" \
  --user "$(id -u):$(id -g)" \
  -e DEX_CLIENT_SECRET="${secret}" \
  -v "${dir}:/etc/dex:ro" \
  ghcr.io/dexidp/dex@sha256:8499afd690c437f52301efd2b05b2455da5bd2dfc20332cd697dc9937f808462 \
  dex serve /etc/dex/config.yaml >/dev/null
if [ -n "${PROBECTL_TEST_DEX_NETWORK:-}" ]; then
  docker network connect --alias "${host}" "${PROBECTL_TEST_DEX_NETWORK}" "${name}"
fi

for i in $(seq 1 40); do
  if curl -fsS --cacert "${dir}/ca.crt" --resolve "${host}:${port}:127.0.0.1" "${issuer}/.well-known/openid-configuration" >/dev/null 2>&1; then
    break
  fi
  if [ "$i" = 40 ]; then
    echo "dex did not become ready" >&2
    docker logs "${name}" >&2
    exit 1
  fi
  sleep 1
done

{
  echo "PROBECTL_TEST_DEX_ISSUER=${issuer}"
  echo "PROBECTL_TEST_DEX_CA_FILE=${dir}/ca.crt"
  echo "PROBECTL_TEST_DEX_CERT_FILE=${dir}/server.crt"
  echo "PROBECTL_TEST_DEX_CLIENT_ID=probectl"
  echo "PROBECTL_TEST_DEX_CLIENT_SECRET=${secret}"
  echo "PROBECTL_TEST_DEX_REDIRECT_URL=${redirect}"
  echo "PROBECTL_TEST_DEX_PASSWORD=password"
} >"${dir}/env"
chmod 0600 "${dir}/env"
cat "${dir}/env" >>"${GITHUB_ENV:-/dev/null}"
echo "Dex up at ${issuer} (test CA ${dir}/ca.crt)"
