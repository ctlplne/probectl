#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Try probectl on this computer: one command brings up a console you can sign
# in to, two test agents at two made-up sites, and sample service traffic.
#
#   ./scripts/trial.sh          start it; run it again to pick up new code (keeps your data)
#   ./scripts/trial.sh token    print an API token for the CLI, the API or an MCP client
#   ./scripts/trial.sh browser  add an agent that renders pages in Chromium (a 4 GB image)
#   ./scripts/trial.sh stop     stop it and keep the data
#   ./scripts/trial.sh down     remove it with everything it stored
#
# LOCAL TRIAL ONLY. It is reachable from this computer alone; its message bus
# and certificate are evaluation ones (deploy/compose/eval.yml lists what is
# weakened and why). Its secrets are made here and kept in
# deploy/compose/.env.eval, readable by you only and ignored by git.
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

env_file=deploy/compose/.env.eval
email=demo@probectl.local
tenant=00000000-0000-0000-0000-000000000001
base=(docker compose --env-file "$env_file" -f deploy/compose/eval.yml)
stack=("${base[@]}" -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml -f deploy/compose/trial.yml)
project=(docker compose -p probectl-eval)
wait_ready() { "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps -e URL=/readyz viewer >/dev/null; }

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'trial: %s\n' "$*" >&2; exit 1; }
saved() { sed -n "s/^$1=//p" "$env_file" 2>/dev/null | tail -1 | tr -d "'"; }
keep() { [ -n "$(saved "$1")" ] || printf "%s='%s'\n" "$1" "$2" >> "$env_file"; }
sql() { "${base[@]}" exec -T postgres psql -U probectl -d "$1" -qtA -v ON_ERROR_STOP=1; }
control() { "${stack[@]}" exec -T -e PROBECTL_LOG_LEVEL=error control /usr/local/bin/app "$@"; }
# agent_id NAME: that agent's ID once it has enrolled, else empty.
agent_id() { printf "SELECT id FROM agents WHERE hostname='%s' AND status <> 'revoked' ORDER BY last_seen_at DESC NULLS LAST LIMIT 1;" "$1" | sql probectl; }
mint() { control mcp-token -user "$user" -name "$1" -expires-days "$2" | tail -1; }
# api METHOD PATH [JSON]: uses $setup, a token that travels on stdin, never in a command line.
api() {
  printf 'Authorization: Bearer %s\n' "$setup" | "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps --entrypoint curl viewer \
    -fsS --max-time 20 --cacert /certs/ca.crt -H @- -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:8443$2" ${3:+--data "$3"}
}
add_test() { api POST /v1/tests "$1" >/dev/null || die "a first test could not be created. Sign in and add one under Targets & Tests."; }
running() { [[ $'\n'"$("${project[@]}" ps --status running --services 2>/dev/null)"$'\n' == *$'\n'"$1"$'\n'* ]]; }
# enroll NAME: gives that agent a one-time token, unless it already has an identity.
enroll() {
  [ -z "$(agent_id "$1")" ] || return 0
  say "Enrolling the $1 agent"
  # An identity kept from an earlier trial is signed by an authority that is gone.
  "${stack[@]}" --profile trial-agents --profile trial-browser rm -sf "agent-$1" >/dev/null 2>&1 || true
  docker volume rm "probectl-eval_agent-$1" >/dev/null 2>&1 || true
  local token
  token="$(control enroll-token -tenant "$tenant" -name "trial-$1" | grep -oE 'pjt_[A-Za-z0-9_-]+' | tail -1)"
  [ -n "$token" ] || die "could not mint a join token for the $1 agent"
  export "PROBECTL_TRIAL_TOKEN_$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')=$token"
  fresh="$fresh $1"
}
# enrolled: waits until every agent enrolled in this run is registered.
enrolled() {
  local name
  for name in $fresh; do
    for _ in $(seq 1 30); do [ -z "$(agent_id "$name")" ] || continue 2; sleep 2; done
    die "the $name agent did not enroll. Its log: docker compose -p probectl-eval logs agent-$name"
  done
}
fresh=

command -v docker >/dev/null || die "Docker is not installed. See https://docs.docker.com/get-docker/"
docker info >/dev/null 2>&1 || die "Docker is installed but not running. Start it and try again."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is needed (the 'docker compose' command)."

command="${1:-up}"
case "$command" in
  up) ;;
  stop) "${project[@]}" stop; echo "Stopped. Your data is kept: ./scripts/trial.sh starts it again."; exit 0 ;;
  down) "${project[@]}" down -v --remove-orphans; echo "Removed the trial and everything it stored."; exit 0 ;;
  token)
    running control || die "the trial is not running. Start it with ./scripts/trial.sh"
    user="$(printf "SELECT id FROM users WHERE email='%s';" "$email" | sql probectl)"
    mint trial 7
    exit 0 ;;
  browser) running control || die "the trial is not running. Start it with ./scripts/trial.sh" ;;
  *) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
command -v openssl >/dev/null || die "openssl is needed to make this trial's secrets."

ui_port="${PROBECTL_EVAL_UI_PORT:-8443}"
dex_port="${PROBECTL_EVAL_DEX_PORT:-5556}"
if ! running control; then
  for pair in "$ui_port:PROBECTL_EVAL_UI_PORT=8444" "$dex_port:PROBECTL_EVAL_DEX_PORT=5557"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/${pair%%:*}") 2>/dev/null; then
      die "port ${pair%%:*} is already in use. Pick another, for example: ${pair#*:} ./scripts/trial.sh"
    fi
  done
fi

# Every secret is made once and reused: the envelope key unlocks the agent
# certificate authority already in the database, and new sign-in secrets would
# end your session.
umask 077
touch "$env_file"
chmod 600 "$env_file"
keep PROBECTL_EVAL_ENVELOPE_KEY "$(openssl rand -base64 32)"
keep PROBECTL_SESSION_HMAC_KEY "$(openssl rand -hex 32)"
keep DEX_CLIENT_SECRET "$(openssl rand -hex 32)"
keep PROBECTL_TRIAL_PASSWORD "$(openssl rand -hex 6)"

if [ -z "$(saved DEX_DEMO_PASSWORD_HASH)" ]; then
  # The sign-in service wants a bcrypt hash. The trial's own Postgres makes it,
  # so there is nothing extra to install.
  say "Preparing sign-in"
  "${base[@]}" up -d --wait postgres
  hash="$(printf "CREATE EXTENSION IF NOT EXISTS pgcrypto;\nSELECT crypt('%s', gen_salt('bf', 10));\n" \
    "$(saved PROBECTL_TRIAL_PASSWORD)" | sql postgres 2>/dev/null | tail -1)"
  [[ "$hash" == \$2a\$10\$* ]] || die "could not prepare the sign-in password"
  keep DEX_DEMO_PASSWORD_HASH "$hash"
fi

agents=(agent-hq agent-branch)
if [ "$command" = browser ] || { running postgres && [ -n "$(agent_id browser)" ]; }; then agents+=(agent-browser); fi

say "Building probectl from this checkout. The first time, this can take 10 minutes or more"
"${stack[@]}" --profile trial-agents --profile trial-browser build control ebpf-agent "${agents[@]}"
say "Starting it"
"${stack[@]}" up -d
wait_ready || die "probectl did not become ready. Its log: docker compose -p probectl-eval logs control"
user="$(control bootstrap-admin -email "$email" -display-name "Trial admin" | sed -n 's/.*(user \([0-9a-f-]*\).*/\1/p')"
[ -n "$user" ] || die "could not make $email an administrator"

for name in "${agents[@]}"; do enroll "${name#agent-}"; done
"${stack[@]}" --profile trial-agents --profile trial-browser up -d --no-deps "${agents[@]}"
enrolled

if [ -n "$fresh" ]; then
  say "Creating the first tests"
  setup="$(mint trial-setup 1)"
  if [[ "$fresh" == *branch* ]]; then
    add_test '{"name":"Branch to HQ","type":"agent","target":"'"$(agent_id hq)"'","interval_seconds":30,"enabled":true,"params":{"source_agents":"'"$(agent_id branch)"'","direction":"both","allow_private_targets":"true"}}'
    add_test '{"name":"Example website","type":"http","target":"https://example.com/","interval_seconds":30,"enabled":true}'
    add_test '{"name":"Example name lookup","type":"dns","target":"example.com","interval_seconds":30,"enabled":true}'
  fi
  if [[ "$fresh" == *browser* ]]; then
    add_test '{"name":"Example page, rendered","type":"browser","target":"https://example.com/","interval_seconds":60,"timeout_seconds":60,"enabled":true,"params":{"browser_driver":"browser"}}'
  fi
  for _ in $(seq 1 45); do [[ "$(api GET /v1/results/latest)" == *'"result_id"'* ]] && break; sleep 2; done
fi

cat <<TEXT

probectl is running.

  Open       https://localhost:$ui_port/ui/
  Sign in    $email
  Password   $([ -t 1 ] && saved PROBECTL_TRIAL_PASSWORD || echo "PROBECTL_TRIAL_PASSWORD in $env_file")

Your browser will warn that it does not know this site's certificate, once here
and once at sign-in: the trial made its own. Continue past it for localhost.

Two agents, hq and branch, test each other and example.com. The service map
shows sample traffic, not yours.

  ./scripts/trial.sh token    an API token for the CLI, the API or an MCP client
  ./scripts/trial.sh stop     stop it and keep the data
  ./scripts/trial.sh down     remove it with everything it stored
TEXT
