#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Try probectl on this computer: one command brings up a console you can sign
# in to, two test agents at two made-up sites, and sample service traffic.
#
#   ./scripts/trial.sh          start it; run it again after an update (keeps your data)
#   ./scripts/trial.sh token    print an API token for the CLI, the API or an MCP client
#   ./scripts/trial.sh cli ...  run the command line on it, such as: cli test list
#   ./scripts/trial.sh mcp      connect an AI app to it: the command that the app starts
#   ./scripts/trial.sh samples  add routers, a laptop and a shop that send sample data
#   ./scripts/trial.sh browser  add an agent that renders pages in Chromium (a 4 GB image)
#   ./scripts/trial.sh stop     stop it and keep the data
#   ./scripts/trial.sh down     remove it with everything it stored; down --images removes its images too
#
# LOCAL TRIAL ONLY. It is reachable from this computer alone; its message bus
# and certificate are evaluation ones (deploy/compose/eval.yml lists what is
# weakened and why). Its secrets are made here and kept in
# deploy/compose/.env.eval, readable by you only and ignored by git.
set -euo pipefail
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin" # an AI app starts this without the PATH of a shell
me="${PROBECTL_TRIAL_COMMAND:-./scripts/trial.sh}" # what to type: the download of a release has a shorter way in
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

env_file=deploy/compose/.env.eval
email=demo@probectl.local
tenant=00000000-0000-0000-0000-000000000001
base=(docker compose --env-file "$env_file" -f deploy/compose/eval.yml)
stack=("${base[@]}" -f deploy/compose/eval-synthetic.yml -f deploy/compose/eval-sso.yml -f deploy/compose/trial.yml)
project=(docker compose -p probectl-eval)
samples=(sample-router-hq sample-router-branch sample-exporter-hq sample-exporter-branch sample-web sample-reader sample-partner sample-flows sample-devices sample-laptop sample-shop)
ready() { "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps -e URL=/readyz viewer >/dev/null; }
# restarts: how often Docker has started the control plane again since somebody did.
restarts() { docker inspect -f '{{.RestartCount}}' "$("${project[@]}" ps -aq control)" 2>/dev/null || echo 0; }
# wait_ready: nothing can join a container while it restarts. The control plane does so until its
# database is back, and for ever over a setting that it refuses: after four more times it is that.
wait_ready() {
  local first now
  first="$(restarts)"
  for _ in $(seq 1 40); do
    now="$(restarts)"
    sleep 3
    if running control && [ "$(restarts)" = "$now" ] && ready 2>/dev/null; then return 0; fi
    [ "$now" -lt $((first + 4)) ] || return 1
  done
  return 1
}

# parts_answer: waits until the metrics store and the sign-in service answer, each under its own name.
parts_answer() {
  printf 'user = "server:%s"\n' "$(saved PROBECTL_TRIAL_METRICS_PASSWORD)" |
    "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps --entrypoint curl viewer -fsS --fail-early \
      --retry 20 --retry-delay 2 --retry-connrefused --cacert /certs/ca.crt -K - -o /dev/null https://metrics:9090/-/ready \
      --next -fsS --retry 20 --retry-delay 2 --retry-connrefused --cacert /certs/ca.crt -o /dev/null \
      --connect-to "localhost:$dex_port:dex:$dex_port" "https://localhost:$dex_port/dex/.well-known/openid-configuration" 2>/dev/null
}

# renew_certificate: a trial from before v0.7.15 has a certificate that does not name its metrics store, and
# nothing changes one. Its parts go first, once, and are made again from what is kept.
renew_certificate() {
  local control parts
  control="$("${project[@]}" ps -aq control 2>/dev/null)" || return 0
  [ -n "$control" ] || return 0
  ! docker cp "$control:/certs/tls.crt" - 2>/dev/null | tar -xO 2>/dev/null | openssl x509 -noout -text 2>/dev/null | grep 'DNS:metrics' >/dev/null || return 0
  parts="$(docker ps -aq --filter volume=probectl-eval_certs)"
  [ -z "$parts" ] || xargs docker rm -f <<< "$parts" >/dev/null
  docker volume rm probectl-eval_certs >/dev/null
}

# remake_sites: Docker cannot change a network. Compose would make a new one under the running sites, and give them
# other addresses than those they know each other by. So the parts of the sites go first, once. They hold no data.
remake_sites() {
  local net mode parts
  for net in probectl-eval_trial-hq probectl-eval_trial-branch probectl-eval_trial-wan; do
    # Docker also prints an empty line for a network that is not there, so what it prints does not tell.
    mode="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}' "$net" 2>/dev/null)" || continue
    [ "$mode" != routed ] || continue
    parts="$(docker ps -aq --filter "network=$net")"
    [ -z "$parts" ] || xargs docker rm -f <<< "$parts" >/dev/null
    docker network rm "$net" >/dev/null
  done
}

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { said=1; printf 'trial: %s\n' "$*" >&2; exit 1; }
# The release whose finished images belong to these files, or nothing. A download of a release names it
# in a file, and a clean checkout at a release's tag is that release. Every other checkout builds its own
# code. PROBECTL_TRIAL_RELEASE=0.7.11 asks for that release, and with nothing after the = for a build.
release_here() {
  cat deploy/compose/release 2>/dev/null && return 0
  git diff --quiet HEAD 2>/dev/null && git describe --exact-match --tags --match 'v[0-9]*' 2>/dev/null || true
}
release="${PROBECTL_TRIAL_RELEASE-$(release_here)}"
release="${release#v}"
# download COMPONENT...: its image of that release, under the name that the compose files use.
download() {
  local part image
  for part in "$@"; do
    image="ghcr.io/ctlplne/$part:$release"
    docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >&2 ||
      die "could not download $image. Check the connection and run it again."
    [ "$part" != probectl ] || part=probectl-cli
    docker tag "$image" "$part-eval:dev"
  done
}
# not_started: ends with what the control plane said last. A setting that it refuses is named there.
not_started() {
  echo >&2
  "${project[@]}" logs --no-log-prefix --tail 20 control 2>/dev/null | cut -c1-600 | uniq | tail -5 >&2
  [ ! -f deploy/compose/trial.env ] || echo "trial: your own settings are in $PWD/deploy/compose/trial.env" >&2
  die "probectl did not start. Above is what it said last. All of it: docker compose -p probectl-eval logs control"
}
# unforeseen: a command that fails ends this script with that command's own words, and they name no way on.
unforeseen() {
  [ "$1" -ne 0 ] && [ -z "${said:-}" ] || return 0
  printf '\n%s\n' "trial: this did not finish. The lines above say what went wrong." >&2
  echo "  $me       tries again and goes on where it stopped. Your data is kept" >&2
  echo "  $me down  removes the trial and everything it stored, for a new start" >&2
  echo "  Still stuck? Look for it, or tell us: https://github.com/ctlplne/probectl/issues" >&2
}
saved() { sed -n "s/^$1=//p" "${2:-$env_file}" 2>/dev/null | tail -1 | tr -d "'"; }
keep() { [ -n "$(saved "$1")" ] || printf "%s='%s'\n" "$1" "$2" >> "$env_file"; }
# go_on: a computer has one trial, and the folder that started it holds the keys to its data. The same
# download in another folder goes on with that trial, because with keys of its own it could not read it.
go_on() {
  local key=PROBECTL_EVAL_ENVELOPE_KEY first home theirs=
  # The folder of the database goes first: a later one may have tried with keys of its own, and failed.
  first="$(folders --filter label=com.docker.compose.service=postgres)"
  while [ -z "$theirs" ] && IFS= read -r home; do
    theirs="$(saved "$key" "$home/.env.eval" || true)"
  done <<< "$first"$'\n'"$(folders)"
  if [ -n "$theirs" ] && [ "$theirs" != "$(saved "$key")" ]; then
    say "This computer has a trial from ${home%/deploy/compose} already. Going on with that one" >&2
    (umask 077 && cp "$home/.env.eval" "$env_file.new")
    mv "$env_file.new" "$env_file"
    [ -e deploy/compose/trial.env ] || cp -p "$home/trial.env" deploy/compose/ 2>/dev/null || true
    cp -Rn "$home/trial-files/." deploy/compose/trial-files/ 2>/dev/null || true
  elif [ -z "$theirs$(saved "$key")" ] && [ -n "$(docker volume ls -q --filter 'name=^probectl-eval_pgdata$')" ]; then
    die "this computer has the data of an earlier trial, but its keys are not here. They were in ${first:-the folder that started it}.
Start it from there, or remove that data and start again: $me down"
  fi
}
# images: what the trial runs on, as far as it is on this computer, also from before an update.
images() {
  { sed -nE 's/^ *image: *([^ ]+).*/\1/p' deploy/compose/eval.yml deploy/compose/eval-synthetic.yml deploy/compose/eval-sso.yml deploy/compose/trial.yml deploy/compose/trial-samples.yml
    docker images --format '{{.Repository}}:{{.Tag}}' | sed -nE 's#^((ghcr\.io/ctlplne/probectl[a-z-]*:|probectl-[a-z-]+-eval:).*)$#\1#p'; } | sort -u |
    while IFS= read -r image; do ! docker image inspect "$image" >/dev/null 2>&1 || echo "$image"; done
}
# folders [FILTER]: where the parts of the trial were started from.
folders() { docker ps -a --filter label=com.docker.compose.project=probectl-eval "$@" --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u; }
# forget_samples: the sample senders' IDs and tokens, and those of the command line and an AI app,
# name rows of this trial's database, so they go when it goes. Kept, the next trial would refuse
# all that uses them.
forget_samples() {
  [ -f "$env_file" ] || return 0
  (umask 077 && grep -vE '^PROBECTL_TRIAL_((FLOW|DEVICE|LAPTOP)_ID|(OTLP|FLOW|DEVICE|CLI|MCP)_TOKEN)=' "$env_file" > "$env_file.new" || true)
  mv "$env_file.new" "$env_file"
}
sql() { "${base[@]}" exec -T postgres psql -U probectl -d "$1" -qtA -v ON_ERROR_STOP=1; }
control() { "${stack[@]}" exec -T -e PROBECTL_LOG_LEVEL=error control /usr/local/bin/app "$@"; }
# agent_id NAME: that agent's ID once it has enrolled, else empty.
agent_id() { printf "SELECT id FROM agents WHERE hostname='%s' AND status <> 'revoked' ORDER BY last_seen_at DESC NULLS LAST LIMIT 1;" "$1" | sql probectl; }
admin() { printf "SELECT id FROM users WHERE email='%s';" "$email" | sql probectl; }
mint() { control mcp-token -user "$user" -name "$1" -expires-days "$2" | tail -1; }
# own_token KEY NAME: makes a token of the trial's administrator once, for a year, and keeps it as KEY.
own_token() {
  [ -n "$(saved "$1")" ] && return 0
  user="$(admin)"
  keep "$1" "$(mint "$2" 365)"
}
# api METHOD PATH [JSON]: uses $setup. The token and the body, which can hold another
# one, travel on stdin, never in a command line.
api() {
  { printf 'header = "Authorization: Bearer %s"\n' "$setup"
    [ -z "${3:-}" ] || printf 'data = "%s"\n' "$(printf '%s' "$3" | sed 's/[\\"]/\\&/g')"
  } | "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps --entrypoint curl viewer \
    -fsS --max-time 20 --cacert /certs/ca.crt -K - -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:8443$2"
}
field() { sed -n 's/.*"'"$1"'": *"\([^"]*\)".*/\1/p' | head -1; }
# collector NAME PLANE KEY: registers a sample collector once and keeps its ID as KEY.
collector() {
  [ -z "$(saved "$3")" ] || return 0
  local token id
  token="$(api POST /v1/agents/enroll-tokens '{"name":"'"$1"'"}' | field token)"
  id="$(api POST /v1/collectors/register '{"token":"'"$token"'","plane":"'"$2"'","hostname":"'"$1"'"}' | field agent_id)"
  [ -n "$id" ] || die "the $1 collector could not be registered"
  keep "$3" "$id"
}
# work_token KEY NAME SCOPE: a token for a sample collector that can do that one thing.
work_token() {
  [ -n "$(saved "$1")" ] ||
    keep "$1" "$(api POST /v1/api-tokens '{"name":"'"$2"'","scopes":["'"$3"'"],"expires_in_hours":8760}' | field token)"
}
# sample_change TITLE: tells probectl of a change at the site that the first web test asks, signed as a
# deploy tool would. A test of a page there that fails later finds it among the suspects.
sample_change() {
  local ts body
  ts="$(date +%s)"
  body='{"title":"'"$1"'","kind":"deploy","target":"example.com"}'
  { printf 'header = "X-Probectl-Signature: sha256=%s"\n' "$(printf '%s.%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$(saved PROBECTL_TRIAL_CHANGE_SECRET)" | sed 's/^.*= *//')"
    printf 'data = "%s"\n' "$(printf '%s' "$body" | sed 's/[\\"]/\\&/g')"
  } | "${stack[@]}" --progress quiet --profile tools run --rm -T --no-deps --entrypoint curl viewer -fsS --max-time 20 --cacert /certs/ca.crt -K - \
    -H 'Content-Type: application/json' -H "X-Probectl-Timestamp: $ts" -H "X-Probectl-Delivery: sample-$ts" https://127.0.0.1:8443/ingest/changes/generic/sample-shop >/dev/null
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
case "$command" in stop | down) ;; *) go_on ;; esac
case "$command" in
  up) ;;
  stop) "${project[@]}" stop; echo "Stopped. Your data is kept: $me starts it again."; exit 0 ;;
  down)
    "${project[@]}" down -v --remove-orphans
    forget_samples
    echo "Removed the trial and everything it stored."
    # An agent that reports to another server is none of this trial's business.
    here="PROBECTL_AGENT_ENROLL_SERVER=https://localhost:$(saved PROBECTL_EVAL_UI_PORT)"
    own="$(docker ps -a --format '{{.Names}} {{.Image}}' | sed -nE 's#^([^ ]+) .*/probectl-(browser-)?agent(:.*)?$#\1#p' |
      while IFS= read -r one; do ! docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$one" | grep -xF "$here" >/dev/null || printf '%s ' "$one"; done)"
    [ -z "$own" ] || echo "An agent that you added runs on. To remove it: docker rm -f ${own% }"
    kept="$(images)"
    if [ "${2:-}" = --images ]; then
      [ -z "$kept" ] || xargs docker image rm <<< "$kept" >/dev/null || true # one that something else uses stays
      echo "Removed its images too. What is left is this folder: $PWD"
    elif [ -n "$kept" ]; then
      echo "Its images stay on this computer for the next time. To remove them too: $me down --images"
    fi
    exit 0 ;;
  token)
    running control || die "the trial is not running. Start it with $me"
    user="$(admin)"
    mint trial 7
    exit 0 ;;
  mcp)
    running control || die "the trial is not running. Start it with $me"
    own_token PROBECTL_TRIAL_MCP_TOKEN trial-mcp
    PROBECTL_MCP_TOKEN="$(saved PROBECTL_TRIAL_MCP_TOKEN)" exec "${stack[@]}" exec -T -e PROBECTL_MCP_TOKEN control /usr/local/bin/app mcp-stdio ;;
  cli)
    running control || die "the trial is not running. Start it with $me"
    shift
    if [ -n "$release" ]; then
      download probectl
    else
      docker image inspect probectl-cli-eval:dev >/dev/null 2>&1 || say "Compiling the command line. This happens once" >&2
      docker build -q -t probectl-cli-eval:dev --build-arg COMPONENT=probectl -f deploy/docker/Dockerfile . >/dev/null ||
        die "the command line could not be built. See: docker build --build-arg COMPONENT=probectl -f deploy/docker/Dockerfile ."
    fi
    own_token PROBECTL_TRIAL_CLI_TOKEN trial-cli
    PROBECTL_API_TOKEN="$(saved PROBECTL_TRIAL_CLI_TOKEN)" exec docker run --rm -i \
      --network "container:$("${project[@]}" ps -q control)" -v probectl-eval_certs:/certs:ro \
      -e PROBECTL_API_TOKEN -e PROBECTL_CA_FILE=/certs/ca.crt probectl-cli-eval:dev "$@" ;;
  browser | samples) running control || die "the trial is not running. Start it with $me" ;;
  *) sed -n '3,13p' "$0" | sed "s/^# \{0,1\}//; s#\./scripts/trial\.sh#$me#"; exit 2 ;;
esac
trap 'unforeseen $?' EXIT
command -v openssl >/dev/null || die "openssl is needed to make this trial's secrets."
# The samples are started by a file of their own. Without this, every other start warns of them as orphans.
export COMPOSE_IGNORE_ORPHANS=1

umask 077
touch "$env_file"
chmod 600 "$env_file"

# port KEY DEFAULT: the port asked for now, else the one that this trial was started with, so that
# a later command does not move it.
port() { local was; was="$(saved "$1")"; printf '%s' "${!1:-${was:-$2}}"; }
ui_port="$(port PROBECTL_EVAL_UI_PORT 8443)"
dex_port="$(port PROBECTL_EVAL_DEX_PORT 5556)"
otlp_port="$(port PROBECTL_EVAL_OTLP_PORT 4318)"
agent_port="$(port PROBECTL_EVAL_AGENT_PORT 9443)"
taken() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
running="$("${project[@]}" ps --status running --status restarting -q control 2>/dev/null)" || true
if [ -z "$running" ]; then
  for pair in "$ui_port:PROBECTL_EVAL_UI_PORT=8444" "$dex_port:PROBECTL_EVAL_DEX_PORT=5557" "$otlp_port:PROBECTL_EVAL_OTLP_PORT=4319"; do
    if taken "${pair%%:*}"; then
      die "port ${pair%%:*} is already in use. Pick another, for example: ${pair#*:} $me"
    fi
  done
fi
# Nobody types the port for agents: the console puts it into its commands. So another one does as well.
if [ -z "$running" ] || [ -z "$(saved PROBECTL_EVAL_AGENT_PORT)" ]; then
  for _ in {1..50}; do taken "$agent_port" || break; agent_port=$((agent_port + 1)); done
fi
export PROBECTL_EVAL_UI_PORT="$ui_port" PROBECTL_EVAL_DEX_PORT="$dex_port" PROBECTL_EVAL_OTLP_PORT="$otlp_port" PROBECTL_EVAL_AGENT_PORT="$agent_port"
for key in PROBECTL_EVAL_UI_PORT PROBECTL_EVAL_DEX_PORT PROBECTL_EVAL_OTLP_PORT PROBECTL_EVAL_AGENT_PORT; do
  [ "$(saved "$key")" = "${!key}" ] || printf "%s='%s'\n" "$key" "${!key}" >> "$env_file"
done

# Every secret is made once and reused: the envelope key unlocks the agent
# certificate authority already in the database, and new sign-in secrets would
# end your session.
keep PROBECTL_EVAL_ENVELOPE_KEY "$(openssl rand -base64 32)"
keep PROBECTL_SESSION_HMAC_KEY "$(openssl rand -hex 32)"
keep DEX_CLIENT_SECRET "$(openssl rand -hex 32)"
keep PROBECTL_TRIAL_PASSWORD "$(openssl rand -hex 6)"
keep PROBECTL_TRIAL_CHANGE_SECRET "$(openssl rand -hex 32)"
keep PROBECTL_TRIAL_SNMP_COMMUNITY "$(openssl rand -hex 12)"

keep PROBECTL_TRIAL_METRICS_PASSWORD "$(openssl rand -hex 24)"

# The sign-in service and the metrics store want a bcrypt hash of their password. The trial's own
# Postgres makes it, so there is nothing extra to install.
hashed() {
  local hash
  [ -z "$(saved "$2")" ] || return 0
  "${base[@]}" up -d --wait postgres
  hash="$(printf "CREATE EXTENSION IF NOT EXISTS pgcrypto;\nSELECT crypt('%s', gen_salt('bf', 10));\n" "$(saved "$1")" | sql postgres 2>/dev/null | tail -1)"
  [[ "$hash" == \$2a\$10\$* ]] || die "could not prepare a password"
  keep "$2" "$hash"
}
[ -n "$(saved DEX_DEMO_PASSWORD_HASH)" ] || say "Preparing sign-in"
hashed PROBECTL_TRIAL_PASSWORD DEX_DEMO_PASSWORD_HASH
hashed PROBECTL_TRIAL_METRICS_PASSWORD PROBECTL_TRIAL_METRICS_HASH

agents=(agent-hq agent-branch)
# Only the database knows whether this trial has the browser agent, and after a stop it is not running
# yet. On a first start it has no tables, and says so: that is no agent either.
running postgres || "${base[@]}" up -d --wait postgres
if [ "$command" = browser ] || [ -n "$(agent_id browser 2>/dev/null)" ]; then agents+=(agent-browser); fi

if [ -n "$release" ]; then
  say "Downloading probectl $release"
  download probectl-control probectl-ebpf-agent probectl-agent
  [[ " ${agents[*]} " != *" agent-browser "* ]] || download probectl-browser-agent
else
  if docker image inspect probectl-control-eval:dev >/dev/null 2>&1; then
    say "Building what changed in this checkout"
  else
    say "Building probectl from this checkout. The first time, this can take 10 minutes or more"
  fi
  "${stack[@]}" --profile trial-agents --profile trial-browser build control ebpf-agent "${agents[@]}"
fi
say "Starting it"
remake_sites
renew_certificate
# The first agent joins the network of the control plane, so that one goes first.
"${stack[@]}" up -d control || not_started
wait_ready || not_started
"${stack[@]}" up -d || not_started
parts_answer || die "the sign-in service or the metrics store does not answer. What they said: docker compose -p probectl-eval logs dex metrics"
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

# Samples stay with the trial once added: a later start brings them up too, unless the
# database they were added to is gone.
[ -z "$(saved PROBECTL_TRIAL_FLOW_ID)" ] || [ -n "$(agent_id sample-flows)" ] || forget_samples
if [ "$command" = samples ] || [ -n "$(saved PROBECTL_TRIAL_OTLP_TOKEN)" ]; then
  stack+=(-f deploy/compose/trial-samples.yml)
  say "Adding the sample senders"
  setup="$(mint trial-samples 1)"
  collector sample-flows flow PROBECTL_TRIAL_FLOW_ID
  collector sample-devices device PROBECTL_TRIAL_DEVICE_ID
  collector sample-laptop endpoint PROBECTL_TRIAL_LAPTOP_ID
  [ -n "$(saved PROBECTL_TRIAL_OTLP_TOKEN)" ] ||
    keep PROBECTL_TRIAL_OTLP_TOKEN "$(api POST /v1/otlp-tokens '{"name":"sample-shop"}' | field token)"
  work_token PROBECTL_TRIAL_FLOW_TOKEN sample-flows flow.senders.collect
  work_token PROBECTL_TRIAL_DEVICE_TOKEN sample-devices device.discovery.collect
  if [[ "$(api GET /v1/flow-senders)" != *'"198.18.0.2"'* ]]; then
    api PUT /v1/flow-senders/198.18.0.2 '{"name":"sample-router-hq","site":"Sample site HQ"}' >/dev/null
    api PUT /v1/flow-senders/198.18.0.3 '{"name":"sample-router-branch","site":"Sample site branch"}' >/dev/null
  fi
  [[ "$(api GET /v1/cost/maps)" != *'"revision":0'* ]] ||
    api PUT /v1/cost/maps '{"zones":"198.18.1.0/24=hq/sample,198.18.2.0/24=branch/sample","services":"198.18.1.0/24=reports:hq,198.18.2.0/24=files:branch","budgets":"","revision":0}' >/dev/null
  building=--build
  if [ -n "$release" ]; then
    building=--no-build
    download probectl-flow-agent probectl-device-agent probectl-endpoint
    "${stack[@]}" --profile trial-samples build -q sample-router-hq # a few small tools, from Alpine
  fi
  "${stack[@]}" --profile trial-samples up -d "$building" --no-deps "${samples[@]}"
  [ "$command" != samples ] || sample_change "Sample: release 42 to production"
fi

# Asked here, because inside the text below the output is never a terminal.
password="PROBECTL_TRIAL_PASSWORD in $PWD/$env_file"
[ ! -t 1 ] || password="$(saved PROBECTL_TRIAL_PASSWORD)"

cat <<TEXT

probectl is running.

  Open       https://localhost:$ui_port/ui/
  Sign in    $email
  Password   $password

Your browser will warn that it does not know this site's certificate, once here
and once at sign-in: the trial made its own. Continue past it for localhost.

Two agents, hq and branch, test each other and example.com. The service map
shows sample traffic, not yours.
$([ -n "$(saved PROBECTL_TRIAL_OTLP_TOKEN)" ] && echo "
The samples are on: two routers, their traffic, a laptop and a shop that does not
exist. Within two minutes they fill Flow and Device under Planes, Endpoints, Cost,
Dashboards and Changes. Everything of theirs is named sample.")

  $me samples  add routers, a laptop and a shop that send sample data
  $me token    an API token for the CLI, the API or an MCP client
  $me cli ...  the command line, with nothing to install: cli test list
  $me mcp      the command with which an AI app connects to it
  $me stop     stop it and keep the data
  $me down     remove it with everything it stored, and with --images what it downloaded
TEXT
