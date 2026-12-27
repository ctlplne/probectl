#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# probectl on one server, for good: one command asks four questions, makes every secret and certificate, and
# starts it on storage that outlives restarts. Run it again after an update.
#
#   ./scripts/server.sh                  start it. After an update, go on with the new version
#   ./scripts/server.sh setup            answer the questions again: name, certificate, sign-in, administrator
#   ./scripts/server.sh status           what runs, until when the certificate is valid, how much room is left
#   ./scripts/server.sh user add EMAIL   an account on this server (also: user password EMAIL, user remove EMAIL, user list)
#   ./scripts/server.sh mail             the mail server that carries alerts and reports; sends a message to try it
#   ./scripts/server.sh device-login NAME   what the server signs in to your routers and switches with (SNMP or gNMI)
#   ./scripts/server.sh signed-origins FILE  the export of your own RPKI validator, to compare routes with; run it for every new one
#   ./scripts/server.sh mcp on           let AI applications ask this server, with a token each (also: mcp off)
#   ./scripts/server.sh cli ...          the command line, such as: cli test list
#   ./scripts/server.sh license FILE     use a license file
#   ./scripts/server.sh backup [FOLDER] [--keep N]   save everything into one file while it runs; keep the last N
#   ./scripts/server.sh restore FILE     bring a backup back, on this computer or on another
#   ./scripts/server.sh keys             print the keys of this server, to keep somewhere else
#   ./scripts/server.sh logs [PART]      what it says
#   ./scripts/server.sh stop             stop it and keep the data
#   ./scripts/server.sh down             remove it with everything it stored
#
# Answers can be given with setup, for a start without questions:
#   --name probectl.example.com --admin you@example.com
#   --cert FILE --key FILE [--ca FILE]     your certificate for that name; without it, the server makes its own
#   --issuer URL --client-id ID            your sign-in service (OpenID Connect); its client secret is read from
#                                          PROBECTL_OIDC_CLIENT_SECRET. Without it, people get accounts here
#
# The compose files under it are the production ones (deploy/compose/server.yml says which). What it makes is in
# deploy/compose/.env, readable by you only and ignored by git. docs/server-install.md
set -euo pipefail
umask 077
me="${PROBECTL_SERVER_COMMAND:-./scripts/server.sh}" # what to type: the download of a release has a shorter way in
here="$PWD"
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

env_file=deploy/compose/.env
people=deploy/compose/accounts.tsv # email, ID and password hash of the accounts made here
logins=deploy/compose/devices.env  # what the device collector signs in to devices with
others=deploy/compose/control.env  # any other setting of the control plane: docs/configuration.md
own=deploy/compose/own.yml         # services of yours beside it, if you write one: docs/server-install.md
tenant=00000000-0000-0000-0000-000000000001
tools=postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae # has bash, coreutils and bcrypt; the stack runs it anyway
export COMPOSE_IGNORE_ORPHANS=1 # some parts are started by files of their own

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { said=1; printf 'server: %s\n' "$*" >&2; exit 1; }
# unforeseen: a command that fails ends this script with that command's own words, and they name no way on.
unforeseen() {
  [ "$1" -ne 0 ] && [ -z "${said:-}" ] || return 0
  printf '\n%s\n' "server: this did not finish. The lines above say what went wrong." >&2
  echo "  $me       tries again and goes on where it stopped. Your data is kept" >&2
  echo "  Still stuck? Look for it, or tell us: https://github.com/ctlplne/probectl/issues" >&2
}
# at_end COMMAND: what is done however this ends, the last one first.
ending=()
at_end() { ending=("$1" ${ending[@]+"${ending[@]}"}); }
finish() {
  code=$?
  trap - EXIT
  for command in ${ending[@]+"${ending[@]}"}; do eval "$command" || true; done
  exit "$code"
}
trap finish EXIT
# Two of these at once would take the containers away from each other: a second one waits until the first is done.
alone() {
  local lock=deploy/compose/.env.running other waited=0
  until ln -sn "$$" "$lock" 2>/dev/null; do
    [ -w deploy/compose ] || die "cannot write to $PWD/deploy/compose. Run it as the one who set it up"
    other="$(readlink "$lock" || true)"
    if [ -n "$other" ] && ! ps -p "$other" >/dev/null 2>&1; then # it ended without a word, as at a power cut
      [ "$(readlink "$lock" || true)" != "$other" ] || rm -f "$lock"
      continue
    fi
    [ "$waited" -gt 0 ] || echo "Another $me is at work here. This one waits until it is done." >&2
    [ "$waited" -lt 1800 ] || die "another $me (process $other) is still at work after half an hour. Nothing was done"
    sleep 2
    waited=$((waited + 2))
  done
  at_end "rm -f '$PWD/$lock'"
}
hex() { od -An -v -N"$1" -tx1 /dev/urandom | tr -d ' \n'; } # hex BYTES: that many random ones
saved() { sed -n "s/^$1=//p" "${2:-$env_file}" 2>/dev/null | tail -1 | sed "s/^'\(.*\)'$/\1/" || true; }
# put KEY VALUE [FILE]: writes a setting, over the one that is there. In single quotes Compose takes a value as it is.
put() {
  local file="${3:-$env_file}"
  case "$2" in *\'* | *$'\n'*) die "$1 cannot hold a quote or a line break" ;; esac
  touch "$file" && chmod 600 "$file"
  { grep -v "^$1=" "$file" || true; printf "%s='%s'\n" "$1" "$2"; } > "$file.new"
  mv "$file.new" "$file"
}
keep() { [ -n "$(saved "$1")" ] || put "$1" "$2"; } # makes it once
# ask QUESTION DEFAULT: the answer, from the person at the terminal.
ask() {
  local answer
  read -r -p "$1${2:+ [$2]}: " answer < /dev/tty > /dev/tty 2>&1 || true
  printf '%s' "${answer:-$2}"
}
project=(docker compose -p probectl)
stack() {
  local files=(-f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml -f deploy/compose/agents.yml -f deploy/compose/server.yml) parts=()
  [ -z "$(saved PROBECTL_LICENSE_PATH)" ] || files+=(-f deploy/compose/license.yml)
  [ -z "$(saved PROBECTL_SERVER_MCP)" ] || files+=(-f deploy/compose/mcp.yml)
  [ ! -e "$own" ] || files+=(-f "$own")
  [ -n "$(saved PROBECTL_SERVER_ISSUER)" ] || parts+=(--profile accounts)
  [ -z "$(saved PROBECTL_SERVER_DEVICES_ID)" ] || parts+=(--profile collectors)
  docker compose --env-file "$env_file" "${files[@]}" ${parts[@]+"${parts[@]}"} "$@"
}
running() { [ -n "$("${project[@]}" ps -q --status running control 2>/dev/null)" ]; }
# the_file NAME: puts into file where it is, seen from the folder in which the command was typed.
the_file() { file="$here/$1"; [ -r "$file" ] || file="$1"; [ -r "$file" ] || die "cannot read $1"; }
control() { stack exec -T -e PROBECTL_LOG_LEVEL=error control /usr/local/bin/app "$@"; }
address() { local port; port="$(saved PROBECTL_HTTPS_PORT)"; printf 'https://%s%s' "$(saved PROBECTL_SERVER_NAME)" "$([ "$port" = 443 ] || printf ':%s' "$port")"; }
# in_volume VOLUME COMMAND: runs it as root beside that volume, with what is piped in. It has no network.
in_volume() {
  # Compose makes the others. It knows these by the same labels.
  docker volume inspect "probectl_$1" >/dev/null 2>&1 || docker volume create --label com.docker.compose.project=probectl --label "com.docker.compose.volume=$1" "probectl_$1" >/dev/null
  docker run --rm -i --network none -v "probectl_$1:/v" --entrypoint bash "$tools" -euo pipefail -c "$2"
}

# The release whose images belong to these files. A download names it in a file, and a clean checkout at the
# tag of a release is that release.
release="$(cat deploy/compose/release 2>/dev/null || { git diff --quiet HEAD && git describe --exact-match --tags --match 'v[0-9]*'; } 2>/dev/null || true)"
release="${release#v}"
# image PART: its name and digest in the release of these files. The digest is written down, so that a
# later start uses the very same image, whatever the name points to by then.
image() {
  local name="ghcr.io/ctlplne/$1:$release" digest
  docker image inspect "$name" >/dev/null 2>&1 || docker pull -q "$name" >&2 || die "could not download $name. Check the connection and run it again."
  digest="$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$name" | sed -n "s|^ghcr.io/ctlplne/$1@||p" | head -1)"
  [ -n "$digest" ] || die "$name has no digest, so it did not come from its registry. Remove it and run this again: docker rmi $name"
  printf '%s@%s' "$name" "$digest"
}

# ---- the four answers -------------------------------------------------------

check_name() {
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "'$1' is not a name of a computer. Give the name that people type, such as probectl.example.com"
  case "$1" in localhost | 127.*) die "other computers cannot reach '$1'. Give the name or address under which they find this server. To try probectl on this computer alone, use the trial" ;; esac
}
# company_certificate NAME CERT KEY [CA]: refuses what would not work, then puts it where the server looks.
company_certificate() {
  local name="$1" cert="$2" key="$3" ca="${4:-}" file wrong
  for file in "$cert" "$key" ${ca:+"$ca"}; do [ -r "$file" ] || die "cannot read $file"; done
  in_volume front 'cat > /v/tls.crt.new' < "$cert"
  in_volume front 'cat > /v/tls.key.new' < "$key"
  in_volume front 'cat > /v/ca.crt.new' < "${ca:-$cert}"
  # shellcheck disable=SC2016 # it runs in the container
  wrong="$(printf '%s' "$name" | in_volume front 'cd /v; name="$(cat)"
    if ! openssl x509 -in tls.crt.new -noout 2>/dev/null; then echo "CERT is not a certificate in PEM form: that starts with -----BEGIN CERTIFICATE-----"
    elif ! openssl pkey -in tls.key.new -passin pass: -noout 2>/dev/null; then echo "KEY is not a private key in PEM form without a passphrase"
    elif [ "$(openssl x509 -in tls.crt.new -noout -pubkey)" != "$(openssl pkey -in tls.key.new -passin pass: -pubout)" ]; then echo "KEY does not belong to CERT"
    elif ! openssl x509 -in tls.crt.new -noout -checkend 0 >/dev/null; then echo "CERT has expired: $(openssl x509 -in tls.crt.new -noout -enddate | cut -d= -f2)"
    elif ! openssl x509 -in tls.crt.new -noout -checkhost "$name" | grep "does match" >/dev/null && ! openssl x509 -in tls.crt.new -noout -checkip "$name" 2>/dev/null | grep "does match" >/dev/null; then
      echo "CERT is not for $name. It is for$(openssl x509 -in tls.crt.new -noout -ext subjectAltName | tail -1 | sed "s/^ */ /")"
    elif ! openssl x509 -in ca.crt.new -noout 2>/dev/null; then echo "CA is not a certificate in PEM form"
    elif [ "$(openssl x509 -in tls.crt.new -noout -issuer_hash)" = "$(openssl x509 -in tls.crt.new -noout -subject_hash)" ]; then :
    elif [ "$(grep -c "BEGIN CERTIFICATE" tls.crt.new)" = 1 ] && cmp -s ca.crt.new tls.crt.new; then
      echo "CERT holds the certificate of this server alone, so computers cannot tell who issued it. Give the file that has the whole chain (often called fullchain.pem), or the certificate of your own authority with --ca"
    elif ! cmp -s ca.crt.new tls.crt.new && ! openssl verify -partial_chain -CAfile ca.crt.new -untrusted tls.crt.new tls.crt.new >/dev/null 2>&1; then
      echo "CERT does not lead to CA. If there is an authority between the two, put its certificate into the same file, after that of the server"; fi')"
  wrong="${wrong/#CERT/$cert}"; wrong="${wrong/#KEY/$key}"; wrong="${wrong/#CA /$ca }"; wrong="${wrong/ to CA./ to $ca.}"
  [ -z "$wrong" ] || { in_volume front 'rm -f /v/*.new' < /dev/null; die "${wrong/ CERT/ $cert}"; }
  in_volume frontca 'rm -f /v/ca.key' < /dev/null
  # The certificate of a company's authority goes along with that of the server, for agents that join by a fingerprint.
  # shellcheck disable=SC2016 # so does this
  in_volume front 'cd /v; if ! cmp -s ca.crt.new tls.crt.new; then { cat tls.crt.new; echo; cat ca.crt.new; } > both; mv both tls.crt.new; fi
    chown 65532:65532 . ./*.new; chmod 600 tls.key.new; chmod 644 tls.crt.new ca.crt.new
    for f in tls.key tls.crt ca.crt; do mv "$f.new" "$f"; done' < /dev/null
}
# certificate_beside FILE: the key that lies beside a certificate, if there is one with its name.
certificate_beside() { local f; for f in "${1%.*}.key" "${1%/*}/privkey.pem" "${1%.*}-key.pem"; do [ ! -r "$f" ] || { printf '%s' "$f"; return; }; done; }

setup() {
  local name='' admin='' cert='' key='' ca='' issuer='' client='' secret="${PROBECTL_OIDC_CLIENT_SECRET:-}" asking='' how
  while [ $# -gt 0 ]; do
    [ $# -gt 1 ] || die "$1 needs a value. $me help lists the answers"
    case "$1" in
    --name) name="$2" ;; --admin) admin="$2" ;; --cert) cert="$2" ;; --key) key="$2" ;; --ca) ca="$2" ;;
    --issuer) issuer="$2" ;; --client-id) client="$2" ;; *) die "I do not know $1. $me help lists the answers" ;; esac
    shift 2
  done
  if [ -z "$name$admin$cert$issuer" ]; then
    { : < /dev/tty; } 2>/dev/null || die "there is no terminal to ask at. Give the answers with the command:
  $me setup --name probectl.example.com --admin you@example.com
$me help lists all of them"
    asking=1
    printf '\nprobectl on this server. Four questions, and Enter takes what is in brackets.\n\n'
    name="$(ask "1. Under which name do people reach this server" "$(saved PROBECTL_SERVER_NAME || true)")"
    [ -n "$name" ] || name="$(hostname -f 2>/dev/null || hostname)"
  fi
  name="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')"
  [ -n "$name" ] || die "--name is missing: the name under which people reach this server"
  check_name "$name"
  if [ "$asking" ]; then
    cert="$(ask "2. A certificate file for $name, if you have one (Enter: the server makes its own)" "")"
    cert="${cert/#\~/$HOME}"
    if [ -n "$cert" ]; then
      key="$(ask "   Its private key" "$(cd "$here" && certificate_beside "$cert")")"; key="${key/#\~/$HOME}"
      ca="$(ask "   The certificate of its authority, if that is your own (Enter: a public one)" "")"; ca="${ca/#\~/$HOME}"
    fi
    printf '3. How do people sign in?\n     1  with an account that you make here\n     2  with your sign-in service (Entra ID, Okta, Google, Keycloak and others with OpenID Connect)\n'
    how="$(ask "   1 or 2" "$([ -n "$(saved PROBECTL_SERVER_ISSUER)" ] && echo 2 || echo 1)")"
    if [ "$how" = 2 ]; then
      printf '   Register an application for the web there, with this redirect address:\n\n     https://%s/auth/callback\n\n' "$name"
      issuer="$(ask "   Issuer address" "$(saved PROBECTL_SERVER_ISSUER)")"
      client="$(ask "   Client ID" "$(saved PROBECTL_OIDC_CLIENT_ID)")"
      read -r -s -p "   Client secret (it is not shown): " secret < /dev/tty > /dev/tty 2>&1; echo > /dev/tty
    fi
    admin="$(ask "4. Your email address. You are the first administrator" "$(saved PROBECTL_SERVER_ADMIN)")"
  fi
  [[ "$admin" == ?*@?* ]] || die "--admin is missing or not an email address: who becomes the first administrator"
  [ -z "$cert" ] || [ -n "$key" ] || key="$(cd "$here" && certificate_beside "$cert")"
  [ -z "$cert" ] || [ -n "$key" ] || die "--key is missing: the private key of $cert"
  if [ -n "$issuer" ]; then
    [[ "$issuer" == https://* ]] || die "the issuer address has to start with https://"
    [ -n "$client" ] || die "--client-id is missing: the ID that $issuer gave to this application"
    [ -n "$secret" ] || [ "${issuer%/}" != "$(saved PROBECTL_SERVER_ISSUER)" ] || secret="$(saved PROBECTL_OIDC_CLIENT_SECRET)"
    [ -n "$secret" ] || die "the client secret is missing. Set PROBECTL_OIDC_CLIENT_SECRET for this command"
  fi

  local before; before="$(saved PROBECTL_SERVER_NAME)"
  [ -z "$before" ] || [ "$before" = "$name" ] || printf '\nThis server was %s until now. Agents that joined under that name go on asking for it: let the old name lead\nhere too, or join them again. The certificate has to name it as well.\n' "$before"
  put PROBECTL_SERVER_NAME "$name"
  put PROBECTL_SERVER_ADMIN "$(printf '%s' "$admin" | tr '[:upper:]' '[:lower:]')"
  put PROBECTL_SERVER_ADMIN_MADE '' # who runs setup on the server may name an administrator
  put PROBECTL_TLS_HOSTS "$name"
  [ "$(saved PROBECTL_SERVER_ISSUER)" = "${issuer%/}" ] || put PROBECTL_OIDC_CLIENT_SECRET '' # it belongs to the sign-in service of before
  put PROBECTL_SERVER_ISSUER "${issuer%/}"
  if [ -n "$issuer" ]; then
    put PROBECTL_OIDC_ISSUER "${issuer%/}"
    put PROBECTL_OIDC_CLIENT_ID "$client"
    put PROBECTL_OIDC_CLIENT_SECRET "$secret"
  fi
  if [ -n "$cert" ]; then
    need_tools
    (cd "$here" && company_certificate "$name" "$cert" "$key" "$ca")
    # Whom it trusts is read at the start. Another authority needs one, a renewed certificate does not.
    put PROBECTL_SERVER_AUTHORITY "$(in_volume front 'sha256sum /v/ca.crt | cut -c1-16' < /dev/null)"
  elif [ -n "$(docker volume ls -q --filter name='^probectl_front$')" ]; then
    need_tools
    # From a company's certificate to the server's own one: that has a key of its authority.
    own_certificate || in_volume front 'rm -f /v/tls.crt /v/tls.key /v/ca.crt' < /dev/null
    put PROBECTL_SERVER_AUTHORITY own
  fi
}

# ---- accounts of this server ------------------------------------------------

bcrypt() { # the password is on standard input
  docker run --rm -i --network none --entrypoint perl "$tools" -e '
    my $pw = <STDIN>; chomp $pw; open(my $u, "<", "/dev/urandom") or die; read($u, my $raw, 22) == 22 or die;
    my @a = (".", "/", "A" .. "Z", "a" .. "z", "0" .. "9"); my @l = (".", "O", "e", "u");
    my $salt = join("", map { $a[ord($_) & 63] } split(//, substr($raw, 0, 21))) . $l[ord(substr($raw, 21, 1)) & 3];
    my $h = crypt($pw, "\$2b\$12\$" . $salt); length($h) == 60 or die "no bcrypt here\n"; print $h'
}
# others_than EMAIL: the accounts of everybody else.
others_than() { [ ! -e "$people" ] || awk -F'\t' -v e="$1" '$1 != e' "$people"; }
# account EMAIL: makes it, or gives it a new password. Prints the password.
account() {
  local email id password hash
  email="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  [[ "$email" =~ ^[a-z0-9._%+-]+@[a-z0-9.-]+$ ]] || die "'$1' is not an email address"
  id="$(awk -F'\t' -v e="$email" '$1 == e { print $2 }' "$people" 2>/dev/null || true)"
  [ -n "$id" ] || id="$(hex 16)"
  password="$(head -c 12 /dev/urandom | base64 | tr '+/' '-_')"
  hash="$(printf '%s\n' "$password" | bcrypt)"
  { others_than "$email"; printf '%s\t%s\t%s\n' "$email" "$id" "$hash"; } | sort > "$people.new"
  mv "$people.new" "$people"
  printf '%s' "$password"
}
# write_accounts: what the sign-in service reads. It takes a change up when it starts.
write_accounts() {
  local name port
  name="$(saved PROBECTL_SERVER_NAME)"; port="$(saved PROBECTL_ACCOUNTS_PORT)"
  {
    cat <<YAML
issuer: "https://$name:$port/dex"
storage: { type: sqlite3, config: { file: /accounts/dex.db } }
web: { https: "0.0.0.0:$port", tlsCert: /front/tls.crt, tlsKey: /front/tls.key }
frontend: { issuer: probectl }
logger: { level: info, format: json }
oauth2: { responseTypes: ["code"], skipApprovalScreen: true, alwaysShowLoginScreen: false }
expiry: { idTokens: 1h, authRequests: 10m, signingKeys: 6h }
enablePasswordDB: true
staticClients:
  - id: probectl
    name: probectl
    secret: "$(saved PROBECTL_OIDC_CLIENT_SECRET)"
    redirectURIs: ["$(address)/auth/callback"]
staticPasswords:
YAML
    awk -F'\t' '{ split($1, n, "@"); printf "  - { email: \"%s\", userID: \"%s\", username: \"%s\", hash: \"%s\" }\n", $1, $2, n[1], $3 }' "$people"
  } | in_volume accounts 'cat > /v/accounts.yaml.new; chown -R 65532:65532 /v; chmod 700 /v; chmod 600 /v/accounts.yaml.new; mv /v/accounts.yaml.new /v/accounts.yaml'
}

# ---- the collectors of this server ------------------------------------------

# admin_id: the ID of the first administrator, who is made one when setup names them, and never again by a start: what
# they may do is decided in People & roles after that.
admin_id() {
  local email id
  email="$(saved PROBECTL_SERVER_ADMIN)"
  if [ "$(saved PROBECTL_SERVER_ADMIN_MADE)" != "$email" ]; then
    id="$(control bootstrap-admin -email "$email" | sed -n 's/.*(user \([0-9a-f-]*\).*/\1/p')"
    [ -n "$id" ] || return 0
    put PROBECTL_SERVER_ADMIN_ID "$id"; put PROBECTL_SERVER_ADMIN_MADE "$email"
  fi
  saved PROBECTL_SERVER_ADMIN_ID
}
# collector NAME PLANE SCOPE: registers it once, with a token that can ask for its work and do nothing else.
# Nobody may be there to renew that token, so it does not expire.
collector() {
  local key token id
  key="PROBECTL_SERVER_$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')"
  if [ -z "$(saved "${key}_ID")" ]; then
    token="$(control enroll-token -tenant "$tenant" -name "$1" | grep -oE 'pjt_[A-Za-z0-9_-]+' | tail -1)"
    id="$(printf '%s\n' "$token" | control register-collector -token-stdin -plane "$2" -hostname "$1" | sed -n 's/.*agent_id: *//p')"
    [ -n "$id" ] || die "the $1 collector could not be registered"
    put "${key}_ID" "$id"
  fi
  in_volume collectors "[ -s '/v/$1' ]" < /dev/null 2>/dev/null || control mcp-token -user "$user" -name "$1" -scope "$3" -expires-days 0 | tail -1 |
    in_volume collectors "cat > '/v/$1'; chown 65532:65532 /v '/v/$1'; chmod 700 /v; chmod 600 '/v/$1'"
}
start_collectors() {
  [ -n "$(saved PROBECTL_FLOW_IMAGE)" ] && [ -n "$(saved PROBECTL_DEVICE_IMAGE)" ] || return 0
  collector flows flow flow.senders.collect
  collector devices device device.discovery.collect
  stack ${quiet[@]+"${quiet[@]}"} up -d --no-deps flows devices || die "the collectors for routers and switches did not start. Is something else using UDP port 2055, 4739 or 6343?"
}
# device_login NAME: asks what to sign in with, and gives it to the collector under that name.
device_login() {
  local name="$1" key kind value lines=()
  [[ "$name" =~ ^[A-Za-z][A-Za-z0-9_-]{0,30}$ ]] || die "give the login a name of letters, digits and -, such as: $me device-login snmp-read"
  key="PROBECTL_DEVICE_CRED_$(printf '%s' "$name" | tr '[:lower:]-' '[:upper:]_')"
  secret_of() { read -r -s -p "$1 (it is not shown): " value < /dev/tty > /dev/tty 2>&1; echo > /dev/tty; }
  line() { case "$2" in '') ;; *\'*) die "it cannot hold a quote" ;; *) lines+=("${key}_$1='$2'") ;; esac; }
  { : < /dev/tty; } 2>/dev/null || die "there is no terminal to ask at. Write the lines into $PWD/$logins yourself, then run $me: ${key}_COMMUNITY='...'"
  printf 'How do your devices let somebody read them?\n  1  SNMP version 3: a user, with passwords\n  2  SNMP version 2c: a community\n  3  gNMI: a user and a password\n'
  kind="$(ask "1, 2 or 3" 1)"
  case "$kind" in
  1) line USERNAME "$(ask "User" "")"
    secret_of "Authentication password (Enter: none)"; line AUTH_PASS "$value"
    [ -z "$value" ] || { line AUTH_PROTO "$(ask "Its method: sha, sha256, sha512 or md5" sha)"; secret_of "Privacy password (Enter: none)"; line PRIV_PASS "$value"; [ -z "$value" ] || line PRIV_PROTO "$(ask "Its method: aes, aes256 or des" aes)"; } ;;
  2) secret_of "Community"; line COMMUNITY "$value" ;;
  3) line USERNAME "$(ask "User" "")"; secret_of "Password"; line PASSWORD "$value" ;;
  *) die "1, 2 or 3" ;;
  esac
  [ "${#lines[@]}" -gt 0 ] || die "nothing was entered"
  # Another login may begin with the same word: snmp and snmp-read.
  { grep -vE "^${key}_(USERNAME|PASSWORD|COMMUNITY|AUTH_PASS|AUTH_PROTO|PRIV_PASS|PRIV_PROTO)=" "$logins" 2>/dev/null || true; printf '%s\n' "${lines[@]}"; } > "$logins.new"; mv "$logins.new" "$logins"
  ! running || stack up -d --no-deps devices >/dev/null 2>&1
  printf '\nThe server signs in to devices with "%s" now. Find them in the console: Planes, Device, Discover devices.\n' "$name"
}

# ---- mail -------------------------------------------------------------------

# mail [--server HOST:PORT --from ADDRESS --user NAME]: who carries the messages of alerts and reports.
mail() {
  local server='' from='' user='' password="${PROBECTL_ALERT_SMTP_PASSWORD:-}" to mode=starttls why
  local how="$me mail --server mail.example.com:587 --from probectl@example.com [--user NAME]"
  while [ $# -gt 0 ]; do
    [ $# -gt 1 ] || die "$1 needs a value: $how"
    case "$1" in --server) server="$2" ;; --from) from="$2" ;; --user) user="$2" ;; *) die "I do not know $1: $how" ;; esac
    shift 2
  done
  to="$(saved PROBECTL_SERVER_ADMIN)"
  if [ -z "$server$from" ]; then
    { : < /dev/tty; } 2>/dev/null || die "there is no terminal to ask at. Give the answers with the command, and a password as PROBECTL_ALERT_SMTP_PASSWORD:
  $how"
    server="$(ask "Your mail server, with its port" "$(saved PROBECTL_ALERT_SMTP_ADDR "$others")")"
    from="$(saved PROBECTL_ALERT_SMTP_FROM "$others")"; from="$(ask "The sender of the messages" "${from:-probectl@${to#*@}}")"
    user="$(ask "The user there (Enter: it wants none)" "$(saved PROBECTL_ALERT_SMTP_USERNAME "$others")")"
    if [ -n "$user" ]; then read -r -s -p "Its password (it is not shown): " password < /dev/tty > /dev/tty 2>&1; echo > /dev/tty; fi
  fi
  [[ "$server" =~ ^[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "'$server' is not a mail server. Give its name and port: mail.example.com:587"
  [[ "$server" == *:* ]] || server="$server:587"
  [ "${server##*:}" != 465 ] || mode=implicit # there the connection is encrypted from its first byte
  [[ "$from" == ?*@?* ]] || die "'$from' is not an email address. --from is the sender of the messages"
  [ -z "$user" ] || [ -n "$password" ] || die "the password of $user is missing. Set PROBECTL_ALERT_SMTP_PASSWORD for this command"
  [ -n "$user" ] || password=
  put PROBECTL_ALERT_SMTP_ADDR "$server" "$others"
  put PROBECTL_ALERT_SMTP_TLS_MODE "$mode" "$others"
  put PROBECTL_ALERT_SMTP_FROM "$from" "$others"
  put PROBECTL_ALERT_SMTP_USERNAME "$user" "$others"
  put PROBECTL_ALERT_SMTP_PASSWORD "$password" "$others"
  running || { echo "Saved. It takes effect with the next start: $me"; return; }
  control_anew
  if (bash scripts/server.sh cli alert test-channel --body '{"channel":{"type":"email","recipients":["'"$to"'"]}}') >/dev/null 2>&1; then
    printf '\nA message to try it out is on its way to %s. Now choose who hears of what: Alerts, Notification channels.\n' "$to"
  else
    why="$("${project[@]}" logs --no-log-prefix --since 3m control 2>/dev/null | grep -F 'alert delivery failed' | tail -1 | sed -nE 's/.*"error":"(([^"\\]|\\.)*)".*/\1/p' | sed 's/\\"/"/g' || true)"
    die "the message to $to did not get through: ${why:-the reason is in $me logs control}
The settings are saved. Give others with $me mail"
  fi
}

# ---- AI applications ---------------------------------------------------------

# assistants on|off: whether AI applications may ask this server, on a port of their own.
assistants() {
  local port
  case "${1:-}" in
  on)
    port="$(saved PROBECTL_MCP_PORT)"; port="${PROBECTL_MCP_PORT:-${port:-9444}}"
    [ -n "$(saved PROBECTL_SERVER_MCP)" ] || ! taken "$port" || die "port $port is already in use on this computer. Take another one: PROBECTL_MCP_PORT=9445 $me mcp on"
    put PROBECTL_MCP_PORT "$port"; put PROBECTL_SERVER_MCP on ;;
  off) put PROBECTL_SERVER_MCP '' ;;
  *) die "$me mcp on lets AI applications ask this server, and $me mcp off ends that" ;;
  esac
  running || { echo "Saved. It takes effect with the next start: $me"; return; }
  control_anew
  [ "$1" = on ] || { echo "AI applications cannot ask this server any more."; return; }
  cat <<TEXT

AI applications can ask this server now, at https://$(saved PROBECTL_SERVER_NAME):$port/

  1. Make a token for each: Admin & Settings, API tokens, "An AI application (MCP)". It shows what to paste there.
  2. Allow it: Admin & Settings, Data & retention, AI outside probectl. Until then none gets an answer.
  3. Let port $port through your firewall, for the computers on which these applications run.
TEXT
}

# ---- start ------------------------------------------------------------------

need_tools() { docker image inspect "$tools" >/dev/null 2>&1 || docker pull -q "$tools" >/dev/null || die "could not download $tools. Check the connection and run it again."; }
need_room() {
  local memory
  memory="$(docker info -f '{{.MemTotal}}')"
  [ "${memory:-0}" -ge 3500000000 ] || printf 'server: this computer has %s GB of memory. probectl needs 4 to run well.\n' "$(awk -v b="${memory:-0}" 'BEGIN { printf "%.1f", b / 1e9 }')" >&2
}
taken() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; } # taken PORT: something on this computer listens there
need_ports() {
  local pair
  [ -z "$("${project[@]}" ps -q 2>/dev/null)" ] || return 0 # they are taken by this server itself
  ! taken 9443 || die "port 9443, on which agents report, is already in use on this computer"
  for pair in PROBECTL_HTTPS_PORT:8443 PROBECTL_ACCOUNTS_PORT:5557; do
    [ "${pair%%:*}" != PROBECTL_ACCOUNTS_PORT ] || [ -z "$(saved PROBECTL_SERVER_ISSUER)" ] || continue
    ! taken "$(saved "${pair%%:*}")" || die "port $(saved "${pair%%:*}") is already in use on this computer. Free it, or take another one: ${pair%%:*}=${pair#*:} $me"
  done
}
# not_started: ends with what the control plane said last. A setting that it refuses is named there.
not_started() {
  echo >&2
  "${project[@]}" logs --no-log-prefix --tail 30 control migrate 2>/dev/null | grep -iE 'error|fatal|refus|must|cannot|failed' | cut -c1-500 | uniq | tail -5 >&2
  die "probectl did not start. Above is what it said last. All of it: $me logs"
}
wait_ready() {
  local id state
  for _ in $(seq 1 100); do
    id="$("${project[@]}" ps -aq control 2>/dev/null)"
    state="$(docker inspect -f '{{.State.Health.Status}} {{.RestartCount}}' "$id" 2>/dev/null || true)"
    case "$state" in healthy*) return 0 ;; *" "[5-9] | *" "[1-9][0-9]*) return 1 ;; esac
    sleep 3
  done
  return 1
}

# control_anew: the control plane with the settings as they are saved now. What shares its network goes with it.
control_anew() {
  local only=(--no-deps control)
  [ ! -e "$own" ] || only=()
  stack --progress quiet up -d ${only[@]+"${only[@]}"} || not_started
  wait_ready || not_started
  join_again
}
# join_again: a program of the owner's that shares the control plane's network holds on to the old one when the control
# plane was started again, and reaches nothing there. So it is started after it.
join_again() {
  local id c
  [ -e "$own" ] || return 0
  id="$("${project[@]}" ps -q control)"
  began() { docker inspect -f '{{.State.StartedAt}}' "$1"; }
  for c in $("${project[@]}" ps -aq); do
    [ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c")" = "container:$id" ] || continue
    [[ "$(began "$c")" > "$(began "$id")" ]] || docker restart "$c" >/dev/null
  done
}

# not_from_here: a computer has one probectl server, and the folder that set it up holds its keys and answers. Another
# folder would make new ones, which open nothing of what is there.
not_from_here() {
  local home
  [ -n "$(docker volume ls -q --filter name='^probectl_pgdata$')" ] || return 0
  home="$(docker ps -a --filter label=com.docker.compose.project=probectl --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u | head -1)"
  home="${home%/deploy/compose}"
  die "this computer has a probectl server already${home:+, set up from $home}. Go on in that folder: it holds the keys to the data. To update it, unpack the new files there. If its data may go, remove it there first, with: server.sh down"
}

start() {
  local key first='' control flows devices
  [ -n "$release" ] || [ -n "${PROBECTL_IMAGE:-}$(saved PROBECTL_IMAGE)" ] || die "these files name no release. Take probectl-server.tar.gz from https://github.com/ctlplne/probectl/releases/latest, or set PROBECTL_IMAGE"
  [ -n "$(docker volume ls -q --filter name='^probectl_pgdata$')" ] || first=1
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || { not_from_here; setup "$@"; }
  for key in POSTGRES_PASSWORD POSTGRES_APP_PASSWORD POSTGRES_KEY_PASSWORD POSTGRES_AUDIT_MAINTENANCE_PASSWORD POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD \
    NATS_PASSWORD CLICKHOUSE_ADMIN_PASSWORD CLICKHOUSE_CONTROL_PASSWORD CLICKHOUSE_READER_PASSWORD PROMETHEUS_CONTROL_PASSWORD; do
    keep "$key" "$(hex 24)"
  done
  keep PROBECTL_ENVELOPE_KEY "$(head -c 32 /dev/urandom | base64)"
  keep PROBECTL_SESSION_HMAC_KEY "$(hex 32)"
  keep PROBECTL_SERVER_COLLECTOR_PASSWORD "$(hex 24)"
  put NATS_TENANT_CREDENTIALS "t-default:$(saved PROBECTL_SERVER_COLLECTOR_PASSWORD)"
  put PROBECTL_BIND_ADDR "${PROBECTL_BIND_ADDR:-$(b="$(saved PROBECTL_BIND_ADDR)"; printf '%s' "${b:-0.0.0.0}")}"
  for key in PROBECTL_HTTPS_PORT:443 PROBECTL_ACCOUNTS_PORT:5556; do
    was="$(saved "${key%%:*}")"; eval "was=\"\${${key%%:*}:-\${was:-${key#*:}}}\""; put "${key%%:*}" "$was"
  done
  keep PROBECTL_SIEM_ENDPOINT none # probectl.prod.yml asks for one, and server.yml turns the export off until you give it
  put PROBECTL_OIDC_REDIRECT_URL "$(address)/auth/callback"
  need_room; need_ports

  if [ -n "$release" ]; then
    say "Downloading probectl $release"
    # All of them or none: what the server runs so far stays written down until the new release is here.
    control="$(image probectl-control)" || exit 1
    flows="$(image probectl-flow-agent)" || exit 1
    devices="$(image probectl-device-agent)" || exit 1
    put PROBECTL_IMAGE "$control"; put PROBECTL_FLOW_IMAGE "$flows"; put PROBECTL_DEVICE_IMAGE "$devices"
  else # images of your own: from a mirror, or built from a checkout
    for key in PROBECTL_IMAGE PROBECTL_FLOW_IMAGE PROBECTL_DEVICE_IMAGE; do [ -z "${!key:-}" ] || put "$key" "${!key}"; done
  fi
  need_tools
  password=
  if [ -z "$(saved PROBECTL_SERVER_ISSUER)" ]; then
    keep PROBECTL_OIDC_CLIENT_SECRET "$(hex 32)"
    put PROBECTL_OIDC_CLIENT_ID probectl
    put PROBECTL_OIDC_ISSUER "https://$(saved PROBECTL_SERVER_NAME):$(saved PROBECTL_ACCOUNTS_PORT)/dex"
    [ -s "$people" ] || password="$(account "$(saved PROBECTL_SERVER_ADMIN)")"
    write_accounts
  else
    "${project[@]}" rm -sf accounts >/dev/null 2>&1 || true # from a time when people had accounts here
  fi

  say "Starting it${first:+. The first start downloads its databases, about 700 MB}"
  quiet=(); [ -t 1 ] || quiet=(--progress quiet)
  stack ${quiet[@]+"${quiet[@]}"} up -d || not_started
  wait_ready || not_started
  join_again
  [ -n "$(saved PROBECTL_SERVER_ISSUER)" ] || stack restart accounts >/dev/null 2>&1
  user="$(admin_id)"
  [ -n "$user" ] || die "could not make $(saved PROBECTL_SERVER_ADMIN) an administrator"
  start_collectors
  hello
}

# hello: where to go, and what to do about the certificate.
hello() {
  local shown="kept as it is; $me user password EMAIL makes a new one"
  [ -z "$password" ] || { shown="$password"; [ -t 1 ] || shown="made for you. It is not written into a file: $me user password $(saved PROBECTL_SERVER_ADMIN) shows a new one"; }
  printf '\nprobectl is running.\n\n  Open       %s\n  Sign in    %s' "$(address)" "$(saved PROBECTL_SERVER_ADMIN)"
  if [ -n "$(saved PROBECTL_SERVER_ISSUER)" ]; then printf ', with your account at %s\n' "$(saved PROBECTL_SERVER_ISSUER | sed 's|^https://||; s|/.*||')"; else printf '\n  Password   %s\n' "$shown"; fi
  if own_certificate; then
    in_volume front 'cat /v/ca.crt' < /dev/null > probectl-ca.crt && chmod 644 probectl-ca.crt
    printf '\nBrowsers will warn that they do not know this server: it made its certificate itself.\nInstall %s/probectl-ca.crt as a trusted authority on your computers, or give it\na certificate of yours: %s setup\n' "$PWD" "$me"
  fi
  cat <<TEXT

Next, put an agent in each place that you want to measure from: Admin & Settings, Agents, Add a test agent.
Routers can send their traffic records here, and the server can ask routers and switches how they are: Planes.

A firewall has to let through: $(saved PROBECTL_HTTPS_PORT)$([ -n "$(saved PROBECTL_SERVER_ISSUER)" ] || printf ' and %s' "$(saved PROBECTL_ACCOUNTS_PORT)") for people, $(saved PROBECTL_HTTPS_PORT) and 9443 for agents, and from routers
UDP 2055 (NetFlow), 4739 (IPFIX) and 6343 (sFlow).

  $me status      what runs, and how much room is left
  $me keys        the keys of this server. Keep them somewhere else, or a backup is worth nothing
  $me help        everything else
TEXT
}
root_key() { in_volume agentca 'cat /v/agent-ca-root.sealed' < /dev/null 2>/dev/null | sealed "$(saved PROBECTL_ENVELOPE_KEY)" open 2>/dev/null; }
own_certificate() { in_volume frontca '[ -e /v/ca.key ]' < /dev/null 2>/dev/null; }

# ---- backup and restore -----------------------------------------------------

# A backup is one file. Each part is encrypted with the key of this server before it reaches the disk, and says when
# something is missing or changed (probectl-control backup-seal and backup-open; the key travels in the environment).
# The last part, the manifest, names the backup and the checksums of all others, so that parts of two backups do not mix.
# The database writes its own copy of paths, flows and events first, into a volume of this server, and that copy is
# removed as soon as it is encrypted.
sealed() { PROBECTL_ENVELOPE_KEY="$1" docker run --rm -i --network none -e PROBECTL_ENVELOPE_KEY "$(saved PROBECTL_IMAGE)" "backup-$2"; }
events() { "${project[@]}" exec -T clickhouse clickhouse-client --secure --host clickhouse --port 9440 --query "$1"; }
folders=(controldata front frontca agentca accounts collectors auditkeys auditworm) # small ones, copied as they are
parts=(settings events measurements folders answers)
# manifest FOLDER: what belongs together in an unpacked backup.
manifest() { (cd "$1" && cat about && for part in "${parts[@]}"; do printf '%s ' "$part"; { sha256sum "$part" 2>/dev/null || shasum -a 256 "$part"; } | cut -d' ' -f1; done); }
folders_with() { local v args=(); for v in "${folders[@]}"; do args+=(-v "probectl_$v:/v/$v"); done; docker run --rm -i --network none "${args[@]}" -w /v --entrypoint bash "$tools" -euo pipefail -c "$1"; }
own_files() { local f; for f in .env accounts.tsv devices.env control.env license.json own.yml; do [ ! -e "deploy/compose/$f" ] || printf '%s\n' "$f"; done; }

backup() {
  local folder="" keep="" key name names stamp work snap file
  while [ $# -gt 0 ]; do case "$1" in --keep) keep="${2:-}"; [[ "$keep" =~ ^[1-9][0-9]*$ ]] || die "--keep needs a number: how many backups to keep"; shift 2 ;; -*) die "I do not know $1" ;; *) folder="$1"; shift ;; esac; done
  case "$folder" in '') folder="$PWD/backups" ;; /*) ;; *) folder="$here/$folder" ;; esac
  running || die "it is not running, and a backup needs it to run. Start it with $me"
  mkdir -p "$folder" && [ -w "$folder" ] || die "cannot write to $folder"
  key="$(saved PROBECTL_ENVELOPE_KEY)"; name="$(saved PROBECTL_SERVER_NAME)"; stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  work="$(mktemp -d "$folder/.unfinished.XXXXXX")"
  # shellcheck disable=SC2064 # now, while the names are known
  at_end "rm -rf '$work'; ${project[*]} exec -T clickhouse rm -f '/backups/$stamp.zip' >/dev/null 2>&1 || true"
  say "Saving users, tests, settings and incidents"
  "${project[@]}" exec -T postgres pg_basebackup -U probectl -D - -Ft -X fetch -c fast | sealed "$key" seal > "$work/settings"
  say "Saving paths, flows and events"
  in_volume chbackups 'chown 101:101 /v' < /dev/null
  # shellcheck disable=SC2016 # the back quotes are for the database
  names="$(events "SELECT arrayStringConcat(groupArray(concat('DATABASE \`', name, '\`')), ', ') FROM system.databases WHERE name NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')")"
  events "BACKUP $names TO File('/backups/$stamp.zip')" >/dev/null
  "${project[@]}" exec -T clickhouse cat "/backups/$stamp.zip" | sealed "$key" seal > "$work/events"
  "${project[@]}" exec -T clickhouse rm -f "/backups/$stamp.zip"
  say "Saving measurements"
  snap="$(control metrics-snapshot)"
  in_volume promdata "tar -C '/v/snapshots/$snap' -cf - ." < /dev/null | sealed "$key" seal > "$work/measurements"
  in_volume promdata "rm -rf '/v/snapshots/$snap'" < /dev/null
  say "Saving keys, certificates and accounts"
  folders_with "tar --exclude=./controldata/public-data -cf - ." < /dev/null | sealed "$key" seal > "$work/folders" # public data is downloaded again
  own_files | tar -C deploy/compose -cf - -T - | sealed "$key" seal > "$work/answers"
  printf 'probectl %s\n%s\n%s\n' "$(saved PROBECTL_IMAGE | sed 's/@.*//; s/.*://')" "$name" "$stamp" > "$work/about"
  manifest "$work" | sealed "$key" seal > "$work/manifest"
  file="$folder/probectl-$name-$stamp.backup"
  tar -C "$work" -cf "$work/all" about manifest "${parts[@]}"
  mv "$work/all" "$file"
  # shellcheck disable=SC2012 # the names are ours
  [ -z "$keep" ] || ls -1 "$folder/probectl-$name-"*.backup | sort -r | tail -n "+$((keep + 1))" | while IFS= read -r old; do rm -f "$old"; done
  printf '\nSaved: %s (%s)\nIt opens only with the key that %s keys prints. Keep the two apart.\n' "$file" "$(du -h "$file" | cut -f1)" "$me"
}

restore() {
  local file="$1" key="${PROBECTL_ENVELOPE_KEY:-}" work v from=() f
  [ -r "$file" ] || file="$here/$1"
  [ -r "$file" ] || die "cannot read $1"
  [ -z "$(saved PROBECTL_SERVER_NAME)" ] && [ -z "$(docker volume ls -q --filter name='^probectl_pgdata$')" ] || die "this computer has a probectl server with data of its own. If that may go, remove it first: $me down"
  work="$(mktemp -d "$PWD/.restore.XXXXXX")"
  # shellcheck disable=SC2064 # now, while the name is known
  at_end "rm -rf '$work'"
  tar -C "$work" -xf "$file" about manifest "${parts[@]}" 2>/dev/null || die "$file is not a backup of $me, or a part of it is missing"
  while IFS= read -r v; do from+=("$v"); done < "$work/about"
  if [ -n "$release" ]; then
    [ "$(printf '%s\n%s\n' "${from[0]#probectl }" "$release" | sort -V | tail -1)" = "$release" ] || die "this backup comes from ${from[0]}, and these files are probectl $release. Take the download of ${from[0]#probectl } or a newer one"
    say "Downloading probectl $release"
    v="$(image probectl-control)" || exit 1
    put PROBECTL_IMAGE "$v"
  else
    put PROBECTL_IMAGE "${PROBECTL_IMAGE:?}"
  fi
  need_tools
  if [ -z "$key" ]; then
    { : < /dev/tty; } 2>/dev/null || die "the key is missing. Set PROBECTL_ENVELOPE_KEY to the key that belongs to this backup"
    read -r -s -p "The key of ${from[1]}, as '$me keys' printed it (it is not shown): " key < /dev/tty > /dev/tty 2>&1; echo > /dev/tty
  fi
  undo() { "${project[@]}" down -v >/dev/null 2>&1 || true; for v in "${folders[@]}" pgdata promdata chbackups; do docker volume rm -f "probectl_$v" >/dev/null 2>&1 || true; done; rm -f "$env_file" "$people" "$logins"; }
  # unseal PART: a part that was changed, or another key, ends the restore and leaves nothing behind.
  unseal() { sealed "$key" open < "$work/$1"; }
  mkdir "$work/new"
  unseal manifest > "$work/said" 2>"$work/why" || { undo; die "that key does not open this backup, or the backup is damaged: $(tail -1 "$work/why" | cut -c1-300)"; }
  manifest "$work" | cmp -s - "$work/said" || { undo; die "the backup is damaged, or a part of it comes from another one. Nothing was restored"; }
  unseal answers | tar -C "$work/new" -xf - || { undo; die "the backup is damaged. Nothing was restored"; }
  say "Restoring ${from[1]} as it was on $(printf '%s' "${from[2]}" | sed -E 's/^(....)(..)(..)T(..)(..).*/\1-\2-\3 \4:\5 UTC/')"
  f="$(saved PROBECTL_IMAGE)"; cp -Rp "$work/new/." deploy/compose/; put PROBECTL_IMAGE "$f"
  { unseal settings | in_volume pgdata 'tar -C /v -xf -; chown -R 999:999 /v; chmod 700 /v' &&
    unseal measurements | in_volume promdata 'tar -C /v -xf -; chown -R 65534:65534 /v' &&
    for v in "${folders[@]}"; do in_volume "$v" 'chown 65532:65532 /v' < /dev/null; done &&
    unseal folders | folders_with 'tar -xpf -' &&
    unseal events | in_volume chbackups 'cat > /v/restore.zip; chmod 755 /v; chown 101:101 /v/restore.zip'; } || { undo; die "the backup is damaged. Nothing was restored"; }
  quiet=(--progress quiet)
  stack "${quiet[@]}" up -d clickhouse-init || { undo; die "the database for paths, flows and events did not start"; }
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Status}}' "$("${project[@]}" ps -aq clickhouse-init)")" != running ] && break; sleep 1; done
  events "RESTORE ALL FROM File('/backups/restore.zip')" >/dev/null || { undo; die "paths, flows and events could not be restored"; }
  "${project[@]}" exec -T clickhouse rm -f /backups/restore.zip
  start
}

# ---- the rest ---------------------------------------------------------------

command="${1:-up}"
[ $# -eq 0 ] || shift
case "$command" in help | -h | --help) awk 'NR < 3 { next } !/^#/ { exit } { sub(/^# ?/, ""); print }' "$0" | sed "s#\./scripts/server\.sh#$me#"; exit 0 ;; esac # all that is written on top
command -v docker >/dev/null || die "Docker is not installed. See https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || die "Docker does not answer. Is it running, and may you use it? On Linux: sudo usermod -aG docker \$USER, then sign in again"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is needed (the 'docker compose' command)."
[ -z "${PROBECTL_IMAGE:-}" ] || release=
case "$command" in status | cli | logs | keys) ;; *) alone ;; esac # these change nothing

case "$command" in
up)
  # shellcheck disable=SC2016 # its code is known at the end
  at_end 'unforeseen "$code"'
  start "$@" ;;
setup)
  # shellcheck disable=SC2016 # its code is known at the end
  at_end 'unforeseen "$code"'
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || not_from_here
  setup "$@"
  start ;;
status)
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || die "it is not set up here. Start with: $me"
  printf '%s  %s\n\n' "$(address)" "$(saved PROBECTL_IMAGE | sed 's/@.*//; s/.*://')"
  "${project[@]}" ps -a --format '{{.Service}}\t{{.Status}}' | grep -v 'Exited (0)' | sort | awk -F'\t' '{ printf "  %-16s %s\n", $1, $2 }'
  printf '\n  certificate      %s, %s\n' "$(own_certificate && echo 'made here, renews itself' || echo 'yours')" "$(in_volume front 'openssl x509 -in /v/tls.crt -noout -enddate' < /dev/null | sed 's/notAfter=/valid until /')"
  docker run --rm --network none -v probectl_pgdata:/v/settings:ro -v probectl_chdata:/v/events:ro -v probectl_promdata:/v/measurements:ro -w /v --entrypoint bash "$tools" -c 'du -sh settings events measurements; df -h . | tail -1' |
    awk 'NF == 2 { printf "  %-16s %s\n", $2, $1 } NF > 2 { printf "  room left        %s of %s\n", $4, $2 }' ;;
user)
  [ -z "$(saved PROBECTL_SERVER_ISSUER)" ] || die "people sign in with your own service, $(saved PROBECTL_SERVER_ISSUER). Add them there, and give them a role in Admin & Settings, People & roles"
  running || die "it is not running. Start it with $me"
  case "${1:-list}" in
  add | password)
    [ -n "${2:-}" ] || die "which one? $me user $1 anna@example.com"
    known="$(awk -F'\t' -v email="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" '$1 == email { n++ } END { print n + 0 }' "$people")"
    [ "$1" = add ] || [ "$known" = 1 ] || die "there is no account for $2. $me user list shows them"
    [ "$1" = password ] || [ "$known" = 0 ] || die "$2 has an account already. $me user password $2 makes a new password"
    password="$(account "$2")"
    write_accounts; stack restart accounts >/dev/null 2>&1
    printf '%s signs in at %s with this password:\n\n  %s\n\n' "$2" "$(address)" "$password"
    [ "$1" = password ] || echo "After the first sign-in, give them a role: Admin & Settings, People & roles. Until then they see nothing." ;;
  remove)
    [ -n "${2:-}" ] || die "which one? $me user remove anna@example.com"
    who="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
    cut -f1 "$people" | grep -Fx -e "$who" >/dev/null || die "there is no account for $2. $me user list shows them"
    [ "$(wc -l < "$people")" -gt 1 ] || die "$2 is the only account. Make another one first"
    others_than "$who" > "$people.new"; mv "$people.new" "$people"
    write_accounts; stack restart accounts >/dev/null 2>&1
    echo "$2 cannot sign in any more. To end open sessions too, remove them in Admin & Settings, People & roles." ;;
  list) cut -f1 "$people" ;;
  *) die "user add EMAIL, user password EMAIL, user remove EMAIL or user list" ;;
  esac ;;
cli)
  running || die "it is not running. Start it with $me"
  [ -n "$(saved PROBECTL_SERVER_CLI_TOKEN)" ] || put PROBECTL_SERVER_CLI_TOKEN "$(control mcp-token -user "$(admin_id)" -name server-cli -expires-days 0 | tail -1)"
  tool="${PROBECTL_CLI_IMAGE:-$(image probectl)}"
  terminal=(); [ ! -t 0 ] || [ ! -t 1 ] || terminal=(-t)
  PROBECTL_API_TOKEN="$(saved PROBECTL_SERVER_CLI_TOKEN)" exec docker run --rm -i ${terminal[@]+"${terminal[@]}"} --network probectl_probectl \
    -v probectl_certs:/certs:ro -e PROBECTL_API_TOKEN -e PROBECTL_API_URL=https://control:8443 -e PROBECTL_CA_FILE=/certs/ca.crt "$tool" "$@" ;;
mail)
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || die "it is not set up here. Start with: $me"
  mail "$@" ;;
mcp)
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || die "it is not set up here. Start with: $me"
  assistants "${1:-}" ;;
device-login)
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || die "it is not set up here. Start with: $me"
  device_login "${1:-}" ;;
signed-origins)
  [ -n "$(saved PROBECTL_SERVER_NAME)" ] || die "it is not set up here. Start with: $me"
  list=/var/lib/probectl/signed-origins.json
  case "${1:-}" in
  "") die "which file? $me signed-origins export.json takes the export of your own RPKI validator, and $me signed-origins off takes it away" ;;
  off)
    put PROBECTL_FLOW_ENRICH_RPKI_FILE '' "$others"
    in_volume controldata 'rm -f /v/signed-origins.json' < /dev/null
    start ;;
  *)
    the_file "$1"
    # Whole or not at all: the server reads it again as soon as it has changed.
    in_volume controldata 'cat > /v/signed-origins.new; chmod 644 /v/signed-origins.new; mv /v/signed-origins.new /v/signed-origins.json' < "$file"
    if [ "$(saved PROBECTL_FLOW_ENRICH_RPKI_FILE "$others")" != "$list" ]; then
      put PROBECTL_FLOW_ENRICH_RPKI_FILE "$list" "$others"
      [ "$(saved PROBECTL_RPKI_LIST_ENABLED "$others")" != true ] || put PROBECTL_RPKI_LIST_ENABLED false "$others" # two lists could contradict each other
      start
      answer="$(bash scripts/server.sh cli bgp routes --query rpki=invalid --json 2>/dev/null | tr -d ' \n')" || true
      case "$answer" in
      *'"current":true'*) echo "Your routes are compared with this list now: Planes, BGP. It counts for two hours after it was made, so run this for every new export, best from a timer." ;;
      *'"as_of":"'*) answer="${answer#*'"as_of":"'}"; die "this list was made at ${answer%%\"*}, and one counts for two hours only. The server has it and compares nothing yet: run this again with a new export" ;;
      *) die "the server cannot use this list. It wants the export of a validator in JSON, with the time when it was made. The reason is in: $me logs control" ;;
      esac
    fi ;;
  esac ;;
license)
  [ -n "${1:-}" ] || die "which file? $me license license.json"
  the_file "$1"
  install -m 644 "$file" deploy/compose/license.json
  put PROBECTL_LICENSE_PATH "$PWD/deploy/compose/license.json"
  start ;;
backup) backup "$@" ;;
restore)
  [ -n "${1:-}" ] || die "which file? $me restore probectl-....backup"
  restore "$1" ;;
keys)
  [ -n "$(saved PROBECTL_ENVELOPE_KEY)" ] || die "it is not set up here. Start with: $me"
  [ -t 1 ] || die "this prints secrets, so it writes to a terminal only"
  root="$(root_key || true)"
  cat <<TEXT
Whoever holds these can read this server's data. Put them into your password manager, and never beside a backup.

What is encrypted in the database opens with this key alone:

  $(saved PROBECTL_ENVELOPE_KEY)

The root key of the agents' certificates. It is needed once in ten years:

${root:-  (it is not here, or this key does not open it)}
TEXT
  # What could not be shown is not offered for removal.
  if [ -n "$root" ] && in_volume agentca '[ -e /v/agent-ca-root.sealed ]' < /dev/null 2>/dev/null &&
    [ "$(ask "Do you have both now, somewhere else? Then the root key can go from this server. Type yes to remove it" "")" = yes ]; then
    in_volume agentca 'rm -f /v/agent-ca-root.sealed' < /dev/null; echo "The root key is gone from this server."
  fi
  ;;
logs) "${project[@]}" logs --tail "${PROBECTL_LOG_LINES:-200}" "$@" ;;
stop) "${project[@]}" stop; echo "Stopped. Your data is kept: $me starts it again." ;;
down)
  if [ "${1:-}" != --yes ]; then
    { : < /dev/tty; } 2>/dev/null || die "this removes everything that probectl stored. If you mean it: $me down --yes"
    [ "$(ask "This removes probectl with everything it stored: measurements, users, settings and keys. Type the server's name to go on" "")" = "$(saved PROBECTL_SERVER_NAME)" ] || die "nothing was removed"
  fi
  stack --profile accounts --profile collectors down -v --remove-orphans
  docker volume rm -f probectl_front probectl_frontca probectl_agentca probectl_accounts probectl_collectors >/dev/null 2>&1 || true
  rm -f "$env_file" "$people" "$logins" probectl-ca.crt deploy/compose/license.json
  echo "Removed probectl and everything it stored. These files are left: $PWD" ;;
*) die "I do not know '$command'. $me help lists what I can do" ;;
esac
