#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Takes one server (scripts/server.sh, docs/server-install.md) through its life on an empty computer, as its owner
# would: start it, sign in, join an agent, measure, take a router's flow records, restart it, back it up, lose it,
# restore it, give it a company's certificate and renew that while it runs.
#
#   scripts/one_server_drill.sh FOLDER    FOLDER is an unpacked probectl-server download
#
# Without settings it runs the release that the download names. CI gives it what the commit made instead: images in
# PROBECTL_IMAGE, PROBECTL_FLOW_IMAGE, PROBECTL_DEVICE_IMAGE and PROBECTL_CLI_IMAGE, and the agent's program in DRILL_AGENT.
# It needs Docker, openssl, python3 and sudo (for one line in /etc/hosts), and removes what it made.
set -euo pipefail
cd "${1:?usage: scripts/one_server_drill.sh FOLDER}"
folder="$PWD"; work="$(mktemp -d)"; name=probectl.test; admin=admin@$name
ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"; ip="${ip:-127.0.0.1}"
part() { printf '\n\033[1m### %s\033[0m (%ss)\n' "$*" "$SECONDS"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; docker ps -a --format '{{.Names}}\t{{.Status}}' >&2; docker logs --tail 15 probectl-control-1 2>&1 | cut -c1-400 >&2; exit 1; }
clean() { docker rm -fv drill-agent >/dev/null 2>&1; docker volume rm drill-agent >/dev/null 2>&1; docker network rm probectl-drill >/dev/null 2>&1; [ ! -f deploy/compose/.env ] || ./server.sh down --yes >/dev/null 2>&1; grep -v " $name\$" /etc/hosts > "$work/hosts"; cat "$work/hosts" | sudo tee /etc/hosts >/dev/null; rm -rf "$work"; true; }
trap clean EXIT
# until SECONDS WHAT COMMAND...: waits for it, and says what did not happen.
wait_for() { local end=$((SECONDS + $1)) what="$2"; shift 2; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || fail "$what"; sleep 2; done; echo "ok: $what"; }
cli() { ./server.sh cli "$@"; }
refuses() { local what="$1" words="$2"; shift 2; if "$@" > "$work/refused" 2>&1; then fail "$what was accepted"; fi; grep -F -e "$words" "$work/refused" >/dev/null || { cat "$work/refused" >&2; fail "$what was refused with other words than: $words"; }; echo "ok: $what is refused"; }
echo "$ip $name" | sudo tee -a /etc/hosts >/dev/null

# sign_in CA PASSWORD: through the sign-in page, as a browser would. Prints who is signed in, and keeps the session.
sign_in() {
  DRILL_PASSWORD="$2" python3 - "$name" "$admin" "$1" "$work/session" <<'PY'
import html, http.cookiejar, json, os, re, ssl, sys, urllib.parse, urllib.request
name, email, ca, session = sys.argv[1:]
jar = http.cookiejar.MozillaCookieJar(session)
web = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)), urllib.request.HTTPCookieProcessor(jar))
page = web.open(f"https://{name}/auth/login", timeout=30)
form = page.read().decode()
target = urllib.parse.urljoin(page.url, html.unescape(re.search(r'<form[^>]*action="([^"]*)"', form)[1]))
end = web.open(target, urllib.parse.urlencode({"login": email, "password": os.environ["DRILL_PASSWORD"]}).encode(), timeout=30)
assert urllib.parse.urlsplit(end.url).netloc == name, f"signing in ends at {end.url}"
print(json.load(web.open(f"https://{name}/v1/me", timeout=30))["email"])
jar.save(ignore_discard=True, ignore_expires=True); os.chmod(session, 0o600)
PY
}
# still_signed_in CA: the session from before is still good.
still_signed_in() {
  python3 - "$name" "$1" "$work/session" <<'PY'
import http.cookiejar, json, ssl, sys, urllib.request
name, ca, session = sys.argv[1:]
jar = http.cookiejar.MozillaCookieJar(session); jar.load(ignore_discard=True, ignore_expires=True)
web = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)), urllib.request.HTTPCookieProcessor(jar))
print(json.load(web.open(f"https://{name}/v1/me", timeout=30))["email"])
PY
}
served() { openssl s_client -connect "$name:$1" -servername "$name" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256; }

agent="${DRILL_AGENT:-}"
if [ -z "$agent" ]; then # the program that this release published
  release="v$(cat deploy/compose/release)"; agent="$work/probectl-agent_${release}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
  curl -fsSL --output-dir "$work" -O "https://github.com/ctlplne/probectl/releases/download/$release/${agent##*/}" -O "https://github.com/ctlplne/probectl/releases/download/$release/checksums.txt"
  (cd "$work" && grep " ${agent##*/}\$" checksums.txt | sha256sum -c -) || fail "the agent of $release is not what its checksum says"
  chmod 755 "$agent"
fi

part "What cannot work is refused before anything starts"
refuses "a name that nobody else can reach" "other computers cannot reach 'localhost'" ./server.sh setup --name localhost --admin "$admin"
refuses "a start without an administrator" "--admin is missing" ./server.sh setup --name "$name"
[ ! -e deploy/compose/.env ] || fail "a refused start left settings behind"

part "The first start"
./server.sh setup --name "$name" --admin "$admin" | tee "$work/started"
grep -F "Open       https://$name" "$work/started" >/dev/null || fail "it does not say where to go"
[ "$(stat -c %a deploy/compose/.env)" = 600 ] || fail "others can read the secrets"
./server.sh status
for part_name in control postgres clickhouse prometheus nats flows devices accounts front-renewal audit-retention; do
  docker ps --format '{{.Names}}' | grep -x "probectl-$part_name-1" >/dev/null || fail "$part_name does not run"
done

part "Sign in with an account of this server"
password="$(./server.sh user password "$admin" | sed -nE 's/^  ([A-Za-z0-9_-]{16})$/\1/p')"
wait_for 60 "the sign-in service is back with the new password" curl -fsS --cacert probectl-ca.crt "https://$name:5556/dex/.well-known/openid-configuration"
[ "$(sign_in probectl-ca.crt "$password")" = "$admin" ] || fail "nobody is signed in"
echo "ok: signed in as $admin"
if sign_in probectl-ca.crt wrong-password >/dev/null 2>&1; then fail "a wrong password signs in"; fi
sign_in probectl-ca.crt "$password" >/dev/null

part "An agent on another network joins with the command's own means, and measures"
token="$(docker exec probectl-control-1 /usr/local/bin/app enroll-token -tenant 00000000-0000-0000-0000-000000000001 -name drill-agent | grep -oE 'pjt_[A-Za-z0-9_-]+' | tail -1)"
pin="$(openssl s_client -connect "$name:443" -servername "$name" </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256 | sed 's/.*= *//')"
docker network create probectl-drill >/dev/null
# Another computer, as far as the server can tell: a plain Linux with the agent's program, in a network of its own.
printf '%s\n' "$token" | docker run --rm -i -v drill-agent:/state alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 sh -c 'umask 077; cat > /state/join-token'
docker run -d --name drill-agent --restart unless-stopped --network probectl-drill --add-host "$name:$ip" --user 0:0 --cap-drop ALL --cap-add NET_RAW -v drill-agent:/state \
  -v "$agent:/usr/local/bin/probectl-agent:ro" -e PROBECTL_AGENT_ENROLL_TOKEN_FILE=/state/join-token -e PROBECTL_AGENT_STATE_DIR=/state -e "PROBECTL_AGENT_ENROLL_SERVER=https://$name" -e "PROBECTL_AGENT_ENROLL_CA_PIN=$pin" \
  -e PROBECTL_AGENT_HOSTNAME=drill-agent -e PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS=true \
  alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 /usr/local/bin/probectl-agent >/dev/null
agent_online() { cli agent list | grep -E 'drill-agent.* online' >/dev/null; }
wait_for 90 "the agent is online" agent_online
docker exec drill-agent rm /state/join-token # "probectl-agent join" removes it, too. From here on, each restart of the agent goes without it
cli test create --name "Agents' door" --type tcp --target "$name:9443" --interval 10 --param allow_private_targets=true >/dev/null
measured() { cli result latest | grep -E "^tcp .* true " >/dev/null; }
# An agent that lost its trust in the server keeps the connection that it has, and its last result stays. So it starts
# anew, and what counts is a result from after that.
newest() { cli result latest --json | grep -oE '"observed_at": *"[^"]+"' | sort | tail -1; }
measures_anew() { local now; now="$(newest)"; [ -n "$now" ] && [ "$now" != "$last" ]; }
agent_goes_on() { docker restart drill-agent >/dev/null; sleep 3; last="$(newest)"; wait_for 120 "the agent knows its server $1, and measures" measures_anew; }
wait_for 120 "its first measurement arrived" measured
test_id="$(cli test list | awk '/9443/ { print $1 }')"

part "A router sends flow records: nobody is let in unasked, and then this one is"
# One NetFlow version 5 packet: 10.9.8.7 sent 1,000,000 bytes to 192.0.2.1 port 443.
netflow() {
  python3 - "$ip" <<'PY'
import socket, struct, sys, time
now = int(time.time())
head = struct.pack("!HHIIIIBBH", 5, 1, 60000, now, 0, 1, 0, 0, 0)
flow = socket.inet_aton("10.9.8.7") + socket.inet_aton("192.0.2.1") + socket.inet_aton("0.0.0.0") + struct.pack("!HHIIIIHHBBBBHHBBH", 1, 2, 700, 1000000, 1000, 59000, 50000, 443, 0, 24, 6, 0, 0, 0, 0, 0, 0)
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(head + flow, (sys.argv[1], 2055))
PY
}
knocks() { netflow; cli flow quality --query state=refused > "$work/senders"; router="$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$work/senders" | head -1)"; [ -n "$router" ]; }
wait_for 150 "the console names the router that knocks" knocks
if cli flow top --query by=src | grep -F 10.9.8.7 >/dev/null; then fail "a router that nobody accepted is counted"; fi
cli flow-sender save "$router" --body '{"name":"drill-router"}' >/dev/null || fail "the router $router cannot be let in"
flowing() { netflow; cli flow top --query by=src | grep -F 10.9.8.7 >/dev/null; }
wait_for 180 "its traffic is in the console" flowing

part "The company's own list of signed route origins, and the next one while the server runs"
# hand_over N: an export of a validator with N origins.
hand_over() {
  python3 -c 'import json, sys, time; json.dump({"metadata": {"generated": int(time.time()) - 5}, "roas": [{"prefix": f"192.0.{n}.0/24", "maxLength": 24, "asn": 64500} for n in range(int(sys.argv[1]))]}, sys.stdout)' "$1" > "$work/export.json"
  ./server.sh signed-origins "$work/export.json"
}
compares_with() { cli bgp routes --query network=192.0.2.1 --json | python3 -c 'import json, sys; o = json.load(sys.stdin)["signed_origins"]; sys.exit(not (o["current"] and o["records"] == int(sys.argv[1])))' "$1"; }
hand_over 1 >/dev/null
wait_for 60 "routes are compared with the list" compares_with 1
began="$(docker inspect -f '{{.State.StartedAt}}' probectl-control-1)"
[ -z "$(hand_over 3)" ] || fail "a timer that hands over the next list would send a mail each time"
wait_for 90 "the next list counts" compares_with 3
[ "$(docker inspect -f '{{.State.StartedAt}}' probectl-control-1)" = "$began" ] || fail "the next list restarted the server"

part "An AI application asks, and a program of the owner's own runs beside the control plane"
# It shares the control plane's network, as a language model of one's own does: what it serves is at 127.0.0.1 there.
cat > deploy/compose/own.yml <<'YAML'
services:
  neighbour:
    image: alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
    network_mode: service:control
    command: ["sleep", "infinity"]
    restart: unless-stopped
YAML
beside() { docker exec probectl-neighbour-1 nc -z 127.0.0.1 9444; }
./server.sh mcp on | grep -F "https://$name:9444/" >/dev/null || fail "it does not say where AI applications ask"
wait_for 60 "the owner's program shares the control plane's network" beside
asker="$(cli api-tokens create --body '{"name":"drill-ai","expires_in_hours":1,"scopes":["read","ai.query"]}' --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')"
# asks CA: what the server answers to a request with this token, or without one.
asks() { curl -sS --cacert "$1" -H 'Content-Type: application/json' ${2:+-H "Authorization: Bearer $2"} -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "https://$name:9444/"; }
asks probectl-ca.crt "$asker" | grep -F '"list_tests"' >/dev/null || fail "the AI application gets no list of what it can ask"
[ "$(curl -sS -o /dev/null -w '%{http_code}' --cacert probectl-ca.crt -d '{}' "https://$name:9444/")" = 401 ] || fail "it answers without a token"
echo "ok: an AI application gets an answer with its token, and none without"

part "The computer restarts"
if [ "${CI:-}" = true ]; then
  sudo systemctl restart docker # as after a boot, Docker starts everything at once
else
  # shellcheck disable=SC2046 # one name a word
  docker restart $(docker ps -q) >/dev/null
fi
wait_for 180 "the control plane is ready again" docker exec probectl-control-1 /usr/local/bin/app ready
wait_for 120 "the agent is online again" agent_online
wait_for 60 "nobody was signed out" still_signed_in probectl-ca.crt
# Docker starts everything at once, and what shares a network can only join one that is there. Two people run it at the
# same moment: the second one waits for the first, and neither takes containers away from the other.
./server.sh >/dev/null & first=$!
second="$(./server.sh 2>&1)" || fail "a second ./server.sh beside the first ended with: $second"
wait "$first" || fail "the first ./server.sh failed beside a second one"
wait_for 60 "the owner's program is back after ./server.sh, which two people ran at once" beside

part "The server renews its own certificate"
before="$(served 443)"
# Its name with another one below it, so that the renewal is due today and not in nine months.
docker exec -e "PROBECTL_CERT_HOSTS=$name,extra.$name" probectl-front-renewal-1 /usr/local/bin/app gen-cert --renew --ca-key /var/lib/probectl/ca.key /certs
another() { [ "$(served 443)" != "$before" ]; }
wait_for 60 "browsers get the renewed certificate" another
still_signed_in probectl-ca.crt >/dev/null || fail "whoever trusts the authority of the server has to trust it anew"
agent_goes_on "under the renewed certificate"

part "A backup, while it runs"
./server.sh backup "$work/backups" --keep 1
sleep 1; ./server.sh backup "$work/backups" --keep 1 >/dev/null
[ "$(find "$work/backups" -name '*.backup' | wc -l)" = 1 ] || fail "--keep 1 keeps $(find "$work/backups" -name '*.backup' | wc -l)"
backup="$(find "$work/backups" -name '*.backup')"; key="$(sed -n "s/^PROBECTL_ENVELOPE_KEY='\(.*\)'$/\1/p" deploy/compose/.env)"
if tar -xOf "$backup" answers settings folders manifest | grep -a -F -e "$key" -e PROBECTL_ENVELOPE_KEY -e "$admin" >/dev/null; then fail "the backup can be read without the key"; fi
refuses "a restore over a server with data" "has a probectl server with data of its own" ./server.sh restore "$backup"

part "Everything is lost, and comes back"
./server.sh down --yes >/dev/null 2>&1
[ -z "$(docker volume ls -q --filter name='^probectl_')" ] || fail "down left data behind: $(docker volume ls -q --filter name='^probectl_' | tr '\n' ' ')"
refuses "a wrong key" "that key does not open this backup" env PROBECTL_ENVELOPE_KEY="$(head -c 32 /dev/zero | base64)" ./server.sh restore "$backup"
tar -C "$work" -xf "$backup"
head -c 200000 "$work/settings" > "$work/short"; mv "$work/short" "$work/settings"; tar -C "$work" -cf "$work/damaged.backup" about manifest settings events measurements folders answers
refuses "a damaged backup" "the backup is damaged" env PROBECTL_ENVELOPE_KEY="$key" ./server.sh restore "$work/damaged.backup"
[ -z "$(docker volume ls -q --filter name='^probectl_')" ] && [ ! -e deploy/compose/.env ] || fail "a failed restore left something behind"
PROBECTL_ENVELOPE_KEY="$key" ./server.sh restore "$backup" >/dev/null
[ "$(cli test list | awk '/9443/ { print $1 }')" = "$test_id" ] || fail "the test did not come back"
cli flow top --query by=src | grep -F 10.9.8.7 >/dev/null || fail "the flow records did not come back"
wait_for 60 "nobody was signed out" still_signed_in probectl-ca.crt
wait_for 180 "the agent came back by itself" agent_online
wait_for 120 "and measures" measured
asks probectl-ca.crt "$asker" | grep -F '"list_tests"' >/dev/null || fail "the AI application lost its access"
wait_for 60 "the owner's program came back too" beside

part "A company's certificate, and its renewal while the server runs"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Drill company CA" -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
issue() { # issue FILE NAME
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  openssl x509 -req -in "$work/$1.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 20 -extfile <(printf 'subjectAltName=DNS:%s' "$2") -out "$work/$1.crt" 2>/dev/null
}
issue first "$name"; issue second "$name"; issue other other.test
company() { ./server.sh setup --name "$name" --admin "$admin" --cert "$work/$1.crt" --key "$work/$2.key" --ca "$work/ca.crt"; }
refuses "a certificate for another name" "is not for $name" company other other
refuses "a key of another certificate" "does not belong to" company first second
company first first >/dev/null
serves() { [ "$(served "$1")" = "$(openssl x509 -in "$work/$2.crt" -noout -fingerprint -sha256)" ]; }
wait_for 60 "browsers get the company's certificate" serves 443 first
wait_for 60 "the sign-in page shows it too" serves 5556 first
since="$(docker inspect -f '{{.State.StartedAt}}' probectl-control-1)"
company second second >/dev/null
wait_for 60 "browsers get the renewed one" serves 443 second
wait_for 60 "the sign-in page shows it too" serves 5556 second
wait_for 60 "AI applications get it too" serves 9444 second
[ "$(docker inspect -f '{{.State.StartedAt}}' probectl-control-1)" = "$since" ] || fail "the renewal restarted the control plane"
[ "$(sign_in "$work/ca.crt" "$password")" = "$admin" ] || fail "nobody can sign in under the company's certificate"
echo "ok: signed in under the company's certificate"
agent_goes_on "under the company's certificate, although it joined under another one"

part "Nothing of it is left"
./server.sh down --yes >/dev/null 2>&1
[ -z "$(docker volume ls -q --filter name='^probectl_')$(docker ps -aq --filter label=com.docker.compose.project=probectl)" ] || fail "down left something behind"
[ -z "$(cd "$folder" && find . -newer "$work/started" -type f -name '.env' -o -name 'accounts.tsv' | head -1)" ] || fail "down left settings behind"
rm -f deploy/compose/own.yml
printf '\nONE SERVER DRILL PASSED in %ss\n' "$SECONDS"
