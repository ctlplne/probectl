#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# The sample shop of `./scripts/trial.sh samples`: a site that does not exist. Every
# ten seconds it sends what a page visit and the service behind it would send,
# through the same listeners a real site and a real app use.
set -u
send() { curl -fsS --max-time 10 --cacert /certs/ca.crt -o /dev/null -H 'Content-Type: application/json' "$@" || true; }
otlp() { send -H "Authorization: Bearer $OTLP_TOKEN" --data "$2" "https://localhost:4318/v1/$1"; }
service='"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"sample-shop"}}]}'
n=0
while :; do
  n=$((n + 1))
  now="$(date +%s)"
  slow=$((n % 12 == 0))                     # one slow, failing visit every two minutes
  ms=$((120 + (n * 37) % 90 + slow * 1800))
  id="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  page="$([ $((n % 3)) = 0 ] && echo /checkout || echo /products)"
  send -H 'Origin: https://shop.sample.example' --data "{\"v\":1,\"key\":\"pk_sample_shop\",\"consent\":true,\"id\":\"$id\",\"host\":\"shop.sample.example\",\"page\":\"$page\",\"browser\":\"chrome\",\"errors\":$slow,\"vitals\":{\"ttfb_ms\":$ms,\"fcp_ms\":$((ms + 180)),\"lcp_ms\":$((ms * 2 + 400)),\"inp_ms\":60,\"cls\":0.02,\"load_ms\":$((ms * 3 + 500))}}" \
    https://localhost:8443/ingest/rum
  [ -n "${OTLP_TOKEN:-}" ] || { sleep 10; continue; }
  span="$(printf %s "$id" | cut -c1-16)"
  otlp traces "{\"resourceSpans\":[{$service,\"scopeSpans\":[{\"scope\":{\"name\":\"sample\"},\"spans\":[{\"traceId\":\"$id\",\"spanId\":\"$span\",\"name\":\"GET $page\",\"kind\":2,\"startTimeUnixNano\":\"${now}000000000\",\"endTimeUnixNano\":\"$((now + ms / 1000))$(printf %03d $((ms % 1000)))000000\",\"attributes\":[{\"key\":\"http.request.method\",\"value\":{\"stringValue\":\"GET\"}},{\"key\":\"url.path\",\"value\":{\"stringValue\":\"$page\"}},{\"key\":\"http.response.status_code\",\"value\":{\"intValue\":\"$((200 + slow * 303))\"}}],\"status\":{\"code\":$((slow * 2))}}]}]}]}"
  otlp metrics "{\"resourceMetrics\":[{$service,\"scopeMetrics\":[{\"scope\":{\"name\":\"sample\"},\"metrics\":[{\"name\":\"sample.shop.response.time\",\"unit\":\"ms\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"${now}000000000\",\"asDouble\":$ms}]}}]}]}]}"
  otlp logs "{\"resourceLogs\":[{$service,\"scopeLogs\":[{\"scope\":{\"name\":\"sample\"},\"logRecords\":[{\"timeUnixNano\":\"${now}000000000\",\"severityNumber\":$((9 + slow * 8)),\"severityText\":\"$([ $slow = 1 ] && echo ERROR || echo INFO)\",\"body\":{\"stringValue\":\"sample shop answered $page in $ms ms\"},\"traceId\":\"$id\",\"spanId\":\"$span\"}]}]}]}"
  sleep 10
done
