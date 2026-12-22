#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
# Exercise the real terraform_data provisioners with a harmless CLI stub.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/module" "$tmp/bin"
cp deploy/terraform/modules/probectl-resources/*.tf "$tmp/module/"
cat > "$tmp/main.tf" <<'HCL'
variable "token" {
  type      = string
  sensitive = true
}
module "fixture" {
  source  = "./module"
  api_url = "https://control.example.test"
  tenant  = "fixture-tenant"
  token   = var.token
  resources = {
    fixture = {
      method = "POST"
      path   = "/v1/tests"
      body   = { credential = "body-sentinel-not-a-secret" }
    }
  }
  slos = { checkout = { document = "kind: SLO" } }
}
HCL
cat > "$tmp/bin/probectl" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$@" >> "$PROBECTL_PROOF_DIR/argv"
printf '%s\n' "$PROBECTL_API_TOKEN" >> "$PROBECTL_PROOF_DIR/env"
printf '%s %s\n' "$6" "$7" >> "$PROBECTL_PROOF_DIR/calls"
for arg do
  if [ "$arg" = '--body-file' ]; then
    cat > "$PROBECTL_PROOF_DIR/body.$(basename "$7")"
    break
  fi
done
case "$7" in
  /v1/slos/*) printf '%s\n' '{"name":"checkout","document":"kind: SLO\nmetadata:\n  name: checkout\n","revision":1}' ;;
  *) printf '%s\n' '{"id":"fixture-id","credential":"receipt-sentinel-not-a-secret"}' ;;
esac
SH
chmod 700 "$tmp/bin/probectl"
export PATH="$tmp/bin:$PATH"
export PROBECTL_PROOF_DIR="$tmp"
export TF_VAR_token='bearer-sentinel-not-a-secret'
export PROBECTL_API_TOKEN="$TF_VAR_token"
terraform -chdir="$tmp" init -backend=false -input=false > "$tmp/init.log"
terraform -chdir="$tmp" apply -auto-approve -input=false -no-color > "$tmp/apply.log"
terraform -chdir="$tmp" destroy -auto-approve -input=false -no-color > "$tmp/destroy.log"

for channel in argv apply.log destroy.log; do
  if grep -q -F -e "$TF_VAR_token" -e 'body-sentinel-not-a-secret' -e 'receipt-sentinel-not-a-secret' "$tmp/$channel"; then
    echo "Terraform leaked a credential into $channel" >&2
    for marker in "$TF_VAR_token" 'body-sentinel-not-a-secret' 'receipt-sentinel-not-a-secret'; do
      if grep -q -F -- "$marker" "$tmp/$channel"; then
        case "$marker" in
          "$TF_VAR_token") echo '  bearer' >&2 ;;
          'body-sentinel-not-a-secret') echo '  body' >&2 ;;
          *) echo '  receipt' >&2 ;;
        esac
      fi
    done
    exit 1
  fi
done
if grep -q -x -F -e '--token' -e '--body' "$tmp/argv"; then
  echo 'Terraform passed a credential-bearing option in argv' >&2
  exit 1
fi
if [ "$(grep -c -x -F -- "$TF_VAR_token" "$tmp/env")" != 4 ] ||
   ! grep -q -x -F -- '--body-file' "$tmp/argv" ||
   ! grep -q -F -- 'body-sentinel-not-a-secret' "$tmp/body.tests" ||
   [ -e "$tmp/module/.probectl-state/$(printf %s fixture | shasum -a 256 | cut -c1-24).id" ]; then
  echo 'Terraform create/destroy did not preserve the credential or body channel' >&2
  exit 1
fi
# An SLO goes to the route that creates one, and is deleted by its name.
if [ "$(cat "$tmp/body.definitions")" != '{"document":"kind: SLO"}' ] ||
   [ "$(sort "$tmp/calls" | tr '\n' ',')" != 'DELETE /v1/slos/definitions/checkout,DELETE /v1/tests/fixture-id,POST /v1/slos/definitions,POST /v1/tests,' ]; then
  echo 'Terraform did not create and delete each resource on its own route:' >&2
  cat "$tmp/calls" >&2
  exit 1
fi
echo 'Terraform resource argv and body channel: ok'
