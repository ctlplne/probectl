#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
config_json="$(mktemp)"
trap 'rm -f "$config_json"' EXIT

# Render the shipped production overlay using disposable values. No database
# or container is started; the gate inspects the command Docker will receive.
POSTGRES_PASSWORD=ci-only \
POSTGRES_APP_PASSWORD=ci-only \
POSTGRES_KEY_PASSWORD=ci-only \
POSTGRES_AUDIT_MAINTENANCE_PASSWORD=ci-only \
POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD=ci-only \
PROBECTL_SESSION_HMAC_KEY=ci-only \
CLICKHOUSE_ADMIN_PASSWORD=ci-only \
CLICKHOUSE_CONTROL_PASSWORD=ci-only \
CLICKHOUSE_READER_PASSWORD=ci-only \
NATS_PASSWORD=ci-only \
PROBECTL_SIEM_ENDPOINT=https://ci.invalid/siem \
PROMETHEUS_CONTROL_PASSWORD=ci-only \
PROBECTL_IMAGE=ghcr.io/ctlplne/probectl-control:v0.4.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  docker compose -f "$repo_root/deploy/compose/probectl.yml" \
    -f "$repo_root/deploy/compose/probectl.prod.yml" config --format json > "$config_json"

CONFIG_JSON="$config_json" REPO_ROOT="$repo_root" python3 - <<'PY'
import json
import os
from pathlib import Path
import re
import sys

services = json.loads(Path(os.environ["CONFIG_JSON"]).read_text())["services"]
root = Path(os.environ["REPO_ROOT"])
problems = []
for service, secret, variable, sql_file in (
    ("pg-audituser", "POSTGRES_AUDIT_MAINTENANCE_PASSWORD", "audit_password", "provision-audit-maintenance-login.sql"),
    ("pg-envelopeuser", "POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD", "envelope_password", "provision-envelope-maintenance-login.sql"),
):
    cfg = services[service]
    command = " ".join(map(str, (cfg.get("entrypoint") or []) + (cfg.get("command") or [])))
    if secret in command or re.search(r"(?:^|\s)-v\s+" + variable + r"=", command):
        problems.append(f"{service}: maintenance password must not enter psql argv")
    if secret not in cfg.get("environment", {}):
        problems.append(f"{service}: maintenance password environment is missing")
    sql = (root / "deploy/compose" / sql_file).read_text()
    if not re.search(r"(?m)^\\getenv\s+" + variable + r"\s+" + secret + r"\s*$", sql):
        problems.append(f"{sql_file}: psql must read the password from its environment")
    if "PASSWORD :'" + variable + "'" not in sql:
        problems.append(f"{sql_file}: role password must use the captured psql variable")

if problems:
    for problem in problems:
        print("::error::" + problem, file=sys.stderr)
    sys.exit(1)
print("Compose maintenance passwords stay out of psql argv")
PY
