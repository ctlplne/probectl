#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$repo_root" python3 - <<'PY'
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(os.environ["REPO_ROOT"])
sources = (
    "scripts/backup_clickhouse.sh",
    "scripts/restore_clickhouse.sh",
    "scripts/backup_restore_drill.sh",
    "scripts/run_completeness_audit.sh",
    "deploy/backup/compose-backup.yml",
    "deploy/backup/k8s-cronjob-clickhouse.yaml",
    "deploy/compose/dev.yml",
    "deploy/compose/probectl.prod.yml",
    "deploy/compose/completeness-audit.yml",
    "deploy/compose/prod/clickhouse-init.sh",
    "deploy/helm/probectl/templates/backup-cronjobs.yaml",
    "deploy/helm/probectl/templates/restore-job.yaml",
)
problems = []
for name in sources:
    data = (root / name).read_text()
    if re.search(r"--password(?:\s|=)", data):
        problems.append(f"{name}: clickhouse-client password in argv")
    if re.search(r'--arg\s+password\s+"\$(?:CLICKHOUSE_READER_PASSWORD|PROMETHEUS_PASSWORD)"', data):
        problems.append(f"{name}: completeness probe password in jq argv")
    if name.endswith("clickhouse-init.sh") and re.search(r'--query\s+"\$3"', data):
        problems.append(f"{name}: credential-bearing SQL in argv")

with tempfile.TemporaryDirectory(prefix="probectl-ch-argv-") as scratch:
    tmp = Path(scratch)
    docker_stub = tmp / "docker"
    docker_stub.write_text("""#!/usr/bin/env python3
import os,sys
from pathlib import Path
Path(os.environ['ARGV_CAPTURE']).open('a').write(repr(sys.argv[1:])+'\\n')
Path(os.environ['ENV_CAPTURE']).open('a').write(os.environ.get('CLICKHOUSE_USER','')+':'+os.environ.get('CLICKHOUSE_PASSWORD','')+'\\n')
sys.exit(77 if 'clickhouse-client' in sys.argv else 0)
""")
    docker_stub.chmod(0o700)
    client_stub = tmp / "clickhouse-client"
    client_stub.write_text("""#!/usr/bin/env python3
import os,sys
from pathlib import Path
Path(os.environ['ARGV_CAPTURE']).open('a').write(repr(sys.argv[1:])+'\\n')
Path(os.environ['ENV_CAPTURE']).open('a').write(os.environ.get('CLICKHOUSE_USER','')+':'+os.environ.get('CLICKHOUSE_PASSWORD','')+'\\n')
Path(os.environ['STDIN_CAPTURE']).open('a').write(sys.stdin.read())
""")
    client_stub.chmod(0o700)

    for kind in ("backup", "restore"):
        secret = "ci-" + kind + "-sentinel"
        args_file, env_file = tmp / (kind + "-argv"), tmp / (kind + "-env")
        env = os.environ.copy()
        env.update(PATH=str(tmp) + os.pathsep + env["PATH"], ARGV_CAPTURE=str(args_file),
                   ENV_CAPTURE=str(env_file), CH_USER="ci-user", CH_PASSWORD=secret,
                   PROBECTL_CLICKHOUSE_BACKUP_ACK="encrypted-clickhouse-backup-target",
                   PROBECTL_CLICKHOUSE_RESTORE_ACK="accept-unsealed-clickhouse-artifact")
        if kind == "backup":
            argv = ["bash", str(root / "scripts/backup_clickhouse.sh"), str(tmp / "out")]
        else:
            artifact = tmp / "fixture.zip"
            artifact.write_bytes(b"disposable-checksum-fixture")
            (tmp / "fixture.zip.sha256").write_text(hashlib.sha256(artifact.read_bytes()).hexdigest() + "  fixture.zip\n")
            argv = ["bash", str(root / "scripts/restore_clickhouse.sh"), str(artifact)]
        run = subprocess.run(argv, env=env, cwd=root, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if run.returncode != 77:
            problems.append(f"{kind}: fake ClickHouse command was not reached (exit {run.returncode})")
            continue
        args = args_file.read_text()
        if secret in args:
            problems.append(f"{kind}: password reached Docker/client argv")
        if "-e', 'CLICKHOUSE_USER'" not in args or "-e', 'CLICKHOUSE_PASSWORD'" not in args:
            problems.append(f"{kind}: Compose must forward user/password by environment name")
        if "ci-user:" + secret not in env_file.read_text():
            problems.append(f"{kind}: Docker did not receive env-only credentials")

    env = os.environ.copy()
    admin, control, reader = "ci-admin-secret-123", "ci-control-secret-123", "ci-reader-secret-123"
    args_file, env_file, stdin_file = tmp / "init-argv", tmp / "init-env", tmp / "init-stdin"
    env.update(PATH=str(tmp) + os.pathsep + env["PATH"], ARGV_CAPTURE=str(args_file),
               ENV_CAPTURE=str(env_file), STDIN_CAPTURE=str(stdin_file),
               CLICKHOUSE_ADMIN_PASSWORD=admin, CLICKHOUSE_CONTROL_PASSWORD=control,
               CLICKHOUSE_READER_PASSWORD=reader)
    run = subprocess.run(["bash", str(root / "deploy/compose/prod/clickhouse-init.sh")],
                         env=env, cwd=root, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if run.returncode:
        problems.append(f"clickhouse-init: fake client run failed (exit {run.returncode})")
    else:
        args, client_env, sql = args_file.read_text(), env_file.read_text(), stdin_file.read_text()
        if any(secret in args for secret in (admin, control, reader)):
            problems.append("clickhouse-init: password or SQL reached client argv")
        if not all(secret in client_env for secret in (admin, control, reader)):
            problems.append("clickhouse-init: env-only credentials were not passed")
        if control not in sql or reader not in sql:
            problems.append("clickhouse-init: user password SQL did not reach stdin")

if problems:
    for problem in problems:
        print("::error::" + problem, file=sys.stderr)
    sys.exit(1)
print("ClickHouse backup, restore and provisioning secrets stay out of argv")
PY
