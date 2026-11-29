#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Record the unchanged integration command's executed Go test inventory.

The JSONL artifact contains only Go event metadata, never test Output text.
Failing-test output reaches the CI log for diagnosis; passing verbose logs do not.
"""

import argparse
from collections import Counter, defaultdict
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


FIELDS = ("Time", "Action", "Package", "Test", "Elapsed")
TERMINAL = {"pass", "fail", "skip"}


class Inventory:
    def __init__(self):
        self.packages = {}
        self.tests = {}
        self.errors = []

    def add(self, event):
        package = event.get("Package")
        action = event.get("Action")
        name = event.get("Test")
        if not isinstance(package, str) or not package or not isinstance(action, str):
            self.errors.append("event missing package or action")
            return
        state = (
            self.tests.setdefault((package, name), Counter())
            if name
            else self.packages.setdefault(package, Counter())
        )
        state[action] += 1
        if action in TERMINAL:
            elapsed = event.get("Elapsed")
            if isinstance(elapsed, (int, float)) and elapsed >= 0:
                state["elapsed_seconds"] = elapsed

    def summary(self):
        if not self.packages:
            self.errors.append("no completed package inventory")
        for package, state in self.packages.items():
            if state["start"] != 1 or sum(state[x] for x in TERMINAL) != 1:
                self.errors.append(
                    f"missing or duplicate package completion: {package}"
                )
        for (package, name), state in self.tests.items():
            if state["run"] != 1 or sum(state[x] for x in TERMINAL) != 1:
                self.errors.append(
                    f"missing or duplicate test completion: {package}/{name}"
                )
        return {
            "schema_version": 1,
            "packages": {
                package: dict(state) for package, state in sorted(self.packages.items())
            },
            "tests": [
                {"package": package, "name": name, **dict(state)}
                for (package, name), state in sorted(self.tests.items())
            ],
            "errors": self.errors,
        }


def record(events_path, summary_path, command):
    events_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    inventory = Inventory()
    malformed = 0
    diagnostics = defaultdict(list)
    started = time.monotonic()
    with gzip.open(events_path, "wt", encoding="utf-8") as sink:
        child = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        assert child.stdout is not None
        try:
            for line in child.stdout:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    malformed += 1
                    sys.stdout.write(line)
                    sys.stdout.flush()
                    continue
                if not isinstance(event, dict):
                    malformed += 1
                    continue
                stripped = {key: event[key] for key in FIELDS if key in event}
                sink.write(json.dumps(stripped, separators=(",", ":")) + "\n")
                inventory.add(stripped)
                if event.get("Action") == "output":
                    diagnostics[(event.get("Package"), event.get("Test"))].append(
                        event.get("Output", "")
                    )
                elif event.get("Action") in TERMINAL:
                    key = (event.get("Package"), event.get("Test"))
                    buffered = diagnostics.pop(key, [])
                    if event.get("Action") == "fail":
                        sys.stdout.write("".join(buffered))
                        sys.stdout.flush()
        finally:
            child.stdout.close()
            status = child.wait()
    summary = inventory.summary()
    if malformed:
        summary["errors"].append(f"{malformed} non-JSON Go test event(s)")
    summary["command_exit_code"] = status
    summary["wall_seconds"] = round(time.monotonic() - started, 3)
    summary["github_sha"] = os.environ.get("GITHUB_SHA", "")
    summary["github_run_id"] = os.environ.get("GITHUB_RUN_ID", "")
    summary["github_run_attempt"] = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    summary["go_version"] = os.environ.get("GO_VERSION", "")
    summary["runner_os"] = os.environ.get("RUNNER_OS", "")
    summary["runner_arch"] = os.environ.get("RUNNER_ARCH", "")
    summary["event_file"] = events_path.name
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    packages = sorted(
        (
            (row.get("elapsed_seconds", 0), package)
            for package, row in summary["packages"].items()
            if row.get("pass") == 1
        ),
        reverse=True,
    )
    roots = sorted(
        (
            (row.get("elapsed_seconds", 0), row["package"], row["name"])
            for row in summary["tests"]
            if row.get("pass") == 1 and "/" not in row["name"]
        ),
        reverse=True,
    )
    package_seconds = sum(elapsed for elapsed, _ in packages)
    print(
        f"integration inventory: {len(summary['packages'])} packages, {len(summary['tests'])} test/subtest names, {sum(row.get('skip', 0) for row in summary['tests'])} skips",
        flush=True,
    )
    print(
        f"integration command wall: {summary['wall_seconds']:.2f}s; passing package elapsed sum: {package_seconds:.2f}s",
        flush=True,
    )
    for elapsed, package in packages[:15]:
        print(f"integration package time: {elapsed:.2f}s {package}", flush=True)
    for elapsed, package, name in roots[:20]:
        print(f"integration root time: {elapsed:.2f}s {package}/{name}", flush=True)
    if status or summary["errors"]:
        for error in summary["errors"][:20]:
            print("::error::integration inventory: " + error, file=sys.stderr)
        return status or 1
    return 0


def selftest():
    good = [
        {"Package": "example.test/a", "Action": "start"},
        {"Package": "example.test/a", "Test": "TestOuter", "Action": "run"},
        {"Package": "example.test/a", "Test": "TestOuter/child", "Action": "run"},
        {
            "Package": "example.test/a",
            "Test": "TestOuter/child",
            "Action": "pass",
            "Elapsed": 0.1,
        },
        {
            "Package": "example.test/a",
            "Test": "TestOuter",
            "Action": "pass",
            "Elapsed": 0.2,
        },
        {"Package": "example.test/a", "Action": "pass"},
    ]
    inv = Inventory()
    for row in good:
        inv.add(row)
    result = inv.summary()
    assert not result["errors"] and len(result["tests"]) == 2
    assert result["tests"][0]["elapsed_seconds"] == 0.2
    for removed in (good[:3] + good[4:], good[:-1]):
        inv = Inventory()
        for row in removed:
            inv.add(row)
        assert inv.summary()["errors"]
    inv = Inventory()
    for row in good + good[1:2]:
        inv.add(row)
    assert inv.summary()["errors"]
    with tempfile.TemporaryDirectory(prefix="probectl-inventory-") as directory:
        root = Path(directory)
        child = (
            "import json; rows = "
            + repr(good)
            + "; [print(json.dumps(row)) for row in rows]"
        )
        command = [sys.executable, "-c", child]
        assert record(root / "good.jsonl.gz", root / "good.json", command) == 0
        assert json.loads((root / "good.json").read_text())["tests"][0]["pass"] == 1
        failed = [sys.executable, "-c", child + "; raise SystemExit(7)"]
        assert record(root / "failed.jsonl.gz", root / "failed.json", failed) == 7
        assert json.loads((root / "failed.json").read_text())["command_exit_code"] == 7
    print(
        "integration inventory selftest: complete, missing and duplicate events checked"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("selftest")
    run = sub.add_parser("record")
    run.add_argument("--events", type=Path, required=True)
    run.add_argument("--summary", type=Path, required=True)
    run.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.mode == "selftest":
        selftest()
        return 0
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("record requires a Go test command")
    return record(args.events, args.summary, command)


if __name__ == "__main__":
    raise SystemExit(main())
