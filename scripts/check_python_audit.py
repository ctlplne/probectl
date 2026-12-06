#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Require a complete, clean pip-audit receipt for every pinned Python package."""

import argparse
import json
import re
import sys
from pathlib import Path


PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)(?:\s|$)")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_packages(lock: str) -> dict[str, str]:
    packages = {}
    for line in lock.splitlines():
        if not line or line[0].isspace() or line.startswith("#"):
            continue
        match = PIN.match(line)
        if match is None:
            raise ValueError(f"unrecognized or unpinned lock entry: {line[:100]}")
        name, version = normalize(match[1]), match[2]
        if name in packages:
            raise ValueError(f"duplicate lock package: {name}")
        packages[name] = version
    if not packages:
        raise ValueError("lock has no pinned packages")
    return packages


def check(lock: str, report: object) -> None:
    expected = locked_packages(lock)
    if not isinstance(report, dict) or not isinstance(report.get("dependencies"), list):
        raise ValueError("pip-audit receipt has no dependencies list")
    actual = {}
    vulnerable = []
    for dep in report["dependencies"]:
        if not isinstance(dep, dict) or not isinstance(dep.get("name"), str) or not isinstance(dep.get("version"), str):
            raise ValueError("pip-audit receipt contains an incomplete package")
        name = normalize(dep["name"])
        if name in actual:
            raise ValueError(f"duplicate audited package: {name}")
        actual[name] = dep["version"]
        advisories = dep.get("vulns")
        if not isinstance(advisories, list):
            raise ValueError(f"pip-audit receipt has no advisory verdict for {name}")
        for advisory in advisories:
            vulnerable.append(f"{name}=={dep['version']}: {advisory.get('id', 'unknown advisory')}")
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        changed = sorted(name for name in expected.keys() & actual.keys() if expected[name] != actual[name])
        raise ValueError(f"pip-audit receipt does not match lock: missing={missing}, extra={extra}, changed={changed}")
    if vulnerable:
        raise ValueError("Python dependency advisories: " + ", ".join(vulnerable))


def selftest() -> None:
    lock = "# hashed lock\nstructlog==25.5.0 \\\n    --hash=sha256:abc\n"
    clean = {"dependencies": [{"name": "structlog", "version": "25.5.0", "vulns": []}]}
    check(lock, clean)
    cases = [
        (lock, {"dependencies": [{"name": "structlog", "version": "25.5.0", "vulns": [{"id": "TEST-ADVISORY"}]}]}),
        (lock, {"dependencies": []}),
        (lock, {"dependencies": [{"name": "structlog", "version": "0.0.0", "vulns": []}]}),
        (lock, {"dependencies": [{"name": "structlog", "version": "25.5.0"}]}),
        ("structlog>=25.5.0\n", clean),
    ]
    for bad_lock, bad_report in cases:
        try:
            check(bad_lock, bad_report)
        except ValueError:
            continue
        raise AssertionError("Python advisory gate accepted a planted failure")
    print("Python advisory gate self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path)
    parser.add_argument("--audit", type=Path)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    try:
        if args.selftest:
            selftest()
            return 0
        if args.lock is None or args.audit is None:
            parser.error("--lock and --audit are required")
        check(args.lock.read_text(), json.loads(args.audit.read_text()))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"python advisory gate: {exc}", file=sys.stderr)
        return 1
    print(f"Python advisory gate passed: {args.lock}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
