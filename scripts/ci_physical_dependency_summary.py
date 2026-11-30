#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Report only safe test identities from the physical dependency proof."""

import argparse
import json
import re
import subprocess
import sys
from collections import deque
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "scripts/ci_integration_proof_duplicates.json"
STEP_ID = "06-physical"
PACKAGE = "github.com/ctlplne/probectl/internal/control"
RESULT = re.compile(r"^--- (PASS|FAIL|SKIP): (Test[A-Z][A-Za-z0-9_]*)(?:\s|\()")
SITE = re.compile(r"(?<![A-Za-z0-9_.])([A-Za-z0-9_]+\.go):([1-9][0-9]*):")
SHA = re.compile(r"[0-9a-f]{40}\Z")
POSITIVE = re.compile(r"[1-9][0-9]*\Z")


def expected_roots(manifest):
    if manifest.get("schema_version") != 1:
        raise ValueError("incompatible physical proof manifest")
    steps = [step for step in manifest.get("steps", []) if step.get("id") == STEP_ID]
    if (
        len(steps) != 1
        or steps[0].get("name") != "Physical dependency routing and tenant isolation"
    ):
        raise ValueError("missing or repeated physical proof step")
    packages = steps[0].get("packages", {})
    if set(packages) != {PACKAGE}:
        raise ValueError("physical proof package changed")
    roots = packages[PACKAGE]
    if len(roots) != 5 or any(
        not re.fullmatch(r"Test[A-Z][A-Za-z0-9_]*", name) or counts != [1, 1, 0]
        for name, counts in roots.items()
    ):
        raise ValueError("physical proof root inventory changed")
    return set(roots)


def observe(lines, expected):
    results = {}
    locations = {}
    recent = deque(maxlen=3)
    unexpected = set()
    package_failed = False
    for line in lines:
        site = SITE.search(line)
        if site:
            recent.append(f"{site.group(1)}:{site.group(2)}")
        result = RESULT.match(line)
        if result:
            action, name = result.groups()
            if name not in expected:
                unexpected.add(name)
            else:
                results.setdefault(name, []).append(action)
                locations[name] = tuple(recent)
                recent.clear()
        if line.strip() == "FAIL" or line.startswith("FAIL\t" + PACKAGE):
            package_failed = True
    return results, locations, unexpected, package_failed


def report(results, locations, unexpected, package_failed, expected, binding):
    passed = sum(results.get(name) == ["PASS"] for name in expected)
    print(f"physical proof {binding}: {passed}/{len(expected)} exact roots passed")
    errors = []
    for name in sorted(expected):
        actions = results.get(name, [])
        if actions == ["PASS"]:
            continue
        state = "missing" if not actions else "/".join(actions)
        sites = ", ".join(locations.get(name, ()))
        detail = f" at {sites}" if sites else ""
        errors.append(f"{name}: {state}{detail}")
    for name in sorted(unexpected):
        errors.append(f"unexpected top-level root: {name}")
    if package_failed and not errors:
        errors.append("package failed after the expected roots completed")
    for error in errors:
        # All interpolated names and source sites were restricted by RESULT/SITE.
        # Never print an original Go output line: it may contain credentials.
        print(f"::error title=Physical dependency proof::{error}")
    return 1 if errors else 0


def selftest():
    expected = expected_roots(json.loads(MANIFEST.read_text(encoding="utf-8")))
    names = sorted(expected)
    good = [f"--- PASS: {name} (0.01s)\n" for name in names]
    results, sites, extra, failed = observe(good, expected)
    assert report(results, sites, extra, failed, expected, "selftest") == 0
    planted = good.copy()
    planted[:1] = [
        "password=planted-secret-must-not-appear\n",
        "    alert_dependency_physical_linux_integration_test.go:123: secret output\n",
        f"--- FAIL: {names[0]} (0.01s)\n",
    ]
    from contextlib import redirect_stdout
    from io import StringIO

    for changed in (
        planted,
        good[:-1],
        good + good[:1],
        [good[0].replace("PASS", "SKIP", 1), *good[1:]],
    ):
        stream = StringIO()
        with redirect_stdout(stream):
            result = report(*observe(changed, expected), expected, "selftest")
        assert result == 1 and "::error" in stream.getvalue()
        assert "planted-secret-must-not-appear" not in stream.getvalue()
    print(
        "physical dependency summary selftest: planted failures refused without raw output"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "SELFTEST"))
    parser.add_argument("--log", type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--run-id")
    parser.add_argument("--attempt")
    args = parser.parse_args()
    if args.mode == "SELFTEST":
        selftest()
        return 0
    if not args.log or not args.sha or not args.run_id or not args.attempt:
        parser.error("check needs --log, --sha, --run-id and --attempt")
    if not SHA.fullmatch(args.sha) or not all(
        POSITIVE.fullmatch(value) for value in (args.run_id, args.attempt)
    ):
        raise ValueError("invalid exact run binding")
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    if head != args.sha:
        raise ValueError("physical proof summary checkout differs from the exact SHA")
    expected = expected_roots(json.loads(MANIFEST.read_text(encoding="utf-8")))
    lines = args.log.read_text(encoding="utf-8", errors="replace").splitlines()
    binding = f"{args.sha[:12]}/{args.run_id}/{args.attempt}"
    return report(*observe(lines, expected), expected, binding)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        # These errors describe trusted inputs or file paths, never raw log text.
        print(
            f"::error title=Physical dependency proof::safe summary unavailable: {error}"
        )
        sys.exit(1)
