#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Compare complete executed test inventories on one exact source and toolchain.

This checks execution, not coverage profiles or prefix planted failures. A
split needs a qualified profile merger and the existing prefix controls too.
"""

import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re


CONTEXT = ("github_sha", "go_version", "runner_os", "runner_arch")
TERMINAL = ("pass", "fail", "skip")


def outcome(row):
    if row.get("run") != 1 or sum(row.get(key, 0) for key in TERMINAL) != 1:
        raise ValueError("missing or duplicate test run/completion")
    return next(key for key in TERMINAL if row.get(key) == 1)


def validate(summary):
    if summary.get("schema_version") != 1:
        raise ValueError("incompatible inventory schema")
    if summary.get("command_exit_code") != 0 or summary.get("errors"):
        raise ValueError("failed or incomplete test command")
    if any(not summary.get(key) for key in CONTEXT):
        raise ValueError("missing source, toolchain or runner context")
    if not re.fullmatch(r"[0-9a-f]{40}", summary["github_sha"]):
        raise ValueError("invalid exact source SHA")
    packages = summary.get("packages")
    tests = summary.get("tests")
    if not isinstance(packages, dict) or not packages or not isinstance(tests, list):
        raise ValueError("empty or malformed package/test inventory")
    seen = set()
    for package, row in packages.items():
        if not package or row.get("start") != 1:
            raise ValueError(f"missing or repeated package start: {package}")
        if sum(row.get(key, 0) for key in TERMINAL) != 1 or row.get("fail"):
            raise ValueError(f"missing, repeated or failed package result: {package}")
    for row in tests:
        key = (row.get("package"), row.get("name"))
        if not all(key) or key[0] not in packages or key in seen:
            raise ValueError(f"missing, foreign or repeated test identity: {key}")
        seen.add(key)
        if outcome(row) == "fail":
            raise ValueError(f"failed test: {key}")
    for package, row in packages.items():
        has_tests = any(key[0] == package for key in seen)
        if has_tests and row.get("pass") != 1:
            raise ValueError(f"package result disagrees with executed tests: {package}")
    return {key: summary[key] for key in CONTEXT}, {
        (row["package"], row["name"]): outcome(row) for row in tests
    }


def compare(baselines, candidates, expected_sha):
    if not baselines or not candidates:
        raise ValueError("baseline and candidate summaries are required")
    if not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise ValueError("invalid expected source SHA")
    base_context = None
    base_packages = set()
    base_tests = {}
    base_empty_results = {}
    for summary in baselines:
        context, tests = validate(summary)
        if context["github_sha"] != expected_sha:
            raise ValueError("baseline does not match expected source SHA")
        if base_context is not None and context != base_context:
            raise ValueError("baseline source/toolchain/runner context differs")
        base_context = context
        if base_packages.intersection(summary["packages"]):
            raise ValueError("baseline repeats a package")
        base_packages.update(summary["packages"])
        base_tests.update(tests)
        for package, row in summary["packages"].items():
            if not any(key[0] == package for key in tests):
                base_empty_results[package] = "pass" if row.get("pass") else "skip"
    if not base_tests:
        raise ValueError("baseline executed no tests")
    candidate_packages = Counter()
    candidate_tests = {}
    candidate_empty_results = {}
    for summary in candidates:
        context, tests = validate(summary)
        if context != base_context:
            raise ValueError("candidate source/toolchain/runner context differs")
        candidate_packages.update(summary["packages"].keys())
        for package, row in summary["packages"].items():
            if not any(key[0] == package for key in tests):
                candidate_empty_results[package] = "pass" if row.get("pass") else "skip"
        overlap = candidate_tests.keys() & tests.keys()
        if overlap:
            raise ValueError(f"candidate repeats a test/subtest: {sorted(overlap)[0]}")
        candidate_tests.update(tests)
    if set(candidate_packages) != base_packages:
        raise ValueError(
            f"package inventory differs: missing={sorted(base_packages - set(candidate_packages))}, "
            f"extra={sorted(set(candidate_packages) - base_packages)}"
        )
    for package, count in candidate_packages.items():
        if count > 1 and not any(key[0] == package for key in base_tests):
            raise ValueError(f"candidate repeats a package with no tests: {package}")
    if candidate_empty_results != base_empty_results:
        raise ValueError("empty-package pass/skip inventory differs")
    if candidate_tests != base_tests:
        missing = sorted(base_tests.keys() - candidate_tests.keys())
        extra = sorted(candidate_tests.keys() - base_tests.keys())
        changed = sorted(
            key
            for key in base_tests.keys() & candidate_tests.keys()
            if base_tests[key] != candidate_tests[key]
        )
        raise ValueError(
            f"test/subtest inventory differs: missing={missing[:8]}, "
            f"extra={extra[:8]}, changed_result={changed[:8]}"
        )
    return len(base_packages), len(base_tests)


def selftest():
    context = {
        "github_sha": "a" * 40,
        "go_version": "1.26.11",
        "runner_os": "Linux",
        "runner_arch": "X64",
    }

    def sample(packages, tests):
        return {
            "schema_version": 1,
            "command_exit_code": 0,
            "errors": [],
            "packages": {
                name: {"start": 1, "pass" if roots else "skip": 1}
                for name, roots in packages.items()
            },
            "tests": [
                {"package": name, "name": root, "run": 1, "pass": 1}
                for name, root in tests
            ],
            **context,
        }

    baseline = sample(
        {"example/a": True, "example/empty": False},
        [("example/a", name) for name in ("TestA", "TestA/child", "TestB")],
    )
    first = sample(
        {"example/a": True}, [("example/a", "TestA"), ("example/a", "TestA/child")]
    )
    second = sample(
        {"example/a": True, "example/empty": False}, [("example/a", "TestB")]
    )
    assert compare([baseline], [first, second], context["github_sha"]) == (2, 3)
    bad = [
        [first],
        [first, first, second],
        [first, dict(second, github_sha="b" * 40)],
        [first, dict(second, go_version="1.26.12")],
    ]
    changed = deepcopy(second)
    changed["tests"][0].update({"pass": 0, "skip": 1})
    bad.append([first, changed])
    for candidate in bad:
        try:
            compare([baseline], candidate, context["github_sha"])
        except ValueError:
            pass
        else:
            raise AssertionError(
                "incomplete, repeated or incompatible candidate passed"
            )
    try:
        compare([baseline], [first, second], "b" * 40)
    except ValueError:
        pass
    else:
        raise AssertionError("wrong expected SHA passed")
    print(
        "integration inventory comparison selftest: exact and planted refusals passed"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("selftest")
    check = sub.add_parser("compare")
    check.add_argument("--sha", required=True)
    check.add_argument("--baseline", nargs="+", type=Path, required=True)
    check.add_argument("--candidate", nargs="+", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "selftest":
        selftest()
        return 0
    try:
        packages, tests = compare(
            [json.loads(path.read_text()) for path in args.baseline],
            [json.loads(path.read_text()) for path in args.candidate],
            args.sha,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"integration inventory comparison failed: {error}\n")
    print(
        f"integration inventory match: {packages} packages and {tests} test/subtest names"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
