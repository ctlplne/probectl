#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Compare complete executed test inventories on one exact source and toolchain.

This checks execution, not coverage profiles or prefix planted failures. A
split needs a qualified profile merger and the existing prefix controls too.

``compare`` requires both sides to be green and identical. ``compare-execution``
is the shadow check for a serial/shard split on one run: both inventories must
be structurally complete (every package and test started and finished once,
no recorder error), the package and top-level root sets must be identical,
and every subtest must match by name and result except beneath a root that
failed on either side, whose subtree may legitimately stop early. Result
differences on failed roots are reported, never hidden. Some tests name
subtests after the tenant UUIDs or nanosecond stamps they create, so subtest
names are compared with those runtime IDs masked, as a multiset: a missing,
extra or re-resulted subtest is still refused.
"""

import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re


CONTEXT = ("github_sha", "go_version", "runner_os", "runner_arch")
TERMINAL = ("pass", "fail", "skip")
RUNTIME_ID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|(?<![0-9])[0-9]{16,}(?![0-9])"
)


def outcome(row):
    if row.get("run") != 1 or sum(row.get(key, 0) for key in TERMINAL) != 1:
        raise ValueError("missing or duplicate test run/completion")
    return next(key for key in TERMINAL if row.get(key) == 1)


def validate(summary, allow_failures=False):
    if summary.get("schema_version") != 1:
        raise ValueError("incompatible inventory schema")
    if summary.get("errors"):
        raise ValueError("incomplete test command inventory")
    if summary.get("command_exit_code") != 0 and not allow_failures:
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
        if sum(row.get(key, 0) for key in TERMINAL) != 1:
            raise ValueError(f"missing or repeated package result: {package}")
        if row.get("fail") and not allow_failures:
            raise ValueError(f"failed package result: {package}")
    for row in tests:
        key = (row.get("package"), row.get("name"))
        if not all(key) or key[0] not in packages or key in seen:
            raise ValueError(f"missing, foreign or repeated test identity: {key}")
        seen.add(key)
        if outcome(row) == "fail" and not allow_failures:
            raise ValueError(f"failed test: {key}")
    for package, row in packages.items():
        has_tests = any(key[0] == package for key in seen)
        if has_tests and row.get("pass") != 1 and not allow_failures:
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


def root_of(name):
    return name.split("/", 1)[0]


def compare_execution(baselines, candidates, expected_sha):
    """Same-run serial/shard execution equivalence; returns counts and drift."""
    if not baselines or not candidates:
        raise ValueError("baseline and candidate summaries are required")
    if not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise ValueError("invalid expected source SHA")

    def collect(summaries, side, allow_repeated_packages):
        context = None
        packages = Counter()
        tests = {}
        empty = {}
        for summary in summaries:
            got, rows = validate(summary, allow_failures=True)
            if got["github_sha"] != expected_sha:
                raise ValueError(f"{side} does not match expected source SHA")
            if context is not None and got != context:
                raise ValueError(f"{side} source/toolchain/runner context differs")
            context = got
            if not allow_repeated_packages and set(packages) & set(summary["packages"]):
                raise ValueError(f"{side} repeats a package")
            packages.update(summary["packages"].keys())
            overlap = tests.keys() & rows.keys()
            if overlap:
                raise ValueError(f"{side} repeats a test/subtest: {sorted(overlap)[0]}")
            tests.update(rows)
            for package, row in summary["packages"].items():
                if not any(key[0] == package for key in rows):
                    empty[package] = "pass" if row.get("pass") else "skip"
        return context, packages, tests, empty

    base_context, base_packages, base_tests, base_empty = collect(
        baselines, "baseline", False
    )
    if not base_tests:
        raise ValueError("baseline executed no tests")
    cand_context, cand_packages, cand_tests, cand_empty = collect(
        candidates, "candidate", True
    )
    if cand_context != base_context:
        raise ValueError("candidate source/toolchain/runner context differs")
    if set(cand_packages) != set(base_packages):
        raise ValueError(
            f"package inventory differs: missing={sorted(set(base_packages) - set(cand_packages))}, "
            f"extra={sorted(set(cand_packages) - set(base_packages))}"
        )
    for package, count in cand_packages.items():
        if count > 1 and not any(key[0] == package for key in base_tests):
            raise ValueError(f"candidate repeats a package with no tests: {package}")
    if cand_empty != base_empty:
        raise ValueError("empty-package pass/skip inventory differs")

    def roots(tests):
        return {(package, name) for package, name in tests if "/" not in name}

    if roots(base_tests) != roots(cand_tests):
        raise ValueError(
            f"top-level root inventory differs: "
            f"missing={sorted(roots(base_tests) - roots(cand_tests))[:8]}, "
            f"extra={sorted(roots(cand_tests) - roots(base_tests))[:8]}"
        )
    failed = {
        (package, root_of(name))
        for tests in (base_tests, cand_tests)
        for (package, name), result in tests.items()
        if result == "fail"
    }

    def settled(tests):
        return {
            key: result
            for key, result in tests.items()
            if (key[0], root_of(key[1])) not in failed
        }

    def shapes(tests):
        return Counter(
            (package, RUNTIME_ID.sub("<id>", name), result)
            for (package, name), result in settled(tests).items()
        )

    base_shapes, cand_shapes = shapes(base_tests), shapes(cand_tests)
    if base_shapes != cand_shapes:
        raise ValueError(
            "test/subtest inventory differs outside failed roots "
            "(runtime IDs masked; entries are package, name, result): "
            f"missing={sorted(base_shapes - cand_shapes)[:8]}, "
            f"extra={sorted(cand_shapes - base_shapes)[:8]}"
        )
    drift = sorted(
        f"{package} {root}: serial={base_tests.get((package, root))} "
        f"shard={cand_tests.get((package, root))}"
        for package, root in failed
    )
    return len(base_packages), len(base_tests), drift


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
    failing = deepcopy(baseline)
    failing["command_exit_code"] = 1
    failing["packages"]["example/a"] = {"start": 1, "fail": 1}
    failing["tests"][0].update({"pass": 0, "fail": 1})
    del failing["tests"][1]
    packages, tests, drift = compare_execution(
        [failing], [first, second], context["github_sha"]
    )
    assert (packages, tests) == (2, 2) and drift == [
        "example/a TestA: serial=fail shard=pass"
    ], drift
    assert (
        compare_execution([baseline], [first, second], context["github_sha"])[2] == []
    )
    planted = []
    for name in ("TestB",):
        missing_root = deepcopy(second)
        missing_root["tests"] = [r for r in missing_root["tests"] if r["name"] != name]
        planted.append([first, missing_root])
    skipped = deepcopy(second)
    skipped["tests"][0].update({"pass": 0, "skip": 1})
    planted.append([first, skipped])
    crashed = deepcopy(second)
    crashed["errors"] = ["missing or duplicate test completion: example/a/TestB"]
    planted.append([first, crashed])
    planted.append([first, dict(second, github_sha="b" * 40)])
    planted.append([first, first, second])
    for candidate in planted:
        try:
            compare_execution([failing], candidate, context["github_sha"])
        except ValueError:
            pass
        else:
            raise AssertionError("execution comparison accepted a planted drift")
    ided = sample(
        {"example/a": True},
        [
            ("example/a", "TestC"),
            ("example/a", "TestC/00000000-0000-4000-8000-000000000001/light"),
            ("example/a", "TestC/00000000-0000-4000-8000-000000000002/light"),
            ("example/a", "TestC/plan-1000000000000000001/dark"),
        ],
    )
    reid = sample(
        {"example/a": True},
        [
            ("example/a", "TestC"),
            ("example/a", "TestC/00000000-0000-4000-8000-000000000003/light"),
            ("example/a", "TestC/00000000-0000-4000-8000-000000000004/light"),
            ("example/a", "TestC/plan-1000000000000000002/dark"),
        ],
    )
    assert compare_execution([ided], [reid], context["github_sha"])[2] == []
    one_gone = deepcopy(reid)
    del one_gone["tests"][2]
    flipped = deepcopy(reid)
    flipped["tests"][3].update({"pass": 0, "skip": 1})
    renamed = deepcopy(reid)
    renamed["tests"][1]["name"] = "TestC/00000000-0000-4000-8000-000000000003/dark"
    for candidate in (one_gone, flipped, renamed):
        try:
            compare_execution([ided], [candidate], context["github_sha"])
        except ValueError:
            pass
        else:
            raise AssertionError("runtime-ID masking accepted a subtest drift")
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
    execution = sub.add_parser("compare-execution")
    execution.add_argument("--sha", required=True)
    execution.add_argument("--baseline", nargs="+", type=Path, required=True)
    execution.add_argument("--candidate", nargs="+", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "selftest":
        selftest()
        return 0
    if args.mode == "compare-execution":
        try:
            packages, tests, drift = compare_execution(
                [json.loads(path.read_text()) for path in args.baseline],
                [json.loads(path.read_text()) for path in args.candidate],
                args.sha,
            )
        except (OSError, ValueError) as error:
            parser.exit(1, f"integration execution comparison failed: {error}\n")
        for line in drift:
            print(f"::warning::failed-root result differs: {line}")
        print(
            f"integration execution match: {packages} packages, {tests} "
            f"serial test/subtest names, {len(drift)} failed root(s) reported"
        )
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
