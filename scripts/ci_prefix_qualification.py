#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Bind an independent prefix trial to a successful serial run on one SHA.

The proof script still classifies every positive and planted omission itself.
This comparator checks that the independent run executed the same Go process
inventory and observed the same success/expected-failure exit outcomes.
"""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import re
import tempfile


SHA = re.compile(r"[0-9a-f]{40}\Z")


def validate_run(run, sha):
    if not SHA.fullmatch(sha):
        raise ValueError("qualification requires a full source SHA")
    if run.get("head_sha") != sha or run.get("head_branch") != "main":
        raise ValueError("serial baseline is not the exact current main SHA")
    if run.get("name") != "ci" or run.get("path") != ".github/workflows/ci.yml":
        raise ValueError("serial baseline is not the full ci.yml workflow")
    if run.get("event") not in ("push", "workflow_dispatch"):
        raise ValueError("serial baseline has an unsupported event")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("serial baseline did not finish fully green")
    attempt = run.get("run_attempt")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError("serial baseline has no valid run attempt")
    return attempt


def inventory(path):
    records = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"{path}:{number}: malformed JSON") from error
        if not isinstance(row, dict):
            raise ValueError(f"{path}:{number}: process record is not an object")
        if row.get("schema_version") != 1:
            raise ValueError(f"{path}:{number}: incompatible process schema")
        for field in ("label", "package"):
            if not isinstance(row.get(field), str) or not row[field]:
                raise ValueError(f"{path}:{number}: missing {field}")
        roots = row.get("roots")
        child = row.get("child")
        if (
            not isinstance(roots, list)
            or not roots
            or any(not isinstance(root, str) or not root for root in roots)
            or len(roots) != len(set(roots))
            or not isinstance(child, str)
            or (child and len(roots) != 1)
        ):
            raise ValueError(f"{path}:{number}: invalid exact Go root selection")
        pattern = "^(" + "|".join(roots) + ")$"
        if child:
            pattern += "/^" + child + "$"
        if row.get("run_pattern") != pattern:
            raise ValueError(f"{path}:{number}: Go run pattern disagrees with roots")
        for field in ("integration", "overlay"):
            if not isinstance(row.get(field), bool):
                raise ValueError(f"{path}:{number}: invalid {field}")
        code = row.get("exit_code")
        if isinstance(code, bool) or not isinstance(code, int):
            raise ValueError(f"{path}:{number}: invalid exit code")
        seconds = row.get("wall_seconds")
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, (int, float))
            or not math.isfinite(seconds)
            or seconds < 0
        ):
            raise ValueError(f"{path}:{number}: invalid wall time")
        records.append(row)
    if not records:
        raise ValueError(f"{path}: empty prefix process inventory")
    return records


def process_key(row):
    return (
        row["label"],
        row["package"],
        tuple(row["roots"]),
        row["child"],
        row["run_pattern"],
        row["integration"],
        row["overlay"],
        row["exit_code"],
    )


def compare(baseline, candidate):
    original = Counter(process_key(row) for row in baseline)
    trial = Counter(process_key(row) for row in candidate)
    if not any(key[-1] == 0 for key in original):
        raise ValueError("serial baseline has no passing positive process")
    if not any(key[-1] != 0 for key in original):
        raise ValueError("serial baseline has no planted failing process")
    if original != trial:
        missing = list((original - trial).elements())
        extra = list((trial - original).elements())
        raise ValueError(
            f"prefix process inventory differs: missing={missing[:3]}, "
            f"extra={extra[:3]}"
        )
    return len(baseline), sum(row["wall_seconds"] for row in candidate)


def selftest():
    sha = "a" * 40
    run = {
        "head_sha": sha,
        "head_branch": "main",
        "name": "ci",
        "path": ".github/workflows/ci.yml",
        "event": "push",
        "status": "completed",
        "conclusion": "success",
        "run_attempt": 2,
    }
    assert validate_run(run, sha) == 2
    for change in (
        {"head_sha": "b" * 40},
        {"conclusion": "failure"},
        {"path": ".github/workflows/nightly.yml"},
        {"run_attempt": 0},
    ):
        try:
            validate_run(dict(run, **change), sha)
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid baseline passed: {change}")
    positive = {
        "schema_version": 1,
        "label": "store_positive",
        "package": "internal/store",
        "roots": ["TestStore"],
        "child": "",
        "run_pattern": "^(TestStore)$",
        "integration": True,
        "overlay": False,
        "exit_code": 0,
        "wall_seconds": 5.0,
    }
    omission = {
        "schema_version": 1,
        "label": "source_omitted",
        "package": "internal/store",
        "roots": ["TestStore"],
        "child": "failure",
        "run_pattern": "^(TestStore)$/^failure$",
        "integration": True,
        "overlay": True,
        "exit_code": 1,
        "wall_seconds": 7.0,
    }
    baseline = [positive, omission]
    assert compare(baseline, [dict(omission, wall_seconds=4.0), positive]) == (2, 9.0)
    bad = (
        [positive],
        [positive, positive, omission],
        [positive, dict(omission, exit_code=0)],
        [positive, dict(omission, overlay=False)],
        [positive, dict(omission, roots=["TestOther"])],
    )
    for candidate in bad:
        try:
            compare(baseline, candidate)
        except ValueError:
            pass
        else:
            raise AssertionError("missing, duplicate or changed process passed")
    with tempfile.TemporaryDirectory(prefix="probectl-prefix-qualify-") as directory:
        path = Path(directory) / "process-timing.jsonl"
        for rows, should_pass in (
            (baseline, True),
            ([positive, dict(omission, run_pattern="^TestOther$")], False),
            ([positive, dict(omission, wall_seconds=float("nan"))], False),
            ([positive, dict(omission, roots=[])], False),
            ([positive, dict(omission, schema_version=2)], False),
        ):
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            try:
                parsed = inventory(path)
            except ValueError:
                if should_pass:
                    raise
            else:
                if not should_pass or len(parsed) != 2:
                    raise AssertionError("invalid prefix process record passed")
    print("prefix qualification selftest: exact and planted refusals passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("selftest")
    check = sub.add_parser("validate-run")
    check.add_argument("--sha", required=True)
    check.add_argument("--run-json", type=Path, required=True)
    trial = sub.add_parser("compare")
    trial.add_argument("--baseline", type=Path, required=True)
    trial.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.mode == "selftest":
            selftest()
        elif args.mode == "validate-run":
            print(validate_run(json.loads(args.run_json.read_text()), args.sha))
        else:
            count, seconds = compare(
                inventory(args.baseline), inventory(args.candidate)
            )
            print(
                f"prefix process match: {count} processes; "
                f"trial subprocess wall sum {seconds:.2f}s"
            )
    except (OSError, ValueError) as error:
        parser.exit(1, f"prefix qualification failed: {error}\n")


if __name__ == "__main__":
    main()
