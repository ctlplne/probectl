#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Keep receipt tests out of the broad suite only after exact proof execution.

The manifest contains the full test and subtest names from the completed
integration inventory and its receipt steps. A root is excluded from the broad
suite only when every original positive and planted-failure event still occurs
in its named proof step. Raw logs stay on the ephemeral runner; the summary
contains test identities and counts, never Output text or service credentials.
"""

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import sys
import tempfile


REPO = Path(__file__).resolve().parent.parent
MANIFEST = REPO / "scripts/ci_integration_proof_duplicates.json"
PACKAGE_PREFIX = "github.com/ctlplne/probectl"
ACTIONS = ("run", "pass", "fail")
PLAIN = (
    (re.compile(r"^=== RUN\s+(\S+)"), "run"),
    (re.compile(r"^--- PASS:\s+(\S+)"), "pass"),
    (re.compile(r"^--- FAIL:\s+(\S+)"), "fail"),
    (re.compile(r"^--- SKIP:\s+(\S+)"), "skip"),
)
PACKAGE_RESULT = re.compile(r"^(?:ok|FAIL)\s+(github\.com/ctlplne/probectl/\S+)")
DECLARATION = re.compile(r"^func\s+(Test[A-Z][A-Za-z0-9_]*)\s*\(", re.M)


def expected(manifest):
    if manifest.get("schema_version") != 1 or manifest.get("action_columns") != list(
        ACTIONS
    ):
        raise ValueError("incompatible proof-duplicate manifest")
    result = {}
    roots = {}
    ids = set()
    for step in manifest.get("steps", []):
        step_id = step.get("id")
        if not re.fullmatch(r"[0-9]{2}-[a-z-]+", step_id or "") or step_id in ids:
            raise ValueError("missing or repeated proof step ID")
        ids.add(step_id)
        if not step.get("name") or not isinstance(step.get("packages"), dict):
            raise ValueError(f"missing proof step package inventory: {step_id}")
        for package, tests in step["packages"].items():
            if not package.startswith(PACKAGE_PREFIX + "/") or not isinstance(
                tests, dict
            ):
                raise ValueError(f"invalid proof package: {package}")
            for name, counts in tests.items():
                if not re.fullmatch(r"Test[A-Z][^\s]*", name):
                    raise ValueError(f"invalid full test name: {name}")
                if (
                    not isinstance(counts, list)
                    or len(counts) != len(ACTIONS)
                    or any(type(value) is not int or value < 0 for value in counts)
                    or counts[0] != counts[1] + counts[2]
                    or counts[1] < 1
                ):
                    raise ValueError(
                        f"incomplete positive/negative inventory: {package}/{name}"
                    )
                key = (package, name)
                if key in result:
                    raise ValueError(
                        f"test appears in two proof steps: {package}/{name}"
                    )
                result[key] = (step_id, tuple(counts))
                root = name.split("/", 1)[0]
                previous = roots.setdefault(root, package)
                if previous != package:
                    raise ValueError(
                        f"global -skip root collides across packages: {root}"
                    )
    if not result or not roots:
        raise ValueError("empty proof-duplicate manifest")
    for package, root in ((package, root) for root, package in roots.items()):
        if (package, root) not in result:
            raise ValueError(f"subtest without its top-level root: {package}/{root}")
    return result, roots


def validate_source(roots, repo=REPO):
    declarations = defaultdict(set)
    for path in repo.rglob("*_test.go"):
        relative = path.relative_to(repo)
        if any(part in {".git", "vendor", "node_modules"} for part in relative.parts):
            continue
        package = PACKAGE_PREFIX + "/" + relative.parent.as_posix()
        for root in DECLARATION.findall(path.read_text(encoding="utf-8")):
            declarations[root].add(package)
    for root, package in roots.items():
        if declarations[root] != {package}:
            raise ValueError(
                f"unsafe global -skip for {root}: expected {package}, declared in {sorted(declarations[root])}"
            )


def skip_pattern(roots):
    return "^(?:" + "|".join(re.escape(root) for root in sorted(roots)) + ")$"


def parse_log(lines, plain_package=None):
    events = defaultdict(Counter)
    pending = []
    for line in lines:
        line = line.rstrip("\n").lstrip()
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            row = None
        if isinstance(row, dict) and row.get("Package") and row.get("Test"):
            action = row.get("Action")
            if action in ACTIONS or action == "skip":
                events[(row["Package"], row["Test"])][action] += 1
            continue
        for pattern, action in PLAIN:
            match = pattern.match(line)
            if match:
                pending.append((match.group(1), action))
                break
        else:
            match = PACKAGE_RESULT.match(line)
            if match:
                for name, action in pending:
                    events[(match.group(1), name)][action] += 1
                pending.clear()
    if pending:
        if plain_package is None:
            raise ValueError("unassigned plain Go test events")
        for name, action in pending:
            events[(plain_package, name)][action] += 1
    return events


def check_proofs(manifest, observed, repo=REPO):
    wanted, roots = expected(manifest)
    validate_source(roots, repo)
    if set(observed) != set(wanted):
        missing = sorted(set(wanted) - set(observed))
        extra = sorted(set(observed) - set(wanted))
        raise ValueError(
            f"proof test identity differs: missing={missing[:4]}, extra={extra[:4]}"
        )
    for key, (step_id, counts) in wanted.items():
        actual_step, actions = observed[key]
        if (
            actual_step != step_id
            or tuple(actions[action] for action in ACTIONS) != counts
            or actions["skip"]
        ):
            raise ValueError(
                f"proof execution changed or skipped: {key} in {actual_step}: {dict(actions)}"
            )
    return wanted, roots


def load_logs(manifest, directory):
    observed = {}
    for step in manifest["steps"]:
        path = directory / (step["id"] + ".log")
        if not path.is_file():
            raise ValueError(f"missing proof step log: {path.name}")
        for key, counts in parse_log(
            path.read_text(encoding="utf-8").splitlines(), step.get("plain_package")
        ).items():
            if key in observed:
                raise ValueError(f"proof test repeated across steps: {key}")
            observed[key] = (step["id"], counts)
    return observed


def check_suite(summary, proof_summary, wanted, roots, sha, run_id, attempt):
    if (
        summary.get("schema_version") != 1
        or summary.get("command_exit_code") != 0
        or summary.get("errors")
    ):
        raise ValueError("broad integration suite did not complete cleanly")
    if proof_summary.get("schema_version") != 1:
        raise ValueError("incompatible proof summary")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid expected exact SHA")
    for value, label in ((run_id, "run ID"), (attempt, "run attempt")):
        if not re.fullmatch(r"[1-9][0-9]*", value):
            raise ValueError(f"invalid expected {label}")
    for field, expected_value in (
        ("github_sha", sha),
        ("github_run_id", run_id),
        ("github_run_attempt", attempt),
    ):
        if (
            summary.get(field) != expected_value
            or proof_summary.get(field) != expected_value
        ):
            raise ValueError(f"proof and suite do not bind the expected {field}")
    if proof_summary.get("proof_count") != len(proof_summary.get("tests", [])):
        raise ValueError("incomplete proof summary")
    proof_tests = {}
    for row in proof_summary["tests"]:
        key = (row.get("package"), row.get("name"))
        if key in proof_tests or key not in wanted:
            raise ValueError(f"repeated or foreign proof-summary test: {key}")
        proof_tests[key] = (
            row.get("step"),
            tuple(row.get(action) for action in ACTIONS),
        )
    if proof_tests != wanted:
        raise ValueError("proof summary omits or changes a required test or control")
    packages = summary.get("packages")
    if not isinstance(packages, dict) or not packages:
        raise ValueError("empty broad integration package inventory")
    for package, row in packages.items():
        if (
            row.get("start") != 1
            or sum(row.get(action, 0) for action in ("pass", "fail", "skip")) != 1
            or row.get("fail")
        ):
            raise ValueError(f"incomplete broad integration package: {package}")
    seen = set()
    for row in summary.get("tests", []):
        key = (row.get("package"), row.get("name"))
        if (
            not all(key)
            or key in seen
            or key[0] not in packages
            or row.get("run") != 1
            or sum(row.get(action, 0) for action in ("pass", "fail", "skip")) != 1
            or row.get("fail")
        ):
            raise ValueError(f"missing or duplicate suite test: {key}")
        seen.add(key)
        if row["name"].split("/", 1)[0] in roots:
            raise ValueError(f"receipt test still repeated in broad suite: {key}")
    if not seen:
        raise ValueError("empty broad integration suite")
    return len(seen)


def selftest():
    package = PACKAGE_PREFIX + "/internal/example"
    step = {
        "id": "01-example",
        "name": "example",
        "packages": {
            package: {
                "TestReceipt": [2, 1, 1],
                "TestReceipt/child": [2, 1, 1],
            }
        },
    }
    manifest = {"schema_version": 1, "action_columns": list(ACTIONS), "steps": [step]}
    wanted, roots = expected(manifest)
    assert skip_pattern(roots) == "^(?:TestReceipt)$"
    assert re.fullmatch(skip_pattern(roots), "TestReceiptExtra") is None
    lines = [
        json.dumps({"Package": package, "Test": name, "Action": action})
        for name in step["packages"][package]
        for action in ("run", "pass", "run", "fail")
    ]
    parsed = parse_log(lines)
    assert all(parsed[key]["run"] == 2 for key in parsed)
    observed = {key: ("01-example", value) for key, value in parsed.items()}
    # Validate the counts without using the repository source census, which
    # deliberately has no example package.
    assert set(observed) == set(wanted)
    for key, (_, counts) in wanted.items():
        assert tuple(observed[key][1][action] for action in ACTIONS) == counts
    with tempfile.TemporaryDirectory(prefix="probectl-proof-duplicates-") as directory:
        root = Path(directory)
        source = root / "internal/example/example_test.go"
        source.parent.mkdir(parents=True)
        source.write_text("package example\nfunc TestReceipt(t *testing.T) {}\n")
        check_proofs(manifest, observed, root)
        for corrupt in (
            {
                **observed,
                (package, "TestMissing"): (
                    "01-example",
                    Counter({"run": 1, "pass": 1}),
                ),
            },
            {
                key: value
                for key, value in observed.items()
                if key[1] != "TestReceipt/child"
            },
        ):
            try:
                check_proofs(manifest, corrupt, root)
            except ValueError:
                pass
            else:
                raise AssertionError("missing or extra proof event was accepted")
    for bad_lines in (
        lines[:-1],
        lines + [lines[0]],
        lines
        + [json.dumps({"Package": package, "Test": "TestReceipt", "Action": "skip"})],
    ):
        bad = parse_log(bad_lines)
        assert any(
            tuple(bad[key][action] for action in ACTIONS) != wanted[key][1]
            or bad[key]["skip"]
            for key in wanted
        )
    altered = json.loads(json.dumps(manifest))
    altered["steps"][0]["packages"][package].pop("TestReceipt")
    try:
        expected(altered)
    except ValueError:
        pass
    else:
        raise AssertionError("subtest with no root was accepted")
    plain = parse_log(
        [
            "=== RUN   TestReceipt",
            "--- PASS: TestReceipt (1.00s)",
            f"ok  {package}\t1.00s",
        ]
    )
    assert plain[(package, "TestReceipt")] == Counter({"run": 1, "pass": 1})
    proof_summary = {
        "schema_version": 1,
        "github_sha": "a" * 40,
        "github_run_id": "101",
        "github_run_attempt": "2",
        "proof_count": 2,
        "tests": [
            {
                "package": key[0],
                "name": key[1],
                "step": step_id,
                "run": counts[0],
                "pass": counts[1],
                "fail": counts[2],
            }
            for key, (step_id, counts) in sorted(wanted.items())
        ],
    }
    suite = {
        "schema_version": 1,
        "github_sha": "a" * 40,
        "github_run_id": "101",
        "github_run_attempt": "2",
        "command_exit_code": 0,
        "errors": [],
        "packages": {package: {"start": 1, "pass": 1}},
        "tests": [{"package": package, "name": "TestOther", "run": 1, "pass": 1}],
    }
    assert check_suite(suite, proof_summary, wanted, roots, "a" * 40, "101", "2") == 1
    for bad_suite, bad_proof in (
        (
            {
                **suite,
                "tests": suite["tests"]
                + [{"package": package, "name": "TestReceipt", "run": 1, "pass": 1}],
            },
            proof_summary,
        ),
        ({**suite, "github_sha": "b" * 40}, proof_summary),
        (
            suite,
            {**proof_summary, "tests": proof_summary["tests"][:-1], "proof_count": 1},
        ),
    ):
        try:
            check_suite(bad_suite, bad_proof, wanted, roots, "a" * 40, "101", "2")
        except ValueError:
            pass
        else:
            raise AssertionError(
                "duplicate, missing or wrong-SHA inventory was accepted"
            )
    for bad_suite, bad_proof, sha, run_id, attempt in (
        ({**suite, "github_run_id": "102"}, proof_summary, "a" * 40, "101", "2"),
        (suite, {**proof_summary, "github_run_attempt": "1"}, "a" * 40, "101", "2"),
        (suite, proof_summary, "b" * 40, "101", "2"),
        (suite, proof_summary, "a" * 40, "102", "2"),
        (suite, proof_summary, "a" * 40, "101", "3"),
    ):
        try:
            check_suite(bad_suite, bad_proof, wanted, roots, sha, run_id, attempt)
        except ValueError:
            pass
        else:
            raise AssertionError("wrong SHA, run ID or attempt was accepted")
    with tempfile.TemporaryDirectory(prefix="probectl-proof-duplicates-") as directory:
        root = Path(directory)
        source = root / "internal/example/example_test.go"
        source.parent.mkdir(parents=True)
        source.write_text("package example\nfunc TestReceipt(t *testing.T) {}\n")
        validate_source(roots, root)
        sibling = root / "internal/sibling/sibling_test.go"
        sibling.parent.mkdir(parents=True)
        sibling.write_text("package sibling\nfunc TestReceipt(t *testing.T) {}\n")
        try:
            validate_source(roots, root)
        except ValueError:
            pass
        else:
            raise AssertionError("cross-package -skip collision was accepted")
    print("integration proof duplicate selftest: exact and planted refusals passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("selftest")
    sub.add_parser("SELFTEST")
    sub.add_parser("skip-pattern")
    proofs = sub.add_parser("check-proofs")
    proofs.add_argument("--logs", type=Path, required=True)
    proofs.add_argument("--output", type=Path, required=True)
    suite = sub.add_parser("check-suite")
    suite.add_argument("--summary", type=Path, required=True)
    suite.add_argument("--proof", type=Path, required=True)
    suite.add_argument("--sha", required=True)
    suite.add_argument("--run-id", required=True)
    suite.add_argument("--attempt", required=True)
    args = parser.parse_args()
    try:
        if args.mode in ("selftest", "SELFTEST"):
            selftest()
        else:
            manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
            wanted, roots = expected(manifest)
            validate_source(roots)
            if args.mode == "skip-pattern":
                print(skip_pattern(roots))
            elif args.mode == "check-proofs":
                observed = load_logs(manifest, args.logs)
                check_proofs(manifest, observed)
                summary = {
                    "schema_version": 1,
                    "github_sha": os.environ.get("GITHUB_SHA", ""),
                    "github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
                    "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
                    "proof_count": len(observed),
                    "roots": len(roots),
                    "tests": [
                        {
                            "package": package,
                            "name": name,
                            "step": wanted[(package, name)][0],
                            "run": counts["run"],
                            "pass": counts["pass"],
                            "fail": counts["fail"],
                        }
                        for (package, name), (_, counts) in sorted(observed.items())
                    ],
                }
                if not re.fullmatch(r"[0-9a-f]{40}", summary["github_sha"]):
                    raise ValueError("missing exact GitHub SHA")
                for field in ("github_run_id", "github_run_attempt"):
                    if not re.fullmatch(r"[1-9][0-9]*", summary[field]):
                        raise ValueError(f"missing exact {field}")
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(
                    json.dumps(summary, indent=2) + "\n", encoding="utf-8"
                )
                print(
                    f"receipt duplicate inventory: {len(observed)} full test/subtest names, {len(roots)} roots"
                )
            else:
                count = check_suite(
                    json.loads(args.summary.read_text(encoding="utf-8")),
                    json.loads(args.proof.read_text(encoding="utf-8")),
                    wanted,
                    roots,
                    args.sha,
                    args.run_id,
                    args.attempt,
                )
                print(f"broad suite has {count} distinct nonreceipt test/subtest names")
    except (OSError, ValueError) as error:
        parser.exit(1, f"integration proof duplicate gate failed: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
