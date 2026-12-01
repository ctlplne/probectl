#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Partition the broad integration suite into parallel lanes.

Each lane runs on its own complete CI service stack, so packages never share
Postgres, ClickHouse, Kafka or NATS across lanes; inside a lane packages stay
serial (``-p=1``) exactly like the original command. The partition is total
by construction: named lanes list explicit packages, a package may be split
only into a complementary ``-run P`` / ``-skip P`` pair, every other package
of the main module goes to the ``rest`` lane, and the whole second module is
its own lane. ``check`` re-enumerates the current packages and refuses a
named package that no longer exists, a package assigned twice, a broken
complement, or a workflow matrix that differs from ``LANES``.

Each lane keeps the receipt skip set, ``-count=1``, the 60 minute timeout,
the metadata-only event recorder and, in the main module, the same
``-coverpkg`` instrumentation. ``merge-coverage`` concatenates lane profiles
under one checked mode header; Go's profile reader merges repeated blocks.
"""

import argparse
import json
import os
import shutil
import re
import subprocess
import sys
from pathlib import Path

MODULE = "github.com/ctlplne/probectl"
CONTROL = f"{MODULE}/internal/control"
# Roots whose name starts with A-D after the Test/Fuzz/Example prefix carried
# 47% of internal/control's measured time; the complement carries the rest.
CONTROL_SPLIT = r"^(?:Test|Fuzz|Example)[A-D]"
REST = "rest"
TEST_MODULE = "test-module"
LANES = {
    "control-a": {"module": ".", "packages": [CONTROL], "run": CONTROL_SPLIT},
    "control-b": {"module": ".", "packages": [CONTROL], "skip": CONTROL_SPLIT},
    "flow": {"module": ".", "packages": [f"{MODULE}/internal/flow"]},
    "bgp": {"module": ".", "packages": [f"{MODULE}/internal/bgp"]},
    "device-flowstore": {
        "module": ".",
        "packages": [f"{MODULE}/internal/device", f"{MODULE}/internal/store/flowstore"],
    },
    "canary-silo": {
        "module": ".",
        "packages": [
            f"{MODULE}/internal/canary",
            f"{MODULE}/ee/silo",
            f"{MODULE}/internal/alert",
            f"{MODULE}/internal/tenantlife",
        ],
    },
    REST: {"module": "."},
    TEST_MODULE: {"module": "test"},
}
# Same defaults as `make test-integration` when the job has not exported one.
STACK_DEFAULTS = {
    "PROBECTL_DATABASE_URL": "postgres://probectl:probectl@localhost:5432/probectl?sslmode=disable",
    "PROBECTL_TEST_KAFKA": "localhost:9092",
    "PROBECTL_PROM_URL": "http://localhost:9090",
    "PROBECTL_FLOWSTORE_URL": "http://probectl:probectl@localhost:8123",
    "PROBECTL_PATHSTORE_URL": "http://probectl:probectl@localhost:8123",
    "PROBECTL_OTELSTORE_URL": "http://probectl:probectl@localhost:8123",
    "PROBECTL_EBPFSTORE_URL": "http://probectl:probectl@localhost:8123",
    "PROBECTL_TEST_CLICKHOUSE_URL": "http://probectl:probectl@localhost:8123",
    "PROBECTL_TEST_NATS": "nats://localhost:4222",
}


def plan(enumerated, lanes=LANES):
    """Return {lane: (module, packages, run, skip)}; raise on any gap."""
    named = {}
    for lane, spec in lanes.items():
        for package in spec.get("packages", []):
            named.setdefault(package, []).append(lane)
    main = set(enumerated.get(".", []))
    for package, owners in sorted(named.items()):
        if package not in main:
            raise ValueError(f"lane package no longer exists: {package}")
        if len(owners) == 1:
            continue
        specs = [lanes[lane] for lane in owners]
        patterns = {spec.get("run") or spec.get("skip") for spec in specs}
        kinds = sorted("run" if "run" in spec else "skip" for spec in specs)
        if len(owners) != 2 or kinds != ["run", "skip"] or len(patterns) != 1:
            raise ValueError(f"package split is not one run/skip complement: {package}")
        for spec in specs:
            if spec["packages"] != [package]:
                raise ValueError(f"split lane must hold only its package: {package}")
    for lane, spec in lanes.items():
        if ("run" in spec or "skip" in spec) and len(
            named.get(spec["packages"][0], [])
        ) != 2:
            raise ValueError(f"lane filters a package without its complement: {lane}")
    result = {}
    for lane, spec in lanes.items():
        module = spec["module"]
        if lane == REST:
            packages = sorted(main - set(named))
        elif lane == TEST_MODULE:
            packages = sorted(enumerated.get("test", []))
        else:
            packages = list(spec["packages"])
        if not packages:
            raise ValueError(f"lane has no packages: {lane}")
        result[lane] = (module, packages, spec.get("run"), spec.get("skip"))
    return result


def enumerate_packages(root):
    found = {}
    for module in (".", "test"):
        out = subprocess.run(
            ["go", "list", "-tags=integration", "./..."],
            cwd=root / module,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        found[module] = [line for line in out.splitlines() if line]
        if not found[module]:
            raise ValueError(f"module enumerated no packages: {module}")
    return found


def workflow_lanes(text, job="integration"):
    match = re.search(
        rf"^  {re.escape(job)}:\n(?:.*\n)*?        lane: \[([a-z0-9, -]+)\]$",
        text,
        re.M,
    )
    if not match:
        raise ValueError(f"{job} matrix lane list not found")
    return [lane.strip() for lane in match.group(1).split(",")]


def filter_coverpkg(coverpkg, linked):
    """Keep the coverage packages a lane's test builds link, in order.

    go test warns on stderr, outside the JSON event stream, about a -coverpkg
    entry that no tested package depends on, and that entry contributes no
    counters to the lane. The lanes that do link it still instrument it, so the
    merged profile is unchanged; a lane that links none of them is refused.
    """
    kept = [package for package in coverpkg.split(",") if package in linked]
    if not kept:
        raise ValueError("lane links none of the integration coverage packages")
    return ",".join(kept)


def lane_coverpkg(root, module, packages, coverpkg):
    if module != "." or not coverpkg:
        return coverpkg
    out = subprocess.run(
        ["go", "list", "-deps", "-test", "-tags=integration", *packages],
        cwd=root / module,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return filter_coverpkg(coverpkg, set(out.split()))


def lane_command(root, lane, receipt_skip, event_dir, coverpkg, enumerated):
    module, packages, run, skip = plan(enumerated)[lane]
    skips = [pattern for pattern in (skip, receipt_skip) if pattern]
    args = ["go", "test", "-json", "-p=1", "-tags=integration", "-count=1"]
    args += ["-timeout", "60m"]
    coverpkg = lane_coverpkg(root, module, packages, coverpkg)
    if module == "." and coverpkg:
        args += ["-coverpkg", coverpkg]
        args += ["-coverprofile", str(event_dir / f"{lane}-coverprofile.out")]
    if run:
        args += ["-run", run]
    if skips:
        args += ["-skip", "|".join(f"(?:{pattern})" for pattern in skips)]
    recorder = root / "scripts" / "ci_integration_events.py"
    return module, [
        sys.executable,
        str(recorder),
        "record",
        "--events",
        str(event_dir / f"{lane}.jsonl.gz"),
        "--summary",
        str(event_dir / f"{lane}-summary.json"),
        "--",
        *args,
        *packages,
    ]


def merge_coverage(profiles, out):
    mode = None
    lines = []
    for path in profiles:
        text = Path(path).read_text(encoding="utf-8").splitlines()
        if not text or not text[0].startswith("mode: "):
            raise ValueError(f"coverage profile has no mode header: {path}")
        if mode is not None and text[0] != mode:
            raise ValueError(f"coverage profile mode differs: {path}")
        mode = text[0]
        body = [line for line in text[1:] if line]
        if not body:
            raise ValueError(f"coverage profile is empty: {path}")
        lines.extend(body)
    if mode is None:
        raise ValueError("no coverage profiles")
    Path(out).write_text("\n".join([mode, *lines]) + "\n", encoding="utf-8")
    return len(lines)


CONTEXT_FIELDS = (
    "github_sha",
    "github_run_id",
    "github_run_attempt",
    "go_version",
    "runner_os",
    "runner_arch",
)


def merged_package_row(rows):
    """One package row from its lane rows: fail beats pass beats skip."""
    row = {"start": 1}
    if any(item.get("fail") for item in rows):
        row["fail"] = 1
    elif any(item.get("pass") for item in rows):
        row["pass"] = 1
    else:
        row["skip"] = 1
    row["elapsed_seconds"] = round(
        sum(item.get("elapsed_seconds", 0) for item in rows), 3
    )
    return row


def merge_summaries(records, summaries):
    """Merge lane inventories into the serial artifact layout.

    Returns {"main": summary, "test": summary}. Any drift from the committed
    partition, a package set that differs from its lane's plan, a test that
    ran in two lanes, an incomplete package, or differing run context is a
    merge error, and the merged command exit code is the worst lane's.
    """
    if set(records) != set(LANES) or set(summaries) != set(LANES):
        raise ValueError("every lane must supply its plan record and summary")
    enumerations = {
        json.dumps(r["enumerated"], sort_keys=True) for r in records.values()
    }
    if len(enumerations) != 1:
        raise ValueError("lanes enumerated different package sets")
    planned = plan(next(iter(records.values()))["enumerated"])
    split = {
        package
        for package in {p for _, pkgs, _, _ in planned.values() for p in pkgs}
        if sum(package in pkgs for _, pkgs, _, _ in planned.values()) > 1
    }
    context = None
    for lane, (module, packages, run, skip) in planned.items():
        record = records[lane]
        if [
            record.get("module"),
            record.get("packages"),
            record.get("run"),
            record.get("skip"),
        ] != [
            module,
            packages,
            run,
            skip,
        ]:
            raise ValueError(f"lane plan drifted from the committed partition: {lane}")
        summary = summaries[lane]
        if summary.get("schema_version") != 1:
            raise ValueError(f"incompatible lane inventory: {lane}")
        if set(summary.get("packages", {})) != set(packages):
            raise ValueError(f"lane executed a different package set: {lane}")
        got = {key: summary.get(key) for key in CONTEXT_FIELDS}
        if not all(got.values()):
            raise ValueError(f"lane is missing run context: {lane}")
        if context is not None and got != context:
            raise ValueError(f"lane run context differs: {lane}")
        context = got
    merged = {}
    for module, label in ((".", "main"), ("test", "test")):
        lanes = [lane for lane in LANES if LANES[lane]["module"] == module]
        rows, tests, errors, seen = {}, [], [], set()
        exit_code, wall = 0, 0.0
        for lane in lanes:
            summary = summaries[lane]
            code = summary.get("command_exit_code")
            exit_code = max(exit_code, 1 if not isinstance(code, int) else code)
            wall = max(wall, summary.get("wall_seconds") or 0)
            errors.extend(f"{lane}: {error}" for error in summary.get("errors", []))
            for package, row in summary["packages"].items():
                if (
                    row.get("start") != 1
                    or sum(row.get(k, 0) for k in ("pass", "fail", "skip")) != 1
                ):
                    errors.append(f"{lane}: incomplete package {package}")
                rows.setdefault(package, []).append(row)
            for row in summary.get("tests", []):
                key = (row.get("package"), row.get("name"))
                if key in seen:
                    errors.append(f"test ran in two lanes: {key[0]}/{key[1]}")
                seen.add(key)
                tests.append(row)
        for package, lane_rows in rows.items():
            if len(lane_rows) > 1 and package not in split:
                errors.append(f"package ran in more than one lane: {package}")
        if errors and not exit_code:
            exit_code = 1
        merged[label] = {
            "schema_version": 1,
            "packages": {p: merged_package_row(r) for p, r in sorted(rows.items())},
            "tests": sorted(tests, key=lambda row: (row["package"], row["name"])),
            "errors": errors,
            "command_exit_code": exit_code,
            "wall_seconds": wall,
            "event_file": "lanes",
            "lanes": {lane: summaries[lane].get("wall_seconds") for lane in lanes},
            **context,
        }
    return merged


def selftest():
    enumerated = {
        ".": [CONTROL]
        + [p for spec in LANES.values() for p in spec.get("packages", [])]
        + [f"{MODULE}/internal/zeta"],
        "test": [f"{MODULE}/test/e2e"],
    }
    enumerated["."] = sorted(set(enumerated["."]))
    got = plan(enumerated)
    assert got[REST][1] == [f"{MODULE}/internal/zeta"], got[REST]
    assert got[TEST_MODULE][1] == [f"{MODULE}/test/e2e"]
    assert got["control-a"][2] == CONTROL_SPLIT and got["control-b"][3] == CONTROL_SPLIT
    assigned = [p for lane in got.values() if lane[0] == "." for p in lane[1]]
    assert sorted(set(assigned)) == enumerated["."]
    assert assigned.count(CONTROL) == 2 and len(assigned) == len(enumerated["."]) + 1

    def refuses(lanes, packages=enumerated):
        try:
            plan(packages, lanes)
        except ValueError:
            return True
        return False

    gone = {".": [p for p in enumerated["."] if not p.endswith("/internal/flow")]}
    gone["test"] = enumerated["test"]
    assert refuses(LANES, gone), "vanished named package accepted"
    twice = dict(LANES, extra={"module": ".", "packages": [f"{MODULE}/internal/bgp"]})
    assert refuses(twice), "package assigned twice accepted"
    broken = dict(
        LANES, **{"control-b": {"module": ".", "packages": [CONTROL], "skip": "^TestX"}}
    )
    assert refuses(broken), "non-complementary split accepted"
    lone = dict(
        LANES,
        **{
            "flow": {
                "module": ".",
                "packages": [f"{MODULE}/internal/flow"],
                "run": "^TestA",
            }
        },
    )
    assert refuses(lone), "filter without complement accepted"
    assert refuses(
        LANES, {".": enumerated["."], "test": []}
    ), "empty test lane accepted"

    workflow = (
        "jobs:\n  integration:\n    strategy:\n      matrix:\n"
        f"        lane: [{', '.join(LANES)}]\n"
    )
    assert workflow_lanes(workflow) == list(LANES)
    tmp = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / f"shard-selftest-{os.getpid()}"
    tmp.mkdir(parents=True, exist_ok=True)
    a, b, c, out = (tmp / name for name in ("a", "b", "c", "out"))
    a.write_text("mode: set\nx.go:1.1,2.2 1 1\n")
    b.write_text("mode: set\nx.go:1.1,2.2 1 0\ny.go:3.1,4.2 2 1\n")
    c.write_text("mode: atomic\nx.go:1.1,2.2 1 4\n")
    assert merge_coverage([a, b], out) == 3
    for bad in ([a, c], [a, tmp / "missing"], []):
        try:
            merge_coverage(bad, out)
        except (ValueError, OSError):
            continue
        raise AssertionError(f"coverage merge accepted {bad}")
    for path in (a, b, c, out):
        path.unlink(missing_ok=True)
    tmp.rmdir()
    ctx = {key: "x" for key in CONTEXT_FIELDS}
    records, summaries = {}, {}
    for lane, (module, packages, run, skip) in got.items():
        records[lane] = {
            "module": module,
            "packages": packages,
            "run": run,
            "skip": skip,
            "enumerated": enumerated,
        }
        summaries[lane] = {
            "schema_version": 1,
            "command_exit_code": 0,
            "errors": [],
            "wall_seconds": 1.0,
            "packages": {
                p: {"start": 1, "pass": 1, "elapsed_seconds": 1.0} for p in packages
            },
            "tests": [
                {"package": p, "name": f"Test{lane}", "run": 1, "pass": 1}
                for p in packages
            ],
            **ctx,
        }
    merged = merge_summaries(records, summaries)
    assert not merged["main"]["errors"] and merged["main"]["command_exit_code"] == 0
    assert merged["main"]["packages"][CONTROL] == {
        "start": 1,
        "pass": 1,
        "elapsed_seconds": 2.0,
    }
    assert set(merged["main"]["packages"]) == set(enumerated["."])
    assert set(merged["test"]["packages"]) == set(enumerated["test"])

    def merge_refuses(edit):
        r, s = json.loads(json.dumps(records)), json.loads(json.dumps(summaries))
        edit(r, s)
        try:
            out = merge_summaries(r, s)
        except ValueError:
            return True
        return any(m["errors"] or m["command_exit_code"] for m in out.values())

    flow = f"{MODULE}/internal/flow"
    for name, edit in (
        ("drifted plan", lambda r, s: r["rest"]["packages"].append(flow)),
        ("skipped package", lambda r, s: s["flow"]["packages"].pop(flow)),
        (
            "test in two lanes",
            lambda r, s: s["bgp"]["tests"].append(dict(s["flow"]["tests"][0])),
        ),
        ("missing context", lambda r, s: s["rest"].pop("github_run_id")),
        ("failed lane", lambda r, s: s["canary-silo"].update(command_exit_code=1)),
        ("incomplete package", lambda r, s: s["flow"]["packages"][flow].pop("pass")),
        ("other enumeration", lambda r, s: r["bgp"]["enumerated"]["test"].append("x")),
        ("missing lane", lambda r, s: (r.pop("bgp"), s.pop("bgp"))),
    ):
        assert merge_refuses(edit), f"merge accepted {name}"
    configured = f"{MODULE}/internal/store,{MODULE}/ee/silo,{MODULE}/internal/control"
    linked = {f"{MODULE}/internal/control", f"{MODULE}/internal/store", "fmt"}
    assert filter_coverpkg(configured, linked) == (
        f"{MODULE}/internal/store,{MODULE}/internal/control"
    )
    try:
        filter_coverpkg(configured, {"fmt"})
    except ValueError:
        pass
    else:
        raise AssertionError("a lane linking no coverage package was accepted")
    print("integration shard selftest: total partition and planted refusals passed")


def merge_lanes(lanes_root, out):
    """Write main/test summaries and merged coverage; nonzero on any gap."""
    records, summaries = {}, {}
    for lane in LANES:
        lane_dir = lanes_root / lane
        records[lane] = json.loads((lane_dir / f"{lane}-plan.json").read_text())
        summaries[lane] = json.loads((lane_dir / f"{lane}-summary.json").read_text())
    merged = merge_summaries(records, summaries)
    out.mkdir(parents=True, exist_ok=True)
    for label, summary in merged.items():
        (out / f"{label}-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    for lane in LANES:
        shutil.copy2(lanes_root / lane / f"{lane}.jsonl.gz", out / f"{lane}.jsonl.gz")
    profiles = [
        lanes_root / lane / f"{lane}-coverprofile.out"
        for lane in LANES
        if LANES[lane]["module"] == "."
    ]
    blocks = merge_coverage(profiles, out / "main-coverprofile.out")
    for label, summary in merged.items():
        print(
            f"{label}: {len(summary['packages'])} packages, {len(summary['tests'])} "
            f"test/subtest names, exit {summary['command_exit_code']}, "
            f"{len(summary['errors'])} error(s)"
        )
    print(f"merged coverage blocks: {blocks}")
    bad = [s for s in merged.values() if s["command_exit_code"] or s["errors"]]
    for summary in bad:
        for error in summary["errors"][:20]:
            print(f"::error::integration lane merge: {error}")
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("SELFTEST")
    check = sub.add_parser("check")
    check.add_argument("--workflow", default=".github/workflows/ci.yml")
    run = sub.add_parser("run")
    run.add_argument("--lane", required=True, choices=sorted(LANES))
    run.add_argument("--event-dir", required=True, type=Path)
    merge = sub.add_parser("merge-coverage")
    merge.add_argument("--out", required=True)
    merge.add_argument("profiles", nargs="+")
    summaries = sub.add_parser("merge-summaries")
    summaries.add_argument("--lanes-root", required=True, type=Path)
    summaries.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent

    if args.command == "SELFTEST":
        selftest()
        return 0
    if args.command == "check":
        lanes = plan(enumerate_packages(root))
        matrix = workflow_lanes(Path(args.workflow).read_text(encoding="utf-8"))
        if matrix != list(LANES):
            raise SystemExit(
                f"workflow lanes {matrix} differ from planner {list(LANES)}"
            )
        for lane, (module, packages, _, _) in lanes.items():
            print(f"{lane}: {module} {len(packages)} package(s)")
        return 0
    if args.command == "merge-coverage":
        print(f"merged coverage blocks: {merge_coverage(args.profiles, args.out)}")
        return 0
    if args.command == "merge-summaries":
        return merge_lanes(args.lanes_root, args.out)
    args.event_dir.mkdir(parents=True, exist_ok=True)
    receipt_skip = os.environ.get("PROBECTL_INTEGRATION_SKIP", "")
    if receipt_skip:
        expected = subprocess.run(
            [
                sys.executable,
                "scripts/ci_integration_proof_duplicates.py",
                "skip-pattern",
            ],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if receipt_skip != expected:
            raise SystemExit(
                "integration skip pattern is not the exact receipt inventory"
            )
    enumerated = enumerate_packages(root)
    coverpkg = ""
    if LANES[args.lane]["module"] == ".":
        coverpkg = subprocess.run(
            ["bash", "scripts/check_integration_coverage.sh", "PACKAGES"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if not coverpkg:
            raise SystemExit("empty integration coverage package list")
    module, command = lane_command(
        root, args.lane, receipt_skip, args.event_dir, coverpkg, enumerated
    )
    _, packages, run_pattern, skip_pattern = plan(enumerated)[args.lane]
    record = {
        "lane": args.lane,
        "module": module,
        "packages": packages,
        "run": run_pattern,
        "skip": skip_pattern,
        "enumerated": enumerated,
    }
    (args.event_dir / f"{args.lane}-plan.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    env = os.environ.copy()
    for key, value in STACK_DEFAULTS.items():
        env.setdefault(key, value)
    print(f"integration shard {args.lane}: module {module}", flush=True)
    return subprocess.run(command, cwd=root / module, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())
