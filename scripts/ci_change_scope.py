#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Scope advisory Dependabot pull-request runs to the area they change.

Dependabot pull requests are advisory in this repository: updates land on
main, where every job runs and verify-all requires all of them. A Dependabot
pull request whose changed files all sit under one dependency directory runs
only that area's jobs plus the always-on supply gates. Every other event,
every other author, an empty or unreadable diff, and any change outside one
area runs the full workflow. Classification fails toward ``full``.

``classify`` writes ``scope=<full|area>`` to ``$GITHUB_OUTPUT``. ``verify``
is verify-all's rule for a non-full scope: no job may fail, and every
always-on and area job must succeed. ``check-workflow`` keeps the per-job
``if:`` conditions in ci.yml identical to the map below.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEPENDABOT = "dependabot[bot]"
FULL = "full"
AREA_PREFIXES = {
    "web": ("web/",),
    "browser-worker": ("browser-worker/",),
    "python": ("analyzer/",),
}
# Jobs that run for every scope. Each is cheap and guards supply-chain state
# that any dependency update can change.
ALWAYS = (
    "action-pins",
    "secret-scan",
    "dependency-scan",
    "packaging-smoke",
    "sbom",
)
AREA_JOBS = {
    "web": ("web", "web-build", "web-rendered-a11y"),
    "browser-worker": ("browser-worker",),
    "python": ("lint-python", "test-python"),
}
# Jobs without a scope condition of their own: pull-request-only checks and
# the PR-only coverage comment, the umbrella, jobs that already skip when a
# needed job is skipped, and the real-stack proof runners, which the
# completeness gate requires to run unconditionally on every event.
UNSCOPED = (
    "commitlint",
    "dco",
    "main-commit-policy",
    "coverage-comment",
    "verify-all",
    "build-images",
    "image-scan",
    "e2e",
    "kubernetes-rollout",
    "one-server",
    "trial",
    "integration",
    "integration-merge",
    "integration-prefix",
    "device-live",
    "ebpf-kernel-matrix",
    "nms-vendor-live",
)
FULL_ONLY = "needs.action-pins.outputs.scope == 'full'"


def classify(event, author, files):
    """Return the run scope; anything uncertain is ``full``."""
    if event != "pull_request" or author != DEPENDABOT or not files:
        return FULL
    for area, prefixes in AREA_PREFIXES.items():
        if all(name.startswith(prefixes) for name in files):
            return area
    return FULL


def changed_files():
    """Files changed by the checked-out pull-request merge commit."""
    out = subprocess.run(
        ["git", "diff", "--name-only", "-z", "HEAD^1", "HEAD"],
        capture_output=True,
        check=True,
    ).stdout
    return [name for name in out.decode().split("\0") if name]


def scope_condition(job):
    """The exact ``if:`` text a scoped job must carry."""
    areas = [area for area, jobs in AREA_JOBS.items() if job in jobs]
    if not areas:
        return FULL_ONLY
    listed = ",".join(f'"{area}"' for area in areas)
    return (
        f"{FULL_ONLY} || "
        f"contains(fromJSON('[{listed}]'), needs.action-pins.outputs.scope)"
    )


def verify(summary):
    """verify-all's rule for a scoped run; returns the failing jobs."""
    scope = summary.get("action-pins", {}).get("outputs", {}).get("scope")
    if scope not in AREA_JOBS:
        return ["action-pins (scope is not a known area)"]
    required = set(ALWAYS) | set(AREA_JOBS[scope])
    bad = []
    for job, need in sorted(summary.items()):
        result = need.get("result")
        if job in required and result != "success":
            bad.append(job)
        elif result not in ("success", "skipped"):
            bad.append(job)
    bad.extend(sorted(required - set(summary)))
    return bad


def workflow_jobs(text):
    """Map each top-level job to its job-level ``if:`` text (or None)."""
    jobs = {}
    body = text.split("\njobs:\n", 1)[1]
    current = None
    for line in body.splitlines():
        match = re.fullmatch(r"  ([a-z0-9-]+):", line)
        if match:
            current = match.group(1)
            jobs[current] = None
            continue
        match = re.fullmatch(r"    if: (.*)", line)
        if current and match:
            value = match.group(1).strip()
            if value.startswith("${{") and value.endswith("}}"):
                value = value[3:-2].strip()
            jobs[current] = value
    return jobs


def check_workflow(text):
    """Every job's condition must match the map; returns the mismatches."""
    jobs = workflow_jobs(text)
    problems = []
    known = set(ALWAYS) | set(UNSCOPED)
    for area_jobs in AREA_JOBS.values():
        known |= set(area_jobs)
    for job in sorted(known - set(jobs)):
        problems.append(f"{job}: listed in the scope map but not in ci.yml")
    for job, condition in sorted(jobs.items()):
        if job in UNSCOPED:
            if condition and "outputs.scope" in condition:
                problems.append(f"{job}: must not carry a scope condition")
            continue
        if job in ALWAYS:
            if condition is not None:
                problems.append(f"{job}: always-on job must have no if:")
            continue
        want = scope_condition(job)
        if condition is None or want not in condition:
            problems.append(f"{job}: if: must contain {want!r}")
    return problems


def selftest():
    web = ["web/package.json", "web/package-lock.json"]
    cases = [
        (("push", DEPENDABOT, web), FULL),
        (("workflow_dispatch", DEPENDABOT, web), FULL),
        (("pull_request", "someone", web), FULL),
        (("pull_request", DEPENDABOT, []), FULL),
        (("pull_request", DEPENDABOT, web + ["go.mod"]), FULL),
        (("pull_request", DEPENDABOT, web + ["analyzer/uv.lock"]), FULL),
        (("pull_request", DEPENDABOT, ["webhooks/x.go"]), FULL),
        (("pull_request", DEPENDABOT, web), "web"),
        (
            ("pull_request", DEPENDABOT, ["browser-worker/package.json"]),
            "browser-worker",
        ),
        (("pull_request", DEPENDABOT, ["analyzer/uv.lock"]), "python"),
    ]
    for args, want in cases:
        got = classify(*args)
        assert got == want, (args, got, want)

    def summary(scope, **results):
        data = {"action-pins": {"result": "success", "outputs": {"scope": scope}}}
        for job in ALWAYS[1:] + AREA_JOBS["web"]:
            data[job] = {"result": "success"}
        data["integration"] = {"result": "skipped"}
        for job, result in results.items():
            data[job.replace("_", "-")] = {"result": result}
        return data

    assert verify(summary("web")) == []
    for planted in (
        summary("web", web_build="skipped"),
        summary("web", sbom="skipped"),
        summary("web", integration="failure"),
        summary("full"),
        summary(""),
    ):
        assert verify(planted), planted
    missing = summary("web")
    del missing["secret-scan"]
    assert verify(missing) == ["secret-scan"], verify(missing)

    good = "on: x\njobs:\n" + "".join(
        f"  {job}:\n    runs-on: x\n" for job in ALWAYS + UNSCOPED
    )
    for job in ("web", "lint-go"):
        good += f"  {job}:\n    if: ${{{{ {scope_condition(job)} }}}}\n"
    for job in AREA_JOBS["web"][1:] + AREA_JOBS["browser-worker"] + AREA_JOBS["python"]:
        good += f"  {job}:\n    if: {scope_condition(job)}\n"
    assert check_workflow(good) == [], check_workflow(good)
    for bad in (
        good.replace(f"  lint-go:\n    if: ${{{{ {FULL_ONLY} }}}}\n", "  lint-go:\n"),
        good.replace("  sbom:\n    runs-on: x\n", f"  sbom:\n    if: {FULL_ONLY}\n"),
        good.replace("  web:\n", "  webx:\n"),
        good.replace('"web"', '"python"', 1),
    ):
        assert check_workflow(bad), bad
    print("change scope selftest: classification, verify and workflow refusals passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("SELFTEST")
    sub.add_parser("classify")
    check = sub.add_parser("check-workflow")
    check.add_argument("--workflow", default=".github/workflows/ci.yml")
    verify_cmd = sub.add_parser("verify")
    verify_cmd.add_argument("--summary", required=True)
    args = parser.parse_args()

    if args.command == "SELFTEST":
        selftest()
        return 0
    if args.command == "classify":
        event = os.environ.get("CI_EVENT_NAME", "")
        author = os.environ.get("CI_PR_AUTHOR", "")
        scope = FULL
        if event == "pull_request" and author == DEPENDABOT:
            try:
                scope = classify(event, author, changed_files())
            except (OSError, subprocess.CalledProcessError):
                scope = FULL
        print(f"change scope: {scope}")
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as handle:
                handle.write(f"scope={scope}\n")
        return 0
    if args.command == "check-workflow":
        problems = check_workflow(Path(args.workflow).read_text(encoding="utf-8"))
        for problem in problems:
            print(f"::error::change scope: {problem}")
        return 1 if problems else 0
    bad = verify(json.loads(Path(args.summary).read_text(encoding="utf-8")))
    if bad:
        print("scoped verification gates failed or missing: " + ", ".join(bad))
        return 1
    print("scoped verification gates: all required jobs succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
