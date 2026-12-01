#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Record the unchanged integration command's executed Go test inventory.

The JSONL artifact contains only Go event metadata, never test Output text.
Failing-test output reaches the CI log for diagnosis; passing verbose logs do not.
A failed source-declared root is annotated as soon as its Go event arrives,
without emitting dynamic subtest names or output. The FX-11 physical receipt
also emits allowlisted, secret-free detail annotations.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stderr, redirect_stdout
from fractions import Fraction
from functools import lru_cache
import gzip
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


FIELDS = ("Time", "Action", "Package", "Test", "Elapsed")
TERMINAL = {"pass", "fail", "skip"}
REPO = Path(__file__).resolve().parent.parent
PACKAGE_IMPORT = "github.com/ctlplne/probectl"
PACKAGE_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*\Z")
ROOT_NAME = r"(?:(?:Test|Fuzz|Benchmark)[A-Z][A-Za-z0-9_]*|Example[A-Za-z0-9_]*)"
TEST_ROOT = re.compile(ROOT_NAME + r"\Z")
TEST_DECLARATION = re.compile(r"^func\s+(" + ROOT_NAME + r")\s*\(", re.M)
FX11_PACKAGE = "github.com/ctlplne/probectl/internal/bgp"
FX11_ROOT = "TestFRRTopologyWhatIfMatchesIndependentFailoverCounters"
FX11_SITES = {
    "topology_failure_router_linux_integration_test.go",
    "routing_transfer_stock_integration_test.go",
    "routing_transfer_stock_witness_integration_test.go",
}
SITE = re.compile(r"^\s*(?:[^\s:]+/)?([a-z_]+_integration_test\.go):(\d{1,5}):")
PREDICTION = re.compile(
    r"last topology prediction: HTTP (\d{3}), status=([a-z_]+) "
    r"reason=([a-z_]+) records=(\d{1,10}) unattributed=(\d{1,10})"
)
PORT_DIRECTION = re.compile(r"\bDirection:(in|out)\b")
PORT_STATUS = re.compile(r"\bStatus:([a-z_]+)\b")
PROJECTION_BYTES = re.compile(
    r"projected samples=\d{1,10}, bytes affected=([0-9/]{1,64}) "
    r"rerouted=([0-9/]{1,64}) unrouted=([0-9/]{1,64}) "
    r"unresolved=([0-9/]{1,64})"
)
MEASURED_BPS = re.compile(r"\bMeasuredBps:([0-9/]{1,64})(?=\s|})")
REMOVED_BPS = re.compile(r"\bRemovedBps:([0-9/]{1,64})(?=\s|})")
SAFE_PREDICTION_STATUS = {"projected", "partial", "unavailable"}
SAFE_PREDICTION_REASON = {
    "traffic_or_capacity_coverage_incomplete",
    "topology_traversal_incomplete",
    "historical_route_eligibility_unavailable",
    "physical_link_unresolved",
    "canonical_device_unresolved",
    "physical_port_evidence_incomplete",
}
SAFE_PORT_STATUS = {
    "failed",
    "traffic_unresolved",
    "baseline_unavailable",
    "baseline_below_displaced",
    "capacity_unavailable",
    "projected",
}
PAYLOAD_FAILURES = {
    "start independent receiver:": "receiver_start",
    "owned receiver did not start:": "receiver_ready",
    "bounded owned payload did not send:": "sender",
    "the upstream did not receive every fixed-size packet:": "delivery",
    "owned receiver completed unsuccessfully:": "receiver_exit",
}
PRE_PREDICTION_FAILURES = {
    "build the bounded local workload:": "workload_build",
    "timed out after 15s waiting for owned exporter control socket": "exporter_socket",
    "timed out after 40s waiting for current signed counter poll after the lab boundary": "counter_poll",
    "physical endpoint counter window is not ordered:": "counter_window",
    "physical counter has no matching tenant-authenticated witness": "counter_witness",
    "flush the owned exporter capture buffer:": "capture_flush",
    "timed out after 12s waiting for stock IPFIX captured the exact baseline payload": "capture_payload",
    "read original physical counter history:": "counter_history",
    "original physical counter capture is competing": "counter_competing",
}
FIXTURE_SESSION = re.compile(
    r"fixture (source|candidate) peer \S+ established=(true|false)"
)
FIXTURE_ROUTE = re.compile(
    r"fixture physical route status=(source|candidate|other|unavailable)"
)
FIXTURE_STAGE = re.compile(r"fixture prediction stage=([a-z_]+)")
SCOPE_FOREIGN = re.compile(
    r"sibling routing context or failure interface was admitted: HTTP (\d{3})"
)
SCOPE_OWNER = re.compile(
    r"sibling's private original flowed into an empty owner window: HTTP (\d{3}) "
    r"context_match=(true|false) flow_records_zero=(true|false) rerouted_zero=(true|false)"
)
SAFE_FIXTURE_STAGES = {
    "workload",
    "exporter_start",
    "exporter_socket",
    "before_poll",
    "payload_send",
    "after_poll",
    "window_order",
    "counter_witness",
    "capture_flush",
    "capture_complete",
    "capture_expire",
    "request_build",
    "prediction",
    "prediction_assertions",
}
BASELINE_RECEIVER = re.compile(
    r"baseline receiver: packets=(\d{1,10}) ipv4_udp_wire_bytes=(\d{1,10})"
)


def source_package_dir(package):
    """Resolve only import paths made of source-owned, workflow-safe segments."""
    if not isinstance(package, str):
        return None
    if package == PACKAGE_IMPORT:
        return REPO
    if not package.startswith(PACKAGE_IMPORT + "/"):
        return None
    segments = package[len(PACKAGE_IMPORT) + 1 :].split("/")
    if not all(PACKAGE_SEGMENT.fullmatch(segment) for segment in segments):
        return None
    directory = REPO.joinpath(*segments)
    try:
        resolved = directory.resolve(strict=True)
    except OSError:
        return None
    return directory if resolved.is_relative_to(REPO) and directory.is_dir() else None


@lru_cache(maxsize=256)
def declared_test_roots(package):
    directory = source_package_dir(package)
    if directory is None:
        return frozenset()
    roots = set()
    try:
        for path in directory.glob("*_test.go"):
            roots.update(TEST_DECLARATION.findall(path.read_text(encoding="utf-8")))
    except OSError:
        return frozenset()
    return frozenset(roots)


def safe_failure_annotation(package, name):
    """Expose a declared root, never a dynamic subtest name or failure output."""
    if not isinstance(name, str) or source_package_dir(package) is None:
        return None
    root = name.split("/", 1)[0]
    if not TEST_ROOT.fullmatch(root) or root not in declared_test_roots(package):
        return None
    return f"::error::integration test root failed: {package}/{root}"


def safe_package_failure_annotation(package):
    if source_package_dir(package) is None:
        return None
    return f"::error::integration package failed: {package}"


def safe_fraction(value):
    if not value or not re.fullmatch(r"[0-9]{1,64}(?:/[1-9][0-9]{0,63})?", value):
        return None
    return Fraction(value)


def safe_amount_class(value):
    amount = safe_fraction(value)
    if amount is None:
        return "other"
    return "zero" if amount == 0 else "nonzero"


def safe_fx11_failure_annotations(package, name, lines):
    """Only fixed labels, source sites and allowlisted result fields leave CI."""
    if package != FX11_PACKAGE or name != FX11_ROOT:
        return []
    sites = set()
    prediction = None
    ports = Counter()
    amounts = None
    failed_egress = Counter()
    payload_failures = set()
    pre_prediction_failures = set()
    fixture_sessions = {}
    fixture_route = None
    fixture_stage = None
    scope_result = None
    receiver_counts = None
    for line in lines:
        match = SITE.match(line)
        if match and match.group(1) in FX11_SITES:
            sites.add((match.group(1), int(match.group(2))))
        for phrase, category in PAYLOAD_FAILURES.items():
            if phrase in line:
                payload_failures.add(category)
        for phrase, category in PRE_PREDICTION_FAILURES.items():
            if phrase in line:
                pre_prediction_failures.add(category)
        match = FIXTURE_SESSION.search(line)
        if match:
            fixture_sessions[match.group(1)] = match.group(2)
        match = FIXTURE_ROUTE.search(line)
        if match:
            fixture_route = match.group(1)
        match = FIXTURE_STAGE.search(line)
        if match:
            fixture_stage = (
                match.group(1) if match.group(1) in SAFE_FIXTURE_STAGES else "other"
            )
        match = SCOPE_FOREIGN.search(line)
        if match:
            scope_result = f"foreign_admitted HTTP={match.group(1)}"
        match = SCOPE_OWNER.search(line)
        if match:
            http, context_match, records_zero, rerouted_zero = match.groups()
            scope_result = (
                f"owner_window HTTP={http} context_match={context_match} "
                f"records_zero={records_zero} rerouted_zero={rerouted_zero}"
            )
        match = BASELINE_RECEIVER.search(line)
        if match:
            receiver_counts = tuple(
                "zero" if int(value) == 0 else "nonzero" for value in match.groups()
            )
        match = PREDICTION.search(line)
        if match:
            http, status, reason, records, unattributed = match.groups()
            prediction = (
                http,
                status if status in SAFE_PREDICTION_STATUS else "other",
                reason if reason in SAFE_PREDICTION_REASON else "other",
                records,
                unattributed,
            )
        match = PROJECTION_BYTES.search(line)
        if match:
            amounts = tuple(safe_amount_class(value) for value in match.groups())
        if "projected port:" in line:
            direction, status = PORT_DIRECTION.search(line), PORT_STATUS.search(line)
            if direction and status:
                ports[
                    (
                        direction.group(1),
                        (
                            status.group(1)
                            if status.group(1) in SAFE_PORT_STATUS
                            else "other"
                        ),
                    )
                ] += 1
                if direction.group(1) == "out" and status.group(1) == "failed":
                    measured_match = MEASURED_BPS.search(line)
                    removed_match = REMOVED_BPS.search(line)
                    measured = safe_fraction(
                        measured_match.group(1) if measured_match else ""
                    )
                    removed = safe_fraction(
                        removed_match.group(1) if removed_match else ""
                    )
                    if measured is None or removed is None:
                        category = "missing"
                    elif removed == 0:
                        category = (
                            "no_demand_zero" if measured == 0 else "no_demand_measured"
                        )
                    elif abs(measured - removed) * 20 <= measured:
                        category = "matched"
                    else:
                        category = "mismatched"
                    failed_egress[category] += 1
    messages = [
        "::error::FX-11 required physical what-if root failed; see allowlisted sites below"
    ]
    if prediction:
        http, status, reason, records, unattributed = prediction
        messages.append(
            "::error::FX-11 prediction "
            f"HTTP={http} status={status} reason={reason} "
            f"records={records} unattributed={unattributed}"
        )
    if ports:
        shape = ",".join(
            f"{direction}:{status}={count}"
            for (direction, status), count in sorted(ports.items())
        )
        messages.append(f"::error::FX-11 port status counts {shape}")
    if amounts:
        messages.append(
            "::error::FX-11 demand bytes "
            + " ".join(
                f"{label}={kind}"
                for label, kind in zip(
                    ("affected", "rerouted", "unrouted", "unresolved"), amounts
                )
            )
        )
    if failed_egress:
        shape = ",".join(
            f"{category}={count}" for category, count in sorted(failed_egress.items())
        )
        messages.append(f"::error::FX-11 failed egress counter reconciliation {shape}")
    if payload_failures:
        messages.append(
            "::error::FX-11 payload failure stages "
            + ",".join(sorted(payload_failures))
        )
    if pre_prediction_failures:
        messages.append(
            "::error::FX-11 pre-prediction failure stages "
            + ",".join(sorted(pre_prediction_failures))
        )
    if fixture_sessions:
        messages.append(
            "::error::FX-11 fixture IPv4 sessions "
            + ",".join(
                f"{name}={status}" for name, status in sorted(fixture_sessions.items())
            )
        )
    if fixture_route:
        messages.append(f"::error::FX-11 fixture physical route {fixture_route}")
    if fixture_stage:
        messages.append(f"::error::FX-11 fixture prediction stage {fixture_stage}")
    if scope_result:
        messages.append(f"::error::FX-11 two-tenant scope {scope_result}")
    if receiver_counts:
        messages.append(
            "::error::FX-11 baseline receiver "
            f"packets={receiver_counts[0]} bytes={receiver_counts[1]}"
        )
    for file, line in sorted(sites)[:16]:
        messages.append(
            f"::error file=internal/bgp/{file},line={line}::FX-11 failure output cited this source site"
        )
    return messages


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
    reported_failures = set()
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
                        annotation = (
                            safe_failure_annotation(*key)
                            if key[1]
                            else safe_package_failure_annotation(key[0])
                        )
                        if annotation and annotation not in reported_failures:
                            print(annotation, file=sys.stderr, flush=True)
                            reported_failures.add(annotation)
                        for annotation in safe_fx11_failure_annotations(*key, buffered):
                            print(annotation, file=sys.stderr, flush=True)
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
    planted_secret = "PLANTED_FAKE_SECRET_MUST_NOT_ESCAPE"
    root_annotation = safe_failure_annotation(
        FX11_PACKAGE, FX11_ROOT + "/" + planted_secret
    )
    assert root_annotation == (
        f"::error::integration test root failed: {FX11_PACKAGE}/{FX11_ROOT}"
    )
    assert planted_secret not in root_annotation
    assert (
        safe_failure_annotation(
            PACKAGE_IMPORT + "/ee/provider", "FuzzProviderDecode/" + planted_secret
        )
        == f"::error::integration test root failed: {PACKAGE_IMPORT}/ee/provider/FuzzProviderDecode"
    )
    assert safe_failure_annotation([FX11_PACKAGE], FX11_ROOT) is None
    assert safe_failure_annotation(FX11_PACKAGE, "Test" + planted_secret) is None
    assert (
        safe_failure_annotation(FX11_PACKAGE + "/" + planted_secret, FX11_ROOT) is None
    )
    assert (
        safe_failure_annotation(
            FX11_PACKAGE + "\n::warning::" + planted_secret, FX11_ROOT
        )
        is None
    )
    assert safe_package_failure_annotation(FX11_PACKAGE) == (
        f"::error::integration package failed: {FX11_PACKAGE}"
    )
    assert (
        safe_package_failure_annotation(FX11_PACKAGE + "/../" + planted_secret) is None
    )
    annotations = safe_fx11_failure_annotations(
        FX11_PACKAGE,
        FX11_ROOT,
        [
            "    topology_failure_router_linux_integration_test.go:287: "
            + planted_secret,
            "    topology_failure_router_linux_integration_test.go:281: "
            "last topology prediction: HTTP 200, status=partial "
            "reason=traffic_or_capacity_coverage_incomplete records=1 unattributed=0",
            "    topology_failure_router_linux_integration_test.go:291: "
            "projected port: {Direction:out Status:baseline_unavailable InterfaceId:"
            + planted_secret
            + "}",
            "    topology_failure_router_linux_integration_test.go:286: "
            "projected samples=1, bytes affected=100 rerouted=0 "
            "unrouted=0 unresolved=100",
            "    topology_failure_router_linux_integration_test.go:289: "
            "projected port: {AddedBps:0 Direction:out InterfaceId:"
            + planted_secret
            + " MeasuredBps:100 RemovedBps:100 Status:failed}",
            "    topology_failure_router_linux_integration_test.go:289: "
            "projected port: {AddedBps:0 Direction:out InterfaceId:"
            + planted_secret
            + " MeasuredBps:50 RemovedBps:100 Status:failed}",
            "    topology_failure_router_linux_integration_test.go:289: "
            "projected port: {AddedBps:0 Direction:out InterfaceId:"
            + planted_secret
            + " MeasuredBps:0 RemovedBps:0 Status:failed}",
            "    topology_failure_router_linux_integration_test.go:289: "
            "projected port: {AddedBps:0 Direction:out InterfaceId:"
            + planted_secret
            + " MeasuredBps:5 RemovedBps:0 Status:failed}",
            "    topology_failure_router_linux_integration_test.go:254: "
            "bounded owned payload did not send: " + planted_secret,
            "    topology_failure_router_linux_integration_test.go:254: "
            "the upstream did not receive every fixed-size packet: " + planted_secret,
            "fixture source peer " + planted_secret + " established=false",
            "fixture candidate peer " + planted_secret + " established=true",
            "fixture physical route status=source " + planted_secret,
            "fixture prediction stage=after_poll " + planted_secret,
            "sibling's private original flowed into an empty owner window: "
            "HTTP 200 context_match=true flow_records_zero=false rerouted_zero=true "
            + planted_secret,
            "timed out after 40s waiting for current signed counter poll after the lab boundary "
            + planted_secret,
            "flush the owned exporter capture buffer: " + planted_secret,
            "baseline receiver: packets=0 ipv4_udp_wire_bytes=0 " + planted_secret,
            "    foreign_integration_test.go:7: " + planted_secret,
        ],
    )
    assert any("line=287" in row for row in annotations)
    assert any("status=partial" in row for row in annotations)
    assert any("out:baseline_unavailable=1" in row for row in annotations)
    assert any("unresolved=nonzero" in row for row in annotations)
    assert any("matched=1,mismatched=1" in row for row in annotations)
    assert any("no_demand_measured=1,no_demand_zero=1" in row for row in annotations)
    assert any("payload failure stages delivery,sender" in row for row in annotations)
    assert any("fixture physical route source" in row for row in annotations)
    assert any("fixture prediction stage after_poll" in row for row in annotations)
    assert any(
        "two-tenant scope owner_window HTTP=200 context_match=true "
        "records_zero=false rerouted_zero=true" in row
        for row in annotations
    )
    foreign_scope = safe_fx11_failure_annotations(
        FX11_PACKAGE,
        FX11_ROOT,
        [
            "sibling routing context or failure interface was admitted: HTTP 200 "
            + planted_secret
        ],
    )
    assert any(
        "two-tenant scope foreign_admitted HTTP=200" in row for row in foreign_scope
    )
    assert planted_secret not in "\n".join(foreign_scope)
    unknown_stage = safe_fx11_failure_annotations(
        FX11_PACKAGE,
        FX11_ROOT,
        ["fixture prediction stage=" + planted_secret.lower()],
    )
    assert any("fixture prediction stage other" in row for row in unknown_stage)
    assert planted_secret.lower() not in "\n".join(unknown_stage)
    assert any(
        "pre-prediction failure stages capture_flush,counter_poll" in row
        for row in annotations
    )
    assert any(
        "fixture IPv4 sessions candidate=true,source=false" in row
        for row in annotations
    )
    assert any(
        "baseline receiver packets=zero bytes=zero" in row for row in annotations
    )
    assert planted_secret not in "\n".join(annotations)
    assert not any("foreign" in row for row in annotations)
    assert safe_fraction("1/0") is None
    assert safe_fraction(planted_secret) is None
    assert not safe_fx11_failure_annotations(
        FX11_PACKAGE, "TestOther", [planted_secret]
    )
    for status in SAFE_PORT_STATUS:
        current = safe_fx11_failure_annotations(
            FX11_PACKAGE,
            FX11_ROOT,
            [f"projected port: {{Direction:in Status:{status}}}"],
        )
        assert any(f"in:{status}=1" in row for row in current)
    unknown = safe_fx11_failure_annotations(
        FX11_PACKAGE,
        FX11_ROOT,
        [
            "last topology prediction: HTTP 200, status=secret "
            "reason=private_value records=1 unattributed=0",
            "projected port: {Direction:out Status:private_value}",
        ],
    )
    assert any("status=other reason=other" in row for row in unknown)
    assert any("out:other=1" in row for row in unknown)
    assert "private_value" not in "\n".join(unknown)
    known_reason = safe_fx11_failure_annotations(
        FX11_PACKAGE,
        FX11_ROOT,
        [
            "last topology prediction: HTTP 200, status=partial "
            "reason=physical_port_evidence_incomplete records=1 unattributed=0"
        ],
    )
    assert any(
        "reason=physical_port_evidence_incomplete" in row for row in known_reason
    )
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
        fx11 = [
            {"Package": FX11_PACKAGE, "Action": "start"},
            {"Package": FX11_PACKAGE, "Test": FX11_ROOT, "Action": "run"},
            {"Package": FX11_PACKAGE, "Test": FX11_ROOT + "/nested", "Action": "run"},
            {"Package": FX11_PACKAGE, "Test": FX11_ROOT + "/nested", "Action": "fail"},
            {
                "Package": FX11_PACKAGE,
                "Test": FX11_ROOT,
                "Action": "output",
                "Output": "    topology_failure_router_linux_integration_test.go:287: "
                + planted_secret,
            },
            {"Package": FX11_PACKAGE, "Test": FX11_ROOT, "Action": "fail"},
            {"Package": FX11_PACKAGE, "Action": "fail"},
        ]
        fx11_child = (
            "import json; rows = "
            + repr(fx11)
            + "; [print(json.dumps(row)) for row in rows]; raise SystemExit(1)"
        )
        safe, raw = io.StringIO(), io.StringIO()
        with redirect_stderr(safe), redirect_stdout(raw):
            assert (
                record(
                    root / "fx11.jsonl.gz",
                    root / "fx11.json",
                    [sys.executable, "-c", fx11_child],
                )
                == 1
            )
        assert (
            "::error file=internal/bgp/topology_failure_router_linux_integration_test.go,line=287"
            in safe.getvalue()
        )
        assert safe.getvalue().count(root_annotation) == 1
        assert planted_secret not in safe.getvalue()
        assert json.loads((root / "fx11.json").read_text())["tests"][0]["fail"] == 1
        with gzip.open(root / "fx11.jsonl.gz", "rt", encoding="utf-8") as events:
            assert planted_secret not in events.read()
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
