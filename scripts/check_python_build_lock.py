#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
"""Fail closed when the analyzer's isolated build dependencies can float."""

import re
import sys
import tempfile
import tomllib
from pathlib import Path

PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([0-9]+(?:\.[0-9]+){1,}(?:[A-Za-z0-9.-]*)?)$")
HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}(?:\s|$)")


def pins(path: Path, hashed: bool) -> dict[str, str]:
    found: dict[str, str] = {}
    current: str | None = None
    has_hash = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        candidate = line.removesuffix("\\").strip()
        match = PIN.fullmatch(candidate)
        if match:
            if current and hashed and not has_hash:
                raise ValueError(f"{path}: {current} has no SHA-256 hash")
            name, version = match.groups()
            name = name.lower().replace("_", "-")
            if name in found:
                raise ValueError(f"{path}: duplicate package {name}")
            found[name] = version
            current, has_hash = name, False
        elif hashed and current and HASH.fullmatch(line.removesuffix("\\").strip()):
            has_hash = True
        else:
            raise ValueError(
                f"{path}: non-exact pin or unsupported lock record: {line}"
            )
    if current and hashed and not has_hash:
        raise ValueError(f"{path}: {current} has no SHA-256 hash")
    if not found:
        raise ValueError(f"{path}: empty dependency set")
    return found


def check(pyproject: Path, source: Path, lock: Path) -> None:
    requires = tomllib.loads(pyproject.read_text())["build-system"]["requires"]
    if len(requires) != 1 or not PIN.fullmatch(requires[0]):
        raise ValueError(
            f"{pyproject}: build-system.requires must contain one exact pin"
        )
    backend, version = PIN.fullmatch(requires[0]).groups()
    if backend.lower() != "hatchling":
        raise ValueError(f"{pyproject}: unexpected build backend dependency {backend}")
    source_pins = pins(source, hashed=False)
    lock_pins = pins(lock, hashed=True)
    if source_pins != lock_pins:
        raise ValueError(f"{lock}: hash lock does not match {source}")
    if lock_pins.get("hatchling") != version:
        raise ValueError(f"{lock}: Hatchling does not match build-system.requires")
    if "editables" not in lock_pins:
        raise ValueError(f"{lock}: editable build helper is missing")


def selftest() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        project, source, lock = (
            root / name for name in ("pyproject.toml", "build.in", "build.lock")
        )
        source.write_text("hatchling==1.33.0\neditables==0.6\n")
        lock.write_text(
            "hatchling==1.33.0 " + chr(92) + "\n    --hash=sha256:" + "a" * 64 + "\n"
            "editables==0.6 " + chr(92) + "\n    --hash=sha256:" + "b" * 64 + "\n"
        )
        project.write_text('[build-system]\nrequires = ["hatchling"]\n')
        try:
            check(project, source, lock)
        except ValueError:
            pass
        else:
            raise AssertionError("unpinned build backend escaped")
        project.write_text('[build-system]\nrequires = ["hatchling==1.33.0"]\n')
        check(project, source, lock)
        lock.write_text("hatchling==1.33.0\n")
        try:
            check(project, source, lock)
        except ValueError:
            pass
        else:
            raise AssertionError("unhashed build backend escaped")
        lock.write_text(
            "hatchling==1.33.0 " + chr(92) + "\n    --hash=sha256:" + "a" * 64 + "\n"
            "editables==0.6 " + chr(92) + "\n    --hash=sha256:" + "b" * 64 + "\n"
        )
        source.write_text("hatchling==1.33.1\n")
        try:
            check(project, source, lock)
        except ValueError:
            pass
        else:
            raise AssertionError("build source drift escaped")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--selftest"]:
            selftest()
        elif not sys.argv[1:]:
            check(
                Path("analyzer/pyproject.toml"),
                Path("analyzer/requirements-build.in"),
                Path("analyzer/requirements-build.lock"),
            )
        else:
            raise ValueError("usage: check_python_build_lock.py [--selftest]")
    except (KeyError, OSError, ValueError, AssertionError) as exc:
        sys.exit(f"Python build lock gate failed: {exc}")
    print("Python build lock gate: OK")
