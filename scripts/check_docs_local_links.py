#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Reject dangling local Markdown links in the shipped customer docs."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote

LINK = re.compile(r"\[[^]]*\]\(([^)]+)\)")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
FENCE = re.compile(r"^\s*(```|~~~)")


def broken_links(root: Path, files: list[Path]) -> list[str]:
    root = root.resolve()
    broken: list[str] = []
    for source in files:
        source = source.resolve()
        in_code_block = False
        for number, line in enumerate(source.read_text().splitlines(), 1):
            if FENCE.match(line):
                in_code_block = not in_code_block
                continue
            if in_code_block:
                continue
            for raw in LINK.findall(line):
                target = raw.split(" ", 1)[0].strip("<>")
                if not target or target.startswith(("#", "/")) or SCHEME.match(target):
                    continue
                path = unquote(target.split("#", 1)[0])
                if not path:
                    continue
                resolved = (source.parent / path).resolve()
                if not resolved.is_relative_to(root) or not resolved.exists():
                    broken.append(f"{source.relative_to(root)}:{number}: {target}")
    return broken


def selftest() -> None:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        guide = root / "guide.md"
        (root / "target.md").write_text("# Target\n")
        guide.write_text("[works](target.md)\n[external](https://example.com)\n")
        assert not broken_links(root, [guide])
        guide.write_text("[missing](gone.md)\n[escaped](../outside.md)\n")
        assert len(broken_links(root, [guide])) == 2
    print("docs-local-links selftest OK")


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        selftest()
        return 0
    if len(sys.argv) != 1:
        print("usage: check_docs_local_links.py [--selftest]", file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent.parent
    files = sorted((root / "docs").rglob("*.md")) + [root / "README.md"]
    broken = broken_links(root, files)
    for link in broken:
        print(f"broken local Markdown link: {link}", file=sys.stderr)
    if broken:
        return 1
    print(f"docs-local-links OK ({len(files)} Markdown files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
