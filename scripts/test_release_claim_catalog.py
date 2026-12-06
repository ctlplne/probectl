#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Planted catalog kind drift against the live register and denominator."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_release_claim_catalog", ROOT / "scripts" / "check_release_claim_catalog.py"
)
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class CatalogKindDriftTest(unittest.TestCase):
    def test_register_and_denominator_kinds(self) -> None:
        for claim_id, wrong_kind in (
            ("CLM-DURABLE-LIGHTWEIGHT-BUS", "legacy-property"),
            ("CLM-AIR-GAP", "governed-claim"),
            ("DOCS-S06", "governed-claim"),
        ):
            with self.subTest(claim_id=claim_id):
                catalog = json.loads(checker.CATALOG.read_text(encoding="utf-8"))
                row = next(row for row in catalog["claims"] if row["id"] == claim_id)
                row["kind"] = wrong_kind
                with tempfile.TemporaryDirectory() as temp_dir:
                    path = Path(temp_dir) / "release-catalog.json"
                    path.write_text(json.dumps(catalog), encoding="utf-8")
                    with mock.patch.object(checker, "CATALOG", path):
                        with contextlib.redirect_stdout(io.StringIO()):
                            with self.assertRaisesRegex(SystemExit, f"kind drift: {claim_id}"):
                                checker.main()


if __name__ == "__main__":
    unittest.main()
