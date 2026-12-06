#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Validate complete, uniquely owned release/backlog claim coverage."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "docs" / "claims" / "release-catalog.json"
REGISTER = ROOT / "docs" / "claims" / "register.json"
CONTRACT = ROOT / "docs" / "contract" / "product-contract.json"
DENOMINATOR = ROOT / "docs" / "claims" / "completeness-denominator.json"


def fail(message: str) -> None:
    raise SystemExit(f"release-claim-catalog: {message}")


def main() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    register = json.loads(REGISTER.read_text(encoding="utf-8"))
    contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
    denominator = json.loads(DENOMINATOR.read_text(encoding="utf-8"))
    rows = catalog.get("claims")
    if not isinstance(rows, list):
        fail("claims must be an array")

    ids: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            fail("every row must be an object")
        claim = row.get("id")
        owner = row.get("owner")
        kind = row.get("kind")
        if not isinstance(claim, str) or not claim:
            fail("every row needs a non-empty id")
        if not isinstance(owner, str) or not owner:
            fail(f"{claim} has no owner")
        if not isinstance(kind, str) or not kind:
            fail(f"{claim} has no kind")
        ids.append(claim)
    if len(ids) != len(set(ids)):
        fail("duplicate ids")

    required = {
        *(feature_id for feature in contract["features"] for feature_id in feature["ids"]),
        *(f"N{i}" for i in range(1, 14)),
        *(f"BL-{i:03d}" for i in range(1, 49)),
        *(row["id"] for row in register["claims"]),
    }
    missing = sorted(required - set(ids))
    extra = sorted(set(ids) - required)
    if missing or extra:
        fail(f"coverage drift; missing={missing}, extra={extra}")

    catalog_kinds = {row["id"]: row["kind"] for row in rows}
    denominator_claims = set(denominator["governed_claims"])
    register_kinds = {row["id"]: row["kind"] for row in register["claims"]}
    if orphaned := sorted(denominator_claims - register_kinds.keys()):
        fail(f"denominator claims missing from register: {orphaned}")
    for claim, register_kind in register_kinds.items():
        if register_kind not in {"capability", "legacy-property"}:
            fail(f"unknown register kind for {claim}: {register_kind!r}")
        # The catalog's `capability` means an independently verified
        # completeness-denominator entry. Other prose capabilities have the
        # catalog kind `governed-claim`; legacy properties keep their kind.
        expected_kind = (
            "capability"
            if claim in denominator_claims
            else "governed-claim"
            if register_kind == "capability"
            else "legacy-property"
        )
        if catalog_kinds[claim] != expected_kind:
            fail(
                f"kind drift: {claim}: register={register_kind!r}, "
                f"denominator={claim in denominator_claims}, "
                f"catalog={catalog_kinds[claim]!r}; expected {expected_kind!r}"
            )

    print(
        "release-claim-catalog: OK "
        f"({len(rows)} claims; product contract, N1-N13, BL-001-BL-048, governed register)"
    )


if __name__ == "__main__":
    main()
