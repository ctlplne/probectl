// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import assert from "node:assert/strict";
import test from "node:test";
import { checkedAddresses, targetDenied } from "./address-policy.mjs";

test("browser worker rejects internally routable special-use IPv4", async () => {
  for (const address of ["192.0.0.1", "192.0.0.254", "198.18.0.1", "198.19.255.254", "240.0.0.1", "254.255.255.254"]) {
    assert.equal(targetDenied(address, 4, false), true, address);
    await assert.rejects(checkedAddresses(address, false), /SSRF guard denied/, address);
    assert.equal(targetDenied(address, 4, true), false, `audited override ${address}`);
  }
  assert.equal(targetDenied("::ffff:198.18.0.1", 6, false), true);
  assert.equal(targetDenied("93.184.216.34", 4, false), false);
});
