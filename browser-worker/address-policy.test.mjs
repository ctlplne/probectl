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

test("browser worker judges the IPv4 address an IPv6 one carries", async () => {
  for (const address of [
    "::ffff:127.0.0.1", "::ffff:a9fe:a9fe", "0:0:0:0:0:ffff:10.0.0.1",
    "::127.0.0.1", "::7f00:1", "::10.0.0.1",
    "64:ff9b::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:FF9B::A00:1",
    "2002:7f00:1::", "2002:c0a8:101::1",
    "::1", "::", "fe80::1%eth0", "fd12::1",
  ]) {
    assert.equal(targetDenied(address, 6, false), true, address);
  }
  await assert.rejects(checkedAddresses("[64:ff9b::7f00:1]", false), /SSRF guard denied/);
  for (const address of ["2606:4700::1111", "64:ff9b::808:808", "::ffff:8.8.8.8", "2001:db8::1:2:3"]) {
    assert.equal(targetDenied(address, 6, false), false, address);
  }
});
