// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import assert from "node:assert/strict";
import test from "node:test";
import { BoundedInput, maxInputBytes } from "./bounded-input.mjs";

test("a request is kept whole up to the limit and dropped past it", () => {
  const input = new BoundedInput(8);
  input.push(Buffer.from("1234"));
  input.push(Buffer.from("5678"));
  assert.equal(input.text(), "12345678");
  assert.throws(() => input.push(Buffer.from("9")), /larger than 8 bytes/);
  assert.equal(input.text(), "");
  assert.throws(() => new BoundedInput().push(Buffer.alloc(maxInputBytes + 1)), /larger than/);
});
