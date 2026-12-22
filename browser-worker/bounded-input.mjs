// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// A transaction is a small script: the control plane takes no request body over
// 1 MiB, so twice that here is a broken or hostile sender.
export const maxInputBytes = 2 << 20;

// BoundedInput collects a request and stops at the limit, so whoever writes to
// the worker cannot make it hold more than that.
export class BoundedInput {
  #chunks = [];
  #size = 0;

  constructor(limit = maxInputBytes) {
    this.limit = limit;
  }

  // push throws as soon as the request is too large, and keeps none of it.
  push(chunk) {
    this.#size += chunk.length;
    if (this.#size > this.limit) {
      this.#chunks = [];
      throw new Error(`browser-worker: the request is larger than ${this.limit} bytes`);
    }
    this.#chunks.push(chunk);
  }

  text() {
    return Buffer.concat(this.#chunks).toString("utf8");
  }
}
