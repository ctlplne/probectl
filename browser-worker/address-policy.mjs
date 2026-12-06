// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

const deniedIPv4 = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
]) deniedIPv4.addSubnet(network, prefix);
deniedIPv4.addAddress("255.255.255.255");

const deniedIPv6 = new BlockList();
deniedIPv6.addAddress("::", "ipv6");
deniedIPv6.addAddress("::1", "ipv6");
deniedIPv6.addSubnet("fc00::", 7, "ipv6");
deniedIPv6.addSubnet("fe80::", 10, "ipv6");
deniedIPv6.addSubnet("ff00::", 8, "ipv6");

function mappedIPv4(address) {
  const lower = address.toLowerCase();
  if (!lower.startsWith("::ffff:")) return "";
  const tail = lower.slice("::ffff:".length);
  if (isIP(tail) === 4) return tail;
  const words = tail.split(":");
  if (words.length !== 2) return "";
  const hi = Number.parseInt(words[0], 16);
  const lo = Number.parseInt(words[1], 16);
  if (!Number.isInteger(hi) || !Number.isInteger(lo) || hi < 0 || hi > 0xffff || lo < 0 || lo > 0xffff) return "";
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

export function targetDenied(address, family, allowPrivate) {
  if (allowPrivate) return false;
  const unzoned = address.split("%")[0];
  const mapped = mappedIPv4(unzoned);
  if (mapped) return deniedIPv4.check(mapped, "ipv4");
  return family === 6
    ? deniedIPv6.check(unzoned, "ipv6")
    : deniedIPv4.check(unzoned, "ipv4");
}

export async function checkedAddresses(hostname, allowPrivate) {
  const host = hostname.replace(/^\[|\]$/g, "");
  const literalFamily = isIP(host);
  const addresses = literalFamily
    ? [{ address: host, family: literalFamily }]
    : await lookup(host, { all: true, verbatim: true });
  if (addresses.length === 0) throw new Error(`SSRF guard: ${host} resolved to no addresses`);
  for (const item of addresses) {
    if (targetDenied(item.address, item.family, allowPrivate)) {
      throw new Error(`SSRF guard denied ${host} -> ${item.address}`);
    }
  }
  return addresses;
}
