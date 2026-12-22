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

// ipv6Words returns the eight 16-bit words of an IPv6 address.
function ipv6Words(address) {
  const dotted = address.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  const text = dotted
    ? dotted[1] +
      ((Number(dotted[2]) << 8) | Number(dotted[3])).toString(16) +
      ":" +
      ((Number(dotted[4]) << 8) | Number(dotted[5])).toString(16)
    : address;
  const [head, tail] = text.split("::");
  const words = (part) => (part ? part.split(":").map((w) => Number.parseInt(w, 16)) : []);
  if (tail === undefined) return words(head);
  const before = words(head);
  const after = words(tail);
  return [...before, ...Array(8 - before.length - after.length).fill(0), ...after];
}

// carriedIPv4 is the IPv4 address an IPv6 one only carries: ::ffff:10.0.0.1, the
// old ::10.0.0.1, NAT64's 64:ff9b::a00:1 and 6to4's 2002:a00:1::. The packet ends
// up there, so that is the address to judge. internal/crypto ReachedAddr is the
// same rule for the Go probes.
function carriedIPv4(address) {
  if (isIP(address) !== 6) return "";
  const w = ipv6Words(address);
  const zeros = (from, to) => w.slice(from, to).every((x) => x === 0);
  const dotted = (hi, lo) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  if (zeros(0, 7) && w[7] <= 1) return ""; // :: and ::1 are IPv6's own
  if (zeros(0, 6) || (zeros(0, 5) && w[5] === 0xffff)) return dotted(w[6], w[7]);
  if (w[0] === 0x64 && w[1] === 0xff9b && zeros(2, 6)) return dotted(w[6], w[7]);
  if (w[0] === 0x2002) return dotted(w[1], w[2]);
  return "";
}

export function targetDenied(address, family, allowPrivate) {
  if (allowPrivate) return false;
  const unzoned = address.split("%")[0];
  const carried = carriedIPv4(unzoned);
  if (carried) return deniedIPv4.check(carried, "ipv4");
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
