#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Writes the small public route archives that bgp_origin_findings_integration_test.go reads.

  python3 internal/control/testdata/bgp/public_tables.py

The archives have the public collectors' format (MRT, RFC 6396, compressed with bzip2)
and the clock of 1 December 2026, 00:00 UTC. Three networks give the collector their
table. In it, AS64500 announces 203.0.113.0/24. Then:

  00:05  AS64496 and AS64497 pass on 203.0.113.128/25 from AS64666: a hijack of half of it
  00:20  both withdraw that half, and AS64498 now hears the whole block from AS64666
"""
import bz2, datetime, ipaddress, os, struct

HERE = os.path.dirname(os.path.abspath(__file__))
START = int(datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc).timestamp())
PEERS = [("198.51.100.1", 64496), ("198.51.100.2", 64497), ("198.51.100.3", 64498)]


def record(at, kind, subtype, body):
    return struct.pack(">IHHI", at, kind, subtype, len(body)) + body


def prefix(text):
    net = ipaddress.ip_network(text)
    return bytes([net.prefixlen]) + net.network_address.packed[: (net.prefixlen + 7) // 8]


def attributes(path):
    segment = bytes([2, len(path)]) + b"".join(struct.pack(">I", asn) for asn in path)
    return b"\x40\x01\x01\x00" + bytes([0x40, 2, len(segment)]) + segment + b"\x40\x03\x04" + bytes([198, 51, 100, 254])


def table(routes):
    peers = b"".join(b"\x02" + ipaddress.ip_address(ip).packed * 2 + struct.pack(">I", asn) for ip, asn in PEERS)
    out = record(START, 13, 1, ipaddress.ip_address("198.51.100.254").packed + struct.pack(">HH", 0, len(PEERS)) + peers)
    for number, (route, origin) in enumerate(routes):
        entries = b""
        for index, (_, asn) in enumerate(PEERS):
            attrs = attributes([asn, 64510, origin])
            entries += struct.pack(">HIH", index, START - 3600, len(attrs)) + attrs
        out += record(START, 13, 2, struct.pack(">I", number) + prefix(route) + struct.pack(">H", len(PEERS)) + entries)
    return out


def update(at, peer, withdrawn=(), announced=(), origin=0):
    ip, asn = PEERS[peer]
    gone = b"".join(prefix(p) for p in withdrawn)
    attrs = attributes([asn, 64510, origin]) if announced else b""
    message = struct.pack(">H", len(gone)) + gone + struct.pack(">H", len(attrs)) + attrs + b"".join(prefix(p) for p in announced)
    message = b"\xff" * 16 + struct.pack(">HB", 19 + len(message), 2) + message
    head = struct.pack(">IIHH", asn, 6447, 0, 1) + ipaddress.ip_address(ip).packed + ipaddress.ip_address("198.51.100.254").packed
    return record(START + at, 16, 4, head + message)


def write(name, raw):
    with open(os.path.join(HERE, name), "wb") as out:
        out.write(bz2.compress(raw))


write("public-table.bz2", table([("192.0.2.0/24", 64501), ("203.0.113.0/24", 64500)]))
write("public-updates-1.bz2", update(300, 0, announced=["203.0.113.128/25"], origin=64666) + update(301, 1, announced=["203.0.113.128/25"], origin=64666))
write("public-updates-2.bz2", update(1200, 0, withdrawn=["203.0.113.128/25"]) + update(1201, 1, withdrawn=["203.0.113.128/25"])
      + update(1202, 2, announced=["203.0.113.0/24"], origin=64666))
