// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"net/netip"
	"slices"
)

// nonPublicRanges are global-unicast blocks that still never belong to the
// public internet. Their addresses are a tenant's own (shared address space,
// lab benchmarking) or unassigned.
var nonPublicRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved
}

// PublicAddress reports whether an address is one of the public internet. Only
// those may be named to an outside source: any other is somebody's own, the
// outsider has no answer for it, and the question would give it away.
func PublicAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, block := range nonPublicRanges {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

// insideRanges are numbers that no machine of the public internet has: private networks, this host,
// the link, a carrier's or a lab's inside, and multicast.
var insideRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// publicRange reports whether a range holds public addresses only. A list that is made for the edge
// of a network, such as FireHOL level 1, also names the inside ranges, because nothing may come in
// from outside with such an address. Compared with a tenant's own traffic they would match every host.
func publicRange(p netip.Prefix) bool {
	return !slices.ContainsFunc(insideRanges, p.Overlaps)
}
