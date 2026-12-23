// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import "net/netip"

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
