// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import "testing"

func TestBGPUpdateRejectsMalformedAttributeAfterASPath(t *testing.T) {
	asPath := ing27ASPathAttr(1)
	for _, tc := range []struct {
		name  string
		attrs []byte
	}{
		{"one-byte tail", append(append([]byte{}, asPath...), 0x40)},
		{"two-byte tail", append(append([]byte{}, asPath...), 0x40, 0x01)},
		{"truncated extended header", append(append([]byte{}, asPath...), 0x50, 0x01, 0x00)},
		{"truncated value", append(append([]byte{}, asPath...), 0x40, 0x01, 0x02, 0x00)},
		{"duplicate AS_PATH", append(append([]byte{}, asPath...), asPath...)},
		{"malformed AS4_PATH", append(append([]byte{}, asPath...), 0xc0, bgpPathAttrAS4Path, 0x01, 0x02)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes, err := parseBGPUpdateRoutes(ing27Update(nil, tc.attrs, []byte{0x18, 0xc0, 0x00, 0x02}))
			if err == nil || len(routes) != 0 {
				t.Fatalf("malformed attribute accepted: routes=%v err=%v", routes, err)
			}
		})
	}
	// A malformed block must also fail when no IPv4 NLRI follows it; the
	// listener must never treat a truncated attribute frame as an empty update.
	routes, err := parseBGPUpdateRoutes(ing27Update(nil, append(append([]byte{}, asPath...), 0x40), nil))
	if err == nil || len(routes) != 0 {
		t.Fatalf("malformed empty update accepted: routes=%v err=%v", routes, err)
	}
}

func TestBGPUpdateAcceptsReorderedValidAttributes(t *testing.T) {
	origin := []byte{0x40, 0x01, 0x01, 0x00}
	nextHop := []byte{0x40, 0x03, 0x04, 0xc0, 0x00, 0x02, 0x01}
	attrs := append(append(append([]byte{}, origin...), ing27ASPathAttr(1)...), nextHop...)
	routes, err := parseBGPUpdateRoutes(ing27Update(nil, attrs, []byte{0x18, 0xc0, 0x00, 0x02}))
	if err != nil || len(routes) != 1 || routes[0].Prefix != "192.0.2.0/24" {
		t.Fatalf("valid reordered attributes rejected: routes=%v err=%v", routes, err)
	}
}
