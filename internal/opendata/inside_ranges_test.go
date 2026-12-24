// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"net/netip"
	"testing"
)

// FireHOL level 1 begins with the ranges that must never come in from the internet. A tenant's own
// hosts have such addresses, and each of them used to be "a known bad address".
func TestAListNeverNamesAnAddressInsideANetwork(t *testing.T) {
	var listed []IOC
	for _, line := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3", "172.0.0.0/8", "192.168.7.7", "fd00::/8", "203.0.113.0/24", "198.51.100.66"} {
		ioc, ok := fireholParse(line)
		if !ok {
			t.Fatalf("%s does not parse", line)
		}
		listed = append(listed, ioc)
	}
	listed = append(listed, IOC{Type: IOCTypeURL, Value: "http://192.168.1.1/x", Source: "urlhaus"}, IOC{Type: IOCTypeURL, Value: "http://203.0.113.7/x", Source: "urlhaus"})
	store := NewIOCStore()
	store.Load(listed)
	for _, own := range []string{"10.1.2.3", "172.16.4.1", "172.31.0.9", "192.168.7.7", "192.168.1.1", "100.64.3.2", "127.0.0.1", "169.254.1.1", "198.18.1.10", "224.0.0.251", "fd00::1"} {
		if hits := store.ScoreIP(own); len(hits) > 0 {
			t.Errorf("%s, an address inside a network, matches %+v", own, hits)
		}
	}
	for _, bad := range []string{"203.0.113.9", "203.0.113.7", "198.51.100.66"} {
		if len(store.ScoreIP(bad)) == 0 {
			t.Errorf("%s is on a list and does not match", bad)
		}
	}
	if !publicRange(netip.MustParsePrefix("2001:db8::/32")) || publicRange(netip.MustParsePrefix("::/0")) {
		t.Error("an IPv6 range is judged wrongly")
	}
}
