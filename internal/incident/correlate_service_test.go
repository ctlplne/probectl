// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import "testing"

// Two services on one host stay apart; a host-level signal from any other
// plane, and a prefix that holds the host, still join either.
func TestTargetsRelatedKeepsServicesOnOneHostApart(t *testing.T) {
	for _, tc := range []struct {
		inc, incPrefix, sig, sigPrefix string
		want                           bool
	}{
		{"127.0.0.1:1", "", "127.0.0.1:18443", "", false},
		{"127.0.0.1:443", "", "127.0.0.1:443", "", true},
		{"127.0.0.1:443", "", "127.0.0.1", "", true},
		{"127.0.0.1", "", "127.0.0.1:8080", "", true},
		{"10.0.0.5:443", "", "", "10.0.0.0/24", true},
		{"[2001:db8::1]:443", "", "2001:db8::1", "", true},
		{"[2001:db8::1]:443", "", "[2001:db8::1]:80", "", false},
		{"10.0.0.5:443", "", "10.0.0.6:443", "", false},
		{"api.example.com", "", "api.example.com", "", true},
		// A name that stops resolving: its DNS test and the web test of its page are one fault.
		{"api.example.com", "", "api.example.com:443", "", true},
		{"API.example.com.:443", "", "https://api.example.com/health", "", true},
		{"api.example.com:443", "", "api.example.com:5432", "", false},
		{"api.example.com", "", "www.example.com:443", "", false},
		{"payments", "", "payments:443", "", false}, // a service's own name is no host
		{"127.0.0.1:18443", "", "https://127.0.0.1:18443/readyz", "", true},
		{"127.0.0.1:443", "", "https://127.0.0.1/health", "", true},
		{"127.0.0.1:1", "", "https://127.0.0.1:18443/readyz", "", false},
	} {
		if got := targetsRelated(tc.inc, tc.incPrefix, tc.sig, tc.sigPrefix); got != tc.want {
			t.Errorf("%s ~ %s (%s) = %v, want %v", tc.inc, tc.sig, tc.sigPrefix, got, tc.want)
		}
	}
}
