// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import "testing"

func TestVantageKeysKeepEachVantageApart(t *testing.T) {
	agent := AgentVantage("0961176d-13bf-4dc4-9be7-5468c4882b59")
	for _, tc := range []struct{ host, vantage, key string }{
		{"example.com", VantageControlPlane, "example.com"},
		{"example.com", "", "example.com"},
		{"192.0.2.7", agent, "192.0.2.7@agent:0961176d-13bf-4dc4-9be7-5468c4882b59"},
		{"2001:db8::1", agent, "2001:db8::1@agent:0961176d-13bf-4dc4-9be7-5468c4882b59"},
	} {
		if got := VantageKey(tc.host, tc.vantage); got != tc.key {
			t.Errorf("VantageKey(%q, %q) = %q, want %q", tc.host, tc.vantage, got, tc.key)
		}
		host, vantage := SplitVantageKey(tc.key)
		want := tc.vantage
		if want == "" {
			want = VantageControlPlane
		}
		if host != tc.host || vantage != want {
			t.Errorf("SplitVantageKey(%q) = %q, %q", tc.key, host, vantage)
		}
	}
	if id, ok := AgentOfVantage(agent); !ok || id != "0961176d-13bf-4dc4-9be7-5468c4882b59" {
		t.Errorf("AgentOfVantage = %q, %v", id, ok)
	}
	if _, ok := AgentOfVantage(VantageControlPlane); ok {
		t.Error("the control plane is not an agent vantage")
	}
}
