// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import "testing"

// Every bus-based agent names its tenant PROBECTL_<AGENT>_TENANT_ID; the older
// PROBECTL_FLOW_TENANT keeps working, and the canonical name wins.
func TestFlowTenantIDIsTheCanonicalNameAndTheOldOneStillWorks(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"PROBECTL_FLOW_TENANT_ID": "t-new"}, "t-new"},
		{map[string]string{"PROBECTL_FLOW_TENANT": "t-old"}, "t-old"},
		{map[string]string{"PROBECTL_FLOW_TENANT": "t-old", "PROBECTL_FLOW_TENANT_ID": "t-new"}, "t-new"},
	} {
		cfg := Default()
		if err := cfg.applyEnv(func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok }); err != nil {
			t.Fatal(err)
		}
		if cfg.TenantID != tc.want {
			t.Fatalf("env %v: tenant %q, want %q", tc.env, cfg.TenantID, tc.want)
		}
	}
}
