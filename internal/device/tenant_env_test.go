// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import "testing"

func TestDeviceTenantIDIsTheCanonicalNameAndTheOldOneStillWorks(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"PROBECTL_DEVICE_TENANT_ID": "t-new"}, "t-new"},
		{map[string]string{"PROBECTL_DEVICE_TENANT": "t-old"}, "t-old"},
		{map[string]string{"PROBECTL_DEVICE_TENANT": "t-old", "PROBECTL_DEVICE_TENANT_ID": "t-new"}, "t-new"},
	} {
		cfg := &Config{}
		cfg.applyEnv(func(k string) string { return tc.env[k] })
		if cfg.TenantID != tc.want {
			t.Fatalf("env %v: tenant %q, want %q", tc.env, cfg.TenantID, tc.want)
		}
	}
}
