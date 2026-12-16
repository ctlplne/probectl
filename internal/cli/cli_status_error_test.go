// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"strings"
	"testing"
)

func TestStatusErrorNamesTheLicenseForHiddenRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		status     int
		want, not  string
	}{
		{name: "provider route needs MSP", path: "/provider/v1/tenants?limit=10", status: 404, want: "needs an MSP license", not: "?limit"},
		{name: "other hidden route", path: "/v1/governance/policies", status: 404, want: "Admin → Editions"},
		{name: "other status keeps the code", path: "/v1/tests", status: 502, want: "unexpected status 502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := statusError(tc.status, tc.path).Error()
			if !strings.Contains(got, tc.want) {
				t.Fatalf("statusError = %q, want it to contain %q", got, tc.want)
			}
			if tc.not != "" && strings.Contains(got, tc.not) {
				t.Fatalf("statusError = %q must not echo the query string", got)
			}
		})
	}
}
