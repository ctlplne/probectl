// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// G6: the Enterprise isolation admin is a strict subset of the provider plane
// (every route it serves exists there) and serves nothing that reads or acts
// across tenants beyond their lifecycle.
func TestIsolationAdminIsATenantLifecycleSubset(t *testing.T) {
	full := map[string]bool{}
	for _, r := range routes() {
		full[r.Method+" "+r.Pattern] = true
	}
	for _, r := range IsolationAdminRoutes() {
		if !full[r.Method+" "+r.Pattern] {
			t.Errorf("isolation admin lists %s %s, which the provider plane does not serve", r.Method, r.Pattern)
		}
		for _, banned := range []string{"breakglass", "fleet", "usage", "reports", "audit", "consent", "brand", "erase", "governance", "fairness", "quotas"} {
			if strings.Contains(r.Pattern, banned) {
				t.Errorf("isolation admin serves %s %s", r.Method, r.Pattern)
			}
		}
	}
}

func TestIsolationAdminHidesEverythingElse(t *testing.T) {
	reached := ""
	h := restrictTo(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = r.Method + " " + r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}), isolationAdminRoutes)
	for _, tc := range []struct {
		method, path string
		served       bool
	}{
		{http.MethodPost, "/provider/v1/tenants", true},
		{http.MethodPost, "/provider/v1/auth/login", true},
		{http.MethodPost, "/provider/v1/tenants/abc/suspend", true},
		{http.MethodPost, "/provider/v1/breakglass", false},
		{http.MethodGet, "/provider/v1/fleet", false},
		{http.MethodGet, "/provider/v1/usage", false},
		{http.MethodPost, "/provider/v1/tenants/abc/erase", false},
		{http.MethodPost, "/provider/v1/tenants/abc/offboard", true},
	} {
		reached = ""
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if served := reached != ""; served != tc.served {
			t.Errorf("%s %s: served=%v (status %d), want %v", tc.method, tc.path, served, rec.Code, tc.served)
		}
		if !tc.served && rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status %d, want hidden", tc.method, tc.path, rec.Code)
		}
	}
}
