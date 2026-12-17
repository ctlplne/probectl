// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package silo_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/ee/silo"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// G6 (blind test): an Enterprise deployment, licensed for siloed isolation but
// not the MSP provider plane, provisions a siloed tenant through the same
// provider path (console and API), and none of the MSP-only surfaces appear.
func TestEnterpriseProvisionsSiloedTenantsWithoutTheProviderPlane(t *testing.T) {
	st := shipped.Start(t, shipped.Options{Name: "g6", TenantBand: 4, Tier: license.TierEnterprise})
	op := st.OnboardOperator(t, "root@enterprise-g6.example")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)

	apiSlug := "g6-api-" + run
	apiTenant := provisionThroughAPI(t, st, op, apiSlug, "API Silo", "siloed")
	for _, theme := range []string{"light", "dark"} {
		uiSlug := "g6-ui-" + theme + "-" + run
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL:            st.BaseURL + "/ui/provider",
			Cookies:        []testsupport.RenderCookie{{Name: auth.ProviderSessionCookie, Value: op}},
			TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile, Theme: theme, Accessibility: true,
			ScreenshotName: "G6-after-enterprise-console-" + theme,
			Expect:         []string{"Tenants", apiSlug, "Enterprise license"},
			Absent:         []string{"Break-glass", "Usage"},
			Steps: []testsupport.RenderStep{
				{Fill: `input[placeholder="acme"]`, Value: uiSlug},
				{Fill: `input[placeholder="Acme Industries"]`, Value: "UI Silo " + theme},
				{Select: `select:has(option[value="hybrid"])`, Value: "siloed"},
				{Click: "Provision", Expect: []string{uiSlug}},
			},
		})
	}
	if schemas := pgSchemas(t, st); !schemas[silo.SchemaName(apiTenant)] {
		t.Fatalf("the Enterprise siloed tenant has no silo schema %s", silo.SchemaName(apiTenant))
	}

	for _, path := range []string{"/provider/v1/fleet", "/provider/v1/breakglass", "/provider/v1/usage", "/provider/v1/audit"} {
		req, err := http.NewRequest(http.MethodGet, st.BaseURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+op)
		resp, err := st.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s on an Enterprise license = %d, want hidden (404)", path, resp.StatusCode)
		}
	}
}
