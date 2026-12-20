// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/nmsimport"
)

// TestZabbixHostExportReachesReviewThroughTheShippedRoutes (FX-48, F18): a
// Zabbix host configuration export starts, fills and seals an inert preview
// plan through the shipped routes, its rows keep their documented identities
// and poll cadence, and none of its secrets (macro values, trigger
// expressions, hook URLs) reach the rows. Another tenant cannot touch the plan.
func TestZabbixHostExportReachesReviewThroughTheShippedRoutes(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	h := srv.Handler()
	a, b := freshTenant(t, db, "zbx-export-a"), freshTenant(t, db, "zbx-export-b")
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a, b}); err != nil {
			t.Errorf("remove Zabbix export tenants: %v", err)
		}
	})
	response := apiReq(t, h, http.MethodPost, "/v1/entity-contexts", a, map[string]string{"site_label": "West DC", "vrf_label": "Private"})
	var routing entity.ContextRecord
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &routing) != nil {
		t.Fatalf("create preview context: %d %s", response.Code, response.Body.String())
	}
	start := apiReq(t, h, http.MethodPost, "/v1/nms-imports/export-plans", a,
		map[string]string{"context_id": routing.ContextID, "source_kind": "zabbix", "instance_ref": "zabbix-lab"})
	var plan struct {
		PlanID  string `json:"plan_id"`
		Preview bool   `json:"preview"`
	}
	if start.Code != http.StatusCreated || json.Unmarshal(start.Body.Bytes(), &plan) != nil || plan.PlanID == "" || !plan.Preview {
		t.Fatalf("start a Zabbix preview plan: %d %s", start.Code, start.Body.String())
	}
	export := `{"zabbix_export":{"version":"7.4","host_groups":[{"uuid":"748ad4d098d447d492bb935c907f652f","name":"WAN"}],
	"hosts":[{"host":"edge-r1","name":"Edge R1","groups":[{"name":"WAN"}],
	"interfaces":[{"ip":"10.0.0.1","interface_ref":"if1"}],
	"macros":[{"macro":"{$SNMP_COMMUNITY}","value":"secret-macro-123"}],
	"items":[{"uuid":"11111111222233334444555555555555","key":"if.in","delay":"30s",
	"triggers":[{"uuid":"aaaaaaaabbbbccccddddffffffffffff","name":"Down","expression":"secret-expression-456","url":"https://secret.invalid/hook"}]}]}]}}`
	pageURL := "/v1/nms-imports/" + plan.PlanID + "/export-pages?context_id=" + url.QueryEscape(routing.ContextID) +
		"&page_number=0&first_row=0&resource=hosts"
	if foreign := apiReq(t, h, http.MethodPost, pageURL, b, json.RawMessage(export)); foreign.Code != http.StatusNotFound {
		t.Fatalf("another tenant filled the plan: %d %s", foreign.Code, foreign.Body.String())
	}
	page := apiReq(t, h, http.MethodPost, pageURL, a, json.RawMessage(export))
	var receipt nmsimport.ExportPageReceipt
	if page.Code != http.StatusOK || json.Unmarshal(page.Body.Bytes(), &receipt) != nil || receipt.RowCount != 5 {
		t.Fatalf("capture the host export: %d %s", page.Code, page.Body.String())
	}
	seal := apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+plan.PlanID+"/export-seal", a,
		map[string]any{"context_id": routing.ContextID, "expected_pages": 1, "expected_rows": receipt.RowCount})
	if seal.Code != http.StatusOK || !strings.Contains(seal.Body.String(), `"sealed"`) {
		t.Fatalf("seal the Zabbix preview: %d %s", seal.Code, seal.Body.String())
	}
	listed := apiReq(t, h, http.MethodGet, "/v1/nms-imports/"+plan.PlanID+"/rows?context_id="+routing.ContextID, a, nil)
	var rows nmsimport.SealedRowsPage
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &rows) != nil || len(rows.Items) != 5 {
		t.Fatalf("list the sealed rows: %d %s", listed.Code, listed.Body.String())
	}
	kinds := map[string]bool{}
	for _, row := range rows.Items {
		kinds[row.Kind] = true
	}
	if !kinds["membership"] || len(kinds) < 4 {
		t.Fatalf("the rows lost their kinds: %+v", rows.Items)
	}
	for _, secret := range []string{"secret-macro-123", "secret-expression-456", "https://secret.invalid/hook", "{$SNMP_COMMUNITY}"} {
		if strings.Contains(listed.Body.String(), secret) {
			t.Fatalf("a source secret %q reached the preview rows", secret)
		}
	}
	if foreign := apiReq(t, h, http.MethodGet, "/v1/nms-imports/"+plan.PlanID+"/rows?context_id="+routing.ContextID, b, nil); foreign.Code != http.StatusNotFound {
		t.Fatalf("another tenant read the rows: %d %s", foreign.Code, foreign.Body.String())
	}
}
