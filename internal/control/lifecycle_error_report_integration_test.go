// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenantlife"
)

type reportFailLifecycle struct {
	*fakeTenantLifecycle
	report tenantlife.Attestation
}

func (f *reportFailLifecycle) Erase(context.Context, string, string, string) (tenantlife.Attestation, error) {
	return f.report, errors.New("injected post-delete failure")
}

func TestLifecycleEraseReturnsUnverifiedReportOnEngineFailure(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	slug := fmt.Sprintf("error-report-%d", time.Now().UnixNano())
	tn, err := store.NewTenants(db.Pool()).Create(t.Context(), slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tn.ID); err != nil {
			t.Errorf("cleanup tenant: %v", err)
		}
	})
	life := &reportFailLifecycle{
		fakeTenantLifecycle: &fakeTenantLifecycle{},
		report: tenantlife.Attestation{
			FormatVersion: 1, TenantID: tn.ID, TenantSlug: slug,
			FinishedAt: time.Now().UTC(), Complete: false, ReportSHA256: "partial-digest",
			Stores: []tenantlife.StoreResult{{Store: "postgres", VerifiedZero: true}},
		},
	}
	srv.tenantLife = life
	erase := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/lifecycle/erase",
			strings.NewReader(`{"confirm":"`+slug+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Probectl-Tenant", tn.ID)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	rec := erase()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed erase status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Report         tenantlife.Attestation `json:"report"`
		ReportVerified bool                   `json:"report_verified"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "erasure_report_unverified" || body.Report.ReportSHA256 != "partial-digest" || body.ReportVerified {
		t.Fatalf("partial report was lost or called verified: %+v", body)
	}
	if strings.Contains(body.Error.Message, "injected") {
		t.Fatalf("internal engine error leaked: %s", body.Error.Message)
	}
	// An engine bug returning another tenant's report must be redacted before
	// the tenant API writes any response body.
	life.report.TenantID = "00000000-0000-4000-8000-000000000099"
	rec = erase()
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "partial-digest") {
		t.Fatalf("foreign report escaped tenant boundary: %d %s", rec.Code, rec.Body.String())
	}
}
