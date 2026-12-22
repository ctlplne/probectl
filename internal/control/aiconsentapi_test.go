// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/tenancy"
)

type fakeAIConsentStore struct {
	allowed map[string]bool
	writes  int
	err     error
}

func (f *fakeAIConsentStore) TenantAIConsent(_ context.Context, tenant string) (bool, error) {
	return f.allowed[tenant], f.err
}

func (f *fakeAIConsentStore) SetTenantAIConsent(_ context.Context, tenant string, allowed bool, _ string, receipt func(context.Context, tenancy.Scope, bool) error) error {
	if f.err != nil {
		return f.err
	}
	if receipt == nil {
		return errors.New("no audit receipt")
	}
	f.writes++
	f.allowed[tenant] = allowed
	return nil
}

func aiConsentReq(srv *Server, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/v1/ai/consent", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Probectl-Tenant", tenancy.DefaultTenantID.String())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// The setting works with no license and no governance feature installed, starts
// off, and an empty or malformed answer changes nothing.
func TestAIConsentWorksInTheFreeEdition(t *testing.T) {
	store := &fakeAIConsentStore{allowed: map[string]bool{}}
	srv := testServer(nil)
	srv.aiconsents = store

	if rec := aiConsentReq(srv, http.MethodGet, ""); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ai_remote_egress":false}` {
		t.Fatalf("first read = %d %s, want consent off", rec.Code, rec.Body)
	}
	if rec := aiConsentReq(srv, http.MethodPut, `{"ai_remote_egress":true}`); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ai_remote_egress":true}` {
		t.Fatalf("allow = %d %s", rec.Code, rec.Body)
	}
	for _, body := range []string{`{}`, `{"ai_remote_egress":null}`, `{"ai_remote_egress":"yes"}`, `{"ai_remote_egress":true,"tenant_id":"other"}`} {
		if rec := aiConsentReq(srv, http.MethodPut, body); rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("PUT %s = %d, want it refused", body, rec.Code)
		}
	}
	if store.writes != 1 || !store.allowed[tenancy.DefaultTenantID.String()] {
		t.Fatalf("a refused answer reached the store: %+v", store)
	}
	if rec := aiConsentReq(srv, http.MethodPut, `{"ai_remote_egress":false}`); rec.Code != http.StatusOK || store.allowed[tenancy.DefaultTenantID.String()] {
		t.Fatalf("stop = %d %s, store %+v", rec.Code, rec.Body, store)
	}
	if code, _ := l7PolicyReqPath(t, srv, "/v1/governance/policy"); code != http.StatusNotFound {
		t.Fatalf("the Enterprise governance policy = %d without a license, want 404", code)
	}
}

// A store failure is an error, never an answer, and its text stays out of the
// response.
func TestAIConsentReportsAStoreFailure(t *testing.T) {
	srv := testServer(nil)
	srv.aiconsents = &fakeAIConsentStore{err: errors.New("connection to 10.0.0.9 refused")}
	for method, body := range map[string]string{http.MethodGet: "", http.MethodPut: `{"ai_remote_egress":true}`} {
		rec := aiConsentReq(srv, method, body)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "10.0.0.9") {
			t.Errorf("%s = %d %s", method, rec.Code, rec.Body)
		}
	}
}
