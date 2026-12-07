// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
)

func TestSuspendedWebhookCredentialIsNotAnUnsignedIDOracle(t *testing.T) {
	const tenant = "00000000-0000-0000-0000-000000000001"
	const id = "known-id"
	const secret = testWebhookSecret
	changeBody := []byte(`{"kind":"deploy","title":"x","target":"api.example.com"}`)
	itsmBody := []byte(`{"sys_id":"INC1","state":"6"}`)
	for _, tc := range []struct {
		name    string
		path    string
		body    []byte
		maxBody int
		server  *Server
		signed  map[string]string
		handler func(*Server, http.ResponseWriter, *http.Request) error
	}{
		{"change", "/ingest/changes/generic/", changeBody, changeWebhookMaxBody,
			&Server{cfg: &config.Config{ChangeWebhooks: map[string]config.ChangeWebhook{
				id: {TenantID: tenant, Provider: "generic", Secret: secret},
			}}}, genericSignedHeaders(secret, changeBody, "delivery-1", time.Now().UTC()),
			(*Server).handleChangeWebhook},
		{"itsm", "/ingest/itsm/servicenow/", itsmBody, itsmWebhookMaxBody,
			&Server{cfg: &config.Config{NotifyInbound: map[string]config.NotifyInbound{
				id: {TenantID: tenant, Provider: "servicenow", Secret: secret},
			}}}, map[string]string{"X-Probectl-Signature": "sha256=" + hex.EncodeToString(crypto.Sign([]byte(secret), itsmBody))},
			(*Server).handleITSMWebhook},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeStatus{statuses: map[string]string{tenant: "suspended"}}
			tc.server.WithTenantStatus(src)
			post := func(reqID string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, tc.path+reqID, bytes.NewReader(body))
				req.SetPathValue("provider", map[string]string{"change": "generic", "itsm": "servicenow"}[tc.name])
				req.SetPathValue("id", reqID)
				for key, val := range headers {
					req.Header.Set(key, val)
				}
				rec := httptest.NewRecorder()
				apiHandler(func(w http.ResponseWriter, r *http.Request) error {
					return tc.handler(tc.server, w, r)
				}).ServeHTTP(rec, req)
				return rec
			}
			unknown := post("unknown-id", tc.body, nil)
			unsigned := post(id, tc.body, nil)
			if unknown.Code != http.StatusUnauthorized || unsigned.Code != unknown.Code || unsigned.Body.String() != unknown.Body.String() {
				t.Fatalf("unsigned credential oracle: unknown=%d %s known=%d %s", unknown.Code, unknown.Body, unsigned.Code, unsigned.Body)
			}
			if len(src.asked) != 0 {
				t.Fatalf("tenant lifecycle consulted before signature validation: %v", src.asked)
			}
			authenticated := post(id, tc.body, tc.signed)
			if authenticated.Code != http.StatusForbidden || len(src.asked) != 1 || src.asked[0] != tenant {
				t.Fatalf("authenticated suspended sender must be refused by its tenant lifecycle: status=%d asked=%v body=%s", authenticated.Code, src.asked, authenticated.Body)
			}
			large := []byte(strings.Repeat("x", tc.maxBody+1))
			unknownLarge := post("unknown-id", large, nil)
			knownLarge := post(id, large, nil)
			if knownLarge.Code != unknownLarge.Code || knownLarge.Body.String() != unknownLarge.Body.String() {
				t.Fatalf("oversized credential oracle: unknown=%d %s known=%d %s", unknownLarge.Code, unknownLarge.Body, knownLarge.Code, knownLarge.Body)
			}
		})
	}
}
