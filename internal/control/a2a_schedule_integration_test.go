// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestScheduledA2ARejectedBeforeTenantTestStorage(t *testing.T) {
	h, db := setupAPI(t)
	first := freshTenant(t, db, "a2a-schedule-first")
	second := freshTenant(t, db, "a2a-schedule-second")
	for _, tenant := range []string{first, second} {
		rec := apiReq(t, h, http.MethodPost, "/v1/tests", tenant,
			map[string]any{"name": "unsupported pair", "type": "a2a", "target": "peer-agent"})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("tenant %s accepted an A2A test with no scheduled plugin: %d %s", tenant, rec.Code, rec.Body)
		}
		rec = apiReq(t, h, http.MethodGet, "/v1/tests", tenant, nil)
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK || len(page.Items) != 0 {
			t.Fatalf("tenant %s retained an unexecutable A2A test: %d %s", tenant, rec.Code, rec.Body)
		}
	}
}
