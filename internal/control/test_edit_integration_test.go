// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
)

// "probectl test update ID --body" with a name, a type and a target took the leave to ask private addresses from a test
// and set its interval back to a minute. It failed from then on, for a reason that nobody had changed (DPR-1428).
func TestAnEditOfATestKeepsWhatItLeavesOut(t *testing.T) {
	h, _ := setupAPI(t)
	name := fmt.Sprintf("edit-%d", time.Now().UnixNano())
	rec := apiReq(t, h, http.MethodPost, "/v1/tests", "", map[string]any{"name": name, "type": "http", "target": "https://shop.example/",
		"interval_seconds": 20, "timeout_seconds": 7, "enabled": false, "params": map[string]string{"allow_private_targets": "true", "method": "HEAD"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	var test store.Test
	mustJSON(t, rec, &test)
	for _, edit := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"target": "https://shop.example/opening-soon"}, name + " http https://shop.example/opening-soon 20 7 false map[allow_private_targets:true method:HEAD]"},
		{map[string]any{"interval_seconds": 60, "enabled": true}, name + " http https://shop.example/opening-soon 60 7 true map[allow_private_targets:true method:HEAD]"},
		{map[string]any{"params": map[string]string{"method": "GET"}}, name + " http https://shop.example/opening-soon 60 7 true map[method:GET]"},
		{map[string]any{"params": map[string]string{}, "timeout_seconds": 0}, name + " http https://shop.example/opening-soon 60 10 true map[]"}, // 10 is what a web test gets
		{map[string]any{}, name + " http https://shop.example/opening-soon 60 10 true map[]"},
	} {
		if rec = apiReq(t, h, http.MethodPut, "/v1/tests/"+test.ID, "", edit.body); rec.Code != http.StatusOK {
			t.Fatalf("%v = %d: %s", edit.body, rec.Code, rec.Body)
		}
		var now store.Test
		mustJSON(t, rec, &now)
		if got := fmt.Sprintf("%s %s %s %d %d %t %v", now.Name, now.Type, now.Target, now.IntervalSeconds, now.TimeoutSeconds, now.Enabled, now.Params); got != edit.want {
			t.Errorf("%v made it %q, want %q", edit.body, got, edit.want)
		}
	}
	for want, body := range map[int]map[string]any{
		http.StatusBadRequest:          {"intervall_seconds": 30},
		http.StatusUnprocessableEntity: {"name": ""},
	} {
		if rec = apiReq(t, h, http.MethodPut, "/v1/tests/"+test.ID, "", body); rec.Code != want {
			t.Errorf("%v = %d, want %d: %s", body, rec.Code, want, rec.Body)
		}
	}
	if rec = apiReq(t, h, http.MethodPut, "/v1/tests/0b000000-0000-4000-8000-00000000dead", "", map[string]any{"name": "x"}); rec.Code != http.StatusNotFound {
		t.Errorf("a test that does not exist = %d, want 404", rec.Code)
	}
}
