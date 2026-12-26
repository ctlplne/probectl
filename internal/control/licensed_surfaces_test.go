// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"strings"
	"testing"
)

// DPR-1105: the console asks only for the licensed surfaces /v1/me names, so
// the free edition names none and a server that serves one says so.
func TestMeNamesTheLicensedSurfacesItServes(t *testing.T) {
	srv := testServer(nil)
	if _, body := l7PolicyReqPath(t, srv, "/v1/me"); !strings.Contains(body, `"licensed_surfaces":[]`) {
		t.Fatalf("the free edition's /v1/me = %s", body)
	}
	for _, path := range []string{"/v1/remediation/proposals", "/v1/security/keys"} {
		if code, _ := l7PolicyReqPath(t, srv, path); code != http.StatusNotFound {
			t.Fatalf("%s = %d in the free edition, want 404", path, code)
		}
	}
	srv.WithRemediation(&fakeRemed{})
	if _, body := l7PolicyReqPath(t, srv, "/v1/me"); !strings.Contains(body, `"licensed_surfaces":["remediation"]`) {
		t.Fatalf("/v1/me with remediation = %s", body)
	}
	srv.providerPlane = http.NotFoundHandler()
	if _, body := l7PolicyReqPath(t, srv, "/v1/me"); !strings.Contains(body, `"licensed_surfaces":["remediation","provider"]`) {
		t.Fatalf("/v1/me with a provider console = %s", body)
	}
}
