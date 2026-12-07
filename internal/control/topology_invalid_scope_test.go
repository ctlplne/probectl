// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/topology"
)

func TestTopologyReadsRejectInvalidPrincipalTenantScope(t *testing.T) {
	srv := testServer(fakePinger{}).WithTopology(topology.NewMemoryStore())
	principal := &auth.Principal{TenantID: ".."}
	request := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, nil)
		return r.WithContext(auth.WithPrincipal(r.Context(), principal))
	}
	checkForbidden := func(name string, err error) {
		t.Helper()
		var apiErr *apierror.Error
		if !errors.As(err, &apiErr) || apiErr.Kind != apierror.KindForbidden {
			t.Errorf("%s invalid tenant scope error = %v, want Forbidden", name, err)
		}
	}
	checkForbidden("topology", srv.handleTopology(httptest.NewRecorder(), request(http.MethodGet, "/v1/topology")))
	_, err := srv.simulateWhatIf(request(http.MethodPost, "/v1/topology/whatif"), whatIfRequest{Target: "service:node"})
	checkForbidden("what-if", err)
	checkForbidden("devices", srv.handleListDevices(httptest.NewRecorder(), request(http.MethodGet, "/v1/devices")))
}
