// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && linux

package endpoint_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

func TestLinuxEndpointsReachOnlyTheirOwnShippedFleet(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "endpointlinux", TenantBand: 3})
	// Go's Linux trust loader accepts the fixture CA for endpoint processes.
	// Browser and control-plane trust continue to use their ordinary fixtures.
	t.Setenv("SSL_CERT_FILE", stack.CAFile)
	lanes := startShippedEndpoints(t, stack)
	for _, lane := range lanes {
		shipped.Await(t, lane.slug+" successful HTTPS session in the endpoint fleet", 75*time.Second, func() bool {
			return shippedEndpointSessionReady(readShippedEndpointFleet(t, stack, lane.cookie), lane)
		})
	}
	for _, lane := range lanes {
		stack.Stop(t, lane.slug)
	}
	stack.RestartControl(t, "control-restarted-endpoints", nil)
	for i, lane := range lanes {
		sibling := lanes[1-i]
		shipped.Await(t, lane.slug+" restore of the original HTTPS session", 75*time.Second, func() bool {
			return shippedEndpointSessionReady(readShippedEndpointFleet(t, stack, lane.cookie), lane)
		})
		got := readShippedEndpointFleet(t, stack, lane.cookie)
		checkShippedEndpointFleet(t, lane, got)
		token := stack.APIToken(t, lane.cookie, "agent.read")
		var output json.RawMessage
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": token}, &output, "endpoint", "list")
		if !bytes.Contains(output, []byte(lane.agent)) || bytes.Contains(output, []byte(sibling.agent)) {
			t.Fatal("the endpoint CLI output did not retain its exact tenant's fleet")
		}
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/endpoints", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(),
			Theme:   []string{"light", "dark"}[i],
			Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			Expect:  []string{"Endpoints", lane.slug}, Absent: []string{sibling.slug, sibling.agent},
		})
	}
}

func shippedEndpointSessionReady(fleet shippedEndpointFleet, lane shippedEndpointLane) bool {
	for _, view := range fleet.Items {
		if view.AgentID != lane.agent {
			continue
		}
		for _, session := range view.Sessions {
			if session.Success && session.Target == lane.target && session.Metrics["status"] == http.StatusOK {
				return true
			}
		}
	}
	return false
}

func checkShippedEndpointFleet(t *testing.T, lane shippedEndpointLane, got shippedEndpointFleet) {
	t.Helper()
	if len(got.Items) != 1 || got.Items[0].AgentID != lane.agent || got.Items[0].AgentName != lane.slug || got.Items[0].Attribution == nil {
		t.Fatalf("expected the owned endpoint and its attribution after restart: %+v", got)
	}
	view := got.Items[0]
	if len(view.Sessions) != 1 || view.Sessions[0].Target != lane.target || !view.Sessions[0].Success ||
		view.Sessions[0].Type != endpoint.TypeSession || view.Sessions[0].Metrics["status"] != http.StatusOK {
		t.Fatalf("expected the exact TLS target after restart: %+v", view.Sessions)
	}
	if view.WiFi != nil {
		for key, value := range view.WiFi.Attributes {
			if value != "" && strings.Contains(key, "ssid") {
				t.Fatal("the disabled endpoint network identifiers reached the API")
			}
		}
	}
}
