// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package endpoint_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// shippedEndpointLane is one tenant and its endpoint. The agent requests target with a
// query that could be a token, and may report the target only.
type shippedEndpointLane struct {
	id, slug, cookie, agent, target, query string
}

type shippedEndpointFleet struct {
	Running bool            `json:"collector_running"`
	Items   []endpoint.View `json:"items"`
}

// startShippedEndpoints onboards two tenants and runs the shipped endpoint agent
// for each of them on this computer, with every identifier left out.
func startShippedEndpoints(t *testing.T, stack *shipped.Stack) [2]shippedEndpointLane {
	t.Helper()
	operator := stack.OnboardOperator(t, "root@msp-endpoint-receipt.example")
	t.Setenv("PROBECTL_ENDPOINT_METRICS_TLS_CERT_FILE", stack.ServerCert)
	t.Setenv("PROBECTL_ENDPOINT_METRICS_TLS_KEY_FILE", stack.ServerKey)
	// This direct-bus receipt launches two standalone endpoints. Each needs
	// its own TLS metrics listener rather than the shared default port 9468.
	t.Setenv("PROBECTL_ENDPOINT_METRICS_ADDR", "127.0.0.1:0")
	t.Setenv("PROBECTL_ENDPOINT_COLLECT_SSID", "false")
	t.Setenv("PROBECTL_ENDPOINT_COLLECT_BSSID", "false")
	t.Setenv("PROBECTL_ENDPOINT_COLLECT_GATEWAY_IP", "false")
	t.Setenv("PROBECTL_ENDPOINT_COLLECT_PUBLIC_HOPS", "false")
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := [2]shippedEndpointLane{}
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		lane := &lanes[i]
		lane.slug = fmt.Sprintf("endpoint-%s-%d", stamp, i)
		lane.target, lane.query = stack.BaseURL+"/ui/"+lane.slug, "ticket=private-"+lane.slug
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"hybrid"}`, lane.slug, lane.slug))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, email, lane.slug)
		lane.agent = uuid.NewString()
		stack.EnrollAgent(t, lane.id, lane.agent, lane.slug)
		brokers, err := json.Marshal(testsupport.KafkaBrokers())
		if err != nil {
			t.Fatal(err)
		}
		stack.StartCollector(t, "probectl-endpoint", lane.slug, "PROBECTL_ENDPOINT", fmt.Sprintf(`apiVersion: probectl.io/endpoint/v1
tenant_id: %q
agent_id: %q
bus:
  mode: kafka
  brokers: %s
  namespace: %q
interval: 2s
max_hops: 3
probes: 1
session_timeout: 5s
targets: [%q]
`, lane.id, lane.agent, brokers, "t-"+lane.slug, lane.target+"?"+lane.query))
	}
	return lanes
}

func readShippedEndpointFleet(t *testing.T, stack *shipped.Stack, cookie string) shippedEndpointFleet {
	t.Helper()
	code, body := stack.Do(t, cookie, http.MethodGet, "/v1/endpoints", nil)
	var out shippedEndpointFleet
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil || !out.Running {
		t.Fatalf("the active endpoint collector could not be read: status %d", code)
	}
	if bytes.Contains(body, []byte("ticket=")) {
		t.Fatal("a target's query, which may hold a token, reached the API")
	}
	return out
}
