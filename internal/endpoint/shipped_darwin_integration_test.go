// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && darwin && cgo

package endpoint_test

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/completeness"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// TestMacEndpointsReportTheirOwnWiFi reads this Mac's own wireless link with the
// shipped endpoint agent, once for each of two tenants (make wifi-receipt). No CI
// machine has a wireless interface, so a person runs it, and the passing run
// writes the receipt that credits it. The receipt says what was measured, and
// never a value, a network name or an address.
func TestMacEndpointsReportTheirOwnWiFi(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "endpointmac", TenantBand: 3})
	lanes := startShippedEndpoints(t, stack)
	var measured []string
	for i, lane := range lanes {
		sibling := lanes[1-i]
		var view endpoint.View
		shipped.Await(t, lane.slug+" wireless reading (is this Mac on Wi-Fi?)", 90*time.Second, func() bool {
			items := readShippedEndpointFleet(t, stack, lane.cookie).Items
			if len(items) != 1 || items[0].AgentID != lane.agent || items[0].WiFi == nil || items[0].Attribution == nil {
				return false
			}
			view = items[0]
			_, read := view.WiFi.Metrics["rssi_dbm"]
			return read
		})
		names := checkMacWiFi(t, view)
		if i == 1 && !slices.Equal(names, measured) {
			t.Fatalf("two agents on one link measured different things: %v and %v", measured, names)
		}
		measured = names

		token := stack.APIToken(t, lane.cookie, "agent.read")
		var output json.RawMessage
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": token}, &output, "endpoint", "list")
		if !bytes.Contains(output, []byte(lane.agent)) || !bytes.Contains(output, []byte("rssi_dbm")) || bytes.Contains(output, []byte(sibling.agent)) {
			t.Fatal("the endpoint CLI output did not hold its own tenant's wireless reading alone")
		}
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/endpoints", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(),
			Theme:   []string{"light", "dark"}[i],
			Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			Expect:  []string{lane.slug, view.WiFi.Attributes["wifi.band"], "dBm"}, Absent: []string{sibling.slug, sibling.agent, "no WiFi"},
			ScreenshotName: "F46-wifi-" + []string{"light", "dark"}[i],
		})
	}
	if path := os.Getenv("PROBECTL_HARDWARE_RECEIPT"); path != "" {
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		if err := completeness.WriteHardwareReceipt(root, path, "internal/endpoint/shipped_darwin_integration_test.go#"+t.Name(),
			runtime.GOOS+"/"+runtime.GOARCH, len(lanes), measured); err != nil {
			t.Fatal(err)
		}
	}
}

// checkMacWiFi returns the names of the measurements the link gave. A reading
// that a radio cannot give, or any identifier, fails the test.
func checkMacWiFi(t *testing.T, view endpoint.View) []string {
	t.Helper()
	wifi := view.WiFi
	for _, name := range []string{"wifi.ssid", "wifi.bssid"} {
		if wifi.Attributes[name] != "" {
			t.Fatalf("the agent reported %s although it was told not to", name)
		}
	}
	if !slices.Contains([]string{"2.4GHz", "5GHz", "6GHz"}, wifi.Attributes["wifi.band"]) {
		t.Fatal("the reading names no radio band")
	}
	plausible := map[string][2]float64{"rssi_dbm": {-120, -1}, "noise_dbm": {-120, -1}, "link_rate_mbps": {1, 50000}, "channel": {1, 233}}
	names := []string{"band"}
	for name, limits := range plausible {
		value, read := wifi.Metrics[name]
		if !read || math.IsNaN(value) || value < limits[0] || value > limits[1] {
			t.Fatalf("the reading's %s is missing or impossible", name)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
