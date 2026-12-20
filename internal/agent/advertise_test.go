// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"net/netip"
	"strings"
	"testing"
)

func TestAdvertiseAddressPrefersTheConfiguredHost(t *testing.T) {
	routed := ""
	defer func(orig func(string) string) { routeAddress = orig }(routeAddress)
	routeAddress = func(cp string) string { routed = cp; return "192.0.2.44" }

	a := &Agent{cfg: &Config{ControlPlane: ControlPlaneConfig{GRPCAddr: "control.example:8443"}}}
	if got := a.advertiseAddress(); got != "192.0.2.44" || routed != "control.example:8443" {
		t.Fatalf("auto-detected %q via %q, want the route toward the control plane", got, routed)
	}
	a.cfg.A2A.AdvertiseHost = "edge-1.example.net"
	if got := a.advertiseAddress(); got != "edge-1.example.net" {
		t.Fatalf("advertised %q, want a2a.advertise_host", got)
	}
}

func TestOnlyReachableAddressesAreAdvertised(t *testing.T) {
	for addr, want := range map[string]bool{
		"192.0.2.44": true, "2001:db8::44": true,
		"127.0.0.1": false, "::1": false, "0.0.0.0": false, "169.254.1.1": false, "fe80::1": false, "224.0.0.1": false,
	} {
		if got := worthAdvertising(netip.MustParseAddr(addr)); got != want {
			t.Errorf("worthAdvertising(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestConfigRefusesAMalformedAdvertiseHost(t *testing.T) {
	cfg := Config{ControlPlane: ControlPlaneConfig{GRPCAddr: "control.example:8443"},
		TLS: TLSConfig{CertFile: "c", KeyFile: "k", CAFile: "ca"}}
	cfg.A2A.AdvertiseHost = "203.0.113.7:9000"
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "a2a.advertise_host") {
		t.Fatalf("validate = %v, want an a2a.advertise_host error", err)
	}
	cfg.A2A.AdvertiseHost = "203.0.113.7"
	if err := cfg.validate(); err != nil && strings.Contains(err.Error(), "a2a.advertise_host") {
		t.Fatalf("validate refused a plain address: %v", err)
	}
}
