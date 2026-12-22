// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/testspec"
)

// TestTargetsAnAgentCanRunAreAccepted holds the check to what the agent's own
// plugins take: each target here must pass both, so the API never refuses a
// test an agent would have run.
func TestTargetsAnAgentCanRunAreAccepted(t *testing.T) {
	private := map[string]string{canary.AllowPrivateParam: "true"}
	port := map[string]string{canary.AllowPrivateParam: "true", "port": "5432"}
	plugins := map[string]func(canary.Config) (canary.Canary, error){
		"icmp": canary.NewICMP, "dns": canary.NewDNS, "http": canary.NewHTTP,
		"tcp": canary.NewTCP, "udp": canary.NewUDP, "voice": canary.NewVoice,
	}
	for _, c := range []struct {
		typ, target string
		params      map[string]string
	}{
		{"icmp", "192.0.2.1", private},
		{"icmp", "2001:db8::1", private},
		{"icmp", "router-1", private},
		{"icmp", "r1---sn-abc.example.com", private},
		{"dns", "example.com", private},
		{"dns", "example.com.", private},
		{"dns", ".", private},
		{"dns", "_sip._tcp.example.com", private},
		{"dns", "1.2.0.192.in-addr.arpa", private},
		{"tcp", "db.example.com:5432", private},
		{"tcp", "[2001:db8::1]:443", private},
		{"tcp", "db.example.com", port},
		{"tcp", "2001:db8::1", port},
		{"udp", "ns1.example.com:53", private},
		{"voice", "sbc.example.com:7000", private},
		{"http", "https://example.com", private},
		{"http", "http://192.0.2.1:8080/health?deep=1", private},
		{"http", "https://[2001:db8::1]:8443/", private},
		{"http", "https://bücher.example/katalog", private},
		{"http", "https://my_service.internal/", private},
	} {
		if err := testspec.CheckTarget(testspec.Spec{Type: c.typ, Target: c.target, Params: c.params}); err != nil {
			t.Errorf("%s %q refused: %v", c.typ, c.target, err)
		}
		if _, err := plugins[c.typ](canary.Config{Type: c.typ, Target: c.target, Params: c.params}); err != nil {
			t.Errorf("the agent's %s plugin refuses %q, so this case proves nothing: %v", c.typ, c.target, err)
		}
	}
}

func TestTargetsNoAgentCanRunAreRefusedWithTheReason(t *testing.T) {
	for _, c := range []struct{ typ, target, reason string }{
		{"http", "https://10.0.1.5→10.0.3.3", `"→"`}, // DPR-1099: discovery's pair of hosts
		{"icmp", "10.0.1.5→10.0.3.3", `"→"`},
		{"icmp", "one two", "a space"},
		{"icmp", "a.example.com,b.example.com", `","`},
		{"dns", "https://example.com", `":"`},
		{"dns", "example..com", "between dots"},
		{"dns", strings.Repeat("a", 64) + ".example.com", "between dots"},
		{"http", "example.com", "full address"},
		{"http", "ftp://example.com", "full address"},
		{"http", "https:///health", "full address"},
		{"tcp", "db.example.com", "needs a port"},
		{"udp", "ns1.example.com:0", "1 to 65535"},
		{"voice", "sbc.example.com:sip", "1 to 65535"},
		{"tcp", ":443", "one host name"},
	} {
		_, err := testspec.Clean(testspec.Spec{Name: "n", Type: c.typ, Target: c.target})
		if _, targetOnly := errors.AsType[*testspec.TargetError](err); !targetOnly || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s %q = %v, want a target refusal naming %s", c.typ, c.target, err, c.reason)
		}
	}
	// Anything else wrong with a spec is not a target refusal, which an edit
	// may set aside.
	_, err := testspec.Clean(testspec.Spec{Type: "http", Target: "10.0.1.5→10.0.3.3"})
	if _, targetOnly := errors.AsType[*testspec.TargetError](err); err == nil || targetOnly {
		t.Errorf("a spec with no name = %v, want the name refused first", err)
	}
}

func TestAddressableTellsAnAddressFromALabel(t *testing.T) {
	for text, want := range map[string]bool{
		"203.0.113.7": true, "2001:db8::1": true, "api.example.com": true, "db.example.com:5432": true,
		"payments:443": true, "https://shop.example/cart": true,
		"checkout": false, "10.0.1.5→10.0.3.3": false, "10.0.1.5→c2.example.net": false,
		"device-policy:ctx/leaf-1": false, "site:red-east->site:red-dark": false, "zone.a→zone.b": false,
		"AS64500": false, "https://": false, "": false,
	} {
		if got := testspec.Addressable(text); got != want {
			t.Errorf("Addressable(%q) = %t, want %t", text, got, want)
		}
	}
}
