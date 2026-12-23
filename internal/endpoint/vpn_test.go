// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package endpoint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestVPNIsTheTunnelThatCarriesTheWay(t *testing.T) {
	wifi := localInterface{name: "en0", flags: net.FlagUp | net.FlagBroadcast, assigned: []netip.Addr{netip.MustParseAddr("192.168.1.7")}}
	tunnel := localInterface{name: "utun4", flags: net.FlagUp | net.FlagPointToPoint, assigned: []netip.Addr{netip.MustParseAddr("10.8.0.2")}}
	// Windows does not mark every tunnel, but it names them.
	named := localInterface{name: "Cisco AnyConnect Virtual Miniport", flags: net.FlagUp | net.FlagBroadcast, assigned: tunnel.assigned}
	loop := localInterface{name: "lo0", flags: net.FlagUp | net.FlagLoopback, assigned: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	const portal, shop = "https://portal.corp.example/login?token=x", "https://shop.example"
	for name, c := range map[string]struct {
		interfaces []localInterface
		ways       map[string]string
		want       VPN
	}{
		"no VPN":                  {[]localInterface{loop, wifi}, map[string]string{anywhere: "192.168.1.7", "portal.corp.example": "192.168.1.7", "shop.example": "192.168.1.7"}, VPN{}},
		"a VPN that nothing uses": {[]localInterface{wifi, tunnel}, map[string]string{anywhere: "192.168.1.7", "portal.corp.example": "192.168.1.7", "shop.example": "192.168.1.7"}, VPN{}},
		"only the company goes through it": {[]localInterface{wifi, tunnel}, map[string]string{anywhere: "192.168.1.7", "portal.corp.example": "10.8.0.2", "shop.example": "192.168.1.7"},
			VPN{Interface: "utun4", Targets: []string{"https://portal.corp.example/login"}}},
		"everything goes through it": {[]localInterface{wifi, named}, map[string]string{anywhere: "10.8.0.2", "portal.corp.example": "10.8.0.2", "shop.example": "10.8.0.2"},
			VPN{Interface: named.name, Targets: []string{"https://portal.corp.example/login", shop}, Everything: true}},
		"without a network": {[]localInterface{loop}, nil, VPN{}},
	} {
		reader := &vpnReader{interfaces: func() ([]localInterface, error) { return c.interfaces, nil },
			way: func(_ context.Context, host string) (netip.Addr, error) {
				if c.ways[host] == "" {
					return netip.Addr{}, errors.New("no way there")
				}
				return netip.MustParseAddr(c.ways[host]), nil
			}}
		if got := reader.Read(t.Context(), []string{portal, shop}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestVPNIsReportedWithoutAnAddress(t *testing.T) {
	s := Sample{VPN: VPN{Interface: "utun4", Targets: []string{"https://a.example", "https://b.example"}, Everything: true}}
	headline := s.ToResults()[0]
	if headline.Metrics["vpn"] != 1 || headline.Attributes["endpoint.vpn"] != "utun4" || headline.Attributes["endpoint.vpn_carries"] != "everything" {
		t.Errorf("a VPN for everything is reported as %v %v", headline.Metrics["vpn"], headline.Attributes)
	}
	s.VPN.Everything = false
	if got := s.ToResults()[0].Attributes["endpoint.vpn_carries"]; got != "https://a.example, https://b.example" {
		t.Errorf("a VPN for two addresses carries %q", got)
	}
	none := Sample{}.ToResults()[0]
	if value, ok := none.Metrics["vpn"]; !ok || value != 0 || none.Attributes["endpoint.vpn"] != "" {
		t.Errorf("without a VPN: %v %v", none.Metrics, none.Attributes)
	}
	if !strings.Contains(strings.Join(DefaultPrivacy().Disclosure(), "\n"), "VPN") {
		t.Error("the agent does not say that it looks for a VPN")
	}
	if got, err := localInterfaces(); err != nil || len(got) == 0 {
		t.Errorf("this computer's interfaces: %v, %v", got, err)
	}
}
