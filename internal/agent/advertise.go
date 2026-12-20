// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"net"
	"net/netip"
	"time"
)

// advertiseAddress is the address this agent reports at registration for
// other agents to probe it in agent-to-agent tests: a2a.advertise_host when
// set (behind NAT, the address peers can actually reach), else the local
// address it reaches the control plane from. "" when it has none worth
// offering.
func (a *Agent) advertiseAddress() string {
	if host := a.cfg.A2A.AdvertiseHost; host != "" {
		return host
	}
	return routeAddress(a.cfg.ControlPlane.GRPCAddr)
}

// routeAddress returns the local address this host would send from to reach
// controlPlane (host:port). Connecting a UDP socket picks the route without
// sending a packet. A loopback, link-local or unspecified answer (a control
// plane on the same host) falls back to the first other IPv4 interface
// address, and to "" when there is none. A seam for tests.
var routeAddress = func(controlPlane string) string {
	d := net.Dialer{Timeout: 2 * time.Second}
	if conn, err := d.Dial("udp", controlPlane); err == nil {
		local, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if ok {
			if ip, ok := netip.AddrFromSlice(local.IP); ok && worthAdvertising(ip.Unmap()) {
				return ip.Unmap().String()
			}
		}
	}
	if ip, err := netip.ParseAddr(detectAdvertiseHost()); err == nil && worthAdvertising(ip) {
		return ip.String()
	}
	return ""
}

func worthAdvertising(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() &&
		!ip.IsLinkLocalUnicast() && !ip.IsMulticast() && ip.Zone() == ""
}
