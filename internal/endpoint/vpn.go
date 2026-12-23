// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package endpoint

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// VPN is the tunnel that a device uses, if any: the interface it is on, and what goes
// through it. It holds no address.
type VPN struct {
	Interface string   `json:"interface,omitempty"`
	Targets   []string `json:"targets,omitempty"`
	// Everything means that the way to the rest of the internet goes through it too.
	Everything bool `json:"everything,omitempty"`
}

// anywhere is an address that nobody has. The way to it is the way to everything that no
// other route covers.
const anywhere = "192.0.2.1"

// localInterface is one interface with its addresses.
type localInterface struct {
	name     string
	flags    net.Flags
	assigned []netip.Addr
}

// vpnReader finds the tunnel. Tests give it another network.
type vpnReader struct {
	interfaces func() ([]localInterface, error)
	// way is the device's own address on the way to a host. Nothing is sent to find it.
	way func(ctx context.Context, host string) (netip.Addr, error)
}

func newVPNReader() *vpnReader {
	return &vpnReader{interfaces: localInterfaces, way: wayTo}
}

func wayTo(ctx context.Context, host string) (netip.Addr, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	// Connecting a UDP socket only asks the system which way it would send.
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(host, "9"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = conn.Close() }()
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	return local.Addr().Unmap().WithZone(""), err
}

func localInterfaces() ([]localInterface, error) {
	found, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]localInterface, 0, len(found))
	for _, each := range found {
		one := localInterface{name: each.Name, flags: each.Flags}
		addresses, err := each.Addrs()
		if err != nil {
			continue // it went away meanwhile
		}
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil {
				one.assigned = append(one.assigned, prefix.Addr().Unmap().WithZone(""))
			}
		}
		out = append(out, one)
	}
	return out, nil
}

// tunnelNames are what VPN programs call their interfaces, where the system does not mark
// them as a tunnel.
var tunnelNames = []string{"tun", "tap", "wg", "wireguard", "vpn", "ppp", "ipsec", "tailscale", "zerotier", "nordlynx", "anyconnect", "cscotun", "globalprotect", "gpd", "zscaler"}

func isTunnel(one localInterface) bool {
	if one.flags&net.FlagLoopback != 0 {
		return false
	}
	name := strings.ToLower(one.name)
	return one.flags&net.FlagPointToPoint != 0 || slices.ContainsFunc(tunnelNames, func(known string) bool { return strings.Contains(name, known) })
}

// Read says which tunnel carries the way to the targets, or to everywhere else.
func (r *vpnReader) Read(ctx context.Context, targets []string) VPN {
	interfaces, err := r.interfaces()
	if err != nil {
		return VPN{}
	}
	through := func(host string) string {
		local, err := r.way(ctx, host)
		if err != nil {
			return ""
		}
		for _, one := range interfaces {
			if slices.Contains(one.assigned, local) && isTunnel(one) {
				return one.name
			}
		}
		return ""
	}
	out := VPN{Interface: through(anywhere)}
	out.Everything = out.Interface != ""
	for _, target := range targets {
		if name := through(traceHost(target)); name != "" {
			out.Interface = name
			out.Targets = append(out.Targets, reportedTarget(target))
		}
	}
	return out
}
