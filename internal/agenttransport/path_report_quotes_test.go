// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"testing"

	"github.com/ctlplne/probectl/internal/path"
)

// An agent's path report is untrusted: the quoted source address, the probe
// DSCP and the path-MTU result it carries must be well formed before a round
// is stored.
func TestReportedPathQuotesAndMTUAreChecked(t *testing.T) {
	ef := uint8(46)
	valid := func() *path.Path {
		return &path.Path{
			ProbeDSCP: &ef,
			Hops:      []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: "192.0.2.1", QuotedSource: "203.0.113.7"}}}},
			MTU:       &path.MTUResult{Bytes: 1400, Reached: true, Drops: []path.MTUDrop{{IP: "192.0.2.33", MTU: 1400}}},
		}
	}
	if !validReportedPath(valid()) {
		t.Fatal("a well-formed report was refused")
	}
	// A router older than RFC 1191 names no MTU, and a vantage's own link
	// may be below 1500 bytes: both are reports an agent can make.
	older := valid()
	older.MTU.Drops[0].MTU, older.MTU.LinkMTU = 0, 1450
	if !validReportedPath(older) {
		t.Fatal("a report with an unnamed MTU and a small own link was refused")
	}
	bad := map[string]func(*path.Path){
		"source not an address": func(p *path.Path) { p.Hops[0].Nodes[0].QuotedSource = "agent-1" },
		"source not IPv4":       func(p *path.Path) { p.Hops[0].Nodes[0].QuotedSource = "2001:db8::1" },
		"dscp above 63":         func(p *path.Path) { d := uint8(64); p.ProbeDSCP = &d },
		"mtu below IPv4's 68":   func(p *path.Path) { p.MTU.Bytes = 40 },
		"mtu above 65535":       func(p *path.Path) { p.MTU.Bytes = 70000 },
		"drop not an address":   func(p *path.Path) { p.MTU.Drops[0].IP = "router" },
		"drop mtu negative":     func(p *path.Path) { p.MTU.Drops[0].MTU = -1 },
		"drop mtu above 65535":  func(p *path.Path) { p.MTU.Drops[0].MTU = 65536 },
		"link mtu below 68":     func(p *path.Path) { p.MTU.LinkMTU = 60 },
		"link mtu above 1500":   func(p *path.Path) { p.MTU.LinkMTU = 9001 },
		"too many drops": func(p *path.Path) {
			for i := 0; i < 9; i++ {
				p.MTU.Drops = append(p.MTU.Drops, path.MTUDrop{IP: "192.0.2.1", MTU: 1400})
			}
		},
	}
	for name, mutate := range bad {
		p := valid()
		mutate(p)
		if validReportedPath(p) {
			t.Errorf("%s: accepted", name)
		}
	}
}
