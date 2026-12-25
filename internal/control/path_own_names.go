// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"net/netip"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// nameHops names the stations on served paths: the public ones by open data and reverse DNS, as far
// as these are on, and the others by what the tenant itself calls them, as far as p may read the pages
// that these names come from. A name is attached each time and never stored.
func (s *Server) nameHops(ctx context.Context, p *auth.Principal, tenant string, paths ...*path.Path) {
	s.hopIdentity.Enrich(ctx, paths...)
	unnamed := map[string]string{}
	for _, node := range nodesOf(paths) {
		if node.Hostname == "" && !publicHop(node.IP) {
			unnamed[node.IP] = ""
		}
	}
	if len(unnamed) == 0 || tenant == "" || p == nil {
		return
	}
	known, err := s.ownNames(ctx, tenant, func(permission string) bool { return s.permitted(ctx, p, permission) })
	if err != nil {
		s.log.Warn("the names of a path's own stations could not be read", "tenant_id", tenant, "error", err)
		return
	}
	for _, node := range nodesOf(paths) {
		if _, open := unnamed[node.IP]; open {
			node.Hostname = known[plainAddress(node.IP)]
		}
	}
}

func nodesOf(paths []*path.Path) (nodes []*path.HopNode) {
	for _, p := range paths {
		if p == nil {
			continue
		}
		for i := range p.Hops {
			for j := range p.Hops[i].Nodes {
				nodes = append(nodes, &p.Hops[i].Nodes[j])
			}
		}
	}
	return nodes
}

// ownNames are the names of a tenant's own machines by address: its agents, the routers that somebody
// connected by name, and its polled devices with every address of their interfaces. A device's own name
// wins over the others, because the station on a path is an interface of it. Each kind takes the
// permission that its own page takes.
func (s *Server) ownNames(ctx context.Context, tenant string, may func(string) bool) (map[string]string, error) {
	names := map[string]string{}
	mayAgents, maySenders := may(permAgentRead), may(permFlowRead)
	if s.pool != nil && (mayAgents || maySenders) {
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
			if mayAgents {
				agents, err := allAgents(ctx, sc)
				if err != nil {
					return err
				}
				for _, a := range agents {
					names[plainAddress(a.AdvertiseAddress)] = cmp.Or(a.Name, a.Hostname)
				}
			}
			if !maySenders {
				return nil
			}
			routers, err := (store.FlowSenders{}).List(ctx, sc)
			for _, r := range routers {
				if r.Name != r.Address { // a router without a name of its own shows its address
					names[plainAddress(r.Address)] = r.Name
				}
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	delete(names, "")
	if !may(ai.PermMetricsRead) {
		return names, nil
	}
	for address, name := range deviceNames(s.topo, tenant) {
		names[plainAddress(address)] = name
	}
	if s.topo == nil {
		return names, nil
	}
	if graph, err := s.topo.ForTenant(tenant); err == nil {
		for address, device := range graph.InterfaceOwners() {
			if name := names[plainAddress(device)]; name != "" {
				names[plainAddress(address)] = name
			}
		}
	}
	delete(names, "")
	return names, nil
}

// plainAddress is one spelling for an address, or "" for anything else, such as a host name.
func plainAddress(text string) string {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}
