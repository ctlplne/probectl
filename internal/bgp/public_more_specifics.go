// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"net/netip"
	"slices"
)

// maxMoreSpecifics bounds the smaller routes followed inside one watched prefix. A
// network that announces more pieces than this has them counted, not followed.
const maxMoreSpecifics = 256

// PublicNearbyRoute is a smaller route inside a watched prefix, or a larger one around it.
// Routers prefer the smaller route, so whoever announces one receives that part of the
// traffic, and an address without a route of its own follows the larger one.
type PublicNearbyRoute struct {
	Prefix  netip.Prefix             `json:"prefix"`
	Origins []PublicVisibilityOrigin `json:"origins"`
}

type peerRoutes map[PublicVisibilityPeer]map[RoutePrefix]publicVisibilityOriginSet

func (routes peerRoutes) retain(peer PublicVisibilityPeer, route RoutePrefix, origin publicVisibilityOriginSet) {
	if routes[peer] == nil {
		routes[peer] = make(map[RoutePrefix]publicVisibilityOriginSet)
	}
	routes[peer][route] = origin
}

// watchedLengths finds the watched prefixes that contain a route, by asking for the
// route's address at each prefix length that is watched at all.
type watchedLengths [2][]int

func newWatchedLengths[V any](watched map[netip.Prefix]V) watchedLengths {
	var out watchedLengths
	for prefix := range watched {
		family := publicVisibilityFamily(prefix)
		if !slices.Contains(out[family], prefix.Bits()) {
			out[family] = append(out[family], prefix.Bits())
		}
	}
	return out
}

// around calls visit with every watched prefix that contains route and is larger.
func (lengths watchedLengths) around(route netip.Prefix, visit func(netip.Prefix)) {
	for _, bits := range lengths[publicVisibilityFamily(route)] {
		if bits < route.Bits() {
			visit(netip.PrefixFrom(route.Addr(), bits).Masked())
		}
	}
}

// routesAround lists the prefixes whose route can carry a prefix that has none of its own,
// the closest first. The internet carries none larger than a /8 or, for IPv6, a /16; a default
// route says nothing about a prefix.
func routesAround(prefix netip.Prefix) []netip.Prefix {
	largest := 16
	if prefix.Addr().Is4() {
		largest = 8
	}
	out := make([]netip.Prefix, 0, max(0, prefix.Bits()-largest))
	for bits := prefix.Bits() - 1; bits >= largest; bits-- {
		out = append(out, netip.PrefixFrom(prefix.Addr(), bits).Masked())
	}
	return out
}

// follow returns the routes kept for one smaller prefix, or nil once too many are followed.
func (p *PrefixVisibilityProjection) follow(route netip.Prefix) peerRoutes {
	if routes, ok := p.inside[route]; ok {
		return routes
	}
	if len(p.inside) >= maxMoreSpecifics {
		p.insideOver = true
		return nil
	}
	if p.inside == nil {
		p.inside = make(map[netip.Prefix]peerRoutes)
	}
	routes := peerRoutes{}
	p.inside[route] = routes
	return routes
}

func (p *PrefixVisibilityProjection) forget(peer PublicVisibilityPeer, route RoutePrefix) {
	routes := p.inside[route.Prefix]
	if routes == nil {
		return
	}
	delete(routes[peer], route)
	if len(routes[peer]) == 0 {
		delete(routes, peer)
	}
	if len(routes) == 0 {
		delete(p.inside, route.Prefix)
	}
}

func (p *PrefixVisibilityProjection) moreSpecifics() []PublicNearbyRoute {
	out := make([]PublicNearbyRoute, 0, len(p.inside))
	for prefix, routes := range p.inside {
		_, _, origins := routes.count()
		out = append(out, PublicNearbyRoute{Prefix: prefix, Origins: origins})
	}
	slices.SortFunc(out, func(a, b PublicNearbyRoute) int { return a.Prefix.Compare(b.Prefix) })
	return out
}
