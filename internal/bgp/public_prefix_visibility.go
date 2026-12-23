// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"time"
)

type PublicVisibilityPeer struct {
	Address netip.Addr
	ASN     uint32
}

type PublicVisibilityOrigin struct {
	ASN   uint32 `json:"asn"`
	Peers int    `json:"peers"`
}

type PublicPrefixVisibility struct {
	Prefix         netip.Prefix             `json:"prefix"`
	From           time.Time                `json:"from"`
	Through        time.Time                `json:"through"`
	Available      bool                     `json:"available"`
	Availability   string                   `json:"availability"`
	EligiblePeers  int                      `json:"eligible_peers"`
	VisiblePeers   int                      `json:"visible_peers"`
	AmbiguousPeers int                      `json:"ambiguous_origin_peers"`
	Origins        []PublicVisibilityOrigin `json:"origins"`
	// MoreSpecifics are the smaller routes inside the prefix. TooManySpecifics says that
	// there are more of them than are followed.
	MoreSpecifics    []PublicNearbyRoute `json:"more_specifics,omitempty"`
	TooManySpecifics bool                `json:"too_many_specifics,omitempty"`
	// Covering is the smallest larger route around the prefix, as the full table had it. An
	// address without a route of its own is reached by that one.
	Covering *PublicNearbyRoute `json:"covering,omitempty"`
}

type publicVisibilityOriginSet struct {
	values  []uint32
	unknown bool
}

type PrefixVisibilityProjection struct {
	prefix     netip.Prefix
	from       time.Time
	through    time.Time
	population int
	continuous bool
	failure    string
	active     peerRoutes
	inside     map[netip.Prefix]peerRoutes // smaller routes within the prefix
	insideOver bool
	around     *PublicNearbyRoute
}

var ErrPublicVisibilityBaseline = errors.New("bgp: unusable prefix visibility baseline")

func newPrefixVisibilityProjection(prefix netip.Prefix, at time.Time, population int) *PrefixVisibilityProjection {
	return &PrefixVisibilityProjection{prefix: prefix, from: at.UTC(), through: at.UTC(), continuous: true,
		population: population, active: peerRoutes{}}
}

func (p *PrefixVisibilityProjection) disrupt(reason string) {
	if p.continuous {
		p.continuous = false
		p.failure = reason
	}
}

func publicVisibilityOrigins(path RouteASPath) publicVisibilityOriginSet {
	return observedASPathOrigins(path.Path.Segments)
}

func observedASPathOrigins(path []ASPathSegment) publicVisibilityOriginSet {
	for index := len(path) - 1; index >= 0; index-- {
		segment := path[index]
		values := segment.Values
		if segment.Kind == ASPathSequence && len(values) > 0 {
			asn := values[len(values)-1]
			if asn > 0 && asn != 23456 {
				return publicVisibilityOriginSet{values: []uint32{asn}}
			}
			break
		}
		if segment.Kind == ASPathSet {
			out := publicVisibilityOriginSet{unknown: true}
			for _, asn := range values {
				if asn > 0 && asn != 23456 && !slices.Contains(out.values, asn) {
					out.values = append(out.values, asn)
				}
			}
			return out
		}
	}
	return publicVisibilityOriginSet{unknown: true}
}

func (p *PrefixVisibilityProjection) Point() PublicPrefixVisibility {
	out := PublicPrefixVisibility{Prefix: p.prefix, From: p.from, Through: p.through,
		Available: p.continuous && p.population > 0, Origins: []PublicVisibilityOrigin{}}
	if !out.Available {
		out.Availability = p.failure
		if out.Availability == "" {
			out.Availability = "empty_cohort"
		}
		return out
	}
	out.Availability = "available"
	out.EligiblePeers = p.population
	out.VisiblePeers, out.AmbiguousPeers, out.Origins = p.active.count()
	out.MoreSpecifics, out.TooManySpecifics, out.Covering = p.moreSpecifics(), p.insideOver, p.around
	return out
}

// count says how many peers have a route, how many of those do not name one clear
// origin, and which origins they name.
func (routes peerRoutes) count() (visible, ambiguous int, origins []PublicVisibilityOrigin) {
	counts := map[uint32]int{}
	for _, kept := range routes {
		if len(kept) == 0 {
			continue
		}
		visible++
		peerOrigins := map[uint32]bool{}
		unclear := false
		for _, origin := range kept {
			unclear = unclear || origin.unknown
			for _, asn := range origin.values {
				peerOrigins[asn] = true
			}
		}
		if unclear || len(peerOrigins) != 1 {
			ambiguous++
		}
		for asn := range peerOrigins {
			counts[asn]++
		}
	}
	origins = make([]PublicVisibilityOrigin, 0, len(counts))
	for asn, count := range counts {
		origins = append(origins, PublicVisibilityOrigin{ASN: asn, Peers: count})
	}
	slices.SortFunc(origins, func(a, b PublicVisibilityOrigin) int { return cmp.Compare(a.ASN, b.ASN) })
	return visible, ambiguous, origins
}
