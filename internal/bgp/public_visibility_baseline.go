// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"context"
	"io"
	"net/netip"
	"time"
)

type PublicVisibilityBaselinePolicy struct {
	MinimumIPv4Routes, MinimumIPv6Routes int
	WorkingBytes                         int64
	PathWorkingBytes                     int64
}

type PublicVisibilityPeerPopulation struct {
	Peer       MRTIndexPeer
	IPv4Routes int
	IPv6Routes int
}

type PublicVisibilityBaseline struct {
	Archive     MRTBaseline
	Peers       []PublicVisibilityPeerPopulation
	Projections map[netip.Prefix]*PrefixVisibilityProjection
	// Paths is present when the entire selected path population was admitted.
	// A present empty slice represents a complete baseline without a match.
	Paths   []PublicArchivePath
	rosters [2]map[PublicVisibilityPeer]bool
}

// PublicArchivePath identifies one original RIB entry for a locally watched
// prefix. The shared worker binds these records to the sealed archive receipt.
type PublicArchivePath struct {
	Peer                MRTIndexPeer
	PeerIndex           uint16
	Family              RouteFamily
	Route               RoutePrefix
	Path                RouteASPath
	ArchiveRecord       int64
	EntryIndex          int
	RIBSequence         uint32
	RecordUnixNanos     int64
	OriginatedUnixNanos int64
}

type visibilityBaselinePeer struct {
	seen   []uint64
	counts [2]int
}

type visibilityBaselinePath struct {
	peer   uint16
	route  RoutePrefix
	origin publicVisibilityOriginSet
}

type visibilityBaselineInside struct {
	paths  []visibilityBaselinePath
	routes int
}

type visibilityBaselineWork struct {
	remaining     int64
	peers         []visibilityBaselinePeer
	ordinals      map[netip.Prefix]int
	selected      map[netip.Prefix][]visibilityBaselinePath
	lengths       watchedLengths
	inside        map[netip.Prefix]*visibilityBaselineInside // smaller routes, by the watched prefix around them
	around        map[netip.Prefix][]visibilityBaselinePath  // larger routes, by their own prefix
	pathRemaining int64
	paths         []PublicArchivePath
}

// ReadPublicVisibilityBaseline counts distinct prefixes from the complete
// source archive. Only paths for the locally monitored set survive reduction.
// The caller selects the archive by collector and clock independently of
// these prefixes and validates its container receipt before publication.
func ReadPublicVisibilityBaseline(ctx context.Context, reader io.Reader, archive MRTArchiveBudget,
	policy PublicVisibilityBaselinePolicy, prefixes []netip.Prefix) (PublicVisibilityBaseline, error) {
	work, err := newVisibilityBaselineWork(policy, prefixes)
	if err != nil {
		return PublicVisibilityBaseline{}, err
	}
	baseline, err := StageMRTBaseline(ctx, reader, archive, work.stage)
	if err != nil {
		return PublicVisibilityBaseline{}, err
	}
	return work.complete(ctx, baseline, policy)
}

func newVisibilityBaselineWork(policy PublicVisibilityBaselinePolicy, prefixes []netip.Prefix) (*visibilityBaselineWork, error) {
	if policy.MinimumIPv4Routes < 1 || policy.MinimumIPv6Routes < 1 || policy.WorkingBytes < 4096 ||
		int64(len(prefixes)) > policy.WorkingBytes/256 {
		return nil, ErrMRTBudget
	}
	work := &visibilityBaselineWork{
		remaining:     policy.WorkingBytes - int64(len(prefixes))*256,
		ordinals:      map[netip.Prefix]int{},
		selected:      make(map[netip.Prefix][]visibilityBaselinePath, len(prefixes)),
		pathRemaining: policy.PathWorkingBytes,
	}
	if policy.PathWorkingBytes > 0 {
		work.paths = []PublicArchivePath{}
	}
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return nil, ErrPublicVisibilityBaseline
		}
		work.selected[prefix] = nil
	}
	work.lengths, work.inside = newWatchedLengths(work.selected), map[netip.Prefix]*visibilityBaselineInside{}
	work.around = map[netip.Prefix][]visibilityBaselinePath{}
	for prefix := range work.selected {
		for _, larger := range routesAround(prefix) {
			work.around[larger] = nil
		}
	}
	return work, nil
}

func (work *visibilityBaselineWork) allocate(bytes int64) bool {
	if bytes < 0 || bytes > work.remaining {
		return false
	}
	work.remaining -= bytes
	return true
}

func (work *visibilityBaselineWork) stage(ctx context.Context, index MRTPeerIndex, rib MRTRIBRecord) error {
	if len(rib.Entries) == 0 {
		return ctx.Err()
	}
	if err := work.countRoutes(ctx, index, rib); err != nil {
		return err
	}
	return work.keep(ctx, index, rib)
}

// countRoutes counts a route once for every peer that has it. A peer with enough of them
// gives its full table.
func (work *visibilityBaselineWork) countRoutes(ctx context.Context, index MRTPeerIndex, rib MRTRIBRecord) error {
	if work.peers == nil {
		if !work.allocate(int64(len(index.Peers)) * 128) {
			return ErrMRTBudget
		}
		work.peers = make([]visibilityBaselinePeer, len(index.Peers))
	}
	prefix := rib.Entries[0].Route.Prefix
	ordinal, exists := work.ordinals[prefix]
	if !exists {
		if !work.allocate(128) {
			return ErrMRTBudget
		}
		ordinal = len(work.ordinals)
		work.ordinals[prefix] = ordinal
	}
	for _, entry := range rib.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := work.count(int(entry.PeerIndex), ordinal, rib.Family); err != nil {
			return err
		}
	}
	return nil
}

// keep takes over the paths of a watched prefix, and those of the routes inside and around one.
func (work *visibilityBaselineWork) keep(ctx context.Context, index MRTPeerIndex, rib MRTRIBRecord) error {
	prefix := rib.Entries[0].Route.Prefix
	paths, selected := work.selected[prefix]
	if selected {
		for entryIndex, entry := range rib.Entries {
			origin := publicVisibilityOrigins(entry.Path)
			if !work.allocate(128 + int64(len(origin.values))*8) {
				return ErrMRTBudget
			}
			paths = append(paths, visibilityBaselinePath{peer: entry.PeerIndex, route: entry.Route, origin: origin})
			work.retainOriginalPath(index, rib, entryIndex, entry)
		}
		work.selected[prefix] = paths
	}
	if err := work.stageInside(prefix, rib); err != nil {
		return err
	}
	if known, wanted := work.around[prefix]; wanted {
		paths, err := work.collect(known, rib)
		if err != nil {
			work.around = nil // a hint about the larger route is worth no failure
		} else {
			work.around[prefix] = paths
		}
	}
	return ctx.Err()
}

// collect adds the origins that each peer gives for a route.
func (work *visibilityBaselineWork) collect(paths []visibilityBaselinePath, rib MRTRIBRecord) ([]visibilityBaselinePath, error) {
	for _, entry := range rib.Entries {
		origin := publicVisibilityOrigins(entry.Path)
		if !work.allocate(128 + int64(len(origin.values))*8) {
			return nil, ErrMRTBudget
		}
		paths = append(paths, visibilityBaselinePath{peer: entry.PeerIndex, route: entry.Route, origin: origin})
	}
	return paths, nil
}

// closestAround finds the smallest larger route that a network with a full table has.
func (work *visibilityBaselineWork) closestAround(prefix netip.Prefix, index MRTPeerIndex, roster map[PublicVisibilityPeer]bool) *PublicNearbyRoute {
	for _, larger := range routesAround(prefix) {
		routes := peerRoutes{}
		for _, path := range work.around[larger] {
			if peer := visibilityPeerKey(index.Peers[path.peer]); roster[peer] {
				routes.retain(peer, path.route, path.origin)
			}
		}
		if visible, _, origins := routes.count(); visible > 0 {
			return &PublicNearbyRoute{Prefix: larger, Origins: origins}
		}
	}
	return nil
}

// stageInside keeps a route that lies inside a watched prefix, for every such prefix. It stops
// keeping them at the most that are followed, so that watching a huge prefix costs no more than
// watching a small one.
func (work *visibilityBaselineWork) stageInside(route netip.Prefix, rib MRTRIBRecord) error {
	var failed error
	work.lengths.around(route, func(watched netip.Prefix) {
		if _, follows := work.selected[watched]; !follows || failed != nil {
			return
		}
		inside := work.inside[watched]
		if inside == nil {
			inside = &visibilityBaselineInside{}
			work.inside[watched] = inside
		}
		if inside.routes++; inside.routes > maxMoreSpecifics {
			return
		}
		inside.paths, failed = work.collect(inside.paths, rib)
	})
	return failed
}

func (work *visibilityBaselineWork) retainOriginalPath(index MRTPeerIndex, rib MRTRIBRecord, entryIndex int, entry MRTRIBEntry) {
	if work.paths == nil {
		return
	}
	remaining := work.pathRemaining - publicArchivePathCost(entry.Path)
	if remaining < 0 {
		work.paths = nil
		return
	}
	work.pathRemaining = remaining
	work.paths = append(work.paths, PublicArchivePath{Peer: index.Peers[entry.PeerIndex],
		PeerIndex: entry.PeerIndex, Family: rib.Family, Route: entry.Route, Path: entry.Path,
		ArchiveRecord: rib.ArchiveRecord, EntryIndex: entryIndex, RIBSequence: rib.Sequence,
		RecordUnixNanos: rib.ObservedUnixNanos, OriginatedUnixNanos: entry.OriginatedUnixNanos})
}

func publicArchivePathCost(path RouteASPath) int64 {
	cost := int64(256 + len(path.IgnoredAttributes))
	for _, segment := range path.Path.Segments {
		cost += 64 + int64(len(segment.Values))*8
	}
	return cost
}

func (work *visibilityBaselineWork) count(index, ordinal int, family RouteFamily) error {
	if index >= len(work.peers) || family.AFI != 1 && family.AFI != 2 || family.SAFI != 1 {
		return ErrMRTRecord
	}
	peer := &work.peers[index]
	word := ordinal / 64
	if word >= len(peer.seen) {
		size := max(word+1, len(peer.seen)*2)
		if int64(size) > work.remaining/8 || !work.allocate(int64(size)*8) {
			return ErrMRTBudget
		}
		grown := make([]uint64, size)
		copy(grown, peer.seen)
		peer.seen = grown
	}
	bit := uint64(1) << (ordinal % 64)
	if peer.seen[word]&bit == 0 {
		peer.seen[word] |= bit
		peer.counts[family.AFI-1]++
	}
	return nil
}

func (work *visibilityBaselineWork) complete(ctx context.Context, baseline MRTBaseline,
	policy PublicVisibilityBaselinePolicy) (PublicVisibilityBaseline, error) {
	if !work.allocate(int64(len(baseline.PeerIndex.Peers)) * 192) {
		return PublicVisibilityBaseline{}, ErrMRTBudget
	}
	out := PublicVisibilityBaseline{Archive: baseline, Peers: make([]PublicVisibilityPeerPopulation, 0, len(baseline.PeerIndex.Peers)), Paths: work.paths,
		Projections: make(map[netip.Prefix]*PrefixVisibilityProjection, len(work.selected))}
	populations := [2]int{}
	for index := range out.rosters {
		out.rosters[index] = make(map[PublicVisibilityPeer]bool, len(baseline.PeerIndex.Peers))
	}
	for index, peer := range baseline.PeerIndex.Peers {
		var counts [2]int
		if work.peers != nil {
			counts = work.peers[index].counts
		}
		key := visibilityPeerKey(peer)
		if _, duplicate := out.rosters[0][key]; duplicate {
			return PublicVisibilityBaseline{}, ErrPublicVisibilityBaseline
		}
		for af, minRoutes := range [2]int{policy.MinimumIPv4Routes, policy.MinimumIPv6Routes} {
			eligible := counts[af] >= minRoutes
			out.rosters[af][key] = eligible
			if eligible {
				populations[af]++
			}
		}
		out.Peers = append(out.Peers, PublicVisibilityPeerPopulation{Peer: peer, IPv4Routes: counts[0], IPv6Routes: counts[1]})
	}
	at := time.Unix(0, baseline.PeerIndex.ObservedUnixNanos)
	for prefix, paths := range work.selected {
		if err := ctx.Err(); err != nil {
			return PublicVisibilityBaseline{}, err
		}
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		roster := out.rosters[family]
		projection := newPrefixVisibilityProjection(prefix, at, populations[family])
		for _, path := range paths {
			peer := visibilityPeerKey(baseline.PeerIndex.Peers[path.peer])
			if roster[peer] {
				projection.active.retain(peer, path.route, path.origin)
			}
		}
		if inside := work.inside[prefix]; inside != nil {
			projection.insideOver = inside.routes > maxMoreSpecifics
			for _, path := range inside.paths {
				peer := visibilityPeerKey(baseline.PeerIndex.Peers[path.peer])
				if !roster[peer] {
					continue
				}
				if routes := projection.follow(path.route.Prefix); routes != nil {
					routes.retain(peer, path.route, path.origin)
				}
			}
		}
		projection.around = work.closestAround(prefix, baseline.PeerIndex, roster)
		out.Projections[prefix] = projection
	}
	if err := ctx.Err(); err != nil {
		return PublicVisibilityBaseline{}, err
	}
	return out, nil
}

func visibilityPeerKey(peer MRTIndexPeer) PublicVisibilityPeer {
	return PublicVisibilityPeer{Address: peer.Address, ASN: peer.ASN}
}
