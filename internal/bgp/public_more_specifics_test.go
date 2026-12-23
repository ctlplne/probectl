// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// A watched /16 whose /24 someone announces is what most hijacks look like.
func TestASmallerRouteInsideAWatchedPrefixIsSeen(t *testing.T) {
	around, exact := netip.MustParsePrefix("192.0.0.0/16"), netip.MustParsePrefix("192.0.2.0/24")
	raw := bytes.Join([][]byte{mrtArchivePeerIndexForTest(), mrtRIBForTest(8, false), mrtRIBForTest(10, false)}, nil)
	baseline, err := ReadPublicVisibilityBaseline(t.Context(), bytes.NewReader(raw), MRTArchiveBudget{ArchiveBytes: int64(len(raw)), Records: 3,
		Frame: UpdateFrameBudget{MemoryBytes: 16 << 20, WorkUnits: 16 << 20}},
		PublicVisibilityBaselinePolicy{MinimumIPv4Routes: 1, MinimumIPv6Routes: 1, WorkingBytes: 1 << 20}, []netip.Prefix{around, exact, netip.MustParsePrefix("203.0.113.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	outer, inner := baseline.Projections[around].Point(), baseline.Projections[exact].Point()
	if outer.VisiblePeers != 0 || len(outer.MoreSpecifics) != 1 || outer.MoreSpecifics[0].Prefix != exact {
		t.Fatalf("the /24 inside the watched /16 went unseen: %+v", outer)
	}
	if inner.VisiblePeers != 2 || len(inner.MoreSpecifics) != 0 {
		t.Fatalf("the /24 is not inside itself: %+v", inner)
	}
	if got, want := outer.MoreSpecifics[0].Origins, inner.Origins; len(got) != len(want) || len(got) == 0 || got[0] != want[0] {
		t.Fatalf("the smaller route names %v as its origin, and its own watch %v", got, want)
	}
}

func TestUpdatesAddAndWithdrawASmallerRoute(t *testing.T) {
	at := time.Unix(1_700_000_000, 0).UTC()
	watched := netip.MustParsePrefix("203.0.113.0/24")
	slice := RoutePrefix{Prefix: netip.MustParsePrefix("203.0.113.128/25")}
	peer := PublicVisibilityPeer{netip.MustParseAddr("198.51.100.1"), 64496}
	partial := PublicVisibilityPeer{netip.MustParseAddr("198.51.100.3"), 64498}
	roster := map[PublicVisibilityPeer]bool{peer: true, partial: false}
	projections := map[netip.Prefix]*PrefixVisibilityProjection{watched: newPrefixVisibilityProjection(watched, at, 1)}
	step := 0
	apply := func(from PublicVisibilityPeer, group RoutingChangeGroup, origin uint32) PublicPrefixVisibility {
		t.Helper()
		begin := at.Add(time.Duration(step) * time.Minute)
		step++
		interval := publicVisibilityInterval{remaining: 4096, window: begin, through: begin.Add(time.Minute), rosters: [2]map[PublicVisibilityPeer]bool{roster, roster},
			projections: projections, lengths: newWatchedLengths(projections)}
		group.Family = RouteFamily{1, 1}
		if err := interval.stage(t.Context(), MRTUpdate{ObservedUnixNanos: begin.UnixNano(), PeerAddress: from.Address, PeerASN: from.ASN, Groups: []RoutingChangeGroup{group},
			Path: RouteASPath{Path: ASPathReconstruction{Segments: []ASPathSegment{{Kind: ASPathSequence, Values: []uint32{64496, origin}}}}}}); err != nil {
			t.Fatal(err)
		}
		interval.commit()
		return projections[watched].Point()
	}
	if point := apply(partial, RoutingChangeGroup{Announced: []RoutePrefix{slice}}, 64666); len(point.MoreSpecifics) != 0 {
		t.Fatal("a peer without a full table is no witness", point.MoreSpecifics)
	}
	point := apply(peer, RoutingChangeGroup{Announced: []RoutePrefix{slice}}, 64666)
	if point.VisiblePeers != 0 || len(point.MoreSpecifics) != 1 || point.MoreSpecifics[0].Prefix != slice.Prefix || point.MoreSpecifics[0].Origins[0] != (PublicVisibilityOrigin{64666, 1}) {
		t.Fatalf("the announced slice is missing or names the wrong origin: %+v", point)
	}
	if point := apply(peer, RoutingChangeGroup{Announced: []RoutePrefix{{Prefix: netip.MustParsePrefix("203.0.112.0/23")}, {Prefix: netip.MustParsePrefix("198.51.100.0/24")}}}, 64666); len(point.MoreSpecifics) != 1 {
		t.Fatalf("a larger or foreign route counts as a slice: %+v", point)
	}
	if point := apply(peer, RoutingChangeGroup{Withdrawn: []RoutePrefix{slice}}, 0); len(point.MoreSpecifics) != 0 {
		t.Fatalf("a withdrawn slice stayed: %+v", point)
	}
}

// Someone who watches the whole internet must not cost the others their answer.
func TestWatchingAHugePrefixStaysBounded(t *testing.T) {
	watched := newPrefixVisibilityProjection(netip.MustParsePrefix("10.0.0.0/8"), time.Unix(1_700_000_000, 0), 1)
	peer := PublicVisibilityPeer{netip.MustParseAddr("198.51.100.1"), 64496}
	for i := range uint32(maxMoreSpecifics + 10) {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], 10<<24|i<<8)
		route := RoutePrefix{Prefix: netip.PrefixFrom(netip.AddrFrom4(raw), 24)}
		publicVisibilityOperation{projection: watched, peer: peer, route: route, origin: publicVisibilityOriginSet{values: []uint32{64496}}, inside: true}.apply()
	}
	point := watched.Point()
	if len(point.MoreSpecifics) != maxMoreSpecifics || !point.TooManySpecifics {
		t.Fatalf("followed %d smaller routes (too many: %t), want %d and true", len(point.MoreSpecifics), point.TooManySpecifics, maxMoreSpecifics)
	}
}
