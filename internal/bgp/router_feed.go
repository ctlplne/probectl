// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

// RouterFeed reads what one router says over BMP (RFC 7854): who its neighbors are, and which
// routes each of them gave it and took back. It grants nothing. Whose router it is comes from
// the connection that it speaks on, and everything in it is what an outsider claims.
type RouterFeed struct {
	neighbors map[feedNeighborKey]PeerUp
	opens     int              // bytes that are kept of them
	ownRoutes map[[8]byte]bool // the tables in which the router told of its own networks under no neighbor's name
}

// A router can claim any number of neighbors, and the feed has to remember each, with what the two agreed on, for as long
// as the connection lasts. What is more than any real router has counts as unreadable, and so do its routes.
const (
	maxFeedNeighbors  = 4096
	maxFeedOpenBytes  = 4 << 20 // an ordinary OPEN has 100 to 300
	maxOwnTableTries  = 16      // neighbors whose way of writing a route is tried for one without a name
	maxRoutePathAhead = 255     // networks on the way. The longest paths of the internet have some 50
)

// feedNeighborKey is a neighbor in the router's own words. It may come back with another BGP
// identifier, and is the same one then.
type feedNeighborKey struct {
	kind          byte
	distinguisher [8]byte
	address       netip.Addr
}

// RouterNeighbor is a neighbor of a router. The router itself, as the source of the routes that
// it chose or began, has no address.
type RouterNeighbor struct {
	Address netip.Addr
	ASN     uint32
	// Table is the routing table that the neighbor belongs to, by its route distinguisher.
	// It is empty for the global one.
	Table string
}

// Itself says that this is the router's own choice of routes, not a neighbor.
func (n RouterNeighbor) Itself() bool { return !n.Address.IsValid() }

// RouterStatementKind is what a router says in one message.
type RouterStatementKind uint8

const (
	RouterNamed      RouterStatementKind = iota + 1 // what the router is called
	NeighborUp                                      // the session with a neighbor began
	NeighborDown                                    // it ended, and with it everything that the neighbor announced
	RoutesChanged                                   // a neighbor announced routes or took some back
	TableComplete                                   // the neighbor's whole table has been told
	RoutesUnreadable                                // a message about routes that nobody could read
	RouterLeft                                      // the router ends the feed
)

// RouterStatement is one thing that a router said.
type RouterStatement struct {
	Kind     RouterStatementKind
	Neighbor RouterNeighbor
	View     BMPRouteView
	Family   RouteFamily // of a complete table
	// At is when the router learned it, by its own clock. It is zero if the router does not say.
	At                   time.Time
	Announced, Withdrawn []RoutePrefix
	Path                 []ASPathSegment
	NextHop              netip.Addr
	// Name and Description are what the router calls itself.
	Name, Description string
	// Reason says why a session ended: see the Down constants.
	Reason string
}

// Why a session with a neighbor ended.
const (
	DownByRouter     = "router_closed"
	DownByNeighbor   = "neighbor_closed"
	DownHoldTime     = "hold_time_expired" // nothing was heard for too long
	DownShutdown     = "shutdown"          // somebody switched it off
	DownMaxPrefixes  = "too_many_routes"
	DownNotMonitored = "not_monitored" // the router no longer reports this neighbor
)

const maxRouterNameBytes = 255

// ErrRouterFeed says that the connection does not carry BMP, or lost its place in it.
var ErrRouterFeed = errors.New("bgp: this is no BMP feed of a router")

// One message is at most 1 MiB. These admit the whole of it with everything that reading it takes.
var (
	feedPeerBudget   = PeerMessageBudget{MemoryBytes: 128 * bmpMaxMessageBytes, WorkUnits: 4 * bmpMaxMessageBytes}
	feedUpdateBudget = UpdateFrameBudget{MemoryBytes: 1024 * bmpMaxMessageBytes, WorkUnits: 128 * bmpMaxMessageBytes}
)

// NewRouterFeed starts reading a router's connection. It has to see it from its first message.
func NewRouterFeed() *RouterFeed {
	return &RouterFeed{neighbors: map[feedNeighborKey]PeerUp{}, ownRoutes: map[[8]byte]bool{}}
}

// ReadBMPMessage reads one whole BMP message with its header, and nothing after it.
func ReadBMPMessage(r io.Reader) ([]byte, error) {
	header := make([]byte, bmpCommonHeaderLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[1:5])
	if header[0] != bmpVersion || length < bmpCommonHeaderLen || length > bmpMaxMessageBytes {
		return nil, ErrRouterFeed
	}
	message := make([]byte, length)
	copy(message, header)
	if _, err := io.ReadFull(r, message[bmpCommonHeaderLen:]); err != nil {
		return nil, fmt.Errorf("%w: a message is cut off", ErrRouterFeed)
	}
	return message, nil
}

// SplitBMP cuts whole messages off the front of a stream of BMP. The rest is the beginning of the next one. The
// messages share the memory of the stream.
func SplitBMP(stream []byte) (messages [][]byte, rest []byte, err error) {
	for len(stream) >= bmpCommonHeaderLen {
		length := binary.BigEndian.Uint32(stream[1:5])
		if stream[0] != bmpVersion || length < bmpCommonHeaderLen || length > bmpMaxMessageBytes {
			return messages, nil, ErrRouterFeed
		}
		if uint64(len(stream)) < uint64(length) {
			break
		}
		messages, stream = append(messages, stream[:length:length]), stream[length:]
	}
	return messages, stream, nil
}

// Introduces says whether a message has to be repeated to somebody who begins to listen in the middle: who the router
// is, and that a neighbor is up. About names the neighbor in the second case, and Ends says that a message ends what
// one about the same neighbor began.
func Introduces(message []byte) (introduces, ends bool, about string) {
	if len(message) < bmpCommonHeaderLen {
		return false, false, ""
	}
	switch message[5] {
	case bmpInitiation:
		return true, false, ""
	case bmpPeerUp, bmpPeerDown:
		if len(message) >= bmpCommonHeaderLen+26 { // its kind, its table and its address
			peer := message[bmpCommonHeaderLen : bmpCommonHeaderLen+26]
			return message[5] == bmpPeerUp, message[5] == bmpPeerDown, string(peer[:1]) + string(peer[2:])
		}
	}
	return false, false, ""
}

// Read takes one whole BMP message and returns what it says, in order. A message that this
// reader cannot make sense of does not end the feed: it is reported as unreadable. An error
// means that the connection is of no use any more.
func (f *RouterFeed) Read(ctx context.Context, message []byte) ([]RouterStatement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(message) < bmpCommonHeaderLen || message[0] != bmpVersion || uint64(binary.BigEndian.Uint32(message[1:5])) != uint64(len(message)) {
		return nil, ErrRouterFeed
	}
	switch message[5] {
	case bmpInitiation:
		return readRouterName(message[bmpCommonHeaderLen:]), nil
	case bmpTermination:
		return []RouterStatement{{Kind: RouterLeft}}, nil
	case bmpPeerUp:
		return f.neighborUp(ctx, message)
	case bmpPeerDown:
		return f.neighborDown(ctx, message)
	case bmpRouteMonitoring:
		return f.routes(ctx, message)
	default: // counters, and copies of messages: neither changes a route
		return nil, nil
	}
}

const bmpPeerDown = 2

// readRouterName keeps what can be shown of the name and the description. A router that gives
// neither is still a router.
func readRouterName(raw []byte) []RouterStatement {
	said := RouterStatement{Kind: RouterNamed}
	for len(raw) >= 4 {
		kind, length := binary.BigEndian.Uint16(raw[:2]), int(binary.BigEndian.Uint16(raw[2:4]))
		raw = raw[4:]
		if length > len(raw) {
			break
		}
		text := strings.TrimSpace(strings.Map(func(r rune) rune {
			if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, string(raw[:min(length, maxRouterNameBytes)])))
		switch {
		case kind == 2 && said.Name == "":
			said.Name = text
		case kind == 1 && said.Description == "":
			said.Description = text
		}
		raw = raw[length:]
	}
	return []RouterStatement{said}
}

func keyOf(header BMPRouteViewHeader) feedNeighborKey {
	return feedNeighborKey{kind: header.PeerType, distinguisher: header.Distinguisher, address: header.PeerAddress}
}

func neighborOf(header BMPRouteViewHeader) RouterNeighbor {
	return RouterNeighbor{Address: header.PeerAddress, ASN: header.PeerASN, Table: distinguisherText(header.Distinguisher)}
}

// distinguisherText writes a route distinguisher the way routers do (RFC 4364, section 4.2).
func distinguisherText(rd [8]byte) string {
	if rd == [8]byte{} {
		return ""
	}
	switch binary.BigEndian.Uint16(rd[:2]) {
	case 0:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(rd[2:4]), binary.BigEndian.Uint32(rd[4:]))
	case 1:
		return fmt.Sprintf("%s:%d", netip.AddrFrom4([4]byte(rd[2:6])), binary.BigEndian.Uint16(rd[6:]))
	case 2:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint32(rd[2:6]), binary.BigEndian.Uint16(rd[6:]))
	default:
		return hex.EncodeToString(rd[:])
	}
}

func (f *RouterFeed) neighborUp(ctx context.Context, message []byte) ([]RouterStatement, error) {
	up, _, err := DecodeRoutingPeerUp(ctx, message, feedPeerBudget)
	if err != nil {
		// FRR describes its own table with an OPEN that leaves out what it monitors.
		up, _, err = DecodeRoutingPeerUp(ctx, message, feedPeerBudget, frrOwnTable)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if header, err := messageHeader(message); err == nil {
			f.forget(keyOf(header)) // its routes cannot be read without this message
		}
		return []RouterStatement{{Kind: RoutesUnreadable}}, nil
	}
	up.Information = nil
	f.forget(keyOf(up.Header))
	if size := len(up.SentOpen) + len(up.ReceivedOpen); len(f.neighbors) >= maxFeedNeighbors || f.opens+size > maxFeedOpenBytes {
		return []RouterStatement{{Kind: RoutesUnreadable}}, nil
	}
	f.neighbors[keyOf(up.Header)] = up
	f.opens += len(up.SentOpen) + len(up.ReceivedOpen)
	return []RouterStatement{{Kind: NeighborUp, Neighbor: neighborOf(up.Header), At: up.Header.Timestamp}}, nil
}

func (f *RouterFeed) forget(neighbor feedNeighborKey) {
	if up, known := f.neighbors[neighbor]; known {
		f.opens -= len(up.SentOpen) + len(up.ReceivedOpen)
		delete(f.neighbors, neighbor)
	}
}

var frrOwnTable = RoutingSourceProfile{Format: RoutingSourceFRRLocRIBV1, Families: []RouteFamily{{AFI: 1, SAFI: 1}, {AFI: 2, SAFI: 1}}}

func messageHeader(message []byte) (BMPRouteViewHeader, error) {
	if len(message) < bmpCommonHeaderLen+bmpPeerHeaderLen {
		return BMPRouteViewHeader{}, ErrBMPRouteViewHeader
	}
	return ParseBMPRouteViewHeader(message[bmpCommonHeaderLen : bmpCommonHeaderLen+bmpPeerHeaderLen])
}

func (f *RouterFeed) neighborDown(ctx context.Context, message []byte) ([]RouterStatement, error) {
	header, err := messageHeader(message)
	if err != nil {
		return []RouterStatement{{Kind: RoutesUnreadable}}, nil
	}
	// Whatever else the message says, the session is over.
	f.forget(keyOf(header))
	said := RouterStatement{Kind: NeighborDown, Neighbor: neighborOf(header), At: header.Timestamp}
	if down, err := parseBMPPeerDown(ctx, message, feedPeerBudget); err == nil {
		said.Reason = downReason(down)
	}
	return []RouterStatement{said}, ctx.Err()
}

func downReason(down PeerDown) string {
	if len(down.Notification) > 20 {
		switch code, sub := down.Notification[19], down.Notification[20]; {
		case code == 4:
			return DownHoldTime
		case code == 6 && sub == 1:
			return DownMaxPrefixes
		case code == 6 && (sub == 2 || sub == 3):
			return DownShutdown
		}
	}
	switch down.Reason {
	case 1, 2:
		return DownByRouter
	case 3, 4:
		return DownByNeighbor
	default:
		return DownNotMonitored
	}
}

func (f *RouterFeed) routes(ctx context.Context, message []byte) ([]RouterStatement, error) {
	header, err := messageHeader(message)
	if err != nil {
		return []RouterStatement{{Kind: RoutesUnreadable}}, nil
	}
	unreadable := []RouterStatement{{Kind: RoutesUnreadable, Neighbor: neighborOf(header), View: header.View}}
	up, known := f.neighbors[keyOf(header)]
	if !known && header.PeerAddress.IsUnspecified() && header.PeerASN == 0 {
		return f.ownNetworks(ctx, message, header, unreadable)
	}
	if !known {
		return unreadable, nil
	}
	changes, err := decodeFeedRoutes(ctx, message, up)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if feedOtherFamily(ctx, message) {
			return nil, nil
		}
		return unreadable, nil
	}
	return routesSaid(changes, header, neighborOf(header), ownNumber(up)), nil
}

// ownNetworks reads what FRRouting 8 says of the networks that the router announces itself: it reports them with the
// routes of its neighbors, under a neighbor without an address that never came up.
func (f *RouterFeed) ownNetworks(ctx context.Context, message []byte, header BMPRouteViewHeader, unreadable []RouterStatement) ([]RouterStatement, error) {
	if !f.ownRoutes[header.Distinguisher] && len(f.ownRoutes) >= maxFeedNeighbors {
		return unreadable, nil
	}
	tried := 0
	for key, up := range f.neighbors {
		if key.distinguisher != header.Distinguisher || up.Header.View == BMPLocRIB {
			continue
		}
		if tried++; tried > maxOwnTableTries {
			break
		}
		own := ownNumber(up)
		up.Header = header // such a route has no path, so whose way of writing it down is used makes no difference
		changes, err := decodeFeedRoutes(ctx, message, up)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || own == 0 {
			continue
		}
		itself := RouterNeighbor{ASN: own, Table: distinguisherText(header.Distinguisher)}
		var out []RouterStatement
		if !f.ownRoutes[header.Distinguisher] {
			f.ownRoutes[header.Distinguisher] = true
			out = append(out, RouterStatement{Kind: NeighborUp, Neighbor: itself, At: header.Timestamp})
		}
		return append(out, routesSaid(changes, header, itself, own)...), nil
	}
	return unreadable, ctx.Err()
}

// ownNumber is the number by which the router calls itself in a session. It is 0 if nobody can tell.
func ownNumber(up PeerUp) uint32 {
	if up.Header.View == BMPLocRIB {
		return up.Header.PeerASN
	}
	own, err := physicalOpenASN(up.SentOpen)
	if err != nil {
		return 0
	}
	return own
}

// withoutOwn takes the router's own number off the front of a path. FRRouting up to 10.3 writes a route down as it would
// tell it to the next network, with its own number before the others. No route that a router heard begins like that, for
// it would be a loop. A path of nothing but the own number is a network of the router's own.
func withoutOwn(path []ASPathSegment, own uint32) []ASPathSegment {
	if own == 0 || len(path) == 0 || path[0].Kind != ASPathSequence || len(path[0].Values) == 0 || path[0].Values[0] != own ||
		!slices.ContainsFunc(path, func(s ASPathSegment) bool {
			return slices.ContainsFunc(s.Values, func(asn uint32) bool { return asn != own })
		}) {
		return path
	}
	out := slices.Clone(path)
	if out[0].Values = out[0].Values[1:]; len(out[0].Values) == 0 {
		out = out[1:]
	}
	return out
}

func routesSaid(changes RoutingChanges, header BMPRouteViewHeader, neighbor RouterNeighbor, own uint32) []RouterStatement {
	out := make([]RouterStatement, 0, len(changes.Groups))
	for _, group := range changes.Groups {
		said := RouterStatement{Kind: RoutesChanged, Neighbor: neighbor, View: header.View, At: header.Timestamp}
		if group.EndOfRIB {
			said.Kind, said.Family = TableComplete, group.Family
		} else {
			said.Announced, said.Withdrawn = group.Announced, group.Withdrawn
		}
		if len(group.Announced) > 0 {
			said.Path = withoutOwn(changes.Path.Path.Segments, own)
			if len(group.NextHops) > 0 {
				said.NextHop = group.NextHops[0]
			}
			if pathAhead(said.Path) > maxRoutePathAhead {
				// Nobody can use such a route, and the path is kept with each of its networks. It replaces the one before.
				said.Withdrawn, said.Announced, said.Path = append(slices.Clone(said.Withdrawn), said.Announced...), nil, nil
				out = append(out, RouterStatement{Kind: RoutesUnreadable, Neighbor: neighbor, View: header.View})
			}
		}
		out = append(out, said)
	}
	return out
}

func pathAhead(path []ASPathSegment) int {
	n := 0
	for _, segment := range path {
		n += len(segment.Values)
	}
	return n
}

// decodeFeedRoutes reads a message about routes by what the two sides agreed on. The router's
// own table was agreed on by nobody: where its OPEN does not fit, FRR's way of writing it does.
func decodeFeedRoutes(ctx context.Context, message []byte, up PeerUp) (RoutingChanges, error) {
	changes, err := DecodeRoutingChanges(ctx, message, up, feedUpdateBudget)
	if err == nil || up.Header.View != BMPLocRIB || up.SourceProfile.Format != "" {
		return changes, err
	}
	up.SourceProfile = frrOwnTable
	return DecodeRoutingChanges(ctx, message, up, feedUpdateBudget)
}

// feedOtherFamily says that a message is about nothing but addresses that are not looked at:
// VPN, labeled, Ethernet and flow rules, which a router may report along with the rest.
func feedOtherFamily(ctx context.Context, message []byte) bool {
	frame, err := parseBGPUpdateFrame(ctx, message[bmpCommonHeaderLen+bmpPeerHeaderLen:], feedUpdateBudget)
	if err != nil || len(frame.WithdrawnIPv4) > 0 || len(frame.ReachableIPv4) > 0 {
		return false
	}
	others := 0
	if frame.HasEndOfRIB && !feedFamily(frame.EndOfRIB) {
		return true
	}
	for _, attribute := range frame.Attributes {
		if attribute.Type != bgpPathAttrMPReachNLRI && attribute.Type != bgpPathAttrMPUnreachNLRI {
			continue
		}
		if len(attribute.Value) < 3 || feedFamily(RouteFamily{AFI: binary.BigEndian.Uint16(attribute.Value[:2]), SAFI: attribute.Value[2]}) {
			return false
		}
		others++
	}
	return others > 0
}

func feedFamily(family RouteFamily) bool {
	return family.SAFI == 1 && (family.AFI == 1 || family.AFI == 2)
}
