// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func feedLine(said RouterStatement) string {
	who := said.Neighbor.Address.String()
	if said.Neighbor.Itself() {
		who = "itself"
	}
	who = fmt.Sprintf("%s AS%d", who, said.Neighbor.ASN)
	switch said.Kind {
	case RouterNamed:
		return fmt.Sprintf("named %q %q", said.Name, said.Description)
	case NeighborUp:
		return "up " + who
	case NeighborDown:
		return "down " + who + " " + said.Reason
	case TableComplete:
		return fmt.Sprintf("complete %s %s ipv%d", who, said.View, 2*said.Family.AFI+2)
	case RoutesUnreadable:
		return "unreadable " + who
	case RouterLeft:
		return "left"
	}
	var out []string
	for _, route := range said.Announced {
		var path []string
		for _, segment := range said.Path {
			for _, asn := range segment.Values {
				path = append(path, fmt.Sprint(asn))
			}
		}
		out = append(out, fmt.Sprintf("%s [%s] by %s", route.Prefix, strings.Join(path, " "), said.NextHop))
	}
	for _, route := range said.Withdrawn {
		out = append(out, route.Prefix.String()+" gone")
	}
	return who + " " + string(said.View) + ": " + strings.Join(out, ", ")
}

// readFeed returns everything that a recording says, and fails on what cannot be read.
func readFeed(t *testing.T, recording []byte) []RouterStatement {
	t.Helper()
	feed, stream := NewRouterFeed(), bytes.NewReader(recording)
	var out []RouterStatement
	for {
		message, err := ReadBMPMessage(stream)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		said, err := feed.Read(t.Context(), message)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, said...)
	}
}

// The recording is what an FRR 10.7.1 router with one provider said over BMP, for IPv4 and
// IPv6: its table, a stranger that announces a part of its own network, another way to a
// network, both taken back, and a neighbor that was switched off and on.
func TestARealRoutersFeed(t *testing.T) {
	recording, err := os.ReadFile("testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, said := range readFeed(t, recording) {
		got = append(got, feedLine(said))
	}
	want := strings.Split(strings.TrimSpace(realFeed), "\n")
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || got[i] != strings.TrimSpace(want[i]) {
			t.Fatalf("statement %d is\n  %s\nwant\n  %s", i, at(got, i), at(want, i))
		}
	}
}

// Most Linux routers run an older FRRouting. It puts the router's own number in front of each path, and 8.4 tells of the
// router's own networks under a neighbor that does not exist. Two providers lead to 198.18.10.0/24; then a stranger
// announces a part of the router's network, the first provider takes a detour, the stranger goes, and the session with
// the first provider is switched off and on.
func TestOlderRoutersSayTheSame(t *testing.T) {
	for version, want := range map[string]string{"8.4.4": feedOfFRR8, "10.3": feedOfFRR10} {
		recording, err := os.ReadFile("testdata/feed/frr-" + version + ".bmp")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, said := range readFeed(t, recording) {
			if line := feedLine(said); said.Kind != TableComplete {
				got = append(got, line)
			}
		}
		wanted := strings.Split(strings.TrimSpace(want), "\n")
		for i := range max(len(got), len(wanted)) {
			if at(got, i) != strings.TrimSpace(at(wanted, i)) {
				t.Errorf("FRRouting %s: statement %d is\n  %s\nwant\n  %s", version, i, at(got, i), at(wanted, i))
			}
		}
	}
}

const feedOfFRR8 = `
	named "01d8a29a65b1" "FRRouting 8.4.4"
	up 10.0.1.2 AS64501
	up 10.0.2.2 AS64502
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64900 64810] by 10.0.1.2
	10.0.2.2 AS64502 adj_rib_in_post_policy: 198.18.10.0/24 [64502 64900 64810] by 10.0.2.2
	up itself AS64510
	itself AS64510 adj_rib_in_post_policy: 198.51.100.0/24 [] by 0.0.0.0
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 [64501 64900 64666] by 10.0.1.2
	10.0.2.2 AS64502 adj_rib_in_post_policy: 198.51.100.0/25 gone
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64777 64900 64810] by 10.0.1.2
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 gone
	down 10.0.1.2 AS64501 shutdown
	down 10.0.1.2 AS64501 shutdown
	up 10.0.1.2 AS64501
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64777 64900 64810] by 10.0.1.2
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/24 gone
`

const feedOfFRR10 = `
	named "881fe7bcbba7" "FRRouting 10.3"
	up itself AS64510
	up 10.0.1.2 AS64501
	up 10.0.2.2 AS64502
	itself AS64510 loc_rib: 198.18.10.0/24 [64501 64900 64810] by 10.0.1.2
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64900 64810] by 10.0.1.2
	10.0.2.2 AS64502 adj_rib_in_post_policy: 198.18.10.0/24 [64502 64900 64810] by 10.0.2.2
	itself AS64510 loc_rib: 198.51.100.0/24 [] by 0.0.0.0
	itself AS64510 loc_rib: 198.51.100.0/24 [] by 0.0.0.0
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 [64501 64900 64666] by 10.0.1.2
	itself AS64510 loc_rib: 198.51.100.0/25 [64501 64900 64666] by 10.0.1.2
	10.0.2.2 AS64502 adj_rib_in_post_policy: 198.51.100.0/25 gone
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64777 64900 64810] by 10.0.1.2
	itself AS64510 loc_rib: 198.18.10.0/24 [64502 64900 64810] by 10.0.2.2
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 gone
	itself AS64510 loc_rib: 198.51.100.0/25 gone
	down 10.0.1.2 AS64501 shutdown
	up 10.0.1.2 AS64501
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64777 64900 64810] by 10.0.1.2
	10.0.1.2 AS64501 adj_rib_in_post_policy: 198.51.100.0/24 gone
`

func TestTheOwnNumberIsNoPartOfTheWay(t *testing.T) {
	sequence := func(asns ...uint32) []ASPathSegment { return []ASPathSegment{{Kind: ASPathSequence, Values: asns}} }
	for _, c := range []struct {
		path, want []ASPathSegment
		own        uint32
	}{
		{sequence(64510, 64501, 64666), sequence(64501, 64666), 64510},
		{sequence(64501, 64510), sequence(64501, 64510), 64510},
		{sequence(64510, 64510), sequence(64510, 64510), 64510}, // the router's own network, which looks longer on purpose
		{sequence(64510, 64510, 64501), sequence(64510, 64501), 64510},
		{sequence(64510, 64501), sequence(64510, 64501), 0},
		{nil, nil, 64510},
		{append(sequence(64510), ASPathSegment{Kind: ASPathSet, Values: []uint32{64501, 64502}}), []ASPathSegment{{Kind: ASPathSet, Values: []uint32{64501, 64502}}}, 64510},
	} {
		before := fmt.Sprint(c.path)
		if got := withoutOwn(c.path, c.own); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%v for AS%d is %v, want %v", c.path, c.own, got, c.want)
		}
		if fmt.Sprint(c.path) != before {
			t.Errorf("the message itself was changed: %v", c.path)
		}
	}
}

func at(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return "(nothing)"
}

// realFeed is what the recording says. FRR keeps no copy of what a neighbor sent before its
// rules changed it, unless it is told to. Asked for one, it reports each of those routes as gone.
const realFeed = `
	named "00122cedb9c4" "FRRouting 10.7.1_git"
	up itself AS64510
	up 10.232.7.10 AS64501
	up fd00:232:7::10 AS64501
	itself AS64510 loc_rib: 198.18.10.0/24 [64501 64810] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64810] by 10.232.7.10
	itself AS64510 loc_rib: 198.51.100.0/24 [] by 0.0.0.0
	itself AS64510 loc_rib: 198.51.100.0/24 [] by 0.0.0.0
	itself AS64510 loc_rib: 203.0.113.0/24 [64501] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_post_policy: 203.0.113.0/24 [64501] by 10.232.7.10
	complete 10.232.7.10 AS64501 adj_rib_in_pre_policy ipv4
	complete 10.232.7.10 AS64501 adj_rib_in_post_policy ipv4
	complete itself AS64510 loc_rib ipv4
	itself AS64510 loc_rib: 2001:db8:10::/48 [64501 64810] by fd00:232:7::10
	fd00:232:7::10 AS64501 adj_rib_in_post_policy: 2001:db8:10::/48 [64501 64810] by fd00:232:7::10
	itself AS64510 loc_rib: 2001:db8:20::/48 [64501] by fd00:232:7::10
	fd00:232:7::10 AS64501 adj_rib_in_post_policy: 2001:db8:20::/48 [64501] by fd00:232:7::10
	itself AS64510 loc_rib: 2001:db8:51::/48 [] by ::
	itself AS64510 loc_rib: 2001:db8:51::/48 [] by ::
	complete fd00:232:7::10 AS64501 adj_rib_in_post_policy ipv6
	complete itself AS64510 loc_rib ipv6
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 [64501 64900 64666] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.51.100.0/25 gone
	itself AS64510 loc_rib: 198.51.100.0/25 [64501 64900 64666] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64810] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.18.10.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.51.100.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.51.100.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 [64501 64900 64666] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.51.100.0/25 gone
	10.232.7.10 AS64501 adj_rib_in_post_policy: 203.0.113.0/24 [64501] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 203.0.113.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64502 64900 64810] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.18.10.0/24 gone
	itself AS64510 loc_rib: 198.18.10.0/24 [64501 64502 64900 64810] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.51.100.0/25 gone
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.51.100.0/25 gone
	itself AS64510 loc_rib: 198.51.100.0/25 gone
	fd00:232:7::10 AS64501 adj_rib_in_post_policy: 2001:db8:20::/48 gone
	itself AS64510 loc_rib: 2001:db8:20::/48 gone
	down 10.232.7.10 AS64501 shutdown
	up 10.232.7.10 AS64501
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.18.10.0/24 [64501 64502 64900 64810] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.18.10.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_post_policy: 203.0.113.0/24 [64501] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 203.0.113.0/24 gone
	itself AS64510 loc_rib: 198.18.10.0/24 [64501 64502 64900 64810] by 10.232.7.10
	itself AS64510 loc_rib: 203.0.113.0/24 [64501] by 10.232.7.10
	10.232.7.10 AS64501 adj_rib_in_post_policy: 198.51.100.0/24 gone
	10.232.7.10 AS64501 adj_rib_in_pre_policy: 198.51.100.0/24 gone
`

func bmpMessage(kind byte, body ...[]byte) []byte {
	joined := bytes.Join(body, nil)
	out := []byte{bmpVersion, 0, 0, 0, 0, kind}
	binary.BigEndian.PutUint32(out[1:5], uint32(bmpCommonHeaderLen+len(joined)))
	return append(out, joined...)
}

func bmpUpdate(attributes, nlri []byte) []byte {
	out := append(bytes.Repeat([]byte{0xff}, 16), 0, 0, bgpMessageTypeUpdate, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(out[21:23], uint16(len(attributes)))
	out = append(append(out, attributes...), nlri...)
	binary.BigEndian.PutUint16(out[16:18], uint16(len(out)))
	return out
}

// One message that nobody can read says so, and the feed goes on. What a router reports about
// other kinds of addresses is no trouble at all.
func TestAFeedSurvivesWhatItCannotRead(t *testing.T) {
	recording, err := os.ReadFile("testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	stream, feed := bytes.NewReader(recording), NewRouterFeed()
	var header []byte // of the neighbor with an IPv4 address
	for range 5 {
		message, err := ReadBMPMessage(stream)
		if err != nil {
			t.Fatal(err)
		}
		said, err := feed.Read(t.Context(), message)
		if err != nil {
			t.Fatal(err)
		}
		if len(said) == 1 && said[0].Kind == NeighborUp && said[0].Neighbor.Address.Is4() {
			header = message[bmpCommonHeaderLen : bmpCommonHeaderLen+bmpPeerHeaderLen]
		}
	}
	stranger := bytes.Clone(header)
	stranger[25]++ // the last byte of its address
	evpn := bmpUpdate([]byte{0x80, 15, 4, 0, 25, 70, 0}, nil)
	origin := []byte{0x40, 1, 1, 0}
	path := []byte{0x40, 2, 6, 2, 1, 0, 0, 0xfb, 0xf5}
	hop := []byte{0x40, 3, 4, 10, 232, 7, 10}
	for name, c := range map[string]struct {
		message []byte
		want    string
	}{
		"counters":                  {bmpMessage(bmpStatisticsReport, header, []byte{0, 0, 0, 0}), ""},
		"a kind nobody has defined": {bmpMessage(99, []byte{1, 2, 3}), ""},
		"Ethernet addresses":        {bmpMessage(bmpRouteMonitoring, header, evpn), ""},
		"a neighbor that never came up": {bmpMessage(bmpRouteMonitoring, stranger, bmpUpdate(append(append(origin, path...), hop...), []byte{24, 192, 0, 2})),
			"unreadable 10.232.7.11 AS64501"},
		"a route without a path": {bmpMessage(bmpRouteMonitoring, header, bmpUpdate(origin, []byte{24, 192, 0, 2})), "unreadable 10.232.7.10 AS64501"},
		"an address of 33 bits":  {bmpMessage(bmpRouteMonitoring, header, bmpUpdate(append(append(origin, path...), hop...), []byte{33, 192, 0, 2, 0, 0})), "unreadable 10.232.7.10 AS64501"},
		"a header cut off":       {bmpMessage(bmpRouteMonitoring, header[:20]), "unreadable itself AS0"},
		"a goodbye":              {bmpMessage(bmpTermination, []byte{0, 1, 0, 2, 0, 0}), "left"},
		"a route that is fine": {bmpMessage(bmpRouteMonitoring, header, bmpUpdate(append(append(origin, path...), hop...), []byte{24, 192, 0, 2})),
			"10.232.7.10 AS64501 adj_rib_in_pre_policy: 192.0.2.0/24 [64501] by 10.232.7.10"},
	} {
		t.Run(name, func(t *testing.T) {
			said, err := feed.Read(t.Context(), c.message)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range said {
				got = append(got, feedLine(s))
			}
			if joined := strings.Join(got, " | "); joined != c.want {
				t.Fatalf("got %q, want %q", joined, c.want)
			}
		})
	}
}

// A router can claim whatever it likes. What no real one has is not kept, and the feed goes on.
func TestAFeedKeepsNoMoreThanARealRouterHas(t *testing.T) {
	recording, err := os.ReadFile("testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	stream, feed := bytes.NewReader(recording), NewRouterFeed()
	read := func(message []byte) []string {
		t.Helper()
		said, err := feed.Read(t.Context(), message)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, s := range said {
			lines = append(lines, feedLine(s))
		}
		return lines
	}
	var up []byte // that a neighbor with an IPv4 address is there
	for up == nil {
		message, err := ReadBMPMessage(stream)
		if err != nil {
			t.Fatal(err)
		}
		if said, err := feed.Read(t.Context(), message); err != nil {
			t.Fatal(err)
		} else if len(said) == 1 && said[0].Kind == NeighborUp && said[0].Neighbor.Address.Is4() {
			up = message
		}
	}
	header := up[bmpCommonHeaderLen : bmpCommonHeaderLen+bmpPeerHeaderLen]
	origin, hop, route := []byte{0x40, 1, 1, 0}, []byte{0x40, 3, 4, 10, 232, 7, 10}, []byte{24, 192, 0, 2}
	way := func(networks int) []byte {
		var segments []byte
		for left := networks; left > 0; left -= 255 {
			n := min(left, 255)
			segments = append(segments, 2, byte(n))
			for range n {
				segments = append(segments, 0, 0, 0xfb, 0xf6)
			}
		}
		path := binary.BigEndian.AppendUint16([]byte{0x50, 2}, uint16(len(segments)))
		return bmpMessage(bmpRouteMonitoring, header, bmpUpdate(slices.Concat(origin, append(path, segments...), hop), route))
	}
	if got := read(way(maxRoutePathAhead)); len(got) != 1 || !strings.HasPrefix(got[0], "10.232.7.10 AS64501 adj_rib_in_pre_policy: 192.0.2.0/24 [64502 ") {
		t.Errorf("a long way that is possible: %.200v", got)
	}
	if got := strings.Join(read(way(maxRoutePathAhead+1)), " | "); got != "unreadable 10.232.7.10 AS64501 | 10.232.7.10 AS64501 adj_rib_in_pre_policy: 192.0.2.0/24 gone" {
		t.Errorf("a way that nobody has: %.200q", got)
	}

	// Ever more neighbors, each under an address of its own.
	claim := bytes.Clone(up)
	for i := range maxFeedNeighbors + 50 {
		binary.BigEndian.PutUint16(claim[bmpCommonHeaderLen+22:], uint16(i))
		if got := read(claim); len(got) != 1 {
			t.Fatalf("neighbor %d: %v", i, got)
		}
	}
	if len(feed.neighbors) != maxFeedNeighbors {
		t.Errorf("%d neighbors are kept, want %d", len(feed.neighbors), maxFeedNeighbors)
	}
	if got := read(claim); !strings.HasPrefix(got[0], "unreadable") {
		t.Errorf("one more neighbor: %v", got)
	}
	want := 0
	for _, n := range feed.neighbors {
		want += len(n.SentOpen) + len(n.ReceivedOpen)
	}
	if feed.opens != want || want > maxFeedOpenBytes {
		t.Errorf("the feed counts %d bytes of its neighbors, and has %d", feed.opens, want)
	}
	// When one goes, another one can come.
	for key := range feed.neighbors {
		feed.forget(key)
		break
	}
	if got := read(claim); strings.HasPrefix(got[0], "unreadable") {
		t.Errorf("a neighbor in the place of one that went: %v", got)
	}
}

func TestWhatIsNoFeed(t *testing.T) {
	whole := bmpMessage(bmpTermination, []byte{0, 1, 0, 2, 0, 0})
	for name, bad := range map[string][]byte{
		"a web request":     []byte("GET / HTTP/1.1\r\n\r\n"),
		"TLS":               {0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00},
		"far too long":      {bmpVersion, 0xff, 0xff, 0xff, 0xff, 0},
		"shorter than is":   {bmpVersion, 0, 0, 0, 5, 0},
		"a message cut off": whole[:len(whole)-1],
	} {
		if _, err := ReadBMPMessage(bytes.NewReader(bad)); !errors.Is(err, ErrRouterFeed) {
			t.Errorf("%s was read as a feed: %v", name, err)
		}
		if _, err := NewRouterFeed().Read(t.Context(), bad); !errors.Is(err, ErrRouterFeed) {
			t.Errorf("%s was taken as a message: %v", name, err)
		}
	}
}

func TestARoutersNameIsMadeSafe(t *testing.T) {
	tlv := func(kind byte, text string) []byte {
		return append([]byte{0, kind, byte(len(text) >> 8), byte(len(text))}, text...)
	}
	for _, c := range []struct {
		body [][]byte
		want string
	}{
		{[][]byte{tlv(1, "Cisco IOS XR"), tlv(2, "edge-1")}, `named "edge-1" "Cisco IOS XR"`},
		{[][]byte{tlv(2, "edge\x1b[31m-1\r\n"), tlv(2, "second")}, `named "edge[31m-1" ""`},
		{[][]byte{tlv(2, strings.Repeat("x", 300))}, fmt.Sprintf("named %q %q", strings.Repeat("x", 255), "")},
		{[][]byte{{0, 2, 0, 200, 'a'}}, `named "" ""`},
		{nil, `named "" ""`},
	} {
		said, err := NewRouterFeed().Read(t.Context(), bmpMessage(bmpInitiation, c.body...))
		if err != nil || len(said) != 1 || feedLine(said[0]) != c.want {
			t.Errorf("got %v %v, want %s", said, err, c.want)
		}
	}
}

func TestRouteDistinguishersReadAsOnARouter(t *testing.T) {
	for rd, want := range map[[8]byte]string{
		{}:                             "",
		{0, 0, 0xfd, 0xe8, 0, 0, 0, 7}: "65000:7",
		{0, 1, 192, 0, 2, 1, 0, 9}:     "192.0.2.1:9",
		{0, 2, 0, 1, 0, 0, 0, 5}:       "65536:5",
		{0, 9, 1, 2, 3, 4, 5, 6}:       "0009010203040506",
	} {
		if got := distinguisherText(rd); got != want {
			t.Errorf("%v is %q, want %q", rd, got, want)
		}
	}
}

func TestWhyASessionEnded(t *testing.T) {
	notification := func(code, sub byte) []byte { return append(make([]byte, 19), code, sub) }
	for _, c := range []struct {
		down PeerDown
		want string
	}{
		{PeerDown{Reason: 1, Notification: notification(4, 0)}, DownHoldTime},
		{PeerDown{Reason: 3, Notification: notification(6, 1)}, DownMaxPrefixes},
		{PeerDown{Reason: 3, Notification: notification(6, 2)}, DownShutdown},
		{PeerDown{Reason: 1, Notification: notification(3, 1)}, DownByRouter},
		{PeerDown{Reason: 2}, DownByRouter},
		{PeerDown{Reason: 4}, DownByNeighbor},
		{PeerDown{Reason: 5}, DownNotMonitored},
	} {
		if got := downReason(c.down); got != c.want {
			t.Errorf("reason %d is %q, want %q", c.down.Reason, got, c.want)
		}
	}
}

func FuzzRouterFeed(f *testing.F) {
	recording, err := os.ReadFile("testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(recording)
	f.Add(recording[:1000])
	f.Fuzz(func(t *testing.T, stream []byte) {
		feed, rest := NewRouterFeed(), bytes.NewReader(stream)
		for {
			message, err := ReadBMPMessage(rest)
			if err != nil {
				return
			}
			said, err := feed.Read(t.Context(), message)
			if err != nil {
				t.Fatalf("a whole message ended the feed: %v", err)
			}
			for _, s := range said {
				if s.Kind == RoutesChanged && len(s.Announced)+len(s.Withdrawn) == 0 {
					t.Fatal("a change without a route")
				}
			}
		}
	})
}
