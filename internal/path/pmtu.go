// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// The path-MTU probe starts at Ethernet's 1500 bytes and steps down to each
// next-hop MTU a router reports, at most maxMTUSteps times. A next-hop MTU
// below IPv4's 68-byte minimum, or not below the size just refused, is not
// believed.
const (
	maxProbeMTU = 1500
	minIPv4MTU  = 68
	maxMTUSteps = 6
	// mtuAttempts is how often one size is sent before its silence counts:
	// a router may rate-limit its ICMP errors and let one probe pass unanswered.
	mtuAttempts = 2
	// ipv4ICMPHeaders is an echo request's IPv4 plus ICMP header bytes.
	ipv4ICMPHeaders = 20 + 8
)

// echoOfSize is an ICMP echo request whose IPv4 datagram is size bytes long.
func echoOfSize(id, seq uint16, size int) ([]byte, error) {
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{
		ID: int(id), Seq: int(seq), Data: make([]byte, size-ipv4ICMPHeaders),
	}}
	return msg.Marshal(nil)
}

// mtuAnswer reads what answered one probe: the target's echo reply, or a
// router's "fragmentation needed" that quotes it. Anything else is ignored
// until the deadline.
func mtuAnswer(conn net.PacketConn, buf []byte, id, seq uint16, target net.IP, deadline time.Time) (icmpResponse, string, bool) {
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return icmpResponse{}, "", false
		}
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return icmpResponse{}, "", false
		}
		reply, ok := parseICMPv4(buf[:n])
		if !ok {
			continue
		}
		ip := ipOf(from)
		switch reply.kind {
		case respEchoReply:
			if reply.echoID == id && reply.echoSeq == seq && net.ParseIP(ip).Equal(target) {
				return reply, ip, true
			}
		case respDstUnreach:
			if reply.matchedQuote && reply.origID == id && reply.origSeq == seq && reply.origDst.Equal(target) {
				return reply, ip, true
			}
		}
	}
}

// askSize sends Don't-Fragment echo requests of one size, up to mtuAttempts
// of them, and returns the first answer. A send error (the host's own link
// refusing the size, say) is returned as is: it says nothing about the path.
func askSize(conn net.PacketConn, buf []byte, id uint16, seq *uint16, size int, target net.IP, wait time.Duration) (icmpResponse, string, bool, error) {
	for try := 0; try < mtuAttempts; try++ {
		*seq++
		msg, err := echoOfSize(id, *seq, size)
		if err != nil {
			return icmpResponse{}, "", false, err
		}
		if _, err := conn.WriteTo(msg, &net.IPAddr{IP: target}); err != nil {
			return icmpResponse{}, "", false, err
		}
		if reply, from, ok := mtuAnswer(conn, buf, id, *seq, target, time.Now().Add(wait)); ok {
			return reply, from, true, nil
		}
	}
	return icmpResponse{}, "", false, nil
}

// linkMTU is the MTU of this host's own link toward the target: that of the
// interface holding the source address the kernel picks for it. Connecting a
// UDP socket picks the route without sending a packet. 0 when unknown.
func linkMTU(target net.IP) int {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: target, Port: 9})
	if err != nil {
		return 0
	}
	local, ok := c.LocalAddr().(*net.UDPAddr)
	_ = c.Close()
	if !ok {
		return 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifc := range ifaces {
		if hasAddr(ifc, local.IP) {
			return ifc.MTU
		}
	}
	return 0
}

func hasAddr(ifc net.Interface, ip net.IP) bool {
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// startMTU is the first probe size: 1500 bytes, or the vantage's own link MTU
// when that is smaller (recorded, since the path can carry no more).
func startMTU(out *MTUResult, link int) int {
	if link >= minIPv4MTU && link < maxProbeMTU {
		out.LinkMTU = link
		return link
	}
	return maxProbeMTU
}

// stepMTU applies one answer to the probe's state: it returns the next size
// to try, or 0 when the probe is done.
func stepMTU(out *MTUResult, size int, reply icmpResponse, from string) int {
	switch {
	case reply.kind == respEchoReply:
		out.Bytes, out.Reached = size, true
		return 0
	case reply.kind == respDstUnreach && reply.fragNeeded:
		// A router older than RFC 1191 names no MTU (0): it is recorded, and
		// the probe stops there, since it cannot guess the next size.
		next := int(reply.nextHopMTU)
		out.Drops = append(out.Drops, MTUDrop{IP: from, MTU: next})
		if next < minIPv4MTU || next >= size {
			return 0
		}
		return next
	default:
		return 0
	}
}

// icmpHeaderMTU is the next-hop MTU field of a raw ICMP message (RFC 1191).
func icmpHeaderMTU(b []byte) uint16 {
	if len(b) < 8 {
		return 0
	}
	return binary.BigEndian.Uint16(b[6:8])
}
