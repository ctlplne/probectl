// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// quotedEcho is an IPv4 header plus the first eight bytes of an echo request,
// as a router quotes it: TOS, source and destination as the router saw them.
func quotedEcho(tos uint8, src, dst string, id, seq uint16) []byte {
	b := make([]byte, 28)
	b[0] = 0x45 // IPv4, 20-byte header
	b[1] = tos
	b[8] = 1 // TTL left when it expired
	b[9] = ianaProtoICMP
	copy(b[12:16], net.ParseIP(src).To4())
	copy(b[16:20], net.ParseIP(dst).To4())
	b[20] = 8 // echo request
	binary.BigEndian.PutUint16(b[22:24], 0xa001)
	binary.BigEndian.PutUint16(b[24:26], id)
	binary.BigEndian.PutUint16(b[26:28], seq)
	return b
}

// icmpError wraps a quote in an ICMP error message of the given type and code,
// with the 32-bit field after the checksum set to rest.
func icmpError(typ, code uint8, rest uint32, quote []byte) []byte {
	b := make([]byte, 8, 8+len(quote))
	b[0], b[1] = typ, code
	binary.BigEndian.PutUint32(b[4:8], rest)
	return append(b, quote...)
}

func TestTimeExceededQuotesTheProbesTOSAndSource(t *testing.T) {
	// A router that received the probe marked EF (TOS 0xb8) from 203.0.113.7.
	msg := icmpError(11, 0, 0, quotedEcho(0xb8, "203.0.113.7", "198.51.100.9", 7, 3))
	r, ok := parseICMPv4(msg)
	if !ok || r.kind != respTimeExceeded || !r.matchedQuote {
		t.Fatalf("parse = %+v, %v", r, ok)
	}
	if r.quotedTOS != 0xb8 || !r.quotedSrc.Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("quoted TOS %#x, source %v", r.quotedTOS, r.quotedSrc)
	}
	if r.nextHopMTU != 0 {
		t.Fatalf("a Time Exceeded carries no next-hop MTU, got %d", r.nextHopMTU)
	}
}

func TestFragmentationNeededCarriesTheNextHopMTU(t *testing.T) {
	msg := icmpError(3, 4, 1400, quotedEcho(0, "10.0.0.2", "198.51.100.9", 7, 4))
	r, ok := parseICMPv4(msg)
	if !ok || r.kind != respDstUnreach || r.nextHopMTU != 1400 {
		t.Fatalf("parse = %+v, %v", r, ok)
	}
	// Another unreachable code says nothing about MTU.
	r, _ = parseICMPv4(icmpError(3, 1, 1400, quotedEcho(0, "10.0.0.2", "198.51.100.9", 7, 4)))
	if r.nextHopMTU != 0 {
		t.Fatalf("host unreachable read as MTU %d", r.nextHopMTU)
	}
}

func TestAQuoteThatDoesNotParseClaimsNothing(t *testing.T) {
	r, ok := parseICMPv4(icmpError(11, 0, 0, []byte{0x45, 0xb8}))
	if !ok || r.matchedQuote || r.quotedSrc != nil || r.quotedTOS != 0 {
		t.Fatalf("short quote read as %+v", r)
	}
}

func timeExceeded(tos uint8, src string) icmpResponse {
	r, _ := parseICMPv4(icmpError(11, 0, 0, quotedEcho(tos, src, "198.51.100.9", 7, 3)))
	return r
}

func TestOneFlowKeepsAQuoteOnlyWhileItsRepliesAgree(t *testing.T) {
	var o hopObservation
	o.record("192.0.2.1", time.Millisecond, timeExceeded(0xb8, "10.0.0.2"))
	o.record("192.0.2.1", time.Millisecond, timeExceeded(0xb8, "10.0.0.2"))
	if !o.tosOK || o.quotedTOS != 0xb8 || o.quotedSrc != "10.0.0.2" {
		t.Fatalf("agreeing replies: %+v", o)
	}
	o.record("192.0.2.1", time.Millisecond, timeExceeded(0x00, "10.0.0.2"))
	if o.tosOK {
		t.Fatalf("a reply quoting another TOS must clear it: %+v", o)
	}
	if o.quotedSrc != "10.0.0.2" {
		t.Fatalf("the source still agreed: %+v", o)
	}
}

func TestMergeKeepsAQuoteEveryFlowAgreesOn(t *testing.T) {
	ob := func(tos uint8, ok bool, src string) hopObservation {
		return hopObservation{ttl: 1, ip: "192.0.2.1", sent: 3, received: 3, quotedTOS: tos, tosOK: ok, quotedSrc: src}
	}
	agreed := hopAgg{}
	agreed.add(ob(0xb8, true, "203.0.113.7"), 0)
	agreed.add(ob(0xb8, true, "203.0.113.7"), 0)
	n := agreed.node("192.0.2.1")
	if n.QuotedTOS == nil || *n.QuotedTOS != 0xb8 || n.QuotedSource != "203.0.113.7" {
		t.Fatalf("agreed quote lost: %+v", n)
	}
	split := hopAgg{}
	split.add(ob(0xb8, true, "203.0.113.7"), 0)
	split.add(ob(0x00, true, "203.0.113.8"), 0)
	n = split.node("192.0.2.1")
	if n.QuotedTOS != nil || n.QuotedSource != "" {
		t.Fatalf("disagreeing flows must claim nothing: %+v", n)
	}
	// A flow whose replies quoted nothing (zero value) never reads as TOS 0.
	none := hopAgg{}
	none.add(ob(0, false, ""), 0)
	if n := none.node("192.0.2.1"); n.QuotedTOS != nil {
		t.Fatalf("an unquoted reply read as TOS %d", *n.QuotedTOS)
	}
}

func TestMergeRecordsTheDSCPProbesLeftWithOnFullTraces(t *testing.T) {
	full := flowTrace{fidelity: icmpFidelity(true)}
	p := mergeTraces(Config{Target: "198.51.100.9", Mode: "icmp", MaxHops: 30, DSCP: 46}, "198.51.100.9", []flowTrace{full})
	if p.ProbeDSCP == nil || *p.ProbeDSCP != 46 {
		t.Fatalf("probe DSCP = %v", p.ProbeDSCP)
	}
	partial := flowTrace{fidelity: icmpFidelity(false)}
	if p := mergeTraces(Config{Target: "198.51.100.9", Mode: "icmp", MaxHops: 30, DSCP: 46}, "198.51.100.9", []flowTrace{partial}); p.ProbeDSCP != nil {
		t.Fatalf("a trace that cannot see quotes claims a probe DSCP: %v", *p.ProbeDSCP)
	}
}

func TestMTUStepsDownToEachReportedNextHopMTU(t *testing.T) {
	out := &MTUResult{}
	frag := icmpResponse{kind: respDstUnreach, fragNeeded: true, nextHopMTU: 1400}
	if next := stepMTU(out, 1500, frag, "192.0.2.33"); next != 1400 {
		t.Fatalf("next size = %d", next)
	}
	if next := stepMTU(out, 1400, icmpResponse{kind: respEchoReply}, "198.51.100.9"); next != 0 {
		t.Fatalf("the target's answer ends the probe, next = %d", next)
	}
	if out.Bytes != 1400 || !out.Reached || len(out.Drops) != 1 || out.Drops[0] != (MTUDrop{IP: "192.0.2.33", MTU: 1400}) {
		t.Fatalf("result = %+v", out)
	}
	// A next-hop MTU that is not smaller than the refused size, below IPv4's
	// minimum, or not named at all is recorded but not followed.
	for _, bogus := range []uint16{1500, 1600, 40, 0} {
		out := &MTUResult{}
		if next := stepMTU(out, 1500, icmpResponse{kind: respDstUnreach, fragNeeded: true, nextHopMTU: bogus}, "192.0.2.1"); next != 0 {
			t.Fatalf("followed bogus MTU %d to %d", bogus, next)
		}
		if len(out.Drops) != 1 || out.Drops[0].MTU != int(bogus) {
			t.Fatalf("MTU %d not recorded: %+v", bogus, out)
		}
	}
	// Any other unreachable (a filter's "administratively prohibited", say)
	// ends the probe without naming a router as an MTU limit.
	out = &MTUResult{}
	if next := stepMTU(out, 1500, icmpResponse{kind: respDstUnreach}, "192.0.2.1"); next != 0 || len(out.Drops) != 0 {
		t.Fatalf("a non-MTU unreachable stepped to %d with %+v", next, out)
	}
}

func TestFragmentationNeededIsMarkedOnlyOnCode4(t *testing.T) {
	quote := quotedEcho(0, "192.0.2.10", "198.51.100.9", 7, 1)
	for code, want := range map[uint8]bool{4: true, 1: false, 13: false} {
		r, ok := parseICMPv4(icmpError(3, code, 1400, quote))
		if !ok || r.fragNeeded != want {
			t.Fatalf("code %d: fragNeeded %v, want %v", code, r.fragNeeded, want)
		}
	}
}

// fakeICMPConn answers each echo request it is sent with answer(seq), or
// with silence (a read timeout) when answer returns nil.
type fakeICMPConn struct {
	net.PacketConn
	target  net.IP
	answer  func(seq uint16) []byte
	sent    []uint16
	sendErr error
	pending []byte
}

func (c *fakeICMPConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if c.sendErr != nil {
		return 0, c.sendErr
	}
	seq := binary.BigEndian.Uint16(b[6:8])
	c.sent = append(c.sent, seq)
	c.pending = c.answer(seq)
	return len(b), nil
}

func (c *fakeICMPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.pending == nil {
		return 0, nil, os.ErrDeadlineExceeded
	}
	n := copy(b, c.pending)
	c.pending = nil
	return n, &net.IPAddr{IP: c.target}, nil
}

func (c *fakeICMPConn) SetReadDeadline(time.Time) error { return nil }

func echoReply(id, seq uint16) []byte {
	msg, _ := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: int(id), Seq: int(seq)}}).Marshal(nil)
	return msg
}

// A router may rate-limit its ICMP errors: one silence is retried, and only
// a size that goes unanswered twice counts as unanswered.
func TestAskSizeRetriesOnceBeforeASilenceCounts(t *testing.T) {
	target := net.ParseIP("198.51.100.9")
	conn := &fakeICMPConn{target: target, answer: func(seq uint16) []byte {
		if seq == 2 {
			return echoReply(7, 2)
		}
		return nil
	}}
	seq := uint16(0)
	reply, _, ok, err := askSize(conn, make([]byte, 1500), 7, &seq, 1500, target, time.Millisecond)
	if err != nil || !ok || reply.kind != respEchoReply || seq != 2 || len(conn.sent) != 2 {
		t.Fatalf("ok %v err %v kind %v seq %d sent %v", ok, err, reply.kind, seq, conn.sent)
	}
	silent := &fakeICMPConn{target: target, answer: func(uint16) []byte { return nil }}
	if _, _, ok, err := askSize(silent, make([]byte, 1500), 7, &seq, 1500, target, time.Millisecond); ok || err != nil || len(silent.sent) != mtuAttempts {
		t.Fatalf("silent size: ok %v err %v sent %v", ok, err, silent.sent)
	}
	refused := &fakeICMPConn{target: target, sendErr: syscall.EMSGSIZE}
	if _, _, _, err := askSize(refused, make([]byte, 1500), 7, &seq, 1500, target, time.Millisecond); err == nil {
		t.Fatal("a send the host refused was not reported")
	}
}

func TestProbesStartAtTheVantagesOwnSmallerLink(t *testing.T) {
	for link, want := range map[int]int{0: 1500, 1500: 1500, 9001: 1500, 1450: 1450, 40: 1500} {
		out := &MTUResult{}
		if got := startMTU(out, link); got != want {
			t.Fatalf("link %d: start %d, want %d", link, got, want)
		}
		if wantLink := map[bool]int{true: link, false: 0}[want < 1500]; out.LinkMTU != wantLink {
			t.Fatalf("link %d recorded as %d", link, out.LinkMTU)
		}
	}
	if mtu := linkMTU(net.ParseIP("127.0.0.1")); mtu <= 0 {
		t.Fatalf("loopback link MTU = %d", mtu)
	}
}

func TestEchoOfSizeIsTheRequestedDatagramSize(t *testing.T) {
	msg, err := echoOfSize(7, 1, 1400)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg)+20 != 1400 {
		t.Fatalf("ICMP message %d bytes makes a %d-byte datagram", len(msg), len(msg)+20)
	}
}

func TestConfigRefusesADSCPOutOfRange(t *testing.T) {
	cfg := Config{Target: "198.51.100.9", DSCP: 64}
	if err := cfg.normalize(); err == nil {
		t.Fatal("dscp 64 accepted")
	}
	cfg = Config{Target: "198.51.100.9", DSCP: 46}
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
}
