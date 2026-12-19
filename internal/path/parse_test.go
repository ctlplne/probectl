// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// TestParseTimeExceededWithMPLS round-trips a Time Exceeded carrying an MPLS
// label stack (RFC 4950) that quotes one of our Paris probes, and asserts both
// the MPLS detection and the TTL/flow matching.
func TestParseTimeExceededWithMPLS(t *testing.T) {
	probe := craftParisEcho(0x1234, 5, 0xabcd, 40)

	// Quote the probe behind a minimal IPv4 header, as a router would.
	quoted := make([]byte, 20, 28)
	quoted[0] = 0x45 // version 4, IHL 5
	copy(quoted[16:20], []byte{198, 51, 100, 7})
	quoted = append(quoted, probe[:8]...)

	msg := icmp.Message{
		Type: ipv4.ICMPTypeTimeExceeded,
		Code: 0,
		Body: &icmp.TimeExceeded{
			Data: quoted,
			Extensions: []icmp.Extension{
				&icmp.MPLSLabelStack{
					Class:  1, // MPLS Label Stack class
					Type:   1,
					Labels: []icmp.MPLSLabel{{Label: 100, TC: 4, S: false, TTL: 1}, {Label: 200, TC: 0, S: true, TTL: 2}},
				},
			},
		},
	}
	raw, err := msg.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, ok := parseICMPv4(raw)
	if !ok || resp.kind != respTimeExceeded {
		t.Fatalf("parse: ok=%v kind=%v", ok, resp.kind)
	}
	if resp.origID != 0x1234 || resp.origSeq != 5 || resp.origFlow != 0xabcd {
		t.Errorf("embedded probe = id %#x seq %d flow %#x", resp.origID, resp.origSeq, resp.origFlow)
	}
	if !resp.origDst.Equal(net.IPv4(198, 51, 100, 7)) {
		t.Errorf("quoted destination = %v, want 198.51.100.7", resp.origDst)
	}
	if len(resp.mpls) != 2 {
		t.Fatalf("mpls labels = %d, want 2: %+v", len(resp.mpls), resp.mpls)
	}
	if resp.mpls[0].Label != 100 || resp.mpls[0].TC != 4 || resp.mpls[0].S {
		t.Errorf("label0 = %+v", resp.mpls[0])
	}
	if resp.mpls[1].Label != 200 || !resp.mpls[1].S || resp.mpls[1].TTL != 2 {
		t.Errorf("label1 = %+v", resp.mpls[1])
	}
}

func TestEmbeddedTCPRejectsOtherProtocolsAndFragments(t *testing.T) {
	quote := make([]byte, 28)
	quote[0] = 0x45 // IPv4, 20-byte header
	quote[9] = 6    // TCP
	binary.BigEndian.PutUint16(quote[20:22], 40000)
	binary.BigEndian.PutUint16(quote[22:24], 443)
	if src, dst, ok := embeddedTCP(quote); !ok || src != 40000 || dst != 443 {
		t.Fatalf("valid TCP quote not parsed: src=%d dst=%d ok=%t", src, dst, ok)
	}
	quote[9] = 17 // UDP ports at the same offsets are not a TCP probe
	if _, _, ok := embeddedTCP(quote); ok {
		t.Fatal("UDP quote was accepted as a TCP probe")
	}
	quote[9] = 6
	quote[7] = 1 // nonzero IPv4 fragment offset, no TCP header at offset 20
	if _, _, ok := embeddedTCP(quote); ok {
		t.Fatal("non-initial fragment was accepted as a TCP probe")
	}
	quote[7] = 0
	if _, _, ok := embeddedTCP(quote[:24]); ok {
		t.Fatal("four quoted bytes were accepted without a complete eight-byte TCP prefix")
	}
}

func TestParseEchoReply(t *testing.T) {
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Code: 0,
		Body: &icmp.Echo{ID: 0x4321, Seq: 9},
	}
	raw, err := msg.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := parseICMPv4(raw)
	if !ok || resp.kind != respEchoReply || resp.echoID != 0x4321 || resp.echoSeq != 9 {
		t.Fatalf("echo reply parse: ok=%v kind=%v id=%#x seq=%d", ok, resp.kind, resp.echoID, resp.echoSeq)
	}
}
