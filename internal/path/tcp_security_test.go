// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestTCPQuoteMatchesOnlyTheCurrentProbe(t *testing.T) {
	target := net.IPv4(192, 0, 2, 10).To4()
	quote := make([]byte, 28)
	quote[0], quote[9] = 0x45, 6
	copy(quote[16:20], target)
	binary.BigEndian.PutUint16(quote[20:22], 40000)
	binary.BigEndian.PutUint16(quote[22:24], 443)
	if !matchesTCPQuote(quote, target, 40000, 443) {
		t.Fatal("exact TCP probe quote did not match")
	}
	if matchesTCPQuote(quote, target, 40001, 443) || matchesTCPQuote(quote, target, 40000, 80) || matchesTCPQuote(quote, net.IPv4(192, 0, 2, 11).To4(), 40000, 443) {
		t.Fatal("a quote for another source port, destination port, or destination IP matched")
	}
	quote[9] = 17
	if matchesTCPQuote(quote, target, 40000, 443) {
		t.Fatal("a UDP quote matched the TCP probe")
	}
	msg, err := (&icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Code: 1, Body: &icmp.TimeExceeded{Data: quote}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := parseTimeExceeded(msg); ok {
		t.Fatal("fragment-reassembly timeout was accepted as a TTL-expired hop")
	}
}

func TestTCPProbeControlKeepsKernelSelectedSourcePortAcrossTTLs(t *testing.T) {
	stop := errors.New("stop before connect")
	var port uint16
	for ttl := 1; ttl <= 2; ttl++ {
		previous := port
		bound := false
		control := tcpProbeControl(ttl, &port, &bound)
		dialer := net.Dialer{Timeout: time.Second, Control: func(network, address string, rc syscall.RawConn) error {
			if err := control(network, address, rc); err != nil {
				return err
			}
			return stop
		}}
		conn, err := dialer.DialContext(context.Background(), "tcp4", "127.0.0.1:1")
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, stop) || !bound || port == 0 || previous != 0 && port != previous {
			t.Fatalf("TTL %d did not bind the same source port before connect: port=%d previous=%d bound=%t err=%v", ttl, port, previous, bound, err)
		}
	}
}
