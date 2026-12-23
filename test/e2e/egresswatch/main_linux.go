// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command egresswatch says where the processes of its network namespace try to
// go: one line for each address a connection was opened or a datagram sent to,
// and one for each name asked of Docker's resolver. It reads the packets
// themselves, so an attempt shows even when nothing answers.
//
//	egresswatch         watch until stopped
//	egresswatch -poke   make one forbidden attempt of each kind, to prove the watch
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

var resolver = netip.MustParseAddr("127.0.0.11")

// poke tries to leave the network once by address and once by name, for the watch to see.
func poke() {
	if c, err := net.DialTimeout("tcp", "192.0.2.1:9", 300*time.Millisecond); err == nil {
		_ = c.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = net.DefaultResolver.LookupHost(ctx, "phone-home.invalid")
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-poke" {
		poke()
		return
	}
	all := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, syscall.ETH_P_ALL))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(all))
	if err != nil {
		fmt.Fprintln(os.Stderr, "egresswatch:", err)
		os.Exit(1)
	}
	fmt.Println("watching")
	seen, buf := map[string]bool{}, make([]byte, 1<<16)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			continue // interrupted by a signal
		}
		if link, ok := from.(*syscall.SockaddrLinklayer); !ok || link.Pkttype != syscall.PACKET_OUTGOING {
			continue
		}
		if line := contact(buf[:n]); line != "" && !seen[line] {
			seen[line] = true
			fmt.Println(line)
		}
	}
}

// contact names what one outgoing IP packet is for, or returns nothing when it
// belongs to a conversation that is already open.
func contact(p []byte) string {
	var proto byte
	var to netip.Addr
	var body []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		head := int(p[0]&15) * 4
		if binary.BigEndian.Uint16(p[6:])&0x1fff != 0 || len(p) < head {
			return "" // a later fragment
		}
		proto, to, body = p[9], netip.AddrFrom4([4]byte(p[16:20])), p[head:]
	case len(p) >= 40 && p[0]>>4 == 6:
		proto, to, body = p[6], netip.AddrFrom16([16]byte(p[24:40])), p[40:]
	default:
		return ""
	}
	switch {
	case proto == syscall.IPPROTO_TCP && len(body) >= 14 && body[13]&0x12 == 0x02: // SYN without ACK
		return "tcp " + netip.AddrPortFrom(to, binary.BigEndian.Uint16(body[2:])).String()
	case proto == syscall.IPPROTO_UDP && len(body) >= 8 && to == resolver:
		return "dns " + question(body[8:])
	case proto == syscall.IPPROTO_UDP && len(body) >= 8:
		return "udp " + netip.AddrPortFrom(to, binary.BigEndian.Uint16(body[2:])).String()
	case proto == syscall.IPPROTO_ICMP:
		return "icmp " + to.String()
	}
	return ""
}

// question returns the first name a DNS query asks for.
func question(q []byte) string {
	var labels []string
	for i := 12; i < len(q) && q[i] != 0 && i+1+int(q[i]) <= len(q); i += 1 + int(q[i]) {
		labels = append(labels, string(q[i+1:i+1+int(q[i])]))
	}
	return strings.ToLower(strings.Join(labels, "."))
}
