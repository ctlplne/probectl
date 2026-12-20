// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux

package path

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/net/ipv4"
)

// probeMTU finds the path MTU toward the target with echo requests that set
// Don't Fragment: from 1500 bytes (or the vantage's own smaller link MTU) down
// to each next-hop MTU a router reports with "fragmentation needed", until the
// target answers one. It needs a raw socket, since those answers are ICMP
// errors; without one it learns nothing. It runs only after the traces reached
// the target, so a size that twice gets no answer at all leaves Bytes at 0:
// an MTU black hole, or a filter on large packets.
func (t *icmpTracer) probeMTU(ctx context.Context, cfg Config, targetIP string) *MTUResult {
	target := net.ParseIP(targetIP).To4()
	if !t.privileged || target == nil {
		return nil
	}
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil
	}
	defer pc.Close()
	conn, ok := pc.(*net.IPConn)
	if !ok || dontFragment(conn) != nil {
		return nil
	}
	if cfg.DSCP > 0 {
		_ = ipv4.NewPacketConn(conn).SetTOS(int(cfg.DSCP) << 2)
	}
	out := &MTUResult{}
	size := startMTU(out, linkMTU(target))
	id, buf, seq := traceICMPID(), make([]byte, maxProbeMTU), uint16(0)
	for step := 0; step < maxMTUSteps && size > 0 && ctx.Err() == nil; step++ {
		reply, from, ok, err := askSize(conn, buf, id, &seq, size, target, cfg.PerHopTimeout)
		if err != nil {
			// The host itself refused the send: no router said anything, and
			// nothing is claimed about the path.
			return nil
		}
		if !ok {
			return out
		}
		size = stepMTU(out, size, reply, from)
	}
	return out
}

// dontFragment sets Don't Fragment on every datagram the socket sends and
// ignores the kernel's cached path MTU, so the probe meets each link as is.
func dontFragment(conn *net.IPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
	}); err != nil {
		return err
	}
	return opErr
}
