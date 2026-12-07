// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
)

// tcpTracer runs a TCP-SYN traceroute. The destination is detected by the connect
// outcome (SYN-ACK → success, RST → refused — both mean "reached"), which works
// unprivileged. Intermediate hop IPs come from Time Exceeded responses read on a
// raw ICMP socket (privileged); without it only the destination is discovered.
type tcpTracer struct{ port int }

func (t *tcpTracer) resolve(target string) (string, error) { return resolveIPv4(target) }

func (t *tcpTracer) traceFlow(ctx context.Context, cfg Config, targetIP string, flowID uint16) (flowTrace, error) {
	var icmpConn *icmp.PacketConn
	if c, raw, err := listenICMP(true); err == nil && raw {
		icmpConn = c
		defer c.Close()
	}
	addr := net.JoinHostPort(targetIP, strconv.Itoa(t.port))
	fidelity := MeasurementFidelity{
		Version:         1,
		ProbeTransport:  "tcp",
		AcquisitionMode: "tcp_connect",
		TimingSource:    "application_monotonic",
		HopVisibility:   "destination_only",
	}
	if icmpConn != nil {
		fidelity.AcquisitionMode = "tcp_connect_raw_icmp"
		fidelity.HopVisibility = "full"
	}
	ft := flowTrace{flowID: flowID, fidelity: fidelity}
	var sourcePort uint16 // one kernel-selected port per flow, held across TTLs
	target4 := net.ParseIP(targetIP).To4()

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		obs := hopObservation{ttl: ttl, sent: 1}
		sentAt := time.Now()
		bound := false
		dialer := net.Dialer{Timeout: cfg.PerHopTimeout, Control: tcpProbeControl(ttl, &sourcePort, &bound)}
		conn, err := dialer.DialContext(ctx, "tcp4", addr)
		rtt := time.Since(sentAt)

		switch {
		case err == nil:
			_ = conn.Close()
			obs.ip, obs.received, obs.rtts, obs.final = targetIP, 1, []time.Duration{rtt}, true
		case isConnRefused(err):
			obs.ip, obs.received, obs.rtts, obs.final = targetIP, 1, []time.Duration{rtt}, true
		default:
			// The SYN's TTL likely expired at a router; learn it from a quoted
			// Time Exceeded if we have a raw socket.
			if icmpConn != nil && bound {
				if ip, mpls, ok := awaitTCPHop(icmpConn, target4, sourcePort, uint16(t.port), sentAt, cfg.PerHopTimeout); ok {
					obs.ip, obs.received, obs.rtts, obs.mpls = ip, 1, []time.Duration{rtt}, mpls
				}
			}
		}
		ft.hops = append(ft.hops, obs)
		if obs.final {
			break
		}
	}
	return ft, nil
}

// tcpProbeControl binds one kernel-chosen source port on the first TTL and
// reuses it for the flow's later TTLs. Binding in Control happens before Go's
// connect, so the port remains observable even when the dial times out.
func tcpProbeControl(ttl int, sourcePort *uint16, bound *bool) func(string, string, syscall.RawConn) error {
	setTTL := ttlControl(ttl)
	return func(network, address string, rc syscall.RawConn) error {
		if setTTL != nil {
			if err := setTTL(network, address, rc); err != nil {
				return err
			}
		}
		var opErr error
		if err := rc.Control(func(fd uintptr) {
			opErr = syscall.Bind(int(fd), &syscall.SockaddrInet4{Port: int(*sourcePort)})
			if opErr != nil {
				return
			}
			var sa syscall.Sockaddr
			sa, opErr = syscall.Getsockname(int(fd))
			if opErr != nil {
				return
			}
			ipv4, ok := sa.(*syscall.SockaddrInet4)
			if !ok || ipv4.Port == 0 {
				opErr = errors.New("tcp probe source port unavailable")
				return
			}
			*sourcePort, *bound = uint16(ipv4.Port), true
		}); err != nil {
			return err
		}
		return opErr
	}
}

func matchesTCPQuote(data []byte, target4 net.IP, sourcePort, dstPort uint16) bool {
	src, dst, ok := embeddedTCP(data)
	return ok && len(target4) == net.IPv4len && bytes.Equal(data[16:20], target4) && src == sourcePort && dst == dstPort
}

func awaitTCPHop(conn *icmp.PacketConn, target4 net.IP, sourcePort, dstPort uint16, sentAt time.Time, timeout time.Duration) (ip string, mpls []MPLSLabel, ok bool) {
	deadline := sentAt.Add(timeout)
	buf := make([]byte, 1500)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return "", nil, false
		}
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return "", nil, false
		}
		data, labels, isTE := parseTimeExceeded(buf[:n])
		if !isTE {
			continue
		}
		if matchesTCPQuote(data, target4, sourcePort, dstPort) {
			return ipOf(addr), labels, true
		}
	}
}

func isConnRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
