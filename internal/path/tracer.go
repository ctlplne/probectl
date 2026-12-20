// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Run discovers the multi-path route to cfg.Target: it runs cfg.TraceCount
// Paris traces and merges them into one Path.
func Run(ctx context.Context, cfg Config) (*Path, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return discover(ctx, newTracer(cfg), cfg)
}

func newTracer(cfg Config) tracer {
	if cfg.Mode == "tcp" {
		return &tcpTracer{port: cfg.Port}
	}
	return &icmpTracer{privileged: cfg.Privileged}
}

func resolveIPv4(target string) (string, error) {
	ip, err := net.ResolveIPAddr("ip4", target)
	if err != nil {
		return "", fmt.Errorf("path: resolve %s: %w", target, err)
	}
	return ip.IP.String(), nil
}

// listenICMP opens an ICMP socket: a raw socket (which receives Time Exceeded for
// full traceroute) or, unprivileged, a datagram ICMP socket (which receives only
// the destination's Echo Reply). It reports whether the socket is raw.
func listenICMP(privileged bool) (conn *icmp.PacketConn, raw bool, err error) {
	openRaw := func() (*icmp.PacketConn, bool, error) {
		c, e := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		return c, true, e
	}
	openUDP := func() (*icmp.PacketConn, bool, error) {
		c, e := icmp.ListenPacket("udp4", "0.0.0.0")
		return c, false, e
	}
	order := []func() (*icmp.PacketConn, bool, error){openUDP, openRaw}
	if privileged {
		order = []func() (*icmp.PacketConn, bool, error){openRaw, openUDP}
	}
	for _, open := range order {
		c, isRaw, e := open()
		if e == nil {
			return c, isRaw, nil
		}
		if err == nil {
			err = e
		}
	}
	return nil, false, err
}

func ipOf(addr net.Addr) string {
	switch a := addr.(type) {
	case *net.IPAddr:
		return a.IP.String()
	case *net.UDPAddr:
		return a.IP.String()
	default:
		if host, _, err := net.SplitHostPort(addr.String()); err == nil {
			return host
		}
		return addr.String()
	}
}

// icmpTracer runs ICMP traceroutes. With a raw socket it captures full per-hop
// paths (intermediate Time Exceeded + MPLS); unprivileged it captures only the
// destination's Echo Reply.
type icmpTracer struct {
	privileged bool
	// lastRound paces this discovery's probe rounds across all its flows.
	lastRound time.Time
}

func (t *icmpTracer) resolve(target string) (string, error) { return resolveIPv4(target) }

// probeWindow is how many consecutive TTLs one burst probes. A flow sends every
// probe for a window at once and then waits once, so a trace costs about one
// per-hop timeout per window instead of one per unanswered probe. Eight keeps
// the echo requests that overshoot the destination inside a window to a few.
const probeWindow = 8

// probePayloadLen is each echo request's payload size in bytes.
const probePayloadLen = 40

// traceSerial makes each trace's ICMP identifier unique in this process, so
// two discoveries running at once never claim each other's replies.
var traceSerial atomic.Uint32

func traceICMPID() uint16 {
	return uint16(os.Getpid()&0xffff) + uint16(traceSerial.Add(1)&0xffff)
}

func icmpFidelity(raw bool) MeasurementFidelity {
	f := MeasurementFidelity{Version: 1, ProbeTransport: "icmp", TimingSource: "application_monotonic"}
	if raw {
		f.AcquisitionMode, f.HopVisibility = "raw_icmp", "full"
	} else {
		f.AcquisitionMode, f.HopVisibility = "icmp_datagram", "destination_only"
	}
	return f
}

func (t *icmpTracer) traceFlow(ctx context.Context, cfg Config, targetIP string, flowID uint16) (flowTrace, error) {
	conn, raw, err := listenICMP(t.privileged)
	if err != nil {
		return flowTrace{}, fmt.Errorf("path: open icmp socket: %w", err)
	}
	defer conn.Close()
	target := net.ParseIP(targetIP).To4()
	if target == nil {
		return flowTrace{}, fmt.Errorf("path: %q is not an IPv4 address", targetIP)
	}
	p := &icmpProber{conn: conn, pc: conn.IPv4PacketConn(), raw: raw, id: traceICMPID(), flow: flowID, target: target, lastRound: &t.lastRound}
	if cfg.DSCP > 0 {
		// The TOS byte carries the DSCP in its top six bits.
		if err := p.pc.SetTOS(int(cfg.DSCP) << 2); err != nil {
			return flowTrace{}, fmt.Errorf("path: mark probes with dscp %d: %w", cfg.DSCP, err)
		}
	}
	p.dst = &net.UDPAddr{IP: target}
	if raw {
		p.dst = &net.IPAddr{IP: target}
	}
	obs := make([]hopObservation, cfg.MaxHops+1)
	for ttl := range obs {
		obs[ttl].ttl = ttl
	}
	last := p.walk(ctx, cfg, obs)
	ft := flowTrace{flowID: flowID, fidelity: icmpFidelity(raw)}
	if last > 0 {
		ft.hops = append(ft.hops, obs[1:last+1]...)
	}
	return ft, nil
}

// walk probes window after window until the destination answers, a raw trace
// meets cfg.GapLimit unanswered TTLs in a row, or MaxHops. It returns the TTL
// the flow ends at: the destination's, else the last that answered.
func (p *icmpProber) walk(ctx context.Context, cfg Config, obs []hopObservation) int {
	return walkWindows(ctx, cfg, p.raw, obs, func(start, end int) { p.probeWindow(ctx, cfg, start, end, obs) })
}

// walkWindows is walk's stepping logic: probe fills obs for TTLs start..end.
// seesHops says intermediate routers can be heard at all (a raw socket); only
// then is a run of silence evidence that nothing further will answer.
func walkWindows(ctx context.Context, cfg Config, seesHops bool, obs []hopObservation, probe func(start, end int)) int {
	final, answered := 0, 0
	for start := 1; start <= cfg.MaxHops && final == 0 && ctx.Err() == nil; start += probeWindow {
		end := min(start+probeWindow-1, cfg.MaxHops)
		probe(start, end)
		for ttl := start; ttl <= end; ttl++ {
			if obs[ttl].received == 0 {
				continue
			}
			answered = ttl
			if obs[ttl].final {
				final = ttl
				break
			}
		}
		if final == 0 && seesHops && end-answered >= cfg.GapLimit {
			break
		}
	}
	if final > 0 {
		return final
	}
	return answered
}

// icmpProber is one flow's socket and identity while it probes.
type icmpProber struct {
	conn   *icmp.PacketConn
	pc     *ipv4.PacketConn
	raw    bool
	id     uint16
	flow   uint16
	target net.IP
	dst    net.Addr
	// lastRound is the discovery's pacing clock, shared by its flows.
	lastRound *time.Time
}

type pendingProbe struct {
	ttl    int
	sentAt time.Time
}

// probeWindow probes TTLs start..end in cfg.ProbesPerHop rounds, at most one
// round per cfg.RoundGap across the whole discovery, reading replies while it
// waits; after the last round it reads until each probe is answered, the
// per-hop timeout passes, or ctx ends. Pacing keeps each router answering: one
// probe per round reaches it, and a router answers TTL-expired probes from one
// host only about once a second after a short burst.
func (p *icmpProber) probeWindow(ctx context.Context, cfg Config, start, end int, obs []hopObservation) {
	pending := map[uint16]pendingProbe{}
	buf := make([]byte, 1500)
	for probe := 0; probe < cfg.ProbesPerHop && ctx.Err() == nil; probe++ {
		if next := p.lastRound.Add(cfg.RoundGap); !p.lastRound.IsZero() && time.Now().Before(next) {
			p.collect(ctx, next, pending, obs, buf)
			if !sleepUntil(ctx, next) {
				return
			}
		}
		// Once the destination answered, later rounds stop at it.
		last := end
		for ttl := start; ttl <= end; ttl++ {
			if obs[ttl].final {
				last = ttl
				break
			}
		}
		p.sendRound(start, last, probe, pending, obs)
		*p.lastRound = time.Now()
	}
	deadline := time.Now().Add(cfg.PerHopTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	p.collect(ctx, deadline, pending, obs, buf)
}

func (p *icmpProber) sendRound(start, end, probe int, pending map[uint16]pendingProbe, obs []hopObservation) {
	for ttl := start; ttl <= end; ttl++ {
		seq := uint16(ttl*256 + probe)
		if p.pc != nil {
			_ = p.pc.SetTTL(ttl)
		}
		sentAt := time.Now()
		if _, err := p.conn.WriteTo(p.packet(seq), p.dst); err != nil {
			continue
		}
		obs[ttl].sent++
		pending[seq] = pendingProbe{ttl: ttl, sentAt: sentAt}
	}
}

// collect reads replies until every pending probe is answered or until.
func (p *icmpProber) collect(ctx context.Context, until time.Time, pending map[uint16]pendingProbe, obs []hopObservation, buf []byte) {
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	for len(pending) > 0 {
		if err := p.conn.SetReadDeadline(until); err != nil {
			return
		}
		n, addr, err := p.conn.ReadFrom(buf)
		if err != nil {
			return // timeout / closed
		}
		recv := time.Now()
		resp, parsed := parseICMPv4(buf[:n])
		if !parsed {
			continue
		}
		seq, ok := p.match(resp, addr)
		if !ok {
			continue
		}
		pp, waiting := pending[seq]
		if !waiting {
			continue // a duplicate, or a probe this window already gave up on
		}
		delete(pending, seq)
		obs[pp.ttl].record(ipOf(addr), recv.Sub(pp.sentAt), resp)
		if obs[pp.ttl].final {
			// Probes past the destination only reach it again.
			for s, other := range pending {
				if other.ttl > pp.ttl {
					delete(pending, s)
				}
			}
		}
	}
}

// sleepUntil waits until t, or reports false if ctx ends first.
func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (p *icmpProber) packet(seq uint16) []byte {
	if p.raw {
		return craftParisEcho(p.id, seq, p.flow, probePayloadLen)
	}
	m := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: int(p.id), Seq: int(seq), Data: make([]byte, probePayloadLen)}}
	pkt, _ := m.Marshal(nil)
	return pkt
}

// match returns the sequence number a reply answers, when it answers one of
// this flow's probes to this target. On raw sockets an error is matched on the
// probe quoted inside it (id, flow checksum and destination); on datagram
// sockets the kernel rewrites the id, so only the destination's Echo Reply,
// matched by sequence and source, is seen.
func (p *icmpProber) match(resp icmpResponse, from net.Addr) (uint16, bool) {
	switch resp.kind {
	case respEchoReply:
		if !net.ParseIP(ipOf(from)).Equal(p.target) || (p.raw && resp.echoID != p.id) {
			return 0, false
		}
		return resp.echoSeq, true
	case respTimeExceeded, respDstUnreach:
		if !p.raw || !resp.matchedQuote || resp.origID != p.id || resp.origFlow != p.flow || !resp.origDst.Equal(p.target) {
			return 0, false
		}
		return resp.origSeq, true
	}
	return 0, false
}

// record adds one matched reply to what this flow saw at a TTL.
func (o *hopObservation) record(ip string, rtt time.Duration, reply icmpResponse) {
	quoted, src := reply.quotedSrc != nil, ""
	if quoted {
		src = reply.quotedSrc.String()
	}
	if o.received == 0 {
		o.quotedTTL = reply.quotedTTL
		o.quotedTOS, o.tosOK, o.quotedSrc = reply.quotedTOS, quoted, src
	} else {
		if o.ip != ip || o.quotedTTL != reply.quotedTTL {
			o.quotedTTL = 0
		}
		if o.ip != ip || !quoted || o.quotedTOS != reply.quotedTOS {
			o.tosOK = false
		}
		if o.ip != ip || o.quotedSrc != src {
			o.quotedSrc = ""
		}
	}
	o.received++
	o.ip = ip
	o.rtts = append(o.rtts, rtt)
	if len(reply.mpls) > 0 {
		o.mpls = reply.mpls
	}
	if reply.kind == respEchoReply || reply.kind == respDstUnreach {
		o.final = true
	}
}
