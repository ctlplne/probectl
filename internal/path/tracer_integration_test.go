// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package path

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestRunLoopback proves the tracer end to end against a reachable destination: a
// trace to loopback resolves, probes, parses the Echo Reply, and merges into a
// Path with the destination as a hop node. Full multi-hop ECMP/MPLS discovery
// needs raw sockets (privileged) and is covered by the merge/parse fixtures; this
// test runs on the unprivileged datagram socket and skips if even that is
// restricted.
func TestRunLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := Config{Target: "127.0.0.1", Mode: "icmp", TraceCount: 2, MaxHops: 5, PerHopTimeout: time.Second}
	p, err := Run(ctx, cfg)
	if err != nil {
		testsupport.SkipOrFatal(t, "path trace unavailable (sockets restricted): %v", err)
	}
	if p.TargetIP != "127.0.0.1" {
		t.Errorf("target ip = %q, want 127.0.0.1", p.TargetIP)
	}
	if p.TraceCount != 2 {
		t.Errorf("trace count = %d, want 2", p.TraceCount)
	}
	if !p.DestinationReached {
		t.Fatalf("loopback destination not reached: %+v", p)
	}
	if p.MeasurementFidelity == nil ||
		p.MeasurementFidelity.AcquisitionMode != "icmp_datagram" ||
		p.MeasurementFidelity.HopVisibility != "destination_only" ||
		p.MeasurementFidelity.TimingSource != "application_monotonic" ||
		p.MeasurementFidelity.KernelTimestamping ||
		p.MeasurementFidelity.HardwareTimestamping {
		t.Fatalf("unprivileged measurement fidelity = %+v", p.MeasurementFidelity)
	}
	found := false
	for _, h := range p.Hops {
		for _, n := range h.Nodes {
			if n.IP == "127.0.0.1" {
				found = true
				if n.Received == 0 {
					t.Errorf("destination node has no responses: %+v", n)
				}
			}
		}
	}
	if !found {
		t.Errorf("destination is not a hop node: %+v", p.Hops)
	}
}

// TestRunRawMultiHop proves the privileged raw-socket path against a real
// multi-hop Linux namespace fixture. The parent test creates:
//
//	src -> r1 -> r2 -> dst
//
// then re-execs this same test binary inside the src namespace. The child must
// open a raw ICMP socket (CAP_NET_RAW) and observe two intermediate TTL
// responders before the destination. Local non-Linux/unprivileged runs may skip;
// CI sets PROBECTL_TEST_REQUIRE_RAW_PATH=1 so missing privilege is a hard fail.
func TestRunRawMultiHop(t *testing.T) {
	if os.Getenv("PROBECTL_TEST_PATH_RAW_CHILD") == "1" {
		runRawMultiHopChild(t)
		return
	}
	if runtime.GOOS != "linux" {
		rawPathUnavailable(t, "raw multi-hop fixture requires Linux network namespaces")
		return
	}
	if os.Geteuid() != 0 {
		rawPathUnavailable(t, "raw multi-hop fixture requires root to create namespaces and veth links")
		return
	}
	if _, err := exec.LookPath("ip"); err != nil {
		rawPathUnavailable(t, "raw multi-hop fixture requires iproute2: %v", err)
		return
	}

	fixture := setupRawMultiHopFixture(t)
	// First, with every router's reply budget fresh: two discoveries back to
	// back with the shipped settings, the way an agent traces its tests one
	// after another through the same gateway.
	runRawMultiHopChildIn(t, fixture, "back-to-back")
	runRawMultiHopChildIn(t, fixture, "")

	// The first router re-marks the probes it forwards to DSCP 0 and rewrites
	// their source to its own address the way a stateless 1:1 NAT does, which
	// leaves the replies' quotes translated, and the last link carries at most
	// 1400 bytes: the routers' quotes and the path-MTU probe must show each
	// change at the hop where it happens.
	undo := stageQuoteChanges(t, fixture)
	runRawMultiHopChildIn(t, fixture, "quotes")
	undo()

	// The first router stops answering for itself while still forwarding,
	// the way many real routers filter their own ICMP: the trace must step
	// over the silent hop, still reach the destination, and draw no link
	// across a gap it cannot see.
	runNS(t, fixture.r1NS, "iptables", "-A", "OUTPUT", "-p", "icmp", "--icmp-type", "time-exceeded", "-j", "DROP")
	runRawMultiHopChildIn(t, fixture, "1")
}

func runRawMultiHopChildIn(t *testing.T, fixture rawMultiHopFixture, silentTTL string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", fixture.srcNS, os.Args[0], "-test.run=^TestRunRawMultiHop$", "-test.v")
	cmd.Env = append(os.Environ(),
		"PROBECTL_TEST_PATH_RAW_CHILD=1",
		"PROBECTL_TEST_PATH_RAW_TARGET="+fixture.dstIP,
		"PROBECTL_TEST_PATH_RAW_SILENT_TTL="+silentTTL,
	)
	out, err := cmd.CombinedOutput()
	t.Logf("raw multi-hop child output (silent TTL %q):\n%s", silentTTL, out)
	if bytes.Contains(out, []byte("--- SKIP: TestRunRawMultiHop")) {
		t.Fatalf("raw multi-hop child skipped; privileged CI lane must be a hard signal")
	}
	if err != nil {
		t.Fatalf("raw multi-hop child failed: %v", err)
	}
}

func runRawMultiHopChild(t *testing.T) {
	target := os.Getenv("PROBECTL_TEST_PATH_RAW_TARGET")
	if target == "" {
		t.Fatal("PROBECTL_TEST_PATH_RAW_TARGET is required in child mode")
	}
	conn, raw, err := listenICMP(true)
	if err != nil {
		t.Fatalf("open raw ICMP socket: %v", err)
	}
	_ = conn.Close()
	if !raw {
		t.Fatal("CAP_NET_RAW missing: listenICMP(true) fell back to datagram ICMP")
	}

	if os.Getenv("PROBECTL_TEST_PATH_RAW_SILENT_TTL") == "back-to-back" {
		runBackToBackDiscoveries(t, target)
		return
	}
	if os.Getenv("PROBECTL_TEST_PATH_RAW_SILENT_TTL") == "quotes" {
		runQuotedChangesChild(t, target)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := Config{
		Target:        target,
		Mode:          "icmp",
		TraceCount:    2,
		MaxHops:       30,
		ProbesPerHop:  3,
		PerHopTimeout: time.Second,
		Privileged:    true,
	}
	began := time.Now()
	p, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("run raw multi-hop trace: %v", err)
	}
	took := time.Since(began)
	if !p.DestinationReached {
		t.Fatalf("destination not reached: %+v", p)
	}
	if !hopWithIPResponse(p, 3, target) {
		t.Fatalf("expected destination %s at TTL 3: %+v", target, p.Hops)
	}
	assertForwardingLossFree(t, p)
	if os.Getenv("PROBECTL_TEST_PATH_RAW_SILENT_TTL") == "" {
		// Nothing on the way changes the probes, and none of the changes the
		// quotes phase stages is claimed here.
		assertQuote(t, p, 1, 0, "10.250.0.2")
		assertQuote(t, p, 2, 0, "10.250.0.2")
		if p.ProbeDSCP == nil || *p.ProbeDSCP != 0 || p.MTU != nil {
			t.Fatalf("probe DSCP %v, MTU %+v; want 0 and no MTU probe", p.ProbeDSCP, p.MTU)
		}
	}
	if os.Getenv("PROBECTL_TEST_PATH_RAW_SILENT_TTL") == "1" {
		// Each flow waits out one per-hop timeout for the silent hop's probes.
		if hopAt(p, 1) != nil || !hopWithNonDestinationResponse(p, 2, target) {
			t.Fatalf("expected hop 1 silent and hop 2 answering: %+v", p.Hops)
		}
		for _, l := range p.Links {
			if l.TTL == 1 {
				t.Fatalf("a link was drawn out of the silent hop: %+v", p.Links)
			}
		}
		if took > pacedBound(cfg) {
			t.Fatalf("trace over a silent hop took %s", took)
		}
	} else {
		if !hopWithNonDestinationResponse(p, 1, target) || !hopWithNonDestinationResponse(p, 2, target) {
			t.Fatalf("expected two intermediate raw-socket hops before %s: %+v", target, p.Hops)
		}
		if len(p.Links) < 2 {
			t.Fatalf("expected multi-hop links, got %+v", p.Links)
		}
		// Every probe is answered, so the trace takes its paced rounds and no
		// per-hop timeout beyond the last round.
		if took > pacedBound(cfg) {
			t.Fatalf("a fully answered 3-hop trace took %s", took)
		}
	}
	if p.MeasurementFidelity == nil ||
		p.MeasurementFidelity.AcquisitionMode != "raw_icmp" ||
		p.MeasurementFidelity.HopVisibility != "full" ||
		p.MeasurementFidelity.KernelTimestamping ||
		p.MeasurementFidelity.HardwareTimestamping {
		t.Fatalf("raw measurement fidelity = %+v", p.MeasurementFidelity)
	}
}

// rawPathUnavailable routes the two-tier contract for the privileged lane.
//
// DPR-222: the second tier used to be SkipOrFatal, which fatals under
// PROBECTL_TEST_REQUIRE_SERVICES=1. That made the general integration job — which
// runs `make test-integration` as the unprivileged runner user — demand root to
// create network namespaces and veth links, a capability it can never have, so
// TestRunRawMultiHop failed there permanently. Root is not a "service that is
// missing"; it is what defines this as a separate lane. The lane is the
// path-raw-live job: scripts/path_raw_live_ci.sh runs this test under sudo with
// PROBECTL_TEST_REQUIRE_RAW_PATH=1 and fails the build if it reports a skip, so
// the privileged path is still proved on every commit — the first tier below.
// SkipOptIn is the sanctioned door for exactly this shape (see SkipOptIn's own
// doc comment) and keeps the lane greppable.
func rawPathUnavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("PROBECTL_TEST_REQUIRE_RAW_PATH") == "1" {
		t.Fatalf(format, args...)
	}
	testsupport.SkipOptIn(t, "PROBECTL_TEST_REQUIRE_RAW_PATH", fmt.Sprintf(format, args...))
}

type rawMultiHopFixture struct {
	srcNS string
	r1NS  string
	r2NS  string
	dstNS string
	dstIP string
}

func setupRawMultiHopFixture(t *testing.T) rawMultiHopFixture {
	t.Helper()
	tag := strconv.Itoa(os.Getpid())
	srcNS := "pctl-src-" + tag
	r1NS := "pctl-r1-" + tag
	r2NS := "pctl-r2-" + tag
	dstNS := "pctl-dst-" + tag
	namespaces := []string{srcNS, r1NS, r2NS, dstNS}
	t.Cleanup(func() {
		for i := len(namespaces) - 1; i >= 0; i-- {
			_ = exec.Command("ip", "netns", "del", namespaces[i]).Run()
		}
	})
	for _, ns := range namespaces {
		runIP(t, "netns", "add", ns)
	}

	ifaceTag := strconv.Itoa(os.Getpid() % 100000)
	makeVethPair(t, "p"+ifaceTag+"s", "p"+ifaceTag+"a", srcNS, "src0", r1NS, "r1a")
	makeVethPair(t, "p"+ifaceTag+"b", "p"+ifaceTag+"c", r1NS, "r1b", r2NS, "r2a")
	makeVethPair(t, "p"+ifaceTag+"d", "p"+ifaceTag+"e", r2NS, "r2b", dstNS, "dst0")

	for _, ns := range namespaces {
		runNS(t, ns, "ip", "link", "set", "lo", "up")
		runNS(t, ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")
	}
	assignAddr(t, srcNS, "src0", "10.250.0.2/30")
	assignAddr(t, r1NS, "r1a", "10.250.0.1/30")
	assignAddr(t, r1NS, "r1b", "10.250.1.1/30")
	assignAddr(t, r2NS, "r2a", "10.250.1.2/30")
	assignAddr(t, r2NS, "r2b", "10.250.2.1/30")
	assignAddr(t, dstNS, "dst0", "10.250.2.2/30")

	runNS(t, r1NS, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	runNS(t, r2NS, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	runNS(t, srcNS, "ip", "route", "add", "default", "via", "10.250.0.1")
	runNS(t, r1NS, "ip", "route", "add", "10.250.2.0/30", "via", "10.250.1.2")
	runNS(t, r2NS, "ip", "route", "add", "10.250.0.0/30", "via", "10.250.1.1")
	runNS(t, dstNS, "ip", "route", "add", "default", "via", "10.250.2.1")

	return rawMultiHopFixture{srcNS: srcNS, r1NS: r1NS, r2NS: r2NS, dstNS: dstNS, dstIP: "10.250.2.2"}
}

// stageQuoteChanges makes r1 re-mark forwarded probes to DSCP 0 and rewrite
// their source from src's 10.250.0.2 to its own 10.250.1.1 (and the answers'
// destination back), statelessly, so the ICMP errors' quotes keep the
// translated source; and it narrows the r2-dst link to 1400 bytes. It returns
// the undo.
func stageQuoteChanges(t *testing.T, f rawMultiHopFixture) func() {
	t.Helper()
	runNS(t, f.r1NS, "iptables", "-t", "mangle", "-A", "POSTROUTING", "-o", "r1b", "-j", "DSCP", "--set-dscp", "0")
	runNS(t, f.r1NS, "tc", "qdisc", "add", "dev", "r1b", "clsact")
	runNS(t, f.r1NS, "tc", "filter", "add", "dev", "r1b", "egress", "protocol", "ip", "u32",
		"match", "ip", "src", "10.250.0.2/32",
		"action", "pedit", "ex", "munge", "ip", "src", "set", "10.250.1.1", "pipe", "action", "csum", "ip")
	runNS(t, f.r1NS, "tc", "filter", "add", "dev", "r1b", "ingress", "protocol", "ip", "u32",
		"match", "ip", "dst", "10.250.1.1/32", "match", "ip", "protocol", "1", "0xff",
		"action", "pedit", "ex", "munge", "ip", "dst", "set", "10.250.0.2", "pipe", "action", "csum", "ip")
	runNS(t, f.r2NS, "ip", "link", "set", "r2b", "mtu", "1400")
	runNS(t, f.dstNS, "ip", "link", "set", "dst0", "mtu", "1400")
	return func() {
		runNS(t, f.r1NS, "iptables", "-t", "mangle", "-F", "POSTROUTING")
		runNS(t, f.r1NS, "tc", "qdisc", "del", "dev", "r1b", "clsact")
		runNS(t, f.r2NS, "ip", "link", "set", "r2b", "mtu", "1500")
		runNS(t, f.dstNS, "ip", "link", "set", "dst0", "mtu", "1500")
	}
}

// runQuotedChangesChild traces with the probes marked EF and the path-MTU
// probe on, through the changes stageQuoteChanges made.
func runQuotedChangesChild(t *testing.T, target string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, err := Run(ctx, Config{Target: target, Mode: "icmp", MaxHops: 30, TraceCount: 2, ProbesPerHop: 3,
		PerHopTimeout: time.Second, Privileged: true, DSCP: 46, ProbeMTU: true})
	if err != nil {
		t.Fatalf("trace through the re-marking, translating router: %v", err)
	}
	if !p.DestinationReached || p.ProbeDSCP == nil || *p.ProbeDSCP != 46 {
		t.Fatalf("reached %v, probe DSCP %v; want reached and 46", p.DestinationReached, p.ProbeDSCP)
	}
	// r1 got the probes as sent; r2 got them re-marked and translated.
	assertQuote(t, p, 1, 46, "10.250.0.2")
	assertQuote(t, p, 2, 0, "10.250.1.1")
	want := MTUResult{Bytes: 1400, Reached: true, Drops: []MTUDrop{{IP: "10.250.1.2", MTU: 1400}}}
	if p.MTU == nil || p.MTU.Bytes != want.Bytes || !p.MTU.Reached || p.MTU.LinkMTU != 0 ||
		len(p.MTU.Drops) != 1 || p.MTU.Drops[0] != want.Drops[0] {
		t.Fatalf("path MTU = %+v; want %+v", p.MTU, want)
	}
	for _, ttl := range []int{1, 2} {
		n := hopAt(p, ttl).Nodes[0]
		t.Logf("hop %d %s received the probe as DSCP %d from %s", ttl, n.IP, *n.QuotedTOS>>2, n.QuotedSource)
	}
	t.Logf("path MTU %d bytes, reached %v, refused by %+v", p.MTU.Bytes, p.MTU.Reached, p.MTU.Drops)
}

// assertQuote checks the one responder at a TTL quoted the probe with the
// given DSCP and source address.
func assertQuote(t *testing.T, p *Path, ttl int, dscp uint8, source string) {
	t.Helper()
	hop := hopAt(p, ttl)
	if hop == nil || len(hop.Nodes) != 1 {
		t.Fatalf("hop %d: want one responder, got %+v", ttl, hop)
	}
	n := hop.Nodes[0]
	if n.QuotedTOS == nil || *n.QuotedTOS>>2 != dscp || n.QuotedSource != source {
		t.Fatalf("hop %d %s quoted TOS %v source %q; want DSCP %d from %s", ttl, n.IP, n.QuotedTOS, n.QuotedSource, dscp, source)
	}
}

func makeVethPair(t *testing.T, leftTmp, rightTmp, leftNS, leftName, rightNS, rightName string) {
	t.Helper()
	runIP(t, "link", "add", leftTmp, "type", "veth", "peer", "name", rightTmp)
	runIP(t, "link", "set", leftTmp, "netns", leftNS)
	runIP(t, "link", "set", rightTmp, "netns", rightNS)
	runNS(t, leftNS, "ip", "link", "set", leftTmp, "name", leftName)
	runNS(t, rightNS, "ip", "link", "set", rightTmp, "name", rightName)
}

func assignAddr(t *testing.T, ns, iface, cidr string) {
	t.Helper()
	runNS(t, ns, "ip", "addr", "add", cidr, "dev", iface)
	runNS(t, ns, "ip", "link", "set", iface, "up")
}

func runNS(t *testing.T, ns string, args ...string) {
	t.Helper()
	runIP(t, append([]string{"netns", "exec", ns}, args...)...)
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("ip", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// pacedBound is the longest a fixture trace may take: its paced probe rounds
// (TraceCount x ProbesPerHop, a round gap apart), one per-hop timeout per
// flow, and slack for a loaded CI runner.
func pacedBound(cfg Config) time.Duration {
	gap := cfg.RoundGap
	if gap == 0 {
		gap = time.Second
	}
	rounds := time.Duration(cfg.TraceCount * cfg.ProbesPerHop)
	return rounds*gap + time.Duration(cfg.TraceCount)*cfg.PerHopTimeout + 3*time.Second
}

// runBackToBackDiscoveries traces twice in a row with the settings the
// control plane and agents ship. A router answers TTL-expired probes from one
// host only about once a second after a short burst, so an unpaced discovery
// spends the burst and the next one hears nothing from the routers on its
// path. Both discoveries must still see every hop.
func runBackToBackDiscoveries(t *testing.T, target string) {
	t.Helper()
	for round := 1; round <= 2; round++ {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		p, err := Run(ctx, Config{Target: target, Mode: "icmp", MaxHops: 30, TraceCount: 3, ProbesPerHop: 3,
			PerHopTimeout: 250 * time.Millisecond, Privileged: true})
		cancel()
		if err != nil {
			t.Fatalf("discovery %d: %v", round, err)
		}
		if !hopWithNonDestinationResponse(p, 1, target) || !hopWithNonDestinationResponse(p, 2, target) || !p.DestinationReached {
			t.Fatalf("discovery %d lost a router or the target (rate-limited replies): %+v", round, p.Hops)
		}
	}
}

// assertForwardingLossFree checks every responder of a loss-free fixture path
// reports forwarding loss, and that it is zero.
func assertForwardingLossFree(t *testing.T, p *Path) {
	t.Helper()
	for _, h := range p.Hops {
		for _, n := range h.Nodes {
			if n.Sent < 3 || n.ForwardingLossRatio == nil || *n.ForwardingLossRatio != 0 {
				t.Fatalf("hop %d %s: sent %d, forwarding loss %v; want 3+ probes and 0", h.TTL, n.IP, n.Sent, n.ForwardingLossRatio)
			}
		}
	}
}

func hopWithNonDestinationResponse(p *Path, ttl int, target string) bool {
	return hopWithResponse(p, ttl, func(n HopNode) bool { return n.IP != "" && n.IP != target })
}

func hopWithIPResponse(p *Path, ttl int, ip string) bool {
	return hopWithResponse(p, ttl, func(n HopNode) bool { return n.IP == ip })
}

func hopWithResponse(p *Path, ttl int, match func(HopNode) bool) bool {
	for _, h := range p.Hops {
		if h.TTL != ttl {
			continue
		}
		for _, n := range h.Nodes {
			if n.Received > 0 && match(n) {
				return true
			}
		}
	}
	return false
}
