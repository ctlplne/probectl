// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"context"
	"math"
	"net"
	"reflect"
	"testing"
	"time"
)

// scriptedProbe answers walkWindows' windows from a script of which TTLs
// respond (and which one is the destination), recording each window asked for.
func scriptedProbe(obs []hopObservation, answers map[int]bool, destination int, windows *[][2]int) func(int, int) {
	return func(start, end int) {
		*windows = append(*windows, [2]int{start, end})
		for ttl := start; ttl <= end; ttl++ {
			obs[ttl].sent = 3
			if answers[ttl] || ttl >= destination && destination > 0 {
				obs[ttl].received = 3
				obs[ttl].ip = "192.0.2.1"
				obs[ttl].final = destination > 0 && ttl >= destination
			}
		}
	}
}

func TestWalkWindows(t *testing.T) {
	cases := []struct {
		name        string
		raw         bool
		answers     []int
		destination int
		wantEnd     int
		wantWindows [][2]int
	}{
		{"stops at the destination inside the first window", true, []int{1, 2}, 3, 3, [][2]int{{1, 8}}},
		{"steps over a silent stretch shorter than the gap limit", true, []int{1, 2}, 10, 10, [][2]int{{1, 8}, {9, 16}}},
		{"gives up after the gap limit when nothing else answers", true, []int{1, 2, 3}, 0, 3, [][2]int{{1, 8}, {9, 16}}},
		{"ends at the last hop that answered when the destination stays silent", true, []int{1, 2, 3, 4, 5}, 0, 5, [][2]int{{1, 8}, {9, 16}}},
		{"keeps walking without a raw socket, where only the destination can answer", false, nil, 20, 20, [][2]int{{1, 8}, {9, 16}, {17, 24}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Target: "192.0.2.9", MaxHops: 30}
			if err := cfg.normalize(); err != nil {
				t.Fatal(err)
			}
			obs := make([]hopObservation, cfg.MaxHops+1)
			answers := map[int]bool{}
			for _, ttl := range tc.answers {
				answers[ttl] = true
			}
			var windows [][2]int
			end := walkWindows(context.Background(), cfg, tc.raw, obs, scriptedProbe(obs, answers, tc.destination, &windows))
			if end != tc.wantEnd || !reflect.DeepEqual(windows, tc.wantWindows) {
				t.Fatalf("walk ended at %d after windows %v; want %d after %v", end, windows, tc.wantEnd, tc.wantWindows)
			}
		})
	}
}

// A reply only counts when it answers this flow's probe to this target: two
// discoveries in one process share sequence numbers and flow ids, so the
// target address and the per-trace ICMP id are what keep them apart.
func TestProberMatchesOnlyItsOwnReplies(t *testing.T) {
	target := net.IPv4(203, 0, 113, 10).To4()
	raw := &icmpProber{raw: true, id: 0x4242, flow: 0xa001, target: target}
	datagram := &icmpProber{raw: false, id: 0x4242, flow: 0xa001, target: target}
	from := func(ip string) net.Addr { return &net.IPAddr{IP: net.ParseIP(ip)} }
	te := func(id, flow uint16, dst net.IP) icmpResponse {
		return icmpResponse{kind: respTimeExceeded, matchedQuote: true, origID: id, origSeq: 515, origFlow: flow, origDst: dst}
	}
	cases := []struct {
		name   string
		prober *icmpProber
		resp   icmpResponse
		from   net.Addr
		want   bool
	}{
		{"time exceeded quoting our probe", raw, te(0x4242, 0xa001, target), from("192.0.2.1"), true},
		{"time exceeded quoting a probe to another target", raw, te(0x4242, 0xa001, net.IPv4(198, 51, 100, 1)), from("192.0.2.1"), false},
		{"time exceeded from another trace's id", raw, te(0x4243, 0xa001, target), from("192.0.2.1"), false},
		{"time exceeded on another flow", raw, te(0x4242, 0xa112, target), from("192.0.2.1"), false},
		{"time exceeded on a datagram socket", datagram, te(0x4242, 0xa001, target), from("192.0.2.1"), false},
		{"echo reply from the target", raw, icmpResponse{kind: respEchoReply, echoID: 0x4242, echoSeq: 515}, from("203.0.113.10"), true},
		{"echo reply from another host", raw, icmpResponse{kind: respEchoReply, echoID: 0x4242, echoSeq: 515}, from("203.0.113.11"), false},
		{"echo reply with another trace's id", raw, icmpResponse{kind: respEchoReply, echoID: 0x4243, echoSeq: 515}, from("203.0.113.10"), false},
		{"datagram echo reply, id rewritten by the kernel", datagram, icmpResponse{kind: respEchoReply, echoID: 0x9999, echoSeq: 515}, &net.UDPAddr{IP: target}, true},
	}
	for _, tc := range cases {
		seq, ok := tc.prober.match(tc.resp, tc.from)
		if ok != tc.want || (ok && seq != 515) {
			t.Errorf("%s: match = (%d, %v), want %v", tc.name, seq, ok, tc.want)
		}
	}
}

func TestTraceICMPIDsDifferPerTrace(t *testing.T) {
	if a, b := traceICMPID(), traceICMPID(); a == b {
		t.Fatalf("two traces got the same ICMP id %#x", a)
	}
}

func lossy(ttl int, ip string, sent, received int) hopObservation {
	o := hopObservation{ttl: ttl, ip: ip, sent: sent, received: received}
	for i := 0; i < received; i++ {
		o.rtts = append(o.rtts, time.Duration(ttl)*time.Millisecond)
	}
	return o
}

func fwdLoss(t *testing.T, p *Path, ttl int, ip string) float64 {
	t.Helper()
	for _, n := range hopAt(p, ttl).Nodes {
		if n.IP == ip {
			if n.ForwardingLossRatio == nil {
				t.Fatalf("hop %d %s has no forwarding loss", ttl, ip)
			}
			return *n.ForwardingLossRatio
		}
	}
	t.Fatalf("hop %d has no responder %s", ttl, ip)
	return 0
}

// Forwarding loss keeps only the loss that is still there further along the
// same flows. A router that rate-limits its own replies is discounted; loss
// that starts on the path shows from where it starts onward.
func TestMergeForwardingLoss(t *testing.T) {
	const dst = "203.0.113.10"
	cases := []struct {
		name   string
		traces []flowTrace
		want   map[int]map[string]float64
	}{
		{
			name:   "a rate-limited router loses nothing downstream",
			traces: []flowTrace{{hops: []hopObservation{lossy(1, "10.0.0.1", 3, 3), lossy(2, "192.0.2.2", 3, 1), lossy(3, dst, 3, 3)}}},
			want:   map[int]map[string]float64{1: {"10.0.0.1": 0}, 2: {"192.0.2.2": 0}, 3: {dst: 0}},
		},
		{
			name:   "loss that starts at hop 2 carries to the destination",
			traces: []flowTrace{{hops: []hopObservation{lossy(1, "10.0.0.1", 3, 3), lossy(2, "192.0.2.2", 3, 2), lossy(3, dst, 3, 2)}}},
			want:   map[int]map[string]float64{1: {"10.0.0.1": 0}, 2: {"192.0.2.2": 0.3333}, 3: {dst: 0.3333}},
		},
		{
			name: "a silent hop is no evidence either way",
			traces: []flowTrace{{hops: []hopObservation{
				lossy(1, "10.0.0.1", 3, 3), {ttl: 2, sent: 3}, lossy(3, dst, 3, 1),
			}}},
			want: map[int]map[string]float64{1: {"10.0.0.1": 0}, 3: {dst: 0.6667}},
		},
		{
			name:   "the last hop that answered keeps its own loss",
			traces: []flowTrace{{hops: []hopObservation{lossy(1, "10.0.0.1", 3, 3), lossy(2, "192.0.2.2", 3, 2)}}},
			want:   map[int]map[string]float64{1: {"10.0.0.1": 0}, 2: {"192.0.2.2": 0.3333}},
		},
		{
			name: "a shared hop averages the flows through it by probes sent",
			traces: []flowTrace{
				{hops: []hopObservation{lossy(1, "10.0.0.1", 3, 3), lossy(2, "192.0.2.2", 3, 3), lossy(3, dst, 3, 3)}},
				{hops: []hopObservation{lossy(1, "10.0.0.1", 3, 3), lossy(2, "192.0.2.3", 3, 3), lossy(3, dst, 3, 1)}},
			},
			want: map[int]map[string]float64{1: {"10.0.0.1": 0}, 2: {"192.0.2.2": 0, "192.0.2.3": 0}, 3: {dst: 0.3333}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mergeTraces(Config{Target: dst, Mode: "icmp", MaxHops: 30}, dst, tc.traces)
			for ttl, byIP := range tc.want {
				for ip, want := range byIP {
					if got := fwdLoss(t, p, ttl, ip); math.Abs(got-want) > 1e-9 {
						t.Errorf("hop %d %s forwarding loss = %v, want %v", ttl, ip, got, want)
					}
				}
			}
		})
	}
}
