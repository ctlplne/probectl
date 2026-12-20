// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"math"
	"sort"
	"time"
)

// mergeTraces combines per-flow traces into one multi-path Path: per-TTL ECMP
// branches (the distinct responders seen at that distance), the adjacency links
// observed within individual flows (each flow follows one stable path), and
// per-node RTT/loss + MPLS aggregates.
func mergeTraces(cfg Config, targetIP string, traces []flowTrace) *Path {
	p := &Path{
		Target: cfg.Target, TargetIP: targetIP, Mode: cfg.Mode,
		MaxHops: cfg.MaxHops, TraceCount: len(traces),
	}
	p.MeasurementFidelity = mergeFidelity(traces)

	if p.MeasurementFidelity != nil && p.MeasurementFidelity.HopVisibility == "full" {
		dscp := cfg.DSCP
		p.ProbeDSCP = &dscp
	}
	byTTL := map[int]map[string]*hopAgg{}
	linkSet := map[Link]bool{}
	maxTTL := 0

	for _, tr := range traces {
		persisting := persistingLoss(tr.hops)
		for i, ob := range tr.hops {
			if ob.ip == "" {
				continue // unresponsive at this TTL for this flow ("*")
			}
			if ob.ttl > maxTTL {
				maxTTL = ob.ttl
			}
			ips := byTTL[ob.ttl]
			if ips == nil {
				ips = map[string]*hopAgg{}
				byTTL[ob.ttl] = ips
			}
			a := ips[ob.ip]
			if a == nil {
				a = &hopAgg{}
				ips[ob.ip] = a
			}
			a.add(ob, persisting[i])
			if ob.ip == targetIP {
				p.DestinationReached = true
			}
			// Link to the immediately following hop in this flow, when it
			// responded (a gap leaves no link — adjacency across "*" is unknown).
			if i+1 < len(tr.hops) {
				if next := tr.hops[i+1]; next.ip != "" {
					linkSet[Link{TTL: ob.ttl, From: ob.ip, To: next.ip}] = true
				}
			}
		}
	}

	for ttl := 1; ttl <= maxTTL; ttl++ {
		ips := byTTL[ttl]
		if len(ips) == 0 {
			continue
		}
		hop := Hop{TTL: ttl}
		for _, ip := range sortedKeys(ips) {
			hop.Nodes = append(hop.Nodes, ips[ip].node(ip))
		}
		p.Hops = append(p.Hops, hop)
	}

	links := make([]Link, 0, len(linkSet))
	for l := range linkSet {
		links = append(links, l)
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].TTL != links[j].TTL {
			return links[i].TTL < links[j].TTL
		}
		if links[i].From != links[j].From {
			return links[i].From < links[j].From
		}
		return links[i].To < links[j].To
	})
	p.Links = links
	return p
}

// hopAgg is one responder at one TTL, across every flow that reached it.
type hopAgg struct {
	flows          int
	sent, received int
	rtts           []time.Duration
	mpls           []MPLSLabel
	quotedTTL      uint8
	// fwdLost is the forwarding-loss-weighted probe count: Σ sent×persisting loss.
	fwdLost float64
	// quotedTOS and quotedSrc hold while every flow's replies quoted the same.
	quotedTOS uint8
	tosOK     bool
	quotedSrc string
}

// add folds in one flow's observation of this responder.
func (a *hopAgg) add(ob hopObservation, persisting float64) {
	if a.flows == 0 {
		a.quotedTTL, a.quotedTOS, a.tosOK, a.quotedSrc = ob.quotedTTL, ob.quotedTOS, ob.tosOK, ob.quotedSrc
	} else {
		if a.quotedTTL != ob.quotedTTL {
			a.quotedTTL = 0
		}
		if !ob.tosOK || a.quotedTOS != ob.quotedTOS {
			a.tosOK = false
		}
		if a.quotedSrc != ob.quotedSrc {
			a.quotedSrc = ""
		}
	}
	a.flows++
	a.sent += ob.sent
	a.received += ob.received
	a.fwdLost += float64(ob.sent) * persisting
	a.rtts = append(a.rtts, ob.rtts...)
	if len(ob.mpls) > 0 && len(a.mpls) == 0 {
		a.mpls = ob.mpls
	}
}

// node is the merged responder.
func (a *hopAgg) node(ip string) HopNode {
	n := HopNode{IP: ip, Sent: a.sent, Received: a.received, MPLS: a.mpls, QuotedTTL: a.quotedTTL,
		QuotedSource: a.quotedSrc}
	if a.tosOK {
		tos := a.quotedTOS
		n.QuotedTOS = &tos
	}
	if a.sent > 0 {
		n.LossRatio = round(float64(a.sent-a.received)/float64(a.sent), 4)
		fwd := round(a.fwdLost/float64(a.sent), 4)
		n.ForwardingLossRatio = &fwd
	}
	if len(a.rtts) > 0 {
		n.RTTMinMs, n.RTTAvgMs, n.RTTMaxMs = rttStats(a.rtts)
	}
	return n
}

// persistingLoss returns, for each observation of one flow, the loss that is
// still there at every later hop of that flow that answered: the minimum
// response loss from that hop onward. Loss introduced on the path reaches every
// hop after it (their probes died first), while a router that only throttles
// its own ICMP replies loses nothing downstream, so its share is discounted.
// Unanswered hops carry no evidence either way and are skipped; the last hop
// that answered keeps its own loss, since nothing after it can confirm or
// discount it.
func persistingLoss(hops []hopObservation) []float64 {
	out := make([]float64, len(hops))
	carried := math.Inf(1)
	for i := len(hops) - 1; i >= 0; i-- {
		ob := hops[i]
		if ob.ip == "" || ob.sent == 0 {
			continue
		}
		own := float64(ob.sent-ob.received) / float64(ob.sent)
		carried = math.Min(carried, own)
		out[i] = carried
	}
	return out
}

func mergeFidelity(traces []flowTrace) *MeasurementFidelity {
	if len(traces) == 0 {
		return nil
	}
	receipts := make([]MeasurementFidelity, 0, len(traces))
	for _, trace := range traces {
		receipt := trace.fidelity
		// A merged receipt describes every contributing trace. If any trace is
		// legacy, incomplete, or from a schema version this binary does not
		// understand, keep the aggregate unknown instead of guessing.
		if receipt.Version != 1 ||
			receipt.ProbeTransport == "" ||
			receipt.AcquisitionMode == "" ||
			receipt.TimingSource == "" ||
			receipt.HopVisibility == "" {
			return nil
		}
		receipts = append(receipts, receipt)
	}
	first := receipts[0]
	out := &MeasurementFidelity{
		Version:              first.Version,
		ProbeTransport:       first.ProbeTransport,
		AcquisitionMode:      first.AcquisitionMode,
		TimingSource:         first.TimingSource,
		HopVisibility:        first.HopVisibility,
		KernelTimestamping:   first.KernelTimestamping,
		HardwareTimestamping: first.HardwareTimestamping,
	}
	for _, receipt := range receipts[1:] {
		if receipt.ProbeTransport != out.ProbeTransport {
			out.ProbeTransport = "mixed"
		}
		if receipt.AcquisitionMode != out.AcquisitionMode {
			out.AcquisitionMode = "mixed"
		}
		if receipt.TimingSource != out.TimingSource {
			out.TimingSource = "mixed"
		}
		if receipt.HopVisibility != out.HopVisibility {
			out.HopVisibility = "mixed"
		}
		// A merged receipt may claim a timestamp capability only when every
		// contributing trace actually used it.
		out.KernelTimestamping = out.KernelTimestamping && receipt.KernelTimestamping
		out.HardwareTimestamping = out.HardwareTimestamping && receipt.HardwareTimestamping
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func rttStats(rtts []time.Duration) (minMs, avgMs, maxMs float64) {
	mn, mx, sum := rtts[0], rtts[0], time.Duration(0)
	for _, d := range rtts {
		if d < mn {
			mn = d
		}
		if d > mx {
			mx = d
		}
		sum += d
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	return round(ms(mn), 3), round(ms(sum/time.Duration(len(rtts))), 3), round(ms(mx), 3)
}

func round(v float64, n int) float64 {
	p := math.Pow10(n)
	return math.Round(v*p) / p
}
