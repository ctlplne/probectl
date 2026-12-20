// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import "sort"

// ChangeRemark is what one round's router quotes say about the probes' DSCP:
// whether a router on the way received them re-marked, where first, and as
// what. A round whose routers quoted nothing carries no remark evidence.
type ChangeRemark struct {
	Sent     uint8 `json:"sent"`
	Remarked bool  `json:"remarked"`
	TTL      int   `json:"ttl,omitempty"`
	Seen     uint8 `json:"seen,omitempty"`
}

// received is the DSCP the route's routers end up receiving.
func (r ChangeRemark) received() uint8 {
	if r.Remarked {
		return r.Seen
	}
	return r.Sent
}

// ChangeMTU is one round's path-MTU result: the largest probe the target
// answered, 0 when no large probe got through.
type ChangeMTU struct {
	Bytes int `json:"bytes"`
}

// DSCPChange is a confirmed change in what the routers receive of the probes'
// DSCP: Before and After are the DSCP received, Sent what the probes carried.
type DSCPChange struct {
	Sent   uint8 `json:"sent"`
	Before uint8 `json:"before"`
	After  uint8 `json:"after"`
	// TTL is the first hop that received After, when the probes are re-marked.
	TTL int `json:"ttl,omitempty"`
}

// Degraded reports whether the probes now lose their marking (or are
// re-marked to something else), rather than keeping it again.
func (d DSCPChange) Degraded() bool { return d.After != d.Sent }

// MTUChange is a confirmed change in the path MTU; 0 means no large probe
// got through.
type MTUChange struct {
	Before int `json:"before"`
	After  int `json:"after"`
}

// Degraded reports whether the path now carries less than it did.
func (m MTUChange) Degraded() bool { return m.After < m.Before }

// changeRemark reads the probes' DSCP from the routers' quotes, hop by hop.
func changeRemark(p *Path) *ChangeRemark {
	if p.ProbeDSCP == nil {
		return nil
	}
	hops := append([]Hop(nil), p.Hops...)
	sort.Slice(hops, func(i, j int) bool { return hops[i].TTL < hops[j].TTL })
	remark := &ChangeRemark{Sent: *p.ProbeDSCP}
	quoted := false
	for _, hop := range hops {
		for _, node := range hop.Nodes {
			if node.QuotedTOS == nil {
				continue
			}
			quoted = true
			if seen := *node.QuotedTOS >> 2; seen != remark.Sent && !remark.Remarked {
				remark.Remarked, remark.TTL, remark.Seen = true, hop.TTL, seen
			}
		}
	}
	if !quoted {
		return nil
	}
	return remark
}

func changeMTU(p *Path) *ChangeMTU {
	if p.MTU == nil {
		return nil
	}
	if !p.MTU.Reached {
		return &ChangeMTU{}
	}
	return &ChangeMTU{Bytes: p.MTU.Bytes}
}

// confirmDSCP confirms a change in what the routers receive: the two later
// rounds agree with each other and differ from the established one.
func confirmDSCP(before, first, latest *ChangeRemark) *DSCPChange {
	if before == nil || first == nil || latest == nil || before.Sent != first.Sent || first.Sent != latest.Sent {
		return nil
	}
	if first.received() != latest.received() || before.received() == latest.received() {
		return nil
	}
	change := &DSCPChange{Sent: latest.Sent, Before: before.received(), After: latest.received()}
	if latest.Remarked {
		change.TTL = latest.TTL
	}
	return change
}

// confirmMTU confirms a new path MTU both later rounds measured alike.
func confirmMTU(before, first, latest *ChangeMTU) *MTUChange {
	if before == nil || first == nil || latest == nil || first.Bytes != latest.Bytes || before.Bytes == latest.Bytes {
		return nil
	}
	return &MTUChange{Before: before.Bytes, After: latest.Bytes}
}

// RoutingLoop is an address a route reaches more than once.
type RoutingLoop struct {
	IP   string `json:"ip"`
	TTLs []int  `json:"ttls"`
}

// RoutingLoops finds the addresses a route comes back to: reached again at
// least two hops later, with the observed links leading from the first visit
// to the later one (or, without links, one responder at every hop between).
// Unequal equal-cost branches put one router at two distances without their
// links joining that way, and a router answering two adjacent hops is not a
// loop. The target itself is never counted. The graph uses the same rule.
func RoutingLoops(p *Path) []RoutingLoop {
	seen, widths := map[string][]int{}, map[int]int{}
	for _, hop := range p.Hops {
		widths[hop.TTL] = len(hop.Nodes)
		for _, node := range hop.Nodes {
			if node.IP != p.TargetIP && node.IP != "" {
				seen[node.IP] = append(seen[node.IP], hop.TTL)
			}
		}
	}
	type step struct {
		ttl int
		ip  string
	}
	next := map[step][]step{}
	for _, l := range p.Links {
		from := step{l.TTL, l.From}
		next[from] = append(next[from], step{l.TTL + 1, l.To})
	}
	reach := func(start step) map[step]bool {
		found, queue := map[step]bool{start: true}, []step{start}
		for len(queue) > 0 {
			at := queue[0]
			queue = queue[1:]
			for _, to := range next[at] {
				if !found[to] {
					found[to] = true
					queue = append(queue, to)
				}
			}
		}
		return found
	}
	singleFile := func(from, to int) bool {
		for ttl := from; ttl <= to; ttl++ {
			if widths[ttl] != 1 {
				return false
			}
		}
		return true
	}
	var loops []RoutingLoop
	for ip, list := range seen {
		ttls := distinctSorted(list)
		if len(ttls) < 2 {
			continue
		}
		first := ttls[0]
		var reached map[step]bool
		if len(p.Links) > 0 {
			reached = reach(step{first, ip})
		}
		loop := RoutingLoop{IP: ip, TTLs: []int{first}}
		for _, ttl := range ttls[1:] {
			if ttl >= first+2 && (reached != nil && reached[step{ttl, ip}] || reached == nil && singleFile(first, ttl)) {
				loop.TTLs = append(loop.TTLs, ttl)
			}
		}
		if len(loop.TTLs) > 1 {
			loops = append(loops, loop)
		}
	}
	sort.Slice(loops, func(i, j int) bool {
		if loops[i].TTLs[0] != loops[j].TTLs[0] {
			return loops[i].TTLs[0] < loops[j].TTLs[0]
		}
		return loops[i].IP < loops[j].IP
	})
	return loops
}

func distinctSorted(values []int) []int {
	out := append([]int(nil), values...)
	sort.Ints(out)
	unique := out[:0]
	for _, v := range out {
		if len(unique) == 0 || unique[len(unique)-1] != v {
			unique = append(unique, v)
		}
	}
	return unique
}
