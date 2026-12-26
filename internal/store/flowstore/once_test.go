// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// onceCase is a network whose routers report its traffic. sent is what really went over it.
type onceCase struct {
	name  string
	rows  func(tenant string, end time.Time) []Row
	sent  uint64
	about uint64 // sampled routers know it about: this many percent of sent
	seen  uint64 // how many routers report the largest pair
	// These parts of sent come without addresses and without ports. Who asks for either does not get them.
	nameless, portless uint64
}

// reports are the records of routers that all see one connection: one a minute each, over the minutes from to until
// before end. No two routers have the same clock, and the packets that one of them has not told yet come later.
func reports(tenant string, end time.Time, from, until int, c Row, perMinute uint64, routers ...string) []Row {
	var out []Row
	for n, router := range routers {
		for minute := from; minute > until; minute-- {
			r := c
			r.TenantID, r.Exporter, r.AgentID, r.Protocol, r.Transport = tenant, router, "collector", "ipfix", "tcp"
			r.TS = end.Add(-time.Duration(minute)*time.Minute + time.Duration(n*17+5)*time.Second)
			r.StartTS = r.TS.Add(-time.Minute)
			r.Bytes, r.Packets, r.BytesScaled, r.PacketsScaled, r.Sampling = perMinute, perMinute/1000, perMinute, perMinute/1000, 1
			out = append(out, r)
		}
	}
	return out
}

func between(src, dst string, srcPort, dstPort uint16) Row {
	return Row{SrcAddr: src, DstAddr: dst, SrcPort: srcPort, DstPort: dstPort, SrcASName: "office", DstASName: "center", DstASN: 64500, SrcASN: 64501}
}

func onceCases() []onceCase {
	backup := between("10.22.0.30", "10.20.0.30", 40000, 873)
	return []onceCase{
		{name: "two routers in a row", sent: 60 * 100_000_000, seen: 2, rows: func(tenant string, end time.Time) []Row {
			return reports(tenant, end, 60, 0, backup, 100_000_000, "r-b", "r-dc")
		}},
		{name: "three in a row, and people who use the web", sent: 60*100_000_000 + 40*60*50_000, seen: 3, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 0, backup, 100_000_000, "r-a", "r-b", "r-dc")
			for i := range 40 {
				rows = append(rows, reports(tenant, end, 60, 0, between(fmt.Sprintf("10.22.0.%d", 100+i%7), "203.0.113.10", uint16(50000+i), 443), 50_000, "r-b", "r-dc")...)
			}
			return rows
		}},
		// Two routers at the edge, and each connection takes one of them.
		{name: "two routers that share the load", sent: 64 * 60 * 1_000_000, seen: 2, rows: func(tenant string, end time.Time) []Row {
			var rows []Row
			for i := range 64 {
				rows = append(rows, reports(tenant, end, 60, 0, between("10.20.0.5", "198.51.100.7", uint16(30000+i), 443), 1_000_000, []string{"edge-1", "edge-2"}[i%2])...)
			}
			return rows
		}},
		{name: "two that share the load behind one that sees all", sent: 64 * 60 * 1_000_000, seen: 3, rows: func(tenant string, end time.Time) []Row {
			var rows []Row
			for i := range 64 {
				rows = append(rows, reports(tenant, end, 60, 0, between("10.20.0.5", "198.51.100.7", uint16(30000+i), 443), 1_000_000, "core", []string{"edge-1", "edge-2"}[i%2])...)
			}
			return rows
		}},
		// The way over r-dc breaks after half an hour, and the traffic goes over r-x.
		{name: "the way changes", sent: 60 * 100_000_000, seen: 3, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 0, backup, 100_000_000, "r-b")
			rows = append(rows, reports(tenant, end, 60, 30, backup, 100_000_000, "r-dc")...)
			return append(rows, reports(tenant, end, 30, 0, backup, 100_000_000, "r-x")...)
		}},
		// r-dc sees all of the pair until the way changes, so it comes first, and says nothing after that.
		{name: "the busiest router falls silent", sent: 60 * 100_000_000, seen: 4, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 20, backup, 100_000_000, "r-b", "r-dc")
			return append(rows, reports(tenant, end, 20, 0, backup, 100_000_000, "r-c", "r-x")...)
		}},
		{name: "one router that reports to two collectors", sent: 60 * 100_000_000, seen: 1, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 0, backup, 100_000_000, "r-b")
			for _, r := range rows[:60] {
				r.AgentID = "second-collector"
				rows = append(rows, r)
			}
			return rows
		}},
		// Routers that add up what they report leave out what would tell whether they mean the same traffic.
		{name: "two routers that name no addresses", sent: 2 * 60 * 1_000_000, nameless: 2 * 60 * 1_000_000, portless: 2 * 60 * 1_000_000, rows: func(tenant string, end time.Time) []Row {
			return reports(tenant, end, 60, 0, Row{SrcASN: 64501, DstASN: 64500, SrcASName: "office", DstASName: "center"}, 1_000_000, "edge-1", "edge-2")
		}},
		{name: "two routers that name no ports", sent: 2 * 60 * 1_000_000, portless: 2 * 60 * 1_000_000, seen: 2, rows: func(tenant string, end time.Time) []Row {
			return reports(tenant, end, 60, 0, between("10.20.0.5", "198.51.100.7", 0, 0), 1_000_000, "edge-1", "edge-2")
		}},
		// A tunnel has no ports, and is one connection all the same.
		{name: "a tunnel past two routers", sent: 60 * 1_000_000, portless: 60 * 1_000_000, seen: 2, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 0, between("192.0.2.1", "198.51.100.1", 0, 0), 1_000_000, "r-b", "r-dc")
			for i := range rows {
				rows[i].Transport = "50"
			}
			return rows
		}},
		// In a row by what else they report, and some of it without addresses.
		{name: "two in a row that leave some addresses out", sent: 60*100_000_000 + 2*60*5_000, nameless: 2 * 60 * 5_000, portless: 2 * 60 * 5_000, seen: 2, rows: func(tenant string, end time.Time) []Row {
			rows := reports(tenant, end, 60, 0, backup, 100_000_000, "r-b", "r-dc")
			return append(rows, reports(tenant, end, 60, 0, Row{SrcASN: 64501, DstASN: 64500, SrcASName: "office", DstASName: "center"}, 5_000, "r-b", "r-dc")...)
		}},
		// Each router picks one packet in a thousand for itself. Large transfers are among the picks of both, and
		// thousands of small ones only here or there.
		{name: "two in a row that sample", sent: 0, about: 6, seen: 2, rows: func(tenant string, end time.Time) []Row {
			rows, _ := sampledReports(tenant, end)
			return rows
		}},
	}
}

func sampledReports(tenant string, end time.Time) (rows []Row, sent uint64) {
	const nth, size = 1000, 1400
	dice := rand.New(rand.NewPCG(7, 11)) //nolint:gosec // a test needs the same dice every time
	for i := range 2100 {
		packets, src := 300, fmt.Sprintf("10.22.%d.%d", i%4, i%200)
		if i < 100 {
			packets, src = 400_000, fmt.Sprintf("10.22.9.%d", i%5)
		}
		sent += uint64(packets) * size
		for n, router := range []string{"r-b", "r-dc"} {
			picked := 0
			for range packets / 100 { // a hundred packets at a time
				if dice.IntN(nth) < 100 {
					picked++
				}
			}
			if picked == 0 {
				continue
			}
			r := between(src, "10.20.0.30", uint16(20000+i), 443)
			r.TenantID, r.Exporter, r.AgentID, r.Protocol, r.Transport = tenant, router, "collector", "sflow5", "tcp"
			r.TS = end.Add(-time.Duration(i%55+1)*time.Minute + time.Duration(n)*time.Second)
			r.StartTS, r.Sampling = r.TS, nth
			r.Packets, r.Bytes = uint64(picked), uint64(picked)*size
			r.PacketsScaled, r.BytesScaled = r.Packets*nth, r.Bytes*nth
			rows = append(rows, r)
		}
	}
	return rows, sent
}

func onceQuestion(tenant, by string, end time.Time) TopQuery {
	return TopQuery{TenantID: tenant, By: by, Window: 61 * time.Minute, Now: end, Limit: 1000, Bucket: time.Minute}
}

func sumOf(rows []TopRow) (bytes uint64) {
	for _, r := range rows {
		bytes += r.Bytes
	}
	return bytes
}

func near(got, want, percent uint64) bool {
	return got <= want+want*percent/100 && got+want*percent/100 >= want
}

// checkOnce asks a store for the traffic of each network in every way there is.
func checkOnce(t *testing.T, open func(t *testing.T, tenant string, rows []Row) Store) {
	end := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	for i, c := range onceCases() {
		t.Run(c.name, func(t *testing.T) {
			tenant := fmt.Sprintf("probectl-once-%d-%d", time.Now().UnixNano(), i)
			rows := c.rows(tenant, end)
			if c.about != 0 {
				_, c.sent = sampledReports(tenant, end)
			}
			store := open(t, tenant, append(rows, reports(tenant+"-neighbor", end, 60, 0, between("10.22.0.30", "10.20.0.30", 40000, 873), 7, "r-b", "r-dc")...))
			for _, by := range []string{BySrc, ByDst, ByPair, ByPort, BySrcASN, ByDstASN, ByASName, ByProtocol} {
				q, sent := onceQuestion(tenant, by, end), c.sent
				switch by {
				case BySrc, ByDst, ByPair:
					sent -= c.nameless
				case ByPort:
					sent -= c.portless
				}
				top, err := store.TopTalkers(t.Context(), q)
				if err != nil {
					t.Fatal(err)
				}
				if got := sumOf(top); !near(got, sent, c.about) {
					t.Errorf("by %s: %d bytes, and %d were sent", by, got, sent)
				}
				series, err := store.TopSeries(t.Context(), q, top)
				if err != nil {
					t.Fatal(err)
				}
				var drawn uint64
				for _, p := range series {
					drawn += p.Bytes
				}
				if want := sumOf(top[:min(len(top), seriesKeyLimit(top))]); drawn != want {
					t.Errorf("by %s: the chart draws %d bytes, and the table beside it has %d", by, drawn, want)
				}
				if by == ByPair && c.seen != 0 && (len(top) == 0 || top[0].ExporterCount != c.seen) {
					t.Errorf("the largest pairs are %+v, and %d routers report the first one", top[:min(len(top), 2)], c.seen)
				}
			}
			// What each router reported, for those who ask for that.
			reported, nameless := map[string]uint64{}, map[string]uint64{}
			for _, r := range rows {
				reported[r.Exporter] += r.BytesScaled
				if r.SrcAddr == "" {
					nameless[r.Exporter] += r.BytesScaled
				}
			}
			routers, err := store.TopTalkers(t.Context(), onceQuestion(tenant, ByExporter, end))
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range routers {
				if r.Bytes != reported[r.Key] {
					t.Errorf("router %s: %d bytes, and it reported %d", r.Key, r.Bytes, reported[r.Key])
				}
				q := onceQuestion(tenant, ByPair, end)
				q.Filters = []Filter{{Field: FilterExporter, Value: r.Key}}
				if own, err := store.TopTalkers(t.Context(), q); err != nil || sumOf(own) != reported[r.Key]-nameless[r.Key] {
					t.Errorf("what router %s saw: %d bytes (%v), and it reported %d", r.Key, sumOf(own), err, reported[r.Key]-nameless[r.Key])
				}
			}
			if len(routers) != len(reported) {
				t.Errorf("%d routers, want %d", len(routers), len(reported))
			}
			if n, err := store.TopTalkers(t.Context(), onceQuestion(tenant+"-neighbor", ByPair, end)); err != nil || sumOf(n) != 60*7 {
				t.Errorf("the neighbor has %d bytes (%v)", sumOf(n), err)
			}
		})
	}
}

func memoryWith(t *testing.T, _ string, rows []Row) Store {
	t.Helper()
	store := NewMemory()
	if err := store.Insert(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestTrafficOverSeveralRoutersCountsOnce(t *testing.T) { checkOnce(t, memoryWith) }

// TestASiteIsAskedForWhatPassedIt: the copy from office B passes r-b there and then two routers of the data center.
// Each site had it once.
func TestASiteIsAskedForWhatPassedIt(t *testing.T) { checkOnceBySite(t, memoryWith) }

func checkOnceBySite(t *testing.T, open func(t *testing.T, tenant string, rows []Row) Store) {
	end := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	tenant := fmt.Sprintf("probectl-once-site-%d", time.Now().UnixNano())
	store := open(t, tenant, reports(tenant, end, 60, 0, between("10.22.0.30", "10.20.0.30", 40000, 873), 1_000_000, "r-b", "r-dc-1", "r-dc-2", "r-lab"))
	q := onceQuestion(tenant, BySite, end)
	q.Sites = map[string]string{"r-b": "Office B", "r-dc-1": "Data center", "r-dc-2": "Data center"}
	top, err := store.TopTalkers(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, r := range top {
		got[r.Key] = r.Bytes
	}
	for _, site := range []string{"Office B", "Data center", "r-lab"} {
		if got[site] != 60_000_000 {
			t.Errorf("%s had %d bytes of 60000000", site, got[site])
		}
	}
	q = onceQuestion(tenant, ByPair, end)
	q.Sites = map[string]string{"r-b": "Office B", "r-dc-1": "Data center", "r-dc-2": "Data center"}
	q.Filters = []Filter{{Field: FilterSite, Value: "Data center"}}
	if top, err := store.TopTalkers(t.Context(), q); err != nil || sumOf(top) != 60_000_000 {
		t.Errorf("the pairs of the data center: %d bytes of 60000000 (%v)", sumOf(top), err)
	}
}
