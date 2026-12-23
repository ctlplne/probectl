// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

type topStore interface {
	Insert(ctx context.Context, rows []Row) error
	TopTalkers(ctx context.Context, q TopQuery) ([]TopRow, error)
	TopSeries(ctx context.Context, q TopQuery, top []TopRow) ([]SeriesPoint, error)
}

// TestTrafficOfANetworkIsFoundByItsRange: a source or destination filter takes a network as well
// as one address, and the other tenant's traffic to the same network stays out of the answer.
func TestTrafficOfANetworkIsFoundByItsRange(t *testing.T) { proveNetworkFilters(t, NewMemory(), "mem") }

func proveNetworkFilters(t *testing.T, store topStore, mark string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Minute)
	own, other := mark+"-a", mark+"-b"
	flow := func(tenant, src, dst string, bytes uint64) Row {
		return Row{TenantID: tenant, AgentID: "agent", Exporter: "edge", Protocol: "udp", TS: now.Add(-time.Minute), StartTS: now.Add(-2 * time.Minute),
			SrcAddr: src, DstAddr: dst, SrcPort: 4000, DstPort: 53, Bytes: bytes, Packets: 1, BytesScaled: bytes, PacketsScaled: 1}
	}
	if err := store.Insert(t.Context(), []Row{
		flow(own, "198.51.100.7", "192.0.2.10", 700),
		flow(own, "198.51.100.8", "192.0.2.200", 800),
		flow(own, "198.51.100.9", "192.0.3.10", 900), // the next network
		flow(own, "2001:db8:1::7", "2001:db8:2::1", 100),
		flow(own, "198.51.100.5", "", 50), // a sender that hides the destination
		flow(other, "198.51.100.66", "192.0.2.10", 9_000),
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		field FilterField
		value string
		want  []string
	}{
		{FilterDst, "192.0.2.0/24", []string{"198.51.100.8", "198.51.100.7"}},
		{FilterDst, "192.0.2.77/24", []string{"198.51.100.8", "198.51.100.7"}}, // an address in it names the same network
		{FilterDst, "192.0.2.10/32", []string{"198.51.100.7"}},
		{FilterDst, "192.0.2.10", []string{"198.51.100.7"}},
		{FilterDst, "2001:db8:2::/48", []string{"2001:db8:1::7"}},
		{FilterDst, "0.0.0.0/0", []string{"198.51.100.9", "198.51.100.8", "198.51.100.7"}}, // no address is no IPv4 address
		{FilterSrc, "198.51.100.8/31", []string{"198.51.100.9", "198.51.100.8"}},
		{FilterSrc, "203.0.113.0/24", nil},
	} {
		q := TopQuery{TenantID: own, By: BySrc, Window: time.Hour, Now: now, Filters: []Filter{{Field: tc.field, Value: tc.value}}}
		rows, err := store.TopTalkers(t.Context(), q)
		if err != nil {
			t.Fatalf("%s in %s: %v", tc.field, tc.value, err)
		}
		var got []string
		for _, row := range rows {
			got = append(got, row.Key)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s in %s: %v, want %v", tc.field, tc.value, got, tc.want)
		}
		series, err := store.TopSeries(t.Context(), q, rows)
		if err != nil {
			t.Fatal(err)
		}
		for _, point := range series {
			if !slices.Contains(tc.want, point.Key) {
				t.Errorf("the chart of %s in %s draws %s", tc.field, tc.value, point.Key)
			}
		}
	}
	for _, value := range []string{"192.0.2.0/33", "192.0.2.0/", "/24", "shop.example/24", "192.0.2.0/24 OR 1=1"} {
		_, err := store.TopTalkers(t.Context(), TopQuery{TenantID: own, By: BySrc, Window: time.Hour, Now: now, Filters: []Filter{{Field: FilterDst, Value: value}}})
		if err == nil || !strings.Contains(err.Error(), "192.0.2.0/24 or 2001:db8::/32") {
			t.Errorf("%q must be refused with an example, got %v", value, err)
		}
	}
}
