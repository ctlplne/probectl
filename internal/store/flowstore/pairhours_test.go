// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// pairHourRows is one tenant's flows across two hours plus one at the end of
// the read, which the half-open window leaves out.
func pairHourRows(tenant string, base time.Time) []Row {
	at := func(r Row, ts time.Time, src, dst string, scaled, raw uint64) Row {
		r.TS, r.StartTS, r.SrcAddr, r.DstAddr, r.BytesScaled, r.Bytes = ts, ts.Add(-time.Second), src, dst, scaled, raw
		r.SrcPort++ // a distinct flow, not a redelivery
		return r
	}
	r := explorerFixtureRow(tenant)
	first := at(r, base.Add(5*time.Minute), "10.0.1.5", "10.0.2.7", 1000, 10)
	second := at(first, base.Add(40*time.Minute), "10.0.1.5", "10.0.2.7", 500, 5)
	unscaled := at(second, base.Add(70*time.Minute), "10.0.1.5", "203.0.113.9", 0, 70)
	edge := at(unscaled, base.Add(2*time.Hour), "10.0.1.5", "10.0.2.7", 9000, 90)
	return []Row{first, second, unscaled, edge}
}

// TestPairHoursGroupsOneTenantPerHour (FX-48, F41): the in-memory store
// groups one tenant's flows by source, destination and hour in [from, to),
// oldest first, counts raw bytes where no scaled bytes were stored, never
// reads another tenant, and refuses a read over its limit.
func TestPairHoursGroupsOneTenantPerHour(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	store := NewMemory()
	blue := explorerFixtureRow("blue")
	blue.TS, blue.SrcAddr, blue.DstAddr, blue.BytesScaled = base.Add(10*time.Minute), "10.0.1.5", "10.0.2.7", 9999
	if err := store.Insert(ctx, append(pairHourRows("red", base), blue)); err != nil {
		t.Fatal(err)
	}
	reader, ok := PairHourReaderOf(store)
	if !ok {
		t.Fatal("the memory store does not read pair-hours")
	}
	got, err := reader.PairHours(ctx, "red", base, base.Add(2*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []PairHour{
		{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: base, Bytes: 1500},
		{Src: "10.0.1.5", Dst: "203.0.113.9", Hour: base.Add(time.Hour), Bytes: 70},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pair-hours = %+v, want %+v", got, want)
	}
	if _, err := reader.PairHours(ctx, "red", base, base.Add(2*time.Hour), 1); !errors.Is(err, ErrGroupLimit) {
		t.Fatalf("over-limit read = %v, want ErrGroupLimit", err)
	}
	if _, err := reader.PairHours(ctx, "", base, base.Add(time.Hour), 10); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("unscoped read = %v, want ErrNoTenant", err)
	}
	if _, err := reader.PairHours(ctx, "red", base, base, 10); err == nil {
		t.Fatal("an empty span was accepted")
	}
}
