// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// TestPairHoursReadOneTenantFromClickHouse (FX-48, F41): on the real store,
// through the tenant-scoped reader, a tenant's flows group by source,
// destination and hour; a redelivered batch counts once; another tenant's
// flows in the same hours never appear; and a read over its limit is refused
// rather than truncated.
func TestPairHoursReadOneTenantFromClickHouse(t *testing.T) {
	store := explorerIntegrationStore(t)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	red := fmt.Sprintf("probectl-fx48-cost-red-%d", time.Now().UnixNano())
	blue := red + "-blue"
	t.Cleanup(func() {
		cleanupExplorerFixtureTenant(t, store, red)
		cleanupExplorerFixtureTenant(t, store, blue)
	})
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	rows := pairHourRows(red, base)
	if err := store.Insert(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := store.Insert(ctx, rows[:1]); err != nil { // a redelivered batch
		t.Fatal(err)
	}
	other := pairHourRows(blue, base)
	for i := range other {
		other[i].BytesScaled *= 7
	}
	if err := store.Insert(ctx, other); err != nil {
		t.Fatal(err)
	}
	want := []PairHour{
		{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: base, Bytes: 1500},
		{Src: "10.0.1.5", Dst: "203.0.113.9", Hour: base.Add(time.Hour), Bytes: 70},
	}
	var got []PairHour
	var err error
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		got, err = store.PairHours(ctx, red, base, base.Add(2*time.Hour), 10)
		if (err == nil && reflect.DeepEqual(got, want)) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("red pair-hours = %+v (%v), want %+v", got, err, want)
	}
	if _, err := store.PairHours(ctx, red, base, base.Add(2*time.Hour), 1); !errors.Is(err, ErrGroupLimit) {
		t.Fatalf("over-limit read = %v, want ErrGroupLimit", err)
	}
	blueRows, err := store.PairHours(ctx, blue, base, base.Add(2*time.Hour), 10)
	if err != nil || len(blueRows) != 2 || blueRows[0].Bytes != 1500*7 {
		t.Fatalf("blue pair-hours = %+v (%v); a tenant read another's flows or lost its own", blueRows, err)
	}
}
