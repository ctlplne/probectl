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

// TestConversationsReadOneTenantFromClickHouse (FX-48, F43): on the real
// store, through the tenant-scoped reader, a tenant's flows group by source,
// destination and port; a redelivered batch counts once; another tenant's
// flows in the same span never appear; and a read over its limit is refused.
func TestConversationsReadOneTenantFromClickHouse(t *testing.T) {
	store := explorerIntegrationStore(t)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	red := fmt.Sprintf("probectl-fx48-seg-red-%d", time.Now().UnixNano())
	blue := red + "-blue"
	t.Cleanup(func() {
		cleanupExplorerFixtureTenant(t, store, red)
		cleanupExplorerFixtureTenant(t, store, blue)
	})
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	rows := pairHourRows(red, base)
	for _, batch := range [][]Row{rows, rows[:1], pairHourRows(blue, base)} { // the second is a redelivery
		if err := store.Insert(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	want := conversationWant(base)
	var got []Conversation
	var err error
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		got, err = store.Conversations(ctx, red, base, base.Add(2*time.Hour), 10)
		if (err == nil && reflect.DeepEqual(got, want)) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("red conversations = %+v (%v), want %+v", got, err, want)
	}
	if _, err := store.Conversations(ctx, red, base, base.Add(2*time.Hour), 1); !errors.Is(err, ErrGroupLimit) {
		t.Fatalf("over-limit read = %v, want ErrGroupLimit", err)
	}
	if other, err := store.Conversations(ctx, blue, base, base.Add(2*time.Hour), 10); err != nil || !reflect.DeepEqual(other, want) {
		t.Fatalf("blue conversations = %+v (%v); a tenant read another's flows or lost its own", other, err)
	}
}
