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

// conversationWant is what pairHourRows holds as conversations in [base, base+2h).
func conversationWant(base time.Time) []Conversation {
	return []Conversation{
		{Src: "10.0.1.5", Dst: "10.0.2.7", DstPort: 443, Flows: 2, Bytes: 1500, First: base.Add(5 * time.Minute), Last: base.Add(40 * time.Minute)},
		{Src: "10.0.1.5", Dst: "203.0.113.9", DstPort: 443, Flows: 1, Bytes: 70, First: base.Add(70 * time.Minute), Last: base.Add(70 * time.Minute)},
	}
}

// TestConversationsGroupOneTenantsFlows (FX-48, F43): the in-memory store
// groups one tenant's flows by source, destination and port in [from, to),
// earliest first, counting records and their bytes, never reading another
// tenant, and refuses a read over its limit.
func TestConversationsGroupOneTenantsFlows(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	store := NewMemory()
	if err := store.Insert(ctx, append(pairHourRows("red", base), pairHourRows("blue", base.Add(-time.Hour))...)); err != nil {
		t.Fatal(err)
	}
	reader, ok := ConversationReaderOf(store)
	if !ok {
		t.Fatal("the memory store does not read conversations")
	}
	got, err := reader.Conversations(ctx, "red", base, base.Add(2*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if want := conversationWant(base); !reflect.DeepEqual(got, want) {
		t.Fatalf("conversations = %+v, want %+v", got, want)
	}
	if _, err := reader.Conversations(ctx, "red", base, base.Add(2*time.Hour), 1); !errors.Is(err, ErrGroupLimit) {
		t.Fatalf("over-limit read = %v, want ErrGroupLimit", err)
	}
	if _, err := reader.Conversations(ctx, "", base, base.Add(time.Hour), 10); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("unscoped read = %v, want ErrNoTenant", err)
	}
}
