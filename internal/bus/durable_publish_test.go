// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
)

type unconfirmedBus struct{ Bus }

func TestDurablePublishRefusesUnconfirmedBus(t *testing.T) {
	if err := PublishDurable(t.Context(), unconfirmedBus{Bus: NewMemory()}, DeadLetterFlowTopic,
		TenantKey("tenant-a", "agent"), []byte("original")); err == nil {
		t.Fatal("DLQ publish accepted a transport with no per-record confirmation")
	}
}

func TestMemoryDurablePublishRefusesVolatileConfirmation(t *testing.T) {
	m := NewMemory()
	defer m.Close()
	if err := PublishDurable(t.Context(), m, DeadLetterFlowTopic,
		TenantKey("tenant-a", "agent"), []byte("original")); err == nil {
		t.Fatal("in-memory delivery claimed broker durability for a dead letter")
	}
}

func TestKafkaDurablePublishWaitsForBrokerAck(t *testing.T) {
	cluster, err := kfake.NewCluster(kfake.SeedTopics(1, DeadLetterFlowTopic))
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close()
	b, err := NewKafka(cluster.ListenAddrs(), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := PublishDurable(ctx, b, DeadLetterFlowTopic, TenantKey("tenant-a", "agent"), []byte("original")); err != nil {
		t.Fatal("broker did not confirm the DLQ record:", err)
	}
	if st := b.Stats(); st.Produced != 1 || st.Failed != 0 {
		t.Fatalf("confirmed publish not counted: %+v", st)
	}
}

func TestKafkaDurablePublishRefusesUnavailableBroker(t *testing.T) {
	b, err := NewKafka([]string{"127.0.0.1:1"}, 8, kgo.RetryTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := PublishDurable(ctx, b, DeadLetterFlowTopic, TenantKey("tenant-a", "agent"), []byte("original")); err == nil {
		t.Fatal("unavailable broker confirmed a DLQ record")
	}
}
