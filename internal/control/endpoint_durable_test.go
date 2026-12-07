// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/endpoint"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store/endpointstore"
)

type endpointTestBinding map[[2]string]bool

func (b endpointTestBinding) Verify(_ context.Context, tenant, agent string) error {
	if b[[2]string{tenant, agent}] {
		return nil
	}
	return pipeline.ErrTenantNotBound
}

type endpointCaptureBus struct {
	published []bus.Message
	fail      error
}

func (b *endpointCaptureBus) Publish(_ context.Context, topic string, key, value []byte) error {
	if b.fail != nil {
		return b.fail
	}
	b.published = append(b.published, bus.Message{Topic: topic, Key: key, Value: value})
	return nil
}
func (b *endpointCaptureBus) PublishDurable(ctx context.Context, topic string, key, value []byte) error {
	return b.Publish(ctx, topic, key, value)
}
func (*endpointCaptureBus) Subscribe(context.Context, string, string, bus.Handler) error { return nil }
func (*endpointCaptureBus) Close() error                                                 { return nil }

type failingEndpointStore struct{ endpointstore.Store }

func (failingEndpointStore) Insert(context.Context, []endpointstore.Event) error {
	return errors.New("clickhouse unavailable")
}

func TestEndpointDurableConsumerIsolation(t *testing.T) {
	ctx := context.Background()
	durable := endpointstore.NewMemory()
	repo := endpoint.NewRepository(durable, endpoint.NewSnapshotStore(0))
	consumer := NewEndpointEventConsumer(&endpointCaptureBus{}, repo, slog.New(slog.NewTextHandler(io.Discard, nil))).
		WithTenantBinding(endpointTestBinding{{"tenant-a", "agent-a"}: true})

	message := func(tenant string) bus.Message {
		value, err := proto.Marshal(&resultv1.Result{
			TenantId: tenant, AgentId: "agent-a", CanaryType: endpoint.TypeWiFi,
			ServerAddress: tenant + "-ssid", Success: true, StartTimeUnixNano: time.Now().UnixNano(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return bus.Message{Topic: bus.EndpointResultsTopic, Key: []byte(tenant), Value: value}
	}

	// Agent A is registered only to tenant A: a payload claiming B must reach
	// neither tenant partition.
	if err := consumer.handleLane(ctx, message("tenant-b"), ""); err != nil {
		t.Fatal(err)
	}
	if rows, _ := durable.Latest(ctx, "tenant-b"); len(rows) != 0 {
		t.Fatalf("forged tenant persisted: %+v", rows)
	}
	if err := consumer.handleLane(ctx, message("tenant-a"), ""); err != nil {
		t.Fatal(err)
	}
	rows, err := durable.Latest(ctx, "tenant-a")
	if err != nil || len(rows) != 1 || rows[0].AgentID != "agent-a" {
		t.Fatalf("authoritative tenant write rows=%+v err=%v", rows, err)
	}
}

func TestEndpointDurableConsumerPreservesSourceLaneInDLQ(t *testing.T) {
	ctx := context.Background()
	deadletters := &endpointCaptureBus{}
	repo := endpoint.NewRepository(failingEndpointStore{Store: endpointstore.NewMemory()}, endpoint.NewSnapshotStore(0))
	consumer := NewEndpointEventConsumer(deadletters, repo, nil).
		WithTenantBinding(endpointTestBinding{{"tenant-a", "agent-a"}: true})
	consumer.retries = 0
	value, _ := proto.Marshal(&resultv1.Result{
		TenantId: "tenant-a", AgentId: "agent-a", CanaryType: endpoint.TypeWiFi,
		StartTimeUnixNano: time.Now().UnixNano(),
	})
	nsTopic, err := bus.TopicFor("t-acme", bus.EndpointResultsTopic)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		source, tenant, wantDLQ string
	}{
		{bus.EndpointResultsTopic, "", bus.DeadLetterResultsTopic + ".endpoint"},
		{nsTopic, "tenant-a", "probectl.t-acme.deadletter.results.endpoint"},
	} {
		deadletters.published = nil
		msg := bus.Message{Topic: tc.source, Key: []byte("tenant-a"), Value: value}
		if err := consumer.handleLane(ctx, msg, tc.tenant); err != nil {
			t.Fatalf("durable failure with working DLQ should be handled on %s: %v", tc.source, err)
		}
		if len(deadletters.published) != 1 || deadletters.published[0].Topic != tc.wantDLQ ||
			string(deadletters.published[0].Value) != string(value) {
			t.Fatalf("original endpoint protobuf left %s for wrong lane: %+v", tc.source, deadletters.published)
		}
		if source, ok := bus.SourceTopicForDeadLetter(tc.wantDLQ); !ok || source != tc.source {
			t.Fatalf("DLQ replay from %s routes to %s, ok=%t; want %s", tc.wantDLQ, source, ok, tc.source)
		}
	}
	msg := bus.Message{Topic: bus.EndpointResultsTopic, Key: []byte("tenant-a"), Value: value}
	deadletters.fail = errors.New("broker down")
	if err := consumer.handleLane(ctx, msg, ""); !errors.Is(err, bus.ErrDeadLetterUnavailable) {
		t.Fatalf("store + DLQ failure must keep the source pending: %v", err)
	}
	deadletters.fail = nil
	deadletters.published = nil
	msg.Topic = "probectl.unknown.results"
	if err := consumer.handleLane(ctx, msg, ""); err == nil || len(deadletters.published) != 0 {
		t.Fatal("unknown source topic must leave the offset uncommitted without publishing")
	}
}
