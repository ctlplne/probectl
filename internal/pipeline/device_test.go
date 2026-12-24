// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"maps"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/device"
	devicev1 "github.com/ctlplne/probectl/internal/gen/probectl/device/v1"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// TestDeviceConsumerEndToEnd: a published DeviceMetricBatch lands in the TSDB
// with the prefixed metric name and bounded labels.
func TestDeviceConsumerEndToEnd(t *testing.T) {
	b := bus.NewMemory()
	w := tsdb.NewMemory()
	c := NewDeviceConsumer(b, w, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()
	if !b.WaitForSubscribers(ctx, bus.DeviceMetricsTopic, 1) {
		t.Fatal("the device consumer never subscribed")
	}

	at := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	batch := &devicev1.DeviceMetricBatch{Metrics: []*devicev1.DeviceMetric{{
		TenantId: "t-a", AgentId: "a1", DeviceAddress: "192.0.2.1", DeviceName: "core-sw1",
		Source: "snmp", IfIndex: 1, IfName: "eth0",
		Name: "probectl.device.if.in.octets", Value: 1000, Unit: "octets",
		TimeUnixNano: at.UnixNano(),
	}}}
	value, err := proto.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(ctx, bus.DeviceMetricsTopic, []byte("t-a"), value); err != nil {
		t.Fatalf("publish: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		series := w.Query("probectl_device_if_in_octets", nil)
		if len(series) >= 1 {
			s := series[0]
			if s.Metric != "probectl_device_if_in_octets" {
				t.Fatalf("metric = %q", s.Metric)
			}
			if s.Labels["tenant_id"] != "t-a" || s.Labels["device"] != "192.0.2.1" ||
				s.Labels["if_name"] != "eth0" || s.Labels["source"] != "snmp" || s.Labels["if_index"] != "1" {
				t.Fatalf("labels = %+v", s.Labels)
			}
			if s.Value != 1000 || s.TimeMillis != at.UnixMilli() {
				t.Fatalf("sample = %+v", s)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("series never landed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Malformed payloads are dropped without wedging the consumer.
	_ = b.Publish(ctx, bus.DeviceMetricsTopic, []byte("t-a"), []byte("garbage"))
	time.Sleep(20 * time.Millisecond)
	if n := w.Len(); n != 1 {
		t.Fatalf("garbage changed the store: %d series", n)
	}
}

// TestAGoodPollAndAFailedOneAreOneSeries: only a poll that worked knows the device's name. An
// alert that a failed poll raised ends only when a good one writes to the same series.
func TestAGoodPollAndAFailedOneAreOneSeries(t *testing.T) {
	poll := func(name string, value float64) map[string]string {
		return DeviceMetricToSeries(&devicev1.DeviceMetric{TenantId: "t1", AgentId: "a1", DeviceAddress: "192.0.2.1", DeviceName: name,
			Source: device.SourceSNMP, Name: device.MetricReachable, Value: value}).Labels
	}
	good, failed := poll("edge-1", 1), poll("", 0)
	if !maps.Equal(good, failed) || good["device"] != "192.0.2.1" || good["agent_id"] != "a1" {
		t.Fatalf("a good poll writes %v and a failed one %v", good, failed)
	}
	// Everything else is only ever read from a device that answered, and keeps its name.
	load := DeviceMetricToSeries(&devicev1.DeviceMetric{TenantId: "t1", DeviceAddress: "192.0.2.1", DeviceName: "edge-1", Source: device.SourceSNMP, Name: "probectl.device.cpu.utilization"})
	if load.Labels["device_name"] != "edge-1" {
		t.Fatalf("labels %v", load.Labels)
	}
}
