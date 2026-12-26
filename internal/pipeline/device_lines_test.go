// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"math"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/device"
	devicev1 "github.com/ctlplne/probectl/internal/gen/probectl/device/v1"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

type saidLines map[[3]string]float64

func (s saidLines) SpeedOf(_ context.Context, tenant, device, ifName, _ string) float64 {
	return s[[3]string{tenant, device, ifName}]
}

// TestALineIsAsFullAsItsSpeedSays: 13 Mbps are next to nothing for a port of 10 Gbps, and two thirds of a line of 20.
func TestALineIsAsFullAsItsSpeedSays(t *testing.T) {
	store := tsdb.NewMemory()
	c := NewDeviceConsumer(bus.NewMemory(), store, nil).WithLineSpeeds(saidLines{{"red", "192.0.2.1", "wan"}: 20})
	for _, tenant := range []string{"red", "blue"} {
		batch := &devicev1.DeviceMetricBatch{}
		for _, port := range []string{"wan", "lan"} {
			for name, value := range map[string]float64{device.MetricIfSpeedMbps: 10_000, device.MetricIfInBits: 1e6, device.MetricIfOutBits: 13e6, device.MetricIfUtilization: 0.13} {
				batch.Metrics = append(batch.Metrics, &devicev1.DeviceMetric{TenantId: tenant, AgentId: "a", DeviceAddress: "192.0.2.1", IfIndex: 3, IfName: port, Name: name, Value: value})
			}
		}
		// A share without the rate that it came from says nothing about the line.
		batch.Metrics = append(batch.Metrics, &devicev1.DeviceMetric{TenantId: tenant, AgentId: "a", DeviceAddress: "192.0.2.9", IfIndex: 3, IfName: "wan", Name: device.MetricIfUtilization, Value: 50})
		raw, err := proto.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.handleLane(t.Context(), bus.Message{Topic: bus.DeviceMetricsTopic, Value: raw}, bus.DeviceMetricsTopic, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []struct {
		tenant, port    string
		speed, percents float64
	}{{"red", "wan", 20, 65}, {"red", "lan", 10_000, 0.13}, {"blue", "wan", 10_000, 0.13}, {"blue", "lan", 10_000, 0.13}} {
		of := map[string]string{"tenant_id": want.tenant, "device": "192.0.2.1", "if_name": want.port}
		speed, use := store.Query("probectl_device_if_speed_mbps", of), store.Query("probectl_device_if_utilization", of)
		if len(speed) != 1 || len(use) != 1 || speed[0].Value != want.speed || math.Abs(use[0].Value-want.percents) > 1e-9 {
			t.Errorf("%s %s: %+v Mbps, %+v percent", want.tenant, want.port, speed, use)
		}
		if out := store.Query("probectl_device_if_out_bits_per_second", of); len(out) != 1 || out[0].Value != 13e6 {
			t.Errorf("%s %s: what it carried has changed: %+v", want.tenant, want.port, out)
		}
	}
}
