// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"strconv"

	"github.com/ctlplne/probectl/internal/device"
	devicev1 "github.com/ctlplne/probectl/internal/gen/probectl/device/v1"
)

// LineSpeeds says what a line lets through where that is less than its port could do, in Mbps. A provider hands
// over 20 Mbps on a port of 10 Gbps, and the router only knows the port, so a full line would read as empty.
// 0 means that nobody said so.
type LineSpeeds interface {
	SpeedOf(ctx context.Context, tenant, device, ifName, ifIndex string) float64
}

// WithLineSpeeds measures how full an interface is by the speed of its line.
func (c *DeviceConsumer) WithLineSpeeds(lines LineSpeeds) *DeviceConsumer {
	c.lines = lines
	return c
}

type portKey struct {
	device string
	index  uint32
	name   string
}

// byLineSpeed puts the speed of the line in the place of that of the port, and works out anew how full it is.
func (c *DeviceConsumer) byLineSpeed(ctx context.Context, tenant string, metrics []*devicev1.DeviceMetric) []*devicev1.DeviceMetric {
	if c.lines == nil {
		return metrics
	}
	speeds, busiest := map[portKey]float64{}, map[portKey]float64{}
	for _, m := range metrics {
		key := portKey{m.GetDeviceAddress(), m.GetIfIndex(), m.GetIfName()}
		switch m.GetName() {
		case device.MetricIfSpeedMbps, device.MetricIfUtilization, device.MetricIfInBits, device.MetricIfOutBits:
			if _, asked := speeds[key]; !asked {
				speeds[key] = c.lines.SpeedOf(ctx, tenant, key.device, key.name, strconv.FormatUint(uint64(key.index), 10))
			}
		}
		if m.GetName() == device.MetricIfInBits || m.GetName() == device.MetricIfOutBits {
			busiest[key] = max(busiest[key], m.GetValue())
		}
	}
	kept := metrics[:0]
	for _, m := range metrics {
		key := portKey{m.GetDeviceAddress(), m.GetIfIndex(), m.GetIfName()}
		if speed := speeds[key]; speed > 0 {
			switch m.GetName() {
			case device.MetricIfSpeedMbps:
				m.Value = speed
			case device.MetricIfUtilization:
				rate, measured := busiest[key]
				if !measured {
					continue // a share of the port says nothing about the line
				}
				m.Value = rate / (speed * 1e6) * 100
			}
		}
		kept = append(kept, m)
	}
	return kept
}
