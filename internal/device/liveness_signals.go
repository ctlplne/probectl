// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"time"
)

// reachabilityMetric is one probectl.device.reachable sample for a target.
func (r *Runtime) reachabilityMetric(dev Target, name string, at time.Time, reached bool) Metric {
	value := 0.0
	if reached {
		value = 1
	}
	return Metric{
		TenantID: r.cfg.TenantID, AgentID: r.cfg.AgentID,
		Device: dev.Address, DeviceName: name, Source: SourceSNMP,
		Name: MetricReachable, Value: value, At: at,
	}
}

// emitReachability sends a lone reachability sample when a poll failed and
// there is no metric batch to carry it. A failed send is counted and logged;
// it never blocks the poll loop.
func (r *Runtime) emitReachability(ctx context.Context, dev Target, at time.Time, reached bool) {
	if r.emit == nil {
		return
	}
	if err := r.emit.Emit(ctx, []Metric{r.reachabilityMetric(dev, "", at, reached)}); err != nil {
		r.stats.EmitErrors.Add(1)
		r.log.Error("device reachability emit failed", "device", dev.Address, "error", err.Error())
	}
}

type interfaceKey struct {
	device  string
	ifIndex uint32
}

// errorIncreases sums, per interface, how many input and output errors were
// counted since the previous poll.
type errorIncreases struct {
	order []interfaceKey
	byIf  map[interfaceKey]*errorIncrease
}

type errorIncrease struct {
	sample Metric
	total  float64
	reset  bool
}

func newErrorIncreases() *errorIncreases {
	return &errorIncreases{byIf: map[interfaceKey]*errorIncrease{}}
}

// observe records one cumulative error counter against its previous value. A
// first sample has no previous value and a decrease is a counter reset, so
// neither yields an increase; a reset on either counter withholds the
// interface's sample for this poll rather than report a guess.
func (e *errorIncreases) observe(m Metric, prev float64, seen bool) {
	if m.Name != MetricIfInErrors && m.Name != MetricIfOutErrors {
		return
	}
	k := interfaceKey{device: m.Device, ifIndex: m.IfIndex}
	cur, ok := e.byIf[k]
	if !ok {
		cur = &errorIncrease{sample: m}
		e.byIf[k] = cur
		e.order = append(e.order, k)
	}
	if !seen || m.Value < prev {
		cur.reset = true
		return
	}
	cur.total += m.Value - prev
}

// metrics returns one probectl.device.if.errors.increase sample per interface
// that has a trustworthy increase this poll.
func (e *errorIncreases) metrics() []Metric {
	out := make([]Metric, 0, len(e.order))
	for _, k := range e.order {
		cur := e.byIf[k]
		if cur.reset {
			continue
		}
		m := cur.sample
		m.Name, m.Value, m.Unit, m.ExactCounter = MetricIfErrorsIncrease, cur.total, "packets", nil
		m.InterfaceAddresses = append([]string(nil), cur.sample.InterfaceAddresses...)
		out = append(out, m)
	}
	return out
}
