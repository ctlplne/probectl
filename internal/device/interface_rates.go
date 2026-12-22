// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"sync"
	"time"
)

// minRateGap is the least time between two readings that a rate is worth: a
// counter that moves once a second makes a shorter gap read as nothing or double.
const minRateGap = time.Second

// interfaceRates turns an interface's cumulative byte counters into how fast it
// is going, from one reading to the next, and into the share of its speed that
// is in use. The question everybody asks of an interface then needs no query
// language, and an alert rule can watch it as it is. The zero value is ready.
type interfaceRates struct {
	mu   sync.Mutex
	last map[rateKey]rateReading
	link map[interfaceName]linkState
}

type interfaceName struct {
	device  string
	ifIndex uint32
	ifName  string
}

type rateKey struct {
	of      interfaceName
	counter string
}

type rateReading struct {
	octets float64
	at     time.Time
}

type linkState struct {
	speedMbps float64
	down      bool
}

// derive returns the rates that these samples complete. A first reading, one too
// close to the last and a counter that went back (a restart, or a 32-bit wrap)
// complete none. An interface that is down and carried nothing has none either.
func (r *interfaceRates) derive(samples []Metric) []Metric {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last, r.link = map[rateKey]rateReading{}, map[interfaceName]linkState{}
	}
	for _, m := range samples {
		of := interfaceName{m.Device, m.IfIndex, m.IfName}
		link := r.link[of]
		switch m.Name {
		case MetricIfSpeedMbps:
			link.speedMbps = m.Value
		case MetricIfOperStatus:
			link.down = m.Value == 0
		default:
			continue
		}
		r.link[of] = link
	}

	var rates []Metric
	busier := map[interfaceName]int{} // the faster direction's place in rates
	for _, m := range samples {
		name := map[string]string{MetricIfInOctets: MetricIfInBits, MetricIfOutOctets: MetricIfOutBits}[m.Name]
		if name == "" {
			continue
		}
		of := interfaceName{m.Device, m.IfIndex, m.IfName}
		key := rateKey{of, m.Name}
		before, seen := r.last[key]
		if seen && m.At.Sub(before.at) < minRateGap && m.Value >= before.octets {
			continue // keep the older reading, so that a later one spans enough time
		}
		r.last[key] = rateReading{m.Value, m.At}
		if !seen || m.Value < before.octets || (r.link[of].down && m.Value == before.octets) {
			continue
		}
		rate := derivedFrom(m, name, (m.Value-before.octets)*8/m.At.Sub(before.at).Seconds(), "bit/s")
		if i, other := busier[of]; !other || rate.Value > rates[i].Value {
			busier[of] = len(rates)
		}
		rates = append(rates, rate)
	}
	for i := range rates {
		of := interfaceName{rates[i].Device, rates[i].IfIndex, rates[i].IfName}
		if speed := r.link[of].speedMbps; busier[of] == i && speed > 0 {
			rates = append(rates, derivedFrom(rates[i], MetricIfUtilization, rates[i].Value/(speed*1e6)*100, "percent"))
		}
	}
	return rates
}

// derivedFrom is a sample of the same interface and time that a counter gave.
func derivedFrom(m Metric, name string, value float64, unit string) Metric {
	m.Name, m.Value, m.Unit, m.ExactCounter = name, value, unit, nil
	m.InterfaceAddresses = append([]string(nil), m.InterfaceAddresses...)
	return m
}
