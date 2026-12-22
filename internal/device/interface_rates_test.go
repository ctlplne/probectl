// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"math"
	"testing"
	"time"
)

func TestInterfaceRatesComeFromTwoReadings(t *testing.T) {
	start := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	var rates interfaceRates
	// read is one poll of a gigabit port, with its counters at these values.
	read := func(after time.Duration, up, in, out float64) map[string]float64 {
		t.Helper()
		port := Metric{TenantID: "t", AgentID: "a", Device: "10.0.0.1", IfIndex: 3, IfName: "ge-0/0/3", At: start.Add(after), InterfaceAddresses: []string{"192.0.2.1"}}
		sample := func(name string, value float64) Metric {
			m := port
			m.Name, m.Value, m.ExactCounter = name, value, &CounterValue{}
			return m
		}
		got := map[string]float64{}
		for _, m := range rates.derive([]Metric{sample(MetricIfInOctets, in), sample(MetricIfOutOctets, out), sample(MetricIfOperStatus, up), sample(MetricIfSpeedMbps, 1000), sample(MetricIfInErrors, 7)}) {
			if m.TenantID != "t" || m.AgentID != "a" || m.Device != "10.0.0.1" || m.IfName != "ge-0/0/3" || !m.At.Equal(port.At) || m.ExactCounter != nil || len(m.InterfaceAddresses) != 1 {
				t.Fatalf("a rate lost its interface: %+v", m)
			}
			got[m.Name] = m.Value
		}
		return got
	}
	for _, step := range []struct {
		name        string
		after       time.Duration
		up, in, out float64
		want        map[string]float64
	}{
		{"a first reading has nothing to compare with", 0, 1, 1e9, 2e9, nil},
		{"60 seconds later", time.Minute, 1, 1e9 + 750e6, 2e9 + 3750e6, map[string]float64{MetricIfInBits: 100e6, MetricIfOutBits: 500e6, MetricIfUtilization: 50}},
		{"half a second later is too soon", time.Minute + 500*time.Millisecond, 1, 1e9 + 750e6, 2e9 + 3750e6, nil},
		{"the next one spans both", 2 * time.Minute, 1, 1e9 + 1500e6, 2e9 + 3750e6, map[string]float64{MetricIfInBits: 100e6, MetricIfOutBits: 0, MetricIfUtilization: 10}},
		{"one direction started again", 3 * time.Minute, 1, 5, 2e9 + 3825e6, map[string]float64{MetricIfOutBits: 10e6, MetricIfUtilization: 1}},
		{"and is measured from there", 4 * time.Minute, 1, 5 + 75e6, 2e9 + 3825e6, map[string]float64{MetricIfInBits: 10e6, MetricIfOutBits: 0, MetricIfUtilization: 1}},
		{"down and silent", 5 * time.Minute, 0, 5 + 75e6, 2e9 + 3825e6, nil},
	} {
		got := read(step.after, step.up, step.in, step.out)
		if len(got) != len(step.want) {
			t.Fatalf("%s: rates = %v, want %v", step.name, got, step.want)
		}
		for name, want := range step.want {
			if math.Abs(got[name]-want) > 1e-6*math.Max(1, want) {
				t.Fatalf("%s: %s = %v, want %v", step.name, name, got[name], want)
			}
		}
	}

	// Without a speed there is a rate and no share of it.
	for i, value := range []float64{0, 75e6} {
		got := rates.derive([]Metric{{Device: "10.0.0.2", IfIndex: 1, IfName: "eth0", Name: MetricIfInOctets, Value: value, At: start.Add(time.Duration(i) * time.Minute)}})
		if len(got) != i || (i == 1 && (got[0].Name != MetricIfInBits || got[0].Value != 10e6 || got[0].Unit != "bit/s")) {
			t.Fatalf("an interface of unknown speed: %+v", got)
		}
	}
}

// The rates leave with the poll that completes them, for the shipped poll loop.
func TestPollReportsInterfaceRates(t *testing.T) {
	capture := &captureEmitter{}
	rt := livenessTestRuntime(capture)
	rt.dialSNMP = func(Target, Credential) (snmpConn, error) { return healthyConn(), nil }
	target := Target{Address: "10.1.1.1", Transport: TransportSNMPv2c}
	rt.pollOnce(t.Context(), target, Credential{})
	first := 0
	for _, m := range capture.snapshot() {
		if m.Name == MetricIfInBits || m.Name == MetricIfOutBits || m.Name == MetricIfUtilization {
			t.Fatalf("a first poll reported a rate: %+v", m)
		}
		if m.Name == MetricIfInOctets {
			first++
		}
	}
	rt.rates.mu.Lock()
	for key, reading := range rt.rates.last {
		rt.rates.last[key] = rateReading{reading.octets, reading.at.Add(-time.Minute)} // the poll a minute ago
	}
	rt.rates.mu.Unlock()
	rt.pollOnce(t.Context(), target, Credential{})
	reported := 0
	for _, m := range capture.snapshot() {
		if m.Name == MetricIfInBits && m.Value == 0 {
			reported++
		}
	}
	if first == 0 || reported == 0 || reported > first {
		t.Fatalf("%d of %d interfaces reported a rate on the second poll", reported, first)
	}
}
