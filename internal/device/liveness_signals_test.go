// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"errors"
	"io"
	"log/slog"
	"testing"
)

func livenessTestRuntime(capture *captureEmitter) *Runtime {
	return &Runtime{
		cfg:          &Config{TenantID: "t-live", AgentID: "ag-1"},
		emit:         capture,
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		correlator:   NewCorrelator(),
		counterCache: make(map[counterKey]float64),
	}
}

func reachableSamples(ms []Metric) []Metric {
	var out []Metric
	for _, m := range ms {
		if m.Name == MetricReachable {
			out = append(out, m)
		}
	}
	return out
}

func TestFailedDialEmitsUnreachableForTheTenantsDevice(t *testing.T) {
	capture := &captureEmitter{}
	rt := livenessTestRuntime(capture)
	rt.dialSNMP = func(Target, Credential) (snmpConn, error) { return nil, errors.New("timeout") }
	rt.pollOnce(t.Context(), Target{Address: "192.0.2.7", Transport: TransportSNMPv2c}, Credential{})
	got := reachableSamples(capture.snapshot())
	if len(got) != 1 || got[0].Value != 0 || got[0].Device != "192.0.2.7" || got[0].TenantID != "t-live" || got[0].AgentID != "ag-1" {
		t.Fatalf("failed dial must emit one tenant-scoped reachable=0 sample: %+v", got)
	}
}

func TestSuccessfulPollEmitsReachable(t *testing.T) {
	capture := &captureEmitter{}
	rt := livenessTestRuntime(capture)
	rt.dialSNMP = func(Target, Credential) (snmpConn, error) { return healthyConn(), nil }
	rt.pollOnce(t.Context(), Target{Address: "10.1.1.1", Transport: TransportSNMPv2c}, Credential{})
	got := reachableSamples(capture.snapshot())
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("successful poll must emit reachable=1: %+v", got)
	}
}

func TestInterfaceErrorIncreaseSumsInAndOutAndSkipsResets(t *testing.T) {
	rt := livenessTestRuntime(&captureEmitter{})
	poll := func(in, out float64) []Metric {
		_, inc := rt.filterCountersAndErrorIncreases([]Metric{
			{Device: "10.0.0.1", IfIndex: 3, IfName: "ge-0/0/3", Name: MetricIfInErrors, Value: in},
			{Device: "10.0.0.1", IfIndex: 3, IfName: "ge-0/0/3", Name: MetricIfOutErrors, Value: out},
			{Device: "10.0.0.1", IfIndex: 3, IfName: "ge-0/0/3", Name: MetricIfInOctets, Value: in * 100},
		})
		return inc
	}
	if got := poll(10, 5); len(got) != 0 {
		t.Fatalf("first poll has no previous value, want no increase: %+v", got)
	}
	got := poll(14, 6)
	if len(got) != 1 || got[0].Value != 5 || got[0].Name != MetricIfErrorsIncrease || got[0].IfName != "ge-0/0/3" || got[0].ExactCounter != nil {
		t.Fatalf("want one increase of 5 for ge-0/0/3: %+v", got)
	}
	if got := poll(14, 6); len(got) != 1 || got[0].Value != 0 {
		t.Fatalf("no new errors must report an increase of 0: %+v", got)
	}
	if got := poll(1, 7); len(got) != 0 {
		t.Fatalf("a counter reset must withhold the interface's increase: %+v", got)
	}
}
