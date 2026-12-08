// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"testing"

	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"

	bgpv1 "github.com/ctlplne/probectl/internal/gen/probectl/bgp/v1"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/otel"
)

func resourceAttrs(rm *metricspb.ResourceMetrics) map[string]string {
	out := map[string]string{}
	for _, kv := range rm.GetResource().GetAttributes() {
		out[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	return out
}

func metricNames(rm *metricspb.ResourceMetrics) map[string]bool {
	out := map[string]bool{}
	for _, sm := range rm.GetScopeMetrics() {
		for _, m := range sm.GetMetrics() {
			out[m.GetName()] = true
		}
	}
	return out
}

func TestResultResourceMetricsConform(t *testing.T) {
	r := &resultv1.Result{
		TenantId: "t1", AgentId: "a1", CanaryType: "icmp", ServerAddress: "ex", ServerPort: 443,
		NetworkTransport: "tcp", Success: true, DurationNano: 1500, StartTimeUnixNano: 100,
		Metrics: map[string]float64{"rtt.avg.ms": 12.5},
	}
	rm := resultResourceMetrics(r)

	attrs := resourceAttrs(rm)
	if attrs[otel.AttrTenantID] != "t1" {
		t.Errorf("tenant resource attr = %q", attrs[otel.AttrTenantID])
	}
	for k := range attrs {
		if !otel.KnownAttributes[k] {
			t.Errorf("non-convention resource attribute %q", k)
		}
	}
	if names := metricNames(rm); !names["probectl.probe.duration"] || !names["probectl.metric.rtt.avg.ms"] {
		t.Errorf("metrics = %v", names)
	}
	if ResourceTenant(rm) != "t1" {
		t.Errorf("ResourceTenant = %q", ResourceTenant(rm))
	}
}

func TestResultExportResourceRejectsUnknownAndKeepsTenantAuthority(t *testing.T) {
	r := &resultv1.Result{TenantId: "tenant-a", AgentId: "agent-a", CanaryType: "voice",
		Attributes: map[string]string{
			otel.AttrTenantID: "tenant-b", "voice.codec": "g711", "a2a.role": "initiator",
			"unregistered.agent.key": "secret-like-value",
		}}
	attrs := resourceAttrs(MetricsForResult(r).GetResourceMetrics()[0])
	if attrs[otel.AttrTenantID] != "tenant-a" || attrs["probectl.voice.codec"] != "g711" ||
		attrs["probectl.a2a.role"] != "initiator" || attrs["voice.codec"] != "" ||
		attrs["a2a.role"] != "" || attrs["unregistered.agent.key"] != "" {
		t.Fatalf("OTLP result resource admitted unregistered/foreign authority: %+v", attrs)
	}
}

func TestEveryConverterCarriesTenantAndConforms(t *testing.T) {
	rms := []*metricspb.ResourceMetrics{
		resultResourceMetrics(&resultv1.Result{TenantId: "t", AgentId: "a", CanaryType: "icmp"}),
		flowResourceMetrics(&ebpfv1.Flow{TenantId: "t", AgentId: "a", SourceAddress: "1.1.1.1", DestinationAddress: "2.2.2.2", DestinationPort: 443, NetworkTransport: "tcp", Bytes: 10, Packets: 1}),
		l7CallResourceMetrics(&ebpfv1.L7Call{TenantId: "t", AgentId: "a", Protocol: "http1", Method: "GET", Resource: "/x", Status: "200"}),
		bGPEventResourceMetrics(&bgpv1.BGPEvent{TenantId: "t", EventType: bgpv1.EventType_EVENT_TYPE_ORIGIN_CHANGE, Severity: bgpv1.Severity_SEVERITY_INFO, Prefix: "192.0.2.0/24"}),
	}
	for i, rm := range rms {
		if ResourceTenant(rm) != "t" {
			t.Errorf("converter %d: tenant = %q, want t", i, ResourceTenant(rm))
		}
		for k := range resourceAttrs(rm) {
			if !otel.KnownAttributes[k] {
				t.Errorf("converter %d: non-convention attribute %q", i, k)
			}
		}
		if len(rm.GetScopeMetrics()) == 0 || len(rm.GetScopeMetrics()[0].GetMetrics()) == 0 {
			t.Errorf("converter %d: no metrics emitted", i)
		}
	}
}

// TestMetricTypeConformance asserts OTLP metric-type SEMANTICS (U-045):
// transferred-volume counters are monotonic cumulative Sum; point-in-time
// measurements (latencies, success/error flags, event markers) are Gauge.
func TestMetricTypeConformance(t *testing.T) {
	byName := map[string]*metricspb.Metric{}
	collect := func(rm *metricspb.ResourceMetrics) {
		for _, m := range rm.GetScopeMetrics()[0].GetMetrics() {
			byName[m.GetName()] = m
		}
	}
	collect(flowResourceMetrics(&ebpfv1.Flow{TenantId: "t", AgentId: "a", SourceAddress: "1.1.1.1", DestinationAddress: "2.2.2.2", DestinationPort: 443, NetworkTransport: "tcp", Bytes: 10, Packets: 1}))
	collect(resultResourceMetrics(&resultv1.Result{TenantId: "t", AgentId: "a", CanaryType: "icmp", Success: true, DurationNano: 1500, Metrics: map[string]float64{"rtt.avg.ms": 12.5}}))
	collect(l7CallResourceMetrics(&ebpfv1.L7Call{TenantId: "t", AgentId: "a", Protocol: "http1", Method: "GET", Resource: "/x", Status: "200"}))
	collect(bGPEventResourceMetrics(&bgpv1.BGPEvent{TenantId: "t", EventType: bgpv1.EventType_EVENT_TYPE_ORIGIN_CHANGE, Severity: bgpv1.Severity_SEVERITY_INFO, Prefix: "192.0.2.0/24"}))

	wantSum := []string{"probectl.flow.bytes", "probectl.flow.packets"}
	wantGauge := []string{
		"probectl.probe.duration", "probectl.probe.success", "probectl.metric.rtt.avg.ms",
		"probectl.l7.duration", "probectl.l7.error", "probectl.bgp.event",
	}

	for _, n := range wantSum {
		m := byName[n]
		if m == nil {
			t.Fatalf("missing metric %q", n)
		}
		s, ok := m.GetData().(*metricspb.Metric_Sum)
		if !ok {
			t.Errorf("%s: type %T, want Sum (counter)", n, m.GetData())
			continue
		}
		if !s.Sum.GetIsMonotonic() {
			t.Errorf("%s: Sum must be monotonic", n)
		}
		if s.Sum.GetAggregationTemporality() != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE {
			t.Errorf("%s: temporality = %v, want CUMULATIVE", n, s.Sum.GetAggregationTemporality())
		}
	}
	for _, n := range wantGauge {
		m := byName[n]
		if m == nil {
			t.Fatalf("missing metric %q", n)
		}
		if _, ok := m.GetData().(*metricspb.Metric_Gauge); !ok {
			t.Errorf("%s: type %T, want Gauge (point-in-time)", n, m.GetData())
		}
	}
}

func TestMetricsRequest(t *testing.T) {
	req := metricsRequest(resultResourceMetrics(&resultv1.Result{TenantId: "t"}))
	if len(req.GetResourceMetrics()) != 1 {
		t.Fatalf("resource metrics = %d, want 1", len(req.GetResourceMetrics()))
	}
}
