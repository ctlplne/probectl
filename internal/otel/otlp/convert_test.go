// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"testing"

	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"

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

func TestResultConverterCarriesTenantAndConforms(t *testing.T) {
	rm := resultResourceMetrics(&resultv1.Result{TenantId: "t", AgentId: "a", CanaryType: "icmp", Success: true,
		DurationNano: 1500, Metrics: map[string]float64{"rtt.avg.ms": 12.5}})
	if ResourceTenant(rm) != "t" {
		t.Errorf("tenant = %q, want t", ResourceTenant(rm))
	}
	for k := range resourceAttrs(rm) {
		if !otel.KnownAttributes[k] {
			t.Errorf("non-convention attribute %q", k)
		}
	}
	// Point-in-time measurements are gauges (U-045).
	want := map[string]bool{"probectl.probe.duration": true, "probectl.probe.success": true, "probectl.metric.rtt.avg.ms": true}
	for _, m := range rm.GetScopeMetrics()[0].GetMetrics() {
		if _, ok := m.GetData().(*metricspb.Metric_Gauge); !ok {
			t.Errorf("%s: type %T, want a gauge", m.GetName(), m.GetData())
		}
		delete(want, m.GetName())
	}
	if len(want) != 0 {
		t.Errorf("metrics missing: %v", want)
	}
}

func TestMetricsRequest(t *testing.T) {
	req := metricsRequest(resultResourceMetrics(&resultv1.Result{TenantId: "t"}))
	if len(req.GetResourceMetrics()) != 1 {
		t.Fatalf("resource metrics = %d, want 1", len(req.GetResourceMetrics()))
	}
}
