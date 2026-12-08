// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/breaker"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/metrics"
)

type metricsStatsBus struct {
	bus.Bus
}

func (metricsStatsBus) Stats() bus.PublishStats {
	return bus.PublishStats{Produced: 5, Failed: 2, Shed: 1, HandlerErrors: 3}
}

type metricsBreakerSource struct{}

func (metricsBreakerSource) BreakerStats() breaker.Stats {
	return breaker.Stats{Trips: 2, ShortCircuits: 7}
}

func TestAlertedCumulativeBusAndBreakerMetricsAreCounters(t *testing.T) {
	m := metrics.New("test", "test")
	registerLossGauges(m, metricsStatsBus{}, nil)
	registerClickHouseBreakerGaugeSet(m, "flow", metricsBreakerSource{})
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, name := range []string{
		"probectl_bus_produced", "probectl_bus_failed", "probectl_bus_shed", "probectl_bus_handler_errors",
		"probectl_clickhouse_flow_breaker_trips_total", "probectl_clickhouse_flow_breaker_short_circuits_total",
	} {
		if !strings.Contains(body, "# TYPE "+name+" counter\n") {
			t.Errorf("%s is not exported as a counter", name)
		}
	}
	if !strings.Contains(body, "# TYPE probectl_bus_buffered gauge\n") ||
		!strings.Contains(body, "# TYPE probectl_clickhouse_flow_breaker_open gauge\n") {
		t.Error("current in-flight and open-state measurements must remain gauges")
	}
}

func TestAlertedCumulativeMemoryBusMetricsAreCounters(t *testing.T) {
	m := metrics.New("test", "test")
	registerLossGauges(m, bus.NewMemory(), nil)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, name := range []string{
		"probectl_bus_memory_dropped", "probectl_bus_memory_handler_lost", "probectl_bus_memory_handler_errors",
		"probectl_bus_memory_handler_panics", "probectl_bus_memory_no_subscriber",
	} {
		if !strings.Contains(body, "# TYPE "+name+" counter\n") {
			t.Errorf("%s is not exported as a counter", name)
		}
	}
}
