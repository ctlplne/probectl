// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"strings"
	"testing"
)

// Every agent has its own prefix for the bus settings. A refusal used to name
// the control plane's key, which an agent ignores.
func TestBusRefusalsNameTheProgramsOwnKeys(t *testing.T) {
	flow := SecurityFromEnv(func(string) string { return "" }, "PROBECTL_FLOW_BUS")
	for _, tc := range []struct {
		name    string
		mode    string
		brokers []string
		sec     Security
		want    string
	}{
		{"an agent without brokers", "kafka", nil, flow, "PROBECTL_FLOW_BUS_BROKERS"},
		{"an agent without TLS", "kafka", []string{"b:9092"}, flow, "PROBECTL_FLOW_BUS_TLS_ENABLED=true"},
		{"the control plane without brokers", "nats", nil, Security{}, "PROBECTL_BUS_BROKERS"},
		{"the control plane without TLS", "nats", []string{"nats://b:4222"}, Security{}, "PROBECTL_BUS_TLS_ENABLED=true"},
	} {
		_, err := New(tc.mode, tc.brokers, tc.sec)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to name %s", tc.name, err, tc.want)
		}
	}
	producer := flow
	producer.TLSEnabled, producer.SASLUser, producer.SASLPassword = true, "tenant-t-acme", "placeholder-value"
	if _, err := NewTenantProducer("nats", nil, producer, "tenant", "t-acme"); err == nil || !strings.Contains(err.Error(), "PROBECTL_FLOW_BUS_BROKERS") {
		t.Errorf("a tenant producer without brokers: %v", err)
	}
}
