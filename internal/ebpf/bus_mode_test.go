// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"strings"
	"testing"
)

// The eBPF agent speaks the same buses as the other bus-based agents.
func TestEBPFAgentAcceptsTheNATSBus(t *testing.T) {
	cfg := Default()
	cfg.TenantID, cfg.AgentID = "00000000-0000-0000-0000-000000000001", "0961176d-13bf-4dc4-9be7-5468c4882b59"
	cfg.FixturePath = "testdata/flows.json"
	cfg.Bus.Mode, cfg.Bus.Brokers = "nats", []string{"nats://localhost:4222"}
	if err := cfg.validate(); err != nil {
		t.Fatalf("nats bus refused: %v", err)
	}
	cfg.Bus.Brokers = nil
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "nats bus requires brokers") {
		t.Fatalf("a nats bus without brokers must be refused: %v", err)
	}
	cfg.Bus.Mode = "carrier-pigeon"
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "memory|nats|kafka") {
		t.Fatalf("unknown bus must name the valid ones: %v", err)
	}
}
