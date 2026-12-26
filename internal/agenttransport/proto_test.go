// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"testing"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

// TestServiceDescriptorMethods guards the wire contract: the generated
// AgentService must expose exactly these RPCs. A removed or renamed RPC fails
// here, complementing the `buf breaking` check in CI.
func TestServiceDescriptorMethods(t *testing.T) {
	want := []string{"Register", "Attest", "Heartbeat", "StreamConfig", "StreamResults", "PollCoordination", "ReportEndpoint", "FetchTestBundle", "FetchL7Policy", "ReportL7Posture", "SubmitEntityEvidence", "ReportInstantTestResult", "ReportPath", "StreamRoutes", "PresentKubernetesPod"}

	got := map[string]bool{}
	for _, m := range agentv1.AgentService_ServiceDesc.Methods {
		got[m.MethodName] = true
	}
	for _, s := range agentv1.AgentService_ServiceDesc.Streams {
		got[s.StreamName] = true
	}

	if len(got) != len(want) {
		t.Errorf("RPC set has %d methods, want %d: %v", len(got), len(want), got)
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("missing RPC %q", name)
		}
	}
}
