// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otel

// What people call a test and an agent. Only the control plane knows, so a probe result
// cannot carry these.
const (
	AttrTestName  = "probectl.test.name"
	AttrAgentName = "probectl.agent.name"
)

func init() {
	KnownAttributes[AttrTestName] = true
	KnownAttributes[AttrAgentName] = true
}

// StoredAttributes maps the labels that a probe's series has in the metrics store back to
// the attributes they came from.
func StoredAttributes(labels map[string]string) map[string]string {
	attrs := map[string]string{}
	for label, attr := range map[string]string{
		"tenant_id": AttrTenantID, "agent_id": AttrAgentID, "canary_type": AttrCanaryType,
		"server_address": AttrServerAddress, "test_id": AttrTestID,
	} {
		if value := labels[label]; value != "" {
			attrs[attr] = value
		}
	}
	return attrs
}
