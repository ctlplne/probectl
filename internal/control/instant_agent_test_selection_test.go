// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"testing"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testspec"
)

// FX-48 (F2): an agent test runs on demand only on the agents it names.
func TestAnOnDemandAgentTestRunsOnlyOnItsOwnAgents(t *testing.T) {
	const (
		source = "00000000-0000-4000-8000-00000000000a"
		target = "00000000-0000-4000-8000-00000000000b"
		other  = "00000000-0000-4000-8000-00000000000c"
	)
	oneWay := store.Test{Type: testspec.AgentType, Target: target, Params: map[string]string{testspec.SourceAgentsParam: source}}
	both := store.Test{Type: testspec.AgentType, Target: target, Params: map[string]string{
		testspec.SourceAgentsParam: source, testspec.DirectionParam: testspec.DirectionBoth}}
	for _, tc := range []struct {
		name string
		test store.Test
		sel  testspec.InstantSelection
		ok   bool
	}{
		{"its source", oneWay, testspec.InstantSelection{AgentIDs: []string{source}}, true},
		{"a one-way target", oneWay, testspec.InstantSelection{AgentIDs: []string{target}}, false},
		{"both ends of a two-way test", both, testspec.InstantSelection{AgentIDs: []string{source, target}}, true},
		{"another agent", both, testspec.InstantSelection{AgentIDs: []string{source, other}}, false},
		{"a site", both, testspec.InstantSelection{Site: "lab"}, false},
	} {
		if err := agentTestSelection(tc.test, tc.sel); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want allowed=%v", tc.name, err, tc.ok)
		}
	}
}
