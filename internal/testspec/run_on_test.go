// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestATestNamesTheAgentsThatRunIt(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	many := make([]string, MaxRunOnAgents+1)
	for i := range many {
		many[i] = fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
	}
	for _, tc := range []struct {
		name, testType string
		params         map[string]string
		want           []string
		problem        string
	}{
		{"every agent", "http", nil, nil, ""},
		{"two agents", "http", map[string]string{RunOnAgentsParam: a + "," + b}, []string{a, b}, ""},
		{"nobody", "http", map[string]string{RunOnAgentsParam: ""}, nil, "agent ids"},
		{"a name", "dns", map[string]string{RunOnAgentsParam: "branch"}, nil, "agent ids"},
		{"one twice", "dns", map[string]string{RunOnAgentsParam: a + "," + a}, nil, "twice"},
		{"too many", "dns", map[string]string{RunOnAgentsParam: strings.Join(many, ",")}, nil, "more than 100"},
		{"an agent test", AgentType, map[string]string{RunOnAgentsParam: a}, nil, "names its agents itself"},
	} {
		got, err := ParseRunOnAgents(tc.testType, tc.params)
		if !slices.Equal(got, tc.want) || (err == nil) != (tc.problem == "") || (err != nil && !strings.Contains(err.Error(), tc.problem)) {
			t.Errorf("%s: %v, %v; want %v, %q", tc.name, got, err, tc.want, tc.problem)
		}
	}
	spec := Normalize(Spec{Name: "web", Type: "http", Target: "https://example.com/", Params: map[string]string{RunOnAgentsParam: "branch"}})
	if err := Validate(spec); err == nil || !strings.Contains(err.Error(), RunOnAgentsParam) {
		t.Errorf("the API takes a test for an agent that cannot exist: %v", err)
	}
}
