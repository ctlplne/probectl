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
)

const (
	// RunOnAgentsParam lists the agents that run a test, by ID and separated by
	// commas. Without it every agent of the tenant runs the test, those added
	// later included. An agent test names its agents in its own way.
	RunOnAgentsParam = "run_on_agents"
	// MaxRunOnAgents bounds that list.
	MaxRunOnAgents = 100
)

// ParseRunOnAgents reads the agents a test is limited to; none means all.
func ParseRunOnAgents(testType string, params map[string]string) ([]string, error) {
	raw, limited := params[RunOnAgentsParam]
	if !limited {
		return nil, nil
	}
	if testType == AgentType {
		return nil, fmt.Errorf("params.%s does not apply to an agent test, which names its agents itself", RunOnAgentsParam)
	}
	ids := strings.Split(raw, ",")
	if len(ids) > MaxRunOnAgents {
		return nil, fmt.Errorf("params.%s lists more than %d agents", RunOnAgentsParam, MaxRunOnAgents)
	}
	for i, id := range ids {
		if !agentIDRE.MatchString(id) {
			return nil, fmt.Errorf("params.%s must be agent ids separated by commas", RunOnAgentsParam)
		}
		if slices.Contains(ids[:i], id) {
			return nil, fmt.Errorf("params.%s lists agent %s twice", RunOnAgentsParam, id)
		}
	}
	return ids, nil
}
