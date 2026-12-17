// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import "strings"

// agentVantagePrefix marks a path an agent traced from its own network. The
// control plane's own traces keep VantageControlPlane.
const agentVantagePrefix = "agent:"

// vantageKeySeparator joins a target host and an agent vantage in the path
// store's target key, so an agent's history never mixes with the control
// plane's (or another agent's) for the same host. A DNS name or address
// never contains it.
const vantageKeySeparator = "@"

// AgentVantage is the vantage of a path traced by one agent.
func AgentVantage(agentID string) string { return agentVantagePrefix + agentID }

// AgentOfVantage returns the agent id an agent vantage names.
func AgentOfVantage(vantage string) (string, bool) {
	id, ok := strings.CutPrefix(vantage, agentVantagePrefix)
	return id, ok && id != ""
}

// VantageKey is the path-store target key for host traced from vantage: the
// bare host for the control plane (unchanged from before agent vantages), and
// host@agent:<id> for an agent.
func VantageKey(host, vantage string) string {
	if vantage == "" || vantage == VantageControlPlane {
		return host
	}
	return host + vantageKeySeparator + vantage
}

// SplitVantageKey reverses VantageKey.
func SplitVantageKey(key string) (host, vantage string) {
	if i := strings.LastIndex(key, vantageKeySeparator+agentVantagePrefix); i >= 0 {
		return key[:i], key[i+1:]
	}
	return key, VantageControlPlane
}
