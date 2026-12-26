// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"time"

	"github.com/ctlplne/probectl/internal/version"
)

// Test mirrors the /v1/tests resource.
type Test struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Type            string            `json:"type"`
	Target          string            `json:"target"`
	IntervalSeconds int               `json:"interval_seconds"`
	TimeoutSeconds  int               `json:"timeout_seconds"`
	Params          map[string]string `json:"params"`
	Enabled         bool              `json:"enabled"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	// RunCheck and Health are the server's view of whether agents will run
	// the test and how its latest runs went (blind test F1/F2).
	RunCheck *TestRunCheck `json:"run_check,omitempty"`
	Health   *TestHealth   `json:"health,omitempty"`
}

// testTagSources are the tags of tests, with who gave each: a person (manual), a rule or an import.
type testTagSources struct {
	Items []struct {
		Items []struct{ Key, Value, Source string } `json:"items"`
	} `json:"items"`
}

// testTagsNow are the tags of one test after a change.
type testTagsNow struct {
	Tags map[string]string `json:"tags"`
}

// TestRunCheck says whether agents will run a test.
type TestRunCheck struct {
	State          string              `json:"state"`
	Reason         string              `json:"reason,omitempty"`
	Detail         string              `json:"detail,omitempty"`
	RefusingAgents []TestRefusingAgent `json:"refusing_agents,omitempty"`
}

// TestRefusingAgent is one agent that will not run a test, and why.
type TestRefusingAgent struct {
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Reason    string `json:"reason"`
}

// TestHealth summarizes a test's latest results.
type TestHealth struct {
	State           string   `json:"state"`
	AgentsReporting int      `json:"agents_reporting"`
	LatencyMs       *float64 `json:"latency_ms,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	Problem         string   `json:"problem,omitempty"`
}

// testRequest is the create/update body.
type testRequest struct {
	Name            string            `json:"name"`
	Type            string            `json:"type"`
	Target          string            `json:"target"`
	IntervalSeconds int               `json:"interval_seconds"`
	TimeoutSeconds  int               `json:"timeout_seconds"`
	Params          map[string]string `json:"params,omitempty"`
	Enabled         bool              `json:"enabled"`
}

// Agent mirrors the /v1/agents resource.
type Agent struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Hostname     string     `json:"hostname"`
	AgentVersion string     `json:"agent_version"`
	Status       string     `json:"status"`
	Capabilities []string   `json:"capabilities"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	// DPR-176: the credential the agent runs on. An agent keeps working on the
	// identity it holds and then stops for good, so an operator reading a fleet
	// from a terminal needs the lifetime next to the status, not only in the UI.
	IdentityState     string     `json:"identity_state,omitempty"`
	IdentityExpiresAt *time.Time `json:"identity_expires_at,omitempty"`
	IdentityReason    string     `json:"identity_reason,omitempty"`
	// G9: whether the agent runs its tenant's current central test set.
	// Absent when central test distribution is off.
	TestSet *AgentTestSet `json:"test_set,omitempty"`
}

// AgentTestSet is the fleet view's central test-set comparison (G9).
type AgentTestSet struct {
	AppliedVersion uint64 `json:"applied_version"`
	CurrentVersion uint64 `json:"current_version"`
	InSync         bool   `json:"in_sync"`
}

func buildInfo() version.Info { return version.Get() }

func buildVersion() string { return buildInfo().Version }
