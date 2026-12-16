// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// MaxAgentTestRefusals bounds one agent's stored refusal report.
const MaxAgentTestRefusals = 500

// TestRefusal is one central test an agent refused to run, and why.
type TestRefusal struct {
	TestID string `json:"test_id"`
	Reason string `json:"reason"`
}

// AgentTestRefusal is a refusal attributed to the agent that reported it.
type AgentTestRefusal struct {
	TestRefusal
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
}

var refusalReasonRE = regexp.MustCompile(`^[a-z][a-z_]{0,47}$`)

// ValidateTestRefusals checks an agent-supplied report: bounded, every test id
// a UUID, every reason a short snake_case word. The report is untrusted input
// from the agent, so a malformed one is refused whole.
func ValidateTestRefusals(refusals []TestRefusal) error {
	if len(refusals) > MaxAgentTestRefusals {
		return fmt.Errorf("test refusal report has %d entries, the limit is %d", len(refusals), MaxAgentTestRefusals)
	}
	for i, r := range refusals {
		if _, err := uuid.Parse(r.TestID); err != nil {
			return fmt.Errorf("test refusal %d: test_id is not a UUID", i)
		}
		if !refusalReasonRE.MatchString(r.Reason) {
			return fmt.Errorf("test refusal %d: reason is not a known refusal word", i)
		}
	}
	return nil
}

// SetTestRefusals replaces the agent's refusal report with the one for the
// test set it applied at epoch. An older epoch than the stored one is ignored,
// so a delayed heartbeat cannot roll the report back.
func (Agents) SetTestRefusals(ctx context.Context, s tenancy.Scope, agentID string, epoch uint64, refusals []TestRefusal) error {
	if err := ValidateTestRefusals(refusals); err != nil {
		return err
	}
	if refusals == nil {
		refusals = []TestRefusal{}
	}
	raw, err := json.Marshal(refusals)
	if err != nil {
		return err
	}
	_, err = s.Q.Exec(ctx,
		`UPDATE agents SET test_refusals = $2::jsonb, test_refusals_epoch = $3
		  WHERE id = $1 AND test_refusals_epoch <= $3`, agentID, string(raw), int64(epoch))
	return err
}

// TestRefusals lists the refusals every non-revoked agent of the tenant last
// reported, attributed to the agent.
func (Agents) TestRefusals(ctx context.Context, s tenancy.Scope) ([]AgentTestRefusal, error) {
	rows, err := s.Q.Query(ctx,
		`SELECT id, name, test_refusals FROM agents
		  WHERE status <> 'revoked' AND test_refusals <> '[]'::jsonb
		  ORDER BY id LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentTestRefusal
	for rows.Next() {
		var id, name string
		var raw []byte
		if err := rows.Scan(&id, &name, &raw); err != nil {
			return nil, err
		}
		var refusals []TestRefusal
		if err := json.Unmarshal(raw, &refusals); err != nil {
			return nil, err
		}
		for _, r := range refusals {
			out = append(out, AgentTestRefusal{TestRefusal: r, AgentID: id, AgentName: name})
		}
	}
	return out, rows.Err()
}
