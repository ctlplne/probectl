// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"sort"

	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// pathVantage is one place a test's path can be viewed from.
type pathVantage struct {
	Vantage   string `json:"vantage"`
	Label     string `json:"label"`
	AgentID   string `json:"agent_id,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
}

// handleGetPathVantages lists where a test's path can be read from: the
// control plane, and every agent of the caller's tenant that runs the test
// (blind test G1). An agent appears once it has reported a result for the test;
// its path exists once it has traced one (see the agent's path settings).
func (s *Server) handleGetPathVantages(w http.ResponseWriter, r *http.Request) error {
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	items, err := s.pathVantagesFor(r, tid, test.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// pathVantagesFor lists the control plane, then every agent of the tenant that
// has reported a result for the test, by agent id. An agent that is not the
// tenant's (or is gone) is never listed.
func (s *Server) pathVantagesFor(r *http.Request, tid, testID string) ([]pathVantage, error) {
	items := []pathVantage{{Vantage: path.VantageControlPlane, Label: "Control plane"}}
	seen := map[string]bool{}
	var agentIDs []string
	if s.latestResults != nil {
		for _, rv := range s.latestResults.List(tid) {
			if rv.AgentID == "" || rv.Attributes[otel.AttrTestID] != testID || seen[rv.AgentID] {
				continue
			}
			seen[rv.AgentID] = true
			agentIDs = append(agentIDs, rv.AgentID)
		}
	}
	sort.Strings(agentIDs)
	if len(agentIDs) > 0 && s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			for _, id := range agentIDs {
				agent, err := (store.Agents{}).Get(ctx, sc, id)
				if err != nil {
					continue // not this tenant's, or gone: never listed
				}
				items = append(items, pathVantage{
					Vantage: path.AgentVantage(id), Label: "Agent " + agent.Name,
					AgentID: id, AgentName: agent.Name,
				})
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// PathStore is the tenant-scoped path store, shared with the agent transport
// so agent-traced rounds land beside the control plane's (under their own
// vantage keys).
func (s *Server) PathStore() pathstore.Store { return s.pathStore }
