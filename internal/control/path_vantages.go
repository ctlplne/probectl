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
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// pathVantage is one place a test's path can be viewed from.
type pathVantage struct {
	Vantage   string `json:"vantage"`
	Label     string `json:"label"`
	AgentID   string `json:"agent_id,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	// An agent test's vantage also says which way it traces: "forward" from
	// a source agent toward the target agent, "reverse" from the target agent
	// back toward its source, and the agent it traces toward.
	Direction     string `json:"direction,omitempty"`
	PeerAgentID   string `json:"peer_agent_id,omitempty"`
	PeerAgentName string `json:"peer_agent_name,omitempty"`
	// Whether a path was traced from here yet, and when the newest one was. A
	// reader can then open a vantage that has one, and need not ask for a path
	// that does not exist (DPR-1105). Only the list route answers it, for the
	// first maxOverlayVantages.
	HasPath  *bool      `json:"has_path,omitempty"`
	LatestAt *time.Time `json:"latest_at,omitempty"`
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
	items, err := s.pathVantagesFor(r, tid, test)
	if err != nil {
		return err
	}
	for i := range items[:min(len(items), maxOverlayVantages)] {
		rounds, err := s.pathStore.History(r.Context(), tid, path.VantageKey(pathHost(test.Target), items[i].Vantage), pathstore.HistoryQuery{Limit: 1})
		if err != nil {
			return apierror.Internal("path vantage lookup failed").Wrap(err)
		}
		found := len(rounds) > 0
		items[i].HasPath = &found
		if found {
			items[i].LatestAt = &rounds[0].ObservedAt
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// pathVantagesFor lists the control plane, then every agent of the tenant that
// has reported a result for the test, by agent id. An agent that is not the
// tenant's (or is gone) is never listed.
func (s *Server) pathVantagesFor(r *http.Request, tid string, test *store.Test) ([]pathVantage, error) {
	if test.Type == testspec.AgentType {
		return s.agentTestVantages(r, test)
	}
	testID := test.ID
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

// agentTestVantages lists an agent test's vantages: the agents it names that
// probe, sources first, each with the agent it traces toward. The control
// plane takes no part in an agent test, and an agent that is gone or not the
// caller's tenant's is left out (the lookups run in the tenant's scope).
func (s *Server) agentTestVantages(r *http.Request, test *store.Test) ([]pathVantage, error) {
	items := []pathVantage{}
	at, err := testspec.ParseAgentTest(test.Target, test.Params)
	if err != nil || s.pool == nil {
		return items, nil
	}
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		names := map[string]string{}
		for _, id := range append([]string{at.Target}, at.Sources...) {
			if agent, err := (store.Agents{}).Get(ctx, sc, id); err == nil {
				names[id] = agent.Name
			}
		}
		for _, id := range at.Participants() {
			name, ok := names[id]
			if !ok {
				continue
			}
			peer, direction, _ := at.Role(id)
			items = append(items, pathVantage{
				Vantage: path.AgentVantage(id), Label: "Agent " + name, AgentID: id, AgentName: name,
				Direction: direction, PeerAgentID: peer, PeerAgentName: names[peer],
			})
		}
		return nil
	})
	return items, err
}
