// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// routesTurnWithin is how far apart the routes of one place may be seen to change, and still be one turn: each test
// traces its route on its own clock.
const routesTurnWithin = 10 * time.Minute

// oneTurnOfRoutes makes the changed routes of one place one trouble. A lost line turned the routes to every destination
// of an office, and each of them opened an incident and sent a message of its own (DPR-1406). A cause that explains why
// something fails says more, and stays.
func oneTurnOfRoutes(ctx context.Context, sc tenancy.Scope, sig *incident.Signal) error {
	agent := sig.Attributes["agent_id"]
	if agent == "" || sig.Measurement() == "" || sig.Cause != nil || len(sig.Fits) > 0 {
		return nil
	}
	turned, err := (store.Incidents{}).RoutesTurned(ctx, sc, agent, sig.OccurredAt.Add(-routesTurnWithin))
	if err != nil {
		return err
	}
	since, where, explains := sig.OccurredAt, []string{sig.Target}, []string{sig.Measurement()}
	for _, t := range turned.Changes {
		if t.Measurement == sig.Measurement() {
			continue
		}
		explains = append(explains, t.Measurement)
		if !slices.Contains(where, t.Target) {
			where = append(where, t.Target)
		}
		if t.At.Before(since) {
			since = t.At
		}
	}
	if len(where) < 2 {
		return nil
	}
	slices.Sort(where)
	id := incident.CauseID{Kind: incident.CauseRoutes, Of: agent}
	sig.Touches = append(sig.Touches, id)
	sig.Cause = &incident.SharedCause{ID: id, Title: "Several routes from " + turned.Agent + " changed",
		Summary: fmt.Sprintf("Since %s, %s are reached another way. Look at the lines of %s first: one of them may be lost, and another one carries its traffic.",
			since.UTC().Format("15:04 MST"), listed(where, maxNamed), turned.Agent),
		Explains: explains}
	return nil
}
