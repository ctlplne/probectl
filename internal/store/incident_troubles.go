// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// Trouble is an incident as some tests met it.
type Trouble struct {
	ID, Title, Severity string
	Cause               string    // what its signals have in common, in words, or "" where nothing is known
	From, To            time.Time // of the alarms of these tests
	Over                bool      // the alarms have ended
	Mostly              bool      // at least half of the incident is about these tests
	Said                []string  // what the alarms say, the worst first, and each once
}

// TroublesOf returns the incidents of a time in which these tests raised an alarm, those that go on first and then the
// newest. With agents, only what these measured counts; without tests, all that they measured.
func (Incidents) TroublesOf(ctx context.Context, s tenancy.Scope, tests, agents []string, from, to time.Time, limit int) ([]Trouble, error) {
	const own = `s.tenant_id = $1 AND s.kind LIKE 'alert.%' AND (cardinality($2::text[]) = 0 OR s.attributes->>'test_id' = ANY($2::text[]))
	      AND (cardinality($3::text[]) = 0 OR s.attributes->>'agent_id' = ANY($3::text[])) AND cardinality($2::text[]) + cardinality($3::text[]) > 0`
	rows, err := s.Q.Query(ctx, `SELECT i.id::text, i.title, i.severity, COALESCE(i.cause_summary, ''), met.began, met.ended,
	    i.status = 'resolved' OR NOT EXISTS (SELECT 1 FROM incident_signals s WHERE s.incident_id = i.id AND s.kind = 'alert.firing' AND `+own+`
	      AND NOT EXISTS (SELECT 1 FROM incident_signals e WHERE e.tenant_id = s.tenant_id AND e.incident_id = s.incident_id AND e.kind = 'alert.resolved'
	        AND e.occurred_at >= s.occurred_at AND e.attributes->>'rule_id' = s.attributes->>'rule_id' AND e.attributes->>'test_id' = s.attributes->>'test_id'
	        AND `+sameAgent(`e.attributes->>'agent_id'`, `s.attributes->>'agent_id'`)+`)) AS over,
	    2 * met.n >= (SELECT count(*) FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind LIKE 'alert.%'),
	    ARRAY(SELECT said.summary FROM (SELECT DISTINCT ON (s.attributes->>'rule_id', s.attributes->>'test_id') s.summary, s.severity, s.occurred_at
	        FROM incident_signals s WHERE s.incident_id = i.id AND s.kind = 'alert.firing' AND s.summary <> '' AND `+own+`
	        ORDER BY s.attributes->>'rule_id', s.attributes->>'test_id', s.occurred_at) said
	      ORDER BY array_position(ARRAY['critical', 'warning', 'info'], said.severity), said.occurred_at LIMIT 3)
	  FROM incidents i
	  JOIN LATERAL (SELECT min(s.occurred_at) FILTER (WHERE s.kind = 'alert.firing') AS began, max(s.occurred_at) AS ended, count(*) AS n
	      FROM incident_signals s WHERE s.incident_id = i.id AND `+own+`) met ON met.began IS NOT NULL
	  WHERE i.tenant_id = $1 AND i.last_seen_at >= $4 AND i.started_at <= $5 AND met.began <= $5 AND met.ended >= $4
	  ORDER BY over, met.ended DESC LIMIT $6`, s.Tenant.String(), notNil(tests), notNil(agents), from, to, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (t Trouble, err error) {
		err = row.Scan(&t.ID, &t.Title, &t.Severity, &t.Cause, &t.From, &t.To, &t.Over, &t.Mostly, &t.Said)
		return t, err
	})
}

func notNil(ids []string) []string {
	if ids == nil {
		return []string{}
	}
	return ids
}

// Turn is a route or a path that was seen to change.
type Turn struct {
	IncidentID, Plane, Title, Summary string
	At                                time.Time
}

// TurnsBetween returns the routes and paths that changed in a time, the newest first.
func (Incidents) TurnsBetween(ctx context.Context, s tenancy.Scope, from, to time.Time, limit int) ([]Turn, error) {
	rows, err := s.Q.Query(ctx, `SELECT incident_id::text, plane, title, summary, occurred_at FROM incident_signals
	  WHERE tenant_id = $1 AND occurred_at >= $2 AND occurred_at <= $3 AND (kind = 'path.change' OR plane = 'bgp' AND kind <> 'bgp.over')
	  ORDER BY occurred_at DESC LIMIT $4`, s.Tenant.String(), from, to, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Turn])
}
