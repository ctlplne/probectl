// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// incidentsEndedAtOnce bounds one transaction; the rest follows at the next look.
const incidentsEndedAtOnce = 500

// FiringAlert is what ties a firing alert to the incident it raised.
type FiringAlert struct{ RuleID, Target string }

// IncidentEndings is what decides whether an incident is over.
type IncidentEndings struct {
	// Settled is the time by which an incident's last signal must have come. It is one
	// correlation window ago, so that an alert that comes and goes stays one incident.
	Settled time.Time
	// Quiet is the same for an incident that holds something whose end nobody reported:
	// a detection, a route change, or an alert of a rule that is gone.
	Quiet time.Time
	// Firing are the tenant's alerts that fire now. Without AlertsKnown nobody has judged
	// them long enough to tell, and no incident that an alert raised ends.
	Firing      []FiringAlert
	AlertsKnown bool
}

// EndOver closes the tenant's open incidents in which everything is over, and returns
// them. One that a person opened again stays open until something new happens in it. The
// caller holds the tenant's correlation lock, so that no signal joins meanwhile.
func (Incidents) EndOver(ctx context.Context, s tenancy.Scope, when IncidentEndings) ([]incident.Incident, error) {
	rules, targets := make([]string, len(when.Firing)), make([]string, len(when.Firing))
	for i, a := range when.Firing {
		rules[i], targets[i] = a.RuleID, a.Target
	}
	return queryIncidents(ctx, s, `WITH judged AS (
	  SELECT i.id,
	    EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id
	      AND s.kind LIKE 'alert.%' AND s.attributes ? 'rule_id') AS alerts,
	    EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id
	      AND s.kind <> 'alert.resolved' AND NOT EXISTS (SELECT 1 FROM incident_signals e
	        WHERE e.tenant_id = s.tenant_id AND e.incident_id = s.incident_id AND e.kind = 'alert.resolved'
	          AND s.kind LIKE 'alert.%' AND e.attributes->>'rule_id' = s.attributes->>'rule_id'
	          AND e.target = s.target AND e.occurred_at >= s.occurred_at)) AS unended,
	    EXISTS (SELECT 1 FROM incident_signals s
	      JOIN unnest($4::text[], $5::text[]) AS firing(rule_id, target)
	        ON firing.rule_id = s.attributes->>'rule_id' AND firing.target = s.target
	      WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind LIKE 'alert.%') AS firing
	  FROM incidents i
	  WHERE i.tenant_id = $1 AND i.status = 'open' AND i.last_seen_at <= $2
	    AND (i.reopened_at IS NULL OR i.last_seen_at > i.reopened_at)),
	over AS (
	  SELECT i.id, j.alerts AND NOT j.unended AS by_alerts FROM judged j JOIN incidents i ON i.tenant_id = $1 AND i.id = j.id
	  WHERE NOT j.firing AND ($6 OR NOT j.alerts) AND ((j.alerts AND NOT j.unended) OR i.last_seen_at <= $3)
	  ORDER BY i.last_seen_at LIMIT $7)
	UPDATE incidents i SET status = 'resolved', resolved_at = i.last_seen_at,
	  resolution = CASE WHEN over.by_alerts THEN $8 ELSE $9 END
	FROM over WHERE i.tenant_id = $1 AND i.id = over.id
	RETURNING `+incidentColsOf("i"), s.Tenant.String(), when.Settled, when.Quiet, rules, targets, when.AlertsKnown, incidentsEndedAtOnce,
		string(incident.ResolvedAlertsOver), string(incident.ResolvedQuiet))
}
