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

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// incidentsEndedAtOnce bounds one transaction; the rest follows at the next look.
const incidentsEndedAtOnce = 500

// FiringAlert is what ties a firing alert to the incident it raised. Agent is empty for an alert
// that no single agent measured.
type FiringAlert struct{ RuleID, Target, Agent string }

// firingColumns are the alerts as three arrays, for unnest.
func firingColumns(firing []FiringAlert) (rules, targets, agents []string) {
	rules, targets, agents = make([]string, len(firing)), make([]string, len(firing)), make([]string, len(firing))
	for i, a := range firing {
		rules[i], targets[i], agents[i] = a.RuleID, a.Target, a.Agent
	}
	return rules, targets, agents
}

// IncidentEndings is what decides whether an incident is over.
type IncidentEndings struct {
	// Settled is the time by which an incident's last signal must have come. It is one
	// correlation window ago, so that an alert that comes and goes stays one incident.
	Settled time.Time
	// Quiet is the same for an incident that holds something whose end nobody reported:
	// a detection, or an alert of a rule that is gone. A route that changed happened once: it
	// keeps an incident open only if nothing else is in it.
	Quiet time.Time
	// Firing are the tenant's alerts that fire now. Without AlertsKnown nobody has judged
	// them long enough to tell, and no incident that an alert raised ends.
	Firing      []FiringAlert
	AlertsKnown bool
}

// What an incident i holds: alerts of rules and findings of a watch, whose end is reported, and something that did not
// end, so far as anybody reported. A route that changed happened once and has no end.
var (
	holdsAlerts = `EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id
	      AND (s.kind LIKE 'alert.%' AND s.attributes ? 'rule_id' OR s.attributes ? 'finding'))`
	holdsUnended = `EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id
	      AND s.kind NOT IN ('alert.resolved', 'bgp.over', 'slo.over', 'path.change', 'bgp.path_change') AND NOT EXISTS (SELECT 1 FROM incident_signals e
	        WHERE e.tenant_id = s.tenant_id AND e.incident_id = s.incident_id AND e.occurred_at >= s.occurred_at
	          AND (e.kind = 'alert.resolved' AND s.kind LIKE 'alert.%' AND e.attributes->>'rule_id' = s.attributes->>'rule_id'
	            AND e.target = s.target AND ` + sameAgent(`e.attributes->>'agent_id'`, `s.attributes->>'agent_id'`) + `
	            OR e.kind IN ('bgp.over', 'slo.over') AND e.attributes->>'finding' = s.attributes->>'finding')))`
)

// Recovered fills in since when everything in the open ones among some incidents is over.
func (Incidents) Recovered(ctx context.Context, s tenancy.Scope, incidents ...*incident.Incident) error {
	at := map[string]*incident.Incident{}
	var open []string
	for _, inc := range incidents {
		if inc != nil && inc.Status == incident.StatusOpen {
			at[inc.ID], open = inc, append(open, inc.ID)
		}
	}
	if len(open) == 0 {
		return nil
	}
	rows, err := s.Q.Query(ctx, `SELECT i.id::text, (SELECT max(s.occurred_at) FROM incident_signals s
	    WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind IN ('alert.resolved', 'bgp.over', 'slo.over'))
	  FROM incidents i WHERE i.tenant_id = $1 AND i.id = ANY($2::uuid[]) AND `+holdsAlerts+` AND NOT `+holdsUnended, s.Tenant.String(), open)
	if err != nil {
		return err
	}
	var id string
	var since *time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &since}, func() error {
		at[id].RecoveredAt = since
		return nil
	})
	return err
}

// EndOver closes the tenant's open incidents in which everything is over, and returns
// them. One that a person opened again stays open until something new happens in it. The
// caller holds the tenant's correlation lock, so that no signal joins meanwhile.
func (Incidents) EndOver(ctx context.Context, s tenancy.Scope, when IncidentEndings) ([]incident.Incident, error) {
	rules, targets, agents := firingColumns(when.Firing)
	return queryIncidents(ctx, s, `WITH judged AS (
	  SELECT i.id,
	    `+holdsAlerts+` AS alerts,
	    `+holdsUnended+` AS unended,
	    EXISTS (SELECT 1 FROM incident_signals s
	      JOIN unnest($4::text[], $5::text[], $10::text[]) AS firing(rule_id, target, agent)
	        ON firing.rule_id = s.attributes->>'rule_id' AND firing.target = s.target
	          AND `+sameAgent(`firing.agent`, `s.attributes->>'agent_id'`)+`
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
		string(incident.ResolvedAlertsOver), string(incident.ResolvedQuiet), agents)
}

// OpenHolding finds the open incident that each firing alert belongs to, by the rule and the
// target that the alert's signal carries. An alert without one is left out.
func (Incidents) OpenHolding(ctx context.Context, s tenancy.Scope, firing []FiringAlert) (map[FiringAlert]string, error) {
	rules, targets, agents := firingColumns(firing)
	rows, err := s.Q.Query(ctx, `SELECT DISTINCT ON (firing.rule_id, firing.target, firing.agent) firing.rule_id, firing.target, firing.agent, i.id::text
	  FROM incidents i
	  JOIN incident_signals s ON s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind LIKE 'alert.%'
	  JOIN unnest($2::text[], $3::text[], $4::text[]) AS firing(rule_id, target, agent)
	    ON firing.rule_id = s.attributes->>'rule_id' AND firing.target = s.target
	      AND `+sameAgent(`firing.agent`, `s.attributes->>'agent_id'`)+`
	  WHERE i.tenant_id = $1 AND i.status = 'open'
	  ORDER BY firing.rule_id, firing.target, firing.agent, s.occurred_at DESC, i.id`, s.Tenant.String(), rules, targets, agents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[FiringAlert]string{}
	for rows.Next() {
		var a FiringAlert
		var id string
		if err := rows.Scan(&a.RuleID, &a.Target, &a.Agent, &id); err != nil {
			return nil, err
		}
		out[a] = id
	}
	return out, rows.Err()
}

// HasSignal says whether an incident of the tenant, open or not, has a signal whose attribute has a value.
func (Incidents) HasSignal(ctx context.Context, s tenancy.Scope, attribute, value string) (has bool, err error) {
	err = s.Q.QueryRow(ctx, `SELECT EXISTS (SELECT FROM incident_signals WHERE tenant_id = $1 AND attributes->>$2::text = $3)`, s.Tenant.String(), attribute, value).Scan(&has)
	return has, err
}

// UnendedFinding is something that lasts, in an open incident, whose end nobody reported.
type UnendedFinding struct{ Finding, Target, Prefix string }

// UnendedFindings returns those whose attribute has a value.
func (Incidents) UnendedFindings(ctx context.Context, s tenancy.Scope, attribute, value string) ([]UnendedFinding, error) {
	rows, err := s.Q.Query(ctx, `SELECT DISTINCT s.attributes->>'finding', s.target, s.prefix
	  FROM incident_signals s JOIN incidents i ON i.tenant_id = s.tenant_id AND i.id = s.incident_id AND i.status = 'open'
	  WHERE s.tenant_id = $1 AND s.attributes->>$2::text = $3 AND s.attributes ? 'finding' AND s.kind <> 'bgp.over'
	    AND NOT EXISTS (SELECT 1 FROM incident_signals e WHERE e.tenant_id = s.tenant_id AND e.incident_id = s.incident_id AND e.kind = 'bgp.over'
	      AND e.attributes->>'finding' = s.attributes->>'finding' AND e.occurred_at >= s.occurred_at)`, s.Tenant.String(), attribute, value)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[UnendedFinding])
}
