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

// IncidentMessage is one thing to tell one channel: an incident began, it got worse, it is over, or it came back.
type IncidentMessage struct {
	ChannelID  string
	IncidentID string
	Title      string
	Severity   string
	Target     string
	Summary    string
	Ended      bool // it is over; the incident may still wait for what belongs to it
	Began      time.Time
	Over       *time.Time // since when it is over
	Attempts   int
	// Told is the severity that the channel was told last, and BeganAs what the incident was called
	// in the beginning. Told is empty for the first message.
	Told    string
	BeganAs string
	Closed  bool // the incident is closed, and nothing more will come
	Again   bool // the channel was told that it is over, and it is not
}

// Worse says that the channel was told of something milder.
func (m IncidentMessage) Worse() bool { return !m.Ended && !m.Again && m.Told != "" }

// incidentClearAfter is how long all has to be well before a channel hears so. If the trouble comes back after that, the
// next all-clear waits until the incident is closed, so that something that comes and goes is told once and not each time.
const incidentClearAfter = 2 * time.Minute

// IncidentMessages keeps track of which channel was told about which incident.
type IncidentMessages struct{}

// A receiver may be away for hours, or the way to it may be what is broken. A message is tried again after half a
// minute, then after longer waits of up to five minutes, for about a day.
const (
	incidentMessageFirstWait = 30 * time.Second
	incidentMessageLastWait  = 5 * time.Minute
	incidentMessageAttempts  = 290
)

func incidentMessageWait(attempts int) time.Duration {
	return min(time.Duration(attempts)*incidentMessageFirstWait, incidentMessageLastWait)
}

// Due lists what the tenant's channels have not been told yet, the oldest first: incidents that are open and severe
// enough, those that got worse since, the end of those a channel heard about, and those that came back after that. A
// signal of an alert rule that told this very channel is no news to it. An incident with a known cause always is: no rule
// says that. One whose beginning could not be told in time is told when it is over.
func (IncidentMessages) Due(ctx context.Context, s tenancy.Scope, now time.Time, limit int) ([]IncidentMessage, error) {
	rows, err := s.Q.Query(ctx, `
	WITH rank(severity, n) AS (VALUES ('critical', 1), ('warning', 2), ('info', 3))
	SELECT c.id::text, i.id::text, i.title, i.severity, i.target, COALESCE(NULLIF(i.cause_summary, ''), signal.summary, ''), i.status = 'resolved' OR is_now.cleared,
	       i.started_at, CASE WHEN i.status = 'resolved' THEN COALESCE(i.resolved_at, i.last_seen_at) WHEN is_now.cleared THEN over.since END, COALESCE(m.attempts, 0),
	       COALESCE(m.severity, ''), COALESCE(first.title, ''), i.status = 'resolved', is_now.again
	  FROM notification_channels c
	  JOIN rank wanted ON wanted.severity = c.incidents
	  JOIN incidents i ON i.tenant_id = c.tenant_id
	  JOIN rank is_ ON is_.severity = i.severity AND is_.n <= wanted.n
	  LEFT JOIN incident_messages m ON m.tenant_id = c.tenant_id AND m.channel_id = c.id AND m.incident_id = i.id
	  LEFT JOIN rank told ON told.severity = m.severity
	  LEFT JOIN LATERAL (SELECT s.summary FROM incident_signals s
	        WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind <> 'alert.resolved'
	          AND (told.n IS NULL OR s.severity = i.severity)
	          AND NOT (s.kind LIKE 'alert.%' AND EXISTS (SELECT 1 FROM alert_rules r, jsonb_array_elements(r.channels) told_by
	                WHERE r.tenant_id = s.tenant_id AND r.id::text = s.attributes->>'rule_id' AND told_by->>'channel_id' = c.id::text))
	        ORDER BY s.severity = i.severity DESC, s.kind LIKE 'alert.%', s.occurred_at DESC LIMIT 1) signal ON true
	  LEFT JOIN LATERAL (SELECT s.title FROM incident_signals s WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id
	        ORDER BY s.occurred_at LIMIT 1) first ON true
	  LEFT JOIN LATERAL (SELECT max(s.occurred_at) AS since FROM incident_signals s
	        WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind IN ('alert.resolved', 'bgp.over', 'slo.over')) over
	    ON i.status = 'open' AND m.state IN ('opening', 'opened', 'cleared') AND `+holdsAlerts+` AND NOT `+holdsUnended+`
	  CROSS JOIN LATERAL (SELECT COALESCE(m.state IN ('opening', 'opened') AND NOT m.returned AND over.since <= $4, false) AS cleared,
	        COALESCE(i.status = 'open' AND m.state = 'cleared' AND over.since IS NULL, false) AS again) is_now
	 WHERE c.tenant_id = $1 AND (m.next_at IS NULL OR m.next_at <= $2) AND (is_now.cleared OR is_now.again
	    OR i.status = 'open' AND (signal.summary IS NOT NULL OR told.n IS NULL AND i.cause_summary <> '')
	         AND (m.state IS NULL OR m.state = 'opening' OR m.state IN ('known', 'opened', 'failed') AND is_.n < told.n)
	    OR i.status = 'resolved' AND m.state IN ('opening', 'opened'))
	 ORDER BY i.last_seen_at LIMIT $3`, s.Tenant.String(), now, limit, now.Add(-incidentClearAfter))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[IncidentMessage])
}

// Told records how a message went. One that did not arrive is tried again after a while, and
// given up after a day.
func (IncidentMessages) Told(ctx context.Context, s tenancy.Scope, m IncidentMessage, arrived bool, now time.Time) error {
	state, severity, attempts, next := "opened", m.Severity, 0, now
	switch givenUp := m.Attempts+1 >= incidentMessageAttempts; {
	case arrived && m.Closed:
		state = "closed"
	case arrived && m.Ended:
		state = "cleared"
	case arrived, givenUp && m.Worse(): // the channel knows of the incident, and hears of its end
	case givenUp:
		state, attempts = "failed", m.Attempts+1
	default:
		severity, attempts = m.Told, m.Attempts+1
		next = now.Add(incidentMessageWait(attempts))
		if m.Again {
			state = "cleared"
		} else if !m.Ended && !m.Worse() {
			state = "opening"
		}
	}
	_, err := s.Q.Exec(ctx, `INSERT INTO incident_messages AS m (tenant_id, channel_id, incident_id, state, severity, attempts, next_at, returned)
		 SELECT $1, $2, $3, $4, $5, $6, $7, $8 WHERE EXISTS (SELECT 1 FROM notification_channels WHERE tenant_id = $1 AND id = $2)
		 ON CONFLICT (tenant_id, channel_id, incident_id) DO UPDATE SET state = EXCLUDED.state, severity = EXCLUDED.severity,
		  attempts = EXCLUDED.attempts, next_at = EXCLUDED.next_at, returned = m.returned OR EXCLUDED.returned, updated_at = now()`,
		s.Tenant.String(), m.ChannelID, m.IncidentID, state, severity, attempts, next, arrived && m.Again)
	return err
}
