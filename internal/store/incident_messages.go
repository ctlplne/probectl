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

// IncidentMessage is one thing to tell one channel: an incident began, or it ended.
type IncidentMessage struct {
	ChannelID  string
	IncidentID string
	Title      string
	Severity   string
	Target     string
	Summary    string
	Ended      bool
	At         time.Time
	Attempts   int
}

// IncidentMessages keeps track of which channel was told about which incident.
type IncidentMessages struct{}

// maxIncidentMessageAttempts is how often a message is tried before it is given up.
const maxIncidentMessageAttempts = 5

// Due lists what the tenant's channels have not been told yet, the oldest first: incidents that
// are open and severe enough, and the end of those a channel heard about. A signal of an alert rule
// that told this very channel is no news to it. An incident with a known cause always is: no rule says that.
func (IncidentMessages) Due(ctx context.Context, s tenancy.Scope, now time.Time, limit int) ([]IncidentMessage, error) {
	rows, err := s.Q.Query(ctx, `
	WITH rank(severity, n) AS (VALUES ('critical', 1), ('warning', 2), ('info', 3))
	SELECT c.id::text, i.id::text, i.title, i.severity, i.target, COALESCE(NULLIF(i.cause_summary, ''), signal.summary, ''), i.status = 'resolved',
	       CASE WHEN i.status = 'resolved' THEN COALESCE(i.resolved_at, i.last_seen_at) ELSE i.started_at END, COALESCE(m.attempts, 0)
	  FROM notification_channels c
	  JOIN rank wanted ON wanted.severity = c.incidents
	  JOIN incidents i ON i.tenant_id = c.tenant_id
	  JOIN rank is_ ON is_.severity = i.severity AND is_.n <= wanted.n
	  LEFT JOIN incident_messages m ON m.tenant_id = c.tenant_id AND m.channel_id = c.id AND m.incident_id = i.id
	  LEFT JOIN LATERAL (SELECT s.summary FROM incident_signals s
	        WHERE s.tenant_id = i.tenant_id AND s.incident_id = i.id AND s.kind <> 'alert.resolved'
	          AND NOT (s.kind LIKE 'alert.%' AND EXISTS (SELECT 1 FROM alert_rules r, jsonb_array_elements(r.channels) told
	                WHERE r.tenant_id = s.tenant_id AND r.id::text = s.attributes->>'rule_id' AND told->>'channel_id' = c.id::text))
	        ORDER BY s.kind LIKE 'alert.%', s.occurred_at DESC LIMIT 1) signal ON true
	 WHERE c.tenant_id = $1 AND (
	       i.status = 'open' AND (signal.summary IS NOT NULL OR i.cause_summary <> '') AND (m.state IS NULL OR m.state = 'opening' AND m.next_at <= $2)
	    OR i.status = 'resolved' AND m.state = 'opened' AND m.next_at <= $2)
	 ORDER BY i.last_seen_at LIMIT $3`, s.Tenant.String(), now, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[IncidentMessage])
}

// Told records how a message went. One that did not arrive is tried again after a while, and
// given up after a few times.
func (IncidentMessages) Told(ctx context.Context, s tenancy.Scope, m IncidentMessage, arrived bool, now time.Time) error {
	state, attempts, next := "opened", 0, now
	switch {
	case arrived && m.Ended:
		state = "closed"
	case arrived:
	case m.Attempts+1 >= maxIncidentMessageAttempts:
		state, attempts = "failed", m.Attempts+1
	default:
		attempts = m.Attempts + 1
		next = now.Add(time.Duration(attempts*attempts) * 30 * time.Second)
		if !m.Ended {
			state = "opening"
		}
	}
	_, err := s.Q.Exec(ctx, `INSERT INTO incident_messages (tenant_id, channel_id, incident_id, state, attempts, next_at)
		 SELECT $1, $2, $3, $4, $5, $6 WHERE EXISTS (SELECT 1 FROM notification_channels WHERE tenant_id = $1 AND id = $2)
		 ON CONFLICT (tenant_id, channel_id, incident_id) DO UPDATE SET state = EXCLUDED.state, attempts = EXCLUDED.attempts,
		  next_at = EXCLUDED.next_at, updated_at = now()`, s.Tenant.String(), m.ChannelID, m.IncidentID, state, attempts, next)
	return err
}
