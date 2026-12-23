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

// IncidentDigest is all the incidents of one title in a time window.
type IncidentDigest struct {
	Title    string
	Severity string
	Times    int
	Open     int
	// Lasted is how long they lasted together, inside the window.
	Lasted time.Duration
	LastAt time.Time
}

// IncidentDigests sums up what went wrong between two times, the worst and the longest
// first. Incidents that are for the record only are left out.
func IncidentDigests(ctx context.Context, s tenancy.Scope, from, to time.Time) ([]IncidentDigest, error) {
	rows, err := s.Q.Query(ctx, `SELECT title, CASE WHEN bool_or(severity = 'critical') THEN 'critical' ELSE 'warning' END,
	       count(*)::int, count(*) FILTER (WHERE status = 'open')::int,
	       sum(extract(epoch FROM least(COALESCE(resolved_at, $3), $3) - greatest(started_at, $2)))::bigint, max(started_at)
	  FROM incidents
	 WHERE tenant_id = $1 AND severity IN ('critical', 'warning') AND started_at < $3
	   AND (status = 'open' OR COALESCE(resolved_at, last_seen_at) >= $2)
	 GROUP BY title
	 ORDER BY bool_or(severity = 'critical') DESC, bool_or(status = 'open') DESC, 5 DESC, title`, s.Tenant.String(), from, to)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (IncidentDigest, error) {
		var d IncidentDigest
		var seconds int64
		err := row.Scan(&d.Title, &d.Severity, &d.Times, &d.Open, &seconds, &d.LastAt)
		d.Lasted = time.Duration(max(seconds, 0)) * time.Second
		return d, err
	})
}
