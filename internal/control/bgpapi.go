// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	bgpEventsDefaultLimit = 100
	bgpEventsMaxLimit     = 200
)

type bgpEventItem struct {
	ID         string            `json:"id"`
	IncidentID string            `json:"incident_id"`
	Kind       string            `json:"kind"`
	Severity   incident.Severity `json:"severity"`
	Title      string            `json:"title"`
	Summary    string            `json:"summary,omitempty"`
	Target     string            `json:"target,omitempty"`
	Prefix     string            `json:"prefix,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	OccurredAt time.Time         `json:"occurred_at"`
	// Lasting says that this is about something that lasts, such as a route that a stranger announces, and whose end
	// is noted. OverAt is that end: while it is absent, the trouble goes on.
	Lasting bool       `json:"lasting"`
	OverAt  *time.Time `json:"over_at,omitempty"`
}

// handleListBGPEvents serves GET /v1/bgp/events — the tenant's durable BGP
// routing event read model. The data source is incident_signals because the BGP
// consumer already normalizes bus events into the cross-plane incident timeline.
func (s *Server) handleListBGPEvents(w http.ResponseWriter, r *http.Request) error {
	limit, err := intParam(r, "limit", bgpEventsDefaultLimit)
	if err != nil {
		return err
	}
	if limit > bgpEventsMaxLimit {
		limit = bgpEventsMaxLimit
	}
	if s.pool == nil {
		if _, err := s.principalTenant(r); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items":           []bgpEventItem{},
			"bgp_running":     false,
			"effective_limit": limit,
			"truncated":       false,
		})
		return nil
	}

	prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
	asn := normalizeASNFilter(r.URL.Query().Get("asn"))
	var items []bgpEventItem
	var running bool
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var e error
		if items, e = listBGPEventItems(ctx, sc, prefix, asn, limit+1); e != nil {
			return e
		}
		running, e = (store.Agents{}).PlaneMeasured(ctx, sc, "bgp")
		return e
	}); err != nil {
		return err
	}
	if items == nil {
		items = []bgpEventItem{}
	}
	items, truncated := trimVerdictItems(items, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":           items,
		"bgp_running":     running,
		"effective_limit": limit,
		"truncated":       truncated,
	})
	return nil
}

func normalizeASNFilter(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(strings.ToUpper(raw), "AS")
	return strings.TrimSpace(raw)
}

func listBGPEventItems(ctx context.Context, sc tenancy.Scope, prefix, asn string, limit int) ([]bgpEventItem, error) {
	rows, err := sc.Q.Query(ctx,
		`SELECT incident_id::text, kind, severity, title, summary, target, prefix, attributes, occurred_at, attributes ? 'finding',
		        (SELECT min(e.occurred_at) FROM incident_signals e WHERE e.tenant_id = s.tenant_id AND e.incident_id = s.incident_id AND e.kind = 'bgp.over'
		           AND e.attributes->>'finding' = s.attributes->>'finding' AND e.occurred_at >= s.occurred_at)
		   FROM incident_signals s
		  WHERE plane = 'bgp' AND kind <> 'bgp.over'
		    AND ($1 = '' OR prefix = $1 OR target = $1)
		    AND ($2 = '' OR attributes->>'new_origin_asn' = $2
		              OR attributes->>'old_origin_asn' = $2
		              OR attributes->>'origin_asn' = $2
		              OR attributes->>'peer_asn' = $2)
		  ORDER BY occurred_at DESC
		  LIMIT $3`, prefix, asn, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []bgpEventItem{}
	for rows.Next() {
		var item bgpEventItem
		var severity string
		var attrs []byte
		if err := rows.Scan(&item.IncidentID, &item.Kind, &severity, &item.Title,
			&item.Summary, &item.Target, &item.Prefix, &attrs, &item.OccurredAt, &item.Lasting, &item.OverAt); err != nil {
			return nil, err
		}
		item.ID = item.IncidentID
		item.Severity = incident.Severity(severity)
		if len(attrs) > 0 {
			item.Attributes = map[string]string{}
			if err := json.Unmarshal(attrs, &item.Attributes); err != nil {
				return nil, err
			}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
