// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
)

// Incidents is the tenant-scoped incident repository. RLS confines every row to
// the caller's tenant (F50), so correlation and the timeline never cross tenants.
type Incidents struct{}

const incidentCols = `id::text, tenant_id::text, status, severity, title, target, prefix,
	started_at, last_seen_at, resolved_at, resolution, signal_count,
	entity_context_id::text, entity_id::text, identity_lookup_attempted, cause_key, cause_summary, taken_by, taken_at`

// incidentColsOf names the same columns of one table in a join.
func incidentColsOf(table string) string {
	columns := strings.Split(incidentCols, ",")
	for i, column := range columns {
		columns[i] = table + "." + strings.TrimSpace(column)
	}
	return strings.Join(columns, ", ")
}

const correlationOverrideCols = `id::text, tenant_id::text, source_incident_id::text,
	detached_incident_id::text, source_signal_id::text, plane, kind, target, prefix,
	reason, active, created_by, created_at, reversed_by, reversal_reason, reversed_at,
	entity_context_id::text, entity_id::text, identity_lookup_attempted`

func scanIncident(row interface{ Scan(...any) error }, inc *incident.Incident) error {
	var status, severity string
	var contextID, entityID *string
	var causeKey, causeSummary string
	if err := row.Scan(&inc.ID, &inc.TenantID, &status, &severity, &inc.Title, &inc.Target,
		&inc.Prefix, &inc.StartedAt, &inc.LastSeenAt, &inc.ResolvedAt, &inc.Resolution, &inc.SignalCount,
		&contextID, &entityID, &inc.IdentityLookupAttempted, &causeKey, &causeSummary, &inc.TakenBy, &inc.TakenAt); err != nil {
		return err
	}
	inc.Cause = incident.NewCommonCause(causeKey, causeSummary)
	if contextID != nil {
		inc.IdentityContextID = *contextID
	}
	if entityID != nil {
		inc.IdentityEntityID = *entityID
	}
	inc.Status = incident.Status(status)
	inc.Severity = incident.Severity(severity)
	return nil
}

// Create inserts a new open incident seeded from a signal.
func (Incidents) Create(ctx context.Context, s tenancy.Scope, in incident.Incident) (*incident.Incident, error) {
	var inc incident.Incident
	var causeKey, causeSummary string
	if in.Cause != nil {
		causeKey, causeSummary = in.Cause.ID().String(), in.Cause.Summary
	}
	err := scanIncident(s.Q.QueryRow(ctx,
		`INSERT INTO incidents
		   (tenant_id, status, severity, severity_rank, title, target, prefix, started_at, last_seen_at, signal_count,
		    entity_context_id, entity_id, identity_lookup_attempted, cause_key, cause_summary)
		 VALUES ($1, 'open', $2, $3, $4, $5, $6, $7, $8, 0, NULLIF($9,'')::uuid, NULLIF($10,'')::uuid, $11, $12, $13)
		 RETURNING `+incidentCols,
		s.Tenant.String(), string(in.Severity), incident.SeverityRank(in.Severity),
		in.Title, in.Target, in.Prefix, in.StartedAt, in.LastSeenAt,
		in.IdentityContextID, in.IdentityEntityID, in.IdentityLookupAttempted, causeKey, causeSummary), &inc)
	if err != nil {
		return nil, mapWriteErr("incident", err)
	}
	return &inc, nil
}

// OpenIncidents returns the tenant's open incidents, most-recently-active first
// (the correlation candidate set).
func (Incidents) OpenIncidents(ctx context.Context, s tenancy.Scope) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+`
		FROM incidents WHERE status = 'open' ORDER BY last_seen_at DESC LIMIT 200`)
}

// EndedIn returns the incidents that went on in a time and are over, the newest first.
func (Incidents) EndedIn(ctx context.Context, s tenancy.Scope, from, to time.Time) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+` FROM incidents
		WHERE tenant_id = $1 AND status = 'resolved' AND last_seen_at >= $2 AND started_at <= $3 ORDER BY last_seen_at DESC LIMIT 20`, s.Tenant.String(), from, to)
}

// sameAgent holds where two signals come from the same agent. One that names none, such as a signal
// from before agents were kept, goes with every other.
func sameAgent(a, b string) string {
	return `(coalesce(` + a + `, '') = coalesce(` + b + `, '') OR coalesce(` + a + `, '') = '' OR coalesce(` + b + `, '') = '')`
}

// OpenIncidentsHolding returns the tenant's open incidents with a signal of the alert that
// end ends: the same rule about the same target, seen by the same agent, or the same finding. Most recently active first.
func (Incidents) OpenIncidentsHolding(ctx context.Context, s tenancy.Scope, end incident.Signal) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+` FROM incidents
		WHERE tenant_id = $1 AND status = 'open' AND EXISTS (
		  SELECT 1 FROM incident_signals s WHERE s.tenant_id = $1 AND s.incident_id = incidents.id
		    AND (s.kind LIKE 'alert.%' AND s.kind <> 'alert.resolved'
		      AND s.attributes->>'rule_id' = $2 AND s.target = $3 AND `+sameAgent(`s.attributes->>'agent_id'`, `$4::text`)+`
		     OR $5::text <> '' AND s.kind <> 'bgp.over' AND s.attributes->>'finding' = $5::text))
		ORDER BY last_seen_at DESC LIMIT 20`, s.Tenant.String(), end.Attributes["rule_id"], end.Target, end.Attributes["agent_id"], end.Attributes[incident.FindingAttribute])
}

// OpenIncidentsExplained returns the tenant's open incidents in which every signal is one of the
// measurements, most recently active first.
func (Incidents) OpenIncidentsExplained(ctx context.Context, s tenancy.Scope, measurements []string) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+` FROM incidents
		WHERE tenant_id = $1 AND status = 'open'
		  AND EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = $1 AND s.incident_id = incidents.id)
		  AND NOT EXISTS (SELECT 1 FROM incident_signals s WHERE s.tenant_id = $1 AND s.incident_id = incidents.id
		    AND coalesce(s.attributes->>'measurement', '') <> ALL ($2::text[]))
		ORDER BY last_seen_at DESC LIMIT 20`, s.Tenant.String(), measurements)
}

// RoutesTurned are the routes of one agent that were reported as changed.
type RoutesTurned struct {
	Agent   string // its name
	Changes []RouteTurned
}

// RouteTurned is one of them.
type RouteTurned struct {
	Measurement, Target string
	At                  time.Time
}

// RoutesTurned returns those since a time, each destination once.
func (Incidents) RoutesTurned(ctx context.Context, s tenancy.Scope, agent string, since time.Time) (RoutesTurned, error) {
	var out RoutesTurned
	if err := s.Q.QueryRow(ctx, `SELECT COALESCE((SELECT COALESCE(NULLIF(name, ''), hostname) FROM agents WHERE tenant_id = $1 AND id::text = $2), 'an agent')`,
		s.Tenant.String(), agent).Scan(&out.Agent); err != nil {
		return out, err
	}
	rows, err := s.Q.Query(ctx, `SELECT attributes->>'measurement', target, min(occurred_at) FROM incident_signals
		WHERE tenant_id = $1 AND kind = 'path.change' AND attributes->>'agent_id' = $2 AND occurred_at >= $3 AND attributes ? 'measurement'
		GROUP BY 1, 2 ORDER BY 3`, s.Tenant.String(), agent, since)
	if err != nil {
		return out, err
	}
	out.Changes, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RouteTurned])
	return out, err
}

// SetCause gives an open incident its cause. A cause that is new to it brings its title.
func (Incidents) SetCause(ctx context.Context, s tenancy.Scope, id string, cause incident.SharedCause) error {
	_, err := s.Q.Exec(ctx, `UPDATE incidents
		SET title = CASE WHEN cause_key = $3 THEN title ELSE $4 END, cause_key = $3, cause_summary = $5
		WHERE tenant_id = $1 AND id = $2 AND status = 'open'`,
		s.Tenant.String(), id, cause.ID.String(), cause.Title, cause.Summary)
	return err
}

// DefaultIncidentListLimit bounds an unqualified incident list read.
const DefaultIncidentListLimit = 500

// List returns the tenant's incidents, most-recently-active first, and whether
// the tenant has MORE than the caller asked for.
//
// DPR-151: this used to hide a bare LIMIT 500 inside the query and return the
// rows alone, so a tenant with 600 incidents was handed 500 that presented
// themselves as all of them. It reads limit+1 and trims, which is the cheapest
// honest way to know the difference between "that is everything" and "that is
// the first 500".
func (Incidents) List(ctx context.Context, s tenancy.Scope, limit int) ([]incident.Incident, bool, error) {
	if limit <= 0 || limit > 1001 {
		limit = DefaultIncidentListLimit
	}
	rows, err := queryIncidents(ctx, s, `SELECT `+incidentCols+`
		FROM incidents ORDER BY last_seen_at DESC LIMIT $1`, limit+1)
	if err != nil {
		return nil, false, err
	}
	if len(rows) > limit {
		return rows[:limit], true, nil
	}
	return rows, false, nil
}

// OfTest returns the incidents in which a test raised an alarm, the most recently active first. An incident has the name of
// a cause or of a target, and the test of two agents is neither.
func (Incidents) OfTest(ctx context.Context, s tenancy.Scope, testID string, limit int) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+` FROM incidents
	  WHERE tenant_id = $1 AND id IN (SELECT incident_id FROM incident_signals WHERE tenant_id = $1 AND attributes->>'test_id' = $2)
	  ORDER BY last_seen_at DESC LIMIT $3`, s.Tenant.String(), testID, limit)
}

// ForTicketSync returns the incidents whose tickets may need a change: the limit
// most recently active ones, and up to limit older ones whose ticket is still
// open though the incident is resolved, or the other way round.
func (Incidents) ForTicketSync(ctx context.Context, s tenancy.Scope, limit int) ([]incident.Incident, error) {
	return queryIncidents(ctx, s, `SELECT `+incidentCols+` FROM incidents
	  WHERE tenant_id = $1 AND (
	    id IN (SELECT id FROM incidents WHERE tenant_id = $1 ORDER BY last_seen_at DESC LIMIT $2)
	    OR id IN (SELECT l.incident_id FROM incident_integrations l
	                JOIN incidents i ON i.tenant_id = l.tenant_id AND i.id = l.incident_id
	               WHERE l.tenant_id = $1 AND (i.status = 'resolved') <> (l.status = 'resolved')
	               ORDER BY l.updated_at LIMIT $2))
	  ORDER BY last_seen_at DESC`, s.Tenant.String(), limit)
}

// Matching returns the tenant's incidents that match, most recently active
// first and at most limit. It reads the list as a stream, so an old match is
// found however many newer incidents there are.
func (Incidents) Matching(ctx context.Context, s tenancy.Scope, limit int, match func(incident.Incident) bool) ([]incident.Incident, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+incidentCols+` FROM incidents ORDER BY last_seen_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []incident.Incident{}
	for len(out) < limit && rows.Next() {
		var inc incident.Incident
		if err := scanIncident(rows, &inc); err != nil {
			return nil, err
		}
		if match(inc) {
			out = append(out, inc)
		}
	}
	return out, rows.Err()
}

// ListDiscoveryCandidates returns recent incidents whose target is not an
// aggregate outage scope. Vantage outage targets are ASN/country/region codes,
// while external-correlated outage signals still name real test endpoints.
// Both the candidate and scope classification are confined to the same tenant.
func (Incidents) ListDiscoveryCandidates(ctx context.Context, s tenancy.Scope, limit int) ([]incident.Incident, error) {
	if limit <= 0 || limit > 1000 {
		limit = DefaultIncidentListLimit
	}
	return queryIncidents(ctx, s, `SELECT `+incidentCols+`
  FROM incidents
  WHERE tenant_id = $1 AND NOT EXISTS (
   SELECT 1 FROM incident_signals AS scope_signal
   WHERE scope_signal.tenant_id = incidents.tenant_id
    AND scope_signal.incident_id = incidents.id
    AND scope_signal.target = incidents.target
    AND scope_signal.plane = 'outage'
    AND scope_signal.kind = 'outage.vantage_detected'
  )
  ORDER BY last_seen_at DESC LIMIT $2`, s.Tenant.String(), limit)
}

func queryIncidents(ctx context.Context, s tenancy.Scope, sql string, args ...any) ([]incident.Incident, error) {
	rows, err := s.Q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []incident.Incident{}
	for rows.Next() {
		var inc incident.Incident
		if err := scanIncident(rows, &inc); err != nil {
			return nil, err
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

// Get returns an incident with its full signal timeline (time-ordered).
func (Incidents) Get(ctx context.Context, s tenancy.Scope, id string) (*incident.Incident, error) {
	var inc incident.Incident
	if err := scanIncident(s.Q.QueryRow(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id), &inc); err != nil {
		return nil, notFound("incident", err)
	}
	rows, err := s.Q.Query(ctx,
		`SELECT id::text, plane, kind, severity, title, summary, target, prefix, attributes, occurred_at,
		        entity_context_id::text, entity_id::text, identity_lookup_attempted
		 FROM incident_signals WHERE incident_id = $1 ORDER BY occurred_at, id LIMIT $2`,
		id, incident.MaxSignalsPerRead+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(inc.Signals) == incident.MaxSignalsPerRead {
			inc.SignalsTruncated = true
			inc.SignalsLimit = incident.MaxSignalsPerRead
			break
		}
		var sig incident.Signal
		var severity string
		var attrs []byte
		var contextID, entityID *string
		if err := rows.Scan(&sig.ID, &sig.Plane, &sig.Kind, &severity, &sig.Title, &sig.Summary,
			&sig.Target, &sig.Prefix, &attrs, &sig.OccurredAt,
			&contextID, &entityID, &sig.IdentityLookupAttempted); err != nil {
			return nil, err
		}
		if contextID != nil {
			sig.IdentityContextID = *contextID
		}
		if entityID != nil {
			sig.IdentityEntityID = *entityID
		}
		sig.Severity = incident.Severity(severity)
		sig.TenantID = inc.TenantID
		sig.Attributes = map[string]string{}
		if len(attrs) > 0 {
			if err := json.Unmarshal(attrs, &sig.Attributes); err != nil {
				return nil, err
			}
		}
		inc.Signals = append(inc.Signals, sig)
	}
	if inc.SignalCount > len(inc.Signals) {
		inc.SignalsTruncated = true
		inc.SignalsLimit = incident.MaxSignalsPerRead
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return nil, rowErr
	}
	overrides, err := (Incidents{}).ListCorrelationOverrides(ctx, s, id)
	if err != nil {
		return nil, err
	}
	inc.CorrelationOverrides = overrides
	return &inc, nil
}

func scanCorrelationOverride(row interface{ Scan(...any) error }, override *incident.CorrelationOverride) error {
	var contextID, entityID *string
	if err := row.Scan(
		&override.ID, &override.TenantID, &override.SourceIncidentID,
		&override.DetachedIncidentID, &override.SourceSignalID, &override.Plane,
		&override.Kind, &override.Target, &override.Prefix, &override.Reason,
		&override.Active, &override.CreatedBy, &override.CreatedAt,
		&override.ReversedBy, &override.ReversalReason, &override.ReversedAt,
		&contextID, &entityID, &override.IdentityLookupAttempted,
	); err != nil {
		return err
	}
	if contextID != nil {
		override.IdentityContextID = *contextID
	}
	if entityID != nil {
		override.IdentityEntityID = *entityID
	}
	return nil
}

// ActiveCorrelationOverrides returns active exclusions matching this exact
// signal shape. RLS is the outer boundary; the explicit tenant predicate is
// defense in depth and supports the match index.
func (Incidents) ActiveCorrelationOverrides(ctx context.Context, s tenancy.Scope, sig incident.Signal) ([]incident.CorrelationOverride, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+correlationOverrideCols+`
		FROM incident_correlation_overrides
		WHERE tenant_id = $1 AND active AND plane = $2 AND kind = $3 AND target = $4 AND prefix = $5
		  AND (NOT identity_lookup_attempted OR entity_id IS NOT NULL)
		  AND identity_lookup_attempted = $6
		  AND entity_context_id IS NOT DISTINCT FROM NULLIF($7,'')::uuid
		  AND entity_id IS NOT DISTINCT FROM NULLIF($8,'')::uuid
		ORDER BY created_at DESC`,
		s.Tenant.String(), sig.Plane, sig.Kind, sig.Target, sig.Prefix,
		sig.IdentityLookupAttempted, sig.IdentityContextID, sig.IdentityEntityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []incident.CorrelationOverride{}
	for rows.Next() {
		var override incident.CorrelationOverride
		if err := scanCorrelationOverride(rows, &override); err != nil {
			return nil, err
		}
		out = append(out, override)
	}
	return out, rows.Err()
}

// ListCorrelationOverrides returns active and reversed rows for one source
// incident so operator intent and its reversal remain visible.
func (Incidents) ListCorrelationOverrides(ctx context.Context, s tenancy.Scope, incidentID string) ([]incident.CorrelationOverride, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+correlationOverrideCols+`
		FROM incident_correlation_overrides WHERE source_incident_id = $1
		ORDER BY created_at DESC`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []incident.CorrelationOverride{}
	for rows.Next() {
		var override incident.CorrelationOverride
		if err := scanCorrelationOverride(rows, &override); err != nil {
			return nil, err
		}
		out = append(out, override)
	}
	return out, rows.Err()
}

// CreateUngroupOverride preserves the original evidence, creates a standalone
// incident from the selected signal, and installs the durable exclusion used by
// every later correlation run. The caller and audit append share the tenant
// transaction.
func (Incidents) CreateUngroupOverride(ctx context.Context, s tenancy.Scope, sourceIncidentID, sourceSignalID, reason, actor string) (*incident.CorrelationOverride, *incident.Incident, error) {
	if _, err := s.Q.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('incident:'||$1::text, 0))`,
		s.Tenant.String()); err != nil {
		return nil, nil, err
	}
	var source incident.Signal
	var severity string
	var attrs []byte
	var contextID, entityID *string
	err := s.Q.QueryRow(ctx, `SELECT id::text, plane, kind, severity, title, summary, target, prefix, attributes, occurred_at,
		entity_context_id::text, entity_id::text, identity_lookup_attempted
		FROM incident_signals WHERE id = $1 AND incident_id = $2`, sourceSignalID, sourceIncidentID).Scan(
		&source.ID, &source.Plane, &source.Kind, &severity, &source.Title,
		&source.Summary, &source.Target, &source.Prefix, &attrs, &source.OccurredAt,
		&contextID, &entityID, &source.IdentityLookupAttempted)
	if err != nil {
		return nil, nil, notFound("incident signal", err)
	}
	source.TenantID = s.Tenant.String()
	if contextID != nil {
		source.IdentityContextID = *contextID
	}
	if entityID != nil {
		source.IdentityEntityID = *entityID
	}
	source.Severity = incident.Severity(severity)
	source.Attributes = map[string]string{}
	if len(attrs) > 0 {
		if err := json.Unmarshal(attrs, &source.Attributes); err != nil {
			return nil, nil, err
		}
	}
	var sourceCount int
	if err := s.Q.QueryRow(ctx, `SELECT signal_count FROM incidents WHERE id = $1`, sourceIncidentID).Scan(&sourceCount); err != nil {
		return nil, nil, notFound("incident", err)
	}
	if sourceCount <= 1 {
		return nil, nil, apierror.Conflict("the only signal is already an independent incident")
	}
	var exists bool
	if err := s.Q.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM incident_correlation_overrides
		WHERE source_incident_id = $1 AND plane = $2 AND kind = $3 AND target = $4 AND prefix = $5 AND active
		  AND identity_lookup_attempted=$6
		  AND entity_context_id IS NOT DISTINCT FROM NULLIF($7,'')::uuid
		  AND entity_id IS NOT DISTINCT FROM NULLIF($8,'')::uuid
	)`, sourceIncidentID, source.Plane, source.Kind, source.Target, source.Prefix,
		source.IdentityLookupAttempted, source.IdentityContextID, source.IdentityEntityID).Scan(&exists); err != nil {
		return nil, nil, err
	}
	if exists {
		return nil, nil, apierror.Conflict("an active override already covers this signal shape")
	}

	child, err := (Incidents{}).Create(ctx, s, incident.Incident{
		TenantID: s.Tenant.String(), Status: incident.StatusOpen, Severity: source.Severity,
		Title: source.Title, Target: source.Target, Prefix: source.Prefix,
		StartedAt: source.OccurredAt, LastSeenAt: source.OccurredAt,
		IdentityContextID: source.IdentityContextID, IdentityEntityID: source.IdentityEntityID,
		IdentityLookupAttempted: source.IdentityLookupAttempted,
	})
	if err != nil {
		return nil, nil, err
	}
	var override incident.CorrelationOverride
	err = scanCorrelationOverride(s.Q.QueryRow(ctx, `INSERT INTO incident_correlation_overrides
		(tenant_id, source_incident_id, detached_incident_id, source_signal_id,
		 plane, kind, target, prefix, reason, active, created_by,
		 entity_context_id, entity_id, identity_lookup_attempted)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, $10,
		        NULLIF($11,'')::uuid, NULLIF($12,'')::uuid, $13)
		RETURNING `+correlationOverrideCols,
		s.Tenant.String(), sourceIncidentID, child.ID, sourceSignalID,
		source.Plane, source.Kind, source.Target, source.Prefix, strings.TrimSpace(reason), actor,
		source.IdentityContextID, source.IdentityEntityID, source.IdentityLookupAttempted), &override)
	if err != nil {
		return nil, nil, mapWriteErr("incident correlation override", err)
	}
	clone := source
	clone.ID = ""
	clone.Attributes = copyStringMap(source.Attributes)
	clone.Attributes["correlation.state"] = "root"
	clone.Attributes["correlation.parent_incident_id"] = child.ID
	clone.Attributes["correlation.reason"] = "operator_ungroup_override_created_independent_incident"
	clone.Attributes["correlation.override_id"] = override.ID
	clone.Attributes["correlation.excluded_parent_incident_id"] = sourceIncidentID
	clone.Attributes["correlation.match_confidence"] = "operator_decision"
	detached, err := (Incidents{}).AppendSignal(ctx, s, child.ID, clone)
	if err != nil {
		return nil, nil, err
	}
	if _, err := s.Q.Exec(ctx, `UPDATE incident_signals
		SET attributes = attributes || jsonb_build_object(
		  'correlation.override_id', $2::text,
		  'correlation.detached_incident_id', $3::text,
		  'correlation.override_state', 'active')
		WHERE id = $1`, sourceSignalID, override.ID, child.ID); err != nil {
		return nil, nil, err
	}
	return &override, detached, nil
}

// ReverseCorrelationOverride removes the exclusion for later correlation runs;
// it never deletes either timeline.
func (Incidents) ReverseCorrelationOverride(ctx context.Context, s tenancy.Scope, sourceIncidentID, overrideID, actor, reason string) (*incident.CorrelationOverride, error) {
	var override incident.CorrelationOverride
	err := scanCorrelationOverride(s.Q.QueryRow(ctx, `UPDATE incident_correlation_overrides SET
		active = false, reversed_by = $3, reversal_reason = $4, reversed_at = now()
		WHERE id = $1 AND source_incident_id = $2 AND active
		RETURNING `+correlationOverrideCols,
		overrideID, sourceIncidentID, actor, strings.TrimSpace(reason)), &override)
	if err != nil {
		return nil, notFound("active incident correlation override", err)
	}
	if _, err := s.Q.Exec(ctx, `UPDATE incident_signals
		SET attributes = attributes || jsonb_build_object('correlation.override_state', 'reversed')
		WHERE id = $1`, override.SourceSignalID); err != nil {
		return nil, err
	}
	return &override, nil
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+8)
	for key, value := range in {
		out[key] = value
	}
	return out
}

// ThreatDetections returns recent attributed threat signals from the durable
// incident timeline. The caller supplies a tenant-scoped Scope, so RLS confines
// the read before the WHERE clause runs; this is the shared-store backing for
// GET /v1/threat/detections in HA deployments.
func (Incidents) ThreatDetections(ctx context.Context, s tenancy.Scope, limit int) ([]threat.Detection, error) {
	if limit <= 0 || limit > threat.DefaultMaxDetectionsPerTenant {
		limit = threat.DefaultMaxDetectionsPerTenant
	}
	rows, err := s.Q.Query(ctx,
		`SELECT id::text, incident_id::text, kind, severity, title, summary, target, attributes, occurred_at
		   FROM incident_signals
		  WHERE plane = 'threat'
		    AND (attributes ? 'intel.source' OR attributes ? 'detector.rule')
		  ORDER BY occurred_at DESC, id
		  LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []threat.Detection{}
	for rows.Next() {
		var sig incident.Signal
		var signalID, incidentID, severity string
		var attrs []byte
		if err := rows.Scan(&signalID, &incidentID, &sig.Kind, &severity, &sig.Title, &sig.Summary,
			&sig.Target, &attrs, &sig.OccurredAt); err != nil {
			return nil, err
		}
		sig.TenantID = s.Tenant.String()
		sig.Plane = "threat"
		sig.Severity = incident.Severity(severity)
		sig.Attributes = map[string]string{}
		if len(attrs) > 0 {
			if err := json.Unmarshal(attrs, &sig.Attributes); err != nil {
				return nil, err
			}
		}
		if d, ok := threat.DetectionFromSignal(sig, incidentID); ok {
			// The stored signal is the detection: its id names it, so two
			// detections on one incident are told apart (the console's
			// Details opened the first one for every row while this was "").
			d.ID = signalID
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// AppendSignal inserts a signal and atomically updates the incident's last-seen,
// severity (max), and signal count, returning the refreshed incident. The caller
// runs this inside a tenant-scoped transaction (tenancy.InTenant), so the insert
// and update are atomic.
func (Incidents) AppendSignal(ctx context.Context, s tenancy.Scope, incidentID string, sig incident.Signal) (*incident.Incident, error) {
	attrs := "{}"
	if sig.Attributes != nil {
		b, err := json.Marshal(sig.Attributes)
		if err != nil {
			return nil, err
		}
		attrs = string(b)
	}
	tag, err := s.Q.Exec(ctx,
		`INSERT INTO incident_signals
		   (tenant_id, incident_id, plane, kind, severity, title, summary, target, prefix, attributes, occurred_at, fingerprint,
		    entity_context_id, entity_id, identity_lookup_attempted)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12,
	         NULLIF($13,'')::uuid, NULLIF($14,'')::uuid, $15)
		 ON CONFLICT (incident_id, fingerprint) WHERE fingerprint <> '' DO NOTHING`,
		s.Tenant.String(), incidentID, sig.Plane, sig.Kind, string(sig.Severity),
		sig.Title, sig.Summary, sig.Target, sig.Prefix, attrs, sig.OccurredAt, sig.Fingerprint(),
		sig.IdentityContextID, sig.IdentityEntityID, sig.IdentityLookupAttempted)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		// DPR-078: an identical signal (re-delivered by the at-least-once bus or
		// re-published by an analyzer re-run) is already on the timeline; the
		// aggregates must not count it twice.
		var inc incident.Incident
		if err := scanIncident(s.Q.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, incidentID), &inc); err != nil {
			return nil, notFound("incident", err)
		}
		return &inc, nil
	}

	var inc incident.Incident
	err = scanIncident(s.Q.QueryRow(ctx,
		`UPDATE incidents SET
		   signal_count  = signal_count + 1,
		   last_seen_at  = GREATEST(last_seen_at, $2),
		   started_at    = LEAST(started_at, $2),
		   severity      = CASE WHEN $3 > severity_rank THEN $4 ELSE severity END,
		   title         = CASE WHEN $3 > severity_rank AND cause_key = '' THEN $5 ELSE title END,
		   severity_rank = GREATEST(severity_rank, $3)
		 WHERE id = $1
		 RETURNING `+incidentCols,
		incidentID, sig.OccurredAt, incident.SeverityRank(sig.Severity), string(sig.Severity), sig.Title), &inc)
	if err != nil {
		return nil, notFound("incident", err)
	}
	return &inc, nil
}

// Resolve marks an incident resolved.
func (Incidents) Resolve(ctx context.Context, s tenancy.Scope, id string) (*incident.Incident, error) {
	var inc incident.Incident
	err := scanIncident(s.Q.QueryRow(ctx,
		`UPDATE incidents SET status = 'resolved', resolved_at = now(), resolution = $2
		 WHERE id = $1 RETURNING `+incidentCols, id, string(incident.ResolvedByPerson)), &inc)
	if err != nil {
		return nil, notFound("incident", err)
	}
	return &inc, nil
}

// Take gives an open incident to somebody, if it still belongs to whom the caller saw on it: two people who press at the
// same moment are not both on it. It returns nil if somebody else was faster, and the incident as it is.
func (Incidents) Take(ctx context.Context, s tenancy.Scope, id, userID, from string) (taken, now *incident.Incident, err error) {
	var inc incident.Incident
	err = scanIncident(s.Q.QueryRow(ctx, `UPDATE incidents SET taken_by = $2, taken_at = CASE WHEN $2 = '' THEN NULL ELSE now() END
		 WHERE id = $1 AND status = 'open' AND taken_by = $3 RETURNING `+incidentCols, id, userID, from), &inc)
	if errors.Is(err, pgx.ErrNoRows) {
		found, unknown := Incidents{}.Get(ctx, s, id)
		return nil, found, unknown
	}
	if err != nil {
		return nil, nil, err
	}
	return &inc, &inc, nil
}

// Reopen marks an incident open again after an explicit human decision. It does
// not erase history; resolved_at is cleared while the original timeline stays. It
// then ends by itself only after something new has happened in it.
func (Incidents) Reopen(ctx context.Context, s tenancy.Scope, id string) (*incident.Incident, error) {
	var inc incident.Incident
	err := scanIncident(s.Q.QueryRow(ctx,
		`UPDATE incidents SET status = 'open', resolved_at = NULL, resolution = '', reopened_at = now(), taken_by = '', taken_at = NULL
		 WHERE id = $1 RETURNING `+incidentCols, id), &inc)
	if err != nil {
		return nil, notFound("incident", err)
	}
	return &inc, nil
}
