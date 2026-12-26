// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// AlertRules is the tenant-scoped alert-rule repository. RLS confines every row
// to the caller's tenant (F50).
type AlertRules struct{}

const alertRuleCols = `id::text, tenant_id::text, name, enabled, metric, match_labels,
	type, comparison, threshold, window_n, sensitivity, for_n, renotify_seconds,
	severity, channels, created_at, updated_at, trap_match, (tag_filter IS NOT NULL), (dependency_policy IS NOT NULL), (seasonal_source IS NOT NULL)`

// channelSecretAAD binds sealed channel secrets to their column (the tenant
// binding rides tenantcrypto.BindAAD inside the sealer).
var channelSecretAAD = []byte("alert-channel-secret")

// sealChannelSecrets seals each channel's HMAC secret at rest (S-T6 — the
// follow-up noted in migration 0011): per-tenant keys when licensed, the
// deployment envelope otherwise, passthrough only in keyless dev. The store
// value is self-describing, so legacy plaintext rows keep working
// (decrypt-on-read).
func sealChannelSecrets(ctx context.Context, tenantID string, channels []alert.ChannelSpec) ([]alert.ChannelSpec, error) {
	if len(channels) == 0 {
		return channels, nil
	}
	out := make([]alert.ChannelSpec, len(channels))
	copy(out, channels)
	for i := range out {
		if out[i].Secret == "" {
			continue
		}
		sealed, err := tenantcrypto.Seal(ctx, tenantID, []byte(out[i].Secret), channelSecretAAD)
		if err != nil {
			return nil, err
		}
		out[i].Secret = sealed
	}
	return out, nil
}

// openChannelSecrets reverses sealChannelSecrets. A missing/destroyed key is
// an ERROR for that rule (fail safe — never a silent fallback).
func openChannelSecrets(ctx context.Context, tenantID string, channels []alert.ChannelSpec) error {
	for i := range channels {
		if channels[i].Secret == "" {
			continue
		}
		plain, err := tenantcrypto.Open(ctx, tenantID, channels[i].Secret, channelSecretAAD)
		if err != nil {
			return err
		}
		channels[i].Secret = string(plain)
	}
	return nil
}

func scanAlertRule(row interface{ Scan(...any) error }, r *alert.Rule) error {
	var match, channels, trap []byte
	var typ, cmp, sev string
	if err := row.Scan(&r.ID, &r.TenantID, &r.Name, &r.Enabled, &r.Metric, &match,
		&typ, &cmp, &r.Threshold, &r.Window, &r.Sensitivity, &r.ForN, &r.RenotifySeconds,
		&sev, &channels, &r.CreatedAt, &r.UpdatedAt, &trap, &r.HasTagFilter, &r.HasDependencyPolicy, &r.HasSeasonalSource); err != nil {
		return err
	}
	r.Trap = nil
	if len(trap) > 0 && string(trap) != "null" {
		r.Trap = &alert.TrapMatch{}
		if err := json.Unmarshal(trap, r.Trap); err != nil {
			return err
		}
	}
	r.Type = alert.RuleType(typ)
	r.Comparison = alert.Comparison(cmp)
	r.Severity = alert.Severity(sev)
	r.Match = map[string]string{}
	if len(match) > 0 {
		if err := json.Unmarshal(match, &r.Match); err != nil {
			return err
		}
	}
	r.Channels = nil
	if len(channels) > 0 {
		if err := json.Unmarshal(channels, &r.Channels); err != nil {
			return err
		}
	}
	return nil
}

func marshalMatch(m map[string]string) string {
	if m == nil {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// marshalTrapMatch encodes a trap rule's match; nil (every other rule type)
// stores SQL NULL.
func marshalTrapMatch(m *alert.TrapMatch) *string {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	out := string(b)
	return &out
}

func marshalChannels(c []alert.ChannelSpec) string {
	if c == nil {
		return "[]"
	}
	b, _ := json.Marshal(c)
	return string(b)
}

// Create inserts an alert rule in the caller's tenant.
func (AlertRules) Create(ctx context.Context, s tenancy.Scope, in alert.Rule) (*alert.Rule, error) {
	if err := requireSavedChannels(ctx, s, in); err != nil {
		return nil, err
	}
	sealed, err := sealChannelSecrets(ctx, s.Tenant.String(), in.Channels)
	if err != nil {
		return nil, err
	}
	in.Channels = sealed
	var r alert.Rule
	err = scanAlertRule(s.Q.QueryRow(ctx,
		`INSERT INTO alert_rules
		   (tenant_id, name, enabled, metric, match_labels, type, comparison, threshold,
		    window_n, sensitivity, for_n, renotify_seconds, severity, channels, trap_match)
		 VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15::jsonb)
		 RETURNING `+alertRuleCols,
		s.Tenant.String(), in.Name, in.Enabled, in.Metric, marshalMatch(in.Match),
		string(in.Type), string(in.Comparison), in.Threshold, in.Window, in.Sensitivity,
		in.ForN, in.RenotifySeconds, string(in.Severity), marshalChannels(in.Channels),
		marshalTrapMatch(in.Trap)), &r)
	if err != nil {
		return nil, mapWriteErr("alert rule", err)
	}
	if err := openChannelSecrets(ctx, s.Tenant.String(), r.Channels); err != nil {
		return nil, err
	}
	return &r, nil
}

// Get returns an alert rule by id (RLS guarantees tenant ownership).
func (AlertRules) Get(ctx context.Context, s tenancy.Scope, id string) (*alert.Rule, error) {
	var r alert.Rule
	if err := scanAlertRule(s.Q.QueryRow(ctx,
		`SELECT `+alertRuleCols+` FROM alert_rules WHERE id = $1`, id), &r); err != nil {
		return nil, notFound("alert rule", err)
	}
	if err := openChannelSecrets(ctx, s.Tenant.String(), r.Channels); err != nil {
		return nil, err
	}
	return &r, nil
}

// List returns the tenant's alert rules, newest first.
func (AlertRules) List(ctx context.Context, s tenancy.Scope) ([]alert.Rule, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+alertRuleCols+` FROM alert_rules ORDER BY created_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []alert.Rule{}
	for rows.Next() {
		var r alert.Rule
		if err := scanAlertRule(rows, &r); err != nil {
			return nil, err
		}
		if err := openChannelSecrets(ctx, s.Tenant.String(), r.Channels); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListEnabled returns the tenant's enabled rules (the evaluator's working set).
func (AlertRules) ListEnabled(ctx context.Context, s tenancy.Scope) ([]alert.Rule, error) {
	return listEnabledAlertRules(ctx, s, `WHERE enabled ORDER BY created_at`)
}

const fastDDoSRule = `query_source#>>'{condition,mode}'='ddos_assessment'
 AND query_source#>>'{condition,ddos,period_seconds}' IN ('5','10')`

// ListEnabledOrdinary excludes the short-window rules owned by the fast lane.
func (AlertRules) ListEnabledOrdinary(ctx context.Context, s tenancy.Scope) ([]alert.Rule, error) {
	return listEnabledAlertRules(ctx, s, `WHERE enabled AND (`+fastDDoSRule+`) IS NOT TRUE ORDER BY created_at`)
}

// ListDueFastDDoS reads due short-window rules in the owning tenant. The
// saved-source reader rechecks the rule revision and cadence before any query.
func (AlertRules) ListDueFastDDoS(ctx context.Context, s tenancy.Scope, at time.Time) ([]alert.Rule, error) {
	tenant, ok := tenancy.FromContext(ctx)
	if !ok || tenant != s.Tenant || s.Q == nil {
		return nil, tenancy.ErrNoTenant
	}
	// Keep the predicate and due-clock expression aligned with the partial
	// index in migration 0253. An unevaluated rule is immediately due.
	return listEnabledAlertRules(ctx, s, `WHERE tenant_id=$1 AND enabled AND `+fastDDoSRule+`
 AND COALESCE(query_next_eval_at, '-infinity'::timestamptz)<=$2 ORDER BY created_at`, tenant.String(), at)
}

func listEnabledAlertRules(ctx context.Context, s tenancy.Scope, selection string, args ...any) ([]alert.Rule, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+alertRuleCols+` FROM alert_rules `+selection, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []alert.Rule{}
	for rows.Next() {
		var r alert.Rule
		if err := scanAlertRule(rows, &r); err != nil {
			return nil, err
		}
		if err := openChannelSecrets(ctx, s.Tenant.String(), r.Channels); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return out, resolveSavedChannels(ctx, s, out)
}

// Update replaces an alert rule's mutable fields. The threshold says its type where it is compared: next to a whole number
// Postgres took it for one, and an edit made 0 of a threshold of 0.05 (DPR-1429).
func (AlertRules) Update(ctx context.Context, s tenancy.Scope, id string, in alert.Rule) (*alert.Rule, error) {
	if err := requireSavedChannels(ctx, s, in); err != nil {
		return nil, err
	}
	sealed, err := sealChannelSecrets(ctx, s.Tenant.String(), in.Channels)
	if err != nil {
		return nil, err
	}
	in.Channels = sealed
	var r alert.Rule
	err = scanAlertRule(s.Q.QueryRow(ctx,
		`UPDATE alert_rules SET name=$2, enabled=$3, metric=$4, match_labels=$5::jsonb,
		   type=$6, comparison=$7, threshold=$8, window_n=$9, sensitivity=$10, for_n=$11,
		   renotify_seconds=$12, severity=$13, channels=$14::jsonb, trap_match=$15::jsonb,
		   updated_at=now()
		 WHERE id = $1 AND tenant_id=$16
		 AND (query_source IS NULL OR
		      ($4=$17 AND $6='threshold' AND $7='gte' AND $8::float8=1 AND $15::jsonb IS NULL))
		 AND (path_health_source IS NULL OR
		      ($4=$18 AND $6='threshold' AND $7='gte' AND $8::float8=1 AND $15::jsonb IS NULL))
		 AND (seasonal_source IS NULL OR ($6='baseline' AND $4=metric AND $5::jsonb=match_labels))
		 AND ($4<>$19 OR (metric=$19 AND (NOT $3 OR seasonal_source->'config'->'flow' IS NOT NULL)))
		 RETURNING `+alertRuleCols,
		id, in.Name, in.Enabled, in.Metric, marshalMatch(in.Match), string(in.Type),
		string(in.Comparison), in.Threshold, in.Window, in.Sensitivity, in.ForN,
		in.RenotifySeconds, string(in.Severity), marshalChannels(in.Channels),
		marshalTrapMatch(in.Trap), s.Tenant.String(), alert.QueryMetric, alert.PathHealthMetric, alert.SeasonalFlowMetric), &r)
	if err != nil {
		return nil, mapWriteErr("alert rule", err)
	}
	if err := openChannelSecrets(ctx, s.Tenant.String(), r.Channels); err != nil {
		return nil, err
	}
	return &r, nil
}

// Delete removes an alert rule by id.
func (AlertRules) Delete(ctx context.Context, s tenancy.Scope, id string) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM alert_rules WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("alert rule not found")
	}
	return nil
}
