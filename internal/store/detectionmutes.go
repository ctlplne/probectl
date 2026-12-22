// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// DetectionMute keeps a kind of detection, a target, or a kind on a target quiet
// for one tenant (docs/guardrails.md G7-9: detections are suppressible).
type DetectionMute struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind,omitempty"`   // empty: every kind
	Target    string     `json:"target,omitempty"` // empty: every target
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"` // nil: until removed
}

// DetectionMutes is a tenant's mutes, read and written only in its own scope.
type DetectionMutes struct{}

const maxDetectionMutes = 500

var detectionKind = regexp.MustCompile(`^[a-z0-9_.-]{0,80}$`)

const detectionMuteColumns = `id::text, kind, target, reason, created_by, created_at, expires_at`

func scanDetectionMute(row pgx.CollectableRow) (m DetectionMute, err error) {
	err = row.Scan(&m.ID, &m.Kind, &m.Target, &m.Reason, &m.CreatedBy, &m.CreatedAt, &m.ExpiresAt)
	return m, err
}

// List returns the mutes in force, newest first.
func (DetectionMutes) List(ctx context.Context, s tenancy.Scope) ([]DetectionMute, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+detectionMuteColumns+` FROM detection_mutes
		WHERE tenant_id = $1 AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at DESC, id`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDetectionMute)
}

// Save stores a mute, or renews the one for the same kind and target.
func (DetectionMutes) Save(ctx context.Context, s tenancy.Scope, m DetectionMute) (DetectionMute, error) {
	m.Kind, m.Target, m.Reason = strings.TrimSpace(m.Kind), strings.ToLower(strings.TrimSpace(m.Target)), strings.TrimSpace(m.Reason)
	printable := func(text string) bool {
		return strings.IndexFunc(text, unicode.IsControl) < 0 && utf8.ValidString(text)
	}
	switch {
	case m.Kind == "" && m.Target == "":
		return m, apierror.Validation("name a detection kind, a target, or both")
	case !detectionKind.MatchString(m.Kind):
		return m, apierror.Validation("kind is a detection kind such as ndr.beaconing")
	case utf8.RuneCountInString(m.Target) > 255 || !printable(m.Target):
		return m, apierror.Validation("target is at most 255 characters")
	case m.Reason == "" || utf8.RuneCountInString(m.Reason) > 300 || !printable(m.Reason):
		return m, apierror.Validation("reason is required, in at most 300 characters")
	case m.ExpiresAt != nil && !m.ExpiresAt.After(time.Now()):
		return m, apierror.Validation("expires_at must be in the future")
	}
	tenant := s.Tenant.String()
	if _, err := s.Q.Exec(ctx, `DELETE FROM detection_mutes WHERE tenant_id = $1 AND expires_at <= now()`, tenant); err != nil {
		return m, err
	}
	var held int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM detection_mutes WHERE tenant_id = $1 AND NOT (kind = $2 AND target = $3)`,
		tenant, m.Kind, m.Target).Scan(&held); err != nil {
		return m, err
	}
	if held >= maxDetectionMutes {
		return m, apierror.Validation(fmt.Sprintf("a tenant may hold at most %d mutes; remove one first", maxDetectionMutes))
	}
	rows, err := s.Q.Query(ctx, `INSERT INTO detection_mutes (tenant_id, kind, target, reason, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, kind, target) DO UPDATE
		   SET reason = EXCLUDED.reason, created_by = EXCLUDED.created_by, created_at = now(), expires_at = EXCLUDED.expires_at
		RETURNING `+detectionMuteColumns, tenant, m.Kind, m.Target, m.Reason, m.CreatedBy, m.ExpiresAt)
	if err != nil {
		return m, err
	}
	saved, err := pgx.CollectExactlyOneRow(rows, scanDetectionMute)
	return saved, mapWriteErr("detection mute", err)
}

// Remove ends a mute and returns it.
func (DetectionMutes) Remove(ctx context.Context, s tenancy.Scope, id string) (DetectionMute, error) {
	rows, err := s.Q.Query(ctx, `DELETE FROM detection_mutes WHERE tenant_id = $1 AND id::text = $2 RETURNING `+detectionMuteColumns, s.Tenant.String(), id)
	if err != nil {
		return DetectionMute{}, err
	}
	m, err := pgx.CollectExactlyOneRow(rows, scanDetectionMute)
	return m, notFound("detection mute", err)
}

// NewDetectionMuted answers whether the signal's own tenant has muted it. A
// signal matches by its kind and by its target or the feed entry it matched.
func NewDetectionMuted(pool *pgxpool.Pool) func(context.Context, incident.Signal) (bool, error) {
	return func(ctx context.Context, sig incident.Signal) (muted bool, err error) {
		targets := []string{strings.ToLower(sig.Target)}
		if indicator := sig.Attributes["intel.indicator"]; indicator != "" {
			targets = append(targets, strings.ToLower(indicator))
		}
		err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(sig.TenantID)), pool, func(ctx context.Context, s tenancy.Scope) error {
			return s.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM detection_mutes
				WHERE tenant_id = $1 AND kind IN ('', $2) AND (target = '' OR target = ANY($3))
				  AND (expires_at IS NULL OR expires_at > now()))`, s.Tenant.String(), sig.Kind, targets).Scan(&muted)
		})
		return muted, err
	}
}
