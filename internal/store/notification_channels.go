// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// MaxNotificationChannels bounds the channels of one tenant.
const MaxNotificationChannels = 100

// NotificationChannel is a place a tenant named once, so that rules and incidents can use it
// by name. Spec holds the opened secret: it never goes into an answer.
type NotificationChannel struct {
	ID   string
	Name string
	Spec alert.ChannelSpec
	// Incidents is the least severe incident it is told about: "critical", "warning", "info",
	// or "none".
	Incidents string
	// Summary is how often it gets a summary: "daily", "weekly", "monthly" or "none".
	// SummaryBy asked for it, and it is read with the rights that this person has.
	Summary       string
	SummaryZone   string
	SummaryBy     string
	SummaryNextAt *time.Time
	SummarySentAt *time.Time
	// UsedBy names the rules that send to it.
	UsedBy     []string
	LastSentAt *time.Time
	FailedAt   *time.Time
	Problem    string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// NotificationChannels keeps a tenant's channels; every statement filters on the scope's tenant
// as well as running under FORCE RLS (docs/guardrails.md G7-1).
type NotificationChannels struct{}

var notificationChannelAAD = []byte("notification-channel-secret")

const notificationChannelColumns = `c.id::text, c.name, c.spec, c.incidents, c.summary, c.summary_zone, c.summary_by, c.summary_next_at, c.summary_sent_at, c.last_sent_at, c.failed_at, c.problem, c.created_at, c.updated_at,
	ARRAY(SELECT r.name FROM alert_rules r WHERE r.tenant_id = c.tenant_id
	       AND r.channels @> jsonb_build_array(jsonb_build_object('type', 'saved', 'channel_id', c.id::text)) ORDER BY r.name LIMIT 50)`

func scanNotificationChannel(ctx context.Context, tenant tenancy.ID, row pgx.Row) (NotificationChannel, error) {
	var c NotificationChannel
	var spec []byte
	if err := row.Scan(&c.ID, &c.Name, &spec, &c.Incidents, &c.Summary, &c.SummaryZone, &c.SummaryBy, &c.SummaryNextAt, &c.SummarySentAt, &c.LastSentAt, &c.FailedAt, &c.Problem, &c.CreatedAt, &c.UpdatedAt, &c.UsedBy); err != nil {
		return c, err
	}
	if err := json.Unmarshal(spec, &c.Spec); err != nil {
		return c, err
	}
	if c.Spec.Secret != "" {
		plain, err := tenantcrypto.Open(ctx, tenant.String(), c.Spec.Secret, notificationChannelAAD)
		if err != nil {
			return c, err
		}
		c.Spec.Secret = string(plain)
	}
	return c, nil
}

// List returns the tenant's channels by name, or only the ones with these ids.
func (NotificationChannels) List(ctx context.Context, s tenancy.Scope, ids ...string) ([]NotificationChannel, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+notificationChannelColumns+` FROM notification_channels c
		 WHERE c.tenant_id = $1 AND ($2::uuid[] IS NULL OR c.id = ANY($2)) ORDER BY lower(c.name)`, s.Tenant.String(), ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(ctx, s.Tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Get returns one channel.
func (n NotificationChannels) Get(ctx context.Context, s tenancy.Scope, id string) (NotificationChannel, error) {
	found, err := n.List(ctx, s, id)
	if err != nil {
		return NotificationChannel{}, err
	}
	if len(found) != 1 {
		return NotificationChannel{}, apierror.NotFound("notification channel not found")
	}
	return found[0], nil
}

// Save adds a channel, or replaces the one with this id. A channel that begins to hear about
// incidents is not told about those that are already open.
func (n NotificationChannels) Save(ctx context.Context, s tenancy.Scope, c NotificationChannel) (NotificationChannel, error) {
	if _, err := s.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('notification_channels:' || $1, 0))`, s.Tenant.String()); err != nil {
		return NotificationChannel{}, err
	}
	before := "none"
	if c.ID == "" {
		var count int
		if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM notification_channels WHERE tenant_id = $1`, s.Tenant.String()).Scan(&count); err != nil {
			return NotificationChannel{}, err
		}
		if count >= MaxNotificationChannels {
			return NotificationChannel{}, apierror.Validation(fmt.Sprintf("a tenant can have %d notification channels; remove one first", MaxNotificationChannels))
		}
	} else {
		known, err := n.Get(ctx, s, c.ID)
		if err != nil {
			return NotificationChannel{}, err
		}
		before = known.Incidents
	}
	spec := c.Spec
	if spec.Secret != "" {
		sealed, err := tenantcrypto.Seal(ctx, s.Tenant.String(), []byte(spec.Secret), notificationChannelAAD)
		if err != nil {
			return NotificationChannel{}, err
		}
		spec.Secret = sealed
	}
	raw, err := json.Marshal(spec) //nolint:gosec // the secret in it is sealed
	if err != nil {
		return NotificationChannel{}, err
	}
	var id string
	if c.Summary == "" {
		c.Summary = "none"
	}
	if c.SummaryZone == "" {
		c.SummaryZone = "UTC"
	}
	err = s.Q.QueryRow(ctx, `INSERT INTO notification_channels AS c (tenant_id, id, name, spec, incidents, summary, summary_zone, summary_by, summary_next_at)
		 VALUES ($1, COALESCE(NULLIF($2, '')::uuid, gen_random_uuid()), $3, $4::jsonb, $5, $6, $7, $8, $9)
		 ON CONFLICT (tenant_id, id) DO UPDATE SET name = EXCLUDED.name, spec = EXCLUDED.spec, incidents = EXCLUDED.incidents,
		  summary = EXCLUDED.summary, summary_zone = EXCLUDED.summary_zone, summary_by = EXCLUDED.summary_by,
		  summary_next_at = EXCLUDED.summary_next_at, failed_at = NULL, problem = '', updated_at = now()
		 RETURNING c.id::text`, s.Tenant.String(), c.ID, c.Name, string(raw), c.Incidents,
		c.Summary, c.SummaryZone, c.SummaryBy, c.SummaryNextAt).Scan(&id)
	if err != nil {
		return NotificationChannel{}, mapWriteErr("notification channel", err)
	}
	if before == "none" && c.Incidents != "none" {
		if _, err := s.Q.Exec(ctx, `INSERT INTO incident_messages (tenant_id, channel_id, incident_id, state)
			 SELECT tenant_id, $2, id, 'known' FROM incidents WHERE tenant_id = $1 AND status = 'open'
			 ON CONFLICT DO NOTHING`, s.Tenant.String(), id); err != nil {
			return NotificationChannel{}, err
		}
	}
	return n.Get(ctx, s, id)
}

// Delete removes a channel that no rule uses.
func (n NotificationChannels) Delete(ctx context.Context, s tenancy.Scope, id string) (NotificationChannel, error) {
	c, err := n.Get(ctx, s, id)
	if err != nil {
		return c, err
	}
	if len(c.UsedBy) > 0 {
		return c, apierror.Conflict(fmt.Sprintf("the rule %q sends to this channel; choose another one there first", c.UsedBy[0]))
	}
	_, err = s.Q.Exec(ctx, `DELETE FROM notification_channels WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id)
	return c, err
}

// Delivered records how the last message to a channel went.
func (NotificationChannels) Delivered(ctx context.Context, s tenancy.Scope, id, problem string) error {
	_, err := s.Q.Exec(ctx, `UPDATE notification_channels SET
		 last_sent_at = CASE WHEN $3 = '' THEN now() ELSE last_sent_at END,
		 failed_at = CASE WHEN $3 = '' THEN NULL ELSE now() END, problem = $3
		 WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id, problem)
	return err
}

// SummariesDue lists the channels whose summary should be on its way by now.
func (n NotificationChannels) SummariesDue(ctx context.Context, s tenancy.Scope, now time.Time) ([]NotificationChannel, error) {
	rows, err := s.Q.Query(ctx, `SELECT id::text FROM notification_channels
		 WHERE tenant_id = $1 AND summary <> 'none' AND summary_next_at <= $2 ORDER BY summary_next_at`, s.Tenant.String(), now)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	return n.List(ctx, s, ids...)
}

// SummaryTried records that a summary went out, or that it is to be tried again at next. A
// channel that was changed meanwhile keeps its new times.
func (NotificationChannels) SummaryTried(ctx context.Context, s tenancy.Scope, c NotificationChannel, sent bool, now, next time.Time) error {
	_, err := s.Q.Exec(ctx, `UPDATE notification_channels SET summary_next_at = $4,
		 summary_sent_at = CASE WHEN $3 THEN $5 ELSE summary_sent_at END
		 WHERE tenant_id = $1 AND id = $2 AND summary_next_at = $6`, s.Tenant.String(), c.ID, sent, next, now, c.SummaryNextAt)
	return err
}

func savedChannelIDs(rules []alert.Rule) []string {
	var ids []string
	for _, r := range rules {
		for _, c := range r.Channels {
			if c.Type == alert.ChannelSaved && !slices.Contains(ids, c.ChannelID) {
				ids = append(ids, c.ChannelID)
			}
		}
	}
	return ids
}

// requireSavedChannels refuses a rule that names a channel the tenant does not have.
func requireSavedChannels(ctx context.Context, s tenancy.Scope, rule alert.Rule) error {
	ids := savedChannelIDs([]alert.Rule{rule})
	if len(ids) == 0 {
		return nil
	}
	found, err := (NotificationChannels{}).List(ctx, s, ids...)
	if err != nil {
		return err
	}
	if len(found) != len(ids) {
		return apierror.Validation("the rule names a notification channel that does not exist")
	}
	return nil
}

// resolveSavedChannels puts the channels themselves where rules name them, for delivery. A
// channel that is gone is left out.
func resolveSavedChannels(ctx context.Context, s tenancy.Scope, rules []alert.Rule) error {
	ids := savedChannelIDs(rules)
	if len(ids) == 0 {
		return nil
	}
	found, err := (NotificationChannels{}).List(ctx, s, ids...)
	if err != nil {
		return err
	}
	known := make(map[string]alert.ChannelSpec, len(found))
	for _, c := range found {
		known[c.ID] = c.Spec
	}
	for i := range rules {
		channels := make([]alert.ChannelSpec, 0, len(rules[i].Channels))
		for _, c := range rules[i].Channels {
			if c.Type == alert.ChannelSaved {
				spec, ok := known[c.ChannelID]
				if !ok {
					continue
				}
				c = spec
			}
			channels = append(channels, c)
		}
		rules[i].Channels = channels
	}
	return nil
}

// RewrapEnvelopeSecrets re-seals the secrets of channels from a retired deployment key to the
// active one, inside the tenant's scope.
func (NotificationChannels) RewrapEnvelopeSecrets(ctx context.Context, s tenancy.Scope, activeKeyID, fromKeyID string, dryRun, verifyOpen bool) (EnvelopeRewrapStats, error) {
	stats := EnvelopeRewrapStats{Store: "notification_channels.spec"}
	rows, err := s.Q.Query(ctx, `SELECT id::text, spec->>'secret' FROM notification_channels WHERE tenant_id = $1 AND spec->>'secret' LIKE 'dv1:%' ORDER BY id`, s.Tenant.String())
	if err != nil {
		return stats, err
	}
	type sealed struct{ ID, Secret string }
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sealed])
	if err != nil {
		return stats, err
	}
	for _, c := range found {
		stats.RowsScanned++
		keyID, ok := tenantcrypto.DeploymentEnvelopeKeyID(c.Secret)
		if !ok {
			continue
		}
		stats.ValuesScanned++
		if keyID == activeKeyID {
			stats.Active++
			if verifyOpen {
				if _, err := tenantcrypto.Open(ctx, s.Tenant.String(), c.Secret, notificationChannelAAD); err != nil {
					return stats, err
				}
				stats.Verified++
			}
			continue
		}
		if fromKeyID != "" && keyID != fromKeyID {
			continue
		}
		stats.Matched++
		if dryRun {
			continue
		}
		rewrapped, err := tenantcrypto.RewrapDeploymentEnvelope(ctx, s.Tenant.String(), c.Secret, notificationChannelAAD)
		if err != nil {
			return stats, err
		}
		if newKeyID, ok := tenantcrypto.DeploymentEnvelopeKeyID(rewrapped); !ok || newKeyID != activeKeyID {
			return stats, apierror.Internal("key rotation could not complete").Wrap(fmt.Errorf("notification_channels: rewrap produced key id %q (want active %q)", newKeyID, activeKeyID))
		}
		if _, err := s.Q.Exec(ctx, `UPDATE notification_channels SET spec = jsonb_set(spec, '{secret}', to_jsonb($3::text)) WHERE tenant_id = $1 AND id = $2`,
			s.Tenant.String(), c.ID, rewrapped); err != nil {
			return stats, err
		}
		stats.Rewrapped++
	}
	return stats, nil
}
