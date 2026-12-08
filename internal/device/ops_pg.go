// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// PostgresOpsStore is the durable device OpsStore (PLAT-06/RTP-08/WEB-26):
// device syslog and config-archive rows survive a control-plane restart and are
// shared across replicas, unlike MemoryOpsStore. Every read and write runs
// inside a tenant-scoped transaction, so FORCE ROW LEVEL SECURITY (migration
// 0104) is the enforced boundary — the handler can never read another tenant's
// rows. MemoryOpsStore remains for tests and the pool-less lightweight mode.
type PostgresOpsStore struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewPostgresOpsStore binds the store to the writer pool.
func NewPostgresOpsStore(pool *pgxpool.Pool) *PostgresOpsStore {
	return &PostgresOpsStore{pool: pool, now: time.Now}
}

func (s *PostgresOpsStore) inTenant(ctx context.Context, tenant string, fn func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, fn)
}

func (s *PostgresOpsStore) RecordSyslog(ctx context.Context, ev SyslogEvent) (SyslogEvent, error) {
	return s.RecordSyslogForPatternSource(ctx, ev, SyslogPatternSource{})
}

// RecordSyslogForPatternSource derives a pattern using the authenticated
// receiver's configured source family in the original write transaction.
func (s *PostgresOpsStore) RecordSyslogForPatternSource(ctx context.Context, ev SyslogEvent, source SyslogPatternSource) (SyslogEvent, error) {
	return s.recordSyslogForPatternSource(ctx, ev, source, "", time.Time{}, nil)
}

// RecordSyslogWithCommit joins an operator API audit append to the tenant's
// syslog insert. A failed callback rolls back both rows (G7-7).
func (s *PostgresOpsStore) RecordSyslogWithCommit(ctx context.Context, ev SyslogEvent,
	commit func(context.Context, tenancy.Scope, SyslogEvent) error) (SyslogEvent, error) {
	return s.recordSyslogForPatternSource(ctx, ev, SyslogPatternSource{}, "", time.Time{}, commit)
}

// RecordSignedSyslogForPatternSource consumes a source nonce and inserts its
// event (and optional fault) in one tenant-scoped transaction. A second
// receiver replica sees the same unique key and cannot replay the frame.
func (s *PostgresOpsStore) RecordSignedSyslogForPatternSource(ctx context.Context, ev SyslogEvent, source SyslogPatternSource, nonce string, signedAt time.Time) (SyslogEvent, error) {
	if source.Name == "" || nonce == "" || signedAt.IsZero() {
		return SyslogEvent{}, errors.New("device ops: signed syslog requires source, nonce and timestamp")
	}
	return s.recordSyslogForPatternSource(ctx, ev, source, nonce, signedAt, nil)
}

func (s *PostgresOpsStore) recordSyslogForPatternSource(ctx context.Context, ev SyslogEvent, source SyslogPatternSource, nonce string, signedAt time.Time,
	commit func(context.Context, tenancy.Scope, SyslogEvent) error) (SyslogEvent, error) {
	if ev.TenantID == "" {
		return SyslogEvent{}, errors.New("device ops: tenant_id is required")
	}
	if strings.TrimSpace(ev.Device) == "" {
		return SyslogEvent{}, errors.New("device ops: device is required")
	}
	if strings.TrimSpace(ev.Message) == "" {
		return SyslogEvent{}, errors.New("device ops: message is required")
	}
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = s.now()
	}
	ev.ObservedAt = ev.ObservedAt.UTC()
	if ev.SeverityText == "" {
		ev.SeverityText = SyslogSeverityText(ev.Severity)
	}
	pattern := ev.stampSyslogPattern(source.Family)
	fault := syslogFaultForPattern(ev, pattern, source)
	if fault.target != "" {
		bound, ok := tenancy.FromContext(ctx)
		if !ok || bound.String() != ev.TenantID {
			return SyslogEvent{}, tenancy.ErrNoTenant
		}
		ctx = tenancy.WithSiloTableLock(ctx)
	}
	labels, err := json.Marshal(ev.Labels)
	if err != nil {
		return SyslogEvent{}, fmt.Errorf("device ops: encode labels: %w", err)
	}
	err = s.inTenant(ctx, ev.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		if nonce != "" {
			tag, err := sc.Q.Exec(ctx, `INSERT INTO device_syslog_replay
    (tenant_id, source_name, nonce, signed_at, received_at)
VALUES ($1, $2, $3, $4, now()) ON CONFLICT DO NOTHING`, ev.TenantID, source.Name, nonce, signedAt)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrSyslogReplay
			}
		}
		err := sc.Q.QueryRow(ctx, `
INSERT INTO device_syslog
    (tenant_id, device, source_address, facility, severity, severity_text, hostname, app_name, message, raw, labels, observed_at,
     pattern_version, pattern_id, pattern_kind)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, NULLIF($13, 0), NULLIF($14, ''), NULLIF($15, ''))
RETURNING id::text`,
			ev.TenantID, ev.Device, ev.SourceAddress, ev.Facility, ev.Severity, ev.SeverityText,
			ev.Hostname, ev.AppName, ev.Message, ev.Raw, string(labels), ev.ObservedAt, ev.PatternVersion, ev.PatternID, string(ev.PatternKind)).Scan(&ev.ID)
		if err != nil {
			return err
		}
		if fault.target != "" {
			_, err = sc.Q.Exec(ctx, `
INSERT INTO device_syslog_fault_queue (tenant_id, event_id, target, subject, observed_at)
VALUES ($1, $2, $3, $4, $5)`, ev.TenantID, ev.ID, fault.target, fault.subject, ev.ObservedAt)
			if err != nil {
				return err
			}
		}
		if commit != nil {
			return commit(ctx, sc, ev)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrSyslogReplay) {
			return SyslogEvent{}, ErrSyslogReplay
		}
		return SyslogEvent{}, fmt.Errorf("device ops: record syslog: %w", err)
	}
	return ev, nil
}

// PruneSyslogReplays removes expired nonce claims outside the ingest hot path.
// The 15-minute retention exceeds twice the five-minute signature window, so
// a frame cannot become valid again after its nonce is removed.
func (s *PostgresOpsStore) PruneSyslogReplays(ctx context.Context, tenant string) error {
	if tenant == "" {
		return tenancy.ErrNoTenant
	}
	if bound, ok := tenancy.FromContext(ctx); ok && bound.String() != tenant {
		return tenancy.ErrNoTenant
	}
	return s.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `SELECT public.probectl_prune_syslog_replays($1::uuid)`, tenant)
		return err
	})
}

func (s *PostgresOpsStore) ListSyslog(ctx context.Context, tenant string, f OpsFilter) ([]SyslogEvent, error) {
	if tenant == "" {
		return nil, errors.New("device ops: tenant_id is required")
	}
	limit := normalizeOpsLimit(f.Limit)
	var out []SyslogEvent
	err := s.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		// RLS scopes the read to the caller tenant; the device filter is optional.
		rows, err := sc.Q.Query(ctx, `
SELECT id::text, tenant_id::text, device, source_address, facility, severity, severity_text,
       hostname, app_name, message, raw, labels, observed_at,
       coalesce(pattern_version,0), coalesce(pattern_id,''), coalesce(pattern_kind,'')
  FROM device_syslog
 WHERE ($1 = '' OR device = $1)
 ORDER BY observed_at DESC
 LIMIT $2`, f.Device, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ev SyslogEvent
			var labels []byte
			if err := rows.Scan(&ev.ID, &ev.TenantID, &ev.Device, &ev.SourceAddress, &ev.Facility,
				&ev.Severity, &ev.SeverityText, &ev.Hostname, &ev.AppName, &ev.Message, &ev.Raw,
				&labels, &ev.ObservedAt, &ev.PatternVersion, &ev.PatternID, &ev.PatternKind); err != nil {
				return err
			}
			if len(labels) > 0 {
				_ = json.Unmarshal(labels, &ev.Labels)
			}
			ev.ObservedAt = ev.ObservedAt.UTC()
			out = append(out, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("device ops: list syslog: %w", err)
	}
	return out, nil
}

func (s *PostgresOpsStore) ArchiveConfig(ctx context.Context, cfg ConfigVersion) (ConfigVersion, error) {
	return s.ArchiveConfigWithCommit(ctx, cfg, nil)
}

// ArchiveConfigWithCommit lets a caller retain authorized evidence and audit
// alongside the new archive row. A failed callback rolls back the archive.
func (s *PostgresOpsStore) ArchiveConfigWithCommit(ctx context.Context, cfg ConfigVersion,
	commit func(context.Context, tenancy.Scope, ConfigVersion) error) (ConfigVersion, error) {
	if cfg.TenantID == "" {
		return ConfigVersion{}, errors.New("device ops: tenant_id is required")
	}
	if strings.TrimSpace(cfg.Device) == "" {
		return ConfigVersion{}, errors.New("device ops: device is required")
	}
	cfg.Device = strings.TrimSpace(cfg.Device)
	cfg.Content = RedactConfig(cfg.Content)
	cfg.ContentHash = hashConfig(cfg.Content)
	if cfg.Binding != nil {
		bound, ok := tenancy.FromContext(ctx)
		if !ok || bound.String() != cfg.TenantID {
			return ConfigVersion{}, ErrConfigBinding
		}
	}
	if cfg.ObservedAt.IsZero() && cfg.Binding == nil {
		cfg.ObservedAt = s.now()
	}
	cfg.ObservedAt = cfg.ObservedAt.UTC()
	cfg.ArchivedAt = s.now().UTC()
	cfg.PreviousHash = ""
	cfg.Drifted = false
	cfg.Version = 1
	err := s.inTenant(ctx, cfg.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		if err := bindConfigArchiveInScope(ctx, sc, &cfg); err != nil {
			return err
		}
		if err := lockConfigStream(ctx, sc, cfg); err != nil {
			return err
		}
		var prevHash string
		var prevVer int
		var err error
		if cfg.Binding == nil {
			err = sc.Q.QueryRow(ctx, `SELECT content_hash, version FROM device_configs
			 WHERE tenant_id=$1 AND entity_context_id IS NULL AND device=$2 ORDER BY version DESC LIMIT 1`, cfg.TenantID, cfg.Device).Scan(&prevHash, &prevVer)
		} else {
			b := cfg.Binding
			err = sc.Q.QueryRow(ctx, `SELECT content_hash,version FROM device_configs
			 WHERE tenant_id=$1 AND entity_context_id=$2 AND device_entity_id=$3 AND binding_agent_id=$4 AND binding_source_ref=$5
			 AND binding_source_assigned_at=$6 AND binding_agent_assigned_at=$7 ORDER BY version DESC LIMIT 1`,
				cfg.TenantID, b.ContextID, b.DeviceEntityID, b.AgentID, b.SourceRef, b.SourceAssignedAt, b.AgentAssignedAt).Scan(&prevHash, &prevVer)
		}
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// first version for this device
		case err != nil:
			return err
		default:
			cfg.PreviousHash = prevHash
			cfg.Version = prevVer + 1
			cfg.Drifted = prevHash != cfg.ContentHash
		}
		bindingValues := make([]any, 7)
		if b := cfg.Binding; b != nil {
			bindingValues = []any{b.ContextID, b.DeviceEntityID, b.AgentID, b.SourceRef, b.SourceAssignedAt, b.AgentAssignedAt, b.BoundAt}
		}
		args := append([]any{cfg.TenantID, cfg.Device, cfg.Source, cfg.Version, cfg.Content, cfg.ContentHash, cfg.PreviousHash, cfg.Drifted, cfg.ObservedAt, cfg.ArchivedAt}, bindingValues...)
		err = sc.Q.QueryRow(ctx, `
INSERT INTO device_configs
    (tenant_id, device, source, version, content, content_hash, previous_hash, drifted, observed_at, archived_at,
     entity_context_id,device_entity_id,binding_agent_id,binding_source_ref,binding_source_assigned_at,binding_agent_assigned_at,bound_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,$11,$12,$13,$14,$15,$16,$17)
RETURNING id::text`,
			args...).Scan(&cfg.ID)
		if err != nil {
			return err
		}
		if commit != nil {
			return commit(ctx, sc, cfg)
		}
		return nil
	})
	if err != nil {
		return ConfigVersion{}, fmt.Errorf("device ops: archive config: %w", err)
	}
	return cfg, nil
}

func (s *PostgresOpsStore) ListConfigs(ctx context.Context, tenant string, f OpsFilter) ([]ConfigVersion, error) {
	if bound, ok := tenancy.FromContext(ctx); ok && bound.String() != tenant {
		return nil, entity.ErrScopeMismatch
	}
	if tenant == "" {
		return nil, errors.New("device ops: tenant_id is required")
	}
	limit := normalizeOpsLimit(f.Limit)
	var out []ConfigVersion
	err := s.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		rows, err := sc.Q.Query(ctx, `SELECT `+configVersionColumns+`
  FROM device_configs
 WHERE tenant_id=$3 AND ($1 = '' OR device = $1)
 AND (COALESCE(cardinality($4::text[]),0)=0 OR id::text=ANY($4::text[]))
 ORDER BY archived_at DESC
 LIMIT $2`, f.Device, limit, tenant, f.ConfigIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			cfg, err := scanConfigVersion(rows)
			if err != nil {
				return err
			}
			out = append(out, cfg)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("device ops: list configs: %w", err)
	}
	return out, nil
}
