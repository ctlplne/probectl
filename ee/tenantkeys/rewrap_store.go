// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package tenantkeys

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaintenancePGStore is available only to the one-shot envelope-rewrap login.
// Its SQL functions return managed wrapped bytes, not BYOK refs or raw keys.
type MaintenancePGStore struct {
	pool *pgxpool.Pool
}

func NewMaintenancePGStore(ctx context.Context, pool *pgxpool.Pool) (*MaintenancePGStore, error) {
	if pool == nil {
		return nil, errors.New("tenantkeys: envelope maintenance pool is required")
	}
	var login string
	var canSet, inherits, app, provider, pruner, definer, pretenant, super, bypass bool
	err := pool.QueryRow(ctx, `
		SELECT session_user,
		       pg_has_role(session_user, 'probectl_key_rewrap', 'SET'),
		       pg_has_role(session_user, 'probectl_key_rewrap', 'USAGE'),
		       pg_has_role(session_user, 'probectl_app', 'MEMBER'),
		       pg_has_role(session_user, 'probectl_provider', 'MEMBER'),
		       pg_has_role(session_user, 'probectl_audit_pruner', 'MEMBER'),
		       pg_has_role(session_user, 'probectl_key_definer', 'MEMBER'),
		       pg_has_role(session_user, 'probectl_pretenant_auth', 'MEMBER'),
		       r.rolsuper, r.rolbypassrls
		  FROM pg_roles AS r WHERE r.rolname = session_user`).
		Scan(&login, &canSet, &inherits, &app, &provider, &pruner, &definer, &pretenant, &super, &bypass)
	if err != nil {
		return nil, fmt.Errorf("tenantkeys: inspect envelope maintenance login: %w", err)
	}
	if login != "probectl_envelope_maintenance" || !canSet || inherits ||
		app || provider || pruner || definer || pretenant || super || bypass {
		return nil, errors.New("tenantkeys: envelope maintenance login must hold only assume-only key rewrap authority")
	}
	for _, table := range []string{"tenant_keys", "credential_locators", "agent_identity_revocations"} {
		var raw bool
		if err := pool.QueryRow(ctx,
			`SELECT has_table_privilege(current_user, $1, 'SELECT') OR
			        has_table_privilege(current_user, $1, 'INSERT') OR
			        has_table_privilege(current_user, $1, 'UPDATE') OR
			        has_table_privilege(current_user, $1, 'DELETE')`,
			"public."+table).Scan(&raw); err != nil {
			return nil, fmt.Errorf("tenantkeys: inspect envelope maintenance table grants: %w", err)
		}
		if raw {
			return nil, fmt.Errorf("tenantkeys: envelope maintenance login has raw access to %s", table)
		}
	}
	return &MaintenancePGStore{pool: pool}, nil
}

func (s *MaintenancePGStore) inRewrap(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_key_rewrap`); err != nil {
		return fmt.Errorf("tenantkeys: assume envelope maintenance role: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *MaintenancePGStore) AllManaged(ctx context.Context) ([]KeyVersion, error) {
	var out []KeyVersion
	err := s.inRewrap(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, version, wrapped_kek
			FROM public.probectl_list_managed_keks()`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kv KeyVersion
			if err := rows.Scan(&kv.TenantID, &kv.Version, &kv.WrappedKEK); err != nil {
				return err
			}
			kv.Mode = ModeManaged
			out = append(out, kv)
		}
		return rows.Err()
	})
	return out, err
}

func (s *MaintenancePGStore) UpdateWrappedKEK(ctx context.Context, tenantID string, version int, expected, wrapped []byte) error {
	return s.inRewrap(ctx, func(tx pgx.Tx) error {
		var swapped bool
		if err := tx.QueryRow(ctx,
			`SELECT public.probectl_cas_managed_kek($1::uuid, $2, $3, $4)`,
			tenantID, version, expected, wrapped).Scan(&swapped); err != nil {
			return err
		}
		if !swapped {
			return errors.New("tenantkeys: managed key changed before envelope rewrap")
		}
		return nil
	})
}
