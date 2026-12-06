// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/tenancy"
)

const RetentionWorkerMaxAge = 2 * time.Hour

// RecordRetentionWorkerSuccess can only update the global heartbeat after a
// successful tick, using the worker-only NOLOGIN prune role. A compromised API
// login cannot forge this row through its app or provider memberships.
func RecordRetentionWorkerSuccess(ctx context.Context, pool *pgxpool.Pool, window, floor time.Duration, siemIdentity string, pruneMasked bool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_audit_pruner`); err != nil {
		return fmt.Errorf("assume audit-pruner role for heartbeat: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.audit_retention_worker_status
		(singleton, last_success_at, window_seconds, floor_seconds, siem_identity, prune_masked)
		VALUES (true, now(), $1, $2, $3, $4)
		ON CONFLICT (singleton) DO UPDATE SET last_success_at=excluded.last_success_at,
		window_seconds=excluded.window_seconds, floor_seconds=excluded.floor_seconds,
		siem_identity=excluded.siem_identity, prune_masked=excluded.prune_masked`,
		int64(window.Seconds()), int64(floor.Seconds()), siemIdentity, pruneMasked); err != nil {
		return fmt.Errorf("record audit retention worker heartbeat: %w", err)
	}
	return tx.Commit(ctx)
}

// RetentionWorkerHealthy reports the actual worker posture, including config
// drift and stale/missing heartbeats. The provider read is global metadata only.
func RetentionWorkerHealthy(ctx context.Context, pool *pgxpool.Pool, window, floor time.Duration, siemIdentity string, pruneMasked bool) error {
	if pool == nil {
		return errors.New("audit retention database unavailable")
	}
	var at time.Time
	var gotWindow, gotFloor int64
	var gotIdentity string
	var gotMasked bool
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, `SELECT last_success_at, window_seconds, floor_seconds, siem_identity, prune_masked
			FROM public.audit_retention_worker_status WHERE singleton`).Scan(&at, &gotWindow, &gotFloor, &gotIdentity, &gotMasked)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("audit retention worker has not completed a tick")
	}
	if err != nil {
		return fmt.Errorf("read audit retention worker heartbeat: %w", err)
	}
	if gotWindow != int64(window.Seconds()) || gotFloor != int64(floor.Seconds()) || gotIdentity != siemIdentity || gotMasked != pruneMasked {
		return errors.New("audit retention worker configuration differs from control")
	}
	if age := time.Since(at); age < 0 || age > RetentionWorkerMaxAge {
		return errors.New("audit retention worker heartbeat is stale")
	}
	return nil
}
