// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cluster

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGProber observes a Postgres endpoint: whether it is a read-only standby
// (pg_is_in_recovery), the current promotion epoch + writer region from the
// replicated cluster_state row, and — on a standby — the replay lag. None of
// these need elevated privileges: pg_is_in_recovery() and the lag functions are
// public, pg_stat_wal_receiver shows any role whether a receiver runs, and
// cluster_state is a normal replicated table.
type PGProber struct{ pool *pgxpool.Pool }

// NewPGProber wraps a pool (the writer or a reader endpoint).
func NewPGProber(pool *pgxpool.Pool) *PGProber { return &PGProber{pool: pool} }

// Probe runs one observation. A connection/query error surfaces as Probe.Err
// (the Manager classifies the node Unknown and fences writes).
func (p *PGProber) Probe(ctx context.Context) Probe {
	if p == nil || p.pool == nil {
		return Probe{Err: errors.New("cluster: no database pool")}
	}
	var pr Probe
	// The replay lag of a standby: how long ago the last transaction it replayed
	// was committed. A standby that is connected to its primary and has replayed
	// all it received is level with it, however long ago anybody wrote: that age
	// alone grew without end on a quiet primary. A lost connection counts from
	// the last transaction again, or from the standby's own start if it has not
	// replayed one.
	if err := p.pool.QueryRow(ctx, `
		SELECT pg_is_in_recovery(),
		       CASE WHEN NOT pg_is_in_recovery() THEN 0
		            WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn()
		             AND EXISTS (SELECT 1 FROM pg_stat_wal_receiver) THEN 0
		            ELSE greatest(0, EXTRACT(EPOCH FROM now() - coalesce(pg_last_xact_replay_timestamp(), pg_postmaster_start_time())))
		       END::float8`).Scan(&pr.InRecovery, &pr.LagSeconds); err != nil {
		return Probe{Err: err}
	}
	// The promotion epoch + writer region (replicated singleton). Absent row
	// (fresh deploy before the migration seed) is treated as epoch 0.
	if err := p.pool.QueryRow(ctx,
		`SELECT writer_epoch, writer_region FROM cluster_state WHERE id`).
		Scan(&pr.Epoch, &pr.WriterRegion); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Probe{Err: err}
	}
	// PLAT-19: the WAL timeline id — advances AUTOMATICALLY on a Postgres
	// failover with no cluster_promote() step. Best-effort: a missing function
	// (pre-migration) or NULL is treated as unknown (0), which never fences on
	// its own, so this read never turns a healthy probe into an error.
	var tl *int64
	if err := p.pool.QueryRow(ctx, `SELECT cluster_timeline()`).Scan(&tl); err == nil && tl != nil {
		pr.Timeline = *tl
	}
	return pr
}
