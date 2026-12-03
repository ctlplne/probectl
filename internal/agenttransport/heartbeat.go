// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// heartbeatBatcher coalesces per-agent heartbeats into one multi-row UPDATE
// per tenant per window (Sprint 14, SCALE-012). The RPC records the beat and
// returns immediately; liveness lag is bounded by the window (default 2s —
// far below the 30s heartbeat interval). nil batcher = the old synchronous
// per-RPC UPDATE (unit tests, minimal servers).
type heartbeatBatcher struct {
	pool   *pgxpool.Pool
	log    *slog.Logger
	window time.Duration

	mu      sync.Mutex
	pending map[string]map[string]heartbeat // tenant -> agent id -> latest beat

	flushed func(n int) // test seam (optional)
}

// heartbeat is what one beat reports: the applied central test-set version
// (G9) and the agent's measured executable digest ("" = none reported).
type heartbeat struct {
	testSetVersion uint64
	executable     string
}

const defaultHeartbeatWindow = 2 * time.Second

func newHeartbeatBatcher(pool *pgxpool.Pool, log *slog.Logger, window time.Duration) *heartbeatBatcher {
	if window <= 0 {
		window = defaultHeartbeatWindow
	}
	return &heartbeatBatcher{pool: pool, log: log, window: window, pending: map[string]map[string]heartbeat{}}
}

// record buffers one heartbeat (cheap; the RPC path) with the central
// test-set version the agent reported (G9). Within a window the latest beat
// wins.
func (h *heartbeatBatcher) record(tenantID, agentID string, testSetVersion uint64, executable string) {
	h.mu.Lock()
	m := h.pending[tenantID]
	if m == nil {
		m = map[string]heartbeat{}
		h.pending[tenantID] = m
	}
	m[agentID] = heartbeat{testSetVersion: testSetVersion, executable: executable}
	h.mu.Unlock()
}

// run flushes every window until ctx is done (one final flush on the way out).
func (h *heartbeatBatcher) run(ctx context.Context) {
	t := time.NewTicker(h.window)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			h.flush(context.Background()) // final drain (bounded by pool timeouts)
			return
		case <-t.C:
			h.flush(ctx)
		}
	}
}

// flush issues one batched UPDATE per tenant. Failures re-buffer the beats —
// liveness is eventually consistent, never silently stale forever.
func (h *heartbeatBatcher) flush(ctx context.Context) {
	h.mu.Lock()
	batch := h.pending
	h.pending = map[string]map[string]heartbeat{}
	h.mu.Unlock()

	total := 0
	for tenantID, agents := range batch {
		ids := make([]string, 0, len(agents))
		versions := make([]uint64, 0, len(agents))
		executables := make([]string, 0, len(agents))
		for id, beat := range agents {
			ids = append(ids, id)
			versions = append(versions, beat.testSetVersion)
			executables = append(executables, beat.executable)
		}
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), h.pool,
			func(ctx context.Context, s tenancy.Scope) error {
				return (store.Agents{}).HeartbeatBatchExecutables(ctx, s, ids, versions, executables)
			})
		if err != nil {
			h.log.Warn("heartbeat batch flush failed (re-buffering)",
				"tenant", tenantID, "agents", len(ids), "error", err.Error())
			h.mu.Lock()
			m := h.pending[tenantID]
			if m == nil {
				m = map[string]heartbeat{}
				h.pending[tenantID] = m
			}
			for i, id := range ids {
				if _, newer := m[id]; !newer {
					m[id] = heartbeat{testSetVersion: versions[i], executable: executables[i]}
				}
			}
			h.mu.Unlock()
			continue
		}
		total += len(ids)
	}
	if h.flushed != nil && total > 0 {
		h.flushed(total)
	}
}
