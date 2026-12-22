// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"sync/atomic"
	"time"

	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// Rebuilding in-memory state from the flow store after a restart (FX-48, F41
// and F43). The cost totals and the segmentation validator both keep their
// state in memory and rebuild it from the tenant's stored flows.
const (
	// restoreGroups bounds one grouped read. A span that fits is read at
	// once; a larger one is read a day at a time, newest first, and keeps the
	// days that fit whole, so the rebuilt state says from when it counts.
	restoreGroups  = 500_000
	restoreTimeout = 2 * time.Minute
)

// restorePasses is when each rebuild pass runs, counted from the first. A
// rebuild reads at startup, while the pipelines may still be writing what was
// queued or in flight at the restart; the pass a minute later picks that up,
// and the pass ten minutes later what a longer outage left queued. Each pass
// merges idempotently, so a later one only adds what reached the store late.
var restorePasses = []time.Duration{0, time.Minute, 10 * time.Minute}

// restoreDue reports whether a rebuild whose first pass ran at first and
// which has completed done passes is due at now, under passes (nil is
// restorePasses).
func restoreDue(passes []time.Duration, first time.Time, done int, now time.Time) bool {
	if passes == nil {
		passes = restorePasses
	}
	return done < len(passes) && (done == 0 || now.Sub(first) >= passes[done])
}

// readNewestFirst reads [from, before) at once, or a UTC day at a time,
// newest first, when one read is refused or takes more than slice, and hands
// each read's rows to add. Day by day it stops at a day that does not fit the
// read or when ctx's time is up, so the days added are whole and the newest.
// An error means the store could not be read.
func readNewestFirst[T any](ctx context.Context, from, before time.Time, slice time.Duration,
	read func(context.Context, time.Time, time.Time) ([]T, error), add func([]T)) error {
	whole, cancel := context.WithTimeout(ctx, slice)
	rows, err := read(whole, from, before)
	slow := whole.Err() != nil && ctx.Err() == nil
	cancel()
	switch {
	case err == nil:
		add(rows)
		return nil
	case !errors.Is(err, flowstore.ErrGroupLimit) && !slow:
		return err
	}
	for end := before; end.After(from); {
		start := end.Add(-time.Nanosecond).UTC().Truncate(24 * time.Hour)
		if start.Before(from) {
			start = from
		}
		rows, err := read(ctx, start, end)
		if errors.Is(err, flowstore.ErrGroupLimit) || (err != nil && ctx.Err() != nil) {
			return nil
		}
		if err != nil {
			return err
		}
		add(rows)
		end = start
	}
	return nil
}

// historyRestore schedules one kind of rebuild per tenant: when the tenant is
// first listed and again at each later pass (restorePasses). A failed read is
// tried again on a later listing; a tenant no longer listed is forgotten. Runs
// happen one at a time, off the caller's path.
type historyRestore struct {
	what     string // what is rebuilt, for the log
	restore  func(context.Context, string) (int, error)
	version  func(tenant string) int // what a rebuild depends on; a new value starts the passes again
	log      *slog.Logger
	passes   []time.Duration // nil is restorePasses
	attempts map[string]restoreAttempt
	running  atomic.Bool
}

// restoreAttempt is when a tenant was first restored and how many passes
// have succeeded.
type restoreAttempt struct {
	first   time.Time
	done    int
	version int
}

// inBackground runs due for tenants unless a run is already going.
func (h *historyRestore) inBackground(ctx context.Context, tenants []string) {
	if h == nil || h.restore == nil || !h.running.CompareAndSwap(false, true) {
		return
	}
	tenants = append([]string(nil), tenants...)
	sort.Strings(tenants)
	go func() {
		defer h.running.Store(false)
		h.due(ctx, tenants)
	}()
}

// due restores each listed tenant that is due.
func (h *historyRestore) due(ctx context.Context, tenants []string) {
	if h.attempts == nil {
		h.attempts = map[string]restoreAttempt{}
	}
	now := time.Now()
	seen := map[string]bool{}
	for _, tenant := range tenants {
		seen[tenant] = true
		attempt := h.attempts[tenant]
		if h.version != nil {
			if version := h.version(tenant); version != attempt.version {
				attempt = restoreAttempt{version: version}
			}
		}
		if !restoreDue(h.passes, attempt.first, attempt.done, now) || ctx.Err() != nil {
			continue
		}
		n, err := h.restore(ctx, tenant)
		if err != nil {
			h.log.Warn("restore from the flow store failed; retrying", "what", h.what, "tenant_id", tenant, "error", err)
			continue
		}
		if attempt.done == 0 {
			attempt.first = now
		}
		attempt.done++
		h.attempts[tenant] = attempt
		h.log.Info("restored from the flow store", "what", h.what, "tenant_id", tenant, "groups", n, "pass", attempt.done)
	}
	for tenant := range h.attempts {
		if !seen[tenant] {
			delete(h.attempts, tenant)
		}
	}
}
