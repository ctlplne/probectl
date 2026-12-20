// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Cost restore (FX-48, F41): after a restart, each tenant's month-to-date cost
// totals are rebuilt from the flows the flow store kept, read back as bytes
// per source, destination and hour through the tenant-scoped flow store.
const (
	// costRestoreGroups bounds one read of source, destination and hour
	// groups. A month that fits is read at once; a larger one is read a day
	// at a time, newest first, and keeps the days that fit whole, so the
	// totals say from when they count (data_since).
	costRestoreGroups  = 500_000
	costRestoreTimeout = 2 * time.Minute
	// costRestoreSecondPass reads the same span again once flows queued while
	// the control plane was down have reached the flow store.
	costRestoreSecondPass = 10 * time.Minute
)

// EnableCostRestore fixes the cost engine's handover when the flow store can
// be read back, and reports whether restores will run. Call it before the cost
// consumer counts its first flow.
func (s *Server) EnableCostRestore() bool {
	if s.costEngine == nil {
		return false
	}
	if _, ok := flowstore.PairHourReaderOf(s.flowStore); !ok {
		return false
	}
	s.costEngine.EnableRestore()
	return true
}

// RestoreCost rebuilds tenant's month-to-date cost totals from its stored
// flows and returns how many source, destination and hour groups it counted.
// An error means the flow store could not be read and nothing was replaced,
// so the caller tries again.
func (s *Server) RestoreCost(ctx context.Context, tenant string) (int, error) {
	if s.costEngine == nil || tenant == "" {
		return 0, nil
	}
	reader, ok := flowstore.PairHourReaderOf(s.flowStore)
	if !ok {
		return 0, nil
	}
	x, from, before, ok := s.costEngine.BeginRestore(tenant)
	if !ok {
		return 0, nil
	}
	if !from.Before(before) {
		return x.Commit(), nil // the month began at the handover
	}
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), costRestoreTimeout)
	defer cancel()
	// The whole month in one read first; a month too large or too slow for
	// one read is read a day at a time.
	monthCtx, monthCancel := context.WithTimeout(ctx, costRestoreTimeout/4)
	rows, err := reader.PairHours(monthCtx, tenant, from, before, costRestoreGroups)
	slow := monthCtx.Err() != nil && ctx.Err() == nil
	monthCancel()
	switch {
	case err == nil:
		addRestoredFlows(x, rows)
	case errors.Is(err, flowstore.ErrGroupLimit) || slow:
		if err := restoreCostByDay(ctx, reader, x, tenant, from, before); err != nil {
			return 0, err
		}
	default:
		return 0, err
	}
	return x.Commit(), nil
}

// restoreCostByDay reads [from, before) a UTC day at a time, newest first,
// and keeps the days read whole: it stops at a day that does not fit the
// read, or when the restore's time is up.
func restoreCostByDay(ctx context.Context, reader flowstore.PairHourReader, x *cost.Restoration, tenant string, from, before time.Time) error {
	for end := before; end.After(from); {
		start := end.Add(-time.Nanosecond).UTC().Truncate(24 * time.Hour)
		if start.Before(from) {
			start = from
		}
		rows, err := reader.PairHours(ctx, tenant, start, end, costRestoreGroups)
		if errors.Is(err, flowstore.ErrGroupLimit) || (err != nil && ctx.Err() != nil) {
			return nil
		}
		if err != nil {
			return err
		}
		addRestoredFlows(x, rows)
		end = start
	}
	return nil
}

func addRestoredFlows(x *cost.Restoration, rows []flowstore.PairHour) {
	for _, r := range rows {
		x.Add(cost.RestoredFlow{Src: r.Src, Dst: r.Dst, Hour: r.Hour, Bytes: r.Bytes})
	}
}
