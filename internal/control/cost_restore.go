// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Cost restore (FX-48, F41): after a restart, each tenant's month-to-date cost
// totals are rebuilt from the flows the flow store kept, read back as bytes
// per source, destination and hour through the tenant-scoped flow store.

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
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), restoreTimeout)
	defer cancel()
	read := func(ctx context.Context, from, to time.Time) ([]flowstore.PairHour, error) {
		return reader.PairHours(ctx, tenant, from, to, restoreGroups)
	}
	add := func(rows []flowstore.PairHour) {
		for _, r := range rows {
			x.Add(cost.RestoredFlow{Src: r.Src, Dst: r.Dst, Hour: r.Hour, Bytes: r.Bytes})
		}
	}
	if err := readNewestFirst(ctx, from, before, restoreTimeout/4, read, add); err != nil {
		return 0, err
	}
	return x.Commit(), nil
}
