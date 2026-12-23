// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
)

// routeEvidenceDeadline is the context key of the time until which flows may wait for the
// routes that they took.
type routeEvidenceDeadline struct{}

// routeEvidencePatience is how long the flows of the messages that wait may look for route
// evidence, all of them together. A consumer that keeps up has time, also on a slow machine:
// flows that are stored without evidence never get it. One that is behind stores first,
// because a busy exporter's flows matter more than the routes they took.
func routeEvidencePatience(waiting int) time.Duration {
	if waiting <= 8 {
		return 5 * time.Second
	}
	return time.Second
}

// WithRoutingCaptureStore records first-ingestion metadata in the routed
// tenant store. Raw sender claims may stage private candidates; only the
// independently authenticated evidence channel can finalize route evidence.
func (c *FlowConsumer) WithRoutingCaptureStore(pool *pgxpool.Pool, budget store.BGPRoutingBudget, rpki *opendata.Enricher) *FlowConsumer {
	captures := store.NewBGPRoutingFlowCaptures(pool).WithRPKIEnrichment(rpki).WithLog(c.log)
	return c.WithRoutingCaptures(func(ctx context.Context, sender string, witnesses []entity.FlowCaptureWitness) ([]entity.FlowCaptureReference, error) {
		until, _ := ctx.Value(routeEvidenceDeadline{}).(time.Time)
		return captures.Until(until).StageRaw(ctx, sender, witnesses, budget)
	}, budget.MemoryBytes, budget.WorkUnits)
}
