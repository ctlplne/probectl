// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store/sourceepoch"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// BGPRoutingCaptureReference identifies a first processing-time observation.
// It contains no route or source grant. Outward readers independently resolve
// its immutable payload under current tenant/actor/context authorization.
type BGPRoutingCaptureReference = entity.FlowCaptureReference

// BGPRoutingFlowCaptures is an ingestion-only adapter around existing routed
// Postgres state. Only the authenticated evidence path creates positive
// captures. Raw bus consumers may look up witnesses, never derive authority
// from payload agent IDs; no packet supplies a canonical context.
type BGPRoutingFlowCaptures struct {
	pool *pgxpool.Pool
	rpki *opendata.Enricher
	log  *slog.Logger

	patience time.Duration
}

func NewBGPRoutingFlowCaptures(pool *pgxpool.Pool) *BGPRoutingFlowCaptures {
	return &BGPRoutingFlowCaptures{pool: pool}
}

// WithLog says when a tenant's flows are stored without route evidence.
func (service *BGPRoutingFlowCaptures) WithLog(log *slog.Logger) *BGPRoutingFlowCaptures {
	service.log = log
	return service
}

// WithPatience bounds how long one batch may look for route evidence. The rest of the
// batch then goes without. Zero waits for all of it.
func (service *BGPRoutingFlowCaptures) WithPatience(patience time.Duration) *BGPRoutingFlowCaptures {
	service.patience = patience
	return service
}

// lateAfter returns a function that says when the batch that starts now took too long.
func (service *BGPRoutingFlowCaptures) lateAfter() func() bool {
	if service.patience <= 0 {
		return func() bool { return false }
	}
	until := time.Now().Add(service.patience)
	return func() bool { return time.Now().After(until) }
}

// CaptureAuthenticated seals the capture of one flow.
func (service *BGPRoutingFlowCaptures) CaptureAuthenticated(ctx context.Context, sender string, rawDigest [32]byte, input BGPRoutingFlowInput, budget BGPRoutingBudget) (BGPRoutingCaptureReference, error) {
	refs, err := service.CaptureAuthenticatedBatch(ctx, sender, []entity.FlowCaptureWitness{{RawDigest: rawDigest, Input: input}}, budget)
	if err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	return refs[0], nil
}

func routingCaptureReference(receipt routingCaptureReceipt) BGPRoutingCaptureReference {
	return BGPRoutingCaptureReference{Key: receipt.key, CapturedAt: receipt.capturedAt.UTC()}
}

func (service *BGPRoutingFlowCaptures) captureKey(ctx context.Context, sender string, rawDigest [32]byte, input BGPRoutingFlowInput, budget BGPRoutingBudget) ([32]byte, error) {
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	tenant, ok := tenancy.FromContext(ctx)
	if canonical, err := validRegistryUUID(tenant.String()); !ok || err != nil || canonical != tenant.String() {
		return [32]byte{}, entity.ErrScopeMismatch
	}
	if sender == "" {
		return [32]byte{}, entity.ErrScopeMismatch
	}
	if rawDigest == ([32]byte{}) || budget.MemoryBytes <= 0 || budget.WorkUnits <= 0 || budget.StateBytes <= 0 {
		return [32]byte{}, ErrBGPRoutingBudget
	}
	if service == nil || service.pool == nil {
		return [32]byte{}, ErrBGPRoutingSourceUnavailable
	}
	return entity.FlowCaptureKey(tenant.String(), sender, rawDigest, input)
}

// resolveWitness is a legacy witness lookup/seal helper. Claimed bus agent
// identity is a lookup selector for an independently authenticated witness.
// If no witness exists, seal unavailable under the same first-receipt/lifecycle
// locks. This method never reads a router, resolves an exporter or creates a
// positive capture, even when the claimed sender is registered and owns one.
func (service *BGPRoutingFlowCaptures) resolveWitness(ctx context.Context, claimedSender string, rawDigest [32]byte, input BGPRoutingFlowInput, budget BGPRoutingBudget) (BGPRoutingCaptureReference, error) {
	key, err := service.captureKey(ctx, claimedSender, rawDigest, input, budget)
	if err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	ctx = tenancy.WithSiloTableLock(ctx)
	var reference BGPRoutingCaptureReference
	err = tenancy.InTenant(ctx, service.pool, func(ctx context.Context, sc tenancy.Scope) error {
		generation, err := sourceepoch.SourceGenerationInScope(ctx, sc)
		if err != nil {
			return err
		}
		reference, err = retainRawRoutingCaptureInScope(ctx, sc, key, nil, generation, budget)
		return err
	})
	if err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	return reference, nil
}
