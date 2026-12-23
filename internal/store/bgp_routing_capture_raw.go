// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/store/sourceepoch"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type flowRoutingCapture struct {
	key     [32]byte
	witness entity.FlowCaptureWitness
	ref     BGPRoutingCaptureReference // set once the flow needs nothing more
	private bool                       // a candidate of the raw lane waits for its witness
	objects *routingCaptureObjects
}

// StageRaw fixes first-ingestion metadata for the complete admitted raw batch.
// Claimed sender identity is untrusted: any candidate is private and absent
// from terminal readers until exact authenticated evidence finalizes it.
// Missing ownership/source proof seals unavailable. This method never calls
// the authenticated publisher and never creates a positive terminal receipt.
//
// Some flows get a reference and no receipt, unless they were captured before:
// those of an exporter that nobody assigned to a routing context, those that come
// while the tenant's capture storage is full, and those that the batch had no time
// for (WithPatience). Readers treat a missing receipt as unavailable. Flow storage
// must not wait for, or stop because of, evidence that does not exist.
func (service *BGPRoutingFlowCaptures) StageRaw(ctx context.Context, sender string, witnesses []entity.FlowCaptureWitness, budget BGPRoutingBudget) ([]BGPRoutingCaptureReference, error) {
	return service.capture(ctx, sender, witnesses, budget, false)
}

// CaptureAuthenticatedBatch seals the captures of one authenticated sender's flows. The
// same flows go without a receipt as in StageRaw.
func (service *BGPRoutingFlowCaptures) CaptureAuthenticatedBatch(ctx context.Context, sender string, witnesses []entity.FlowCaptureWitness, budget BGPRoutingBudget) ([]BGPRoutingCaptureReference, error) {
	return service.capture(ctx, sender, witnesses, budget, true)
}

func (service *BGPRoutingFlowCaptures) capture(ctx context.Context, sender string, witnesses []entity.FlowCaptureWitness, budget BGPRoutingBudget, authenticated bool) ([]BGPRoutingCaptureReference, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tenant, ok := tenancy.FromContext(ctx)
	if canonical, err := validRegistryUUID(tenant.String()); !ok || err != nil || canonical != tenant.String() {
		return nil, entity.ErrScopeMismatch
	}
	count := int64(len(witnesses))
	if count == 0 || budget.MemoryBytes <= 0 || budget.WorkUnits <= 0 || count > budget.MemoryBytes/4096 || count > budget.WorkUnits/4096 {
		return nil, ErrBGPRoutingBudget
	}
	rows := make([]flowRoutingCapture, len(witnesses))
	for i, witness := range witnesses {
		key, err := service.captureKey(ctx, sender, witness.RawDigest, witness.Input, budget)
		if err != nil {
			return nil, err
		}
		rows[i] = flowRoutingCapture{key: key, witness: witness}
	}
	ctx = tenancy.WithSiloTableLock(ctx)
	late := service.lateAfter()
	generation, now, pending, err := service.sortFlows(ctx, rows, authenticated)
	if err != nil {
		return nil, err
	}
	if pending > 0 {
		if err := service.lookUpRoutes(ctx, sender, rows, budget, authenticated, now, late); err != nil {
			return nil, err
		}
		if err := service.retain(ctx, sender, rows, generation, budget, authenticated, now, late); err != nil {
			return nil, err
		}
	}
	refs := make([]BGPRoutingCaptureReference, len(rows))
	for i := range rows {
		refs[i] = rows[i].ref
	}
	return refs, nil
}

// sortFlows settles the flows that need no route lookup: those captured before, and those
// that can have no evidence. It returns how many are left.
func (service *BGPRoutingFlowCaptures) sortFlows(ctx context.Context, rows []flowRoutingCapture, authenticated bool) (generation int64, now time.Time, pending int, err error) {
	err = tenancy.InTenant(ctx, service.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		generation, err = sourceepoch.SourceGenerationInScope(ctx, sc)
		if err != nil {
			return err
		}
		var assigned map[netip.Addr]bool
		var captured bool
		assigned, captured, now, err = assignedFlowExporters(ctx, sc)
		if err != nil {
			return err
		}
		known := map[[32]byte]knownRoutingCapture{}
		if captured {
			if known, err = knownRoutingCaptures(ctx, sc, rows); err != nil {
				return err
			}
		}
		full := routingCaptureUsage.isFull(sc.Tenant, now)
		for i := range rows {
			before, exists := known[rows[i].key]
			switch {
			case exists && (before.sealed || !authenticated):
				rows[i].ref = before.ref
			case exists:
				rows[i].private = true
				pending++
			case full || !assigned[rows[i].witness.Input.Exporter.Unmap()]:
				rows[i].ref = unretainedCapture(rows[i].key, now)
			default:
				pending++
			}
		}
		return nil
	})
	return generation, now, pending, err
}

func (service *BGPRoutingFlowCaptures) lookUpRoutes(ctx context.Context, sender string, rows []flowRoutingCapture, budget BGPRoutingBudget, authenticated bool, now time.Time, late func() bool) error {
	operation := budget
	operation.MemoryBytes -= int64(len(rows)) * 512
	operation.WorkUnits -= int64(len(rows)) * 4096
	return tenancy.InTenantReadSnapshot(ctx, service.pool, func(ctx context.Context, sc tenancy.Scope) error {
		// Request-local sharing only. No authority survives this snapshot.
		byInput := map[entity.FlowCaptureInput]*routingCaptureObjects{}
		content := map[[32]byte]routingCaptureObject{}
		for i := range rows {
			if rows[i].private || rows[i].ref.Key != ([32]byte{}) {
				continue
			}
			input := rows[i].witness.Input
			if objects, found := byInput[input]; found {
				rows[i].objects = objects
				continue
			}
			if late() {
				rows[i].ref = unretainedCapture(rows[i].key, now)
				continue
			}
			if err := routingBatchCharge(&operation, 0, 4096); err != nil {
				return err
			}
			objects, err := service.captureRoutingCandidate(ctx, sc, sender, input, operation, authenticated)
			if err != nil {
				return err
			}
			if objects != nil {
				for _, object := range []*routingCaptureObject{&objects.facts, &objects.clocks} {
					if err := routingBatchCharge(&operation, 0, int64(len(object.payload))*16); err != nil {
						return err
					}
					if shared, exists := content[object.digest]; exists {
						if shared.payload != object.payload {
							return errRoutingCaptureFormat
						}
						*object = shared
					} else {
						if err := routingBatchCharge(&operation, int64(len(object.payload))*16+4096, 0); err != nil {
							return err
						}
						content[object.digest] = *object
					}
				}
			}
			byInput[input], rows[i].objects = objects, objects
		}
		return nil
	})
}

func (service *BGPRoutingFlowCaptures) retain(ctx context.Context, sender string, rows []flowRoutingCapture, generation int64, budget BGPRoutingBudget, authenticated bool, now time.Time, late func() bool) error {
	return tenancy.InTenant(ctx, service.pool, func(ctx context.Context, sc tenancy.Scope) error {
		// Epoch preparation performs its ordinary fenced INSERT before the
		// audit lock. The transaction retains that tenant writer lease through
		// publication, without holding a second pool connection. The original
		// token is checked again under the audit lock by retainRoutingCapture.
		if _, err := sourceepoch.SourceGenerationInScope(ctx, sc); err != nil {
			return err
		}
		for i := range rows {
			if rows[i].ref.Key != ([32]byte{}) {
				continue
			}
			if late() {
				rows[i].ref = unretainedCapture(rows[i].key, now)
				continue
			}
			var err error
			if authenticated {
				var stored routingCaptureReceipt
				stored, err = finalizeAuthenticatedRoutingCaptureInScope(ctx, sc, rows[i].key, rows[i].objects, generation, sender, rows[i].witness.Input, budget)
				rows[i].ref = routingCaptureReference(stored)
			} else {
				rows[i].ref, err = retainRawRoutingCaptureInScope(ctx, sc, rows[i].key, rows[i].objects, generation, budget)
			}
			if errors.Is(err, errRoutingCaptureStorageFull) {
				service.markFull(sc.Tenant, now)
				rows[i].ref, err = unretainedCapture(rows[i].key, now), nil
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (service *BGPRoutingFlowCaptures) captureRoutingCandidate(ctx context.Context, sc tenancy.Scope, sender string, input BGPRoutingFlowInput, budget BGPRoutingBudget, authenticated bool) (*routingCaptureObjects, error) {
	attested := ""
	if authenticated {
		attested = sender
	}
	lookup, err := (BGPRouting{}).lookupFlowInScope(ctx, sc, input, attested, budget)
	// An unavailable first lookup is itself immutable. A later retry cannot
	// attach routes that were absent, ambiguous or unattested on first capture.
	if errors.Is(err, ErrBGPRoutingFlowSource) || errors.Is(err, ErrBGPRoutingSourceUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lookup.Owner.AgentID != sender {
		return nil, nil
	}
	if err := service.attachRPKI(ctx, &lookup, budget); err != nil {
		return nil, err
	}
	objects, err := freezeRoutingCapture(ctx, lookup, budget)
	if err != nil {
		return nil, err
	}
	return &objects, nil
}

func retainRawRoutingCaptureInScope(ctx context.Context, sc tenancy.Scope, key [32]byte, objects *routingCaptureObjects, generation int64, budget BGPRoutingBudget) (BGPRoutingCaptureReference, error) {
	if err := routingCaptureScope(ctx, sc); err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	if key == ([32]byte{}) || budget.MemoryBytes <= 0 || budget.WorkUnits <= 0 || budget.StateBytes <= 0 {
		return BGPRoutingCaptureReference{}, ErrBGPRoutingBudget
	}
	if objects != nil {
		return retainRoutingCaptureIntentInScope(ctx, sc, key, *objects, generation, budget)
	}
	if _, err := sourceepoch.SourceGenerationInScope(ctx, sc); err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	if err := tenancy.LockTenantAuditStream(ctx, sc.Q, sc.Tenant.String()); err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	if err := sourceepoch.MatchSourceGenerationInScope(ctx, sc, generation); err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	if err := lockBGPRoutingState(ctx, sc); err != nil {
		return BGPRoutingCaptureReference{}, err
	}
	if receipt, exists, err := loadRoutingCaptureReceiptInScope(ctx, sc, key); err != nil || exists {
		return routingCaptureReference(receipt), err
	}
	if intent, exists, err := loadRoutingCaptureIntentInScope(ctx, sc, key); err != nil || exists {
		return intent.reference(), err
	}
	receipt, err := retainRoutingCaptureInScope(ctx, sc, key, nil, generation, budget)
	return routingCaptureReference(receipt), err
}
