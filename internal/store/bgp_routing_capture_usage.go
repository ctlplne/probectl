// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// errRoutingCaptureStorageFull means that the tenant's capture storage has no room for
// another flow. The flow itself is stored all the same, without route evidence.
var errRoutingCaptureStorageFull = fmt.Errorf("%w: capture storage is full", ErrBGPRoutingBudget)

const (
	// evidenceUsageMaxAge is how long a tenant's added-up storage may serve. Adding it up
	// reads every receipt of the tenant, so it must not happen for every flow or poll.
	evidenceUsageMaxAge = time.Minute
	// routingCaptureFullFor is how long a tenant with full storage is left alone before
	// the next look, for the same reason.
	routingCaptureFullFor = 5 * time.Minute
)

// evidenceUsage keeps what each tenant's evidence of one kind takes, as this process last
// added it up plus what it has stored since. Other replicas and deletions show up a
// minute later. Nothing is refused by an old number.
type evidenceUsage struct {
	addUp func(context.Context, tenancy.Scope) (int64, error)
	full  error // what a refusal says

	mu        sync.Mutex
	tenants   map[tenancy.ID]evidenceUsageEntry
	fullUntil map[tenancy.ID]time.Time
}

type evidenceUsageEntry struct {
	bytes int64
	at    time.Time
}

func newEvidenceUsage(addUp func(context.Context, tenancy.Scope) (int64, error), full error) *evidenceUsage {
	return &evidenceUsage{addUp: addUp, full: full, tenants: map[tenancy.ID]evidenceUsageEntry{}, fullUntil: map[tenancy.ID]time.Time{}}
}

var (
	routingCaptureUsage = newEvidenceUsage(routingStateBytesInScope, errRoutingCaptureStorageFull)
	counterCaptureUsage = newEvidenceUsage(counterCaptureBytesInScope, ErrCounterCaptureBudget)
)

// admit charges next bytes to the tenant, or refuses when they do not fit in limit. The
// caller holds the lock under which the tenant's evidence is written.
func (u *evidenceUsage) admit(ctx context.Context, sc tenancy.Scope, next, limit int64) error {
	u.mu.Lock()
	entry, known := u.tenants[sc.Tenant]
	u.mu.Unlock()
	fits := func() bool { return entry.bytes >= 0 && entry.bytes <= limit-next }
	if !known || time.Since(entry.at) > evidenceUsageMaxAge || !fits() {
		used, err := u.addUp(ctx, sc)
		if err != nil {
			return err
		}
		entry = evidenceUsageEntry{bytes: used, at: time.Now()}
	}
	admitted := fits()
	if admitted {
		entry.bytes += next
	}
	u.mu.Lock()
	u.tenants[sc.Tenant] = entry
	u.mu.Unlock()
	if !admitted {
		return u.full
	}
	return nil
}

// assignedFlowExporters lists the exporters that an operator assigned to a routing
// context. captured says whether any flow of the tenant may have a capture already: it
// is false for a tenant that never used routing contexts, whose flows cost no lookup.
func assignedFlowExporters(ctx context.Context, sc tenancy.Scope) (assigned map[netip.Addr]bool, captured bool, now time.Time, err error) {
	var refs []string
	if err := sc.Q.QueryRow(ctx, `SELECT COALESCE((SELECT array_agg(DISTINCT source_ref) FROM entity_source_contexts
			WHERE tenant_id=$1 AND source_kind='flow_exporter'),'{}'::text[]),
		EXISTS(SELECT 1 FROM bgp_flow_capture_receipts WHERE tenant_id=$1) OR EXISTS(SELECT 1 FROM bgp_flow_capture_intents WHERE tenant_id=$1),
		clock_timestamp()`, sc.Tenant.String()).Scan(&refs, &captured, &now); err != nil {
		return nil, false, time.Time{}, err
	}
	assigned = make(map[netip.Addr]bool, len(refs))
	for _, ref := range refs {
		if addr, err := netip.ParseAddr(ref); err == nil {
			assigned[addr.Unmap()] = true
		}
	}
	return assigned, captured, now.UTC(), nil
}

// knownRoutingCapture is a flow that was captured before. It is sealed once it has its
// terminal receipt; until then it is a candidate that waits for its witness.
type knownRoutingCapture struct {
	ref    BGPRoutingCaptureReference
	sealed bool
}

func knownRoutingCaptures(ctx context.Context, sc tenancy.Scope, flows []flowRoutingCapture) (map[[32]byte]knownRoutingCapture, error) {
	keys := make([][]byte, len(flows))
	for i := range flows {
		keys[i] = flows[i].key[:]
	}
	rows, err := sc.Q.Query(ctx, `SELECT flow_key,captured_at_unix_nanos,false FROM bgp_flow_capture_intents WHERE tenant_id=$1 AND flow_key=ANY($2::bytea[])
		UNION ALL SELECT flow_key,captured_at_unix_nanos,true FROM bgp_flow_capture_receipts WHERE tenant_id=$1 AND flow_key=ANY($2::bytea[])`, sc.Tenant.String(), keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	known := make(map[[32]byte]knownRoutingCapture, len(flows))
	for rows.Next() {
		var key []byte
		var nanos int64
		var sealed bool
		if err := rows.Scan(&key, &nanos, &sealed); err != nil {
			return nil, err
		}
		if len(key) != 32 || nanos <= 0 {
			return nil, errRoutingCaptureFormat
		}
		ref := BGPRoutingCaptureReference{Key: [32]byte(key), CapturedAt: time.Unix(0, nanos).UTC()}
		if sealed || !known[ref.Key].sealed {
			known[ref.Key] = knownRoutingCapture{ref: ref, sealed: sealed}
		}
	}
	return known, rows.Err()
}

// unretainedCapture is the reference of a flow about which nothing is kept.
func unretainedCapture(key [32]byte, now time.Time) BGPRoutingCaptureReference {
	return BGPRoutingCaptureReference{Key: key, CapturedAt: now, Unretained: true}
}

// isFull says whether the tenant's capture storage was full a moment ago.
func (u *evidenceUsage) isFull(tenant tenancy.ID, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.Before(u.fullUntil[tenant])
}

// markFull remembers that the tenant's storage is full, so that for a while no other flow
// of the tenant asks again.
func (service *BGPRoutingFlowCaptures) markFull(tenant tenancy.ID, now time.Time) {
	u := routingCaptureUsage
	u.mu.Lock()
	first := !now.Before(u.fullUntil[tenant])
	u.fullUntil[tenant] = now.Add(routingCaptureFullFor)
	u.mu.Unlock()
	if first && service.log != nil {
		service.log.Warn("the storage for route evidence is full; flows are kept without it (PROBECTL_BGP_CAPTURE_STATE_BYTES)", "tenant_id", tenant.String())
	}
}
