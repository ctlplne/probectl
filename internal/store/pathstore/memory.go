// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pathstore

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/path"
)

// Memory is an in-process Store that retains saved paths for query (lightweight
// mode and tests).
type Memory struct {
	mu    sync.Mutex
	saved map[string][]Snapshot // tenant_id -> immutable discovery rounds
}

// NewMemory returns an in-memory path store.
func NewMemory() *Memory { return &Memory{saved: map[string][]Snapshot{}} }

// Save retains a copy of the path under its tenant.
func (m *Memory) Save(ctx context.Context, tenantID string, p *path.Path) error {
	observedAt, trusted := discoveryStartedAt(ctx)
	return m.SaveBatch(ctx, []PathItem{{
		TenantID: tenantID, roundID: discoveryRoundID(ctx), testID: discoveryTestID(ctx), P: p, ObservedAt: observedAt, TrustedDiscoveryTime: trusted,
		CompletedAt: discoveryCompletedAt(ctx),
	}})
}

// SaveBatch retains the discovery's enqueue time even if a batch is flushed
// after an operator changes its routing-context binding.
func (m *Memory) SaveBatch(_ context.Context, items []PathItem) error {
	for _, item := range items {
		if item.TenantID == "" {
			return ErrNoTenant
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range items {
		id, err := item.id()
		if err != nil {
			return err
		}
		observedAt := item.ObservedAt
		if observedAt.IsZero() {
			observedAt = time.Now().UTC()
		}
		m.saved[item.TenantID] = append(m.saved[item.TenantID], Snapshot{
			ID: id, TestID: item.testID, ObservedAt: observedAt, Path: clonePath(item.P),
			TrustedDiscoveryTime: item.TrustedDiscoveryTime,
			CompletedAt:          retainedCompletion(observedAt, item.TrustedDiscoveryTime, item.CompletedAt),
		})
	}
	return nil
}

// DeleteTenant removes every saved path for the tenant (S-T5 verifiable
// erasure, U-027) and returns how many were removed and how many remain.
func (m *Memory) DeleteTenant(_ context.Context, tenantID string) (deleted, remaining int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	deleted = len(m.saved[tenantID])
	delete(m.saved, tenantID)
	return deleted, 0, nil
}

// PruneTenantBefore removes one tenant's paths observed before cutoff.
func (m *Memory) PruneTenantBefore(_ context.Context, tenantID string, cutoff time.Time) (deleted int, err error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	if cutoff.IsZero() {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := slices.DeleteFunc(m.saved[tenantID], func(s Snapshot) bool { return s.ObservedAt.Before(cutoff) })
	deleted = len(m.saved[tenantID]) - len(kept)
	if len(kept) == 0 {
		delete(m.saved, tenantID)
	} else {
		m.saved[tenantID] = kept
	}
	return deleted, nil
}

// ExportTenantHops and ExportTenantLinks write the hop and link rows of every
// retained discovery round, in the rows the ClickHouse store holds: the path
// planes of the tenant portability bundle.
func (m *Memory) ExportTenantHops(_ context.Context, tenantID string, w io.Writer) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	enc := json.NewEncoder(w)
	var n int64
	for _, round := range m.rounds(tenantID) {
		var completed time.Time
		if round.CompletedAt != nil {
			completed = *round.CompletedAt
		}
		for _, row := range hopRows(tenantID, round.ID, round.TestID, formatCHTime(round.ObservedAt),
			round.TrustedDiscoveryTime, &round.Path, completed, round.ObservedAt) {
			if err := enc.Encode(row); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

func (m *Memory) ExportTenantLinks(_ context.Context, tenantID string, w io.Writer) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	enc := json.NewEncoder(w)
	var n int64
	for _, round := range m.rounds(tenantID) {
		for _, row := range linkRows(tenantID, round.ID, round.TestID, formatCHTime(round.ObservedAt), &round.Path) {
			if err := enc.Encode(row); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// rounds copies the tenant's retained discovery rounds, oldest first.
func (m *Memory) rounds(tenantID string) []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Snapshot, 0, len(m.saved[tenantID]))
	for _, round := range m.saved[tenantID] {
		round.Path = clonePath(&round.Path)
		if round.CompletedAt != nil {
			value := *round.CompletedAt
			round.CompletedAt = &value
		}
		out = append(out, round)
	}
	return out
}

// Latest returns the most recently saved path to target for the tenant.
func (m *Memory) Latest(_ context.Context, tenantID, target string) (*path.Path, bool, error) {
	if tenantID == "" {
		return nil, false, ErrNoTenant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rounds := m.saved[tenantID]
	for i := len(rounds) - 1; i >= 0; i-- {
		if rounds[i].Path.Target == target {
			p := clonePath(&rounds[i].Path)
			return &p, true, nil
		}
	}
	return nil, false, nil
}

// History returns newest-first rounds from only the requested tenant+target.
func (m *Memory) History(ctx context.Context, tenantID, target string, q HistoryQuery) ([]Snapshot, error) {
	if tenantID == "" {
		return nil, ErrNoTenant
	}
	ctx, limit, remaining, err := admitHistory(ctx, q)
	if err != nil {
		return nil, err
	}
	requested := make(map[string]bool, len(q.IDs))
	for _, id := range q.IDs {
		requested[id] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rounds := m.saved[tenantID]
	out := make([]Snapshot, 0, min(limit, len(rounds)))
	for i := len(rounds) - 1; i >= 0 && len(out) < limit; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		round := rounds[i]
		if round.Path.Target != target || (q.TestID != "" && round.TestID != q.TestID) {
			continue
		}
		if len(requested) > 0 {
			if !requested[round.ID] {
				continue
			}
		} else if (!q.From.IsZero() && round.ObservedAt.Before(q.From)) ||
			(!q.To.IsZero() && round.ObservedAt.After(q.To)) {
			continue
		}
		if q.MaxBytes > 0 {
			if err := chargeHistorySnapshot(ctx, &remaining, round); err != nil {
				return nil, err
			}
		}
		round.Path = clonePath(&round.Path)
		if round.CompletedAt != nil {
			value := *round.CompletedAt
			round.CompletedAt = &value
		}
		out = append(out, round)
	}
	return out, nil
}

// Close is a no-op.
func (m *Memory) Close() error { return nil }

// forTenant returns the paths saved for a tenant (test/lightweight query).
func (m *Memory) forTenant(tenantID string) []*path.Path {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*path.Path, 0, len(m.saved[tenantID]))
	for i := range m.saved[tenantID] {
		p := clonePath(&m.saved[tenantID][i].Path)
		out = append(out, &p)
	}
	return out
}

func clonePath(in *path.Path) path.Path {
	if in == nil {
		return path.Path{}
	}
	out := *in
	if in.MeasurementFidelity != nil {
		fidelity := *in.MeasurementFidelity
		out.MeasurementFidelity = &fidelity
	}
	if in.ProbeDSCP != nil {
		dscp := *in.ProbeDSCP
		out.ProbeDSCP = &dscp
	}
	if in.MTU != nil {
		mtu := *in.MTU
		mtu.Drops = append([]path.MTUDrop(nil), in.MTU.Drops...)
		out.MTU = &mtu
	}
	out.Hops = make([]path.Hop, len(in.Hops))
	for i := range in.Hops {
		out.Hops[i] = in.Hops[i]
		out.Hops[i].Nodes = make([]path.HopNode, len(in.Hops[i].Nodes))
		for j := range in.Hops[i].Nodes {
			out.Hops[i].Nodes[j] = in.Hops[i].Nodes[j]
			out.Hops[i].Nodes[j].MPLS = append([]path.MPLSLabel(nil), in.Hops[i].Nodes[j].MPLS...)
			if v := in.Hops[i].Nodes[j].ForwardingLossRatio; v != nil {
				fwd := *v
				out.Hops[i].Nodes[j].ForwardingLossRatio = &fwd
			}
			if v := in.Hops[i].Nodes[j].QuotedTOS; v != nil {
				tos := *v
				out.Hops[i].Nodes[j].QuotedTOS = &tos
			}
		}
	}
	out.Links = append([]path.Link(nil), in.Links...)
	out.InferredMPLS = append([]path.MPLSInference(nil), in.InferredMPLS...)
	return out
}

func historyLimit(limit int) int {
	if limit <= 0 || limit > 100 {
		return 50
	}
	return limit
}
