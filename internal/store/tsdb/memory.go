// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tsdb

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bounded defaults for the in-memory writer (U-018): the lightweight mode
// previously grew without bound. Samples older than the retention window are
// swept, and a max-bytes wall evicts OLDEST-FIRST when crossed — RSS
// plateaus instead of climbing forever.
const (
	DefaultMemoryRetention = time.Hour
	DefaultMemoryMaxBytes  = 256 << 20 // 256 MiB of accounted sample payload
)

// Memory is an in-process Writer that retains series for query (lightweight mode
// and tests), bounded by a retention window and a max-bytes wall (U-018).
// Retention ages out by ARRIVAL time (the writer is a recency buffer), so
// backfilled or clock-skewed sample timestamps are never swept early.
type Memory struct {
	mu      sync.Mutex
	entries []memEntry // arrival order: the eviction axis
	// byMetric indexes entry positions per metric name (Sprint 16,
	// SCALE-014): Query scans ONLY the named metric's samples instead of
	// every retained sample. Positions are offsets into the LOGICAL arrival
	// sequence; `base` is how many have been evicted from the front, so a
	// position p maps to entries[p-base]. Eviction (front-only) just
	// advances base and trims index heads — no rewrites.
	byMetric  map[string][]int64
	bySample  map[string]int64
	base      int64
	retention time.Duration
	maxBytes  int64
	bytes     int64 // accounted size of retained samples

	evictedAge   uint64
	evictedBytes uint64
	now          func() time.Time
}

type memEntry struct {
	s         Series
	arrivalMs int64
}

// NewMemory returns an in-memory writer with the bounded defaults.
func NewMemory() *Memory { return NewMemoryWithLimits(0, 0) }

// NewMemoryWithLimits returns an in-memory writer with an explicit retention
// window and byte wall (non-positive values use the defaults).
func NewMemoryWithLimits(retention time.Duration, maxBytes int64) *Memory {
	if retention <= 0 {
		retention = DefaultMemoryRetention
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMemoryMaxBytes
	}
	return &Memory{retention: retention, maxBytes: maxBytes, byMetric: map[string][]int64{}, bySample: map[string]int64{}, now: time.Now}
}

// sampleSize is the accounted footprint of one sample (struct + strings).
func sampleSize(s Series) int64 {
	n := int64(64 + len(s.Metric))
	for k, v := range s.Labels {
		n += int64(len(k) + len(v) + 32)
	}
	return n
}

func sampleKey(s Series) string {
	if s.TimeMillis == 0 {
		return ""
	}
	return strconv.FormatInt(s.TimeMillis, 10) + "|" + SeriesIdentity(s.Metric, s.Labels)
}

// Retention is how long a sample stays, unless the byte wall takes it sooner.
func (m *Memory) Retention() time.Duration { return m.retention }

// Write retains tenant-owned series, then enforces retention + the byte wall.
func (m *Memory) Write(ctx context.Context, series []Series) error {
	if err := ValidateTenantSeries(series); err != nil {
		return err
	}
	return m.write(ctx, series)
}

// WriteGlobal retains explicit non-tenant control-plane metrics.
func (m *Memory) WriteGlobal(ctx context.Context, series []Series) error {
	if err := ValidateGlobalSeries(series); err != nil {
		return err
	}
	return m.write(ctx, series)
}

func (m *Memory) write(_ context.Context, series []Series) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enforceLocked()
	nowMs := m.now().UnixMilli()
	for _, s := range series {
		key := sampleKey(s)
		if key != "" {
			if pos, ok := m.bySample[key]; ok && pos >= m.base && pos < m.base+int64(len(m.entries)) {
				i := pos - m.base
				old := m.entries[i].s
				m.bytes += sampleSize(s) - sampleSize(old)
				m.entries[i].s = s
				continue
			}
		}
		m.bytes += sampleSize(s)
		m.byMetric[s.Metric] = append(m.byMetric[s.Metric], m.base+int64(len(m.entries)))
		if key != "" {
			m.bySample[key] = m.base + int64(len(m.entries))
		}
		m.entries = append(m.entries, memEntry{s: s, arrivalMs: nowMs})
	}
	m.enforceLocked()
	return nil
}

// enforceLocked sweeps samples that ARRIVED before the retention cutoff and
// then evicts oldest-first past the byte wall.
func (m *Memory) enforceLocked() {
	cutoff := m.now().Add(-m.retention).UnixMilli()
	drop := 0
	for drop < len(m.entries) && m.entries[drop].arrivalMs < cutoff {
		m.bytes -= sampleSize(m.entries[drop].s)
		m.evictedAge++
		drop++
	}
	for drop < len(m.entries) && m.bytes > m.maxBytes {
		m.bytes -= sampleSize(m.entries[drop].s)
		m.evictedBytes++
		drop++
	}
	if drop > 0 {
		for i := 0; i < drop; i++ {
			if key := sampleKey(m.entries[i].s); key != "" {
				delete(m.bySample, key)
			}
		}
		// Trim the per-metric index heads to the new logical floor.
		newBase := m.base + int64(drop)
		for metric, idx := range m.byMetric {
			cut := 0
			for cut < len(idx) && idx[cut] < newBase {
				cut++
			}
			if cut == len(idx) {
				delete(m.byMetric, metric)
				continue
			}
			if cut > 0 {
				m.byMetric[metric] = append(idx[:0], idx[cut:]...)
			}
		}
		m.base = newBase
		m.entries = append(m.entries[:0], m.entries[drop:]...) // keep one backing array
	}
}

// MemoryUsage reports the writer's current footprint + eviction counters
// (probectl observes probectl).
type MemoryUsage struct {
	Samples      int
	Bytes        int64
	EvictedAge   uint64 // swept by the retention window
	EvictedBytes uint64 // evicted by the byte wall (oldest-first)
}

// usage snapshots the current accounting.
func (m *Memory) usage() MemoryUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return MemoryUsage{Samples: len(m.entries), Bytes: m.bytes, EvictedAge: m.evictedAge, EvictedBytes: m.evictedBytes}
}

// Close is a no-op.
func (m *Memory) Close() error { return nil }

// Query returns the retained series with the given metric name whose labels match
// all of match (a simple lightweight/test query).
// Query returns the retained series for metric whose labels match all of
// match. SUB-LINEAR in total samples (SCALE-014): the per-metric index means
// the scan touches only the named metric's samples, not every entry.
func (m *Memory) Query(metric string, match map[string]string) []Series {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Series
	for _, pos := range m.byMetric[metric] {
		s := m.entries[pos-m.base].s
		if matchSampleLabels(s.Labels, match) {
			out = append(out, s)
		}
	}
	return out
}

// ReadTenantMetricSamples returns a complete bounded copy of original samples
// from (after, through]. The tenant pin is enforced before matching the other
// labels. A caller cannot broaden it with a selector label.
func (m *Memory) ReadTenantMetricSamples(ctx context.Context, tenant, metric string, match map[string]string, after, through, maxBytes int64) ([]Series, error) {
	if tenant == "" || (match[TenantLabel] != "" && match[TenantLabel] != tenant) {
		return nil, ErrTenantRequired
	}
	if metric == "" || through <= after || maxBytes <= 0 {
		return nil, errors.New("tsdb: invalid raw sample admission")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Series
	for _, pos := range m.byMetric[metric] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := m.entries[pos-m.base].s
		if s.Labels[TenantLabel] != tenant || s.TimeMillis <= after || s.TimeMillis > through || !matchSampleLabels(s.Labels, match) {
			continue
		}
		size := sampleSize(s)
		if size > maxBytes {
			return nil, errors.New("tsdb: raw sample response exceeds admission")
		}
		maxBytes -= size
		s.Labels = maps.Clone(s.Labels)
		out = append(out, s)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func matchSampleLabels(labels, match map[string]string) bool {
	for key, value := range match {
		if labels[key] != value {
			return false
		}
	}
	return true
}

// Len returns the total number of retained series.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// Snapshot returns a copy of every retained sample. It backs the selector-query
// surfaces (Grafana datasource + federation, S40) in lightweight mode.
func (m *Memory) Snapshot() []Series {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Series, len(m.entries))
	for i, e := range m.entries {
		out[i] = e.s
	}
	return out
}

// ExportSubject writes one tenant's subject-matching metric samples as JSONL.
// Matching is bounded by the memory TSDB's retention/window caps and checks
// metric names plus label values; sample values alone are not identifiers.
func (m *Memory) ExportSubject(_ context.Context, tenantID, subject string, w io.Writer) (int64, error) {
	subject = strings.ToLower(strings.TrimSpace(subject))
	if tenantID == "" || subject == "" {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	enc := json.NewEncoder(w)
	var rows int64
	for _, e := range m.entries {
		if !seriesMatchesSubject(e.s, tenantID, subject) {
			continue
		}
		if err := enc.Encode(e.s); err != nil {
			return rows, err
		}
		rows++
	}
	return rows, nil
}

// DeleteTenant removes every retained series labeled with the tenant and
// returns how many points were removed (S-T5 verifiable deletion). The
// prometheus-mode Writer does the same through the admin API, when it is on.
func (m *Memory) DeleteTenant(_ context.Context, tenantID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.entries[:0]
	removed := 0
	for _, e := range m.entries {
		if e.s.Labels["tenant_id"] == tenantID {
			removed++
			m.bytes -= sampleSize(e.s)
			continue
		}
		kept = append(kept, e)
	}
	m.entries = kept
	m.rebuildIndexesLocked()
	return removed, nil
}

// DeleteSubject removes one tenant's subject-matching metric samples and
// reports the matching count that remains after deletion.
func (m *Memory) DeleteSubject(_ context.Context, tenantID, subject string) (deleted, remaining int64, err error) {
	subject = strings.ToLower(strings.TrimSpace(subject))
	if tenantID == "" || subject == "" {
		return 0, 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.entries[:0]
	for _, e := range m.entries {
		if seriesMatchesSubject(e.s, tenantID, subject) {
			deleted++
			m.bytes -= sampleSize(e.s)
			continue
		}
		kept = append(kept, e)
	}
	m.entries = kept
	for _, e := range m.entries {
		if seriesMatchesSubject(e.s, tenantID, subject) {
			remaining++
		}
	}
	m.rebuildIndexesLocked()
	return deleted, remaining, nil
}

func (m *Memory) rebuildIndexesLocked() {
	// Scattered removal invalidates positions: rebuild the indexes (erasure is
	// rare and already O(n); queries stay sub-linear).
	m.base = 0
	m.byMetric = map[string][]int64{}
	m.bySample = map[string]int64{}
	for i := range m.entries {
		s := m.entries[i].s
		m.byMetric[s.Metric] = append(m.byMetric[s.Metric], int64(i))
		if key := sampleKey(s); key != "" {
			m.bySample[key] = int64(i)
		}
	}
}

func seriesMatchesSubject(s Series, tenantID, subject string) bool {
	if s.Labels[TenantLabel] != tenantID {
		return false
	}
	if strings.Contains(strings.ToLower(s.Metric), subject) {
		return true
	}
	for _, v := range s.Labels {
		if strings.Contains(strings.ToLower(v), subject) {
			return true
		}
	}
	return false
}

// TenantSnapshot reads one tenant's current metric series at the storage layer.
// It refuses an oversized lookup rather than returning an incomplete join.
func (m *Memory) TenantSnapshot(ctx context.Context, tenant, prefix string, limit int) ([]Series, error) {
	if tenant == "" {
		return nil, ErrTenantRequired
	}
	if limit < 1 {
		return nil, errors.New("tsdb: tenant snapshot requires a positive bound")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Series, 0, min(limit, 256))
	for _, entry := range m.entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.s.Labels[TenantLabel] != tenant || !strings.HasPrefix(entry.s.Metric, prefix) {
			continue
		}
		if len(out) >= limit {
			return nil, errors.New("tsdb: tenant snapshot budget exceeded")
		}
		copySeries := entry.s
		copySeries.Labels = make(map[string]string, len(entry.s.Labels))
		for k, v := range entry.s.Labels {
			copySeries.Labels[k] = v
		}
		out = append(out, copySeries)
	}
	return out, nil
}
