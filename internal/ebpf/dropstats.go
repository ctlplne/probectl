// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

// DropStats is the typed loss ledger for the eBPF agent. Think of Dropped as
// the big red "some observations were lost" number, and these fields as the
// labels that explain which bucket overflowed.
type DropStats struct {
	DecodeFailures       uint64
	L4RingBufferFull     uint64
	L7RingBufferFull     uint64
	L7ActiveReadFailures uint64
	L7ScopeSyncFailures  uint64
	FlowQueueFull        uint64
	L7QueueFull          uint64
	Other                uint64
}

// Total returns the aggregate dropped-record count represented by s.
func (s DropStats) Total() uint64 {
	return s.DecodeFailures + s.L4RingBufferFull + s.L7RingBufferFull + s.L7ActiveReadFailures + s.L7ScopeSyncFailures + s.FlowQueueFull + s.L7QueueFull + s.Other
}

// Add returns the field-wise sum of two cumulative snapshots.
func (s DropStats) Add(o DropStats) DropStats {
	return DropStats{
		DecodeFailures:       s.DecodeFailures + o.DecodeFailures,
		L4RingBufferFull:     s.L4RingBufferFull + o.L4RingBufferFull,
		L7RingBufferFull:     s.L7RingBufferFull + o.L7RingBufferFull,
		L7ActiveReadFailures: s.L7ActiveReadFailures + o.L7ActiveReadFailures,
		L7ScopeSyncFailures:  s.L7ScopeSyncFailures + o.L7ScopeSyncFailures,
		FlowQueueFull:        s.FlowQueueFull + o.FlowQueueFull,
		L7QueueFull:          s.L7QueueFull + o.L7QueueFull,
		Other:                s.Other + o.Other,
	}
}

// Delta returns the positive field-wise movement from prev to s. If a source is
// restarted and a counter moves backward, that field contributes zero for this
// sync and the caller's next baseline becomes the new lower value.
func (s DropStats) Delta(prev DropStats) DropStats {
	return DropStats{
		DecodeFailures:       positiveDelta(s.DecodeFailures, prev.DecodeFailures),
		L4RingBufferFull:     positiveDelta(s.L4RingBufferFull, prev.L4RingBufferFull),
		L7RingBufferFull:     positiveDelta(s.L7RingBufferFull, prev.L7RingBufferFull),
		L7ActiveReadFailures: positiveDelta(s.L7ActiveReadFailures, prev.L7ActiveReadFailures),
		L7ScopeSyncFailures:  positiveDelta(s.L7ScopeSyncFailures, prev.L7ScopeSyncFailures),
		FlowQueueFull:        positiveDelta(s.FlowQueueFull, prev.FlowQueueFull),
		L7QueueFull:          positiveDelta(s.L7QueueFull, prev.L7QueueFull),
		Other:                positiveDelta(s.Other, prev.Other),
	}
}

func positiveDelta(cur, prev uint64) uint64 {
	if cur <= prev {
		return 0
	}
	return cur - prev
}

type dropStatsReporter interface {
	DropStats() DropStats
}

type dropCounter interface {
	Drops() uint64
}

func dropStatsFrom(src dropCounter) DropStats {
	if src == nil {
		return DropStats{}
	}
	if r, ok := src.(dropStatsReporter); ok {
		return r.DropStats()
	}
	return DropStats{Other: src.Drops()}
}
