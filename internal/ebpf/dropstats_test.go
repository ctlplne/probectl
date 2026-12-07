// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import "testing"

func TestDropStatsTotalAddAndDelta(t *testing.T) {
	a := DropStats{DecodeFailures: 1, L4RingBufferFull: 2, L7RingBufferFull: 3, L7ActiveReadFailures: 4, L7ScopeSyncFailures: 6, Other: 5}
	if got := a.Total(); got != 21 {
		t.Fatalf("total = %d, want 21", got)
	}

	b := DropStats{DecodeFailures: 10, L4RingBufferFull: 20, L7ScopeSyncFailures: 30}
	if got := a.Add(b); got.DecodeFailures != 11 || got.L4RingBufferFull != 22 || got.L7ScopeSyncFailures != 36 || got.Total() != 81 {
		t.Fatalf("add = %+v, want field-wise sum", got)
	}

	cur := DropStats{DecodeFailures: 5, L4RingBufferFull: 1, L7ActiveReadFailures: 8, L7ScopeSyncFailures: 9}
	prev := DropStats{DecodeFailures: 2, L4RingBufferFull: 7, L7ActiveReadFailures: 3, L7ScopeSyncFailures: 4}
	if got := cur.Delta(prev); got.DecodeFailures != 3 || got.L4RingBufferFull != 0 || got.L7ActiveReadFailures != 5 || got.L7ScopeSyncFailures != 5 {
		t.Fatalf("delta = %+v, want positive field-wise movement", got)
	}
}

func TestPendingQueueDropStatsComposeWithSourceCounters(t *testing.T) {
	source := DropStats{L4RingBufferFull: 2}
	queues := DropStats{FlowQueueFull: 3, L7QueueFull: 4}
	current := source.Add(queues)
	if current.Total() != 9 || current.FlowQueueFull != 3 || current.L7QueueFull != 4 {
		t.Fatalf("queue losses vanished from total or typed buckets: %+v", current)
	}
	if delta := current.Delta(source); delta.Total() != 7 || delta.FlowQueueFull != 3 || delta.L7QueueFull != 4 {
		t.Fatalf("queue loss deltas are incorrect: %+v", delta)
	}
}
