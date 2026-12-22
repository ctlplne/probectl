// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package lifecycle

import "hash/fnv"

// Cohort is a rollout ring an agent belongs to. Agents are promoted to a new
// version cohort-by-cohort: a small canary first, then early, then the main fleet.
type Cohort string

const (
	CohortCanary Cohort = "canary"
	CohortEarly  Cohort = "early"
	CohortMain   Cohort = "main"
)

// Split assigns agents to cohorts by percentage of the fleet. CanaryPercent +
// EarlyPercent of agents land in canary + early (deterministically, by a stable
// hash of the agent id); the remainder is the main cohort.
type Split struct {
	CanaryPercent int
	EarlyPercent  int
}

// DefaultSplit is a conservative 5% canary / 20% early rollout.
func DefaultSplit() Split { return Split{CanaryPercent: 5, EarlyPercent: 20} }

// normalized clamps the percentages to a sane 0..100 with canary+early <= 100.
func (s Split) normalized() Split {
	c := clamp(s.CanaryPercent, 0, 100)
	e := clamp(s.EarlyPercent, 0, 100-c)
	return Split{CanaryPercent: c, EarlyPercent: e}
}

func clamp(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// CohortOf returns the cohort an agent belongs to. Assignment is deterministic and
// stable: the same agent id always maps to the same cohort (so an agent never
// flaps between rings across rollout steps), via a stable hash into 0..99 buckets.
func CohortOf(agentID string, split Split) Cohort {
	s := split.normalized()
	bucket := int(stableBucket(agentID))
	switch {
	case bucket < s.CanaryPercent:
		return CohortCanary
	case bucket < s.CanaryPercent+s.EarlyPercent:
		return CohortEarly
	default:
		return CohortMain
	}
}

// stableBucket hashes an agent id into 0..99.
func stableBucket(agentID string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(agentID))
	return h.Sum32() % 100
}
