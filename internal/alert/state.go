// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"encoding/base64"
	"sort"
	"strconv"
	"strings"
	"time"
)

// seriesState tracks one rule's evaluation state for one time-series (identified
// by its label set), so debounce (ForN), firing, and dedupe/renotify are
// per-series rather than per-rule.
type seriesState struct {
	breachCount        int
	measuredAt         time.Time // when the last breaching value was measured
	firing             bool
	lastNotified       time.Time
	reminder           bool // the notification that is due is not the first of this episode
	passedOn           bool // the incidents and the webhooks heard of this episode
	dependency         *DependencyDecision
	dependencyRestored bool
	base               *baseline // baseline rules only

	// Rendered state for the active-alert surface (S-FE1), written on each
	// evaluation so the API reflects engine truth.
	ruleID     string
	ruleName   string
	severity   Severity
	metric     string
	labels     map[string]string
	lastValue  float64
	lastReason string
	since      time.Time // first firing of the current episode
	lastSeen   time.Time // last evaluation of this series
	askedGone  time.Time // when somebody last looked whether its subject still exists

	// lastEvaluationState deduplicates the durable receipt stream to state
	// transitions. Baseline warmup is the one exception: each bounded warmup
	// step records its progress.
	lastEvaluationState EvaluationState
	lastTagSelectionKey string
	seasonalSubject     string
	seasonalObservedAt  time.Time
	seasonalPublished   bool
	seasonalIncidentID  string

	// Operator actions (S-FE1): cleared automatically on resolve.
	silencedUntil time.Time
	ackedBy       string
	ackedAt       time.Time
}

// fingerprint is a stable, injective key for a label set. Byte lengths preserve
// separators and even invalid UTF-8 without the lossy replacement that JSON
// encoding would perform. The trailing ! cannot occur at the end of a legacy
// k=v; key, so readers can distinguish the two formats during an upgrade.
func fingerprint(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(strconv.Itoa(len(k)))
		b.WriteByte(':')
		b.WriteString(k)
		v := labels[k]
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
	}
	// URL-safe ASCII keeps the identity usable as an API path segment and a
	// PostgreSQL text key even when source label bytes are not valid UTF-8.
	return "v2:" + base64.RawURLEncoding.EncodeToString([]byte(b.String())) + "!"
}

func stateKey(ruleID string, labels map[string]string) string {
	return ruleID + "|" + fingerprint(labels)
}

// IsVersionedStateKey reports whether a persisted action/notification handle
// uses the injective format. Legacy handles remain in storage for operator
// review, but cannot be safely mapped to one of multiple colliding label sets.
func IsVersionedStateKey(key string) bool {
	ruleID, encoded, ok := strings.Cut(key, "|")
	return ok && strings.HasPrefix(encoded, "v2:") && strings.HasSuffix(encoded, "!") &&
		labelsFromStateKey(key, ruleID+"|") != nil
}
