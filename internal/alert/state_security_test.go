// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStateKeySeparatesUntrustedLabelSets(t *testing.T) {
	left := map[string]string{"a": "b;c=d"}
	right := map[string]string{"a": "b", "c": "d"}
	if got, other := stateKey("rule", left), stateKey("rule", right); got == other {
		t.Fatalf("distinct label sets share alert identity %q", got)
	}
	for _, labels := range []map[string]string{
		left,
		right,
		{"a=b": "c;d", "|": "="},
		{"raw": string([]byte{0xff})},
		{"raw": "\ufffd"},
	} {
		key := stateKey("rule", labels)
		if strings.ContainsAny(key, "/?#%") {
			t.Fatalf("alert identity cannot be used as one API path segment: %q", key)
		}
		if got := labelsFromStateKey(key, "rule|"); !reflect.DeepEqual(got, labels) {
			t.Fatalf("alert identity %q decoded as %#v, want %#v", key, got, labels)
		}
	}
	if stateKey("rule", map[string]string{"raw": string([]byte{0xff})}) == stateKey("rule", map[string]string{"raw": "\ufffd"}) {
		t.Fatal("invalid UTF-8 bytes collided with replacement character")
	}
	if !strings.HasSuffix(stateKey("rule", nil), "!") {
		t.Fatal("versioned state key must be distinguishable from every legacy key")
	}
	if !IsVersionedStateKey(stateKey("rule", left)) ||
		IsVersionedStateKey("rule|a=b;c=d;") ||
		IsVersionedStateKey("rule|v2:2:a!") {
		t.Fatal("persisted alert key version classification accepted a legacy or malformed key")
	}
}

func TestCollidingLegacyLabelsDoNotShareSilenceOrRestoredState(t *testing.T) {
	left := map[string]string{"a": "b;c=d"}
	right := map[string]string{"a": "b", "c": "d"}
	source := &fakeSource{samples: []Sample{{Labels: left, Value: 1}, {Labels: right, Value: 1}}}
	rule := thresholdRule()
	engine := NewEngine(source, nil, discard())
	if _, err := engine.Evaluate(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	if got := engine.Active(); len(got) != 2 {
		t.Fatalf("two separate firing series became %d alerts", len(got))
	}
	leftKey, rightKey := stateKey(rule.ID, left), stateKey(rule.ID, right)
	if _, err := engine.Silence(leftKey, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Acknowledge(leftKey, "oncall@example.test"); err != nil {
		t.Fatal(err)
	}
	for _, active := range engine.Active() {
		if active.Fingerprint == rightKey && (active.SilencedUntil != nil || active.AckedBy != "") {
			t.Fatal("a silence or acknowledgement crossed into the other label set")
		}
	}
	restarted := NewEngine(source, nil, discard())
	restarted.RestoreOps(map[string]RestoredOp{leftKey: {
		SilencedUntil: time.Now().Add(time.Hour), AckedBy: "oncall@example.test",
	}})
	if _, err := restarted.Evaluate(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	for _, active := range restarted.Active() {
		if active.Fingerprint == rightKey && (active.SilencedUntil != nil || active.AckedBy != "") {
			t.Fatal("a restored operator action crossed into the other label set")
		}
	}
	legacy := NewEngine(source, nil, discard())
	legacy.RestoreOps(map[string]RestoredOp{rule.ID + "|a=b;c=d;": {
		SilencedUntil: time.Now().Add(time.Hour), AckedBy: "oncall@example.test",
	}})
	if _, err := legacy.Evaluate(t.Context(), rule); err != nil {
		t.Fatal(err)
	}
	for _, active := range legacy.Active() {
		if active.SilencedUntil != nil || active.AckedBy != "" {
			t.Fatal("an ambiguous legacy action attached to a versioned series")
		}
	}
}
