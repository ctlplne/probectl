// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import "testing"

// G7 (blind test): "slower than usual" must fire on a real rise only, not on
// a test getting faster, and not on a millisecond wobble of a steady series.
func TestOneSidedBaselineFiresOnlyOnAClearMoveInItsDirection(t *testing.T) {
	warm := func(values ...float64) *baseline {
		b := newBaseline(len(values))
		for _, v := range values {
			b.evaluateDirection(v, 3, GT)
		}
		return b
	}
	steady := []float64{0.100, 0.101, 0.099, 0.100, 0.102, 0.098, 0.100, 0.101}
	for _, tc := range []struct {
		name      string
		direction Comparison
		value     float64
		want      bool
	}{
		{"much slower fires above", GT, 0.300, true},
		{"faster never fires above", GT, 0.010, false},
		{"wobble past sigma but under 20% stays quiet", GT, 0.110, false},
		{"much faster fires below", LT, 0.010, true},
		{"slower never fires below", LT, 0.300, false},
		{"either side still fires on a drop", "", 0.010, true},
	} {
		b := warm(steady...)
		if got := b.evaluateDirection(tc.value, 3, tc.direction).anomalous; got != tc.want {
			t.Errorf("%s: anomalous = %v, want %v", tc.name, got, tc.want)
		}
	}
	// A perfectly flat series: a one-sided rule still needs the 20% move.
	flat := warm(0.05, 0.05, 0.05, 0.05)
	if flat.evaluateDirection(0.051, 3, GT).anomalous {
		t.Error("a 2% rise on a flat series must not fire a one-sided baseline")
	}
	flat = warm(0.05, 0.05, 0.05, 0.05)
	if !flat.evaluateDirection(0.08, 3, GT).anomalous {
		t.Error("a 60% rise on a flat series must fire")
	}
}

func TestBaselineComparisonValidation(t *testing.T) {
	base := Rule{Name: "x", Metric: "probectl_probe_duration_seconds", Type: Baseline, Window: 20, Sensitivity: 3}
	for c, ok := range map[Comparison]bool{"": true, GT: true, LT: true, GTE: false, "eq": false} {
		r := base
		r.Comparison = c
		if err := r.Validate(); (err == nil) != ok {
			t.Errorf("baseline comparison %q: Validate() = %v, want ok=%v", c, err, ok)
		}
	}
}
