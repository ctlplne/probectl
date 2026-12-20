// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testspec

import "testing"

func TestPathDSCPReadsNumbersAndNames(t *testing.T) {
	for raw, want := range map[string]uint8{
		"":     0,
		"EF":   46,
		"ef":   46,
		"AF41": 34,
		"cs0":  0,
		"VA":   44,
		"63":   63,
		"0":    0,
	} {
		got, err := PathDSCP(map[string]string{PathDSCPParam: raw})
		if err != nil || got != want {
			t.Errorf("PathDSCP(%q) = %d, %v; want %d", raw, got, err, want)
		}
	}
	// Spaces around a value are trimmed, as in every other test parameter.
	if got, err := PathDSCP(map[string]string{PathDSCPParam: "\t46 "}); err != nil || got != 46 {
		t.Errorf("padded 46 = %d, %v", got, err)
	}
	for _, raw := range []string{"64", "-1", "x", "4.5", "AF44", "0x2e"} {
		if _, err := PathDSCP(map[string]string{PathDSCPParam: raw}); err == nil {
			t.Errorf("PathDSCP(%q) accepted", raw)
		}
	}
}

func TestValidateRefusesAnUnreadablePathDSCP(t *testing.T) {
	spec := Normalize(Spec{Name: "dns", Type: "dns", Target: "1.1.1.1", Params: map[string]string{PathDSCPParam: "fast"}})
	if err := Validate(spec); err == nil {
		t.Fatal("path_dscp=fast accepted")
	}
	spec.Params[PathDSCPParam] = "EF"
	if err := Validate(spec); err != nil {
		t.Fatal(err)
	}
}
