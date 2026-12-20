// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FX-48 (F43): an operator's framework mappings load strictly; anything the
// operator did not mean is refused rather than signed into a bundle.
func TestFrameworkMappingsLoadStrictly(t *testing.T) {
	if got, err := LoadFrameworkMappings(""); err != nil || got != nil {
		t.Fatalf("no file must keep the defaults: %v %v", got, err)
	}
	good := `[{"id":"nis2.art21","framework":"NIS2","area":"Risk-management measures","ref":"Art. 21(2)(d), per counsel 2026-11","sections":["isolation-posture","segmentation-evidence"]}]`
	path := filepath.Join(t.TempDir(), "frameworks.json")
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFrameworkMappings(path)
	if err != nil || len(got) != 1 || got[0].Ref != "Art. 21(2)(d), per counsel 2026-11" || len(got[0].Sections) != 2 {
		t.Fatalf("mappings = %+v %v", got, err)
	}
	for name, bad := range map[string]string{
		"not an array":     `{"id":"x"}`,
		"empty":            `[]`,
		"an unknown field": `[{"id":"x","framework":"F","area":"A","sections":["isolation-posture"],"weight":3}]`,
		"no id":            `[{"framework":"F","area":"A","sections":["isolation-posture"]}]`,
		"a duplicate id":   `[{"id":"x","framework":"F","area":"A","sections":["isolation-posture"]},{"id":"x","framework":"F","area":"A","sections":["isolation-posture"]}]`,
		"no sections":      `[{"id":"x","framework":"F","area":"A","sections":[]}]`,
		"unknown section":  `[{"id":"x","framework":"F","area":"A","sections":["vibes"]}]`,
		"a long ref":       `[{"id":"x","framework":"F","area":"A","ref":"` + strings.Repeat("r", 501) + `","sections":["isolation-posture"]}]`,
	} {
		if _, err := ParseFrameworkMappings([]byte(bad)); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	big := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(big, []byte(strings.Repeat(" ", maxFrameworksFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrameworkMappings(big); err == nil {
		t.Fatal("an oversized file was accepted")
	}
}
