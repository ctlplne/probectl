// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

func TestLoadRulesDefaults(t *testing.T) {
	rules, err := LoadRules("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 6 {
		t.Fatalf("built-in ruleset has %d rules, want 6", len(rules))
	}
	kinds := map[RuleKind]bool{}
	for _, r := range rules {
		kinds[r.Kind] = true
		if !r.On() {
			t.Errorf("default rule %s is disabled", r.ID)
		}
		if r.Suppress <= 0 {
			t.Errorf("default rule %s has no suppression window", r.ID)
		}
		if r.Version < 1 || r.Severity == "" || r.BaseConfidence <= 0 {
			t.Errorf("default rule %s incomplete: %+v", r.ID, r)
		}
	}
	for _, k := range []RuleKind{KindDNSDGA, KindDNSExfil, KindBeaconing, KindEgressVolume, KindEgressIntel, KindLateral} {
		if !kinds[k] {
			t.Errorf("missing default rule for kind %s", k)
		}
	}
}

func TestLoadRulesOverrideTunesThreshold(t *testing.T) {
	dir := t.TempDir()
	// The operator drops the beaconing min_samples to 4 and bumps suppression.
	err := writeFile(dir+"/tune.yml", `rules:
  - id: ndr-beaconing-default
    version: 2
    kind: beaconing
    name: Periodic beaconing (tuned)
    severity: warning
    base_confidence: 45
    suppress: 4h
    thresholds: { min_samples: 4, max_jitter: 0.2, min_interval_s: 5, max_interval_s: 3600 }
  - id: ndr-custom-lateral
    version: 1
    kind: lateral
    name: Custom lateral watch
    severity: info
    base_confidence: 30
    suppress: 10m
    thresholds: { fanout: 3, window_s: 60 }
`)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 7 { // 6 defaults, 1 replaced + 1 new
		t.Fatalf("rules = %d, want 7", len(rules))
	}
	var beacon *DetectionRule
	for i := range rules {
		if rules[i].ID == "ndr-beaconing-default" {
			beacon = &rules[i]
		}
	}
	if beacon == nil || beacon.Version != 2 || beacon.Threshold("min_samples", 0) != 4 ||
		beacon.Suppress != 4*time.Hour {
		t.Fatalf("override not applied: %+v", beacon)
	}
}

// Changing one number used to reset the rest: suppression went to zero, so the
// rule raised a signal per observation, and a missing port list meant every
// port.
func TestOverrideKeepsWhatItLeavesOut(t *testing.T) {
	builtin, err := LoadRules("")
	if err != nil {
		t.Fatal(err)
	}
	load := func(content string) map[string]DetectionRule {
		t.Helper()
		dir := t.TempDir()
		if err := writeFile(dir+"/tune.yaml", content); err != nil {
			t.Fatal(err)
		}
		rules, err := LoadRules(dir)
		if err != nil {
			t.Fatal(err)
		}
		byID := map[string]DetectionRule{}
		for _, r := range rules {
			byID[r.ID] = r
		}
		return byID
	}
	got := load("rules:\n  - {id: ndr-lateral-default, version: 2, thresholds: {fanout: 25}}\n")
	for _, want := range builtin {
		if want.ID == "ndr-lateral-default" {
			want.Version = 2
			want.Thresholds = map[string]float64{"fanout": 25, "window_s": 300}
		}
		if !reflect.DeepEqual(got[want.ID], want) {
			t.Fatalf("%s = %+v, want %+v", want.ID, got[want.ID], want)
		}
	}

	got = load(`rules:
  - {id: ndr-lateral-default, version: 2, suppress: 0s, lists: {ports: []}}
  - {id: mine, version: 1, kind: lateral, severity: info, base_confidence: 10}
`)
	loud, mine := got["ndr-lateral-default"], got["mine"]
	if loud.Suppress != 0 || len(loud.Lists["ports"]) != 0 || loud.Thresholds["fanout"] != 10 {
		t.Fatalf("explicit zero suppression and every port = %+v", loud)
	}
	if mine.Suppress != time.Hour || mine.Name != "mine" {
		t.Fatalf("a short new rule = %+v, want an hour of suppression and its id as the title", mine)
	}
}

func TestLoadRulesFailsClosed(t *testing.T) {
	cases := map[string]string{
		"unknown kind": `rules: [{id: x, version: 1, kind: nonsense, name: n, severity: info, base_confidence: 10, suppress: 1m}]`,
		"bad severity": `rules: [{id: x, version: 1, kind: lateral, name: n, severity: loud, base_confidence: 10, suppress: 1m}]`,
		"zero version": `rules: [{id: x, version: 0, kind: lateral, name: n, severity: info, base_confidence: 10, suppress: 1m}]`,
		"dup id":       `rules: [{id: ndr-lateral-default, version: 1, kind: lateral, name: n, severity: info, base_confidence: 10, suppress: 1m}, {id: ndr-lateral-default, version: 1, kind: lateral, name: n, severity: info, base_confidence: 10, suppress: 1m}]`,
		"not yaml":     `{{{{`,
	}
	for name, content := range cases {
		dir := t.TempDir()
		if err := writeFile(dir+"/r.yaml", content); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(dir); err == nil {
			t.Errorf("%s: malformed ruleset loaded without error", name)
		}
	}
	// A missing override dir is also an explicit error (fail closed, not
	// silently running on defaults the operator thinks they replaced).
	if _, err := LoadRules("/does/not/exist"); err == nil || !strings.Contains(err.Error(), "rules dir") {
		t.Errorf("missing rules dir: %v", err)
	}
}

func TestLoadRulesBoundsOverlayFile(t *testing.T) {
	const limit = 1 << 20
	valid := []byte(`rules:
  - id: ndr-size-bound-test
    version: 1
    kind: lateral
    name: Size bound test
    severity: info
    base_confidence: 10
    suppress: 1m
    thresholds: { fanout: 3, window_s: 60 }
`)
	pad := func(size int) []byte {
		t.Helper()
		if size < len(valid)+2 {
			t.Fatalf("fixture size %d is too small", size)
		}
		return append(append(append([]byte{}, valid...), '\n', '#'), bytes.Repeat([]byte{'x'}, size-len(valid)-2)...)
	}

	t.Run("maximum", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/maximum.yaml", pad(limit), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(dir); err != nil {
			t.Fatalf("maximum-sized rule file rejected: %v", err)
		}
	})

	t.Run("one past maximum", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/oversized.yaml", pad(limit+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(dir); err == nil || !strings.Contains(err.Error(), "exceeds 1048576-byte limit") {
			t.Fatalf("one-past-maximum rule file error = %v", err)
		}
	})
}
