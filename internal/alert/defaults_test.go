// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestDefaultRulesAreValidUniqueAndChannelFree(t *testing.T) {
	rules := DefaultRules()
	if len(rules) != 4 {
		t.Fatalf("default pack has %d rules, want 4", len(rules))
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		if seen[r.Name] || seen[r.Metric] {
			t.Fatalf("%s: duplicate name or metric", r.Name)
		}
		seen[r.Name], seen[r.Metric] = true, true
		if !r.Enabled || r.ForN < 2 || len(r.Channels) != 0 || len(r.Match) != 0 {
			t.Fatalf("%s: defaults must be enabled, debounced, channel-free and match every series: %+v", r.Name, r)
		}
	}
}

func TestDefaultTestFailingRuleFiresOnlyOnFailure(t *testing.T) {
	r := DefaultRules()[0]
	if !breaches(r.Comparison, 0, r.Threshold) || breaches(r.Comparison, 1, r.Threshold) {
		t.Fatal("Test failing must breach on success=0 and not on success=1")
	}
	inc := DefaultRules()[3]
	if breaches(inc.Comparison, 0, inc.Threshold) || !breaches(inc.Comparison, 3, inc.Threshold) {
		t.Fatal("Interface errors increasing must breach only on a positive increase")
	}
}

func TestDefaultRuleMigrationMatchesThePack(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/0286_default_alert_rules.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, r := range DefaultRules() {
		row := fmt.Sprintf("'%s',", r.Name)
		i := strings.Index(sql, row)
		if i < 0 {
			t.Fatalf("migration 0286 lacks the %q row", r.Name)
		}
		line := sql[i : i+strings.Index(sql[i:], "\n")]
		for _, want := range []string{"'" + r.Metric + "'", "'" + string(r.Comparison) + "'", "'" + string(r.Severity) + "'", fmt.Sprintf("%g::double precision", r.Threshold)} {
			if !strings.Contains(line, want) {
				t.Fatalf("migration 0286 row for %q has no %s: %s", r.Name, want, line)
			}
		}
		if r.ForN != 2 || r.Type != Threshold {
			t.Fatalf("migration 0286 hard-codes for_n 2 and threshold type; %q differs", r.Name)
		}
	}
}
