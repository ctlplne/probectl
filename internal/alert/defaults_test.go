// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDefaultRulesAreValidUniqueAndChannelFree(t *testing.T) {
	rules := DefaultRules()
	if len(rules) != 7 {
		t.Fatalf("default pack has %d rules, want 7", len(rules))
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

// A line that loses a packet now and then is well, and so is a call that people understand.
func TestConnectionRulesFireOnTrouble(t *testing.T) {
	for metric, values := range map[string][2]float64{RecentLossMetric: {0.02, 0.11}, RecentMOSMetric: {4.1, 2.9}, AddedDelayMetric: {12, 82}} {
		i := slices.IndexFunc(DefaultRules(), func(r Rule) bool { return r.Metric == metric })
		if i < 0 {
			t.Fatalf("no default rule watches %s", metric)
		}
		if r := DefaultRules()[i]; breaches(r.Comparison, values[0], r.Threshold) || !breaches(r.Comparison, values[1], r.Threshold) {
			t.Errorf("%s: must be quiet at %g and fire at %g", r.Name, values[0], values[1])
		}
	}
}

func TestDefaultRuleMigrationMatchesThePack(t *testing.T) {
	sql := ""
	for _, name := range []string{"0286_default_alert_rules.sql", "0325_connection_alert_rules.sql"} {
		raw, err := os.ReadFile("../../migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		sql += string(raw)
	}
	connection := []string{"Packets lost", "Poor calls", "Slower than usual"} // these bring their own for_n
	for _, r := range DefaultRules() {
		row := fmt.Sprintf("'%s',", r.Name)
		i := strings.Index(sql, row)
		if i < 0 {
			t.Fatalf("no migration has the %q row", r.Name)
		}
		line := sql[i : i+strings.Index(sql[i:], "\n")]
		want := []string{"'" + r.Metric + "'", "'" + string(r.Comparison) + "'", "'" + string(r.Severity) + "'", fmt.Sprintf("%g::double precision", r.Threshold)}
		if slices.Contains(connection, r.Name) {
			want = append(want, fmt.Sprintf("double precision, %d, ", r.ForN))
		} else if r.ForN != 2 {
			t.Fatalf("migration 0286 hard-codes for_n 2; %q differs", r.Name)
		}
		for _, part := range want {
			if !strings.Contains(line, part) {
				t.Fatalf("the migration row for %q has no %s: %s", r.Name, part, line)
			}
		}
		if r.Type != Threshold {
			t.Fatalf("the migrations hard-code the threshold type; %q differs", r.Name)
		}
	}
}

// A laptop reports the verdict on its own Wi-Fi and router under the address of a site that it checks.
// "Test failing" took it for that site, and rang for as long as the router was slow (DPR-1334).
func TestALaptopsSurroundingsAreNoFailingTest(t *testing.T) {
	samples := func() []Sample {
		var out []Sample
		for _, kind := range []string{"http", "endpoint.session", "endpoint.attribution", "endpoint.wifi", "endpoint.gateway", "endpoint.lastmile"} {
			out = append(out, Sample{Labels: map[string]string{"canary_type": kind}})
		}
		return out
	}
	kinds := func(rule Rule) (out []string) {
		for _, s := range checksOnly(rule, samples()) {
			out = append(out, s.Labels["canary_type"])
		}
		return out
	}
	if got := kinds(DefaultRules()[0]); !slices.Equal(got, []string{"http", "endpoint.session"}) {
		t.Errorf("Test failing watches %v, want tests and the sites that laptops check", got)
	}
	// Somebody who asks for a laptop's router gets it.
	if got := kinds(Rule{Metric: ProbeSuccessMetric, Match: map[string]string{"canary_type": "endpoint.gateway"}}); len(got) != 6 {
		t.Errorf("a rule about the router is given %v", got)
	}
	if got := kinds(Rule{Metric: "probectl_probe_rtt_ms"}); len(got) != 6 {
		t.Errorf("a rule about another measurement is given %v", got)
	}
}
