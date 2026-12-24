// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package author

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/testspec"
)

func mustAuthor(t *testing.T, e *Engine, prompt string) Proposal {
	t.Helper()
	p, err := e.Author(context.Background(), prompt)
	if err != nil {
		t.Fatalf("author(%q): %v", prompt, err)
	}
	if err := testspec.Validate(p.Spec); err != nil {
		t.Fatalf("authored spec invalid: %v (%+v)", err, p.Spec)
	}
	return p
}

func TestHeuristicAuthoring(t *testing.T) {
	e := NewEngine(HeuristicAuthor{})
	cases := []struct {
		prompt, wantType, wantTargetContains string
	}{
		{"monitor https://api.example.com/health", "http", "api.example.com"},
		{"ping 8.8.8.8 every minute", "icmp", "8.8.8.8"},
		// An explicit reachability verb wins over an incidental "site" (agent site),
		// so the IP target stays an ICMP test, not an HTTP one.
		{"ping 9.9.9.9 from every site", "icmp", "9.9.9.9"},
		{"check DNS resolution for example.com", "dns", "example.com"},
		{"tcp connect to db.internal port 5432", "tcp", "db.internal:5432"},
		{"is shop.example.com up?", "http", "shop.example.com"},
		{"check Salesforce login from every branch", "http", "salesforce.com"},
		// Abbreviations are not hosts.
		{"watch a site, e.g. shop.example.com, i.e. our store", "http", "shop.example.com"},
		{"check one service, e.g. GitHub", "http", "github.com"},
	}
	for _, c := range cases {
		p := mustAuthor(t, e, c.prompt)
		if p.Spec.Type != c.wantType {
			t.Errorf("%q: type = %q, want %q (spec=%+v)", c.prompt, p.Spec.Type, c.wantType, p.Spec)
		}
		if !strings.Contains(p.Spec.Target, c.wantTargetContains) {
			t.Errorf("%q: target = %q, want contains %q", c.prompt, p.Spec.Target, c.wantTargetContains)
		}
		if p.Source != "heuristic" {
			t.Errorf("%q: source = %q, want heuristic", c.prompt, p.Source)
		}
	}
}

func TestHeuristicCannotAuthor(t *testing.T) {
	e := NewEngine(HeuristicAuthor{})
	if _, err := e.Author(context.Background(), "make sure everything is fine"); !errors.Is(err, ErrCannotAuthor) {
		t.Errorf("expected ErrCannotAuthor for a target-less prompt, got %v", err)
	}
}

// mockProposer returns a canned spec — drives the validate-before-surface path.
type mockProposer struct {
	spec testspec.Spec
	err  error
}

func (mockProposer) Name() string { return "mock" }
func (m mockProposer) Propose(context.Context, string) (testspec.Spec, string, error) {
	return m.spec, "because", m.err
}

func TestEngineSchemaValidatesProposals(t *testing.T) {
	// A valid proposal passes through, normalized.
	good := NewEngine(mockProposer{spec: testspec.Spec{Name: "SFDC", Type: "http", Target: "https://login.salesforce.com"}})
	p := mustAuthor(t, good, "check salesforce login")
	if p.Spec.IntervalSeconds != testspec.DefaultIntervalSeconds {
		t.Errorf("proposal not normalized: %+v", p.Spec)
	}

	// An INVALID proposal is rejected (never surfaced) — S26 watch-out.
	bad := NewEngine(mockProposer{spec: testspec.Spec{Name: "x", Type: "telnet", Target: "host"}})
	if _, err := bad.Author(context.Background(), "x"); !errors.Is(err, ErrCannotAuthor) {
		t.Errorf("invalid config should be rejected with ErrCannotAuthor, got %v", err)
	}
}

type fakeCompleter struct {
	out string
	err error
}

func (f fakeCompleter) Complete(context.Context, string, string) (string, error) { return f.out, f.err }

func TestModelAuthorParsesJSON(t *testing.T) {
	c := fakeCompleter{out: "```json\n{\"name\":\"SFDC login\",\"type\":\"http\",\"target\":\"https://login.salesforce.com\"}\n```"}
	e := NewEngine(NewModelAuthor(c, "test-model"))
	p := mustAuthor(t, e, "check salesforce login")
	if p.Spec.Target != "https://login.salesforce.com" || p.Source != "test-model" {
		t.Errorf("model author = %+v source=%s", p.Spec, p.Source)
	}

	// The prompt offers five types and says what each target looks like. Another
	// type in the reply was made up.
	for _, kind := range []string{"browser", "agent", "noop", ""} {
		e := NewEngine(NewModelAuthor(fakeCompleter{out: `{"name":"x","type":"` + kind + `","target":"example.com"}`}, "m"))
		if _, err := e.Author(context.Background(), "x"); !errors.Is(err, ErrCannotAuthor) {
			t.Errorf("a model reply of type %q: %v, want it refused", kind, err)
		}
	}

	// A transport error surfaces as ErrModelUnavailable.
	down := NewEngine(NewModelAuthor(fakeCompleter{err: errors.New("boom")}, "m"))
	if _, err := down.Author(context.Background(), "x"); !errors.Is(err, ErrModelUnavailable) {
		t.Errorf("transport error should be ErrModelUnavailable, got %v", err)
	}
}

// "every 2 minutes" was ignored, and the proposal did not say so.
func TestAProposalRunsAsOftenAsAsked(t *testing.T) {
	for prompt, want := range map[string]int{
		"check that example.com answers on port 443 every 2 minutes from every agent": 120,
		"ping 9.9.9.9 every 30s":                       30,
		"check https://example.com/ every minute":      60,
		"look up example.com every five minutes":       300,
		"check example.com each half hour":             1800,
		"check example.com every half an hour":         1800,
		"ping example.com from every site":             0, // the default
		"check the login of salesforce from every hub": 0,
	} {
		spec, why, err := heuristicSpec(prompt)
		if err != nil || spec.IntervalSeconds != want || strings.Contains(why, "as you asked") != (want > 0) {
			t.Errorf("%q runs every %d s (%s, %v), want %d", prompt, spec.IntervalSeconds, why, err, want)
		}
	}
	if _, err := NewEngine(HeuristicAuthor{}).Author(t.Context(), "ping 9.9.9.9 every 48 hours"); err == nil || !strings.Contains(err.Error(), "interval_seconds") {
		t.Errorf("an interval that no test may have: %v", err)
	}
}
