// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIsTrafficQuestionRoutesOnlyTrafficQuestions(t *testing.T) {
	for q, want := range map[string]bool{
		"which hosts send the most traffic?":        true,
		"who are the top talkers this hour":         true,
		"which destinations receive the most bytes": true,
		"why is legacy-tcp failing?":                false,
		"did a routing change affect 192.0.2.0/24?": false,
	} {
		if got := IsTrafficQuestion(q); got != want {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
	if TrafficDirection("which destinations receive the most bytes") != "dst" || TrafficDirection("who sends the most") != "src" {
		t.Fatal("direction")
	}
}

func TestTrafficAnswerCitesEachRowOrSaysThereIsNoData(t *testing.T) {
	ans := TrafficAnswer("a1", "t1", "who sends the most traffic?", "src", time.Hour, []TrafficRow{
		{Key: "10.0.0.5", Bytes: 5 << 30, Packets: 9, Flows: 3}, {Key: "10.0.0.6", Bytes: 2 << 20},
	})
	if !ans.RootCauseGrounded || ans.InsufficientEvidence || !strings.Contains(ans.RootCause, "10.0.0.5 (5.0 GiB)") {
		t.Fatalf("root cause = %q", ans.RootCause)
	}
	ids := map[string]bool{}
	for _, e := range ans.Evidence {
		ids[e.ID] = true
	}
	for _, f := range ans.Findings {
		if len(f.Citations) != 1 || !ids[f.Citations[0].EvidenceID] {
			t.Fatalf("finding %q cites nothing real", f.Statement)
		}
	}
	empty := TrafficAnswer("a2", "t1", "who sends the most traffic?", "src", time.Hour, nil)
	if !empty.InsufficientEvidence || !strings.HasPrefix(empty.RootCause, "I don't know") || empty.Confidence != ConfidenceLow {
		t.Fatalf("no data must say so: %+v", empty)
	}
}

func TestBuiltinAnswersAboutTheNamedSubjectOrSaysItDoesNotKnow(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	evidence := []Evidence{
		{ID: "cert", Domain: DomainEntities, Plane: "threat", Severity: "critical", Title: "the certificate chain did not verify", OccurredAt: at},
		{ID: "billing", Domain: DomainEntities, Plane: "network", Severity: "critical", Title: "billing-db failing: connection refused", OccurredAt: at.Add(time.Minute)},
		{ID: "legacy", Domain: DomainEntities, Plane: "network", Severity: "critical", Title: "legacy-tcp failing: all 3 TCP connects failed", OccurredAt: at},
	}
	syn, err := NewBuiltinModel().Synthesize(context.Background(), SynthesisInput{Question: "why is legacy-tcp failing?", Evidence: evidence})
	if err != nil || !strings.Contains(syn.RootCause, "legacy-tcp failing") || syn.RootCauseCitations[0].EvidenceID != "legacy" {
		t.Fatalf("root cause = %q (%v)", syn.RootCause, err)
	}
	syn, _ = NewBuiltinModel().Synthesize(context.Background(), SynthesisInput{Question: "why is nonexistent-service failing?", Evidence: evidence})
	if !syn.InsufficientEvidence || !strings.Contains(syn.RootCause, "nonexistent-service") {
		t.Fatalf("an unknown subject must not borrow another signal: %+v", syn)
	}
	if got := questionSubjectTerms("why is edge_01 down after the cross-plane change at 10.0.0.5 on api.example.com?"); !slices.Equal(got, []string{"edge_01"}) {
		t.Fatalf("terms = %v", got)
	}
}
