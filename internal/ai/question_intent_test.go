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
		"which hosts send the most traffic?":                        true,
		"who are the top talkers this hour":                         true,
		"which destinations receive the most bytes":                 true,
		"Who uses the line at office A most, and for what traffic?": true,
		"what is filling our internet link":                         true,
		"why is legacy-tcp failing?":                                false,
		"who uses the coffee machine most?":                         false,
		"did a routing change affect 192.0.2.0/24?":                 false,
	} {
		if got := IsTrafficQuestion(q); got != want {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
	for q, want := range map[string]string{"which destinations receive the most bytes": "dst", "who sends the most": "src", "who uses the line at office A most?": "dst src"} {
		if got := strings.Join(TrafficDirections(q), " "); got != want {
			t.Errorf("%q wants %s, not %s", q, want, got)
		}
	}
}

func TestTrafficAnswerCitesEachRowOrSaysThereIsNoData(t *testing.T) {
	ans := TrafficAnswer("a1", "t1", "who uses the line at office A?", []TrafficRanking{
		{"dst", []TrafficRow{{Key: "10.21.0.20", Name: "desk", Bytes: 5 << 30, Packets: 9, Flows: 3}, {Key: "10.0.0.6", Bytes: 2 << 20}}},
		{"src", []TrafficRow{{Key: "203.0.113.5", Bytes: 5 << 30}}},
	}, "at office a", "in the last hour")
	if !ans.RootCauseGrounded || ans.InsufficientEvidence ||
		ans.RootCause != "The most at office a in the last hour was received by desk (10.21.0.20), 5.0 GiB; then 10.0.0.6, 2.0 MiB. The most at office a in the last hour was sent by 203.0.113.5, 5.0 GiB." {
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
	empty := TrafficAnswer("a2", "t1", "who sends the most traffic?", []TrafficRanking{{"src", nil}}, "", "in the last hour")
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

// The named thing anchors the question, not the cause. Loss to eu-west is
// explained by a transit hop that never names eu-west; another region's jitter
// on the same plane is someone else's problem and stays out of the answer.
func TestBuiltinFindsTheDeeperCauseOfTheNamedThingsSymptom(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	evidence := []Evidence{
		{ID: "hop", Domain: DomainEntities, Plane: "path", Severity: "critical", Title: "Packet loss on transit hop ae-3.tier1.net", OccurredAt: at},
		{ID: "eu", Domain: DomainEntities, Plane: "metrics", Severity: "warning", Title: "Jitter 38ms on eu-west probes", OccurredAt: at},
		{ID: "us", Domain: DomainEntities, Plane: "metrics", Severity: "critical", Title: "Jitter 90ms on us-east probes", OccurredAt: at.Add(time.Minute)},
	}
	syn, err := NewBuiltinModel().Synthesize(context.Background(), SynthesisInput{Question: "Where is the packet loss to eu-west coming from?", Evidence: evidence})
	if err != nil || syn.InsufficientEvidence || syn.RootCauseCitations[0].EvidenceID != "hop" {
		t.Fatalf("root cause = %q (%v)", syn.RootCause, err)
	}
	for _, f := range syn.Findings {
		if f.Citations[0].EvidenceID == "us" {
			t.Fatalf("another region's symptom was cited: %+v", syn.Findings)
		}
	}

	// With no fault on the named thing, a deeper change elsewhere has nothing
	// to explain and must not become its root cause.
	healthy := []Evidence{
		{ID: "ok", Domain: DomainEntities, Plane: "network", Severity: "info", Title: "legacy-tcp recovered", Fields: map[string]any{"kind": "alert.resolved"}, OccurredAt: at},
		{ID: "change", Domain: DomainEvents, Plane: "change", Severity: "critical", Title: "Firewall policy update", OccurredAt: at},
	}
	syn, _ = NewBuiltinModel().Synthesize(context.Background(), SynthesisInput{Question: "why is legacy-tcp failing?", Evidence: healthy})
	for _, c := range syn.RootCauseCitations {
		if c.EvidenceID == "change" {
			t.Fatalf("a change was blamed for a subject with no fault: %q", syn.RootCause)
		}
	}
	for _, f := range syn.Findings {
		if f.Citations[0].EvidenceID == "change" {
			t.Fatalf("an unrelated change was cited for a healthy subject: %+v", syn.Findings)
		}
	}
}

// Hyphenated English is not a name: a question about service-to-service
// handshakes is answered from the evidence instead of "I don't know".
func TestQuestionSubjectTermsSkipEnglishCompounds(t *testing.T) {
	for question, want := range map[string][]string{
		"Service-to-service tls handshakes fail after the cert rotation — root cause?":           nil,
		"is east-west traffic to eu-west-1 hit by a man-in-the-middle or an out-of-band change?": {"eu-west-1"},
		"why do on-prem probes to payments-svc and billing_db fail?":                             {"payments-svc", "billing_db"},
	} {
		if got := questionSubjectTerms(question); !slices.Equal(got, want) {
			t.Errorf("questionSubjectTerms(%q) = %v, want %v", question, got, want)
		}
	}
	evidence := []Evidence{
		{ID: "ca", Domain: DomainEvents, Plane: "change", Severity: "critical", Title: "Rotated mTLS CA bundle", OccurredAt: time.Unix(1_700_000_000, 0)},
		{ID: "tls", Domain: DomainEvents, Plane: "threat", Severity: "warning", Title: "TLS handshake failure burst", OccurredAt: time.Unix(1_700_000_060, 0)},
	}
	syn, err := NewBuiltinModel().Synthesize(context.Background(), SynthesisInput{
		Question: "Service-to-service tls handshakes fail after the cert rotation — root cause?", Evidence: evidence,
	})
	if err != nil || syn.InsufficientEvidence || syn.RootCauseCitations[0].EvidenceID != "ca" {
		t.Fatalf("root cause = %q (%v)", syn.RootCause, err)
	}
}
