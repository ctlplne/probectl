// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// BuiltinModel is probectl's default synthesis backend: a deterministic,
// evidence-grounded root-cause synthesizer that runs entirely in-process — no
// network, no phone-home (docs/guardrails.md G7-2). It is the first-class
// air-gapped path and the safe default, and it never fabricates: with no
// evidence it returns InsufficientEvidence. It is also the reference oracle the
// golden-set tests assert against.
type BuiltinModel struct{}

// NewBuiltinModel returns the built-in synthesizer.
func NewBuiltinModel() BuiltinModel { return BuiltinModel{} }

// Name identifies the adapter for provenance.
func (BuiltinModel) Name() string { return "builtin" }

// planeCauseWeight ranks how likely a plane is to be the *cause* (vs a symptom)
// of a degradation. A change or a routing event is a more likely root cause than
// a latency metric, which is usually a symptom.
func planeCauseWeight(plane string) int {
	switch strings.ToLower(plane) {
	case "change":
		return 6
	case "bgp", "routing":
		return 5
	case "path", "network":
		return 4
	case "threat":
		return 3
	case "events":
		return 3
	case "metrics":
		return 2
	case "entities":
		return 2
	case "topology":
		return 1
	default:
		return 2
	}
}

func severityWeight(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 3
	case "warning", "warn":
		return 2
	case "info":
		return 1
	default:
		return 1
	}
}

// Synthesize ranks evidence by a weighted plane score plus severity; recency
// breaks equal-score ties. It names the top-ranked signal as the probable root
// cause and emits one grounded finding per contributing signal, each citing
// real evidence by construction.
func (BuiltinModel) Synthesize(_ context.Context, in SynthesisInput) (Synthesis, error) {
	if len(in.Evidence) == 0 {
		return Synthesis{
			RootCause:            "Insufficient evidence: no signals were found for this question within the caller's scope.",
			Confidence:           ConfidenceLow,
			InsufficientEvidence: true,
		}, nil
	}

	// A question that names something ("why is legacy-tcp failing?") is about
	// that thing: rank the evidence that mentions it, plus any deeper fault
	// that can explain it, and when nothing mentions it, say so instead of
	// answering with the tenant's loudest unrelated signal.
	evidence := in.Evidence
	if terms := questionSubjectTerms(in.Question); len(terms) > 0 {
		evidence = subjectEvidence(in.Evidence, terms)
		if len(evidence) == 0 {
			return Synthesis{
				RootCause: fmt.Sprintf("I don't know: no signal in this window mentions %s. It may be healthy, "+
					"named differently, or not monitored.", strings.Join(terms, ", ")),
				Confidence:           ConfidenceLow,
				InsufficientEvidence: true,
			}, nil
		}
	}
	ranked := rankRCAEvidence(evidence)
	// A clear has the same plane/severity as its firing signal and is newer.
	// It explains recovery, never the cause of the preceding degradation.
	primaryIndex := -1
	for i, e := range ranked {
		if faultCandidate(e) {
			primaryIndex = i
			break
		}
	}
	if primaryIndex < 0 {
		return contextOnlySynthesis(ranked), nil
	}
	primary := ranked[primaryIndex]
	var b strings.Builder
	fmt.Fprintf(&b, "Most likely root cause: %s", describe(primary))
	if primary.Severity != "" {
		fmt.Fprintf(&b, " (%s)", strings.ToLower(primary.Severity))
	}
	b.WriteByte('.')

	findings := make([]Finding, 0, len(ranked))
	findings = append(findings, Finding{
		Statement: fmt.Sprintf("The highest cause-likelihood signal is %s on the %s plane.", describe(primary), planeLabel(primary)),
		Citations: []Citation{{EvidenceID: primary.ID}},
	})
	// Corroborating / symptom signals, most-relevant first (cap to keep answers tight).
	planes := map[string]bool{strings.ToLower(primary.Plane): true}
	healthy := healthyProbeSeries(ranked)
	for i, e := range ranked {
		if i == primaryIndex {
			continue
		}
		if len(findings) >= 6 {
			break
		}
		if recoveryEvidence(e) {
			findings = append(findings, Finding{
				Statement: fmt.Sprintf("Recovery context: %s on the %s plane.", describe(e), planeLabel(e)),
				Citations: []Citation{{EvidenceID: e.ID}},
			})
			continue // recovery does not increase fault corroboration/confidence
		}
		if key, ok := probeSeriesKey(e); ok && healthy[key] {
			continue // DPR-310: a passing probe is context, not corroboration
		}
		findings = append(findings, Finding{
			Statement: fmt.Sprintf("Corroborating signal: %s on the %s plane.", describe(e), planeLabel(e)),
			Citations: []Citation{{EvidenceID: e.ID}},
		})
		planes[strings.ToLower(e.Plane)] = true
	}

	// DPR-143: name the cause-bearing planes that said nothing, and cap
	// confidence when the verdict rests on a single plane while others were
	// silent. A silent plane is not a clean plane — it may be clean, or it may
	// not be deployed — and a verdict that cannot tell the difference has to say
	// so rather than present itself as corroborated.
	silent := silentPlanes(planes)
	if len(silent) > 0 {
		fmt.Fprintf(&b, " No signal from the %s plane%s in this window, so those layers are unverified rather than clean.",
			strings.Join(silent, ", "), plural(len(silent)))
	}
	confidence := confidenceFor(primary, len(planes))
	if len(planes) < 2 && len(silent) > 0 && confidence == ConfidenceHigh {
		confidence = ConfidenceMedium
	}

	return Synthesis{
		RootCause:          b.String(),
		RootCauseCitations: []Citation{{EvidenceID: primary.ID}}, // RED-005: the headline cites its evidence
		Confidence:         confidence,
		Silent:             silent,
		Findings:           findings,
	}, nil
}

// Stable ranking: score, then most-recent first, then ID for determinism.
func rankRCAEvidence(evidence []Evidence) []Evidence {
	ranked := append([]Evidence(nil), evidence...)
	score := func(e Evidence) int { return planeCauseWeight(e.Plane)*10 + severityWeight(e.Severity)*3 }
	sort.SliceStable(ranked, func(i, j int) bool {
		si, sj := score(ranked[i]), score(ranked[j])
		if si != sj {
			return si > sj
		}
		if !ranked[i].OccurredAt.Equal(ranked[j].OccurredAt) {
			return ranked[i].OccurredAt.After(ranked[j].OccurredAt)
		}
		return ranked[i].ID < ranked[j].ID
	})
	return ranked
}

func recoveryEvidence(e Evidence) bool {
	kind, _ := e.Fields["kind"].(string)
	return kind == "alert.resolved"
}

func faultCandidate(e Evidence) bool {
	return !recoveryEvidence(e) && !strings.EqualFold(e.Plane, "topology") && !passingProbeEvidence(e)
}

func passingProbeEvidence(e Evidence) bool {
	return e.Domain == DomainMetrics && e.Fields["metric"] == "probectl_probe_success" && e.Fields["value"] == float64(1)
}

// probeSeriesKey names the probe series a metric evidence item was read from:
// one agent's samples of one test definition (DPR-066, DPR-308), falling back
// to the target when a series carries no test_id.
func probeSeriesKey(e Evidence) (string, bool) {
	metric, _ := e.Fields["metric"].(string)
	if e.Domain != DomainMetrics || !strings.HasPrefix(metric, "probectl_probe_") {
		return "", false
	}
	agent, _ := e.Fields["agent_id"].(string)
	test, _ := e.Fields["test_id"].(string)
	target, _ := e.Fields["target"].(string)
	return agent + "|" + test + "|" + target, true
}

// healthyProbeSeries returns the probe series whose most recent
// probectl_probe_success sample in the evidence passed (DPR-310). Two tests
// against one host share an agent and a target, so a question about the host
// gathers the failing test's samples and the passing test's alike. G4(a)'s
// answer cited the passing test's success = 1 and its HTTP 200 as
// "corroborating" the outage. The answer keeps a passing probe as evidence
// and excludes its series from corroborating findings.
func healthyProbeSeries(evidence []Evidence) map[string]bool {
	latest := map[string]Evidence{}
	for _, e := range evidence {
		key, ok := probeSeriesKey(e)
		if !ok || e.Fields["metric"] != "probectl_probe_success" {
			continue
		}
		if cur, seen := latest[key]; !seen || e.OccurredAt.After(cur.OccurredAt) {
			latest[key] = e
		}
	}
	out := map[string]bool{}
	for key, e := range latest {
		if passingProbeEvidence(e) {
			out[key] = true
		}
	}
	return out
}

// contextOnly reports whether every evidence item is topology context: what
// the subject connects to, which says nothing about a fault by itself.
func contextOnly(evidence []Evidence) bool {
	for _, e := range evidence {
		if !strings.EqualFold(e.Plane, "topology") {
			return false
		}
	}
	return true
}

const (
	topologyOnlyRootCause = "Insufficient evidence: only topology context was found for this question (what the subject connects to); " +
		"no signal in your scope names a fault."
	recoveryOnlyRootCause = "Insufficient evidence: only recovery and topology context was found; no signal in your scope names the preceding fault."
)

func contextRootCause(evidence []Evidence) string {
	switch {
	case contextOnly(evidence):
		return topologyOnlyRootCause
	case slices.ContainsFunc(evidence, passingProbeEvidence):
		return "Insufficient evidence: the passing probe observations provide context. No signal in your scope identifies a fault."
	default:
		return recoveryOnlyRootCause
	}
}

// contextOnlySynthesis keeps observations as cited findings when the
// available topology, recovery or passing probes do not establish a fault.
func contextOnlySynthesis(ranked []Evidence) Synthesis {
	findings := make([]Finding, 0, min(len(ranked), 6))
	for _, e := range ranked {
		if len(findings) >= 6 {
			break
		}
		description := describe(e)
		var statement string
		switch {
		case passingProbeEvidence(e):
			statement = fmt.Sprintf("Probe context: %s passed.", description)
		case !strings.EqualFold(e.Plane, "topology") && recoveryEvidence(e):
			statement = fmt.Sprintf("Recovery context: %s on the %s plane.", description, planeLabel(e))
		default:
			statement = fmt.Sprintf("Topology context: %s.", description)
		}
		findings = append(findings, Finding{
			Statement: statement,
			Citations: []Citation{{EvidenceID: e.ID}},
		})
	}
	return Synthesis{
		RootCause:            contextRootCause(ranked),
		Confidence:           ConfidenceLow,
		InsufficientEvidence: true,
		Silent:               silentPlanes(map[string]bool{"topology": true}),
		Findings:             findings,
	}
}

// causeBearingPlanes are the planes a root cause can come FROM, in the order a
// reader expects them. Planes that only carry symptoms (metrics, entities,
// topology) are excluded: their silence says nothing about a cause.
var causeBearingPlanes = []string{"change", "bgp", "path", "threat", "events"}

// silentPlanes returns the cause-bearing planes with no evidence in this verdict.
// bgp/routing and path/network are the same plane under two labels, so either
// label counts as that plane speaking.
func silentPlanes(seen map[string]bool) []string {
	alias := map[string][]string{
		"bgp":  {"bgp", "routing"},
		"path": {"path", "network"},
	}
	var out []string
	for _, p := range causeBearingPlanes {
		names := alias[p]
		if names == nil {
			names = []string{p}
		}
		spoke := false
		for _, n := range names {
			if seen[n] {
				spoke = true
				break
			}
		}
		if !spoke {
			out = append(out, p)
		}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// confidenceFor: corroboration across planes + a strong, cause-likely primary
// raise confidence; a lone weak signal stays low.
func confidenceFor(primary Evidence, distinctPlanes int) Confidence {
	strong := planeCauseWeight(primary.Plane) >= 5 && severityWeight(primary.Severity) >= 2
	switch {
	case strong && distinctPlanes >= 2:
		return ConfidenceHigh
	case strong || distinctPlanes >= 2:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

func describe(e Evidence) string {
	switch {
	case e.Title != "" && e.Summary != "":
		return fmt.Sprintf("%q — %s", e.Title, e.Summary)
	case e.Title != "":
		return fmt.Sprintf("%q", e.Title)
	case e.Summary != "":
		return e.Summary
	default:
		return string(e.Domain) + " signal"
	}
}

func planeLabel(e Evidence) string {
	if e.Plane != "" {
		return e.Plane
	}
	return string(e.Domain)
}
