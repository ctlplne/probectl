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
	"time"

	"github.com/ctlplne/probectl/internal/alert"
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
	if in.IncidentID != "" {
		if told, ok := commonCauseSynthesis(in.IncidentID, in.Evidence); ok {
			return told, nil
		}
		if told, ok := incidentSynthesis(in.IncidentID, ranked, in.IncidentAlone); ok {
			return told, nil
		}
	}
	// A clear has the same plane/severity as its firing signal and is newer.
	// It explains recovery, never the cause of the preceding degradation.
	primaryIndex := -1
	tooLate := changedTooLate(ranked)
	for i, e := range ranked {
		if faultCandidate(e) && !tooLate(e) {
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
		label := "Corroborating signal"
		if tooLate(e) {
			label = "Changed after the last sign of trouble"
		}
		findings = append(findings, Finding{
			Statement: fmt.Sprintf("%s: %s on the %s plane.", label, describe(e), planeLabel(e)),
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
	b.WriteString(silenceSentence(silent))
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

// changedTooLate says of a change whether everything that went wrong came before it. Such a change caused none of it, and
// may have ended it: a release that was withdrawn was named as the cause of the errors that it had brought (DPR-1430).
func changedTooLate(evidence []Evidence) func(Evidence) bool {
	var last time.Time
	for _, e := range evidence {
		if faultCandidate(e) && !strings.EqualFold(e.Plane, "change") && e.OccurredAt.After(last) {
			last = e.OccurredAt
		}
	}
	return func(e Evidence) bool {
		return strings.EqualFold(e.Plane, "change") && !last.IsZero() && e.OccurredAt.After(last)
	}
}

// incidentSynthesis answers a question about one incident: its likeliest cause, and what happened.
// What happened is the incident's own signal that people notice: the worst on its shallowest plane, and
// the first of those. A page that was slow for a moment is not what happened when it answered with errors
// five minutes later. A cause lies deeper, as a deployment or a hijacked route lies deeper than the test
// that fails: it is another signal of the incident, or something recorded before that. Without one the
// answer says so, instead of calling the incident its own cause. It is not ok when no signal of
// the incident in the evidence shows a fault.
func incidentSynthesis(incidentID string, ranked []Evidence, alone bool) (Synthesis, bool) {
	own := func(e Evidence) bool { return e.Fields["incident_id"] == incidentID }
	noticed := -1
	var began, ended time.Time
	for i, e := range ranked {
		if own(e) && recoveryEvidence(e) && e.OccurredAt.After(ended) {
			ended = e.OccurredAt
		}
		if !own(e) || !faultCandidate(e) {
			continue
		}
		if noticed < 0 || noticedBefore(e, ranked[noticed]) {
			noticed = i
		}
		if began.IsZero() || e.OccurredAt.Before(began) {
			began = e.OccurredAt
		}
	}
	if noticed < 0 {
		return Synthesis{}, false
	}
	seen := ranked[noticed]
	cause := slices.IndexFunc(ranked, func(e Evidence) bool { // the first is the likeliest
		return faultCandidate(e) && e.Fields["kind"] != "incident" && planeCauseWeight(e.Plane) > planeCauseWeight(seen.Plane) &&
			(own(e) || !e.OccurredAt.After(seen.OccurredAt))
	})
	var out Synthesis
	planes := map[string]bool{strings.ToLower(seen.Plane): true}
	add := func(label string, e Evidence) {
		if len(out.Findings) < 6 {
			out.Findings = append(out.Findings, Finding{Statement: label + describe(e) + ".", Citations: []Citation{{EvidenceID: e.ID}}})
		}
	}
	happened := "What happened: " + describe(seen) + "."
	if cause < 0 {
		if look := alert.FirstCheck(describe(seen)); look != "" {
			happened += " What to check first: " + look + "."
		}
		if !alone {
			happened += " Nothing that was recorded before it explains it."
		}
		out.RootCause, out.Confidence = happened, ConfidenceLow
	} else {
		likeliest := ranked[cause]
		out.RootCause = "Most likely root cause: " + describe(likeliest)
		if !own(likeliest) {
			out.RootCause += whySuspected(likeliest, seen.OccurredAt)
		}
		out.RootCause += ". " + happened
		out.RootCauseCitations = []Citation{{EvidenceID: likeliest.ID}}
		planes[strings.ToLower(likeliest.Plane)] = true
		out.Confidence = confidenceFor(likeliest, len(planes))
		add("The likeliest cause: ", likeliest)
	}
	out.RootCauseCitations = append(out.RootCauseCitations, Citation{EvidenceID: seen.ID})
	add("What happened: ", seen)
	said, healthy, failing := map[string]bool{gist(seen): true}, healthyProbeSeries(ranked), failingTests(ranked)
	if cause >= 0 {
		said[gist(ranked[cause])] = true
	}
	for i, e := range ranked {
		if said[gist(e)] || timeOfAFailure(e, healthy, failing) {
			continue // another agent or test saw the same, or it says nothing: the evidence stays in the list
		}
		said[gist(e)] = true
		switch {
		case i == noticed || i == cause || strings.EqualFold(e.Plane, "topology") || e.Fields["kind"] == "incident" && e.Fields["id"] == incidentID:
		case recoveryEvidence(e):
			add("It ended: ", e)
		case passingProbeEvidence(e) || measurementEvidence(e):
			add(whenMeasured(e.OccurredAt, began, ended), e)
		default:
			add("Also seen: ", e)
			planes[strings.ToLower(e.Plane)] = true
		}
	}
	out.Silent = silentPlanes(planes)
	if alone {
		out.RootCause += incidentAlone
	} else {
		out.RootCause += silenceSentence(out.Silent)
	}
	return out, true
}

// noticedBefore says which of two signals of an incident people notice.
func noticedBefore(e, other Evidence) bool {
	if e.Plane != other.Plane {
		return planeCauseWeight(e.Plane) < planeCauseWeight(other.Plane)
	}
	if worse := severityWeight(e.Severity) - severityWeight(other.Severity); worse != 0 {
		return worse > 0
	}
	return e.OccurredAt.Before(other.OccurredAt)
}

// whenMeasured says how a measurement lies to an incident. "At that time" stood beside a good answer that another
// agent got seven minutes after the end, and read as if the site had been well while it failed.
func whenMeasured(at, began, ended time.Time) string {
	switch {
	case !at.IsZero() && at.Before(began):
		return "Measured before it: "
	case !ended.IsZero() && at.After(ended):
		return "Measured after it: "
	default:
		return "Measured meanwhile: "
	}
}

// commonCauseSynthesis answers a question about an incident whose signals have a cause in common. The
// cause is what happened, and the pages, pings and calls are the signs of it: naming one of them as
// what happened would send people to a server that is well.
func commonCauseSynthesis(incidentID string, evidence []Evidence) (Synthesis, bool) {
	at := slices.IndexFunc(evidence, func(e Evidence) bool {
		return e.Fields["kind"] == "incident" && e.Fields["id"] == incidentID && e.Fields[CommonCauseField] == true
	})
	if at < 0 {
		return Synthesis{}, false
	}
	about := evidence[at]
	out := Synthesis{RootCause: about.Title + ".", RootCauseCitations: []Citation{{EvidenceID: about.ID}}, Confidence: ConfidenceMedium}
	if began := timeField(about.Fields, "started_at"); !began.IsZero() {
		out.RootCause += " It began on " + began.UTC().Format("2 January at 15:04:05 UTC")
		if well := timeField(about.Fields, "recovered_at"); !well.IsZero() {
			out.RootCause += ", and everything in it is well again since " + well.UTC().Format("15:04:05 UTC") + "."
		} else if about.Fields["status"] == "open" {
			out.RootCause += " and is not over."
		} else {
			out.RootCause += ", and the last sign of it came at " + about.OccurredAt.UTC().Format("15:04:05 UTC") + "."
		}
	}
	out.RootCause += " " + about.Summary
	out.Findings = []Finding{{Statement: about.Title + ": " + about.Summary, Citations: []Citation{{EvidenceID: about.ID}}}}
	signs := slices.DeleteFunc(slices.Clone(evidence), func(e Evidence) bool { return e.Fields["incident_id"] != incidentID || recoveryEvidence(e) })
	slices.SortStableFunc(signs, func(a, b Evidence) int { return a.OccurredAt.Compare(b.OccurredAt) })
	told := map[string]bool{}
	for _, e := range signs {
		if len(out.Findings) < 6 && !told[gist(e)] {
			told[gist(e)] = true
			out.Findings = append(out.Findings, Finding{Statement: "At " + e.OccurredAt.UTC().Format("15:04:05 UTC") + ": " + describe(e) + ".", Citations: []Citation{{EvidenceID: e.ID}}})
		}
	}
	return out, true
}

// whySuspected says what links a signal from outside an incident to it, so that a reader can judge
// the suspicion: what the signal is about, and how long before the trouble it was recorded.
func whySuspected(e Evidence, trouble time.Time) string {
	why := ", recorded"
	if target, _ := e.Fields["target"].(string); onNetwork(target) {
		why += " for " + target
	}
	if long := lasting(trouble.Sub(e.OccurredAt)); long != "" && !e.OccurredAt.IsZero() {
		return why + " " + long + " before"
	}
	return why + " right before"
}

// incidentAlone stands where an answer would say what was silent: nobody asked.
const incidentAlone = " Nothing else was looked at, because the incident names no address or host to look for."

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
	return kind == "alert.resolved" || strings.HasSuffix(kind, ".over")
}

func faultCandidate(e Evidence) bool {
	return !recoveryEvidence(e) && !strings.EqualFold(e.Plane, "topology") && !passingProbeEvidence(e) && !measurementEvidence(e)
}

// failsAtZero are the metrics that are 1 while all is well.
var failsAtZero = map[string]bool{
	"probectl_probe_success": true, "probectl_agent_up": true, "probectl_device_reachable": true, "probectl_device_if_oper_status": true,
}

// failsAboveZero are the metrics that count something going wrong.
var failsAboveZero = map[string]bool{"probectl_probe_loss_ratio": true, "probectl_device_if_errors_increase": true}

// measurementEvidence says whether an item is only a number that was measured, such as the time a
// connection took or how much an address sent. Nobody judged it, so it can explain a fault and is
// never one: naming it as the cause would accuse the first number that was read.
func measurementEvidence(e Evidence) bool {
	if e.Fields["kind"] == "flow.top_talker" {
		return true
	}
	metric, _ := e.Fields["metric"].(string)
	value, measured := e.Fields["value"].(float64)
	if e.Domain != DomainMetrics || e.Severity != "" || metric == "" || !measured {
		return false
	}
	return !(failsAtZero[metric] && value == 0) && !(failsAboveZero[metric] && value > 0)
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

// failingTests are the tests that fail for an agent in the evidence, by test and target.
func failingTests(evidence []Evidence) map[string]bool {
	out := map[string]bool{}
	for _, e := range evidence {
		if key, probe := probeSeriesKey(e); probe && e.Fields["metric"] == "probectl_probe_success" && e.Fields["value"] == float64(0) {
			out[key[strings.IndexByte(key, '|'):]] = true
		}
	}
	return out
}

// timeOfAFailure says whether an item is how long something took in a test that does not work.
// The time of an error explains nothing, and beside "it fails" it reads as if a part had worked.
func timeOfAFailure(e Evidence, healthy, failing map[string]bool) bool {
	key, probe := probeSeriesKey(e)
	if !probe || healthy[key] || !failing[key[strings.IndexByte(key, '|'):]] || !measurementEvidence(e) {
		return false
	}
	metric, _ := e.Fields["metric"].(string)
	return strings.HasSuffix(metric, "_seconds") || strings.HasSuffix(metric, "_ms")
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
	case slices.ContainsFunc(evidence, measurementEvidence):
		return "Insufficient evidence: only measurements were found, and none of them says that something is wrong."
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
		case measurementEvidence(e):
			statement = fmt.Sprintf("Measured: %s.", description)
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

// planeWords are the cause-bearing planes as a reader knows them.
var planeWords = map[string]string{"change": "changes", "bgp": "routing", "path": "the network path", "threat": "threats", "events": "other events"}

// silenceSentence says where nothing was recorded. Nobody looked there or nothing was seen, and
// the answer cannot tell which.
func silenceSentence(silent []string) string {
	if len(silent) == 0 {
		return ""
	}
	words := make([]string, len(silent))
	for i, plane := range silent {
		words[i] = planeWords[plane]
	}
	list := words[0]
	if last := len(words) - 1; last > 0 {
		list = strings.Join(words[:last], ", ") + " or " + words[last]
	}
	return " Nothing was recorded about " + list + " in this window. " + silenceIsNoProof
}

// silenceIsNoProof ends every headline that names a plane without a signal: such a plane is
// unverified rather than clean.
const silenceIsNoProof = "That is no proof that nothing happened there."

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

// describe puts an item into the middle of a sentence, so a summary that is a sentence of its own loses its
// last period: "no change to the network.., recorded for" was nobody's sentence.
func describe(e Evidence) string {
	summary := strings.TrimSuffix(strings.TrimSpace(e.Summary), ".")
	switch {
	case e.Title != "" && summary != "" && !strings.Contains(e.Title, summary):
		return quoted(e.Title) + " — " + summary
	case e.Title != "":
		return quoted(e.Title)
	case summary != "":
		return summary
	default:
		return string(e.Domain) + " signal"
	}
}

// gist is what makes two items the same news. Each test that takes a new route reports it, with times of its own.
func gist(e Evidence) string {
	if e.Fields["kind"] == "path.change" {
		return quoted(e.Title)
	}
	return describe(e)
}

// quoted sets a title apart. A quotation mark inside it becomes a single one, so that nobody
// reads a backslash.
func quoted(title string) string {
	return `"` + strings.ReplaceAll(title, `"`, "'") + `"`
}

func planeLabel(e Evidence) string {
	if e.Plane != "" {
		return e.Plane
	}
	return string(e.Domain)
}
