// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// DefaultMaxConcurrent is the default process-wide cap on concurrent Analyze
// calls (U-048) — a backstop that holds even with no fairness gate configured.
const DefaultMaxConcurrent = 8

// Answer is the result of an RCA: a cited, RBAC+ABAC-scoped root cause. ID ties an
// answer to any feedback the user later gives. InsufficientEvidence is set when
// nothing grounded supports a conclusion — probectl prefers saying so over guessing.
type Answer struct {
	ID        string `json:"id"`
	Tenant    string `json:"tenant"`
	Question  string `json:"question"`
	RootCause string `json:"root_cause"`
	// RootCauseCitations are the VALIDATED citations grounding the headline
	// claim (RED-005); RootCauseGrounded is false when the model's root
	// cause was rejected — either for citing nothing real, or (AI-02) for
	// making a claim the cited evidence does not actually support. The
	// rejected claim is replaced with a grounded fallback, never surfaced.
	RootCauseCitations []Citation `json:"root_cause_citations,omitempty"`
	RootCauseGrounded  bool       `json:"root_cause_grounded"`
	// Degraded: the remote model was unavailable and the air-gapped builtin
	// answered (AIRCA-004) — the root cause carries the banner.
	Degraded bool `json:"degraded,omitempty"`
	// SilentPlanes names the cause-bearing planes that contributed no evidence
	// (DPR-143). Following DPR-061's rule for the endpoint verdict: a layer that
	// was not seen is reported as unverified, never as clean, and the headline
	// says so in words as well.
	SilentPlanes         []string            `json:"silent_planes,omitempty"`
	Confidence           Confidence          `json:"confidence"`
	InvestigationPlan    []InvestigationStep `json:"investigation_plan,omitempty"`
	Findings             []Finding           `json:"findings"`
	Evidence             []Evidence          `json:"evidence"`
	Model                string              `json:"model"`
	Reasoning            ReasoningProvenance `json:"reasoning"`
	InsufficientEvidence bool                `json:"insufficient_evidence"`
	Elapsed              time.Duration       `json:"-"`
}

// ReasoningProvenance is a server-authored sovereignty receipt. The browser
// renders this structured state verbatim; it never guesses whether an adapter
// is local by parsing a model name or deployment configuration string.
type ReasoningProvenance struct {
	Adapter          string `json:"adapter"`
	Execution        string `json:"execution"`
	EgressConsent    string `json:"egress_consent"`
	AttemptedAdapter string `json:"attempted_adapter,omitempty"`
}

const (
	ReasoningBuiltin         = "builtin_local"
	ReasoningLocalAdapter    = "local_adapter"
	ReasoningExternalAdapter = "external_adapter"
	ReasoningBuiltinFallback = "builtin_fallback"
	ConsentNotRequired       = "not_required"
	ConsentGranted           = "granted"
)

// Analyzer runs the RCA pipeline: plan (deterministic) → gather (via the S23
// engine, tenant-first then RBAC+ABAC) → synthesize (a model with no tools) →
// citation-integrity. It is the AI assistant's brain; the model is swappable and
// never sees data outside the caller's tenant + permissions.
type Analyzer struct {
	engine      *Engine
	model       ModelAdapter
	planner     Planner
	maxEvidence int
	newID       func() string

	changeLookback time.Duration

	// sem caps concurrent Analyze calls process-wide (U-048): a default
	// backstop so a burst of AI calls cannot exhaust the control plane even
	// when no per-tenant fairness gate is configured. Fail-fast: a saturated
	// analyzer returns ErrBusy (HTTP 429) instead of queueing.
	sem chan struct{}

	// Remote-model egress controls (U-013): consulted only when the model
	// reports RemoteEgress() — the air-gapped default never touches them.
	egressPolicy EgressPolicy
	egressAudit  EgressAudit

	log *slog.Logger
}

// AnalyzerOption configures an Analyzer.
type AnalyzerOption func(*Analyzer)

// WithModel sets the synthesis backend (default: the built-in air-gapped model).
func WithModel(m ModelAdapter) AnalyzerOption { return func(a *Analyzer) { a.model = m } }

// WithLogger names the sources an answer had to leave out (default: no log).
func WithLogger(log *slog.Logger) AnalyzerOption { return func(a *Analyzer) { a.log = log } }

// WithMaxConcurrent caps concurrent Analyze calls (U-048; default 8). The cap
// is process-wide and fail-fast (ErrBusy), a backstop under the per-tenant
// fairness gate when one is configured.
func WithMaxConcurrent(n int) AnalyzerOption {
	return func(a *Analyzer) {
		if n > 0 {
			a.sem = make(chan struct{}, n)
		}
	}
}

// WithMaxEvidence caps how many signals an answer may gather (cost guard).
func WithMaxEvidence(n int) AnalyzerOption {
	return func(a *Analyzer) {
		if n > 0 {
			a.maxEvidence = n
		}
	}
}

// Read asks the sources of the analysis, with the rights of the caller.
func (a *Analyzer) Read(ctx context.Context, p *auth.Principal, q Query) (Result, error) {
	return a.engine.Query(ctx, p, q)
}

// Builtin says that no model is connected, and the rules of probectl itself write each answer.
func (a *Analyzer) Builtin() bool { return a.model.Name() == (BuiltinModel{}).Name() }

// NewAnalyzer builds an Analyzer over the S23 engine. The default model is the
// fully air-gapped built-in synthesizer, so RCA works with zero external calls.
func NewAnalyzer(engine *Engine, opts ...AnalyzerOption) *Analyzer {
	a := &Analyzer{
		engine:      engine,
		model:       NewBuiltinModel(),
		planner:     HeuristicPlanner{},
		maxEvidence: 50,
		newID:       defaultIDGen,

		changeLookback: changeLookback,

		sem: make(chan struct{}, DefaultMaxConcurrent),
		log: slog.New(slog.DiscardHandler),
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

func (a *Analyzer) investigationPlan(q Question, queries []Query) []InvestigationStep {
	if p, ok := a.planner.(investigationPlanner); ok {
		return p.InvestigationPlan(q, queries)
	}
	return defaultInvestigationPlan(queries)
}

func markInvestigationQueried(plan []InvestigationStep, idx, evidenceCount int, truncated bool) {
	if idx < 0 || idx >= len(plan) {
		return
	}
	plan[idx].Status = InvestigationQueried
	plan[idx].EvidenceCount = evidenceCount
	plan[idx].Truncated = truncated
}

func markInvestigationSkipped(plan []InvestigationStep, idx int, reason string) {
	if idx < 0 || idx >= len(plan) {
		return
	}
	plan[idx].Status = InvestigationSkipped
	plan[idx].Reason = reason
}

func markInvestigationBlocked(plan []InvestigationStep, idx int, reason string) {
	if idx < 0 || idx >= len(plan) {
		return
	}
	plan[idx].Status = InvestigationBlocked
	plan[idx].Reason = reason
}

// Analyze answers a natural-language question with a cited, RBAC+ABAC-scoped root
// cause. The tenant boundary is enforced first (fail closed on a tenantless
// principal); every plane is gathered through the S23 engine, so a caller only
// ever sees evidence from domains they may read.
func (a *Analyzer) Analyze(ctx context.Context, p *auth.Principal, q Question) (Answer, error) {
	if p == nil || p.TenantID == "" {
		return Answer{}, ErrNoTenant
	}
	// U-048: process-wide concurrency backstop, fail-fast (429 at the API).
	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	default:
		return Answer{}, ErrBusy
	}
	start := time.Now()

	// 1. Plan deterministically (probectl code, never the model).
	q = a.aboutIncident(ctx, p, q)
	queries := a.planner.Plan(q)
	// An incident without an address is read alone: there is nothing to look for elsewhere.
	alone := len(queries) == 1 && queries[0].Domain == DomainEntities && q.Subject["incident_id"] != ""
	investigationPlan := a.investigationPlan(q, queries)

	// 2. Gather evidence via the engine. Domains the caller cannot read
	// (ErrForbidden) or that aren't configured (ErrNoSource) are skipped — the
	// answer is grounded only in what the caller is permitted to see.
	// Evidence IDs carry a per-session random nonce (U-037): non-sequential,
	// unguessable — injected telemetry text cannot fabricate a citable ID.
	idPrefix := sessionIDPrefix()
	// JSON collection fields are an API contract: an authorized query with no
	// matching rows returns [], never null. Besides being easier for every SDK,
	// this keeps the honest insufficient-evidence path renderable in the UI.
	evidence := make([]Evidence, 0)
	n := 0
	reads, steps := make([]Result, 0, len(queries)), make([]int, 0, len(queries))
	var unreadable error
	for i, query := range queries {
		res, err := a.engine.Query(ctx, p, query)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				markInvestigationBlocked(investigationPlan, i, "permission policy denied this read")
				continue
			}
			if errors.Is(err, ErrNoSource) || errors.Is(err, ErrUnknownDomain) {
				markInvestigationSkipped(investigationPlan, i, "source is not configured in this deployment")
				continue
			}
			if ctx.Err() != nil || errors.Is(err, ErrNoTenant) {
				return Answer{}, err
			}
			// One source being down must not hide what the others say.
			a.log.Warn("ai: a source could not be read", "tenant_id", p.TenantID, "domain", string(query.Domain), "error", err)
			markInvestigationSkipped(investigationPlan, i, "this source could not be read, so the answer leaves it out")
			unreadable = err
			continue
		}
		reads, steps = append(reads, res), append(steps, i)
	}

	if len(reads) == 0 && unreadable != nil {
		return Answer{}, unreadable
	}
	for i, share := range evidenceShares(reads, a.maxEvidence) {
		collected := collectEvidence(queries[steps[i]].Domain, reads[i].Rows[:share], idPrefix, &n)
		evidence = append(evidence, collected...)
		markInvestigationQueried(investigationPlan, steps[i], share, reads[i].Truncated || share < len(reads[i].Rows))
	}

	// 3. Synthesize over the gathered evidence (the model has no tools). A
	// REMOTE model is gated on the tenant's egress consent and audited
	// (U-013); the air-gapped builtin and loopback local models skip both.
	in := SynthesisInput{Question: q.Text, Evidence: evidence, IncidentID: q.Subject["incident_id"], IncidentAlone: alone}
	if err := CheckCurrentEvidence(ctx); err != nil {
		return Answer{}, err
	}
	egress, err := a.checkEgress(ctx, p.TenantID, in)
	if err != nil {
		return Answer{}, err
	}
	// AIRCA-001: the synthesis cache is keyed tenant-first. The principal's
	// tenant is the authoritative scope here, so bind it onto the context the
	// resilient model derives the cache key from — defense-in-depth so two
	// tenants' identical questions can never share a cache entry.
	synCtx := tenancy.WithTenant(ctx, tenancy.ID(p.TenantID))
	// Audit the authorized transmission attempt before dispatch. Once
	// Synthesize starts, tenant evidence may have crossed the boundary even
	// when the adapter later returns an error.
	if egress != nil {
		if err := emitEgressAudit(ctx, a.egressAudit, *egress); err != nil {
			return Answer{}, err
		}
	}
	if err := CheckCurrentEvidence(ctx); err != nil {
		return Answer{}, err
	}
	syn, err := a.model.Synthesize(synCtx, in)
	if err != nil {
		return Answer{}, err
	}

	if err := CheckCurrentEvidence(ctx); err != nil {
		return Answer{}, err
	}

	// 4. Citation integrity: drop any finding citing evidence that doesn't exist,
	// so a hallucinated reference can never reach the user.
	if len(evidence) > 0 && !slices.ContainsFunc(evidence, faultCandidate) {
		contextual := contextOnlySynthesis(rankRCAEvidence(evidence))
		syn.InsufficientEvidence = true
		syn.Findings, syn.Silent = contextual.Findings, contextual.Silent
	}
	syn.Findings = groundFindings(syn.Findings, evidence)
	insufficient := syn.InsufficientEvidence || len(syn.Findings) == 0

	// RED-005: the ROOT CAUSE itself must be grounded. Previously a model
	// (or a prompt injection riding the evidence) could emit any headline
	// claim and pass as long as ONE finding survived grounding — the
	// citation check never looked at the root_cause string. Now an uncited
	// or fake-cited root cause is REJECTED on every adapter path: the claim
	// is replaced with a grounded fallback and confidence drops to low.
	//
	// AI-02: a resolving citation id is NECESSARY but not SUFFICIENT. Checking
	// only that the cited id exists let a steered adapter (or an evidence-borne
	// injection) attach a real id to an unrelated headline and pass as grounded.
	// The headline must also be SUPPORTED by the content of the evidence it
	// cites — share salient terms with it; a claim the cited signal does not
	// mention is treated as unverified, not grounded, and is replaced too.
	rcCitations := groundCitations(syn.RootCauseCitations, evidence)
	rootCauseGrounded := len(rcCitations) > 0 && rootCauseSupported(syn.RootCause, rcCitations, evidence)
	if insufficient {
		syn.RootCause = insufficientRootCause(evidence)
		if syn.Degraded && len(syn.Findings) > 0 {
			syn.RootCause = "PARTIAL RESULT: the model gave no answer, so the rules of probectl answer. " + syn.RootCause
		}
		syn.Confidence = ConfidenceLow
		rcCitations = nil
	} else if !rootCauseGrounded {
		syn.RootCause = rejectedRootCause(syn.Findings)
		syn.Confidence = ConfidenceLow
		rcCitations = nil
	}
	// DPR-143: silence and corroboration are properties of the authorized,
	// gathered evidence, not claims supplied by a model adapter. Apply the
	// same rule to remote and builtin synthesis after citation grounding.
	seenPlanes := make(map[string]bool)
	for _, item := range evidence {
		if !recoveryEvidence(item) {
			plane := strings.ToLower(strings.TrimSpace(item.Plane))
			switch plane {
			case "routing":
				plane = "bgp"
			case "network":
				plane = "path"
			}
			if plane != "" {
				seenPlanes[plane] = true
			}
		}
	}
	syn.Silent = silentPlanes(seenPlanes)
	if len(seenPlanes) == 1 && len(syn.Silent) > 0 && syn.Confidence == ConfidenceHigh {
		syn.Confidence = ConfidenceMedium
	}
	if len(syn.Silent) > 0 && !strings.Contains(syn.RootCause, silenceIsNoProof) && !strings.HasSuffix(syn.RootCause, incidentAlone) {
		syn.RootCause += silenceSentence(syn.Silent)
	}

	// U-092: the API response carries only allow-listed evidence fields — the
	// raw row (which may include keys a future source adds) stays in-process.
	sanitizeEvidenceFields(evidence)

	ans := Answer{
		ID:                   a.newID(),
		Tenant:               p.TenantID,
		Question:             q.Text,
		RootCause:            syn.RootCause,
		RootCauseCitations:   rcCitations,
		RootCauseGrounded:    rootCauseGrounded && !insufficient,
		Degraded:             syn.Degraded,
		Confidence:           syn.Confidence,
		SilentPlanes:         syn.Silent, // DPR-143: named, not implied clean
		InvestigationPlan:    investigationPlan,
		Findings:             syn.Findings,
		Evidence:             evidence,
		Model:                a.model.Name(),
		Reasoning:            a.reasoningProvenance(syn, egress),
		InsufficientEvidence: insufficient,
		Elapsed:              time.Since(start),
	}
	return ans, nil
}

// evidenceShares divides the room for evidence among the reads. Each gets the same, and what one
// does not need goes to the others. Without this the first read, whose rows are plain
// measurements, took all the room, and an answer about an incident never saw the incident.
func evidenceShares(reads []Result, room int) []int {
	shares := make([]int, len(reads))
	for given := true; given && room > 0; {
		given = false
		for i := range reads {
			if room > 0 && shares[i] < len(reads[i].Rows) {
				shares[i]++
				room--
				given = true
			}
		}
	}
	return shares
}

func (a *Analyzer) reasoningProvenance(syn Synthesis, egress *EgressEvent) ReasoningProvenance {
	consent := ConsentNotRequired
	if egress != nil {
		consent = ConsentGranted
	}
	if syn.Degraded {
		return ReasoningProvenance{
			Adapter:          "builtin",
			Execution:        ReasoningBuiltinFallback,
			EgressConsent:    consent,
			AttemptedAdapter: a.model.Name(),
		}
	}
	if egress != nil {
		return ReasoningProvenance{
			Adapter:       a.model.Name(),
			Execution:     ReasoningExternalAdapter,
			EgressConsent: ConsentGranted,
		}
	}
	if a.model.Name() == "builtin" {
		return ReasoningProvenance{
			Adapter:       "builtin",
			Execution:     ReasoningBuiltin,
			EgressConsent: ConsentNotRequired,
		}
	}
	return ReasoningProvenance{
		Adapter:       a.model.Name(),
		Execution:     ReasoningLocalAdapter,
		EgressConsent: ConsentNotRequired,
	}
}

// groundCitations keeps only citations that resolve to real gathered
// evidence (the root-cause variant of groundFindings; RED-005). Resolving the
// id is only the first gate — rootCauseSupported then checks the claim's
// CONTENT against that evidence (AI-02).
func groundCitations(cits []Citation, evidence []Evidence) []Citation {
	ids := make(map[string]bool, len(evidence))
	for _, e := range evidence {
		ids[e.ID] = true
	}
	kept := make([]Citation, 0, len(cits))
	for _, c := range cits {
		if ids[c.EvidenceID] {
			kept = append(kept, c)
		}
	}
	return kept
}

// rejectedRootCause is the replacement when the model's headline failed
// citation integrity — whether it cited nothing real (RED-005) or cited real
// evidence its claim does not support (AI-02). It makes NO new claim; it points
// at the grounded findings, which carry their own validated citations.
func rejectedRootCause(grounded []Finding) string {
	if len(grounded) == 0 {
		return "Insufficient evidence: the gathered signals do not support a confident root cause."
	}
	return "The model's root-cause statement was rejected by citation integrity (it is not grounded in the gathered evidence it cites). " +
		"The grounded findings below stand on their own; the strongest is: " + grounded[0].Statement
}

// An abstention has no headline claim. Use the scoped evidence to explain it
// and keep the validated citations with their findings.
func insufficientRootCause(evidence []Evidence) string {
	switch {
	case len(evidence) == 0:
		return "Insufficient evidence: no signals were found for this question within your scope."
	case !slices.ContainsFunc(evidence, faultCandidate):
		return contextRootCause(evidence)
	default:
		return rejectedRootCause(nil)
	}
}

// rootCauseSupported reports whether the model's root-cause STATEMENT actually
// shares content with the evidence it cites (AI-02). A resolving citation id is
// necessary but not sufficient grounding: a steered adapter — or a prompt
// injection riding the evidence text — can emit an unrelated headline and
// attach a real id to it. We require the headline to share at least one salient
// term with the title/summary of its cited evidence; a headline that names
// nothing the cited signal mentions is treated as unverified, not grounded.
//
// It is deliberately a deterministic term-overlap heuristic so it runs in the
// air-gapped builtin too (no model call). It cannot prove semantic entailment —
// only reject a claim with no textual grounding in what it points at.
func rootCauseSupported(rootCause string, cited []Citation, evidence []Evidence) bool {
	claim := salientTerms(rootCause)
	if len(claim) == 0 {
		// A headline with no content words of its own makes no checkable
		// claim — fail closed (treat as unsupported).
		return false
	}
	byID := make(map[string]Evidence, len(evidence))
	for _, e := range evidence {
		byID[e.ID] = e
	}
	for _, c := range cited {
		e, ok := byID[c.EvidenceID]
		if !ok {
			continue
		}
		for term := range salientTerms(evidenceContent(e)) {
			if claim[term] {
				return true
			}
		}
	}
	return false
}

// evidenceContent is the human-readable description of a signal used for
// grounding — its title and summary. Structural labels (plane/severity/id) are
// intentionally excluded so the overlap reflects what the signal actually says.
func evidenceContent(e Evidence) string {
	return e.Title + " " + e.Summary
}

// salientTerms lowercases s and returns its content tokens: alphanumeric runs of
// at least three characters, excluding pure numbers and groundingStopwords.
func salientTerms(s string) map[string]bool {
	out := make(map[string]bool)
	var b strings.Builder
	flush := func() {
		if b.Len() == 0 {
			return
		}
		w := b.String()
		b.Reset()
		if len(w) < 3 || groundingStopwords[w] || isAllDigits(w) {
			return
		}
		out[w] = true
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}

func isAllDigits(w string) bool {
	for _, r := range w {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// groundingStopwords are generic tokens ignored when deciding whether a claim
// shares content with the evidence it cites (AI-02): English function words,
// plus the synthesizer's own scaffolding ("most likely root cause", "signal",
// "plane", …) and citation-integrity vocabulary — words that carry no subject
// and would otherwise manufacture a spurious overlap.
var groundingStopwords = map[string]bool{
	// function words
	"the": true, "and": true, "for": true, "with": true, "that": true,
	"this": true, "its": true, "are": true, "was": true, "has": true,
	"have": true, "not": true, "now": true, "you": true, "your": true,
	"from": true, "into": true, "onto": true, "over": true, "than": true,
	"then": true, "those": true, "these": true, "them": true, "they": true,
	"but": true, "any": true, "all": true, "out": true, "off": true,
	"per": true, "via": true, "may": true, "can": true, "will": true,
	// synthesizer scaffolding / citation-integrity vocabulary
	"most": true, "likely": true, "root": true, "cause": true, "causes": true,
	"signal": true, "signals": true, "plane": true, "planes": true,
	"evidence": true, "finding": true, "findings": true, "citation": true,
	"citations": true, "cited": true, "grounded": true, "gathered": true,
	"integrity": true, "rejected": true, "statement": true, "model": true,
	"window": true, "layer": true, "layers": true, "unverified": true,
	"clean": true, "rather": true, "below": true, "stand": true, "their": true,
	"strongest": true, "corroborating": true, "insufficient": true,
}

// groundFindings keeps only findings whose citations resolve to real gathered
// evidence — the adapter-agnostic citation-integrity guarantee.
func groundFindings(findings []Finding, evidence []Evidence) []Finding {
	ids := make(map[string]bool, len(evidence))
	for _, e := range evidence {
		ids[e.ID] = true
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		kept := make([]Citation, 0, len(f.Citations))
		for _, c := range f.Citations {
			if ids[c.EvidenceID] {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			continue // ungrounded claim — drop it
		}
		f.Citations = kept
		out = append(out, f)
	}
	return out
}

var answerCounter atomic.Uint64

func defaultIDGen() string {
	return fmt.Sprintf("ans_%d_%d", time.Now().UnixNano(), answerCounter.Add(1))
}

// sessionIDPrefix returns a short random nonce for one Analyze call's
// evidence IDs (U-037). On the vanishingly unlikely RNG failure it falls
// back to a time-derived value — still non-guessable from telemetry text
// written before the session existed.
func sessionIDPrefix() string {
	if b, err := crypto.Random(4); err == nil {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}
