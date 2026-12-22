// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

// The validator: observed traffic (eBPF + flow) checked against declared
// segmentation, per tenant. Verdict semantics (the honesty contract):
//
//	violation      — traffic matching a forbidden intent WAS observed
//	observed_clean — traffic between the zones WAS observed and none of it
//	                 matched the forbidden intent (e.g. only unscoped ports)
//	not_observed   — NO traffic between the zones was observed; this is NOT
//	                 proof of isolation (a quiet path isn't proven blocked)
//
// "Compliant" is a word this engine never emits — the strongest claim is
// "no violations observed, with the stated coverage".

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

// Verdict classifies one rule's observed state.
type Verdict string

// Verdicts (see the package comment for exact semantics).
const (
	VerdictViolation     Verdict = "violation"
	VerdictObservedClean Verdict = "observed_clean"
	VerdictNotObserved   Verdict = "not_observed"
)

// FlowObs is one observed conversation, normalized from eBPF or flow.
type FlowObs struct {
	Src     string
	Dst     string
	DstPort uint16
	Bytes   uint64
	Source  string // "flow" | "ebpf" — which plane saw it
	At      time.Time
}

// ViolationSample is captured flow evidence for a violation (bounded).
type ViolationSample struct {
	Src     string    `json:"src"`
	Dst     string    `json:"dst"`
	DstPort uint16    `json:"dst_port"`
	Bytes   uint64    `json:"bytes"`
	Source  string    `json:"source"`
	At      time.Time `json:"at"`
	// Flows is set on a sample rebuilt from stored flows after a restart
	// (F43): how many flow records of the conversation it stands for. Bytes is
	// then their total and At the first one's time.
	Flows uint64 `json:"flows,omitempty"`
}

// RuleResult is one rule's validation state for a tenant.
type RuleResult struct {
	Policy      string            `json:"policy"`
	RuleID      string            `json:"rule_id"`
	Description string            `json:"description,omitempty"`
	From        string            `json:"from"`
	To          string            `json:"to"`
	Ports       string            `json:"ports"`
	Frameworks  map[string]string `json:"frameworks,omitempty"`
	Verdict     Verdict           `json:"verdict"`
	// Violations counts forbidden conversations; Samples holds bounded flow
	// evidence (first N) for the audit trail.
	Violations    uint64            `json:"violations"`
	ObservedPairs uint64            `json:"observed_pairs"` // any traffic between the zones (either matched or unscoped)
	Samples       []ViolationSample `json:"samples,omitempty"`
	FirstViolated *time.Time        `json:"first_violated,omitempty"`
	LastViolated  *time.Time        `json:"last_violated,omitempty"`
}

// Coverage states what was actually watched (never claim beyond it).
type Coverage struct {
	FlowObserved bool      `json:"flow_observed"` // any S38 flow records seen
	EBPFObserved bool      `json:"ebpf_observed"` // any S20 eBPF flows seen
	Observations uint64    `json:"observations"`
	ZonesSeen    int       `json:"zones_seen"`  // zones with at least one observed endpoint
	ZonesTotal   int       `json:"zones_total"` // zones declared
	FirstSample  time.Time `json:"first_sample,omitempty"`
	LastSample   time.Time `json:"last_sample,omitempty"`
	Notes        []string  `json:"notes"`
}

// maxSamples bounds per-rule violation evidence.
const maxSamples = 20

// reArmInterval is the default re-alert (renotify) window for a segmentation
// violation. A rule emits at most one signal per interval per tenant: the first
// violation signals immediately, further violations inside the interval are
// suppressed (a persistent breach must not spam a fresh alert on every packet),
// and the next violation observed AFTER the interval re-arms the latch and
// signals again. Without this a breach that recurs days later — after the first
// episode's single signal — would stay silent until the control plane happened
// to restart (the engine is in-RAM; see docs/adr/volatile-stores.md). The gate
// is driven by observed-traffic time (FlowObs.At), mirroring the alert engine's
// RenotifySeconds (internal/alert).
const reArmInterval = 24 * time.Hour

// Engine validates observed traffic against the loaded policies, per tenant.
type Engine struct {
	mu             sync.Mutex
	policies       []Policy
	tenantPolicies map[string][]Policy // immutable tenant storage boundary; nil is legacy single-tenant policy mode
	tenants        map[string]*tenantState
	clock          func() time.Time
	reArm          time.Duration // zero = reArmInterval
	// handover is fixed by EnableRestore (F43): flow-plane observations dated
	// before it come from the flow store through a restore; later ones, and
	// every eBPF observation, are counted live.
	handover time.Time
	// authored are the policies each tenant wrote, version counts their changes, and
	// since is when a tenant's verdicts last started anew (authored.go).
	authored map[string][]Policy
	version  map[string]int
	since    map[string]time.Time
}

type ruleState struct {
	violations    uint64
	observedPairs uint64
	samples       []ViolationSample
	first, last   time.Time
	// lastAlert is the observed-traffic time of the most recent violation signal
	// this rule emitted (zero = never). It latches re-alerts to one per
	// window: a recurrence after the interval re-arms and signals again,
	// so a breach that returns days later is not silently swallowed by a latch
	// that previously only re-armed on an engine rebuild.
	lastAlert time.Time
}

type tenantState struct {
	rules     map[string]*ruleState // policy|rule → state
	zonesSeen map[string]bool
	flowSeen  bool
	ebpfSeen  bool
	count     uint64
	first     time.Time
	last      time.Time
	// restored is what the last restore rebuilt from the flow store. Each
	// restore replaces it whole, so reading the store again never counts an
	// observation twice.
	restored *tenantState
}

// NewEngine builds the validator over loaded policies.
func NewEngine(policies []Policy) *Engine {
	return &Engine{
		policies: append([]Policy(nil), policies...),
		tenants:  map[string]*tenantState{},
		clock:    time.Now,
		authored: map[string][]Policy{},
		version:  map[string]int{},
		since:    map[string]time.Time{},
	}
}

// WithReArm sets the re-alert window (PROBECTL_COMPLIANCE_REALERT), the one the
// gate shared by the replicas uses too. Zero or less keeps the default.
func (e *Engine) WithReArm(window time.Duration) *Engine {
	e.reArm = window
	return e
}

func (e *Engine) reArmWindow() time.Duration {
	if e.reArm > 0 {
		return e.reArm
	}
	return reArmInterval
}

// Policies returns legacy deployment-wide policy names (sorted). Tenant-bound
// engines expose no global set; their readers use PoliciesFor with a tenant.
func (e *Engine) Policies() []string {
	out := make([]string, 0, len(e.policies))
	for _, p := range e.policies {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

func (e *Engine) tenant(id string) *tenantState {
	ts, ok := e.tenants[id]
	if !ok {
		ts = &tenantState{rules: map[string]*ruleState{}, zonesSeen: map[string]bool{}}
		e.tenants[id] = ts
	}
	return ts
}

// Observe validates one conversation and returns violation signals (at most one
// per rule per re-alert window — the signal carries the triggering evidence; the
// full sample trail lives in the results/evidence, and a breach that recurs
// after the interval re-arms the latch and signals again).
func (e *Engine) Observe(tenant string, f FlowObs) []incident.Signal {
	if tenant == "" || f.Src == "" || f.Dst == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	selected := e.policiesFor(tenant)
	if e.tenantPolicies != nil && len(selected) == 0 {
		return nil
	}
	if handover := e.handoverFor(tenant); f.Source != "ebpf" && !handover.IsZero() && f.At.Before(handover) {
		return nil // the flow store holds it, and a restore counts it (F43)
	}
	var sigs []incident.Signal
	for _, hit := range e.apply(e.tenant(tenant), selected, f, 1, f.At, false) {
		// Re-alert latch (time-based re-arm): signal on the first violation
		// and again on any violation observed at least one window after the
		// last signal; suppress recurrences inside the interval so a sustained
		// breach doesn't flap. Counts and samples accrue regardless.
		if hit.st.lastAlert.IsZero() || f.At.Sub(hit.st.lastAlert) >= e.reArmWindow() {
			hit.st.lastAlert = f.At
			sigs = append(sigs, violationSignal(tenant, hit, f))
		}
	}
	return sigs
}

// violationHit is one rule an observation violated.
type violationHit struct {
	policy   string
	rule     Rule
	from, to string
	st       *ruleState
}

// apply folds n observations of one conversation, the first at f.At and the
// last at last, into ts and returns the rules they violated. rebuilt marks
// samples taken from stored flows. The caller holds e.mu or owns ts; apply
// reads no other engine state.
func (e *Engine) apply(ts *tenantState, selected []Policy, f FlowObs, n uint64, last time.Time, rebuilt bool) []violationHit {
	ts.count += n
	if ts.first.IsZero() || f.At.Before(ts.first) {
		ts.first = f.At
	}
	if last.After(ts.last) {
		ts.last = last
	}
	switch f.Source {
	case "ebpf":
		ts.ebpfSeen = true
	default:
		ts.flowSeen = true
	}
	var hits []violationHit
	for _, p := range selected {
		srcZone, srcOK := p.zoneOf(f.Src)
		dstZone, dstOK := p.zoneOf(f.Dst)
		if srcOK {
			ts.zonesSeen[p.Name+"|"+srcZone] = true
		}
		if dstOK {
			ts.zonesSeen[p.Name+"|"+dstZone] = true
		}
		if !srcOK || !dstOK || srcZone == dstZone {
			continue
		}
		observedPair := pairKey(srcZone, dstZone)
		for _, r := range p.Rules {
			if !slices.Contains(r.RulePairs(), observedPair) {
				continue
			}
			st := e.ruleState(ts, p.Name, r.ID)
			st.observedPairs += n
			if !r.portMatch(f.DstPort) {
				continue // traffic between the zones, outside the forbidden scope
			}
			// VIOLATION: declared-forbidden traffic was observed.
			st.recordViolation(f, n, last, rebuilt)
			hits = append(hits, violationHit{policy: p.Name, rule: r, from: srcZone, to: dstZone, st: st})
		}
	}
	return hits
}

// recordViolation counts n violating observations and keeps bounded samples.
func (st *ruleState) recordViolation(f FlowObs, n uint64, last time.Time, rebuilt bool) {
	st.violations += n
	if st.first.IsZero() || f.At.Before(st.first) {
		st.first = f.At
	}
	if last.After(st.last) {
		st.last = last
	}
	if len(st.samples) < maxSamples {
		sample := ViolationSample{Src: f.Src, Dst: f.Dst, DstPort: f.DstPort, Bytes: f.Bytes, Source: f.Source, At: f.At}
		if rebuilt {
			sample.Flows = n
		}
		st.samples = append(st.samples, sample)
	}
}

func violationSignal(tenant string, hit violationHit, f FlowObs) incident.Signal {
	return incident.Signal{
		TenantID: tenant,
		Plane:    "compliance",
		Kind:     "compliance.segmentation_violation",
		Severity: incident.SeverityCritical,
		Title:    fmt.Sprintf("Segmentation violation: %s → %s (%s)", hit.from, hit.to, hit.rule.ID),
		Summary: fmt.Sprintf("policy %s rule %s: observed %s traffic %s → %s (%s, %s), declared forbidden",
			hit.policy, hit.rule.ID, f.Source, f.Src, f.Dst, fmt.Sprintf("port %d", f.DstPort), hit.rule.describePorts()),
		Target: pairKey(hit.from, hit.to),
		Attributes: map[string]string{
			"compliance.policy":   hit.policy,
			"compliance.rule":     hit.rule.ID,
			"compliance.from":     hit.from,
			"compliance.to":       hit.to,
			"compliance.src":      f.Src,
			"compliance.dst":      f.Dst,
			"compliance.dst_port": fmt.Sprintf("%d", f.DstPort),
			"compliance.source":   f.Source,
		},
		OccurredAt: f.At,
	}
}

func (e *Engine) ruleState(ts *tenantState, policy, rule string) *ruleState {
	key := policy + "|" + rule
	st, ok := ts.rules[key]
	if !ok {
		st = &ruleState{}
		ts.rules[key] = st
	}
	return st
}

// Snapshot returns the tenant's rule verdicts and coverage at one observation
// boundary. Callers can serialize the copies without holding the ingest lock.
func (e *Engine) Snapshot(tenant string) ([]RuleResult, Coverage) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.resultsLocked(tenant), e.coverageLocked(tenant)
}

// Results returns the tenant's per-rule validation results (sorted).
func (e *Engine) Results(tenant string) []RuleResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.resultsLocked(tenant)
}

func (e *Engine) resultsLocked(tenant string) []RuleResult {
	ts := e.viewLocked(tenant)

	// Keep the JSON contract stable for an enabled validator with zero declared
	// policies. A nil slice serializes as null, while API clients are promised an
	// array and need to be able to render the honest no-policies state.
	out := make([]RuleResult, 0)
	for _, p := range e.policiesFor(tenant) {
		for _, r := range p.Rules {
			st := e.ruleState(ts, p.Name, r.ID)
			res := RuleResult{
				Policy:      p.Name,
				RuleID:      r.ID,
				Description: r.Description,
				From:        r.From,
				To:          r.To,
				Ports:       r.describePorts(),
				Frameworks:  maps.Clone(r.Frameworks),
				Violations:  st.violations,
				// observedPairs counts conversations between the zones in the
				// rule's direction(s), whether or not they hit the forbidden scope.
				ObservedPairs: st.observedPairs,
				Samples:       append([]ViolationSample(nil), st.samples...),
			}
			switch {
			case st.violations > 0:
				res.Verdict = VerdictViolation
				f, l := st.first, st.last
				res.FirstViolated, res.LastViolated = &f, &l
			case st.observedPairs > 0:
				res.Verdict = VerdictObservedClean
			default:
				res.Verdict = VerdictNotObserved // NOT proof of isolation
			}
			out = append(out, res)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Policy != out[j].Policy {
			return out[i].Policy < out[j].Policy
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func (e *Engine) coverageLocked(tenant string) Coverage {
	ts := e.viewLocked(tenant)

	zonesTotal := 0
	zonesSeen := 0
	for _, p := range e.policiesFor(tenant) {
		zonesTotal += len(p.Zones)
		for _, z := range p.Zones {
			if ts.zonesSeen[p.Name+"|"+z.Name] {
				zonesSeen++
			}
		}
	}
	c := Coverage{
		FlowObserved: ts.flowSeen,
		EBPFObserved: ts.ebpfSeen,
		Observations: ts.count,
		ZonesSeen:    zonesSeen,
		ZonesTotal:   zonesTotal,
		FirstSample:  ts.first,
		LastSample:   ts.last,
	}
	if e.tenantPolicies != nil && len(e.policiesFor(tenant)) == 0 {
		c.Notes = append(c.Notes, "no segmentation policy is declared for this tenant")
	}
	if e.tenant(tenant).restored != nil {
		c.Notes = append(c.Notes, fmt.Sprintf("flow-plane observations before %s were rebuilt from the flow store after a restart or a policy change (up to %d days back); eBPF observations count from then",
			e.handoverFor(tenant).UTC().Format(time.RFC3339), int(restoreLookback/(24*time.Hour))))
	}
	if !ts.flowSeen {
		c.Notes = append(c.Notes, "no flow-plane records observed — device-path traffic is invisible")
	}
	if !ts.ebpfSeen {
		c.Notes = append(c.Notes, "no eBPF-plane flows observed — host-level traffic is invisible")
	}
	if zonesSeen < zonesTotal {
		c.Notes = append(c.Notes, fmt.Sprintf("%d of %d declared zones have observed endpoints — quiet zones are NOT proven isolated", zonesSeen, zonesTotal))
	}
	c.Notes = append(c.Notes, "verdicts cover OBSERVED traffic only; absence of traffic is not proof of blocking")
	return c
}
