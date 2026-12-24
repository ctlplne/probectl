// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Planner turns a natural-language Question into a set of typed S23 queries. It
// is DELIBERATELY deterministic probectl code, not the model: the model never
// decides what to fetch, so untrusted question or evidence text can never widen
// the query scope. The planned queries still run through the S23 engine, which
// enforces the tenant boundary first, then RBAC — the planner cannot bypass it.
type Planner interface {
	Plan(q Question) []Query
}

const MaxInvestigationSteps = 5

const (
	InvestigationPlanned = "planned"
	InvestigationQueried = "queried"
	InvestigationSkipped = "skipped"
	InvestigationBlocked = "blocked"
)

// InvestigationStep is one bounded, read-only step the assistant will take (or
// explain why it could not take) during RCA. It is a plan receipt, not a model
// tool call: every step maps to a typed Query that still runs through tenant
// first, then RBAC.
type InvestigationStep struct {
	Step          int               `json:"step"`
	Domain        Domain            `json:"domain"`
	Goal          string            `json:"goal"`
	Selector      map[string]string `json:"selector,omitempty"`
	NodeID        string            `json:"node_id,omitempty"`
	WindowStart   time.Time         `json:"window_start,omitempty"`
	WindowEnd     time.Time         `json:"window_end,omitempty"`
	Limit         int               `json:"limit"`
	ReadOnly      bool              `json:"read_only"`
	Status        string            `json:"status"`
	Reason        string            `json:"reason,omitempty"`
	EvidenceCount int               `json:"evidence_count,omitempty"`
	Truncated     bool              `json:"truncated,omitempty"`
}

type investigationPlanner interface {
	InvestigationPlan(q Question, queries []Query) []InvestigationStep
}

// Question is a natural-language RCA request. Subject optionally pins the entity
// (target host/IP/URL, prefix, node); when empty the planner extracts one from
// the text. Range bounds the evidence window (default: the last hour).
type Question struct {
	Text    string
	Subject map[string]string
	Range   TimeRange
}

// HeuristicPlanner is the PR1 deterministic planner: it pins the subject and a
// time window, then selects which planes to gather from based on the question's
// language. PR2+ may add model-assisted planning behind the same S23 boundary.
type HeuristicPlanner struct{}

var (
	reLatestIncident = regexp.MustCompile(`\b(?:latest|most recent) incident\b`)
	reCIDR           = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}\b`)
	reIP             = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	reURL            = regexp.MustCompile(`https?://[^\s]+`)
	reHost           = regexp.MustCompile(`\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\b`)
)

// Plan extracts the subject + window, picks the relevant planes, and emits one
// query per plane (topology only when there's a subject to anchor it, so an
// answer never dumps the whole graph).
func (HeuristicPlanner) Plan(q Question) []Query {
	subject := extractSubject(q)
	r := planRange(q.Range)
	text := strings.ToLower(q.Text)
	want := selectDomains(text)
	// What made one thing slow is as often a release or a route as what broke it. Without an
	// address every change of the day would be a suspect, so then only the words decide.
	if want[DomainMetrics] && (subject["target"] != "" || subject["prefix"] != "") {
		want[DomainEvents] = true
	}
	// Resolve the shipped latest-incident question within the authorized entity
	// source, not by ranking unrelated tenant-wide changes or metrics.
	if subject["incident_id"] == "" && subject["target"] == "" && subject["prefix"] == "" && subject["node"] == "" &&
		reLatestIncident.MatchString(text) {
		subject["latest_incident"] = "true"
		want = map[Domain]bool{DomainEntities: true}
	}
	// A copied incident reference is an authorization-sensitive anchor. When it
	// is the only anchor, resolve it solely through the tenant-scoped incident
	// source; broad metrics/events reads could otherwise return unrelated
	// same-tenant evidence for a stale or foreign incident ID.
	if subject["incident_id"] != "" && subject["target"] == "" && subject["prefix"] == "" && subject["node"] == "" {
		want = map[Domain]bool{DomainEntities: true}
	}

	if id, selected := q.Subject["path_test_id"]; selected {
		subject["path_test_id"] = id
		want = map[Domain]bool{DomainMetrics: true}
	}

	queries := make([]Query, 0, len(want))
	for _, d := range allDomains {
		if !want[d] {
			continue
		}
		query := Query{Domain: d, Selector: subject, Range: r, Limit: 50}
		if d == DomainTopology {
			query.NodeID = subject["node"]
			if query.NodeID == "" && subject["target"] != "" {
				query.NodeID = "service:" + subject["target"]
			}
			if query.NodeID == "" && subject["prefix"] != "" {
				query.NodeID = "prefix:" + subject["prefix"]
			}
			if query.NodeID == "" {
				continue // no anchor — skip rather than dump every node
			}
		}
		queries = append(queries, query)
	}
	return queries
}

// InvestigationPlan explains the deterministic plan in operator-readable steps.
// It is capped even if a future planner emits more queries: this is an advisor,
// not an unbounded agent loop.
func (HeuristicPlanner) InvestigationPlan(_ Question, queries []Query) []InvestigationStep {
	limit := len(queries)
	if limit > MaxInvestigationSteps {
		limit = MaxInvestigationSteps
	}
	steps := make([]InvestigationStep, 0, limit)
	for i := 0; i < limit; i++ {
		q := queries[i]
		steps = append(steps, InvestigationStep{
			Step:        i + 1,
			Domain:      q.Domain,
			Goal:        investigationGoal(q),
			Selector:    copySelector(q.Selector),
			NodeID:      q.NodeID,
			WindowStart: q.Range.Start,
			WindowEnd:   q.Range.End,
			Limit:       q.Limit,
			ReadOnly:    true,
			Status:      InvestigationPlanned,
		})
	}
	return steps
}

func defaultInvestigationPlan(queries []Query) []InvestigationStep {
	return HeuristicPlanner{}.InvestigationPlan(Question{}, queries)
}

func investigationGoal(q Query) string {
	switch q.Domain {
	case DomainEntities:
		return "Check correlated incidents and their already-stitched cross-plane signals."
	case DomainEvents:
		return "Check change, routing, flow, threat, and event-plane records near the question window."
	case DomainMetrics:
		return "Check tenant-scoped metrics for symptoms, baselines, and SLO pressure."
	case DomainTopology:
		return "Check anchored topology or path context without dumping the whole graph."
	default:
		return "Check tenant-scoped evidence for this domain."
	}
}

func copySelector(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// extractSubject prefers an explicit subject, else pulls the first URL / CIDR /
// IP / hostname out of the question text.
func extractSubject(q Question) map[string]string {
	subj := map[string]string{}
	for k, v := range q.Subject {
		if v != "" {
			subj[k] = v
		}
	}
	if subj["target"] == "" && subj["prefix"] == "" && subj["node"] == "" {
		text := q.Text
		switch {
		case reURL.FindString(text) != "":
			subj["target"] = reURL.FindString(text)
		case reCIDR.FindString(text) != "":
			subj["prefix"] = reCIDR.FindString(text)
		case reIP.FindString(text) != "":
			subj["target"] = reIP.FindString(text)
		case reHost.FindString(strings.ToLower(text)) != "":
			subj["target"] = reHost.FindString(strings.ToLower(text))
		}
	}
	// DPR-069: signals carry the host (server.address), so a URL subject —
	// the natural thing to paste from a test definition — matched nothing.
	subj["target"] = subjectHost(subj["target"])
	return subj
}

// subjectHost reduces a URL or host:port target to the host the signals are
// keyed by; anything else is returned unchanged.
func subjectHost(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil && h != "" {
		return h
	}
	return t
}

// planRange defaults to the last hour ending now, and to the last day for
// changes: what someone changed this morning can break a service this afternoon.
// It does not invent a topology
// snapshot timestamp: zero At means "latest graph", while an explicit At keeps
// historical/as-of topology queries precise.
func planRange(r TimeRange) TimeRange {
	now := time.Now()
	if r.Start.IsZero() && r.End.IsZero() {
		r.End = now
		r.Start = now.Add(-time.Hour)
		if r.changeStart.IsZero() {
			r = r.WithChangeStart(now.Add(-24 * time.Hour))
		}
	}
	return r
}

// selectDomains picks the planes to gather from based on the question's language.
// Entities (incidents) are always included — they are the richest RCA evidence —
// and an unspecific question broadens across planes.
func selectDomains(text string) map[Domain]bool {
	want := map[Domain]bool{DomainEntities: true}
	if containsAny(text, "slow", "latency", "loss", "jitter", "throughput", "degrad", "timeout", "down", "unreachable", "perf", "packet") {
		want[DomainMetrics] = true
		want[DomainTopology] = true
	}
	if containsAny(text, "route", "routing", "bgp", "hijack", "withdraw", "origin", "peer", "announce", "prefix") {
		want[DomainEvents] = true
		want[DomainTopology] = true
	}
	if containsAny(text, "change", "deploy", "release", "rollout", "config", "commit", "push") {
		want[DomainEvents] = true
	}
	if containsAny(text, "threat", "tls", "cert", "security", "anomal", "scan", "exfil", "malware") {
		want[DomainEvents] = true
	}
	if containsAny(text, "topolog", "path", "depend", "upstream", "downstream", "neighbor", "reach") {
		want[DomainTopology] = true
	}
	if len(want) == 1 { // only entities matched → broaden
		want[DomainMetrics] = true
		want[DomainEvents] = true
		want[DomainTopology] = true
	}
	return want
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
