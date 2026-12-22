// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

const agentCoverageFreshness = 5 * time.Minute

const (
	cadenceMinimumWindow     = 5 * time.Minute
	cadenceMaximumWindow     = 24 * time.Hour
	cadenceWindowIntervals   = 6
	cadenceMinimumRoundCount = 3
)

type coverageNextAction struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Href  string `json:"href"`
}

// executionCadenceReceipt is read-only evidence about locally observed probe
// execution. CurrentAssignmentVerified is deliberately always false: the
// control plane does not push or read the agent's local YAML, so an exact result
// proves past execution, not that the assignment remains installed now.
type executionCadenceReceipt struct {
	State                     string `json:"state"`
	Reason                    string `json:"reason"`
	Attribution               string `json:"attribution"`
	ConfiguredIntervalSeconds int    `json:"configured_interval_seconds"`
	WindowSeconds             int    `json:"window_seconds"`
	ExpectedRounds            int    `json:"expected_rounds"`
	ObservedRounds            int    `json:"observed_rounds"`
	MissedRounds              int    `json:"missed_rounds"`
	MaxGapSeconds             int    `json:"max_gap_seconds"`
	ObservedAgentCount        int    `json:"observed_agent_count"`
	HistoryComplete           bool   `json:"history_complete"`
	CurrentAssignmentVerified bool   `json:"current_assignment_verified"`
}

// coverageMatrixItem is one enabled test at one operator-declared site/region.
// A missing compatible agent deliberately remains a row with zero vantages and
// status=uncovered; it is never collapsed into a misleading healthy zero.
type coverageMatrixItem struct {
	TestID                  string                  `json:"test_id"`
	TestName                string                  `json:"test_name"`
	Region                  string                  `json:"region"`
	Site                    string                  `json:"site"`
	AgentReadiness          string                  `json:"agent_readiness"`
	AgentCount              int                     `json:"agent_count"`
	ReadyAgentCount         int                     `json:"ready_agent_count"`
	ProbeFamily             string                  `json:"probe_family"`
	Target                  string                  `json:"target"`
	LastEvidenceAt          *time.Time              `json:"last_evidence_at,omitempty"`
	IndependentVantageCount int                     `json:"independent_vantage_count"`
	StaleAfterSeconds       int                     `json:"stale_after_seconds"`
	Status                  string                  `json:"status"`
	ExecutionCadence        executionCadenceReceipt `json:"execution_cadence"`
	NextAction              *coverageNextAction     `json:"next_action,omitempty"`
}

type coverageGroup struct {
	item            coverageMatrixItem
	intervalSeconds int
	evidenceIDs     map[string]struct{}
	agentIDs        map[string]struct{}
}

type coverageEvidenceReader interface {
	Snapshot(context.Context, tenancy.Scope) (store.CoverageEvidenceSnapshot, error)
}

// readAsDefined shows an agent test's evidence under the test's own
// definition. The test names agents, while each measurement names what it did:
// an ICMP echo to the address the peer advertises now. Without this the matrix
// called a test uncovered that two agents ran every 30 seconds (DPR-1123). Only
// an agent the test names is a candidate for it, and the result must carry the
// test's own ID.
func readAsDefined(candidates []store.CoverageCandidate, results []ResultView) []ResultView {
	named := map[string]string{} // test ID + agent ID to the test's target
	for _, c := range candidates {
		if c.ProbeFamily == testspec.AgentType && c.AgentID != "" {
			named[c.TestID+"\x00"+c.AgentID] = c.Target
		}
	}
	if len(named) == 0 {
		return results
	}
	out := slices.Clone(results)
	for i := range out {
		if target, ok := named[out[i].Attributes[otel.AttrTestID]+"\x00"+out[i].AgentID]; ok {
			out[i].Type, out[i].Target = testspec.AgentType, target
		}
	}
	return out
}

func buildCoverageMatrix(
	candidates []store.CoverageCandidate,
	results []ResultView,
	recent []ResultView,
	recentIncompleteThrough time.Time,
	evidenceRunning bool,
	evidenceTruncated bool,
	now time.Time,
) []coverageMatrixItem {
	exactEvidence := make(map[string]ResultView, len(results))
	legacyEvidence := make(map[string]ResultView, len(results))
	for _, result := range results {
		if testID := result.Attributes[otel.AttrTestID]; testID != "" {
			key := testID + "\x00" + result.AgentID
			if previous, ok := exactEvidence[key]; !ok || result.ObservedAt.After(previous.ObservedAt) {
				exactEvidence[key] = result
			}
			continue
		}
		key := result.Type + "\x00" + result.Target + "\x00" + result.AgentID
		if previous, ok := legacyEvidence[key]; !ok || result.ObservedAt.After(previous.ObservedAt) {
			legacyEvidence[key] = result
		}
	}

	groups := map[string]*coverageGroup{}
	for _, candidate := range candidates {
		key := candidate.TestID + "\x00" + candidate.Region + "\x00" + candidate.Site
		group, ok := groups[key]
		if !ok {
			staleAfter := max(candidate.IntervalSeconds*3, int((5 * time.Minute).Seconds()))
			group = &coverageGroup{
				item: coverageMatrixItem{
					TestID: candidate.TestID, TestName: candidate.TestName,
					Region: candidate.Region, Site: candidate.Site,
					ProbeFamily: candidate.ProbeFamily, Target: candidate.Target,
					AgentReadiness: "unavailable", StaleAfterSeconds: staleAfter,
					Status: "uncovered",
				},
				intervalSeconds: candidate.IntervalSeconds,
				evidenceIDs:     map[string]struct{}{},
				agentIDs:        map[string]struct{}{},
			}
			groups[key] = group
		}
		if candidate.AgentID == "" {
			continue
		}
		group.agentIDs[candidate.AgentID] = struct{}{}
		if !candidate.EvidenceOnly {
			group.item.AgentCount++
			if candidate.AgentStatus == "online" && candidate.LastSeenAt != nil &&
				!candidate.LastSeenAt.Before(now.Add(-agentCoverageFreshness)) {
				group.item.ReadyAgentCount++
			}
		}
		result, ok := exactEvidence[candidate.TestID+"\x00"+candidate.AgentID]
		if ok && (result.Type != candidate.ProbeFamily || result.Target != candidate.Target) {
			ok = false
		}
		if !ok && !candidate.EvidenceOnly {
			result, ok = legacyEvidence[candidate.ProbeFamily+"\x00"+candidate.Target+"\x00"+candidate.AgentID]
		}
		if !ok {
			continue
		}
		// Historical evidence still explains the last observation, but each
		// vantage must be individually fresh to establish current redundancy.
		if !result.ObservedAt.Before(now.Add(-time.Duration(group.item.StaleAfterSeconds) * time.Second)) {
			group.evidenceIDs[candidate.AgentID] = struct{}{}
		}
		if group.item.LastEvidenceAt == nil || result.ObservedAt.After(*group.item.LastEvidenceAt) {
			at := result.ObservedAt
			group.item.LastEvidenceAt = &at
		}
	}

	items := make([]coverageMatrixItem, 0, len(groups))
	for _, group := range groups {
		item := group.item
		item.ExecutionCadence = buildExecutionCadence(
			item.TestID,
			item.ProbeFamily,
			item.Target,
			group.intervalSeconds,
			group.agentIDs,
			recent,
			recentIncompleteThrough,
			evidenceRunning,
			now,
		)
		item.IndependentVantageCount = len(group.evidenceIDs)
		switch {
		case item.AgentCount == 0 || item.ReadyAgentCount == 0:
			item.AgentReadiness = "unavailable"
		case item.ReadyAgentCount < item.AgentCount:
			item.AgentReadiness = "degraded"
		default:
			item.AgentReadiness = "ready"
		}
		switch {
		case item.LastEvidenceAt == nil && evidenceTruncated && len(group.agentIDs) > 0:
			item.Status = "unknown"
		case item.LastEvidenceAt == nil:
			item.Status = "uncovered"
		case item.LastEvidenceAt == nil ||
			item.LastEvidenceAt.Before(now.Add(-time.Duration(item.StaleAfterSeconds)*time.Second)):
			item.Status = "stale"
		case item.IndependentVantageCount == 1:
			item.Status = "non_redundant"
		default:
			item.Status = "covered"
		}
		if item.Status != "covered" {
			switch {
			case item.AgentCount == 0 || item.AgentReadiness == "unavailable":
				item.NextAction = &coverageNextAction{
					Kind: "enroll_vantage", Label: "Enroll or restore a vantage", Href: "/admin",
				}
			case item.Status == "stale" || item.Status == "uncovered" || item.Status == "unknown":
				item.NextAction = &coverageNextAction{
					Kind: "inspect_test", Label: "Inspect test and result delivery",
					Href: "/targets?test_id=" + url.QueryEscape(item.TestID) + "#tests",
				}
			default:
				item.NextAction = &coverageNextAction{
					Kind: "author_test", Label: "Author another test", Href: "/targets?create=test",
				}
			}
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Status != items[j].Status {
			return coverageStatusRank(items[i].Status) < coverageStatusRank(items[j].Status)
		}
		if items[i].Region != items[j].Region {
			return items[i].Region < items[j].Region
		}
		if items[i].Site != items[j].Site {
			return items[i].Site < items[j].Site
		}
		return items[i].TestID < items[j].TestID
	})
	return items
}

func buildExecutionCadence(
	testID, probeFamily, target string,
	intervalSeconds int,
	agentIDs map[string]struct{},
	recent []ResultView,
	recentIncompleteThrough time.Time,
	evidenceRunning bool,
	now time.Time,
) executionCadenceReceipt {
	window := time.Duration(intervalSeconds*cadenceWindowIntervals) * time.Second
	if window < cadenceMinimumWindow {
		window = cadenceMinimumWindow
	}
	if window > cadenceMaximumWindow {
		window = cadenceMaximumWindow
	}
	receipt := executionCadenceReceipt{
		State:                     "unknown",
		Reason:                    "evidence_unwired",
		Attribution:               "none",
		ConfiguredIntervalSeconds: intervalSeconds,
		WindowSeconds:             int(window.Seconds()),
		CurrentAssignmentVerified: false,
	}
	if !evidenceRunning {
		return receipt
	}
	cutoff := now.Add(-window)
	receipt.HistoryComplete = recentIncompleteThrough.IsZero() || recentIncompleteThrough.Before(cutoff)

	byAgent := make(map[string][]ResultView)
	legacyMatch := false
	futureEvidence := false
	definitionMismatch := false
	for _, result := range recent {
		if _, candidate := agentIDs[result.AgentID]; !candidate {
			continue
		}
		resultTestID := result.Attributes[otel.AttrTestID]
		if resultTestID == "" {
			if result.Type == probeFamily && result.Target == target {
				legacyMatch = true
			}
			continue
		}
		if resultTestID != testID {
			continue
		}
		receipt.Attribution = "exact_test_id"
		if result.ObservedAt.After(now) {
			futureEvidence = true
			continue
		}
		if result.Type != probeFamily || result.Target != target {
			definitionMismatch = true
			continue
		}
		byAgent[result.AgentID] = append(byAgent[result.AgentID], result)
	}
	if futureEvidence {
		receipt.Reason = "future_evidence_timestamp"
		return receipt
	}
	if definitionMismatch {
		receipt.Reason = "definition_mismatch"
		return receipt
	}
	if len(byAgent) == 0 {
		if legacyMatch {
			receipt.Reason = "legacy_or_unattributed_evidence"
			return receipt
		}
		if !receipt.HistoryComplete {
			receipt.Reason = "history_truncated"
			return receipt
		}
		receipt.State = "never_observed"
		receipt.Reason = "no_exact_test_evidence"
		return receipt
	}

	interval := time.Duration(intervalSeconds) * time.Second
	if interval <= 0 {
		receipt.Reason = "invalid_configured_interval"
		return receipt
	}
	grace := interval / 2
	if grace < 5*time.Second {
		grace = 5 * time.Second
	}
	seenResults := make(map[string]struct{})
	intervalMismatch := false
	missingScheduleMetadata := false
	maxGap := time.Duration(0)

	for agentID, agentResults := range byAgent {
		sort.Slice(agentResults, func(i, j int) bool {
			return agentResults[i].ObservedAt.Before(agentResults[j].ObservedAt)
		})
		receipt.ObservedAgentCount++
		inWindow := make([]ResultView, 0, len(agentResults))
		var lastBeforeWindow *ResultView
		for i := range agentResults {
			result := agentResults[i]
			key := result.ResultID
			if key == "" {
				key = agentID + "\x00" + result.ObservedAt.UTC().Format(time.RFC3339Nano)
			} else {
				key = agentID + "\x00" + key
			}
			if _, duplicate := seenResults[key]; duplicate {
				continue
			}
			seenResults[key] = struct{}{}
			if result.ObservedAt.Before(cutoff) {
				priorResult := result
				lastBeforeWindow = &priorResult
				continue
			}
			inWindow = append(inWindow, result)
		}

		// Only the requested window plus its nearest preceding exact row can
		// describe this receipt. Older retained rows belong to earlier windows;
		// stale interval metadata there must not poison current cadence truth.
		relevant := inWindow
		if lastBeforeWindow != nil {
			relevant = make([]ResultView, 0, len(inWindow)+1)
			relevant = append(relevant, *lastBeforeWindow)
			relevant = append(relevant, inWindow...)
		}
		for _, result := range relevant {
			reported, err := strconv.ParseFloat(result.Attributes[otel.AttrTestInterval], 64)
			if err != nil || reported <= 0 {
				missingScheduleMetadata = true
				continue
			}
			if math.Abs(reported-float64(intervalSeconds)) > 0.001 {
				intervalMismatch = true
			}
		}

		receipt.ObservedRounds += len(inWindow)
		var previous time.Time
		if lastBeforeWindow != nil {
			previous = lastBeforeWindow.ObservedAt
			if previous.Before(cutoff) {
				previous = cutoff
			}
		}
		for _, result := range inWindow {
			if !previous.IsZero() {
				gap := result.ObservedAt.Sub(previous)
				maxGap = max(maxGap, gap)
				receipt.MissedRounds += missedCadenceRounds(gap, interval, grace)
			}
			previous = result.ObservedAt
		}
		if previous.IsZero() {
			// Exact evidence exists but nothing landed inside this bounded
			// window. Count only the configured window, not the unbounded age
			// since the historical observation.
			previous = cutoff
		}
		tail := now.Sub(previous)
		maxGap = max(maxGap, tail)
		receipt.MissedRounds += missedCadenceRounds(tail, interval, grace)
	}

	if intervalMismatch {
		receipt.MissedRounds = 0
		receipt.Reason = "interval_mismatch"
		return receipt
	}
	if missingScheduleMetadata {
		receipt.MissedRounds = 0
		receipt.Reason = "legacy_schedule_metadata"
		return receipt
	}
	receipt.MaxGapSeconds = int(math.Ceil(maxGap.Seconds()))
	receipt.ExpectedRounds = receipt.ObservedRounds + receipt.MissedRounds
	switch {
	case receipt.MissedRounds > 0:
		receipt.State = "gaps_observed"
		receipt.Reason = "missed_rounds"
	case !receipt.HistoryComplete:
		receipt.Reason = "history_truncated"
	case receipt.ObservedRounds < cadenceMinimumRoundCount:
		receipt.Reason = "insufficient_history"
	default:
		receipt.State = "on_cadence"
		receipt.Reason = "on_cadence"
	}
	return receipt
}

func missedCadenceRounds(gap, interval, grace time.Duration) int {
	if gap <= grace || interval <= 0 {
		return 0
	}
	adjusted := gap - grace
	if adjusted <= 0 {
		return 0
	}
	rounds := int((adjusted - time.Nanosecond) / interval)
	return max(rounds, 0)
}

func coverageStatusRank(status string) int {
	switch status {
	case "unknown":
		return 0
	case "uncovered":
		return 1
	case "stale":
		return 2
	case "non_redundant":
		return 3
	default:
		return 4
	}
}

// handleCoverageMatrix serves a bounded, read-only, tenant-local view. The
// caller needs both test.read (route gate) and agent.read because a row combines
// test definitions with agent placement/readiness metadata.
func (s *Server) handleCoverageMatrix(w http.ResponseWriter, r *http.Request) error {
	principal := auth.PrincipalFrom(r.Context())
	if principal == nil {
		return apierror.Unauthorized("authentication required")
	}
	// A row joins agent placement/readiness onto the route's test.read, so
	// agent.read is required too — through the ABAC chokepoint, not a raw
	// Permissions map read, so a deny policy on agent.read is honored and audited
	// (docs/guardrails.md G7-5).
	if err := s.authorize(r.Context(), principal, permAgentRead, auth.RBACGlobal, nil); err != nil {
		return err
	}
	tenantID, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	limit := intQuery(r, "limit", store.DefaultCoverageCandidateLimit)
	if limit <= 0 || limit > store.DefaultCoverageCandidateLimit {
		limit = store.DefaultCoverageCandidateLimit
	}

	if s.coverageEvidence == nil {
		return apierror.Unavailable("coverage evidence store is not configured")
	}
	results := []ResultView{}
	recent := []ResultView{}
	var recentIncompleteThrough time.Time
	var evidenceTruncated bool
	evidenceRunning := true

	var candidates []store.CoverageCandidate
	if err := tenancy.InTenantReadSnapshot(tenancy.WithTenant(r.Context(), tenancy.ID(tenantID)), s.pool,
		func(ctx context.Context, scope tenancy.Scope) error {
			snapshot, readErr := s.coverageEvidence.Snapshot(ctx, scope)
			if readErr != nil {
				return readErr
			}
			results = coverageObservationViews(snapshot.Latest)
			recent = coverageObservationViews(snapshot.Recent)
			recentIncompleteThrough = snapshot.IncompleteThrough
			evidenceTruncated = snapshot.LatestTruncated
			rows, queryErr := (store.Agents{}).CoverageCandidates(ctx, scope, limit+1, coverageEvidenceRefs(results, recent)...)
			candidates = rows
			return queryErr
		}); err != nil {
		return apierror.Unavailable("coverage evidence store is unavailable").Wrap(err)
	}
	truncated := len(candidates) > limit
	if truncated {
		candidates = candidates[:limit]
	}
	now := time.Now().UTC()
	items := buildCoverageMatrix(
		candidates,
		readAsDefined(candidates, results),
		readAsDefined(candidates, recent),
		recentIncompleteThrough,
		evidenceRunning,
		evidenceTruncated,
		now,
	)
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "as_of": now, "evidence_running": evidenceRunning,
		"candidate_limit": limit, "truncated": truncated,
		"evidence_truncated": evidenceTruncated,
	})
	return nil
}

// WithCoverageEvidence enables the durable tenant-scoped coverage read model.
func (s *Server) WithCoverageEvidence() *Server {
	s.coverageEvidence = &store.CoverageEvidenceRecords{}
	return s
}

func coverageObservationViews(observations []store.CoverageObservation) []ResultView {
	out := make([]ResultView, 0, len(observations))
	for _, o := range observations {
		out = append(out, ResultView{
			ResultID: o.ResultID, AgentID: o.AgentID, Type: o.ProbeFamily,
			Target: o.Target, ObservedAt: o.ObservedAt.UTC(),
			Attributes: map[string]string{
				otel.AttrTestID: o.TestID, otel.AttrTestInterval: o.IntervalSeconds,
			},
		})
	}
	return out
}

// coverageEvidenceRefs keeps evidence discovery bounded by the already bounded
// tenant-local result snapshots. Ownership and definition matching are checked
// again by the relational query; observed identifiers confer no access.
func coverageEvidenceRefs(snapshots ...[]ResultView) []store.CoverageEvidence {
	seen := map[store.CoverageEvidence]struct{}{}
	refs := []store.CoverageEvidence{}
	for _, results := range snapshots {
		for _, result := range results {
			testID := result.Attributes[otel.AttrTestID]
			if testID == "" || result.AgentID == "" {
				continue
			}
			ref := store.CoverageEvidence{TestID: testID, AgentID: result.AgentID, ProbeFamily: result.Type, Target: result.Target}
			if _, ok := seen[ref]; ok {
				continue
			}
			seen[ref] = struct{}{}
			refs = append(refs, ref)
		}
	}
	return refs
}
