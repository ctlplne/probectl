// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/lifecycle"
)

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func testFleet(n int, version string) []FleetAgent {
	fleet := make([]FleetAgent, 0, n)
	for i := 0; i < n; i++ {
		fleet = append(fleet, FleetAgent{
			ID:       agentID(i),
			TenantID: "t1",
			Version:  version,
			LastSeen: t0,
		})
	}
	return fleet
}

func agentID(i int) string { return "agent-" + string(rune('a'+i/26)) + string(rune('a'+i%26)) }

func goodArtifact() VerifiedArtifact {
	return VerifiedArtifact{
		Version:    "v0.2.0",
		Digest:     "sha256:abababababababababababababababababababababababababababababababab",
		Method:     "cosign verify ghcr.io/ctlplne/probectl-ebpf-agent@sha256:abababababababababababababababababababababababababababababababab",
		VerifiedBy: "ops@example.com",
	}
}

func mustPlan(t *testing.T, fleet []FleetAgent) *RolloutPlan {
	t.Helper()
	p, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNativeEndpointRolloutRequiresAnApplyingWaveAndExactExecutable(t *testing.T) {
	target := goodArtifact()
	target.Method = "cosign verify-blob package.msi"
	target.Endpoint = &EndpointArtifact{
		Platform: "windows/amd64", ExecutableIdentity: "sha256:" + strings.Repeat("d", 64),
	}
	fleet := testFleet(3, "v0.1.0")
	fleet[0].EndpointPlatform = "windows/amd64"
	fleet[1].EndpointPlatform = "darwin/arm64"
	// The device already on the expected code skips the wave even though its
	// installation package and executable are different files.
	fleet[2].Version = target.Version
	fleet[2].EndpointPlatform = target.Endpoint.Platform
	fleet[2].ExecutableIdentity = target.Endpoint.ExecutableIdentity
	fleet[2].ExecutableMeasuredAt = t0
	invalid := target
	invalid.Endpoint = &EndpointArtifact{Platform: target.Endpoint.Platform, ExecutableIdentity: target.Digest}
	if _, err := PlanRolloutAt(fleet, invalid, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), t0); err == nil {
		t.Fatal("planning accepted the installer hash as the executable identity")
	}
	plan, err := PlanRolloutAt(fleet, target, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Waves) != 1 || len(plan.Waves[0].AgentIDs) != 1 || plan.Waves[0].AgentIDs[0] != fleet[0].ID {
		t.Fatal("the native package must plan only its target platform and outdated code", plan.Waves)
	}
	if _, ok := plan.ReleasedEndpointArtifact(fleet[0].ID, "windows/amd64", t0); ok {
		t.Fatal("a pending wave offered its package before approval")
	}
	if _, err := plan.Advance(t0); err != nil {
		t.Fatal(err)
	}
	if _, ok := plan.ReleasedEndpointArtifact(fleet[1].ID, "windows/amd64", t0); ok {
		t.Fatal("a device outside the applying wave obtained an offer")
	}
	if _, ok := plan.ReleasedEndpointArtifact(fleet[0].ID, "windows/arm64", t0); ok {
		t.Fatal("the device resolved an offer for the wrong architecture")
	}
	offer, ok := plan.ReleasedEndpointArtifact(fleet[0].ID, "windows/amd64", t0)
	if !ok || offer.Digest != target.Digest || offer.Endpoint.ExecutableIdentity != target.Endpoint.ExecutableIdentity {
		t.Fatal("the applying wave did not release its exact package and executable")
	}
	offer.Endpoint.ExecutableIdentity = "altered"
	if _, ok := plan.ReleasedEndpointArtifact(fleet[0].ID, "windows/amd64", t0.Add(plan.VerifyWindow)); ok {
		t.Fatal("an expired rollout offer was resolved")
	}
	fleet[0].Version = target.Version
	fleet[0].Images = []string{target.Digest}
	fleet[0].ExecutableIdentity = target.Digest
	fleet[0].ExecutableMeasuredAt = t0.Add(time.Second)
	fleet[0].LastSeen = t0.Add(time.Second)
	if complete, err := plan.Verify(fleet, t0.Add(2*time.Second)); err != nil || complete || len(plan.Stragglers) != 1 {
		t.Fatal("a copied package digest verified the running executable", complete, err)
	}
	fleet[0].ExecutableIdentity = target.Endpoint.ExecutableIdentity
	fleet[0].ExecutableMeasuredAt = t0.Add(-time.Second)
	if complete, err := plan.Verify(fleet, t0.Add(2*time.Second)); err != nil || complete {
		t.Fatal("an ordinary post-release heartbeat renewed pre-release executable evidence", complete, err)
	}
	fleet[0].ExecutableMeasuredAt = t0.Add(time.Second)
	if complete, err := plan.Verify(fleet, t0.Add(2*time.Second)); err != nil || !complete {
		t.Fatal("expected executable identity and fresh heartbeat did not verify the wave", complete, err)
	}
	if _, ok := plan.ReleasedEndpointArtifact(fleet[0].ID, "windows/amd64", t0.Add(3*time.Second)); ok {
		t.Fatal("a completed wave still offered a package")
	}
}

// upgraded returns the fleet with the given wave's members on the target
// version AND reporting the target artifact digest, with fresh heartbeats —
// i.e. actually running the signed artifact. Verify requires the digest, not
// just the version, so a real upgrade reports both (RTO-24).
func upgraded(fleet []FleetAgent, w *Wave, version string, seen time.Time) []FleetAgent {
	in := map[string]bool{}
	for _, id := range w.AgentIDs {
		in[id] = true
	}
	out := append([]FleetAgent(nil), fleet...)
	for i := range out {
		if in[out[i].ID] {
			out[i].Version = version
			out[i].Images = []string{goodArtifact().Digest}
			out[i].LastSeen = seen
		}
	}
	return out
}

func TestPlanRolloutWavesAreDeterministicAndOrdered(t *testing.T) {
	fleet := testFleet(100, "v0.1.0")
	p1 := mustPlan(t, fleet)
	p2 := mustPlan(t, fleet)

	if len(p1.Waves) == 0 || len(p1.Waves) > 3 {
		t.Fatalf("waves = %d", len(p1.Waves))
	}
	// Deterministic: identical input → identical plan.
	if p1.Progress() != p2.Progress() {
		t.Fatalf("plans differ:\n%s\n%s", p1.Progress(), p2.Progress())
	}
	// Ordered canary → early → main, jointly covering the whole fleet once.
	order := map[lifecycle.Cohort]int{lifecycle.CohortCanary: 0, lifecycle.CohortEarly: 1, lifecycle.CohortMain: 2}
	total := 0
	last := -1
	for _, w := range p1.Waves {
		if order[w.Cohort] <= last {
			t.Fatalf("wave order wrong: %s after %d", w.Cohort, last)
		}
		last = order[w.Cohort]
		total += len(w.AgentIDs)
		if w.Status != WavePending {
			t.Fatalf("fresh wave status = %s", w.Status)
		}
	}
	if total != 100 {
		t.Fatalf("waves cover %d agents, want 100", total)
	}
	// The canary ring is small — that is its job.
	if first := p1.Waves[0]; first.Cohort == lifecycle.CohortCanary && len(first.AgentIDs) >= 25 {
		t.Fatalf("canary wave too large: %d", len(first.AgentIDs))
	}
}

func TestPlanRolloutExcludesAgentsAlreadyOnTarget(t *testing.T) {
	fleet := testFleet(10, "v0.1.0")
	fleet[3].Version = "v0.2.0"
	fleet[3].Images = []string{goodArtifact().Digest}
	fleet[4].Version = "v0.2.0"
	fleet[4].Images = []string{"sha256:" + strings.Repeat("c", 64)}
	fleet[5].Version = "v0.2.0"
	p := mustPlan(t, fleet)
	planned := make(map[string]bool)
	for _, w := range p.Waves {
		for _, id := range w.AgentIDs {
			planned[id] = true
		}
	}
	if planned[fleet[3].ID] || !planned[fleet[4].ID] || !planned[fleet[5].ID] {
		t.Fatal("wave membership must match the exact artifact as well as the version")
	}
	// A fully-upgraded fleet has nothing to do.
	upToDate := testFleet(5, "v0.2.0")
	for i := range upToDate {
		upToDate[i].Images = []string{goodArtifact().Digest}
	}
	if _, err := PlanRolloutAt(upToDate, goodArtifact(), lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err == nil {
		t.Fatal("planning over an up-to-date fleet must refuse")
	}
}

func TestPlanRolloutRefusesUnattestedArtifacts(t *testing.T) {
	fleet := testFleet(5, "v0.1.0")
	for name, mutate := range map[string]func(*VerifiedArtifact){
		"no version":  func(a *VerifiedArtifact) { a.Version = "" },
		"no digest":   func(a *VerifiedArtifact) { a.Digest = "" },
		"no method":   func(a *VerifiedArtifact) { a.Method = "" },
		"no verifier": func(a *VerifiedArtifact) { a.VerifiedBy = "" },
	} {
		a := goodArtifact()
		mutate(&a)
		if _, err := PlanRolloutAt(fleet, a, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err == nil {
			t.Fatalf("%s: unattested artifact must refuse to plan (C6)", name)
		}
	}
}

func TestPlanRolloutKeepsTheSkewGateGreen(t *testing.T) {
	fleet := testFleet(5, "v0.1.0")
	a := goodArtifact()
	a.Version = "v0.4.0" // two minors past the control plane: outside N/N-1
	if _, err := PlanRolloutAt(fleet, a, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err == nil ||
		!strings.Contains(err.Error(), "skew") {
		t.Fatalf("skew-breaking target must refuse, got %v", err)
	}
}

func TestRolloutWaveHappyPath(t *testing.T) {
	fleet := testFleet(60, "v0.1.0")
	p := mustPlan(t, fleet)

	now := t0
	for !p.Done() {
		w, err := p.Advance(now)
		if err != nil {
			t.Fatal(err)
		}
		// The orchestrator applies; the registry converges within the window.
		now = now.Add(2 * time.Minute)
		fleet = upgraded(fleet, w, "v0.2.0", now)
		complete, err := p.Verify(fleet, now)
		if err != nil || !complete {
			t.Fatalf("wave %s: complete=%v err=%v", w.Cohort, complete, err)
		}
	}
	if p.CurrentWave() != nil || p.Halted {
		t.Fatalf("done rollout: %s", p.Progress())
	}
}

func TestRolloutWavesNeverOverlapOrSkip(t *testing.T) {
	p := mustPlan(t, testFleet(60, "v0.1.0"))
	if _, err := p.Advance(t0); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Advance(t0); err == nil {
		t.Fatal("advancing past an unverified wave must refuse")
	}
	if _, err := p.Verify(nil, t0.Add(time.Minute)); err == nil {
		// nil registry snapshot: every member missing — but inside the window
		// it just keeps converging; no error, no halt.
		if p.Halted {
			t.Fatal("halted inside the verify window")
		}
	}
}

func TestRolloutHaltsOnStragglerAfterWindow(t *testing.T) {
	fleet := testFleet(60, "v0.1.0")
	p := mustPlan(t, fleet)
	w, err := p.Advance(t0)
	if err != nil {
		t.Fatal(err)
	}

	// All but one member upgrade; the straggler stays on the old version.
	now := t0.Add(time.Minute)
	fleet = upgraded(fleet, w, "v0.2.0", now)
	for i := range fleet {
		if fleet[i].ID == w.AgentIDs[0] {
			fleet[i].Version = "v0.1.0"
		}
	}

	// Inside the window: patient, not halted.
	if complete, err := p.Verify(fleet, now); complete || err != nil || p.Halted {
		t.Fatalf("inside window: complete=%v err=%v halted=%v", complete, err, p.Halted)
	}
	// Past the window: HALT, loudly, naming the straggler.
	late := t0.Add(p.VerifyWindow + time.Minute)
	if _, err := p.Verify(fleet, late); !errors.Is(err, ErrRolloutVerificationHalted) || !p.Halted {
		t.Fatalf("straggler past the window must halt, err=%v halted=%v", err, p.Halted)
	}
	if !strings.Contains(p.HaltReason, w.AgentIDs[0]) || !strings.Contains(p.HaltReason, "still on v0.1.0") {
		t.Fatalf("halt reason must name the straggler: %s", p.HaltReason)
	}
	// Halted = frozen: no advance, no verify.
	if _, err := p.Advance(late); err == nil {
		t.Fatal("advance while halted must refuse")
	}
	if p.CurrentWave() != nil {
		t.Fatal("halted rollout must expose no current wave")
	}
}

func TestRolloutHaltsWhenAnUpgradedAgentGoesDark(t *testing.T) {
	fleet := testFleet(40, "v0.1.0")
	p := mustPlan(t, fleet)
	w, err := p.Advance(t0)
	if err != nil {
		t.Fatal(err)
	}
	// Everyone reports the target… but one agent's heartbeat died at upgrade.
	fleet = upgraded(fleet, w, "v0.2.0", t0.Add(time.Minute))
	dark := w.AgentIDs[len(w.AgentIDs)-1]
	for i := range fleet {
		if fleet[i].ID == dark {
			fleet[i].LastSeen = t0 // never seen again
		}
	}
	late := t0.Add(p.VerifyWindow + time.Minute)
	if _, err := p.Verify(fleet, late); err == nil || !p.Halted {
		t.Fatal("dark agent past the window must halt")
	}
	if !strings.Contains(p.HaltReason, dark) || !strings.Contains(p.HaltReason, "dark") {
		t.Fatalf("halt reason must flag the dark agent: %s", p.HaltReason)
	}
}

func TestRolloutResumeIsExplicitAndRecovers(t *testing.T) {
	fleet := testFleet(40, "v0.1.0")
	p := mustPlan(t, fleet)
	w, _ := p.Advance(t0)
	late := t0.Add(p.VerifyWindow + time.Minute)
	_, _ = p.Verify(fleet, late) // nothing upgraded → halt

	if err := p.Resume("  ", late); err == nil {
		t.Fatal("resume without a remediation note must refuse")
	}
	if err := p.Resume("straggler node replaced", late); err != nil {
		t.Fatal(err)
	}
	// The failed wave re-applies with a fresh window and can now complete.
	now := late.Add(time.Minute)
	fleet = upgraded(fleet, w, "v0.2.0", now)
	if complete, err := p.Verify(fleet, now); !complete || err != nil {
		t.Fatalf("post-resume verify: complete=%v err=%v", complete, err)
	}
	if err := p.Resume("nothing is halted", now); err == nil {
		t.Fatal("resume on a healthy rollout must refuse")
	}
}

func TestRolloutVerifyRequiresHeartbeatAfterWaveRelease(t *testing.T) {
	fleet := testFleet(1, "v0.1.0")
	plan := mustPlan(t, fleet)
	wave, err := plan.Advance(t0)
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Minute)
	for _, heartbeat := range []time.Time{t0.Add(-time.Second), t0, now.Add(time.Second)} {
		observed := upgraded(fleet, wave, goodArtifact().Version, heartbeat)
		if complete, err := plan.Verify(observed, now); err != nil || complete || len(plan.Stragglers) != 1 {
			t.Fatal("a heartbeat outside the current verification interval completed the wave", heartbeat, complete, err)
		}
	}
	if complete, err := plan.Verify(upgraded(fleet, wave, goodArtifact().Version, now), now); err != nil || !complete {
		t.Fatal("current heartbeat with the exact artifact did not complete the wave", complete, err)
	}
}

// TestPlanRolloutAtSkipsAgentsOfflineBeforeTheRollout (DPR-099): on the lab
// every registered-but-dead probe and the never-connected router landed in a
// wave they could never verify, so the wave would halt on them. Agents whose
// last heartbeat is older than the SLO at planning time are left out and
// listed; the zero time keeps the old everyone-in behavior.
func TestPlanRolloutAtSkipsAgentsOfflineBeforeTheRollout(t *testing.T) {
	now := time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)
	fleet := []FleetAgent{
		{ID: "live-1", Version: "v0.1.0", LastSeen: now.Add(-time.Minute)},
		{ID: "live-2", Version: "v0.1.0", LastSeen: now.Add(-2 * time.Minute)},
		{ID: "dead-1", Version: "v0.1.0", LastSeen: now.Add(-3 * time.Hour)},
		{ID: "never", Version: ""},
		{ID: "done", Version: "v0.2.0", Images: []string{goodArtifact().Digest}, LastSeen: now.Add(-40 * time.Hour)},
		{ID: "unconfirmed", Version: "v0.2.0", LastSeen: now.Add(-40 * time.Hour)},
	}
	p, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.SkippedOffline; len(got) != 3 || got[0] != "dead-1" || got[1] != "never" || got[2] != "unconfirmed" {
		t.Fatalf("offline and never-connected agents must be skipped and listed, got %v", got)
	}
	planned := 0
	for _, w := range p.Waves {
		for _, id := range w.AgentIDs {
			if id == "dead-1" || id == "never" || id == "done" || id == "unconfirmed" {
				t.Fatalf("%s must not be in a wave", id)
			}
			planned++
		}
	}
	if planned != 2 {
		t.Fatalf("expected the two live agents planned, got %d", planned)
	}

	// All offline: the refusal names them instead of planning a dead wave.
	if _, err := PlanRolloutAt(fleet[2:4], goodArtifact(), lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), now); err == nil || !strings.Contains(err.Error(), "dead-1") {
		t.Fatalf("all-offline fleet must refuse and name the agents, got %v", err)
	}

	// The zero time plans everyone (existing callers and tests).
	all, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.SkippedOffline) != 0 {
		t.Fatalf("zero time must skip nobody, got %v", all.SkippedOffline)
	}
}

// TestVerifyListsStragglers (DPR-099): while the verify window runs, the
// operator needs the exact agents still on the old version, not only a
// "not complete" — the list is kept on the plan and cleared when the wave
// completes.
func TestVerifyListsStragglers(t *testing.T) {
	now := time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)
	fleet := []FleetAgent{
		{ID: "a", Version: "v0.1.0", LastSeen: now},
		{ID: "b", Version: "v0.1.0", LastSeen: now},
	}
	p, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.Split{CanaryPercent: 100}, "v0.2.0", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Advance(now); err != nil {
		t.Fatal(err)
	}
	fleet[0].Version = "v0.2.0"
	fleet[0].Images = []string{goodArtifact().Digest}
	fleet[0].LastSeen = now.Add(time.Minute)
	complete, err := p.Verify(fleet, now.Add(time.Minute))
	if err != nil || complete {
		t.Fatalf("one straggler must keep the wave applying: complete=%v err=%v", complete, err)
	}
	if len(p.Stragglers) != 1 || !strings.HasPrefix(p.Stragglers[0], "b (still on v0.1.0)") {
		t.Fatalf("stragglers must name the lagging agent and its version, got %v", p.Stragglers)
	}
	fleet[1].Version = "v0.2.0"
	fleet[1].Images = []string{goodArtifact().Digest}
	fleet[1].LastSeen = now.Add(2 * time.Minute)
	if complete, err := p.Verify(fleet, now.Add(2*time.Minute)); err != nil || !complete {
		t.Fatalf("converged wave must complete: complete=%v err=%v", complete, err)
	}
	if len(p.Stragglers) != 0 {
		t.Fatalf("a completed wave has no stragglers, got %v", p.Stragglers)
	}
}

// TestArtifactDigestMustBeAnExactSHA256 (DPR-099): the lab drill planned a
// rollout to "sha256:sha256:…" — a doubled prefix nobody could deploy or
// verify. Only sha256:<64 hex> is an artifact digest.
func TestArtifactDigestMustBeAnExactSHA256(t *testing.T) {
	good := goodArtifact()
	for _, bad := range []string{"sha256:abc", "sha256:" + good.Digest, strings.ToUpper(good.Digest), "sha512:" + strings.TrimPrefix(good.Digest, "sha256:")} {
		a := good
		a.Digest = bad
		if _, err := PlanRolloutAt(testFleet(3, "v0.1.0"), a, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err == nil {
			t.Errorf("digest %q must be refused", bad)
		}
	}
}

// TestPlanRolloutRefusesANonVerifyingMethod (RTO-24): verify_method must name a
// real signature verification (C6/cosign). Before the fix validate() only
// rejected an EMPTY method, so "none" — or any unrecognized string — was
// accepted and the rollout recorded itself as "verified" with no verification.
// PlanRolloutAt is exactly the path handleCreateRollout runs, so this is the
// create handler's gate. Fails closed on an unverifiable method
// (docs/guardrails.md G7-12).
func TestPlanRolloutRefusesANonVerifyingMethod(t *testing.T) {
	fleet := testFleet(5, "v0.1.0")
	for _, bad := range []string{"none", "None", " none ", "", "skip", "manual", "unverified", "trust me", "n/a", "off",
		"skipped cosign", "no cosign", "cosign-less", "did not run cosign verify",
		"cosign", "cosign help", "cosign sign", "cosign sign-blob",
		"cosign verify-attestation", "cosign verify --help", "cosign verify-blob -h",
		"cosign verify --help=true", "cosign verify-blob -h=true"} {
		a := goodArtifact()
		a.Method = bad
		if _, err := PlanRolloutAt(fleet, a, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err == nil {
			t.Errorf("verify_method %q is not a real verification and must be refused (RTO-24)", bad)
		}
	}
	// A real cosign verification is still accepted.
	for _, ok := range []string{
		"cosign verify ghcr.io/ctlplne/probectl-agent@sha256:...",
		"cosign verify-blob --certificate-identity-regexp ...",
		"COSIGN verify",
	} {
		a := goodArtifact()
		a.Method = ok
		if _, err := PlanRolloutAt(fleet, a, lifecycle.DefaultSplit(), "v0.2.0", lifecycle.DefaultPolicy(), time.Time{}); err != nil {
			t.Errorf("a real cosign verify_method %q must be accepted: %v", ok, err)
		}
	}
}

// TestVerifyRequiresTheDeployedDigestNotJustTheVersion (RTO-24): a wave member
// that reports the TARGET VERSION with a fresh heartbeat but a DIFFERENT (or
// absent) artifact DIGEST has not taken the signed artifact the operator
// cosign-verified — the version string is self-reported and an old or tampered
// binary can carry it unchanged. Before the fix Verify compared only the
// version and marked the wave complete; it must now gate on the deployed digest
// and HALT on a mismatch past the window (docs/guardrails.md G7-8).
func TestVerifyRequiresTheDeployedDigestNotJustTheVersion(t *testing.T) {
	fleet := []FleetAgent{{ID: "a", Version: "v0.1.0", LastSeen: t0}}
	p, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.Split{CanaryPercent: 100}, "v0.2.0", lifecycle.DefaultPolicy(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Advance(t0); err != nil {
		t.Fatal(err)
	}

	// Reports the target version, fresh heartbeat — but a DIFFERENT digest.
	// Version-only logic would complete this; digest-aware logic must not.
	wrong := []FleetAgent{{ID: "a", Version: "v0.2.0", Images: []string{"sha256:" + strings.Repeat("c", 64)}, LastSeen: t0.Add(time.Minute)}}
	if complete, err := p.Verify(wrong, t0.Add(time.Minute)); complete || err != nil {
		t.Fatalf("right version + wrong digest must NOT complete: complete=%v err=%v", complete, err)
	}
	if len(p.Stragglers) != 1 || !strings.Contains(p.Stragglers[0], "a (runs image") {
		t.Fatalf("the wrong-digest member must be a straggler naming the digest, got %v", p.Stragglers)
	}

	// An agent that reports the target version with NO digest is likewise
	// unverified, never converged.
	none := []FleetAgent{{ID: "a", Version: "v0.2.0", LastSeen: t0.Add(2 * time.Minute)}}
	if complete, _ := p.Verify(none, t0.Add(2*time.Minute)); complete {
		t.Fatal("target version with no reported digest must NOT complete (RTO-24)")
	}

	// Past the window the digest mismatch HALTS the rollout — never a silent
	// complete on the version string.
	if _, err := p.Verify(wrong, t0.Add(p.VerifyWindow+time.Minute)); err == nil || !p.Halted {
		t.Fatalf("a digest mismatch past the window must halt, err=%v halted=%v", err, p.Halted)
	}
}

// TestVerifyCompletesOnTheMatchingDeployedDigest (RTO-24): the control case —
// an agent reporting the target version AND the exact deployed digest with a
// fresh heartbeat is genuinely converged, so the wave completes.
func TestVerifyCompletesOnTheMatchingDeployedDigest(t *testing.T) {
	fleet := []FleetAgent{{ID: "a", Version: "v0.1.0", LastSeen: t0}}
	p, err := PlanRolloutAt(fleet, goodArtifact(), lifecycle.Split{CanaryPercent: 100}, "v0.2.0", lifecycle.DefaultPolicy(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Advance(t0); err != nil {
		t.Fatal(err)
	}
	right := []FleetAgent{{ID: "a", Version: "v0.2.0", Images: []string{goodArtifact().Digest}, LastSeen: t0.Add(time.Minute)}}
	if complete, err := p.Verify(right, t0.Add(time.Minute)); !complete || err != nil {
		t.Fatalf("matching version+digest must complete: complete=%v err=%v", complete, err)
	}
}
