// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

// Staged fleet rollout (U-031). The control plane PLANS waves from the agent
// registry and VERIFIES each wave back out of the registry; APPLYING a wave
// is the external orchestrator's job (helm upgrade of the U-016 DaemonSet
// chart, or deploy/agent/install.sh on VMs) using C6-SIGNED artifacts only.
// There is deliberately NO agent self-update channel — update authority
// stays outside the data plane (preserved strength ST-04; an agent that can
// fetch and exec new code is a fleet-wide RCE primitive).
//
// The flow (docs/ops/fleet-rollout.md):
//
//	verify artifact (cosign) → PlanRollout → for each wave:
//	    Advance → orchestrator applies → Verify (registry: target version +
//	    exact deployed digest + fresh heartbeat per member) → next wave
//
// Verification failure HALTS the rollout: no later wave can start until an
// operator explicitly Resumes after remediation. The plan refuses targets
// that would break the N/N-1 skew gate, and refuses artifacts whose Method does
// not name a RECOGNIZED signature verification — "none" or any unrecognized
// string is not a verification, so recording it as "verified" is refused at
// plan time (RTO-24; docs/guardrails.md G7-12). A wave completes only when
// every member reports the exact DEPLOYED DIGEST, never the self-reported
// version alone: the version is a label an old or tampered binary can still
// carry, so version-only convergence is not proof the signed artifact landed
// (RTO-24; docs/guardrails.md G7-8).
//
// A gRPC agent proves what it runs by measuring its own executable: it reports
// the SHA-256 of the running image with every registration and heartbeat, and
// a target that carries the expected executable digest per platform (from the
// release's signed checksums) completes a wave only when each member's
// measurement, observed after the wave was released, equals the digest
// expected for its platform. A target without expected executable digests has
// nothing to compare a measurement with and keeps failing closed.

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	endpointwire "github.com/ctlplne/probectl/internal/endpoint/wire"
	"github.com/ctlplne/probectl/internal/lifecycle"
)

// FleetAgent is the registry's view of one agent (the subset the rollout
// needs); callers map store rows into it.
type FleetAgent struct {
	ID       string
	TenantID string
	Version  string
	LastSeen time.Time

	// Images are the digests (sha256:<hex>) of the images the agent's Pods were
	// started from, as their cluster's own API server names them; one agent
	// identity can cover a Pod on every node. Verify requires each of them to be
	// one the rollout deploys before it completes a wave: the self-reported
	// Version is only a label, and an old or tampered binary can carry the target
	// version while running a different image (RTO-24; docs/guardrails.md G7-8).
	// None means unverified (fail closed), never "on the target", and
	// ImageProblem says why there is none. ImagesAt is the age of the oldest
	// piece of evidence behind them.
	Images       []string
	ImageProblem string
	ImagesAt     time.Time

	// Native endpoint evidence comes from the enrolled agent. It describes
	// the executable in use rather than the enclosing installer package.
	EndpointPlatform   string
	ExecutableIdentity string
	// Platform and ExecutableDigest are a gRPC agent's own measurement of the
	// executable it runs ("<os>/<arch>", "sha256:<hex>"); empty when the agent
	// reported none. ExecutableMeasuredAt is when the control plane last
	// observed the measurement (either kind) over the agent's mTLS channel.
	Platform             string
	ExecutableDigest     string
	ExecutableMeasuredAt time.Time
	// CollectorPlane is the plane the registry recorded when this row was
	// registered as a bus collector or BMP listener; empty for a gRPC agent.
	// A collector does not run the binary an executables rollout names.
	CollectorPlane string
}

// digestRE is the only artifact digest shape a rollout accepts: the exact
// image/binary digest the orchestrator deploys (DPR-099; a doubled prefix or
// a truncated hash used to plan a rollout nobody could verify).
var (
	digestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformRE = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}$`)
)

// maxExecutablePlatforms bounds the per-platform digests one target carries.
const maxExecutablePlatforms = 16

// VerifiedArtifact records the signed artifact a rollout deploys and WHO
// verified its signature HOW (C6 — cosign keyless; see
// docs/ops/verify-artifacts.md). Planning refuses an incomplete record:
// unsigned or unattested artifacts never enter the fleet.
type VerifiedArtifact struct {
	Version    string            // e.g. "v0.2.1"
	Digest     string            // the exact image/binary digest the orchestrator deploys
	Method     string            // e.g. "cosign verify ghcr.io/...@sha256:... --certificate-identity-regexp ..."
	VerifiedBy string            // operator identity (audit trail)
	Endpoint   *EndpointArtifact `json:",omitempty"`
	// Executables maps a platform ("linux/amd64") to the SHA-256 the release's
	// signed checksums list for that platform's agent binary. With it, Verify
	// compares each gRPC agent's measured executable instead of waiting for a
	// deployed-artifact digest no agent reports.
	Executables map[string]string `json:",omitempty"`
	// Kubernetes says that Digest is a container image that agents in Kubernetes
	// run. The plan then takes only the agents whose cluster reports their Pods.
	Kubernetes bool `json:",omitempty"`
	// Manifests maps a platform to the manifest that Digest, a signed
	// multi-platform index, names for it. A container runtime reports whichever
	// of the two it resolved, and both are the signed artifact.
	Manifests map[string]string `json:",omitempty"`
}

// measured reports whether Verify judges members by a measurement of the
// code they run (a managed endpoint's identity or a gRPC agent's executable).
func (a VerifiedArtifact) measured() bool { return a.Endpoint != nil || len(a.Executables) > 0 }

func validPlatformDigests(what string, digests map[string]string) error {
	if len(digests) > maxExecutablePlatforms {
		return fmt.Errorf("agent: rollout artifact carries more than %d %s platforms", maxExecutablePlatforms, what)
	}
	for platform, digest := range digests {
		if !platformRE.MatchString(platform) || !digestRE.MatchString(digest) {
			return fmt.Errorf("agent: rollout %s digests map <os>/<arch> to sha256:<64 hex> (got %q)", what, platform)
		}
	}
	return nil
}

// imageMismatch judges the images the agent's Pods run against the signed index
// and the platform manifests it names. One Pod on another image is enough to
// hold the wave.
func (a VerifiedArtifact) imageMismatch(agent FleetAgent) string {
	if len(agent.Images) == 0 {
		if agent.ImageProblem != "" {
			return agent.ImageProblem
		}
		return "has not reported the deployed artifact digest"
	}
	for _, got := range agent.Images {
		signed := got == a.Digest
		for _, manifest := range a.Manifests {
			signed = signed || got == manifest
		}
		if !signed {
			return fmt.Sprintf("runs image %s, not the deployed %s", got, a.Digest)
		}
	}
	return ""
}

// EndpointArtifact binds a native installer to its expected running image.
// The enclosing VerifiedArtifact.Digest identifies the exact installer bytes.
type EndpointArtifact struct {
	Platform           string
	ExecutableIdentity string
}

func (e EndpointArtifact) valid() bool {
	return endpointwire.ValidExecutableIdentity(e.Platform, e.ExecutableIdentity)
}

// methodVerifies recognizes the signature-verification subcommand in the
// operator's audit record. The operator verifies the artifact outside the
// rollout planner.
func methodVerifies(method string) bool {
	fields := strings.Fields(strings.ToLower(method))
	if len(fields) < 2 || fields[0] != "cosign" || (fields[1] != "verify" && fields[1] != "verify-blob") {
		return false
	}
	for _, argument := range fields[2:] {
		flag, _, _ := strings.Cut(argument, "=")
		if flag == "-h" || flag == "--help" {
			return false
		}
	}
	return true
}

// Validate checks the artifact identity and operator verification record.
func (a VerifiedArtifact) Validate() error {
	switch {
	case a.Version == "":
		return fmt.Errorf("agent: rollout artifact needs a version")
	case a.Digest == "":
		return fmt.Errorf("agent: rollout artifact needs the exact digest being deployed")
	case !digestRE.MatchString(a.Digest):
		return fmt.Errorf("agent: rollout artifact digest must be sha256:<64 hex> (got %q)", a.Digest)
	case a.Method == "":
		return fmt.Errorf("agent: rollout artifact needs the signature-verification method (C6 — how was cosign run?)")
	case !methodVerifies(a.Method):
		return fmt.Errorf("agent: rollout verify_method must record cosign verify or cosign verify-blob (C6; docs/guardrails.md G7-12)")
	case a.VerifiedBy == "":
		return fmt.Errorf("agent: rollout artifact needs the verifier's identity (who ran the verification?)")
	case a.Endpoint != nil && !a.Endpoint.valid():
		return fmt.Errorf("agent: native endpoint rollout requires a supported platform and its executable identity")
	case a.Endpoint != nil && a.Endpoint.ExecutableIdentity == a.Digest:
		return fmt.Errorf("agent: native endpoint installer and executable require distinct identities")
	case a.Endpoint != nil && len(a.Executables) > 0:
		return fmt.Errorf("agent: a rollout targets either a native endpoint installer or agent executables, not both")
	case a.Kubernetes && a.measured():
		return fmt.Errorf("agent: a rollout targets either a container image in Kubernetes, or agent executables or an endpoint installer")
	case len(a.Manifests) > 0 && !a.Kubernetes:
		return fmt.Errorf("agent: manifests belong to a container image in Kubernetes; set kubernetes too")
	}
	return errors.Join(validPlatformDigests("executable", a.Executables), validPlatformDigests("manifest", a.Manifests))
}

// executableDigestMismatch judges a gRPC agent's own measurement against the
// digest the operator expects for its platform. Every missing piece of
// evidence is a named reason, never a pass.
func (a VerifiedArtifact) executableDigestMismatch(agent FleetAgent) string {
	want, targeted := a.Executables[agent.Platform]
	switch {
	case agent.Platform == "" || agent.ExecutableDigest == "":
		return "has not reported a measured executable digest"
	case !targeted:
		return fmt.Sprintf("runs on %s, which this rollout carries no expected executable digest for", agent.Platform)
	case agent.ExecutableDigest != want:
		return fmt.Sprintf("runs executable %s, not the expected %s", agent.ExecutableDigest, want)
	}
	return ""
}

// targets reports whether a plan for this artifact includes the agent. A
// native endpoint target takes only devices on its platform. A target with
// executable digests leaves out managed endpoint devices, rows the registry
// records as collectors, and agents measured on a platform it carries no
// digest for; a gRPC agent that has reported no platform yet stays in, so it
// holds the wave until it runs a measuring build. A container image takes only
// agents whose cluster reports their Pods.
func (a VerifiedArtifact) targets(agent FleetAgent) bool {
	switch {
	case a.Kubernetes:
		return len(agent.Images) > 0 || agent.ImageProblem != ""
	case a.Endpoint != nil:
		return agent.EndpointPlatform == a.Endpoint.Platform
	case len(a.Executables) == 0:
		return true
	case agent.EndpointPlatform != "" || a.excludesCollector(agent):
		return false
	}
	_, carried := a.Executables[agent.Platform]
	return agent.Platform == "" || carried
}

// excludesCollector reports whether agent is left out of this plan because the
// registry records it as a collector and the plan names an agent executable.
func (a VerifiedArtifact) excludesCollector(agent FleetAgent) bool {
	return len(a.Executables) > 0 && agent.CollectorPlane != ""
}

func (a VerifiedArtifact) excludedCollectors(fleet []FleetAgent) int {
	n := 0
	for _, agent := range fleet {
		if agent.ID != "" && a.excludesCollector(agent) {
			n++
		}
	}
	return n
}

func (a VerifiedArtifact) executableMismatch(agent FleetAgent) string {
	if len(a.Executables) > 0 {
		return a.executableDigestMismatch(agent)
	}
	if a.Endpoint == nil {
		return a.imageMismatch(agent)
	}
	if agent.EndpointPlatform != a.Endpoint.Platform {
		return "does not report the target endpoint platform"
	}
	if agent.ExecutableIdentity != a.Endpoint.ExecutableIdentity {
		return "does not report the signed endpoint executable identity"
	}
	return ""
}

// WaveStatus is one wave's lifecycle: pending → applying → complete, or
// halted (verification failed; the whole rollout stops).
type WaveStatus string

const (
	WavePending  WaveStatus = "pending"
	WaveApplying WaveStatus = "applying"
	WaveComplete WaveStatus = "complete"
	WaveHalted   WaveStatus = "halted"
)

// Wave is one ring of the fleet, fixed at plan time.
type Wave struct {
	Cohort    lifecycle.Cohort
	AgentIDs  []string
	Status    WaveStatus
	AppliedAt time.Time
}

// RolloutPlan is the wave state machine for one target version.
type RolloutPlan struct {
	Target VerifiedArtifact
	Waves  []Wave

	// VerifyWindow is how long a wave gets after Advance before stragglers
	// halt the rollout; HeartbeatSLO bounds how stale a member's registry
	// heartbeat may be and still count as alive.
	VerifyWindow time.Duration
	HeartbeatSLO time.Duration

	Halted     bool
	HaltReason string
	// SkippedOffline lists the agents left out at planning time because they
	// were offline or had never connected (DPR-099); they take the target on
	// the next rollout once they are back.
	SkippedOffline []string `json:"skipped_offline,omitempty"`
	// Stragglers is the last verification's list of agents in the applying
	// wave awaiting the target artifact and a fresh heartbeat after release
	// (DPR-099). This is the operator's worklist while the window runs.
	Stragglers []string `json:"stragglers,omitempty"`
	// ExcludedCollectors counts the registry rows left out at planning time
	// because they are collectors and the target names an agent executable.
	ExcludedCollectors int `json:"excluded_collectors,omitempty"`
}

const (
	defaultVerifyWindow = 15 * time.Minute
	defaultHeartbeatSLO = 5 * time.Minute
)

// ErrRolloutVerificationHalted marks a failed verification that changed the plan to halted.
var ErrRolloutVerificationHalted = errors.New("agent: ROLLOUT HALTED")

// PlanRolloutAt partitions the live fleet into deterministic waves (the
// lifecycle cohorts: canary → early → main) for target. It fails closed on an
// unattested artifact, on a target that violates the version-skew policy
// against the control plane, and on an empty fleet. Agents reporting the
// target version and exact digest are already on the target artifact.
//
// Planning happens as of now (DPR-099): an agent whose last heartbeat is older
// than the heartbeat SLO — offline before the rollout started, or never
// connected — is left out of the waves and listed in SkippedOffline instead of
// blocking a wave it can never verify. The zero time plans every agent (the
// pre-DPR-099 behavior, used by tests that model no clock).
func PlanRolloutAt(fleet []FleetAgent, target VerifiedArtifact, split lifecycle.Split, controlVersion string, pol lifecycle.Policy, now time.Time) (*RolloutPlan, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if ok, reason := pol.Check(controlVersion, target.Version); !ok {
		return nil, fmt.Errorf("agent: rollout target %s would break the version-skew gate: %s", target.Version, reason)
	}
	if target.Endpoint != nil {
		endpoint := *target.Endpoint
		target.Endpoint = &endpoint
	}
	target.Executables = maps.Clone(target.Executables)

	byCohort := map[lifecycle.Cohort][]string{}
	var skipped []string
	pending := 0
	for _, a := range fleet {
		if a.ID == "" || !target.targets(a) {
			continue
		}
		measured := a.ExecutableMeasuredAt
		currentObservation := !target.measured() || (!measured.IsZero() &&
			(now.IsZero() || (!measured.After(now) && now.Sub(measured) <= defaultHeartbeatSLO)))
		if a.Version == target.Version && target.executableMismatch(a) == "" && currentObservation {
			continue
		}
		if !now.IsZero() && (a.LastSeen.IsZero() || now.Sub(a.LastSeen) > defaultHeartbeatSLO) {
			skipped = append(skipped, a.ID)
			continue
		}
		c := lifecycle.CohortOf(a.ID, split)
		byCohort[c] = append(byCohort[c], a.ID)
		pending++
	}
	sort.Strings(skipped)
	if pending == 0 {
		if len(skipped) > 0 {
			return nil, fmt.Errorf("agent: nothing to roll out — the %d agent(s) requiring the target artifact for %s were all offline at planning time (%s)", len(skipped), target.Version, strings.Join(skipped, ", "))
		}
		return nil, fmt.Errorf("agent: nothing to roll out — no live agents require the target artifact for %s", target.Version)
	}

	p := &RolloutPlan{Target: target, VerifyWindow: defaultVerifyWindow, HeartbeatSLO: defaultHeartbeatSLO, SkippedOffline: skipped,
		ExcludedCollectors: target.excludedCollectors(fleet)}
	for _, c := range []lifecycle.Cohort{lifecycle.CohortCanary, lifecycle.CohortEarly, lifecycle.CohortMain} {
		ids := byCohort[c]
		if len(ids) == 0 {
			continue
		}
		sort.Strings(ids)
		p.Waves = append(p.Waves, Wave{Cohort: c, AgentIDs: ids, Status: WavePending})
	}
	return p, nil
}

// CurrentWave returns the wave in flight or up next (nil when the rollout is
// complete or halted).
func (p *RolloutPlan) CurrentWave() *Wave {
	if p.Halted {
		return nil
	}
	for i := range p.Waves {
		if p.Waves[i].Status != WaveComplete {
			return &p.Waves[i]
		}
	}
	return nil
}

// ReleasedEndpointArtifact returns an immutable copy of the package target for
// a device in the applying wave. The caller must load the plan under the
// device's certificate-derived tenant before checking membership.
func (p *RolloutPlan) ReleasedEndpointArtifact(agentID, platform string, now time.Time) (VerifiedArtifact, bool) {
	if p.Target.Endpoint == nil || p.Target.Endpoint.Platform != platform || p.Target.Validate() != nil {
		return VerifiedArtifact{}, false
	}
	wave := p.CurrentWave()
	if wave == nil || wave.Status != WaveApplying || wave.AppliedAt.IsZero() ||
		now.Before(wave.AppliedAt) || !now.Before(wave.AppliedAt.Add(p.VerifyWindow)) ||
		agentID == "" || !slices.Contains(wave.AgentIDs, agentID) {
		return VerifiedArtifact{}, false
	}
	target := p.Target
	endpoint := *target.Endpoint
	target.Endpoint = &endpoint
	return target, true
}

// Done reports whether every wave verified complete.
func (p *RolloutPlan) Done() bool {
	for i := range p.Waves {
		if p.Waves[i].Status != WaveComplete {
			return false
		}
	}
	return !p.Halted
}

// Advance releases the next pending wave to the external orchestrator and
// returns it (the orchestrator then upgrades exactly those agents with the
// verified artifact). It refuses while halted, while a wave is still
// applying (waves never overlap or skip), and when nothing is left.
func (p *RolloutPlan) Advance(now time.Time) (*Wave, error) {
	if p.Halted {
		return nil, fmt.Errorf("agent: rollout is HALTED (%s) — remediate, then Resume", p.HaltReason)
	}
	w := p.CurrentWave()
	if w == nil {
		return nil, fmt.Errorf("agent: rollout already complete")
	}
	if w.Status == WaveApplying {
		return nil, fmt.Errorf("agent: wave %q is still applying — verify it before advancing (waves never overlap)", w.Cohort)
	}
	w.Status = WaveApplying
	w.AppliedAt = now
	return w, nil
}

// Verify checks the applying wave against a fresh registry snapshot: every
// member must report the exact DEPLOYED DIGEST (not just the target version)
// with a heartbeat after wave release and within HeartbeatSLO.
// Stragglers inside VerifyWindow → still converging (no state change).
// Stragglers after VerifyWindow — wrong version, wrong/absent artifact digest,
// gone dark, or missing from the registry — HALT the whole rollout.
//
// The digest gate is the point of verification (RTO-24): the self-reported
// version is a label an old or tampered binary can carry unchanged (e.g. a
// same-tag rebuild with different content), so completing on the version alone
// would let "verified" mean nothing. A member that has not reported the
// deployed digest is treated as unverified, never as converged (fail closed,
// docs/guardrails.md G7-8).
func (p *RolloutPlan) Verify(fleet []FleetAgent, now time.Time) (complete bool, err error) {
	if p.Halted {
		return false, fmt.Errorf("agent: rollout is HALTED (%s)", p.HaltReason)
	}
	if p.Target.Endpoint != nil {
		if err := p.Target.Validate(); err != nil {
			return false, err
		}
	}
	w := p.CurrentWave()
	if w == nil || w.Status != WaveApplying {
		return false, fmt.Errorf("agent: no wave is applying — Advance first")
	}

	byID := make(map[string]FleetAgent, len(fleet))
	for _, a := range fleet {
		byID[a.ID] = a
	}
	var stragglers []string
	for _, id := range w.AgentIDs {
		a, ok := byID[id]
		observedAt := a.LastSeen
		if p.Target.measured() {
			observedAt = a.ExecutableMeasuredAt
		} else if !a.ImagesAt.IsZero() {
			observedAt = a.ImagesAt
		}
		switch mismatch := p.Target.executableMismatch(a); {
		case !ok:
			stragglers = append(stragglers, id+" (missing from the registry)")
		case a.Version != p.Target.Version:
			stragglers = append(stragglers, fmt.Sprintf("%s (still on %s)", id, a.Version))
		case mismatch != "":
			// RTO-24: right version label, wrong (or no) deployed artifact — the
			// agent has NOT taken the signed digest the operator verified. Never
			// complete on the version string alone (docs/guardrails.md G7-8).
			stragglers = append(stragglers, fmt.Sprintf("%s (%s)", id, mismatch))
		case p.Target.measured() && observedAt.IsZero():
			stragglers = append(stragglers, id+" (awaiting a verified heartbeat)")
		case now.Sub(observedAt) > p.HeartbeatSLO:
			stragglers = append(stragglers, fmt.Sprintf("%s (no heartbeat for %s — dark after upgrade?)", id, now.Sub(observedAt).Round(time.Second)))
		case observedAt.After(now):
			stragglers = append(stragglers, id+" (heartbeat is ahead of the verification clock)")
		case w.AppliedAt.IsZero() || !observedAt.After(w.AppliedAt):
			stragglers = append(stragglers, id+" (awaiting a heartbeat after wave release)")
		}
	}
	p.Stragglers = stragglers
	if len(stragglers) == 0 {
		w.Status = WaveComplete
		return true, nil
	}
	if now.Sub(w.AppliedAt) > p.VerifyWindow {
		w.Status = WaveHalted
		p.Halted = true
		p.HaltReason = fmt.Sprintf("wave %q failed verification after %s: %s",
			w.Cohort, p.VerifyWindow, strings.Join(stragglers, "; "))
		return false, fmt.Errorf("%w — %s", ErrRolloutVerificationHalted, p.HaltReason)
	}
	return false, nil // inside the window: keep converging, verify again
}

// Halt stops the rollout immediately on operator command (OPS-002): the
// current applying wave is marked halted and no wave advances until Resume.
// Idempotent — halting an already-halted rollout keeps the first reason.
func (p *RolloutPlan) Halt(reason string) {
	if p.Halted {
		return
	}
	if strings.TrimSpace(reason) == "" {
		reason = "halted by operator"
	}
	for i := range p.Waves {
		if p.Waves[i].Status == WaveApplying {
			p.Waves[i].Status = WaveHalted
		}
	}
	p.Halted = true
	p.HaltReason = reason
}

// Resume clears a halt after explicit operator remediation (recorded in
// reason) and returns the failed wave to applying with a fresh window. It is
// the ONLY way past a halt — a halted rollout never advances on its own.
func (p *RolloutPlan) Resume(reason string, now time.Time) error {
	if !p.Halted {
		return fmt.Errorf("agent: rollout is not halted")
	}
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("agent: Resume requires the operator's remediation note")
	}
	for i := range p.Waves {
		if p.Waves[i].Status == WaveHalted {
			p.Waves[i].Status = WaveApplying
			p.Waves[i].AppliedAt = now
		}
	}
	p.Halted = false
	p.HaltReason = ""
	return nil
}

// Progress renders a one-line operator summary.
func (p *RolloutPlan) Progress() string {
	parts := make([]string, 0, len(p.Waves))
	for i := range p.Waves {
		w := &p.Waves[i]
		parts = append(parts, fmt.Sprintf("%s[%d]=%s", w.Cohort, len(w.AgentIDs), w.Status))
	}
	s := fmt.Sprintf("rollout to %s (%s): %s", p.Target.Version, p.Target.Digest, strings.Join(parts, " "))
	if p.Halted {
		s += " — HALTED: " + p.HaltReason
	}
	return s
}
