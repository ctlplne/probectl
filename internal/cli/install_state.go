// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

// state.json is the rollout's memory. It holds no credential: only which
// human approved each wave of a plan, why, and where each sensor stands. Every
// command reads it first, so an interrupted run resumes instead of repeating
// work, and a failed host is retried alone instead of with its whole wave.
const (
	unitPending   = "pending"   // not attempted yet
	unitInstalled = "installed" // the deployment path finished; not yet proven by the control plane
	unitVerified  = "verified"  // fresh tenant-scoped connection and measurement observed
	unitFailed    = "failed"    // an attempt failed; LastError says where
	unitDeferred  = "deferred"  // a human took this sensor out of the rollout
)

type installState struct {
	PlanDigest string                       `json:"plan_digest"`
	Waves      map[string]*installWaveState `json:"waves"`
	Units      map[string]*installUnitState `json:"units"`
}

type installWaveState struct {
	ApprovedBy     string    `json:"approved_by,omitempty"`
	ApprovedAt     time.Time `json:"approved_at,omitempty"`
	ApprovalReason string    `json:"approval_reason,omitempty"`
}

type installUnitState struct {
	Status     string    `json:"status"`
	Attempts   int       `json:"attempts,omitempty"`
	Started    time.Time `json:"started,omitempty"` // start of the latest attempt; evidence must be newer
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	// Collector identity returned by the control plane at registration. It is
	// an identifier, not a credential.
	AgentID      string `json:"agent_id,omitempty"`
	BusNamespace string `json:"bus_namespace,omitempty"`
	// BusBrokers are the residency plane's brokers the registration named
	// for a pinned tenant (FX-48, F34); the collector publishes there instead
	// of the plan's bus.brokers.
	BusBrokers  []string `json:"bus_brokers,omitempty"`
	DeferredBy  string   `json:"deferred_by,omitempty"`
	DeferReason string   `json:"defer_reason,omitempty"`
}

func installStatePath(dir string) string { return filepath.Join(dir, "state.json") }

func planDigest(dir string) (string, error) {
	sum, _, err := hashInstallFile(filepath.Join(dir, "plan.json"))
	return sum, err
}

// loadInstallState returns the rollout state for a deployment directory. A
// plan edited after approval no longer matches its recorded digest, and every
// approval given for the old plan is void.
func loadInstallState(dir string) (*installState, error) {
	digest, err := planDigest(dir)
	if err != nil {
		return nil, err
	}
	st := &installState{PlanDigest: digest, Waves: map[string]*installWaveState{}, Units: map[string]*installUnitState{}}
	data, err := os.ReadFile(installStatePath(dir)) // #nosec G304 -- fixed name in the deployment directory
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	var saved installState
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("state.json is damaged: %w", err)
	}
	if saved.PlanDigest != digest {
		return nil, errors.New("plan.json changed after the rollout began; create a new deployment directory for a new plan")
	}
	if saved.Waves != nil {
		st.Waves = saved.Waves
	}
	if saved.Units != nil {
		st.Units = saved.Units
	}
	return st, nil
}

func (st *installState) save(dir string) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := installStatePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, installStatePath(dir)) // atomic: an interrupted write never leaves half a state
}

func (st *installState) unit(name string) *installUnitState {
	u := st.Units[name]
	if u == nil {
		u = &installUnitState{Status: unitPending}
		st.Units[name] = u
	}
	return u
}

func (st *installState) wave(n int) *installWaveState {
	key := fmt.Sprint(n)
	w := st.Waves[key]
	if w == nil {
		w = &installWaveState{}
		st.Waves[key] = w
	}
	return w
}

func (st *installState) approved(n int) bool {
	w := st.Waves[fmt.Sprint(n)]
	return w != nil && w.ApprovedBy != "" && !w.ApprovedAt.IsZero()
}

// waveDone reports whether every sensor of a wave is proven or was explicitly
// deferred by a human. Only a done wave lets the next one start.
func (st *installState) waveDone(units []installUnit) bool {
	for _, u := range units {
		if s := st.unit(u.Name).Status; s != unitVerified && s != unitDeferred {
			return false
		}
	}
	return true
}

func (st *installState) counts(units []installUnit) map[string]int {
	c := map[string]int{}
	for _, u := range units {
		c[st.unit(u.Name).Status]++
	}
	return c
}

// approveInstallWave records a named human's go-ahead for one wave. The
// previous wave must be done first, so approval is always given with the last
// wave's evidence in hand.
func approveInstallWave(dir string, wave int, waves [][]installUnit, by, reason string) error {
	by, reason = strings.TrimSpace(by), strings.TrimSpace(reason)
	if by == "" || len(by) > 128 || strings.ContainsFunc(by, unicode.IsControl) {
		return errors.New("name the approving person with --by (or set USER)")
	}
	if len(reason) > 512 || strings.ContainsFunc(reason, unicode.IsControl) {
		return errors.New("approval reason must be one line of at most 512 bytes")
	}
	st, err := loadInstallState(dir)
	if err != nil {
		return err
	}
	if wave > 1 && !st.waveDone(waves[wave-2]) {
		return fmt.Errorf("wave %d is not done: every sensor must be verified or deferred before wave %d can be approved", wave-1, wave)
	}
	if st.approved(wave) {
		w := st.wave(wave)
		if w.ApprovedBy != by || (reason != "" && w.ApprovalReason != reason) {
			return fmt.Errorf("wave %d already has an immutable approval; create a new plan to change it", wave)
		}
		return nil
	}
	w := st.wave(wave)
	w.ApprovedBy, w.ApprovedAt, w.ApprovalReason = by, time.Now().UTC(), reason
	return st.save(dir)
}

// deferInstallUnit takes one sensor out of the rollout on a human's decision.
// It is how a rollout moves past a host that cannot be fixed today without
// pretending that host was installed.
func deferInstallUnit(dir string, waves [][]installUnit, name, by, reason string) error {
	by, reason = strings.TrimSpace(by), strings.TrimSpace(reason)
	if by == "" || reason == "" || len(reason) > 512 || strings.ContainsAny(by+reason, "\r\n") {
		return errors.New("defer needs --by and a one-line --reason")
	}
	st, err := loadInstallState(dir)
	if err != nil {
		return err
	}
	for _, wave := range waves {
		for _, u := range wave {
			if u.Name != name {
				continue
			}
			s := st.unit(name)
			if s.Status == unitVerified {
				return errors.New("that sensor is already verified")
			}
			s.Status, s.DeferredBy, s.DeferReason = unitDeferred, by, reason
			return st.save(dir)
		}
	}
	return fmt.Errorf("no sensor named %q in this plan (see: probectl install status)", name)
}

// printInstallStatus is the operator's one view of a rollout: per wave, who
// approved it and why, and where every sensor stands, with the reason next to each
// failure and the next command to run.
func printInstallStatus(dir string, p installPlan, waves [][]installUnit, w io.Writer) error {
	st, err := loadInstallState(dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "probectl %s  tenant %s  control %s  mode %s\n", p.Version, p.TenantID, p.ControlURL, p.Mode)
	next := ""
	for i, units := range waves {
		n := i + 1
		c := st.counts(units)
		approval := "not approved"
		if st.approved(n) {
			approval = "approved by " + clean(st.wave(n).ApprovedBy) + " at " + st.wave(n).ApprovedAt.Format(time.RFC3339)
			if st.wave(n).ApprovalReason != "" {
				approval += "; reason: " + clean(st.wave(n).ApprovalReason)
			}
		}
		fmt.Fprintf(w, "\nwave %d: %d sensors, %d verified, %d failed, %d deferred, %d waiting (%s)\n",
			n, len(units), c[unitVerified], c[unitFailed], c[unitDeferred], c[unitPending]+c[unitInstalled], approval)
		tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
		sorted := append([]installUnit(nil), units...)
		sort.Slice(sorted, func(a, b int) bool { return sorted[a].Name < sorted[b].Name })
		for _, u := range sorted {
			s := st.unit(u.Name)
			note := s.LastError
			if s.Status == unitDeferred {
				note = "deferred by " + s.DeferredBy + ": " + s.DeferReason
			}
			if s.Status == unitVerified {
				note = "verified " + s.VerifiedAt.Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s via %s\t%s\t%s\n", u.Name, u.Site.Host, u.Spec.Program, u.Path, s.Status, note)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if next == "" && !st.waveDone(units) {
			switch {
			case !st.approved(n):
				next = fmt.Sprintf("probectl install approve --dir %s --wave %d", dir, n)
			default:
				next = fmt.Sprintf("probectl install run --dir %s", dir)
			}
		}
	}
	if next == "" {
		next = "nothing: every sensor is verified or deferred"
	}
	fmt.Fprintf(w, "\nnext: %s\n", next)
	return nil
}
