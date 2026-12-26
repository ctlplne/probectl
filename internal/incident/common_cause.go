// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
)

// CommonCause is what the signals of an incident have in common although they are about
// different targets.
type CommonCause struct {
	Kind CauseKind `json:"kind"`
	// Of names the agent, the two agents or the network that the cause is about. It is empty for a
	// name service that fails for everybody.
	Of      []string `json:"of,omitempty"`
	Summary string   `json:"summary"`
}

// ID is the cause as FindCauses names it.
func (c CommonCause) ID() CauseID { return CauseID{Kind: c.Kind, Of: strings.Join(c.Of, "|")} }

// NewCommonCause reads a cause as an incident keeps it; it is nil for an incident without one.
func NewCommonCause(key, summary string) *CommonCause {
	kind, of, ok := strings.Cut(key, ":")
	if !ok {
		return nil
	}
	return &CommonCause{Kind: CauseKind(kind), Of: CauseID{Of: of}.Ends(), Summary: summary}
}

// SharedCause is a cause in words, as the signal of one of its troubles brings it along.
type SharedCause struct {
	ID      CauseID
	Title   string
	Summary string
	// Explains are the measurements in trouble that it explains, as Signal.Measurement names them.
	Explains []string
}

// wider says whether the cause may take the place of another one: a line may turn out to be the
// reason where only the way between two offices was suspected, and not the other way round.
func (id CauseID) wider(than CauseID) bool {
	return slices.Index(narrowest, id.Kind) > slices.Index(narrowest, than.Kind)
}

// measurementAttribute is where a signal names its measurement.
const measurementAttribute = "measurement"

// FindingAttribute is where a signal about something that lasts, such as a route that a stranger announces, names it.
// The signal that it is over names the same.
const FindingAttribute = "finding"

// Measurement names what was measured and by whom, as MeasurementOf does. It is empty for a signal
// that no agent measured.
func (s Signal) Measurement() string { return s.Attributes[measurementAttribute] }

// Measured names the measurement that a signal comes from.
func (s *Signal) Measured(measurement string) {
	if s.Attributes == nil {
		s.Attributes = map[string]string{}
	}
	s.Attributes[measurementAttribute] = measurement
}

// MeasurementOf names what an agent measures: for a test, or by itself for a target.
func MeasurementOf(test, target, agent string) string { return cmp.Or(test, target) + "|" + agent }

// CauseStore keeps what the signals of an incident have in common.
type CauseStore interface {
	// OpenIncidentsExplained returns the open incidents in which every signal is one of the
	// measurements, most recently active first.
	OpenIncidentsExplained(ctx context.Context, tenant string, measurements []string) ([]*Incident, error)
	// SetCause gives an open incident its cause. A cause that is new to it brings its title.
	SetCause(ctx context.Context, tenant, incidentID string, cause SharedCause) error
}

// sameTrouble finds the open incident of a signal that an agent measured, other than by its target:
// the one that holds the same alert already, the one with a cause that explains this signal too, or
// the one whose signals are all explained by the cause of this one.
func (c *Correlator) sameTrouble(ctx context.Context, st Store, open []*Incident, sig Signal, overrides []CorrelationOverride) (*Incident, string, error) {
	first := func(from []*Incident, also func(*Incident) (bool, error)) (*Incident, error) {
		for _, inc := range from {
			if excludedByOverride(inc.ID, overrides) {
				continue
			}
			if fits, err := also(inc); err != nil || fits {
				return inc, err
			}
		}
		return nil, nil
	}
	recent := func(inc *Incident) (bool, error) {
		return withinWindow(sig.OccurredAt, inc.StartedAt, inc.LastSeenAt, c.window), nil
	}
	// goingOn is a recent one in which something is still wrong.
	goingOn := func(inc *Incident) (bool, error) {
		if fits, _ := recent(inc); !fits {
			return false, nil
		}
		over, err := isOver(ctx, st, inc, sig)
		return !over, err
	}
	if holding, ok := st.(RecoveryStore); ok && sig.Attributes["rule_id"] != "" {
		held, err := holding.OpenIncidentsHolding(ctx, sig.TenantID, sig)
		if err != nil {
			return nil, "", fmt.Errorf("incident: find the incident of an alert that fires again: %w", err)
		}
		if inc, _ := first(held, recent); inc != nil {
			return inc, "same_alert_again", nil
		}
	}
	// An incident with a cause is open for as long as its alerts last, so its age does not matter
	// while the cause still holds. When most of it is over, what is left still belongs to it.
	inc, err := first(open, func(inc *Incident) (bool, error) {
		if inc.Cause == nil {
			return false, nil
		}
		if slices.Contains(sig.Fits, inc.Cause.ID()) {
			return true, nil
		}
		if !slices.Contains(sig.Touches, inc.Cause.ID()) {
			return false, nil
		}
		return goingOn(inc)
	})
	if err != nil || inc != nil {
		return inc, "same_cause", err
	}
	if causes, ok := st.(CauseStore); ok && sig.Cause != nil {
		explained, err := causes.OpenIncidentsExplained(ctx, sig.TenantID, sig.Cause.Explains)
		if err != nil {
			return nil, "", fmt.Errorf("incident: find what a cause explains: %w", err)
		}
		if inc, err := first(explained, goingOn); err != nil || inc != nil {
			return inc, "within_window_and_same_cause", err
		}
	}
	return nil, "", nil
}

// giveCause writes the cause of its newest signal into an incident, if it explains everything in it.
func (c *Correlator) giveCause(ctx context.Context, st Store, inc *Incident, sig Signal) error {
	causes, ok := st.(CauseStore)
	if !ok || sig.Cause == nil {
		return nil
	}
	if inc.Cause == nil || inc.Cause.ID() != sig.Cause.ID {
		if inc.Cause != nil && !sig.Cause.ID.wider(inc.Cause.ID()) {
			return nil
		}
		explained, err := causes.OpenIncidentsExplained(ctx, sig.TenantID, sig.Cause.Explains)
		if err != nil {
			return fmt.Errorf("incident: find what a cause explains: %w", err)
		}
		if !slices.ContainsFunc(explained, func(found *Incident) bool { return found.ID == inc.ID }) {
			return nil
		}
		c.log.Info("incident has a common cause", "incident_id", inc.ID, "cause", sig.Cause.ID.String(), "tenant_id", sig.TenantID)
	}
	if err := causes.SetCause(ctx, sig.TenantID, inc.ID, *sig.Cause); err != nil {
		return fmt.Errorf("incident: keep a cause: %w", err)
	}
	return nil
}
