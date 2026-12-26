// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Somebody says once that they are on it, on the incident or on an alert in it, and it holds for both.

// whoHasThem fills in who is on some incidents, by name. Whoever may read the incidents of a tenant may know that.
func whoHasThem(ctx context.Context, sc tenancy.Scope, incidents ...*incident.Incident) error {
	var ids []string
	for _, inc := range incidents {
		if inc != nil && inc.TakenBy != "" {
			ids = append(ids, inc.TakenBy)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	names, err := (store.Users{}).Names(ctx, sc, ids)
	if err != nil {
		return err
	}
	for _, inc := range incidents {
		if inc != nil && inc.TakenBy != "" && inc.TakenAt != nil {
			inc.Taken = &incident.Taken{UserID: inc.TakenBy, By: cmp.Or(names[inc.TakenBy], "somebody who has left"), At: *inc.TakenAt}
		}
	}
	return nil
}

// takeIncident puts the caller on an incident and on its alerts, or takes them off it.
func (s *Server) takeIncident(w http.ResponseWriter, r *http.Request, id string, req incidentPatch) error {
	p := auth.PrincipalFrom(r.Context())
	if p == nil || p.UserID == "" {
		return apierror.Unauthorized("only a person can take an incident")
	}
	by, action := p.UserID, "incident.take"
	if !*req.Taken {
		by, action, req.From = "", "incident.release", cmp.Or(req.From, p.UserID)
	}
	src, _, err := s.alertStateFor(r)
	if err != nil {
		return err
	}
	var firing []alert.ActiveAlert
	if src != nil && s.permitted(r.Context(), p, permAlertWrite) {
		firing = src.Active()
	}
	var inc *incident.Incident
	var acked []alert.ActiveAlert
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		taken, now, err := (store.Incidents{}).Take(ctx, sc, id, by, req.From)
		if err != nil {
			return err
		}
		if err := whoHasThem(ctx, sc, now); err != nil {
			return err
		}
		switch {
		case taken != nil:
		case now.Status != incident.StatusOpen:
			return apierror.Conflict("the incident is over")
		case now.TakenBy == by: // twice the same
			inc = now
			return nil
		case now.Taken == nil:
			return apierror.Conflict("nobody has this incident any more; look at it again")
		default:
			return apierror.Conflict(now.Taken.By + " has this incident since " + now.Taken.At.UTC().Format("15:04 UTC on 2 January") + "; to take it over, name them in taken_from")
		}
		if inc = taken; by == "" {
			inc.Taken = nil
		}
		if err := inTime(ctx, sc, inc); err != nil {
			return err
		}
		if err := s.recordAudit(ctx, sc, r, action, id, nil); err != nil {
			return err
		}
		acked, err = s.acknowledgeAlertsOf(ctx, sc, src, firing, id, auditActor(r), *req.Taken)
		return err
	}); err != nil {
		return err
	}
	for _, a := range acked {
		s.tellEvaluator(src, a.Fingerprint, a.AckedBy)
	}
	writeJSON(w, http.StatusOK, inc)
	return nil
}

// acknowledgeAlertsOf puts somebody on the firing alerts of an incident. If they leave it, they leave the alerts that they
// were on, and not those of somebody else.
func (s *Server) acknowledgeAlertsOf(ctx context.Context, sc tenancy.Scope, src AlertStateSource, firing []alert.ActiveAlert, id, by string, on bool) ([]alert.ActiveAlert, error) {
	if len(firing) == 0 {
		return nil, nil
	}
	keys := make([]store.FiringAlert, len(firing))
	for i, a := range firing {
		keys[i] = firingAlertOf(a)
	}
	held, err := (store.Incidents{}).OpenHolding(ctx, sc, keys)
	if err != nil {
		return nil, err
	}
	var out []alert.ActiveAlert
	for i, a := range firing {
		if held[keys[i]] != id || on == (a.AckedBy == by) {
			continue
		}
		who, reason := by, "Took the incident"
		if !on {
			who, reason = "", "Gave the incident back"
		}
		acked, _, err := s.acknowledge(ctx, sc, src, a.Fingerprint, who, by, reason, time.Now().UTC())
		if errors.Is(err, alert.ErrNotActive) { // over by now
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, acked)
	}
	return out, nil
}

// acknowledge records that somebody is on a firing alert, or that nobody is any more, with its audit receipt.
func (s *Server) acknowledge(ctx context.Context, sc tenancy.Scope, src AlertStateSource, fingerprint, by, actor, reason string, at time.Time) (a alert.ActiveAlert, auditRef string, err error) {
	if a, err = activeAlertForAction(ctx, sc, src, fingerprint); err != nil {
		return a, "", err
	}
	action := "alert.acknowledge"
	a.AckedBy, a.AckedAt = by, &at
	if by == "" {
		a.AckedAt, action = nil, "alert.unacknowledge"
	}
	// ARCH-005: persist the ack so it survives a restart.
	if err := (store.AlertOps{}).Upsert(ctx, sc, store.AlertOp{
		Fingerprint: a.Fingerprint, RuleID: a.RuleID, SilencedUntil: a.SilencedUntil, AckedBy: a.AckedBy, AckedAt: a.AckedAt,
	}); err != nil {
		return a, "", err
	}
	ev, err := s.appendAlertActionAudit(ctx, sc, actor, action, a.RuleID,
		map[string]any{"fingerprint": a.Fingerprint, "by": actor, "reason": reason, "starts_at": at})
	if err != nil {
		return a, "", err
	}
	return a, alertAuditReference(ev), nil
}

// tellEvaluator lets the evaluator of this process know at once what is stored already.
func (s *Server) tellEvaluator(src AlertStateSource, fingerprint, by string) {
	if _, shared := src.(*persistedAlertState); shared {
		return
	}
	if _, err := src.Acknowledge(fingerprint, by); err != nil {
		s.log.Warn("committed alert acknowledgement awaits evaluator reconciliation", "error", err)
	}
}

// takeIncidentOf puts whoever acknowledged an alert on its incident and on the other alerts of that, unless somebody is on it
// already. The same failure seen from three places is three alerts, and nobody wants to say three times that they know.
func (s *Server) takeIncidentOf(ctx context.Context, sc tenancy.Scope, r *http.Request, src AlertStateSource, firing []alert.ActiveAlert, a *alert.ActiveAlert, userID string) ([]alert.ActiveAlert, error) {
	key := firingAlertOf(*a)
	held, err := (store.Incidents{}).OpenHolding(ctx, sc, []store.FiringAlert{key})
	if err != nil || held[key] == "" {
		return nil, err
	}
	a.IncidentID = held[key]
	taken, _, err := (store.Incidents{}).Take(ctx, sc, a.IncidentID, userID, "")
	if err != nil || taken == nil {
		return nil, err
	}
	if err := s.recordAudit(ctx, sc, r, "incident.take", a.IncidentID, nil); err != nil {
		return nil, err
	}
	others := slices.DeleteFunc(slices.Clone(firing), func(other alert.ActiveAlert) bool { return other.Fingerprint == a.Fingerprint })
	return s.acknowledgeAlertsOf(ctx, sc, src, others, a.IncidentID, auditActor(r), true)
}

// firingAlertOf is an alert the way its incident knows it.
func firingAlertOf(a alert.ActiveAlert) store.FiringAlert {
	signal := signalFromAlert(alert.Alert{RuleID: a.RuleID, Metric: a.Metric, Labels: a.Labels})
	return store.FiringAlert{RuleID: a.RuleID, Target: signal.Target, Agent: a.Labels["agent_id"]}
}
