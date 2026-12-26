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
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Active-alert surface (S-FE1): the read/act side of S16 alerting. The
// evaluator's engine is the source of firing state, while the tenant database
// is authoritative for operator actions and their audit receipts. These
// handlers expose that state; nothing is stored client-side. The engine is per
// tenant (one evaluator per tenant; the default
// deployment runs the default tenant's), so the caller's tenant selects the
// engine FIRST and an unknown tenant fails closed (docs/guardrails.md G7-1).

// AlertStateSource is the engine-truth contract (implemented by *alert.Engine).
type AlertStateSource interface {
	Active() []alert.ActiveAlert
	Silence(fingerprint string, d time.Duration) (alert.ActiveAlert, error)
	Acknowledge(fingerprint, by string) (alert.ActiveAlert, error)
}

// WithAlertChannelDeps attaches the shared alert-channel dependencies so the
// operator channel-test endpoint delivers through the same mail sender and
// webhook client the evaluator uses. Returns the server for chaining.
func (s *Server) WithAlertChannelDeps(deps alert.ChannelDeps) *Server {
	s.alertChannelDeps = deps
	return s
}

// WithAlertState attaches a tenant's alert-state source (its evaluator engine).
// Returns the server for chaining.
func (s *Server) WithAlertState(tenant string, src AlertStateSource) *Server {
	s.alertStateMu.Lock()
	defer s.alertStateMu.Unlock()
	if src != nil {
		if s.alertState == nil {
			s.alertState = map[string]AlertStateSource{}
		}
		s.alertState[tenant] = src
	}
	return s
}

// WithoutAlertState detaches a tenant's evaluator engine when lifecycle fan-out
// observes that the tenant is no longer active.
func (s *Server) WithoutAlertState(tenant string) *Server {
	s.alertStateMu.Lock()
	defer s.alertStateMu.Unlock()
	delete(s.alertState, tenant)
	return s
}

// alertStateFor resolves the CALLER's engine (tenant boundary first).
func (s *Server) alertStateFor(r *http.Request) (AlertStateSource, string, error) {
	tid, err := s.principalTenant(r)
	if err != nil {
		return nil, "", err
	}
	s.alertStateMu.RLock()
	defer s.alertStateMu.RUnlock()
	if src := s.alertState[tid]; src != nil {
		return src, tid, nil
	}
	// DPR-067: this replica is not the evaluator leader — serve the state the
	// leader publishes and route operator actions through the shared store.
	if s.sharedAlerts != nil {
		return newPersistedAlertState(s.sharedAlerts, tid, s.log), tid, nil
	}
	if s.alertingActive && s.pool != nil {
		return newPersistedAlertState(pgSharedAlertStore{pool: s.pool}, tid, s.log), tid, nil
	}
	return nil, tid, nil
}

// handleListActiveAlerts serves GET /v1/alerts/active — every firing series in
// the caller's tenant, engine truth. evaluator_running distinguishes "quiet"
// from "not evaluating" so the UI never has to guess.
func (s *Server) handleListActiveAlerts(w http.ResponseWriter, r *http.Request) error {
	src, _, err := s.alertStateFor(r)
	if err != nil {
		return err
	}
	if src == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []alert.ActiveAlert{}, "evaluator_running": false})
		return nil
	}
	items, err := s.namedAlerts(r, src.Active())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "evaluator_running": alertStateRunning(src)})
	return nil
}

// namedAlert is a firing alert with the names of what it is about. A series carries only IDs.
type namedAlert struct {
	alert.ActiveAlert
	Subject    string `json:"subject,omitempty"`
	MeasuredBy string `json:"measured_by,omitempty"`
	Sentence   string `json:"sentence,omitempty"`
	// FirstCheck is what to look at first, when the failure is a known one.
	FirstCheck string `json:"first_check,omitempty"`
}

// namedAlerts names the test, the agent and the open incident of each firing alert, all of them
// read inside the caller's tenant.
func (s *Server) namedAlerts(r *http.Request, active []alert.ActiveAlert) ([]namedAlert, error) {
	out := make([]namedAlert, len(active))
	var tests, agents []string
	firing := make([]store.FiringAlert, len(active))
	for i, a := range active {
		out[i].ActiveAlert = a
		tests, agents = append(tests, a.Labels["test_id"]), append(agents, a.Labels["agent_id"])
		firing[i] = store.FiringAlert{RuleID: a.RuleID, Target: signalFromAlert(alert.Alert{RuleID: a.RuleID, Metric: a.Metric, Labels: a.Labels}).Target, Agent: a.Labels["agent_id"]}
	}
	var testNames, agentNames map[string]string
	var incidents map[store.FiringAlert]string
	if s.pool != nil && len(active) != 0 {
		reason, err := s.decide(r.Context(), auth.PrincipalFrom(r.Context()), permIncidentRead, auth.RBACGlobal, nil)
		if err != nil {
			return nil, err
		}
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			if testNames, err = (store.Tests{}).Names(ctx, sc, tests); err != nil {
				return err
			}
			if agentNames, err = (store.Agents{}).Names(ctx, sc, agents); err != nil {
				return err
			}
			if reason == auth.DecisionAllowed {
				incidents, err = (store.Incidents{}).OpenHolding(ctx, sc, firing)
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	var devices map[string]string
	var results []ResultView
	tenant := ""
	var laptops LaptopErrors
	if p := auth.PrincipalFrom(r.Context()); p != nil {
		tenant = p.TenantID
		if s.permitted(r.Context(), p, permAgentRead) { // what a laptop met belongs to the page of the laptops
			laptops, _ = s.endpointViews.(LaptopErrors)
		}
		if slices.ContainsFunc(active, func(a alert.ActiveAlert) bool { return a.Labels["device"] != "" }) {
			devices = deviceNames(s.topo, p.TenantID)
		}
		if slices.ContainsFunc(active, func(a alert.ActiveAlert) bool { return a.Labels["test_id"] != "" }) {
			results = s.latestResults.List(p.TenantID)
		}
	}
	for i, a := range active {
		about := namesOf(a.Metric, a.Labels, testNames[a.Labels["test_id"]], agentNames[a.Labels["agent_id"]])
		if device := a.Labels["device"]; device != "" && about.Name == "" {
			about.Name = devicePort(cmp.Or(a.Labels["device_name"], devices[device]), a.Labels)
		}
		out[i].Subject, out[i].MeasuredBy = about.Name, about.Agent
		out[i].Sentence = alert.Sentence(alert.Alert{RuleName: a.RuleName, Metric: a.Metric, Labels: a.Labels, Reason: a.Reason, About: about})
		if testID := a.Labels["test_id"]; testID != "" && out[i].Sentence != "" {
			if why := latestProbeError(results, testID, a.Labels["agent_id"]); why != "" {
				said := shortError(alert.PlainFailure(why))
				out[i].Sentence += ": " + said
				out[i].FirstCheck = alert.FirstCheck(said)
			}
		}
		if said := laptopError(laptops, tenant, a.Labels); said != "" && out[i].Sentence != "" {
			out[i].Sentence += ": " + said
			out[i].FirstCheck = alert.FirstCheck(said)
		}
		if a.IncidentID == "" {
			out[i].IncidentID = incidents[firing[i]]
		}
	}
	return out, nil
}

// silenceRequest is the silence action body. DurationMinutes 0 clears an
// existing silence.
type silenceRequest struct {
	Fingerprint     string `json:"fingerprint"`
	DurationMinutes int    `json:"duration_minutes"`
	Reason          string `json:"reason,omitempty"`
}

type alertActionResponse struct {
	alert.ActiveAlert
	PersistenceRunning bool      `json:"persistence_running"`
	OperationActor     string    `json:"operation_actor"`
	OperationReason    string    `json:"operation_reason"`
	OperationStartedAt time.Time `json:"operation_started_at"`
	AuditRef           string    `json:"audit_ref,omitempty"`
}

func activeAlertForAction(ctx context.Context, sc tenancy.Scope, src AlertStateSource, fingerprint string) (alert.ActiveAlert, error) {
	var items []alert.ActiveAlert
	if _, shared := src.(*persistedAlertState); shared {
		// A replica reads the leader's published set through this transaction.
		// A storage error must not be mistaken for an unknown fingerprint.
		var err error
		items, err = (store.AlertActiveState{}).List(ctx, sc)
		if err != nil {
			return alert.ActiveAlert{}, err
		}
		ops, err := (store.AlertOps{}).List(ctx, sc)
		if err != nil {
			return alert.ActiveAlert{}, err
		}
		for i := range items {
			if items[i].Fingerprint != fingerprint {
				continue
			}
			for _, op := range ops {
				if op.Fingerprint == fingerprint {
					items[i].SilencedUntil = op.SilencedUntil
					items[i].AckedBy, items[i].AckedAt = op.AckedBy, op.AckedAt
					break
				}
			}
			break
		}
	} else {
		items = src.Active()
	}
	for _, current := range items {
		if current.Fingerprint == fingerprint {
			return current, nil
		}
	}
	return alert.ActiveAlert{}, alert.ErrNotActive
}

func (s *Server) appendAlertActionAudit(ctx context.Context, sc tenancy.Scope, actor, action, target string, data map[string]any) (audit.Event, error) {
	if s.alertActionAudit != nil {
		return s.alertActionAudit(ctx, sc, actor, action, target, data)
	}
	return audit.TenantAppend(ctx, sc, actor, action, target, data)
}

// handleSilenceAlert serves POST /v1/alerts/active/silence.
func (s *Server) handleSilenceAlert(w http.ResponseWriter, r *http.Request) error {
	src, _, err := s.alertStateFor(r)
	if err != nil {
		return err
	}
	if src == nil {
		return apierror.Unavailable("the alert evaluator is not running for this tenant")
	}
	var req silenceRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Fingerprint == "" {
		return apierror.Validation("fingerprint is required")
	}
	if req.DurationMinutes < 0 || req.DurationMinutes > int(alert.MaxSilence/time.Minute) {
		return apierror.Validation("silence duration is outside the allowed range")
	}
	duration := time.Duration(req.DurationMinutes) * time.Minute
	startedAt := time.Now().UTC()
	var a alert.ActiveAlert
	var serr error
	if s.pool == nil {
		a, serr = src.Silence(req.Fingerprint, duration)
	}
	if serr != nil {
		if errors.Is(serr, alert.ErrNotActive) {
			return apierror.NotFound("no firing alert with that fingerprint")
		}
		return apierror.Validation(serr.Error())
	}
	reason := boundedAlertReason(req.Reason, "Operator silence")
	auditRef := ""
	if s.pool != nil {
		if aerr := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			// The active check, operator row, and audit are one tenant-scoped
			// transaction. No local evaluator state changes until it commits.
			var err error
			a, err = activeAlertForAction(ctx, sc, src, req.Fingerprint)
			if err != nil {
				return err
			}
			if duration == 0 {
				a.SilencedUntil = nil
			} else {
				until := startedAt.Add(duration)
				a.SilencedUntil = &until
			}
			// ARCH-005: persist the operator action so it survives a restart.
			if req.DurationMinutes <= 0 && a.AckedBy == "" {
				if derr := (store.AlertOps{}).Delete(ctx, sc, a.Fingerprint); derr != nil {
					return derr
				}
			} else if perr := (store.AlertOps{}).Upsert(ctx, sc, store.AlertOp{
				Fingerprint: a.Fingerprint, RuleID: a.RuleID,
				SilencedUntil: a.SilencedUntil, AckedBy: a.AckedBy, AckedAt: a.AckedAt,
			}); perr != nil {
				return perr
			}
			data := map[string]any{
				"fingerprint": a.Fingerprint, "duration_minutes": req.DurationMinutes,
				"reason": reason, "starts_at": startedAt,
			}
			if a.SilencedUntil != nil {
				data["expires_at"] = a.SilencedUntil
			}
			ev, err := s.appendAlertActionAudit(ctx, sc, auditActor(r), "alert.silence", a.RuleID, data)
			if err == nil {
				auditRef = alertAuditReference(ev)
			}
			return err
		}); aerr != nil {
			if errors.Is(aerr, alert.ErrNotActive) {
				return apierror.NotFound("no firing alert with that fingerprint")
			}
			s.log.Warn("alert.silence persist/audit failed", "error", aerr)
			return apierror.Unavailable("alert silence could not be audited and persisted")
		}
		if _, shared := src.(*persistedAlertState); !shared {
			if _, applyErr := src.Silence(req.Fingerprint, duration); applyErr != nil {
				s.log.Warn("committed alert silence awaits evaluator reconciliation", "error", applyErr)
			}
		}
	}
	writeJSON(w, http.StatusOK, alertActionResponse{
		ActiveAlert: a, PersistenceRunning: s.pool != nil, OperationActor: auditActor(r),
		OperationReason: reason, OperationStartedAt: startedAt, AuditRef: auditRef,
	})
	return nil
}

// ackRequest is the acknowledge action body.
type ackRequest struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason,omitempty"`
}

// handleAckAlert serves POST /v1/alerts/active/ack.
func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) error {
	src, _, err := s.alertStateFor(r)
	if err != nil {
		return err
	}
	if src == nil {
		return apierror.Unavailable("the alert evaluator is not running for this tenant")
	}
	var req ackRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Fingerprint == "" {
		return apierror.Validation("fingerprint is required")
	}
	by := "unknown"
	if p := auth.PrincipalFrom(r.Context()); p != nil {
		if p.Email != "" {
			by = p.Email
		} else if p.UserID != "" {
			by = p.UserID
		}
	}
	startedAt := time.Now().UTC()
	var a alert.ActiveAlert
	var aerr error
	if s.pool == nil {
		a, aerr = src.Acknowledge(req.Fingerprint, by)
	}
	if aerr != nil {
		if errors.Is(aerr, alert.ErrNotActive) {
			return apierror.NotFound("no firing alert with that fingerprint")
		}
		return apierror.Validation(aerr.Error())
	}
	reason := boundedAlertReason(req.Reason, "Investigation accepted")
	auditRef := ""
	if s.pool != nil {
		if auErr := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			a, err = activeAlertForAction(ctx, sc, src, req.Fingerprint)
			if err != nil {
				return err
			}
			a.AckedBy, a.AckedAt = by, &startedAt
			// ARCH-005: persist the ack so it survives a restart.
			if perr := (store.AlertOps{}).Upsert(ctx, sc, store.AlertOp{
				Fingerprint: a.Fingerprint, RuleID: a.RuleID,
				SilencedUntil: a.SilencedUntil, AckedBy: a.AckedBy, AckedAt: a.AckedAt,
			}); perr != nil {
				return perr
			}
			ev, err := s.appendAlertActionAudit(ctx, sc, auditActor(r), "alert.acknowledge", a.RuleID,
				map[string]any{
					"fingerprint": a.Fingerprint, "by": by, "reason": reason,
					"starts_at": startedAt,
				})
			if err == nil {
				auditRef = alertAuditReference(ev)
			}
			return err
		}); auErr != nil {
			if errors.Is(auErr, alert.ErrNotActive) {
				return apierror.NotFound("no firing alert with that fingerprint")
			}
			s.log.Warn("alert.acknowledge audit failed", "error", auErr)
			return apierror.Unavailable("alert acknowledgement could not be audited and persisted")
		}
		if _, shared := src.(*persistedAlertState); !shared {
			if _, applyErr := src.Acknowledge(req.Fingerprint, by); applyErr != nil {
				s.log.Warn("committed alert acknowledgement awaits evaluator reconciliation", "error", applyErr)
			}
		}
	}
	writeJSON(w, http.StatusOK, alertActionResponse{
		ActiveAlert: a, PersistenceRunning: s.pool != nil, OperationActor: by,
		OperationReason: reason, OperationStartedAt: startedAt, AuditRef: auditRef,
	})
	return nil
}

type alertWorkflowOperation struct {
	Action         string     `json:"action"`
	Actor          string     `json:"actor"`
	Reason         string     `json:"reason"`
	StartedAt      time.Time  `json:"started_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	DeliveryStatus string     `json:"delivery_status"`
	AuditRef       string     `json:"audit_ref"`
}

type alertWorkflowDelivery struct {
	Connector   string    `json:"connector"`
	ExternalRef string    `json:"external_ref"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ReceiptRef  string    `json:"receipt_ref"`
}

type alertWorkflowResponse struct {
	Alert              *alert.ActiveAlert       `json:"alert,omitempty"`
	Operations         []alertWorkflowOperation `json:"operations"`
	Incident           *incident.Incident       `json:"incident,omitempty"`
	Deliveries         []alertWorkflowDelivery  `json:"deliveries"`
	EvaluatorRunning   bool                     `json:"evaluator_running"`
	PersistenceRunning bool                     `json:"persistence_running"`
	ConnectorRunning   bool                     `json:"connector_running"`
	Dependency         *alertDependencyWorkflow `json:"dependency,omitempty"`
}

// handleAlertWorkflow joins the engine's current state to durable, immutable
// operator audit receipts and (when supplied) a freshly tenant-authorized
// incident plus its persisted on-call/ticket delivery links.
func (s *Server) handleAlertWorkflow(w http.ResponseWriter, r *http.Request) error {
	ctx, flush := scopedABACDenial(r.Context())
	defer flush(s)
	r = r.WithContext(ctx)
	src, _, err := s.alertStateFor(r)
	if err != nil {
		return err
	}
	fingerprint := strings.TrimSpace(r.PathValue("fingerprint"))
	if fingerprint == "" {
		return apierror.Validation("fingerprint is required")
	}
	var active *alert.ActiveAlert
	if src != nil {
		for _, item := range src.Active() {
			if item.Fingerprint == fingerprint {
				itemCopy := item
				active = &itemCopy
				break
			}
		}
	}
	resp := alertWorkflowResponse{
		Alert: active, Operations: []alertWorkflowOperation{}, Deliveries: []alertWorkflowDelivery{},
		EvaluatorRunning: alertStateRunning(src), PersistenceRunning: s.pool != nil,
		ConnectorRunning: s.dispatcher != nil,
	}
	if s.pool == nil {
		if active == nil {
			return apierror.NotFound("no alert workflow with that fingerprint")
		}
		writeJSON(w, http.StatusOK, resp)
		return nil
	}
	incidentID := strings.TrimSpace(r.URL.Query().Get("incident_id"))
	if incidentID != "" {
		// The incident body and its delivery links are incident-plane data; the
		// route gate only proves alert.read. Require incident.read through the
		// ABAC chokepoint (which also audits a deny) before returning any incident
		// (docs/guardrails.md G7-5).
		if err := s.authorize(r.Context(), auth.PrincipalFrom(r.Context()), permIncidentRead, auth.RBACGlobal, nil); err != nil {
			return err
		}
	}
	if err := s.inTenant(r.WithContext(tenancy.WithSiloTableLock(r.Context())), func(ctx context.Context, sc tenancy.Scope) error {
		events, err := audit.ListAlertWorkflow(ctx, sc, fingerprint, 200)
		if err != nil {
			return err
		}
		for _, ev := range events {
			resp.Operations = append(resp.Operations, alertWorkflowOperationFromAudit(ev))
		}
		resp.Dependency, err = s.dependencyWorkflowInScope(ctx, sc, auth.PrincipalFrom(r.Context()), active)
		if err != nil {
			return err
		}
		if incidentID == "" {
			return nil
		}
		inc, err := (store.Incidents{}).Get(ctx, sc, incidentID)
		if err != nil {
			return err
		}
		resp.Incident = inc
		links, err := (store.IncidentIntegrations{}).ListForIncident(ctx, sc, incidentID)
		if err != nil {
			return err
		}
		for _, link := range links {
			resp.Deliveries = append(resp.Deliveries, alertWorkflowDelivery{
				Connector: link.Connector, ExternalRef: link.ExternalRef, Status: link.Status,
				CreatedAt: link.CreatedAt, UpdatedAt: link.UpdatedAt,
				ReceiptRef: fmt.Sprintf("connector:%s:%s", link.Connector, link.ExternalRef),
			})
		}
		return nil
	}); err != nil {
		return err
	}
	if active == nil && len(resp.Operations) == 0 {
		return apierror.NotFound("no alert workflow with that fingerprint")
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func alertWorkflowOperationFromAudit(ev audit.Event) alertWorkflowOperation {
	action := "acknowledged"
	if ev.Action == "alert.silence" {
		action = "silenced"
		if numberFromAuditData(ev.Data["duration_minutes"]) == 0 {
			action = "unsilenced"
		}
	}
	return alertWorkflowOperation{
		Action: action, Actor: ev.Actor, Reason: stringFromAuditData(ev.Data["reason"]),
		StartedAt: ev.CreatedAt, ExpiresAt: timeFromAuditData(ev.Data["expires_at"]),
		DeliveryStatus: "not_applicable", AuditRef: alertAuditReference(ev),
	}
}

func alertAuditReference(ev audit.Event) string {
	return fmt.Sprintf("audit:%d:%s", ev.Seq, ev.Hash)
}

func boundedAlertReason(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		value = fallback
	}
	runes := []rune(value)
	if len(runes) > 500 {
		value = string(runes[:500])
	}
	return value
}

func stringFromAuditData(value any) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func numberFromAuditData(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		n, _ := strconv.Atoi(fmt.Sprint(value))
		return n
	}
}

func timeFromAuditData(value any) *time.Time {
	raw := stringFromAuditData(value)
	if raw == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return nil
	}
	return &parsed
}
