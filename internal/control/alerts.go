// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"net/http"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// alertRequest is the create/update body for an alert rule.
const redactedAlertSecret = "***"

const (
	alertingInactiveDetail = "no query-capable TSDB backend is wired; stored alert rules are not evaluated"
	alertingSetupDoc       = "docs/alerting.md#evaluation-loop"
)

type alertingRuntimeHealth struct {
	Status           string `json:"status"`
	EvaluatorRunning bool   `json:"evaluator_running"`
	Detail           string `json:"detail"`
	Setup            string `json:"setup,omitempty"`
}

func (s *Server) alertingHealth() alertingRuntimeHealth {
	if s.alertingActive {
		return alertingRuntimeHealth{
			Status:           "ok",
			EvaluatorRunning: true,
			Detail:           "alert evaluator is running",
		}
	}
	return alertingRuntimeHealth{
		Status:           "degraded",
		EvaluatorRunning: false,
		Detail:           alertingInactiveDetail,
		Setup:            alertingSetupDoc,
	}
}

type alertRequest struct {
	Name             string                       `json:"name"`
	Enabled          *bool                        `json:"enabled"`
	Metric           string                       `json:"metric"`
	Match            map[string]string            `json:"match"`
	Type             string                       `json:"type"`
	Comparison       string                       `json:"comparison"`
	Threshold        float64                      `json:"threshold"`
	Window           int                          `json:"window"`
	Sensitivity      float64                      `json:"sensitivity"`
	ForN             int                          `json:"for_n"`
	RenotifySeconds  int                          `json:"renotify_seconds"`
	Severity         string                       `json:"severity"`
	Channels         []alert.ChannelSpec          `json:"channels"`
	Trap             *alert.TrapMatch             `json:"trap"`
	QuerySource      *alert.QuerySourceInput      `json:"query_source,omitempty"`
	PathHealthSource *alert.PathHealthSourceInput `json:"path_health_source,omitempty"`
	SeasonalSource   *alert.SeasonalBaselineInput `json:"seasonal_source,omitempty"`
	// approved is the caller's tenant egress allowlist, set by the handler
	// before toRule; unset means the default guard only (fail closed).
	approved crypto.InternalDestinations
}

// keep fills in what an edit leaves out from the saved rule. One that becomes another kind of rule, or gets another
// source, says all about what it watches.
func (req *alertRequest) keep(saved *alert.Rule, fields editFields) {
	watches := []string{"comparison", "threshold", "window", "sensitivity", "trap"}
	switch trap := string(alert.Trap); {
	case req.QuerySource != nil || req.PathHealthSource != nil:
		watches = append(watches, "metric", "match", "type")
	case !fields["type"] || req.Type == string(saved.Type):
		watches = nil
	case req.Type == trap || string(saved.Type) == trap: // a trap has no metric, and a metric no trap
		watches = append(watches, "metric", "match")
	}
	for _, field := range watches {
		fields[field] = true
	}
	fields["query_source"], fields["path_health_source"], fields["seasonal_source"] = true, true, true
	keepLeftOut(req, alertRequest{Name: saved.Name, Enabled: &saved.Enabled, Metric: saved.Metric, Match: saved.Match, Type: string(saved.Type),
		Comparison: string(saved.Comparison), Threshold: saved.Threshold, Window: saved.Window, Sensitivity: saved.Sensitivity, ForN: saved.ForN,
		RenotifySeconds: saved.RenotifySeconds, Severity: string(saved.Severity), Channels: saved.Channels, Trap: saved.Trap}, fields)
}

func (req alertRequest) toRule() (alert.Rule, error) {
	if req.QuerySource != nil && req.PathHealthSource != nil ||
		req.SeasonalSource != nil && (req.QuerySource != nil || req.PathHealthSource != nil) {
		return alert.Rule{}, apierror.Validation("select one alert source")
	}
	if req.QuerySource != nil || req.PathHealthSource != nil {
		sourceName, metric := "query_source", alert.QueryMetric
		if req.PathHealthSource != nil {
			sourceName, metric = "path_health_source", alert.PathHealthMetric
		}
		if req.Metric != "" || req.Type != "" || req.Comparison != "" || req.Threshold != 0 || len(req.Match) != 0 || req.Window != 0 || req.Sensitivity != 0 || req.Trap != nil {
			return alert.Rule{}, apierror.Validation(sourceName + " replaces metric, match, type, comparison, threshold, baseline and trap fields")
		}
		req.Metric, req.Type, req.Comparison, req.Threshold = metric, string(alert.Threshold), string(alert.GTE), 1
	}
	if req.SeasonalSource != nil && req.SeasonalSource.Flow != nil {
		if req.Metric != "" || len(req.Match) != 0 || req.Type != "" || req.Comparison != "" || req.Threshold != 0 || req.Trap != nil {
			return alert.Rule{}, apierror.Validation("a seasonal flow view supplies the baseline rule's source and type")
		}
		req.Metric, req.Type = alert.SeasonalFlowMetric, string(alert.Baseline)
		if req.Window == 0 {
			req.Window = 20
		}
		if req.Sensitivity == 0 {
			req.Sensitivity = 3
		}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	severity := alert.Severity(req.Severity)
	if severity == "" {
		severity = alert.SeverityWarning
	}
	r := alert.Rule{
		Name:            req.Name,
		Enabled:         enabled,
		Metric:          req.Metric,
		Match:           req.Match,
		Type:            alert.RuleType(req.Type),
		Comparison:      alert.Comparison(req.Comparison),
		Threshold:       req.Threshold,
		Window:          req.Window,
		Sensitivity:     req.Sensitivity,
		ForN:            req.ForN,
		RenotifySeconds: req.RenotifySeconds,
		Severity:        severity,
		Channels:        req.Channels,
		Trap:            req.Trap,
	}
	if err := r.Validate(); err != nil {
		return alert.Rule{}, apierror.Validation(err.Error())
	}
	alert.NormalizeTrapRule(&r) // D-61: fixed metric, >= 1 condition, canonical OIDs
	// AUTHZ-16: a webhook channel's URL is tenant-supplied and drives an outbound
	// request from the control plane, so it must clear the same deny-by-default
	// SSRF + HTTPS guard the channel-test path applies — a private/link-local/
	// metadata/loopback (or non-https) destination must not even be stored. The
	// rejection is identical to the test path's, so neither surface is an oracle.
	if err := guardAlertChannels(r.Channels, req.approved); err != nil {
		return alert.Rule{}, err
	}
	return r, nil
}

// redactRule blanks webhook secrets so they are never returned in an API
// response (the engine still reads the stored secret to sign — guardrail 6).
func redactRule(r *alert.Rule) alert.Rule {
	out := *r
	if len(r.Channels) > 0 {
		ch := make([]alert.ChannelSpec, len(r.Channels))
		copy(ch, r.Channels)
		for i := range ch {
			if ch[i].Secret != "" {
				ch[i].Secret = redactedAlertSecret
			}
		}
		out.Channels = ch
	}
	return out
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) error {
	var rules []alert.Rule
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		rs, e := store.AlertRules{}.List(ctx, sc)
		rules = rs
		return e
	}); err != nil {
		return err
	}
	items := make([]alert.Rule, len(rules))
	for i := range rules {
		items[i] = redactRule(&rules[i])
	}
	resp := map[string]any{"items": items, "alerting_active": s.alertingActive}
	if !s.alertingActive {
		// ARCH-002/CORRECT-006: don't let the UI imply these rules fire. Say so.
		resp["warning"] = "ALERTING INACTIVE: " + alertingInactiveDetail + "; see " + alertingSetupDoc
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// WithAlertingActive records whether the alert evaluator is running in this
// profile so the rules API can tell the operator the truth (ARCH-002).
func (s *Server) WithAlertingActive(active bool) *Server {
	s.alertingActive = active
	return s
}

// WithCorrelationActive records whether cross-plane incident correlation is
// running in this profile.
//
// DPR-151: /v1/incidents returned a bare items array, so an empty list meant
// both "this tenant has no incidents" and "nothing in this deployment is
// correlating planes into incidents" — and the second is the one an operator
// needs to know. The alert evaluator already reports itself this way; the
// correlator is the same kind of fact about the same kind of surface.
func (s *Server) WithCorrelationActive(active bool) *Server {
	s.correlationActive = active
	return s
}

func (s *Server) handleCreateAlert(w http.ResponseWriter, r *http.Request) error {
	var req alertRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	approved, err := s.internalDestinationsFor(r.Context())
	if err != nil {
		return err
	}
	req.approved = approved
	rule, err := req.toRule()
	if err != nil {
		return err
	}
	// WEB-09: nothing to resolve a redacted secret against on create.
	if err := rejectUnresolvedRedactedSecrets(&rule); err != nil {
		return err
	}
	var created *alert.Rule
	switch {
	case req.SeasonalSource != nil:
		actor := auth.PrincipalFrom(r.Context())
		created, err = s.createSeasonalAlertRule(r.Context(), actor, rule, req.SeasonalSource, s.pathAlertRequestCredential(r, actor))
	case req.PathHealthSource != nil:
		actor := auth.PrincipalFrom(r.Context())
		created, err = s.createPathHealthAlertRule(r.Context(), actor, rule, *req.PathHealthSource, s.pathAlertRequestCredential(r, actor), nil)
	default:
		created, err = s.createAlertRule(r.Context(), auth.PrincipalFrom(r.Context()), rule, req.QuerySource,
			func(ctx context.Context, sc tenancy.Scope, created *alert.Rule) error {
				return s.recordAudit(ctx, sc, r, "alert.create", created.ID, map[string]any{"name": created.Name})
			})
	}
	if err != nil {
		return err
	}
	w.Header().Set("Location", "/v1/alerts/"+created.ID)
	out := redactRule(created)
	if !s.alertingActive {
		// ARCH-002/CORRECT-006: the rule is persisted (config survives a profile
		// change) but will NOT fire until a query backend is wired. Surface that
		// as a Warning HEADER, NOT by wrapping the body: the create response must
		// stay a consistent bare alert.Rule — the web client (web/src/api/alerts.ts
		// expects AlertRule) and the API contract depend on it. This keeps the
		// "never silently store a dead rule" guarantee without breaking the shape.
		w.Header().Set("Warning", `199 - "alert rule stored but NOT evaluated: alerting is inactive (no query-capable TSDB backend); see docs/alerting.md#evaluation-loop"`)
		w.Header().Set("X-Probectl-Alerting-Active", "false")
	}
	writeJSON(w, http.StatusCreated, &out)
	return nil
}

func (s *Server) handleGetAlert(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var rule *alert.Rule
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		x, e := store.AlertRules{}.Get(ctx, sc, id)
		rule = x
		return e
	}); err != nil {
		return err
	}
	out := redactRule(rule)
	writeJSON(w, http.StatusOK, &out)
	return nil
}

func (s *Server) handleUpdateAlert(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var req alertRequest
	fields, err := decodeEdit(r, &req)
	if err != nil {
		return err
	}
	if req.SeasonalSource != nil {
		return apierror.Validation("change the weekly source through the seasonal-source operation")
	}
	approved, err := s.internalDestinationsFor(r.Context())
	if err != nil {
		return err
	}
	var observed *alert.Rule
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		observed, err = (store.AlertRules{}).Get(ctx, sc, id)
		return err
	}); err != nil {
		return err
	}
	req.keep(observed, fields)
	req.approved = approved
	rule, err := req.toRule()
	if err != nil {
		return err
	}
	actor := auth.PrincipalFrom(r.Context())
	if rule.Metric == alert.SeasonalFlowMetric && (observed.Metric != alert.SeasonalFlowMetric || rule.Enabled && !observed.HasSeasonalSource) {
		return apierror.Validation("an enabled seasonal flow rule requires its complete saved view source")
	}
	if rule.Metric == alert.PathHealthMetric && observed.Metric != alert.PathHealthMetric && req.PathHealthSource == nil {
		return apierror.Validation("a path-health rule requires its complete source")
	}
	var query *preparedAlertQuery
	var pathSource *preparedAlertPathHealth
	if req.PathHealthSource != nil {
		if observed.HasTagFilter {
			return apierror.Validation("clear the test tag filter before changing to a path-health source")
		}
		pathSource, err = s.prepareAlertPathHealth(r.Context(), actor, *req.PathHealthSource, permAlertWrite, s.pathAlertRequestCredential(r, actor))
		if err != nil {
			return err
		}
		defer pathSource.Close()
		r = r.WithContext(pathSource.ctx)
		if err := pathSource.credential(pathSource.ctx); err != nil {
			return err
		}
	}
	if req.QuerySource != nil {
		if observed.HasTagFilter {
			return apierror.Validation("clear the test tag filter before changing to a saved-query source")
		}
		query, err = s.prepareAlertQuery(r.Context(), actor, *req.QuerySource)
		if err != nil {
			return err
		}
		defer query.Close()
		r = r.WithContext(query.ctx)
	}
	var prepared *alert.TagFilter
	if observed.HasTagFilter {
		if rule.Type == alert.Trap {
			return apierror.Validation("clear the current test tag filter before changing to a trap rule")
		}
		bounded, release, err := s.beginAlertTagOperation(w, r)
		if err != nil {
			return err
		}
		defer release()
		r = bounded
		actor := auth.PrincipalFrom(r.Context())
		if actor == nil || actor.UserID == "" {
			return apierror.Unauthorized("a current user is required for alert metadata")
		}
		r = r.WithContext(tenancy.WithTenant(r.Context(), tenancy.ID(actor.TenantID)))
		authority, err := loadAlertTagAuthority(r.Context(), s.pool, actor.TenantID, actor.UserID)
		if err != nil {
			return err
		}
		for _, permission := range append(alertTagPermissions(), permAlertWrite) {
			if !authority.permitsRequest(r.Context(), actor, permission) {
				return apierror.Forbidden("current alert and source grants are required")
			}
		}
		budget := flowstore.ExplorerOperationBudget(r.Context(), s.flowStore)
		var saved *alert.TagFilter
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			saved, err = (store.AlertRules{}).GetTagFilter(ctx, sc, id, observed.UpdatedAt, budget.MemoryBytes/4)
			return err
		}); err != nil {
			return alertTagFilterError(w, err)
		}
		if saved == nil {
			return alertTagFilterError(w, store.ErrAlertTagFilterChanged)
		}
		prepared, err = prepareAlertTagFilter(r.Context(), s.pool, s.flowStore, auth.PrincipalFrom(r.Context()), alert.TagFilterInput{TargetKind: saved.TargetKind, Filter: saved.Filter}, saved.TagIDs)
		if err != nil {
			return alertTagFilterError(w, err)
		}
	}
	var updated *alert.Rule
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		before, e := store.AlertRules{}.Get(ctx, sc, id)
		if e != nil {
			return e
		}
		if !before.UpdatedAt.Equal(observed.UpdatedAt) {
			return apierror.Conflict("alert configuration changed; refresh before saving")
		}
		preserveRedactedAlertSecrets(&rule, before)
		// WEB-09: a redacted secret that could not be preserved (e.g. the URL
		// changed) must not be stored as the literal "***" and signed with.
		if e := rejectUnresolvedRedactedSecrets(&rule); e != nil {
			return e
		}
		x, e := store.AlertRules{}.Update(ctx, sc, id, rule)
		if e != nil {
			return e
		}
		if prepared != nil {
			x, e = (store.AlertRules{}).SetTagFilter(ctx, sc, id, x.UpdatedAt, prepared)
			if e != nil {
				return e
			}
		}
		if query != nil {
			x, e = (store.AlertRules{}).SetQuerySource(ctx, sc, id, x.UpdatedAt, &query.source, flowstore.ExplorerQueryBudget(s.flowStore).MemoryBytes/8,
				func(ctx context.Context, sc tenancy.Scope) error { return s.publishAlertQuery(ctx, sc, actor, query) })
			if e != nil {
				return e
			}
			if e := s.recordAlertQueryAudit(ctx, sc, actor.UserID, "alert.query_source.set", id, &query.source); e != nil {
				return e
			}
		}
		if pathSource != nil {
			x, e = (store.AlertRules{}).SetPathHealthSource(ctx, sc, id, x.UpdatedAt, &pathSource.source, pathSource.query.op.budget.MemoryBytes/8,
				func(ctx context.Context, sc tenancy.Scope) error {
					return s.publishAlertPathHealth(ctx, sc, actor, pathSource)
				})
			if e != nil {
				return alertPathHealthError(e)
			}
			if e := recordAlertPathHealthAudit(ctx, sc, actor.UserID, "alert.path_health_source.set", id, &pathSource.source); e != nil {
				return e
			}
		}
		updated = x
		return s.recordAudit(ctx, sc, r, "alert.update", id, map[string]any{"name": x.Name})
	}); err != nil {
		return err
	}
	out := redactRule(updated)
	writeJSON(w, http.StatusOK, &out)
	return nil
}

func (s *Server) handleDeleteAlert(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if e := (store.AlertEvaluations{}).DeleteRule(ctx, sc, id); e != nil {
			return e
		}
		if e := (store.AlertRules{}).Delete(ctx, sc, id); e != nil {
			return e
		}
		return s.recordAudit(ctx, sc, r, "alert.delete", id, nil)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func preserveRedactedAlertSecrets(next *alert.Rule, before *alert.Rule) {
	if next == nil || before == nil {
		return
	}
	for i := range next.Channels {
		if next.Channels[i].Secret != redactedAlertSecret || i >= len(before.Channels) {
			continue
		}
		prev := before.Channels[i]
		if prev.Type == next.Channels[i].Type && prev.URL == next.Channels[i].URL {
			next.Channels[i].Secret = prev.Secret
		}
	}
}

// rejectUnresolvedRedactedSecrets fails closed (WEB-09): a channel whose secret
// is still the redaction sentinel "***" after preserveRedactedAlertSecrets would
// be stored verbatim and the alert engine would then sign webhook deliveries
// with the literal "***" (a publicly known value) — receivers reject them or
// accept forgeable signatures. preserveRedactedAlertSecrets only carries the
// stored secret forward when the channel's type AND URL are unchanged, so a
// routine URL edit that leaves the secret redacted lands here. On create there
// is nothing to resolve it against. Either way the operator must re-enter the
// real secret; a redacted sentinel can never become the stored secret.
func rejectUnresolvedRedactedSecrets(r *alert.Rule) error {
	if r == nil {
		return nil
	}
	for i := range r.Channels {
		if r.Channels[i].Secret == redactedAlertSecret {
			return apierror.Validation(fmt.Sprintf(
				"channel %d: the redacted webhook secret %q cannot be stored — re-enter the secret (it is kept automatically only when the channel URL is unchanged)",
				i+1, redactedAlertSecret))
		}
	}
	return nil
}
