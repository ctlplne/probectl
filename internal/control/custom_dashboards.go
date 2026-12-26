// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Custom dashboards (blind test G4): a user picks what goes on a board —
// charts of chosen tests' measurements, live counts, firing alerts, top
// talkers — and the rolling window it shows. Panels read the same tenant-
// scoped APIs the rest of the UI reads; the board only stores the choice.

const (
	maxCustomDashboardPanels  = 24
	maxCustomPanelTests       = 10
	maxCustomPanelTitleLength = 80
)

var (
	customDashboardWindows = map[string]bool{"15m": true, "1h": true, "6h": true, "24h": true}
	customPanelIDRE        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	customTestMetrics      = map[string]bool{"latency": true, "availability": true, "loss": true, "rtt": true}
	// customTrafficBy is what a traffic panel splits the traffic by.
	customTrafficBy = map[string]bool{flowstore.BySrc: true, flowstore.ByDst: true, flowstore.ByPair: true,
		flowstore.ByPort: true, flowstore.ByASName: true, flowstore.BySite: true}
	// customPanelMetrics lists each panel kind's metrics; a kind with no
	// entry takes no metric.
	customPanelMetrics = map[string]map[string]bool{
		"verdict":     nil, // is all well?
		"test_state":  nil, // how tests are doing now
		"test_metric": customTestMetrics,
		"test_grid":   customTestMetrics,
		"stat":        {"open_incidents": true, "firing_alerts": true, "failing_tests": true, "agents_online": true},
		"alerts":      nil,
		"flow_top":    customTrafficBy,
		"flow_chart":  customTrafficBy,
	}
)

type customDashboardPanel struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Title   string   `json:"title"`
	Width   string   `json:"width,omitempty"`
	Metric  string   `json:"metric,omitempty"`
	TestIDs []string `json:"test_ids,omitempty"`
}

type customDashboardLayout struct {
	Window string                 `json:"window"`
	Panels []customDashboardPanel `json:"panels"`
}

type customDashboardRequest struct {
	Name   string                `json:"name"`
	Shared bool                  `json:"shared"`
	Layout customDashboardLayout `json:"layout"`
}

type customDashboardList struct {
	Items []store.CustomDashboard `json:"items"`
}

// clean validates a board and normalizes it (trimmed text, default width,
// generated panel ids). It returns every referenced test id, sorted.
func (req *customDashboardRequest) clean() ([]string, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 120 {
		return nil, apierror.Validation("dashboard name must be between 1 and 120 characters")
	}
	if !customDashboardWindows[req.Layout.Window] {
		return nil, apierror.Validation("window must be one of 15m, 1h, 6h or 24h")
	}
	if n := len(req.Layout.Panels); n == 0 || n > maxCustomDashboardPanels {
		return nil, apierror.Validation(fmt.Sprintf("a dashboard has between 1 and %d panels", maxCustomDashboardPanels))
	}
	seen := map[string]bool{}
	tests := map[string]bool{}
	for i := range req.Layout.Panels {
		p := &req.Layout.Panels[i]
		if err := p.clean(i, seen); err != nil {
			return nil, err
		}
		for _, id := range p.TestIDs {
			tests[id] = true
		}
	}
	ids := make([]string, 0, len(tests))
	for id := range tests {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (p *customDashboardPanel) clean(i int, seen map[string]bool) error {
	p.ID = strings.TrimSpace(p.ID)
	if p.ID == "" {
		p.ID = fmt.Sprintf("p%d", i+1)
	}
	if !customPanelIDRE.MatchString(p.ID) || seen[p.ID] {
		return apierror.Validation(fmt.Sprintf("panel %d: id must be unique, 1-40 letters, digits, - or _", i+1))
	}
	seen[p.ID] = true
	p.Title = strings.TrimSpace(p.Title)
	if p.Title == "" || utf8.RuneCountInString(p.Title) > maxCustomPanelTitleLength {
		return apierror.Validation(fmt.Sprintf("panel %d: title must be between 1 and %d characters", i+1, maxCustomPanelTitleLength))
	}
	switch p.Width {
	case "":
		p.Width = "half"
	case "half", "full":
	default:
		return apierror.Validation(fmt.Sprintf("panel %q: width must be half or full", p.Title))
	}
	metrics, known := customPanelMetrics[p.Kind]
	if !known {
		return apierror.Validation(fmt.Sprintf("panel %q: kind must be verdict, test_state, test_metric, test_grid, stat, alerts, flow_top or flow_chart", p.Title))
	}
	if p.Kind == "flow_top" && p.Metric == "" {
		p.Metric = flowstore.ByPair // what the panel showed before it could be chosen
	}
	switch {
	case metrics == nil && p.Metric != "":
		return apierror.Validation(fmt.Sprintf("panel %q: a %s panel takes no metric", p.Title, p.Kind))
	case metrics != nil && !metrics[p.Metric]:
		return apierror.Validation(fmt.Sprintf("panel %q: metric must be one of %s", p.Title, strings.Join(customPanelMetricNames(metrics), ", ")))
	}
	return p.cleanTests()
}

func (p *customDashboardPanel) cleanTests() error {
	switch p.Kind {
	case "test_metric", "test_grid":
		if len(p.TestIDs) == 0 {
			return apierror.Validation(fmt.Sprintf("panel %q: choose at least one test", p.Title))
		}
	case "alerts", "test_state":
	default:
		if len(p.TestIDs) > 0 {
			return apierror.Validation(fmt.Sprintf("panel %q: a %s panel takes no tests", p.Title, p.Kind))
		}
		return nil
	}
	if len(p.TestIDs) > maxCustomPanelTests {
		return apierror.Validation(fmt.Sprintf("panel %q: at most %d tests", p.Title, maxCustomPanelTests))
	}
	dup := map[string]bool{}
	for i, id := range p.TestIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		if !uuidShaped(id) || dup[id] {
			return apierror.Validation(fmt.Sprintf("panel %q: test ids must be distinct test UUIDs", p.Title))
		}
		dup[id] = true
		p.TestIDs[i] = id
	}
	return nil
}

func customPanelMetricNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// customDashboardOwner is the caller's owner key, the same one saved report
// views use.
func customDashboardOwner(r *http.Request) (string, error) {
	owner := dashboardActorID(r)
	if owner == "" {
		return "", apierror.Unauthorized("authentication required")
	}
	return owner, nil
}

func (s *Server) handleListCustomDashboards(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	var items []store.CustomDashboard
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		items, err = (store.CustomDashboards{}).List(ctx, sc, owner)
		return err
	}); err != nil {
		return err
	}
	if items == nil {
		items = []store.CustomDashboard{}
	}
	writeJSON(w, http.StatusOK, customDashboardList{Items: items})
	return nil
}

func (s *Server) handleGetCustomDashboard(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	var d store.CustomDashboard
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		d, err = (store.CustomDashboards{}).Get(ctx, sc, r.PathValue("id"), owner)
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

// decodeCustomDashboard reads and validates a board, then checks inside the
// tenant scope that every test it names is one of the tenant's tests.
func decodeCustomDashboard(r *http.Request) (customDashboardRequest, []string, error) {
	var req customDashboardRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, nil, err
	}
	tests, err := req.clean()
	return req, tests, err
}

func checkCustomDashboardTests(ctx context.Context, sc tenancy.Scope, tests []string) error {
	unknown, err := (store.CustomDashboards{}).UnknownTests(ctx, sc, tests)
	if err != nil {
		return err
	}
	if len(unknown) > 0 {
		return apierror.Validation("these tests are not tests in this tenant: " + strings.Join(unknown, ", "))
	}
	return nil
}

func (req customDashboardRequest) input() (store.CustomDashboardInput, error) {
	layout, err := json.Marshal(req.Layout)
	if err != nil {
		return store.CustomDashboardInput{}, err
	}
	return store.CustomDashboardInput{Name: req.Name, Shared: req.Shared, Layout: layout}, nil
}

func (s *Server) handleCreateCustomDashboard(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	req, tests, err := decodeCustomDashboard(r)
	if err != nil {
		return err
	}
	in, err := req.input()
	if err != nil {
		return err
	}
	var created store.CustomDashboard
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := checkCustomDashboardTests(ctx, sc, tests); err != nil {
			return err
		}
		var err error
		if created, err = (store.CustomDashboards{}).Create(ctx, sc, owner, in); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "dashboard.custom_create", created.ID, map[string]any{
			"panels": len(req.Layout.Panels), "shared": req.Shared,
		})
	}); err != nil {
		return err
	}
	w.Header().Set("Location", "/v1/custom-dashboards/"+created.ID)
	writeJSON(w, http.StatusCreated, created)
	return nil
}

func (s *Server) handleUpdateCustomDashboard(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	req, tests, err := decodeCustomDashboard(r)
	if err != nil {
		return err
	}
	in, err := req.input()
	if err != nil {
		return err
	}
	var updated store.CustomDashboard
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := checkCustomDashboardTests(ctx, sc, tests); err != nil {
			return err
		}
		var err error
		if updated, err = (store.CustomDashboards{}).Update(ctx, sc, r.PathValue("id"), owner, in); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "dashboard.custom_update", updated.ID, map[string]any{
			"panels": len(req.Layout.Panels), "shared": req.Shared,
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, updated)
	return nil
}

func (s *Server) handleDeleteCustomDashboard(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.CustomDashboards{}).Delete(ctx, sc, id, owner); err != nil {
			return err
		}
		screens, err := store.NewMCPTokens(s.pool).RevokeScreensScoped(ctx, sc, id)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "dashboard.custom_delete", id, map[string]any{"screens_ended": screens})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
