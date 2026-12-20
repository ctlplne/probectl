// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

// The SLI tracker + error-budget + multi-window burn-rate engine. Burn rate
// is the Google SRE method: burn = errorRate(window) / (1 - target), so
// burn 1 consumes exactly the budget over the SLO window. Alerts require BOTH
// a long and a short window to exceed the threshold (the multi-window AND):
// the long window proves it's sustained (kills noise), the short window
// proves it's still happening (kills slow/stale alerts) — the S45 watch-out.
//
//	page (critical): burn ≥ 14.4 over 1h AND 5m   — budget gone in ~2 days
//	                 burn ≥  6   over 6h AND 30m  — budget gone in ~5 days
//	ticket (warning): burn ≥ 1   over 3d AND 6h   — budget exactly on empty
//
// Cold start (the other watch-out): an SLO with fewer than MinEvents total
// events in its long alert window never alerts and reports cold_start=true —
// an empty baseline is not an outage.

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

// MinEvents is the cold-start floor: below this many events in the longest
// alert window, burn alerts stay quiet and the status says so.
const MinEvents = 50

// burnWindow pairs a long and short window with a threshold and severity.
type burnWindow struct {
	name     string
	long     time.Duration
	short    time.Duration
	burn     float64
	severity incident.Severity
}

// The Google SRE multi-window multi-burn-rate ladder, the default when
// PROBECTL_SLO_BURN_WINDOWS is empty.
var defaultBurnWindows = []burnWindow{
	{name: "fast", long: time.Hour, short: 5 * time.Minute, burn: 14.4, severity: incident.SeverityCritical},
	{name: "medium", long: 6 * time.Hour, short: 30 * time.Minute, burn: 6, severity: incident.SeverityCritical},
	{name: "slow", long: 3 * 24 * time.Hour, short: 6 * time.Hour, burn: 1, severity: incident.SeverityWarning},
}

// minuteBucket aggregates one minute of SLI events.
type minuteBucket struct {
	good  uint64 // counted live
	total uint64
	// restoredGood and restoredTotal are what the last history restore read
	// from the metric store for this minute (FX-48, F42), before the handover;
	// each restore replaces them.
	restoredGood  uint64
	restoredTotal uint64
}

// sloState is one SLO's per-tenant event window + alert latching.
type sloState struct {
	buckets   map[int64]*minuteBucket // unix-minute → counts (pruned to window)
	firing    map[string]bool         // burn-window name → currently firing
	dataSince time.Time               // first accepted result, or the earliest restored minute
	// handover is the time, to the millisecond, the first history restore
	// (FX-48, F42) was opened: results dated before it are counted from the
	// metric store only, later ones live only, so no result counts twice and
	// none in the handover minute is lost. Zero = never restored: every live
	// result counts.
	handover time.Time
}

// BurnRate is one window's current burn (status payload).
type BurnRate struct {
	Window string  `json:"window"` // fast | medium | slow
	Long   string  `json:"long"`
	Short  string  `json:"short"`
	Burn   float64 `json:"burn"`   // observed long-window burn
	Limit  float64 `json:"limit"`  // the threshold
	Firing bool    `json:"firing"` // both windows over the limit
}

// Status is one SLO's tenant-scoped state (the /v1/slos payload).
type Status struct {
	Name string `json:"name"`
	// Source is "deployment" for a definition from PROBECTL_SLO_DIR and
	// "tenant" for one the tenant authored through the API, CLI or UI. Only
	// a tenant definition can be edited or deleted by the tenant.
	Source               string  `json:"source"`
	DisplayName          string  `json:"display_name,omitempty"`
	Service              string  `json:"service"`
	Team                 string  `json:"team,omitempty"`
	Objective            float64 `json:"objective"`
	Window               string  `json:"window"`
	Attainment           float64 `json:"attainment"` // good/total over the SLO window
	ErrorBudgetRemaining float64 `json:"error_budget_remaining"`
	TotalEvents          uint64  `json:"total_events"`
	ColdStart            bool    `json:"cold_start"`
	// WindowFilling is true while less than a full budget window of results
	// is held (now-DataSince < Window). The engine is in-RAM
	// (docs/adr/volatile-stores.md); after a control-plane restart the window
	// is rebuilt from the stored probe results (Restore), which moves DataSince
	// back, so the flag stays set only while the metric store keeps less
	// history than the window. While it is set the
	// Attainment/ErrorBudgetRemaining above cover only a PARTIAL window, so a
	// healthy-looking budget must NOT be read as a full-window pass (a burned
	// budget is a real signal regardless). This is the honest "window still
	// filling" signal — distinct from ColdStart, which only tracks the MinEvents
	// floor and flips to false once 50 events accrue, long before the budget
	// window is representative. CORRECT-008.
	WindowFilling bool `json:"window_filling"`
	// DataSince starts with the first matching result for this SLO. A status
	// read and a different SLO's activity cannot establish this boundary.
	DataSince time.Time  `json:"data_since,omitzero"`
	BurnRates []BurnRate `json:"burn_rates"`
}

// Engine evaluates the loaded SLOs over the result stream, per tenant.
type Engine struct {
	mu   sync.Mutex
	slos []SLO
	// authored holds each tenant's own definitions (FX-48), replaced whole by
	// SetTenantDefinitions. A deployment definition wins a name clash.
	authored map[string][]SLO
	tenants  map[string]map[string]*sloState // tenant → slo name → state
	clock    func() time.Time
	windows  []burnWindow // the burn-rate ladder (WithBurnWindows)
}

// NewEngine builds the engine over validated SLOs.
func NewEngine(slos []SLO) *Engine {
	return &Engine{
		slos:     append([]SLO(nil), slos...),
		authored: map[string][]SLO{},
		tenants:  map[string]map[string]*sloState{},
		clock:    time.Now,
		windows:  append([]burnWindow(nil), defaultBurnWindows...),
	}
}

// definitionsFor is every definition that applies to tenant: the deployment's
// bound or deployment-wide ones, then the tenant's own whose names are free.
// The caller holds e.mu.
func (e *Engine) definitionsFor(tenant string) []SLO {
	var out []SLO
	taken := map[string]bool{}
	for _, s := range e.slos {
		if s.ForTenant(tenant) {
			out = append(out, s)
			taken[s.Name] = true
		}
	}
	for _, s := range e.authored[tenant] {
		if !taken[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// DeploymentSLONames lists the names the deployment's definitions take for
// tenant; a tenant definition cannot reuse one.
func (e *Engine) DeploymentSLONames(tenant string) map[string]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := map[string]bool{}
	for _, s := range e.slos {
		if s.ForTenant(tenant) {
			names[s.Name] = true
		}
	}
	return names
}

// SetTenantDefinitions replaces tenant's authored definitions. State for a
// definition that is gone, or that now selects different results, is
// dropped; an edit that keeps the selector keeps its events and re-arms its
// burn-rate alerts.
func (e *Engine) SetTenantDefinitions(tenant string, defs []SLO) {
	e.mu.Lock()
	defer e.mu.Unlock()
	previous := map[string]SLO{}
	for _, s := range e.authored[tenant] {
		previous[s.Name] = s
	}
	next := make([]SLO, 0, len(defs))
	for _, s := range defs {
		s.TenantID, s.Authored = tenant, true
		next = append(next, s)
	}
	if len(next) == 0 {
		delete(e.authored, tenant)
	} else {
		e.authored[tenant] = next
	}
	live := map[string]SLO{}
	for _, s := range e.definitionsFor(tenant) {
		live[s.Name] = s
	}
	for name, st := range e.tenants[tenant] {
		current, ok := live[name]
		before, wasAuthored := previous[name]
		switch {
		case !ok:
			delete(e.tenants[tenant], name)
		case wasAuthored && !current.sameSelector(before):
			delete(e.tenants[tenant], name)
		case wasAuthored && !current.sameDefinition(before):
			st.firing = map[string]bool{}
		}
	}
}

// WithClock overrides the engine's time source and returns the engine.
// Deterministic tests need it: evaluation windows are anchored at "now", so a
// test that feeds fixed-timestamp events but evaluates against the wall clock
// is a time bomb — it fails the day its events age past the SLO window (the
// sloapi tests did exactly that). Production code never calls this; the
// default is time.Now.
func (e *Engine) WithClock(now func() time.Time) *Engine {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.clock = now
	return e
}

// SLOs returns the loaded definitions (sorted by name).
func (e *Engine) SLOs() []SLO {
	out := append([]SLO(nil), e.slos...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SLOsFor returns the definitions that apply to tenant (DPR-068): the ones
// bound to it, any deployment-wide ones and the tenant's own.
func (e *Engine) SLOsFor(tenant string) []SLO {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.slosForLocked(tenant)
}

func (e *Engine) slosForLocked(tenant string) []SLO {
	out := e.definitionsFor(tenant)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (e *Engine) state(tenant, name string) *sloState {
	ts, ok := e.tenants[tenant]
	if !ok {
		ts = map[string]*sloState{}
		e.tenants[tenant] = ts
	}
	st, ok := ts[name]
	if !ok {
		st = &sloState{buckets: map[int64]*minuteBucket{}, firing: map[string]bool{}, dataSince: e.clock()}
		ts[name] = st
	}
	return st
}

// ObserveResult feeds one synthetic result into every matching SLI and
// returns burn-rate signals raised by the transition into a firing state
// (latched: one signal per window per episode, re-armed when it clears).
func (e *Engine) ObserveResult(tenant, canaryType, target, testID string, success bool, at time.Time) []incident.Signal {
	if tenant == "" || (target == "" && testID == "") {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	var sigs []incident.Signal
	for _, s := range e.definitionsFor(tenant) {
		if !s.Matches(canaryType, target, testID) {
			continue
		}
		st := e.state(tenant, s.Name)
		if !st.handover.IsZero() && at.Before(st.handover) {
			continue // the metric store holds it, and the restore counts it
		}
		if st.dataSince.IsZero() {
			st.dataSince = e.clock() // the first live result after a handover
		}
		minute := at.UTC().Truncate(time.Minute).Unix()
		b, ok := st.buckets[minute]
		if !ok {
			b = &minuteBucket{}
			st.buckets[minute] = b
			st.prune(s.Window, at)
		}
		b.total++
		if success {
			b.good++
		}
		sigs = append(sigs, e.evaluateLocked(tenant, s, st, at)...)
	}
	return sigs
}

// prune drops buckets older than the SLO window (the budget window bounds
// retention; alert windows are always shorter).
func (st *sloState) prune(window time.Duration, now time.Time) {
	cutoff := now.Add(-window).UTC().Truncate(time.Minute).Unix()
	for m := range st.buckets {
		if m < cutoff {
			delete(st.buckets, m)
		}
	}
}

// rates returns (good, total) over the trailing window ending at now.
func (st *sloState) rates(window time.Duration, now time.Time) (good, total uint64) {
	from := now.Add(-window).UTC().Truncate(time.Minute).Unix()
	to := now.UTC().Truncate(time.Minute).Unix()
	for m, b := range st.buckets {
		if m >= from && m <= to {
			good += b.good + b.restoredGood
			total += b.total + b.restoredTotal
		}
	}
	return good, total
}

// burn computes errorRate(window)/(1-target); ok=false with no events.
func (st *sloState) burn(window time.Duration, objective float64, now time.Time) (float64, uint64, bool) {
	good, total := st.rates(window, now)
	if total == 0 {
		return 0, 0, false
	}
	errRate := 1 - float64(good)/float64(total)
	return errRate / (1 - objective), total, true
}

// evaluateLocked checks the burn ladder, latching per-window firing state.
func (e *Engine) evaluateLocked(tenant string, s SLO, st *sloState, at time.Time) []incident.Signal {
	// Cold start gates on the SLO's FULL window history (is this SLO new or
	// quiet overall?), not on per-alert-window density — otherwise a
	// low-cadence probe (e.g. one every 5 minutes) could never accumulate
	// enough events inside the 1h fast window and fast alerts would be
	// permanently dead.
	if _, fullTotal := st.rates(s.Window, at); fullTotal < MinEvents {
		return nil
	}
	var sigs []incident.Signal
	for _, w := range e.windowsFor(s) {
		longBurn, _, okL := st.burn(minDur(w.long, s.Window), s.Objective, at)
		shortBurn, _, okS := st.burn(w.short, s.Objective, at)
		if !okL || !okS {
			continue // no events in a window: nothing to judge
		}
		firing := longBurn >= w.burn && shortBurn >= w.burn
		switch {
		case firing && !st.firing[w.name]:
			st.firing[w.name] = true
			sigs = append(sigs, incident.Signal{
				TenantID: tenant,
				Plane:    "slo",
				Kind:     "slo.burn_rate",
				Severity: w.severity,
				Title:    fmt.Sprintf("SLO %s burning %.1fx (%s window)", s.Name, longBurn, w.name),
				Summary: fmt.Sprintf("%s (service %s) is burning error budget at %.1fx over %s and %.1fx over %s — threshold %.1fx",
					s.Name, s.Service, longBurn, minDur(w.long, s.Window), shortBurn, w.short, w.burn),
				Target: s.Service,
				Attributes: map[string]string{
					"slo.name":       s.Name,
					"slo.service":    s.Service,
					"slo.team":       s.Team,
					"slo.window":     w.name,
					"slo.burn_long":  fmt.Sprintf("%.2f", longBurn),
					"slo.burn_short": fmt.Sprintf("%.2f", shortBurn),
					"slo.burn_limit": fmt.Sprintf("%.2f", w.burn),
					"slo.objective":  fmt.Sprintf("%.4f", s.Objective),
				},
				OccurredAt: at,
			})
		case !firing && st.firing[w.name] && longBurn < w.burn:
			// Hysteresis: clear on the LONG window so the episode doesn't
			// flap on short-window noise.
			st.firing[w.name] = false
		}
	}
	return sigs
}

// windowsFor is the burn-rate ladder one SLO is judged by: its own when its
// document sets one (FX-48, F42), else the deployment's.
func (e *Engine) windowsFor(s SLO) []burnWindow {
	if len(s.windows) > 0 {
		return s.windows
	}
	return e.windows
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// Statuses returns the tenant's SLO statuses (sorted by name).
func (e *Engine) Statuses(tenant string) []Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock()

	out := make([]Status, 0, len(e.slos))
	for _, s := range e.slosForLocked(tenant) {
		st := e.tenants[tenant][s.Name]
		if st == nil {
			st = &sloState{}
		}
		good, total := st.rates(s.Window, now)
		attainment := 1.0
		if total > 0 {
			attainment = float64(good) / float64(total)
		}
		budgetRemaining := 1.0
		if total > 0 {
			budgetRemaining = 1 - (1-attainment)/(1-s.Objective)
			if budgetRemaining < 0 {
				budgetRemaining = 0
			}
		}
		dataSince := st.dataSince
		windowFilling := dataSince.IsZero() || now.Sub(dataSince) < s.Window
		source := "deployment"
		if s.Authored {
			source = "tenant"
		}
		status := Status{
			Name:                 s.Name,
			Source:               source,
			DisplayName:          s.DisplayName,
			Service:              s.Service,
			Team:                 s.Team,
			Objective:            s.Objective,
			Window:               s.doc.Spec.TimeWindow[0].Duration,
			Attainment:           attainment,
			ErrorBudgetRemaining: budgetRemaining,
			TotalEvents:          total,
			ColdStart:            total < MinEvents,
			WindowFilling:        windowFilling,
			DataSince:            dataSince,
		}
		for _, w := range e.windowsFor(s) {
			longBurn, _, okL := st.burn(minDur(w.long, s.Window), s.Objective, now)
			if !okL {
				longBurn = 0
			}
			status.BurnRates = append(status.BurnRates, BurnRate{
				Window: w.name,
				Long:   minDur(w.long, s.Window).String(),
				Short:  w.short.String(),
				Burn:   longBurn,
				Limit:  w.burn,
				Firing: st.firing[w.name],
			})
		}
		out = append(out, status)
	}
	return out
}

// ImpactedSLOs implements topology.SLOSource (S43's what-if seam): SLOs whose
// service or probe target matches the impacted node ids.
func (e *Engine) ImpactedSLOs(tenant string, serviceIDs, hostIDs []string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := map[string]bool{}
	for _, s := range e.definitionsFor(tenant) { // DPR-068: another tenant's definition is not this tenant's impact
		for _, id := range serviceIDs {
			if trimPrefix(id, "service:") == s.Service {
				names[s.Name] = true
			}
		}
		for _, id := range hostIDs {
			if s.TargetMatches(trimPrefix(id, "host:")) {
				names[s.Name] = true
			}
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func trimPrefix(s, prefix string) string {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}
