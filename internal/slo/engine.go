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
// events in its own window never alerts and reports cold_start=true —
// an empty baseline is not an outage.

import (
	"cmp"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

// MinEvents is the cold-start floor: below this many events in the SLO's
// window, burn alerts stay quiet and the status says so.
// The console names it too: MIN_EVENTS in web/src/api/slos.ts.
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
	Description          string  `json:"description,omitempty"`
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
	// Indicator says what feeds the SLO: one of the tenant's tests, or
	// counters in its own metric store (FX-48, F42).
	Indicator StatusIndicator `json:"indicator"`
}

// StatusIndicator is an SLO's event source in a status. Kind is "probe" for
// synthetic results or "metric" for counters; the selectors are canonical.
type StatusIndicator struct {
	Kind       string `json:"kind"`
	CanaryType string `json:"canary_type,omitempty"`
	Target     string `json:"target,omitempty"`
	TestID     string `json:"test_id,omitempty"`
	Good       string `json:"good,omitempty"`
	Bad        string `json:"bad,omitempty"`
	Total      string `json:"total,omitempty"`
}

func indicatorOf(s SLO) StatusIndicator {
	if m := s.Metric; m != nil {
		out := StatusIndicator{Kind: "metric", Total: m.Total.String()}
		if m.CountsBad() {
			out.Bad = m.Bad.String()
		} else {
			out.Good = m.Good.String()
		}
		return out
	}
	return StatusIndicator{Kind: "probe", CanaryType: s.CanaryType, Target: s.Target, TestID: s.TestID}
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

// ObserveMetricMinutes sets a metric SLO's minutes (FX-48, F42) from counter
// increases read from the tenant's own metric store. A minute is set, not
// added: the overlap each read repeats replaces what it read before, so no
// event counts twice. The first read of a window (evaluate false) backfills
// history and leaves the burn ladder alone, so a restart does not page for a
// burn that is over; later reads evaluate the whole window. A definition whose
// selectors changed since the read sets nothing. It returns the burn signals
// raised and how many minutes it set.
func (e *Engine) ObserveMetricMinutes(tenant string, def SLO, minutes []RestoredMinute, evaluate bool) ([]incident.Signal, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, found := e.definitionLocked(tenant, def.Name)
	if tenant == "" || !found || current.Metric == nil || !current.sameSelector(def) {
		return nil, 0
	}
	now := e.clock()
	st := e.metricStateLocked(tenant, current.Name)
	oldest := now.Add(-current.Window).UTC().Truncate(time.Minute).Unix()
	set := 0
	for _, m := range minutes {
		minute := m.Minute.UTC().Truncate(time.Minute)
		key := minute.Unix()
		b := st.buckets[key]
		if key < oldest || minute.After(now) || m.Good > m.Total || (b == nil && m.Total == 0) {
			continue
		}
		if b == nil {
			b = &minuteBucket{}
			st.buckets[key] = b
		}
		b.good, b.total = m.Good, m.Total
		if m.Total > 0 && (st.dataSince.IsZero() || minute.Before(st.dataSince)) {
			st.dataSince = minute
		}
		set++
	}
	st.prune(current.Window, now)
	if !evaluate {
		return nil, set
	}
	return e.evaluateLocked(tenant, current, st, now), set
}

// metricStateLocked is a metric SLO's state. Its data starts with the earliest
// minute read, not when the state was made. The caller holds e.mu.
func (e *Engine) metricStateLocked(tenant, name string) *sloState {
	if st := e.tenants[tenant][name]; st != nil {
		return st
	}
	st := e.state(tenant, name)
	st.dataSince = time.Time{}
	return st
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
			sigs = append(sigs, burnSignal(tenant, s, w, longBurn, shortBurn, at))
		case !firing && st.firing[w.name] && (longBurn < w.burn || shortBurn < w.burn/2):
			// Hysteresis: it is over when the short window is well below the limit and not a hair under it, so the
			// episode doesn't flap. It used to wait for the long window, which is three days for the slowest one.
			st.firing[w.name] = false
			sigs = append(sigs, overSignal(tenant, s, w, at))
		}
	}
	return sigs
}

// finding names one alarm of one SLO, so that its end finds it.
func (s SLO) finding(w burnWindow) string { return "slo:" + s.Name + ":" + w.name }

func (s SLO) attributes(w burnWindow) map[string]string {
	out := map[string]string{
		incident.FindingAttribute: s.finding(w),
		"slo.name":                s.Name,
		"slo.service":             s.Service,
		"slo.team":                s.Team,
		"slo.window":              w.name,
		"slo.burn_limit":          fmt.Sprintf("%.2f", w.burn),
		"slo.objective":           fmt.Sprintf("%.4f", s.Objective),
	}
	if s.TestID != "" {
		out["test_id"] = s.TestID
	}
	return out
}

// burnSignal says how much failed, how much may, and how long the rest of the budget lasts at this pace.
func burnSignal(tenant string, s SLO, w burnWindow, longBurn, shortBurn float64, at time.Time) incident.Signal {
	failed := func(burn float64) string { return percent(burn * (1 - s.Objective)) }
	long := minDur(w.long, s.Window)
	summary := fmt.Sprintf("%s of the checks failed in the last %s, and %s in the last %s. The goal of %s allows %s. At this pace, the error budget for %s lasts %s.",
		failed(shortBurn), spoken(w.short), failed(longBurn), spoken(long), percent(s.Objective), percent(1-s.Objective), spoken(s.Window), spoken(time.Duration(float64(s.Window)/longBurn)))
	if s.Target != "" {
		summary = s.Target + ": " + summary
	}
	if s.Description != "" { // why it matters, in the words of whoever set the goal
		summary += " " + clip(s.Description, 300)
	}
	attributes := s.attributes(w)
	attributes["slo.burn_long"], attributes["slo.burn_short"] = fmt.Sprintf("%.2f", longBurn), fmt.Sprintf("%.2f", shortBurn)
	return incident.Signal{
		TenantID: tenant, Plane: "slo", Kind: "slo.burn_rate", Severity: w.severity, Target: s.Service, Attributes: attributes, OccurredAt: at,
		Title:   fmt.Sprintf("%s fails more often than its goal allows", cmp.Or(s.DisplayName, s.Name)),
		Summary: summary,
	}
}

func overSignal(tenant string, s SLO, w burnWindow, at time.Time) incident.Signal {
	return incident.Signal{
		TenantID: tenant, Plane: "slo", Kind: "slo.over", Severity: incident.SeverityInfo, Target: s.Service, Attributes: s.attributes(w), OccurredAt: at, Ends: true,
		Title:   fmt.Sprintf("%s is within its goal again", cmp.Or(s.DisplayName, s.Name)),
		Summary: fmt.Sprintf("In the last %s it failed less often than the goal of %s allows.", spoken(w.short), percent(s.Objective)),
	}
}

// Missed says whether less worked than the goal asks for. With too few results nobody knows.
func (s Status) Missed() bool { return !s.ColdStart && s.Attainment < s.Objective }

// Words says how a goal stands, and why it matters when it is missed.
func (s Status) Words() string {
	over := "so far"
	if window, err := ParseWindow(s.Window); err == nil && !s.WindowFilling {
		over = "in the last " + spoken(window)
	}
	words := fmt.Sprintf("%s %s, the goal is %s", percent(s.Attainment), over, percent(s.Objective))
	if s.Missed() && s.Description != "" {
		words += ". " + clip(s.Description, 300)
	}
	return words
}

// clip keeps a text short enough for a message.
func clip(text string, most int) string {
	if r := []rune(text); len(r) > most {
		return strings.TrimSpace(string(r[:most])) + "…"
	}
	return text
}

// percent writes a share with the digits that count: 0.1%, 99.95%, 12%.
func percent(share float64) string {
	return strconv.FormatFloat(math.Round(share*1e5)/1e3, 'f', -1, 64) + "%"
}

// spoken is a duration the way one says it: 5 minutes, 6 hours, 3 days.
func spoken(d time.Duration) string {
	count, unit := math.Round(d.Minutes()), "minute"
	switch {
	case d >= 48*time.Hour:
		count, unit = math.Round(d.Hours()/24), "day"
	case d >= 90*time.Minute:
		count, unit = math.Round(d.Hours()), "hour"
	}
	if count == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%.0f %ss", count, unit)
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
			Description:          s.Description,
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
			Indicator:            indicatorOf(s),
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
