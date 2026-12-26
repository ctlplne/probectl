// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

// FlowSample is one observed flow, normalized for costing.
type FlowSample struct {
	Src   string
	Dst   string
	Bytes uint64
	At    time.Time
}

// Budget caps a team's or service's monthly network spend (USD). Breaches
// raise SIGNALS into the incident pipeline — probectl never throttles or
// blocks traffic (guardrail 9).
type Budget struct {
	Kind       string // "team" | "service"
	Name       string
	MonthlyUSD float64
}

// Key is the budget's stable identity ("team:payments").
func (b Budget) Key() string { return b.Kind + ":" + b.Name }

// ParseBudgets parses "team:payments=500,service:checkout=120".
func ParseBudgets(raw string) ([]Budget, error) {
	var out []Budget
	seen := make(map[string]bool)
	for _, part := range splitList(raw) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("cost: budget %q is not kind:name=usd", part)
		}
		kind, name, ok := strings.Cut(strings.TrimSpace(kv[0]), ":")
		if !ok || (kind != "team" && kind != "service") || name == "" {
			return nil, fmt.Errorf("cost: budget %q must target team:<name> or service:<name>", part)
		}
		usd, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64)
		if err != nil || usd <= 0 || math.IsNaN(usd) || math.IsInf(usd, 0) {
			return nil, fmt.Errorf("cost: budget %q has an invalid amount", part)
		}
		budget := Budget{Kind: kind, Name: name, MonthlyUSD: usd}
		key := budget.Key()
		if seen[key] {
			return nil, fmt.Errorf("cost: duplicate budget for %q", key)
		}
		seen[key] = true
		out = append(out, budget)
	}
	return out, nil
}

// maxKeys bounds each per-tenant attribution map; overflow lumps into
// "(other)" rather than growing unbounded (honest, bounded memory).
const maxKeys = 1024

// trendHours is the hourly-trend retention (7 days).
const trendHours = 7 * 24

// Agg accumulates bytes and dollars.
type Agg struct {
	Bytes uint64  `json:"bytes"`
	USD   float64 `json:"usd"`
	// UnpricedBytes of them have no price, so USD is about the rest.
	UnpricedBytes uint64 `json:"unpriced_bytes"`
}

func (a *Agg) add(b Agg) {
	a.Bytes += b.Bytes
	a.USD += b.USD
	a.UnpricedBytes += b.UnpricedBytes
}

// PairFlow is one zone→zone service conversation (chatty-service detection).
type PairFlow struct {
	Service string       `json:"service"`
	SrcZone string       `json:"src_zone"`
	DstZone string       `json:"dst_zone"`
	Class   TrafficClass `json:"class"`
	Bytes   uint64       `json:"bytes"`
	USD     float64      `json:"usd"`
	Chatty  bool         `json:"chatty"` // exceeds the chatty threshold
}

// TrendPoint is one hourly cost/volume bucket.
type TrendPoint struct {
	Hour          time.Time `json:"hour"`
	Bytes         uint64    `json:"bytes"`
	USD           float64   `json:"usd"`
	UnpricedBytes uint64    `json:"unpriced_bytes"`
}

// BudgetStatus is one budget with its month-to-date burn.
type BudgetStatus struct {
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	MonthlyUSD float64 `json:"monthly_usd"`
	SpentUSD   float64 `json:"spent_usd"`
	Exceeded   bool    `json:"exceeded"`
}

// Summary is the tenant's cost picture (the /v1/cost/summary payload).
type Summary struct {
	Priced        bool    `json:"priced"` // false = volume-only degraded mode
	ZonesMapped   bool    `json:"zones_mapped"`
	PricingSource string  `json:"pricing_source,omitempty"`
	PricingAsOf   string  `json:"pricing_as_of,omitempty"`
	TotalBytes    uint64  `json:"total_bytes"`
	TotalUSD      float64 `json:"total_usd"`
	// UnpricedBytes of the total have no price: nobody knows between which zones they went.
	UnpricedBytes uint64               `json:"unpriced_bytes"`
	ByClass       map[TrafficClass]Agg `json:"by_class"`
	ByService     map[string]Agg       `json:"by_service"`
	ByTeam        map[string]Agg       `json:"by_team"` // the showback view
	ChattyPairs   []PairFlow           `json:"chatty_pairs"`
	Trend         []TrendPoint         `json:"trend"`
	Budgets       []BudgetStatus       `json:"budgets"`
	// DataSince is when these totals start (CORRECT-008): the hour of the
	// oldest flow a restore rebuilt from the flow store, else the first flow
	// this process counted. Exposing it stops the UI from presenting a
	// partial window as a complete month. Zero when the tenant has no data yet.
	DataSince time.Time `json:"data_since,omitzero"`
}

// DefaultChattyThresholdBytes flags a zone-pair conversation as "chatty"
// once it crosses 1 GiB of paid cross-AZ/region traffic.
const DefaultChattyThresholdBytes = 1 << 30

// Engine aggregates flow volume into attributed cost, per tenant.
type Engine struct {
	mu      sync.Mutex
	mapper  *Mapper
	prices  *PriceTable // nil → volume-only (degraded honestly)
	budgets []Budget
	chatty  uint64
	tenants map[string]*tenantCost
	clock   func() time.Time
	// tenantRules are tenants' own maps (SetTenantRules), which replace the
	// deployment's for that tenant.
	tenantRules map[string]TenantRules
	// handover is fixed by EnableRestore (F41): flows dated before it come
	// from the flow store through a restore; later ones are counted live.
	handover time.Time
}

type tenantCost struct {
	byService map[string]*Agg
	byTeam    map[string]*Agg
	byClass   map[TrafficClass]*Agg
	pairs     map[string]*PairFlow
	trend     map[time.Time]*TrendPoint // truncated hour → bucket (pruned)
	monthUSD  map[string]float64        // budget key → month-to-date spend
	month     string                    // "2006-01" the accumulators cover
	alerted   map[string]bool           // budget key → alerted this month
	// dataSince is when this tenant's live accumulators started filling — the
	// wall time of its FIRST live flow in this process (CORRECT-008). Surfacing
	// it (or a restore's oldest flow, see since) lets the UI/API say "totals
	// cover data since T" instead of presenting a partial window as complete.
	dataSince time.Time
	// restored is what the last restore rebuilt from the flow store. Each
	// restore replaces it whole, so reading the store again never counts a
	// flow twice.
	restored *tenantCost
}

// NewEngine builds the engine with the supplied observation clock.
// A nil price table selects volume-only mode.
func NewEngine(mapper *Mapper, prices *PriceTable, budgets []Budget, clock func() time.Time) *Engine {
	if mapper == nil {
		mapper = NewMapper(nil, nil)
	}
	return &Engine{
		mapper:      mapper,
		prices:      prices,
		budgets:     budgets,
		chatty:      DefaultChattyThresholdBytes,
		tenants:     map[string]*tenantCost{},
		clock:       clock,
		tenantRules: map[string]TenantRules{},
	}
}

func newTenantCost() *tenantCost {
	return &tenantCost{
		byService: map[string]*Agg{},
		byTeam:    map[string]*Agg{},
		byClass:   map[TrafficClass]*Agg{},
		pairs:     map[string]*PairFlow{},
		trend:     map[time.Time]*TrendPoint{},
		monthUSD:  map[string]float64{},
		alerted:   map[string]bool{},
	}
}

func (e *Engine) tenant(id string) *tenantCost {
	tc, ok := e.tenants[id]
	if !ok {
		tc = newTenantCost()
		e.tenants[id] = tc
	}
	return tc
}

// Observe folds one flow into the tenant's cost picture and returns any
// budget-breach signals it raised (at most one per budget per month).
func (e *Engine) Observe(tenant string, f FlowSample) []incident.Signal {
	if tenant == "" || f.Src == "" || f.Dst == "" || f.Bytes == 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.handover.IsZero() && f.At.Before(e.handover) {
		return nil // the flow store holds it, and a restore counts it (F41)
	}
	tc := e.tenant(tenant)
	now := e.clock().UTC()
	if tc.dataSince.IsZero() {
		tc.dataSince = now
	}

	mapper, budgets := e.rulesFor(tenant)
	usd, service, team := e.fold(tc, mapper, f)

	// Budgets: month-to-date burn per target; breach raises ONE signal per
	// month per budget. Observations from outside the current UTC month
	// contribute to volume and trend without changing current budget state.
	if len(budgets) == 0 || !sameBudgetMonth(f.At, now) {
		return nil
	}
	month := now.Format("2006-01")
	if tc.month != month {
		tc.month = month
		clear(tc.monthUSD)
		clear(tc.alerted)
	}
	var sigs []incident.Signal
	for _, b := range budgets {
		if !budgetHits(b, service, team) {
			continue
		}
		tc.monthUSD[b.Key()] += usd
		spent := tc.monthUSD[b.Key()] + tc.restoredSpend(b.Key(), month)
		if spent >= b.MonthlyUSD && !tc.alerted[b.Key()] {
			tc.alerted[b.Key()] = true
			sigs = append(sigs, budgetSignal(tenant, b, month, spent, f.At))
		}
	}
	return sigs
}

// fold adds one flow to tc's attribution, chatty pairs and hourly trend and
// returns its price and owners. tc is either held under e.mu or private to a
// restore; mapper, prices and the chatty threshold never change in place.
func (e *Engine) fold(tc *tenantCost, mapper *Mapper, f FlowSample) (usd float64, service, team string) {
	class := mapper.Classify(f.Src, f.Dst)
	usd, known := e.prices.Price(class, f.Bytes)
	sum := Agg{Bytes: f.Bytes, USD: usd}
	if !known {
		sum.UnpricedBytes = f.Bytes
	}
	service, team = mapper.Owner(f.Src)
	if service == "" {
		service = "(unattributed)"
	}
	if team == "" {
		team = "(unattributed)"
	}

	bump(tc.byService, service, sum)
	bump(tc.byTeam, team, sum)
	bumpClass(tc.byClass, class, sum)

	// Chatty zone-pair tracking: only PAID locality classes matter.
	if class == ClassInterAZ || class == ClassInterRegion {
		sZone, _, _ := mapper.Zone(f.Src)
		dZone, _, _ := mapper.Zone(f.Dst)
		key := service + "|" + sZone + "→" + dZone
		fresh := &PairFlow{Service: service, SrcZone: sZone, DstZone: dZone, Class: class}
		p, ok := tc.pairs[key]
		if !ok {
			if len(tc.pairs) >= maxKeys {
				key = "(other)"
				fresh = &PairFlow{Service: key, SrcZone: key, DstZone: key, Class: ClassUnknown}
			}
			if p, ok = tc.pairs[key]; !ok {
				p = fresh
				tc.pairs[key] = p
			}
		}
		p.Bytes += f.Bytes
		p.USD += usd
		p.Chatty = e.isChatty(p)
	}
	addTrend(tc.trend, f.At.UTC().Truncate(time.Hour), sum)
	return usd, service, team
}

// isChatty judges one zone pair. The overflow row sums unrelated pairs, so its
// size says nothing about any of them.
func (e *Engine) isChatty(p *PairFlow) bool {
	return p.Service != "(other)" && p.Bytes >= e.chatty
}

// addTrend adds to one hourly bucket, keeping at most trendHours of them.
func addTrend(trend map[time.Time]*TrendPoint, hour time.Time, sum Agg) {
	tp, ok := trend[hour]
	if !ok {
		tp = &TrendPoint{Hour: hour}
		trend[hour] = tp
		if len(trend) > trendHours {
			var oldest time.Time
			first := true
			for h := range trend {
				if first || h.Before(oldest) {
					oldest, first = h, false
				}
			}
			delete(trend, oldest)
		}
	}
	tp.Bytes += sum.Bytes
	tp.USD += sum.USD
	tp.UnpricedBytes += sum.UnpricedBytes
}

func budgetHits(b Budget, service, team string) bool {
	switch b.Kind {
	case "team":
		return b.Name == team
	case "service":
		return b.Name == service
	}
	return false
}

func budgetSignal(tenant string, b Budget, month string, spent float64, at time.Time) incident.Signal {
	return incident.Signal{
		TenantID: tenant,
		Plane:    "cost",
		Kind:     "cost.budget_exceeded",
		Severity: incident.SeverityWarning,
		Title:    fmt.Sprintf("Network budget exceeded: %s %s", b.Kind, b.Name),
		Summary: fmt.Sprintf("%s %s has spent $%.2f of its $%.2f monthly network budget (%s)",
			b.Kind, b.Name, spent, b.MonthlyUSD, month),
		Target: b.Key(),
		Attributes: map[string]string{
			"cost.budget_kind": b.Kind,
			"cost.budget_name": b.Name,
			"cost.month":       month,
			"cost.spent_usd":   fmt.Sprintf("%.2f", spent),
			"cost.budget_usd":  fmt.Sprintf("%.2f", b.MonthlyUSD),
		},
		OccurredAt: at,
	}
}

func sameBudgetMonth(event, now time.Time) bool {
	year, month, _ := event.UTC().Date()
	return year == now.Year() && month == now.Month()
}

func bump(m map[string]*Agg, key string, sum Agg) {
	a, ok := m[key]
	if !ok {
		if len(m) >= maxKeys {
			key = "(other)"
		}
		if a, ok = m[key]; !ok {
			a = &Agg{}
			m[key] = a
		}
	}
	a.add(sum)
}

// bumpClass is bump for the class-keyed map.
func bumpClass(m map[TrafficClass]*Agg, key TrafficClass, sum Agg) {
	a, ok := m[key]
	if !ok {
		a = &Agg{}
		m[key] = a
	}
	a.add(sum)
}

// Summary returns the tenant's current cost picture (honesty flags
// included): what a restore rebuilt from the flow store plus what was
// counted live since.
func (e *Engine) Summary(tenant string) Summary {
	e.mu.Lock()
	defer e.mu.Unlock()
	mapper, budgets := e.rulesFor(tenant)
	tc := e.tenants[tenant]
	if tc == nil {
		tc = &tenantCost{}
	}

	s := Summary{
		Priced:      e.prices != nil,
		ZonesMapped: mapper.ZonesConfigured(),
		ByClass:     map[TrafficClass]Agg{},
		ByService:   map[string]Agg{},
		ByTeam:      map[string]Agg{},
		DataSince:   tc.since(), // CORRECT-008: window-open time for this tenant
	}
	if e.prices != nil {
		s.PricingSource = e.prices.Source
		s.PricingAsOf = e.prices.AsOf
	}
	parts := tc.parts()
	for _, part := range parts {
		for k, a := range part.byClass {
			addAgg(s.ByClass, k, *a)
			s.TotalBytes += a.Bytes
			s.TotalUSD += a.USD
			s.UnpricedBytes += a.UnpricedBytes
		}
		for k, a := range part.byService {
			addAgg(s.ByService, k, *a)
		}
		for k, a := range part.byTeam {
			addAgg(s.ByTeam, k, *a)
		}
	}
	s.ChattyPairs = e.mergedPairs(parts)
	s.Trend = mergedTrend(parts)
	s.Budgets = tc.budgetStatuses(budgets, e.clock().UTC().Format("2006-01"))
	return s
}

func addAgg[K comparable](m map[K]Agg, key K, a Agg) {
	sum := m[key]
	sum.add(a)
	m[key] = sum
}

// parts is what a restore rebuilt, then what was counted live.
func (tc *tenantCost) parts() []*tenantCost {
	if tc.restored != nil {
		return []*tenantCost{tc.restored, tc}
	}
	return []*tenantCost{tc}
}

// since is when the totals start: the oldest restored flow's hour, else the
// first flow this process counted.
func (tc *tenantCost) since() time.Time {
	if tc.restored != nil && !tc.restored.dataSince.IsZero() {
		return tc.restored.dataSince
	}
	return tc.dataSince
}

// restoredSpend is what a restore found spent against a budget in month.
func (tc *tenantCost) restoredSpend(key, month string) float64 {
	if tc.restored == nil || tc.restored.month != month {
		return 0
	}
	return tc.restored.monthUSD[key]
}

func (tc *tenantCost) budgetStatuses(budgets []Budget, month string) []BudgetStatus {
	out := []BudgetStatus{}
	for _, b := range budgets {
		spent := tc.restoredSpend(b.Key(), month)
		if tc.month == month {
			spent += tc.monthUSD[b.Key()]
		}
		out = append(out, BudgetStatus{
			Kind: b.Kind, Name: b.Name, MonthlyUSD: b.MonthlyUSD,
			SpentUSD: spent, Exceeded: spent >= b.MonthlyUSD,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind+out[i].Name < out[j].Kind+out[j].Name })
	return out
}

// mergedPairs adds the parts' zone-pair conversations, largest first (50 at
// most), judging chattiness on the sum.
func (e *Engine) mergedPairs(parts []*tenantCost) []PairFlow {
	merged := map[string]*PairFlow{}
	for _, part := range parts {
		for key, p := range part.pairs {
			sum, ok := merged[key]
			if !ok {
				sum = &PairFlow{Service: p.Service, SrcZone: p.SrcZone, DstZone: p.DstZone, Class: p.Class}
				merged[key] = sum
			}
			sum.Bytes += p.Bytes
			sum.USD += p.USD
		}
	}
	out := make([]PairFlow, 0, len(merged))
	for _, p := range merged {
		p.Chatty = e.isChatty(p)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// mergedTrend adds the parts' hourly buckets, oldest first, keeping the
// newest trendHours of them.
func mergedTrend(parts []*tenantCost) []TrendPoint {
	merged := map[time.Time]TrendPoint{}
	for _, part := range parts {
		for h, tp := range part.trend {
			sum := merged[h]
			sum.Hour = h
			sum.Bytes += tp.Bytes
			sum.USD += tp.USD
			sum.UnpricedBytes += tp.UnpricedBytes
			merged[h] = sum
		}
	}
	out := make([]TrendPoint, 0, len(merged))
	for _, tp := range merged {
		out = append(out, tp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour.Before(out[j].Hour) })
	if len(out) > trendHours {
		out = out[len(out)-trendHours:]
	}
	return out
}
