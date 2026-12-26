// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// What a summary says about the lines and the routers: how full a line is and when that ends, whether the routers
// answered, and what the lines cost. It is what whoever pays for them asks every week.

const (
	summaryBusiest = 3 // lines that nobody named, if none of them fills up
	summaryDate    = "2 January 2006"
)

// summaryNetwork is what several sections read once.
type summaryNetwork struct {
	use     []promapi.ResultSeries
	running bool
	links   []costLinkView
	names   map[string]string // of the devices, by their addresses
}

func (s *Server) readSummaryNetwork(ctx context.Context, tenant string, to time.Time) (summaryNetwork, error) {
	n := summaryNetwork{names: map[string]string{}}
	var err error
	if n.use, n.running, err = s.dailyInterfaceUse(ctx, tenant, to); err != nil {
		return n, err
	}
	for _, series := range n.use {
		n.names[series.Labels["device"]] = cmp.Or(series.Labels["device_name"], series.Labels["device"])
	}
	if s.pool == nil || !s.mayAll(ctx, tenant, []string{permFlowAgreementsRead}) {
		return n, nil
	}
	return n, s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		links, err := (store.CostLinks{}).List(ctx, sc)
		for _, link := range links {
			n.links = append(n.links, costLinkView{CostLink: link})
		}
		return err
	})
}

func (n *summaryNetwork) nameOf(address string) string { return cmp.Or(n.names[address], address) }

func (n *summaryNetwork) summarizeLines(zone *time.Location) (string, *alert.MessageSection) {
	type line struct {
		name  string
		named bool
		device.Outlook
	}
	named := map[lineOf]string{}
	for _, link := range n.links {
		named[newLineOf(link.Device, link.IfName, link.IfIndex)] = link.Name
	}
	lines := make([]line, 0, len(n.use))
	for _, series := range n.use {
		days := make([]device.DailyUse, 0, len(series.Points))
		for _, p := range series.Points {
			days = append(days, device.DailyUse{At: time.UnixMilli(p.TimeMillis), Percent: p.Value})
		}
		if len(days) == 0 {
			continue
		}
		l := series.Labels
		one := line{name: n.nameOf(l["device"]) + " " + cmp.Or(l["if_name"], l["if_index"]), Outlook: device.InterfaceOutlook(days, outlookDefaultThreshold)}
		if name := named[newLineOf(l["device"], l["if_name"], l["if_index"])]; name != "" {
			one.name, one.named = name+" ("+one.name+")", true
		}
		lines = append(lines, one)
	}
	if len(lines) == 0 {
		return "", nil
	}
	slices.SortStableFunc(lines, func(a, b line) int {
		return cmp.Or(device.CompareOutlook(a.Outlook, b.Outlook), strings.Compare(a.name, b.name))
	})
	section := &alert.MessageSection{Title: "Your lines in their busiest hours"}
	full, young, others := 0, false, 0
	for _, l := range lines {
		pressing := l.State == device.OutlookReached || l.State == device.OutlookFilling
		if !l.named && !pressing {
			if others++; others > summaryBusiest {
				continue
			}
		}
		value := percent(l.BusyPercent/100) + " of its speed"
		switch l.State {
		case device.OutlookReached:
			full++
		case device.OutlookFilling:
			value += fmt.Sprintf(", over %d%% from %s", outlookDefaultThreshold, l.ReachesAt.In(zone).Format(summaryDate))
		case device.OutlookYoung:
			young = true
		}
		if len(section.Lines) < summaryLines {
			section.Lines = append(section.Lines, alert.MessageLine{Text: l.name, Value: value, Bad: l.State == device.OutlookReached})
		}
	}
	if young {
		section.Note = fmt.Sprintf("When a line is full shows after %d days of readings.", device.OutlookNeedDays)
	}
	switch full {
	case 0:
		return "", section
	case 1:
		return fmt.Sprintf("1 line is over %d%% of its speed.", outlookDefaultThreshold), section
	default:
		return fmt.Sprintf("%d lines are over %d%% of their speed.", full, outlookDefaultThreshold), section
	}
}

func (s *Server) summarizeRouters(ctx context.Context, tenant string, n *summaryNetwork, from, to time.Time) (string, *alert.MessageSection, error) {
	totals, err := s.metricTotals(ctx, tenant, deviceMetricPrefix+"reachable", from, to)
	if err != nil {
		return "", nil, err
	}
	type asked struct{ answered, times float64 }
	devices := map[string]asked{}
	for _, one := range totals {
		if address := one.Labels["device"]; address != "" && one.Count > 0 {
			d := devices[address]
			devices[address] = asked{d.answered + one.Sum, d.times + one.Count}
		}
	}
	if len(devices) == 0 {
		return "", nil, nil
	}
	section, silent := &alert.MessageSection{Title: "Routers and switches"}, 0
	addresses := make([]string, 0, len(devices))
	for address := range devices {
		addresses = append(addresses, address)
	}
	slices.SortFunc(addresses, func(a, b string) int {
		return cmp.Or(cmp.Compare(devices[a].answered/devices[a].times, devices[b].answered/devices[b].times), strings.Compare(a, b))
	})
	for _, address := range addresses {
		d := devices[address]
		if d.answered >= d.times {
			break // the rest answered every time
		}
		if silent++; silent <= summaryLines {
			section.Lines = append(section.Lines, alert.MessageLine{Text: n.nameOf(address), Value: "answered " + percent(d.answered/d.times) + " of the time", Bad: d.answered/d.times < 0.99})
		}
	}
	switch fine := len(devices) - silent; {
	case silent == 0:
		section.Note = "Every one of them answered every time (" + fmt.Sprint(fine) + ")."
	case silent > summaryLines:
		section.Note = fmt.Sprintf("%d more did not always answer. %d answered every time.", silent-summaryLines, fine)
	default:
		section.Note = fmt.Sprintf("%d answered every time.", fine)
	}
	return "", section, nil
}

// summarizeGoals tells how the tenant's service level objectives stand, the worst first.
func (s *Server) summarizeGoals(tenant string) (string, *alert.MessageSection) {
	if s.sloEngine == nil {
		return "", nil
	}
	goals := slices.DeleteFunc(s.sloEngine.Statuses(tenant), func(g slo.Status) bool { return g.ColdStart })
	if len(goals) == 0 {
		return "", nil
	}
	slices.SortStableFunc(goals, func(a, b slo.Status) int {
		return cmp.Compare(a.ErrorBudgetRemaining, b.ErrorBudgetRemaining)
	})
	section, missed := &alert.MessageSection{Title: "Your goals"}, 0
	for _, goal := range goals {
		if goal.Missed() {
			missed++
		}
		if len(section.Lines) < summaryLines {
			section.Lines = append(section.Lines, alert.MessageLine{Text: cmp.Or(goal.DisplayName, goal.Name), Value: goal.Words(), Bad: goal.Missed()})
		}
	}
	if more := len(goals) - summaryLines; more > 0 {
		section.Note = fmt.Sprintf("And %d more.", more)
	}
	if missed == 0 {
		return "", section
	}
	return countOf(missed, "goal") + " missed.", section
}

func (s *Server) summarizeCosts(ctx context.Context, tenant, cadence string, n *summaryNetwork, to time.Time) (string, *alert.MessageSection, error) {
	links := slices.DeleteFunc(slices.Clone(n.links), func(v costLinkView) bool { return v.PricePerMbps == 0 && v.MonthlyFee == 0 })
	if measured, err := s.priceLinks(ctx, tenant, links, to); err != nil || !measured || len(links) == 0 {
		return "", nil, err
	}
	section, sums, unused := &alert.MessageSection{Title: "What your lines cost this month so far"}, map[string]float64{}, map[string]float64{}
	if cadence == "monthly" {
		section.Title = "What your lines cost last month"
	}
	for _, link := range links {
		month := link.ThisMonth
		if cadence == "monthly" {
			month = link.LastMonth
		}
		value := "not measured"
		if month != nil {
			sums[link.Currency] += month.Cost
			value = fmt.Sprintf("%s, for %s Mbps %s", money(month.Cost, link.Currency), strings.TrimSuffix(fmt.Sprintf("%.1f", month.UsedMbps), ".0"), month.Direction)
			if month.UnusedCost > 0 {
				unused[link.Currency] += month.UnusedCost
				value += "; " + money(month.UnusedCost, link.Currency) + " of it for bandwidth that nobody used"
			}
		}
		if len(section.Lines) < summaryLines {
			section.Lines = append(section.Lines, alert.MessageLine{Text: link.Name, Value: value})
		}
	}
	if more := len(links) - summaryLines; more > 0 {
		section.Note = fmt.Sprintf("And %d more.", more)
	}
	for _, currency := range slices.Sorted(maps.Keys(sums)) {
		if len(sums) == 1 && len(links) > 1 {
			section.Note += " In all " + money(sums[currency], currency) + "."
		}
		if unused[currency] > 0 {
			section.Note += " Smaller commits would save up to " + money(unused[currency], currency) + " a month."
		}
	}
	section.Note = strings.TrimSpace(section.Note)
	return "", section, nil
}

func money(amount float64, currency string) string {
	if amount >= 100 {
		return fmt.Sprintf("%s %.0f", currency, amount)
	}
	return fmt.Sprintf("%s %.2f", currency, amount)
}
