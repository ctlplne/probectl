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
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A summary tells a notification channel what a day, a week or a month was like: what went
// wrong, which tests failed, which goals were missed, how full the lines are and what they cost, whether the routers
// answered, where the traffic went and which agents are missing. It is read with the rights that
// the person who asked for it has at that moment, so it never says more than that person may know.

const (
	summaryHour    = 8 // in the morning, unless the channel says another
	summaryLines   = 8 // in one section
	summaryRetry   = 30 * time.Minute
	summaryTimeout = 2 * time.Minute
	summaryAt      = "Mon 2 Jan 15:04 MST" // with its zone: the console may show another
	summaryDay     = "2 January"
)

// summaryPermissions are what a summary is read with. A section whose own permission is
// missing is left out.
var summaryPermissions = []string{permIncidentRead, permTestRead, permMetricsReadKey, permFlowRead, permAgentRead, permFlowAgreementsRead}

const permMetricsReadKey = "metrics.read"

// summarySlot is the last time at or before now at which a summary was to go out, and the
// time before that: the two bound what it tells.
func summarySlot(cadence string, hour int, zone *time.Location, now time.Time) (from, to time.Time) {
	local := now.In(zone)
	at := time.Date(local.Year(), local.Month(), local.Day(), hour, 0, 0, 0, zone)
	switch cadence {
	case "weekly":
		at = at.AddDate(0, 0, -(int(at.Weekday())+6)%7) // back to Monday
		if at.After(now) {
			at = at.AddDate(0, 0, -7)
		}
		return at.AddDate(0, 0, -7), at
	case "monthly":
		at = at.AddDate(0, 0, 1-at.Day())
		if at.After(now) {
			at = at.AddDate(0, -1, 0)
		}
		return at.AddDate(0, -1, 0), at
	default:
		if at.After(now) {
			at = at.AddDate(0, 0, -1)
		}
		return at.AddDate(0, 0, -1), at
	}
}

// nextSummary is the first time after now at which a summary goes out.
func nextSummary(cadence string, hour int, zone *time.Location, now time.Time) time.Time {
	_, last := summarySlot(cadence, hour, zone, now)
	switch cadence {
	case "weekly":
		return last.AddDate(0, 0, 7)
	case "monthly":
		return last.AddDate(0, 1, 0)
	default:
		return last.AddDate(0, 0, 1)
	}
}

// networkSummary reads what a summary says, with the rights of the principal in ctx.
func (s *Server) networkSummary(ctx context.Context, tenant, cadence string, zone *time.Location, from, to time.Time) (alert.Message, error) {
	m := alert.Message{TenantID: tenant, Kind: "summary", Subject: map[string]string{
		"daily":   "Your network since " + from.In(zone).Format("Monday 15:04 MST"),
		"weekly":  "Your network this week, " + from.In(zone).Format(summaryDay) + " to " + to.In(zone).Format(summaryDay),
		"monthly": "Your network in " + from.In(zone).Format("January 2006"),
	}[cadence]}
	var lead []string
	var network summaryNetwork
	if s.mayAll(ctx, tenant, []string{permMetricsReadKey}) {
		var err error
		if network, err = s.readSummaryNetwork(ctx, tenant, to); err != nil {
			return m, err
		}
	}
	sections := []struct {
		permissions []string
		read        func() (string, *alert.MessageSection, error)
	}{
		{[]string{permIncidentRead}, func() (string, *alert.MessageSection, error) {
			return s.summarizeIncidents(ctx, tenant, zone, from, to)
		}},
		{[]string{permTestRead, permMetricsReadKey}, func() (string, *alert.MessageSection, error) { return s.summarizeTests(ctx, tenant, from, to) }},
		{[]string{permMetricsReadKey}, func() (string, *alert.MessageSection, error) {
			sentence, section := s.summarizeGoals(tenant)
			return sentence, section, nil
		}},
		{[]string{permMetricsReadKey}, func() (string, *alert.MessageSection, error) {
			sentence, section := network.summarizeLines(zone)
			return sentence, section, nil
		}},
		{[]string{permMetricsReadKey}, func() (string, *alert.MessageSection, error) {
			return s.summarizeRouters(ctx, tenant, &network, from, to)
		}},
		{[]string{permMetricsReadKey, permFlowAgreementsRead}, func() (string, *alert.MessageSection, error) {
			return s.summarizeCosts(ctx, tenant, cadence, &network, to)
		}},
		{[]string{permFlowRead}, func() (string, *alert.MessageSection, error) { return s.summarizeTraffic(ctx, tenant, from, to) }},
		{[]string{permAgentRead}, func() (string, *alert.MessageSection, error) { return s.summarizeAgents(ctx, tenant, zone) }},
	}
	for _, section := range sections {
		if !s.mayAll(ctx, tenant, section.permissions) {
			continue
		}
		sentence, found, err := section.read()
		if err != nil {
			return m, err
		}
		if sentence != "" {
			lead = append(lead, sentence)
		}
		if found != nil {
			m.Sections = append(m.Sections, *found)
		}
	}
	if len(lead) == 0 {
		return m, apierror.Forbidden("whoever asked for this summary may read nothing that belongs in it")
	}
	m.Lead = strings.Join(lead, " ")
	return m, nil
}

func (s *Server) mayAll(ctx context.Context, tenant string, permissions []string) bool {
	for _, permission := range permissions {
		if s.authorize(ctx, auth.PrincipalFrom(ctx), permission, auth.RBACGlobal, map[string]string{auth.ResourceTenantKey: tenant}) != nil {
			return false
		}
	}
	return true
}

func (s *Server) summarizeIncidents(ctx context.Context, tenant string, zone *time.Location, from, to time.Time) (string, *alert.MessageSection, error) {
	var digests []store.IncidentDigest
	if err := s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		digests, err = store.IncidentDigests(ctx, sc, from, to)
		return err
	}); err != nil {
		return "", nil, err
	}
	if len(digests) == 0 {
		return "Nothing went wrong.", nil, nil
	}
	times, open := 0, 0
	section := &alert.MessageSection{Title: "What went wrong"}
	for i, d := range digests {
		times, open = times+d.Times, open+d.Open
		if i >= summaryLines {
			continue
		}
		value := "over after " + humanDuration(d.Lasted)
		if d.Times > 1 {
			value = fmt.Sprintf("%d times, %s in all", d.Times, humanDuration(d.Lasted))
		}
		switch {
		case d.Open > 0 && d.Times > 1:
			value = fmt.Sprintf("%d times, %d still open", d.Times, d.Open)
		case d.Open > 0:
			value = "still open, since " + d.LastAt.In(zone).Format(summaryAt)
		}
		section.Lines = append(section.Lines, alert.MessageLine{Text: d.Title, Value: value, Bad: d.Open > 0 || d.Severity == "critical"})
	}
	if more := len(digests) - summaryLines; more > 0 {
		section.Note = fmt.Sprintf("And %d more.", more)
	}
	sentence := countOf(times, "incident")
	switch {
	case open == times && open > 0:
		sentence += ", still open."
	case open > 0:
		sentence += fmt.Sprintf(", %d still open.", open)
	default:
		sentence += ", all over."
	}
	return sentence, section, nil
}

// metricTotals adds up one series of the tenant over a time window.
func (s *Server) metricTotals(ctx context.Context, tenant, metric string, from, to time.Time) ([]promapi.Total, error) {
	sel := promapi.ForceTenant(promapi.Selector{Metric: metric}, tenant)
	if local, ok := s.tsdbWriter.(promSnapshotter); ok {
		return promapi.Totals(local.Snapshot(), sel, to, to.Sub(from), 0)
	}
	if s.promUpstream == nil {
		return nil, nil
	}
	return s.promUpstream.Totals(ctx, sel, to, to.Sub(from))
}

func (s *Server) summarizeTests(ctx context.Context, tenant string, from, to time.Time) (string, *alert.MessageSection, error) {
	type tally struct {
		name                            string
		worked, runs, seconds, measured float64
		rtt, rounds                     float64
	}
	tests := map[string]*tally{}
	roundTrip := func(t *tally, one promapi.Total) { t.rtt, t.rounds = t.rtt+one.Sum/1000, t.rounds+one.Count }
	for metric, add := range map[string]func(*tally, promapi.Total){
		"probectl_probe_success":          func(t *tally, one promapi.Total) { t.worked, t.runs = t.worked+one.Sum, t.runs+one.Count },
		"probectl_probe_duration_seconds": func(t *tally, one promapi.Total) { t.seconds, t.measured = t.seconds+one.Sum, t.measured+one.Count },
		"probectl_probe_rtt_avg_ms":       roundTrip,
		"probectl_probe_connect_avg_ms":   roundTrip,
	} {
		totals, err := s.metricTotals(ctx, tenant, metric, from, to)
		if err != nil {
			return "", nil, err
		}
		for _, one := range totals {
			id := one.Labels["test_id"]
			if id == "" {
				continue // a laptop's own checks, not a test
			}
			if tests[id] == nil {
				tests[id] = &tally{}
			}
			add(tests[id], one)
		}
	}
	names := s.namesOf(ctx, tenant, seriesNameKinds[0], nil)
	list := make([]*tally, 0, len(tests))
	worked, runs := 0.0, 0.0
	for id, t := range tests {
		if t.name = names[id]; t.name == "" || t.runs == 0 {
			continue // deleted meanwhile
		}
		worked, runs = worked+t.worked, runs+t.runs
		list = append(list, t)
	}
	if len(list) == 0 {
		return "", nil, nil
	}
	slices.SortFunc(list, func(a, b *tally) int {
		return cmp.Or(cmp.Compare(a.worked/a.runs, b.worked/b.runs), strings.Compare(a.name, b.name))
	})
	section := &alert.MessageSection{Title: "Tests"}
	fine := 0
	for _, t := range list {
		if t.worked == t.runs {
			fine++
			continue
		}
		if len(section.Lines) < summaryLines {
			value := percent(t.worked/t.runs) + " worked"
			switch { // a round trip says more than how long its run took
			case t.rounds > 0:
				value += ", " + humanMillis(t.rtt/t.rounds) + " on average"
			case t.measured > 0:
				value += ", " + humanMillis(t.seconds/t.measured) + " on average"
			}
			section.Lines = append(section.Lines, alert.MessageLine{Text: t.name, Value: value, Bad: t.worked/t.runs < 0.95})
		}
	}
	switch more := len(list) - fine - len(section.Lines); {
	case fine == len(list):
		section.Note = "Every run of every test worked (" + countOf(len(list), "test") + ")."
	case more > 0:
		section.Note = fmt.Sprintf("%d more failed at times. %s never failed.", more, countOf(fine, "test"))
	default:
		section.Note = countOf(fine, "test") + " never failed."
	}
	return percent(worked/runs) + " of all test runs worked.", section, nil
}

func (s *Server) summarizeTraffic(ctx context.Context, tenant string, from, to time.Time) (string, *alert.MessageSection, error) {
	if s.flowStore == nil {
		return "", nil, nil
	}
	top := func(by string, limit int) ([]flowstore.TopRow, uint64, error) {
		rows, _, _, err := s.topTraffic(ctx, flowstore.TopQuery{TenantID: tenant, By: by, Window: to.Sub(from), Bucket: to.Sub(from), Limit: limit, Now: to})
		var bytes uint64
		for _, row := range rows {
			bytes += row.Bytes
		}
		return rows, bytes, err
	}
	// Every record has a format, so the few formats add up to all traffic.
	_, all, err := top(flowstore.ByProtocol, flowRateChoices)
	if err != nil || all == 0 {
		return "", nil, err
	}
	section := &alert.MessageSection{Title: "Traffic"}
	for _, each := range []struct{ by, what string }{{flowstore.ByPort, "Service"}, {flowstore.ByASName, "Network"}, {flowstore.BySrc, "Sender"}} {
		rows, _, err := top(each.by, 3)
		if err != nil {
			return "", nil, err
		}
		for _, row := range rows {
			section.Lines = append(section.Lines, alert.MessageLine{
				Text:  each.what + " " + flowRateLabels(tenant, each.by, row.Key, row.Detail)["name"],
				Value: humanBytes(row.Bytes) + " (" + percent(float64(row.Bytes)/float64(all)) + ")",
			})
		}
	}
	return humanBytes(all) + " of traffic.", section, nil
}

func (s *Server) summarizeAgents(ctx context.Context, tenant string, zone *time.Location) (string, *alert.MessageSection, error) {
	section := &alert.MessageSection{Title: "Agents that are offline now"}
	offline := 0
	if err := s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		after := ""
		for range agentLivenessPages {
			page, err := (store.Agents{}).ListPage(ctx, sc, after, store.DefaultAgentPageSize)
			if err != nil || len(page) == 0 {
				return err
			}
			for _, a := range page {
				if a.Status != "offline" {
					continue
				}
				if offline++; offline <= summaryLines {
					line := alert.MessageLine{Text: cmp.Or(a.Name, a.Hostname), Value: "never seen", Bad: true}
					if a.LastSeenAt != nil {
						line.Value = "last seen " + a.LastSeenAt.In(zone).Format(summaryAt)
					}
					section.Lines = append(section.Lines, line)
				}
			}
			after = page[len(page)-1].ID
		}
		return nil
	}); err != nil || offline == 0 {
		return "", nil, err
	}
	if more := offline - summaryLines; more > 0 {
		section.Note = fmt.Sprintf("And %d more.", more)
	}
	return countOf(offline, "agent") + " offline now.", section, nil
}

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// percent never rounds a failure away: only all of it is 100%.
func percent(share float64) string {
	switch {
	case share >= 1:
		return "100%"
	case share > 0.999:
		return "99.9%"
	case share > 0 && share < 0.001:
		return "0.1%"
	default:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", share*100), ".0") + "%"
	}
}

func humanMillis(seconds float64) string {
	if seconds >= 1 {
		return fmt.Sprintf("%.1f s", seconds)
	}
	return fmt.Sprintf("%.0f ms", max(seconds*1000, 1))
}

func humanBytes(bytes uint64) string {
	value, unit := float64(bytes), 0
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	for value >= 1000 && unit < len(units)-1 {
		value, unit = value/1000, unit+1
	}
	if value >= 100 || unit == 0 {
		return fmt.Sprintf("%.0f %s", value, units[unit])
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return strings.TrimSuffix(fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60), " 0 min")
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

// sendSummary reads a summary for one channel as the person who asked for it, and sends it.
func (s *Server) sendSummary(ctx context.Context, notifier *alert.Notifier, tenant string, c store.NotificationChannel, from, to time.Time) error {
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), summaryTimeout)
	defer cancel()
	zone, err := time.LoadLocation(c.SummaryZone)
	if err != nil {
		return err
	}
	current, err := loadCurrentUserAuthority(ctx, s.pool, tenant, c.SummaryBy)
	if err != nil {
		return err
	}
	reader, _, err := current.backgroundContext(ctx, summaryPermissions)
	if err != nil {
		return err
	}
	if s.fairnessGate != nil {
		release, err := s.fairnessGate.AwaitQuery(reader, tenant, s.panelPatience)
		if err != nil {
			return err
		}
		defer release()
	}
	message, err := s.networkSummary(reader, tenant, c.Summary, zone, from, to)
	if err != nil {
		return err
	}
	return notifier.SendMessage(ctx, tenant, c.Spec, message)
}

// summaryProblem says why a summary did not arrive, for people.
func summaryProblem(err error) string {
	var refusal *apierror.Error
	switch {
	case errors.Is(err, alert.ErrNoReader):
		return "a pager takes alerts, not summaries"
	case errors.As(err, &refusal) && refusal.Kind == apierror.KindForbidden:
		return "whoever asked for the summary may not read this network any more; save the channel again"
	default:
		return alert.DeliveryProblem(err)
	}
}

// ChannelSummaries sends each tenant's channels the summaries they asked for. When the next
// one is due is in the database, so a restart loses none and another replica can take over.
type ChannelSummaries struct {
	server   *Server
	notifier *alert.Notifier
	log      *slog.Logger
	now      func() time.Time
}

// NewChannelSummaries builds the sender. It reads through server and sends the way alert
// rules do.
func NewChannelSummaries(server *Server, deps alert.ChannelDeps, log *slog.Logger) *ChannelSummaries {
	return &ChannelSummaries{server: server, notifier: alert.NewNotifier(deps, log), log: log, now: time.Now}
}

// Run sends what is due, once a minute, until ctx ends. One replica does this at a time.
func (c *ChannelSummaries) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := c.look(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("summaries: some tenants could not be served", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (c *ChannelSummaries) look(ctx context.Context) error {
	tenants, err := store.NewTenants(c.server.pool).List(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		if err := c.serve(ctx, tenant.ID); err != nil {
			failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
		}
	}
	return failed
}

func (c *ChannelSummaries) serve(ctx context.Context, tenant string) error {
	now := c.now()
	var due []store.NotificationChannel
	if err := c.server.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		due, err = (store.NotificationChannels{}).SummariesDue(ctx, sc, now)
		return err
	}); err != nil {
		return err
	}
	var failed error
	for _, channel := range due {
		zone, err := time.LoadLocation(channel.SummaryZone)
		if err != nil {
			zone = time.UTC
		}
		from, to := summarySlot(channel.Summary, channel.SummaryHour, zone, now)
		err = c.server.sendSummary(ctx, c.notifier, tenant, channel, from, to)
		sent, next, problem := err == nil, nextSummary(channel.Summary, channel.SummaryHour, zone, now), ""
		if !sent {
			problem = summaryProblem(err)
			c.log.Warn("a summary did not arrive", "tenant_id", tenant, "channel", channel.Name, "type", channel.Spec.Type, "problem", problem)
			if again := now.Add(summaryRetry); again.Before(next) {
				next = again
			}
		}
		if err := c.server.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
			if err := (store.NotificationChannels{}).SummaryTried(ctx, sc, channel, sent, now, next); err != nil {
				return err
			}
			return (store.NotificationChannels{}).Delivered(ctx, sc, channel.ID, problem)
		}); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}
