// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A line that loses packets rarely stops a test: it answers, late and with gaps. One round says little
// about it, because a ping of five packets that loses one has lost 20 percent. So the quality of a
// connection is judged over its newest rounds, for the tests, for the incidents and for the alerts alike.
const (
	newestRounds = 3 // the rounds that count as now
	// Loss needs more packets than three rounds have: those of ten minutes, and of five rounds at least.
	lossRounds = 5
	lossSpan   = 10 * time.Minute
	chance     = 0.02 // what is less likely than this is not taken for luck
)

// quality is how good a connection is. What was not measured is nil or 0.
type quality struct {
	loss       *float64      // the share of the packets that were lost
	mos        *float64      // how a call sounds, from 1 to 5
	way, usual time.Duration // the way there and back now, and as it usually is
	added      time.Duration // how much longer it takes than it usually does at the most
}

func qualityOf(rounds []ResultView, usual usualTime) quality {
	q := quality{loss: lossOf(rounds), mos: meanOf(rounds, "voice.mos"), usual: usual.at(0.5)}
	var ways []time.Duration
	for _, round := range rounds {
		if way := wayTime(round); way > 0 {
			ways = append(ways, way)
		}
	}
	if len(ways) > 0 {
		slices.Sort(ways)
		q.way = ways[len(ways)/2]
		q.added = usual.added(q.way)
	}
	return q
}

// lossOf is the share of packets that are lost lately. A line that is well again is not blamed for what it
// lost before: once so many packets in a row arrived that chance does not explain it, only those count.
func lossOf(rounds []ResultView) *float64 {
	arrived, well := 0.0, 0
	for ; well < len(rounds); well++ {
		if loss, measured := rounds[well].Metrics["loss.ratio"]; !measured || loss > 0 {
			break
		}
		arrived += rounds[well].Metrics["packets.sent"]
	}
	if before := meanOf(rounds[well:], "loss.ratio"); before != nil && math.Pow(1-*before, arrived) < chance {
		return new(float64)
	}
	return meanOf(rounds, "loss.ratio")
}

// newest returns at most n of the newest rounds, none of them older than span.
func (m measurement) newest(n int, span time.Duration, now time.Time) []ResultView {
	rounds := m.rounds[:min(n, len(m.rounds))]
	if old := slices.IndexFunc(rounds, func(rv ResultView) bool { return now.Sub(rv.ObservedAt) > span }); old >= 0 {
		return rounds[:old]
	}
	return rounds
}

// wayMetrics are the times that a packet takes there and back, whatever a test does after that.
var wayMetrics = []string{"rtt.avg.ms", "connect.avg.ms", "http.connect.ms", "sip.connect.ms", "dns.query.ms"}

// wayTime is the time there and back of one round, or 0 if it measured none.
func wayTime(rv ResultView) time.Duration {
	if !rv.Success {
		return 0
	}
	for _, metric := range wayMetrics {
		if ms, ok := rv.Metrics[metric]; ok && ms > 0 {
			return time.Duration(ms * float64(time.Millisecond))
		}
	}
	return 0
}

// poorRound says whether a round that got its answer lost packets or was a call that sounds poor.
func poorRound(rv ResultView) bool {
	mos, call := rv.Metrics["voice.mos"]
	return call && mos < alert.PoorCallMOS || rv.Metrics["loss.ratio"] >= alert.LossyShare
}

func meanOf(rounds []ResultView, metric string) *float64 {
	var values []float64
	for _, round := range rounds {
		if v, ok := round.Metrics[metric]; ok {
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return nil
	}
	mean := average(values)
	return &mean
}

// judged is the quality of a measurement as the default rules about a connection judge it: the share of
// lost packets, how calls sound, and how much longer than usual the way takes. It has the values that
// there are enough rounds for.
func (m measurement) judged(now time.Time) (values map[string]float64, q quality) {
	values = map[string]float64{}
	if now.Sub(m.ObservedAt) > resultAge(m.ResultView) || m.Type == "rum" {
		return values, q
	}
	newest := m.newest(newestRounds, max(newestRounds*interval(m.ResultView), causeNow), now)
	q = qualityOf(newest, m.usual)
	q.loss = nil
	if rounds := m.newest(len(m.rounds), max(lossSpan, lossRounds*interval(m.ResultView)+time.Minute), now); len(rounds) >= lossRounds {
		if q.loss = lossOf(rounds); q.loss != nil {
			values[alert.RecentLossMetric] = *q.loss
		}
	}
	if len(newest) < newestRounds {
		return values, q
	}
	if q.mos != nil {
		values[alert.RecentMOSMetric] = *q.mos
	}
	if q.way > 0 && m.usual.known() {
		values[alert.AddedDelayMetric] = float64(q.added) / float64(time.Millisecond)
	}
	return values, q
}

// poor says what is wrong with a connection that still answers, by the limits of the default rules, or "".
func (m measurement) poor(now time.Time) string {
	if !m.Success {
		return ""
	}
	values, q := m.judged(now)
	var said []string
	if mos, call := values[alert.RecentMOSMetric]; call && mos < alert.PoorCallMOS {
		said = append(said, fmt.Sprintf("calls sound poor, %.1f of 5", mos))
	}
	if loss := values[alert.RecentLossMetric]; loss >= alert.LossyShare {
		said = append(said, percent(loss)+" of the packets are lost")
	}
	if q.added >= slowerBy {
		said = append(said, fmt.Sprintf("answers take %d ms instead of %d ms", q.way.Milliseconds(), q.usual.Milliseconds()))
	}
	return listed(said, len(said))
}

// qualitySeries are the judged values as series with the labels of the measurement's own.
func qualitySeries(tenant string, measured []measurement, now time.Time) []tsdb.Series {
	var out []tsdb.Series
	for _, m := range measured {
		values, _ := m.judged(now)
		if len(values) == 0 {
			continue
		}
		labels := pipeline.ResultLabels(&resultv1.Result{TenantId: tenant, AgentId: m.AgentID, CanaryType: m.Type, ServerAddress: m.Target, Attributes: m.Attributes})
		for metric, value := range values {
			out = append(out, tsdb.Series{Metric: metric, Labels: labels, Value: value, TimeMillis: now.UnixMilli()})
		}
	}
	return out
}

// RunConnectionQuality writes the quality of every connection each interval until ctx ends. The
// replica that judges the alert rules runs it, so that each value is written once.
func RunConnectionQuality(ctx context.Context, pool *pgxpool.Pool, latest *LatestResults, w tsdb.Writer, interval time.Duration, log *slog.Logger) {
	if pool == nil || latest == nil || w == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			writeConnectionQuality(ctx, pool, latest, w, log)
		}
	}
}

// writeConnectionQuality writes it for every active, unquarantined tenant. One tenant's failure is
// logged and does not stop the others.
func writeConnectionQuality(ctx context.Context, pool *pgxpool.Pool, latest *LatestResults, w tsdb.Writer, log *slog.Logger) {
	tenants, err := store.NewTenants(pool).List(ctx)
	if err != nil {
		log.Warn("connection quality: list tenants failed", "error", err.Error())
		return
	}
	now := time.Now()
	for _, t := range tenants {
		if t.Status != "active" || tenancy.CheckQuarantine(t.ID) != nil {
			continue
		}
		measured := latest.measurements(t.ID)
		if len(measured) == 0 {
			continue
		}
		var tests map[string]bool
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(t.ID)), pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
			tests, err = (store.Tests{}).Switches(ctx, sc)
			return err
		}); err != nil {
			log.Warn("connection quality: the tests could not be read", "tenant_id", t.ID, "error", err.Error())
			continue
		}
		series := qualitySeries(t.ID, slices.DeleteFunc(measured, func(m measurement) bool {
			id := m.Attributes[otel.AttrTestID]
			return id != "" && !tests[id] // what a deleted test measured last says nothing about now
		}), now)
		if len(series) == 0 {
			continue
		}
		if _, err := tsdb.WritePerTenant(ctx, w, series); err != nil {
			log.Warn("connection quality: write failed", "tenant_id", t.ID, "error", err.Error())
		}
	}
}
