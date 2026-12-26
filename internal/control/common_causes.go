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
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

const (
	causeNow      = 10 * time.Minute // how old the newest round of a measurement may be and still speak about now
	causeSilent   = 30 * time.Minute // an agent that is offline for longer is no news
	causeViewKept = 5 * time.Second  // the rules of a tenant are judged one after the other
	causePatience = 3 * time.Second  // an alert waits for its cause no longer than this
)

// serverItself is the machine that agents report to.
const serverItself = "probectl"

// CauseFinder says what the troubles of a tenant have in common, from what its agents measure now.
type CauseFinder struct {
	latest *LatestResults
	log    *slog.Logger
	now    func() time.Time
	read   func(ctx context.Context, tenant string) ([]store.Test, []store.Agent, error)

	mu      sync.Mutex // for the map alone: a tenant with a slow store must not hold up the others
	tenants map[string]*tenantCauses
}

// tenantCauses is what one tenant's agents saw at the last look.
type tenantCauses struct {
	mu     sync.Mutex
	view   *causeView
	failed time.Time // when the last look could not read
}

// NewCauseFinder builds a finder over the newest results.
func NewCauseFinder(pool *pgxpool.Pool, latest *LatestResults, log *slog.Logger) *CauseFinder {
	read := func(ctx context.Context, tenant string) (tests []store.Test, agents []store.Agent, err error) {
		err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
			if tests, err = (store.Tests{}).List(ctx, sc); err != nil {
				return err
			}
			agents, err = allAgents(ctx, sc)
			return err
		})
		return tests, agents, err
	}
	return &CauseFinder{latest: latest, log: log, now: time.Now, read: read, tenants: map[string]*tenantCauses{}}
}

// WithCauseFinder lets path changes and questions use what troubles have in common.
func (s *Server) WithCauseFinder(f *CauseFinder) *Server {
	s.causes = f
	return s
}

// Explain gives a signal that an agent measured the cause that it has in common with others. A
// signal keeps none if nothing is in trouble but itself, or if the results cannot be read.
func (f *CauseFinder) Explain(ctx context.Context, sig *incident.Signal) {
	if f == nil || sig.Ends || sig.Measurement() == "" {
		return
	}
	view, err := f.view(ctx, sig.TenantID)
	if err != nil {
		f.log.Warn("what failures have in common could not be read", "tenant_id", sig.TenantID, "error", err)
		return
	}
	sig.Cause, sig.Fits, sig.Touches = view.explain(sig.Measurement())
}

func (f *CauseFinder) view(ctx context.Context, tenant string) (*causeView, error) {
	f.mu.Lock()
	own := f.tenants[tenant]
	if own == nil {
		own = &tenantCauses{}
		f.tenants[tenant] = own
	}
	f.mu.Unlock()
	own.mu.Lock()
	defer own.mu.Unlock()
	now := f.now()
	switch {
	case own.view != nil && now.Sub(own.view.at) < causeViewKept:
		return own.view, nil
	case now.Sub(own.failed) < causeViewKept:
		return nil, errCauseNotRead // each of a hundred alerts would wait for it again
	}
	ctx, cancel := context.WithTimeout(ctx, causePatience)
	defer cancel()
	tests, agents, err := f.read(ctx, tenant)
	if err != nil {
		own.failed = f.now()
		return nil, err
	}
	own.view = newCauseView(now, f.latest.measurements(tenant), tests, agents)
	return own.view, nil
}

var errCauseNotRead = errors.New("the tests and agents could not be read a moment ago")

// causeView is what the agents of one tenant see at one moment.
type causeView struct {
	at     time.Time
	agents map[string]string // names by id
	// One entry for each measurement, in the same order.
	measurements []string
	lines        []line
	looks        []incident.Look
	found        incident.Causes
}

// line is one measurement, with what it says beyond being in trouble.
type line struct {
	name string // the test's name, or the target of a check that an agent makes by itself
	quality
}

func newCauseView(now time.Time, measured []measurement, tests []store.Test, agents []store.Agent) *causeView {
	v := &causeView{at: now, agents: make(map[string]string, len(agents))}
	byID := make(map[string]store.Test, len(tests))
	for _, t := range tests {
		byID[t.ID] = t
	}
	slices.SortFunc(measured, func(a, b measurement) int { return cmp.Compare(seriesOf(a.ResultView), seriesOf(b.ResultView)) })
	for _, m := range measured {
		test, known := byID[m.Attributes[otel.AttrTestID]]
		if now.Sub(m.ObservedAt) > resultAge(m.ResultView) || m.Type == "rum" || (!known && m.Attributes[otel.AttrTestID] != "") {
			continue // old news, or of a test that is gone
		}
		v.add(measurementOf(m.ResultView), lookAt(m, test, now))
	}
	for _, a := range agents {
		v.agents[a.ID] = cmp.Or(a.Name, a.Hostname)
		if trouble, told := signOfLife(a, now); told {
			v.add(incident.MeasurementOf("", serverItself, a.ID), seen{line{name: serverItself}, incident.Look{Agent: a.ID, Host: serverItself, Trouble: trouble}})
		}
	}
	v.found = incident.FindCauses(v.looks)
	return v
}

// seen is one measurement for the search of causes and for the words about it.
type seen struct {
	line line
	look incident.Look
}

func (v *causeView) add(measurement string, s seen) {
	v.measurements, v.lines, v.looks = append(v.measurements, measurement), append(v.lines, s.line), append(v.looks, s.look)
}

// signOfLife is what the control plane sees of an agent. One that never connected, that was
// revoked or that has been silent for long says nothing about now.
func signOfLife(a store.Agent, now time.Time) (incident.Trouble, bool) {
	switch {
	case a.Status == "online":
		return incident.Fine, true
	case a.Status == "offline" && a.LastSeenAt != nil && now.Sub(*a.LastSeenAt) < causeSilent:
		return incident.BadWay, true
	}
	return incident.Fine, false
}

// measurementOf names a result as the signal of its alert does.
func measurementOf(rv ResultView) string {
	return incident.MeasurementOf(rv.Attributes[otel.AttrTestID], cmp.Or(rv.Attributes[otel.AttrServerAddress], rv.Target), rv.AgentID)
}

// resultAge is how old the newest result of a test may be and still speak about now.
func resultAge(rv ResultView) time.Duration {
	return max(causeNow, min(interval(rv)*5/2, time.Hour))
}

// interval is the time between two rounds of a result's test, or 0 if it does not say.
func interval(rv ResultView) time.Duration {
	seconds, _ := strconv.Atoi(rv.Attributes[otel.AttrTestInterval])
	return time.Duration(seconds) * time.Second
}

// lookAt judges the newest rounds of one measurement.
func lookAt(m measurement, test store.Test, now time.Time) seen {
	newest := m.newest(newestRounds, max(newestRounds*interval(m.ResultView), causeNow), now)
	quality := qualityOf(newest, m.usual)
	host := testHost(cmp.Or(test.Target, m.Target))
	out := seen{line{name: cmp.Or(test.Name, host), quality: quality}, incident.Look{Agent: m.AgentID, Host: host}}
	if between, err := testspec.ParseAgentTest(test.Target, test.Params); err == nil && test.Type == testspec.AgentType {
		out.look.Peer, _, _ = between.Role(m.AgentID)
	} else {
		_, err := netip.ParseAddr(host)
		out.look.Named, out.look.Network = err != nil, addressBlock(m.rounds)
	}
	for _, round := range newest {
		if out.look.Trouble = troubleOf(round); out.look.Trouble != incident.Fine {
			return out
		}
	}
	if quality.added >= slowerBy {
		out.look.Trouble = incident.BadWay
	}
	return out
}

// addressBlock is the network that the machine was last reached in: people number a place, a data
// center or a service by such blocks.
func addressBlock(rounds []ResultView) string {
	for _, round := range rounds {
		if addr, err := netip.ParseAddr(round.Attributes[otel.AttrPeerAddress]); err == nil {
			bits := 24
			if addr = addr.Unmap(); addr.Is6() {
				bits = 64
			}
			if network, err := addr.Prefix(bits); err == nil {
				return network.String()
			}
		}
	}
	return ""
}

// troubleOf says what is wrong with one round, as far as that helps to find a common cause.
func troubleOf(rv ResultView) incident.Trouble {
	if rv.Success {
		if poorRound(rv) {
			return incident.BadWay
		}
		return incident.Fine
	}
	said := alert.PlainFailure(rv.Error)
	switch {
	case rv.Type == "dns" && strings.Contains(said, "no answer in time"): // of the name server, by TCP or in encrypted form
		return incident.NoAddress
	case strings.Contains(said, "no name server gave an address"), strings.Contains(said, "the name server"), strings.HasSuffix(said, "does not exist"):
		return incident.NoAddress
	case strings.Contains(said, "no answer in time"), strings.Contains(said, "the agent has no way to it"),
		strings.Contains(said, "nothing came back"), strings.Contains(said, "did not answer the call"):
		return incident.BadWay
	}
	return incident.BadAnswer
}

// explain is what the view knows about one measurement in trouble.
func (v *causeView) explain(measurement string) (cause *incident.SharedCause, fits, touches []incident.CauseID) {
	for i, name := range v.measurements {
		if name != measurement {
			continue
		}
		look := v.looks[i]
		if best := v.found.Explaining(i, look); best != nil && cause == nil {
			cause = v.inWords(best)
		}
		if look.Trouble == incident.Fine { // the signal says that it is not
			look.Trouble = incident.BadWay
		}
		fits, touches = append(fits, v.found.Fit(look)...), append(touches, look.Touches()...)
	}
	if cause != nil && !slices.Contains(cause.Explains, measurement) {
		cause.Explains = append(cause.Explains, measurement)
	}
	return cause, fits, touches
}
