// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

const pathChangeSource = "probectl-path"

// A path change that makes something worse is a signal of its own, which names the change it came from.
const (
	pathChangeKind   = "path.change"
	pathChangeIDAttr = "probectl.path.change_id"
)
const pathChangeHistoryBytes = 8 << 20
const maxTrackedPathVantages = 16

var localPathHostname, _ = os.Hostname()

var errPathChangeStateMoved = errors.New("path change state moved")

type pathChangeState struct {
	TestRevision time.Time `json:"test_revision"`
	Vantage      string    `json:"vantage"`
	Baseline     string    `json:"baseline"`
	Candidate    string    `json:"candidate,omitempty"`
	LastStart    time.Time `json:"last_start"`
	LastComplete time.Time `json:"last_complete"`
	// A routing loop is confirmed on its own: two rounds in a row that come
	// back to a shared address, whether or not they reached the target.
	LoopRound    string   `json:"loop_round,omitempty"`
	LoopAddrs    []string `json:"loop_addrs,omitempty"`
	LoopReported bool     `json:"loop_reported,omitempty"`
}

// maxLoopAddrs bounds what one vantage's state remembers of a loop.
const maxLoopAddrs = 8

// WithPathChangeObserver delivers confirmed incidents through the existing
// notification observer after the timeline, state and incident commit.
func (s *Server) WithPathChangeObserver(observer incident.Observer) *Server {
	s.pathChangeObserver = observer
	return s
}

// pathChangeRun is one evaluation: the lineage a round extends, where its
// history is kept, the tenant scope it runs in and who the audit names.
type pathChangeRun struct {
	key        string // the vantage's lineage in the test's path change state
	historyKey string // the path store target key of the lineage's rounds
	// receipt admits rounds the control plane dated by its receipt clock
	// (an agent's reports, FX-47b) rather than by timing the trace itself.
	receipt  bool
	inTenant func(context.Context, func(context.Context, tenancy.Scope) error) error
	// actor re-checks who acts just before the commit and returns the audit
	// actor; an error refuses the commit.
	actor func(context.Context) (string, error)
}

func (s *Server) observePathChange(r *http.Request, test *store.Test, id, vantage string, started, completed time.Time) {
	if localPathHostname == "" || test.TenantID == "" {
		s.log.Warn("path change evaluation unavailable", "tenant_id", test.TenantID, "test_id", test.ID)
		return
	}
	run := pathChangeRun{
		// Replicas can trace different routes. Keep an independent lineage
		// under a tenant-specific digest without exposing the hostname.
		key:        hex.EncodeToString(crypto.Hash([]byte(test.TenantID + "\x00" + vantage + "\x00" + localPathHostname))),
		historyKey: pathHost(test.Target),
		inTenant: func(ctx context.Context, fn func(context.Context, tenancy.Scope) error) error {
			return s.inTenant(r.WithContext(ctx), fn)
		},
		actor: func(ctx context.Context) (string, error) {
			actor := auth.PrincipalFrom(ctx)
			current := s.resolvePrincipal(r.WithContext(ctx))
			if actor == nil || current == nil || actor.TenantID != test.TenantID || !auth.SamePrincipalAuthority(actor, current) {
				return "", tenancy.ErrNoTenant
			}
			return actor.UserID, nil
		},
	}
	s.runPathChange(r.Context(), run, test, id, vantage, started, completed)
}

// ObserveAgentPathRound evaluates one round an agent reported (FX-47b): the
// same DSCP, MTU, loop and route rules as the control plane's own traces, on
// one lineage per agent whichever replica receives its reports. The tenant
// and agent come from the agent's certificate; the round is dated by the
// control plane's receipt clock; the audit entry names the agent.
func (s *Server) ObserveAgentPathRound(ctx context.Context, round agenttransport.AgentPathRound) {
	if s.pool == nil || s.pathStore == nil || round.TenantID == "" || round.AgentID == "" || round.ReceivedAt.IsZero() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var test *store.Test
	var agent string
	if err := s.inTenantID(ctx, round.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		found, err := (store.Tests{}).Get(ctx, sc, round.TestID)
		if err != nil {
			return err
		}
		test, agent = found, agentName(ctx, sc, round.AgentID)
		return nil
	}); err != nil || test == nil {
		return
	}
	s.mapPath(round.TenantID, round.Path, round.AgentID, agent, round.ReceivedAt)
	vantage := path.AgentVantage(round.AgentID)
	run := pathChangeRun{
		key:        hex.EncodeToString(crypto.Hash([]byte(round.TenantID + "\x00" + vantage))),
		historyKey: path.VantageKey(pathHost(test.Target), vantage),
		receipt:    true,
		inTenant: func(ctx context.Context, fn func(context.Context, tenancy.Scope) error) error {
			return s.inTenantID(ctx, round.TenantID, fn)
		},
		actor: func(context.Context) (string, error) { return vantage, nil },
	}
	s.runPathChange(ctx, run, test, round.RoundID, vantage, round.ReceivedAt, round.ReceivedAt)
}

func (s *Server) runPathChange(ctx context.Context, run pathChangeRun, test *store.Test, id, vantage string, started, completed time.Time) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for range 3 {
		err := s.advancePathChanges(ctx, run, test, id, vantage, started, completed)
		if errors.Is(err, errPathChangeStateMoved) {
			continue
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("path change evaluation unavailable", "tenant_id", test.TenantID, "test_id", test.ID)
		}
		return
	}
	s.log.Warn("path change evaluation conflicted", "tenant_id", test.TenantID, "test_id", test.ID)
}

func (s *Server) advancePathChanges(ctx context.Context, run pathChangeRun, test *store.Test, id, vantage string, started, completed time.Time) error {
	key := run.key
	var previous []byte
	err := run.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT coalesce(path_change_state, 'null'::jsonb)::text FROM tests
 WHERE tenant_id=$1 AND id=$2 AND updated_at=$3`, sc.Tenant.String(), test.ID, test.UpdatedAt).Scan(&previous)
	})
	if err != nil {
		return err
	}
	var byVantage map[string]pathChangeState
	if len(previous) > 16<<10 || json.Unmarshal(previous, &byVantage) != nil || len(byVantage) > maxTrackedPathVantages {
		return errors.New("invalid path change state")
	}
	if byVantage == nil {
		byVantage = map[string]pathChangeState{}
	}
	state, exists := byVantage[key]
	if !exists && len(byVantage) == maxTrackedPathVantages {
		var oldest string
		for candidate, snapshot := range byVantage {
			if oldest == "" || snapshot.LastStart.Before(byVantage[oldest].LastStart) {
				oldest = candidate
			}
		}
		delete(byVantage, oldest)
	}
	if state.Vantage != vantage || !state.TestRevision.Equal(test.UpdatedAt) {
		state = pathChangeState{Vantage: vantage, TestRevision: test.UpdatedAt}
	}
	if !started.After(state.LastStart) || started.Before(state.LastComplete) {
		return nil
	}
	ids := []string{id}
	for _, requested := range []string{state.Baseline, state.Candidate} {
		if requested != "" {
			ids = append(ids, requested)
		}
	}
	// Reading the exact identifiers through the normal tenant reader also
	// confirms that the asynchronous write made it past the lifecycle fence.
	tenantCtx := tenancy.WithTenant(ctx, tenancy.ID(test.TenantID))
	retained, err := s.pathStore.History(tenantCtx, test.TenantID, run.historyKey, pathstore.HistoryQuery{IDs: ids, MaxBytes: pathChangeHistoryBytes})
	if err != nil {
		return err
	}
	var origin func(netip.Addr) uint32
	if index := s.openDataEnricher.LocalASNIndex(); index != nil {
		origin = index.Origin
	}
	rounds := make(map[string]path.ChangeRound, len(retained))
	seen := make(map[string]time.Time, len(retained))
	var currentPath *path.Path
	for _, original := range retained {
		completedAt, dated := roundClock(run, original)
		if !dated || original.ObservedAt.Before(test.UpdatedAt) {
			continue
		}
		if original.ID == id && (!original.ObservedAt.Equal(started) || !completedAt.Equal(completed)) {
			return errors.New("retained path clocks changed")
		}
		stampPathVantage(&original.Path)
		seen[original.ID] = completedAt
		if original.ID == id {
			retainedCurrent := original.Path
			currentPath = &retainedCurrent
		}
		if round, ok := path.NewChangeRound(&original.Path, origin); ok {
			rounds[original.ID] = round
		}
	}
	if currentPath == nil {
		return errors.New("current path round is unavailable")
	}
	if _, ok := pathChangeVantage(currentPath); run.receipt && !ok {
		return nil // an agent round that can neither establish a route nor show a loop
	}
	next := state
	next.LastStart, next.LastComplete = started, completed
	loop := advanceLoop(&next, currentPath, id)
	var changes path.RoundChanges
	// A round that stopped short of the target, or saw only the target, still
	// says whether the route loops; only a complete round establishes the rest.
	if current, ok := rounds[id]; ok {
		if baseline := rounds[state.Baseline]; !baseline.Comparable(current) {
			next.Baseline, next.Candidate = id, ""
		} else {
			_, minLatencyMS := testspec.PathChangeOptions(test.Params)
			changes = path.ConfirmChanges(baseline, rounds[state.Candidate], current, minLatencyMS)
			next.Candidate = id
			if !changes.Empty() {
				next.Baseline, next.Candidate = id, ""
			}
		}
	}
	byVantage[key] = next
	var event *change.Event
	var alert bool
	if !changes.Empty() || loop != nil {
		way := pathChangeSubject{test: test, target: pathChangeTarget(test, currentPath), to: calledAgent(ctx, run, test, vantage), from: vantageName(ctx, run, vantage), vantage: vantage, key: key,
			firstSeen: completed, before: rounds[state.Baseline].WayMS, after: rounds[id].WayMS}
		first := state.Candidate
		if loop != nil {
			first = loop.firstRound
		}
		if at, ok := seen[first]; ok {
			way.firstSeen = at
		}
		event, alert = pathChangeEvent(way, state, id, changes, loop)
	}
	return s.commitPathChange(ctx, run, test, previous, byVantage, event, alert)
}

// pathChangeTarget is the host that a test's path leads to. A test between two agents names an agent, so
// the address that was reached stands for it.
func pathChangeTarget(test *store.Test, current *path.Path) string {
	host := pathHost(test.Target)
	if uuidRe.MatchString(host) && current.TargetIP != "" {
		return current.TargetIP
	}
	return host
}

// calledAgent is the name of the agent that a test between two agents leads to, or nothing.
func calledAgent(ctx context.Context, run pathChangeRun, test *store.Test, vantage string) string {
	from, _ := path.AgentOfVantage(vantage)
	between, err := testspec.ParseAgentTest(test.Target, test.Params)
	if err != nil || test.Type != testspec.AgentType {
		return ""
	}
	peer, _, _ := between.Role(from)
	return vantageName(ctx, run, path.AgentVantage(peer))
}

// vantageName is what people call the agent that traced, or nothing for the control plane. A name that
// cannot be read is left out: the change matters more.
func vantageName(ctx context.Context, run pathChangeRun, vantage string) string {
	id, ok := path.AgentOfVantage(vantage)
	if !ok {
		return ""
	}
	name := ""
	_ = run.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		name = agentName(ctx, sc, id)
		return nil
	})
	return name
}

// agentName is what people call an agent, or empty when it is not known.
func agentName(ctx context.Context, sc tenancy.Scope, id string) string {
	agent, err := (store.Agents{}).Get(ctx, sc, id)
	if err != nil {
		return ""
	}
	return cmp.Or(agent.Name, agent.Hostname)
}

// roundClock is when a retained round completed by the run's clock: the
// control plane's timed completion, or for a receipt-dated run, an agent
// round's receipt time. dated is false for a round the run cannot order.
func roundClock(run pathChangeRun, round pathstore.Snapshot) (time.Time, bool) {
	if round.TrustedDiscoveryTime && round.CompletedAt != nil {
		return *round.CompletedAt, true
	}
	if run.receipt && !round.TrustedDiscoveryTime {
		return round.ObservedAt, true
	}
	return time.Time{}, false
}

// loopFinding is a routing loop two rounds in a row confirmed.
type loopFinding struct {
	firstRound string
	loops      []path.RoutingLoop
}

// advanceLoop keeps a vantage's loop watch: the first round that loops is a
// candidate, the next round through a shared looping address confirms it
// (reported once), and a round without a loop clears the watch.
func advanceLoop(state *pathChangeState, p *path.Path, id string) *loopFinding {
	var loops []path.RoutingLoop
	if p.MeasurementFidelity != nil && p.MeasurementFidelity.HopVisibility == "full" {
		loops = path.RoutingLoops(p)
	}
	addrs := make([]string, 0, len(loops))
	for _, l := range loops {
		addrs = append(addrs, l.IP)
	}
	sort.Strings(addrs)
	if len(addrs) > maxLoopAddrs {
		addrs = addrs[:maxLoopAddrs]
	}
	switch {
	case len(addrs) == 0:
		state.LoopRound, state.LoopAddrs, state.LoopReported = "", nil, false
		return nil
	case state.LoopRound == "" || !sharesAddress(state.LoopAddrs, addrs):
		state.LoopRound, state.LoopAddrs, state.LoopReported = id, addrs, false
		return nil
	case state.LoopReported:
		state.LoopAddrs = addrs
		return nil
	default:
		state.LoopAddrs, state.LoopReported = addrs, true
		return &loopFinding{firstRound: state.LoopRound, loops: loops}
	}
}

func sharesAddress(left, right []string) bool {
	for _, a := range left {
		for _, b := range right {
			if a == b {
				return true
			}
		}
	}
	return false
}

// pathChangeSignal is the signal of a change that made a path worse. One that an agent traced names
// its measurement, so that it finds the other troubles of the same place.
func pathChangeSignal(test *store.Test, event change.Event) incident.Signal {
	signal := incident.Signal{TenantID: test.TenantID, Plane: "network", Kind: pathChangeKind, Severity: incident.SeverityWarning,
		Target: event.Target, Title: event.Title, Summary: event.Summary, OccurredAt: event.OccurredAt,
		Attributes: map[string]string{"probectl.test.id": test.ID}}
	if agent, ok := path.AgentOfVantage(event.Attributes["vantage"]); ok {
		signal.Attributes["agent_id"] = agent
		signal.Measured(incident.MeasurementOf(test.ID, "", agent))
	}
	return signal
}

// commitPathChange stores a vantage's state and, with an event, records it
// on the timeline; alert says whether it is worse than before and so raises
// an incident when the test's path change alerts are on.
func (s *Server) commitPathChange(ctx context.Context, run pathChangeRun, test *store.Test, previous []byte, next map[string]pathChangeState, event *change.Event, alert bool) error {
	actor, err := run.actor(ctx)
	if err != nil {
		return err
	}
	var signal incident.Signal
	if event != nil && alert {
		signal = pathChangeSignal(test, *event)
		s.causes.Explain(ctx, &signal)
	}
	ctx = tenancy.WithSiloTableLock(ctx)
	var result *incident.Incident
	var opened bool
	err = run.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		tenant := sc.Tenant.String()
		var locked []byte
		if err := sc.Q.QueryRow(ctx, `SELECT coalesce(path_change_state, 'null'::jsonb)::text FROM tests
 WHERE tenant_id=$1 AND id=$2 AND updated_at=$3 FOR UPDATE`, tenant, test.ID, test.UpdatedAt).Scan(&locked); err != nil {
			return err
		}
		if !bytes.Equal(previous, locked) {
			return errPathChangeStateMoved
		}
		document, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `UPDATE tests SET path_change_state=$3::jsonb WHERE tenant_id=$1 AND id=$2`, tenant, test.ID, document); err != nil {
			return err
		}
		if event == nil {
			return nil
		}
		entry, err := (store.ChangeEvents{}).Create(ctx, sc, *event)
		if err != nil {
			return err
		}
		notify, _ := testspec.PathChangeOptions(test.Params)
		fields := map[string]any{"change_id": entry.ID, "vantage": event.Attributes["vantage"], "alerts_enabled": notify, "degraded": alert}
		if !notify || !alert {
			return audit.TenantRecord(ctx, sc, actor, "path.change.confirmed", test.ID, fields)
		}
		if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('incident:'||$1::text,0))`, tenant); err != nil {
			return err
		}
		signal.TenantID, signal.Attributes[pathChangeIDAttr] = tenant, entry.ID
		if err := oneTurnOfRoutes(ctx, sc, &signal); err != nil {
			return err
		}
		correlator := incident.NewCorrelator(pgIncidentTxStore{scope: sc}, s.cfg.IncidentWindow, s.log,
			incident.WithObserver(func(_ context.Context, _ *incident.Incident, wasOpened bool) { opened = wasOpened }))
		result, err = correlator.Ingest(ctx, signal)
		if err != nil {
			return err
		}
		if result == nil || result.TenantID != tenant {
			return tenancy.ErrNoTenant
		}
		fields["incident_id"] = result.ID
		return audit.TenantRecord(ctx, sc, actor, "path.change.confirmed", test.ID, fields)
	})
	if err == nil && result != nil && s.pathChangeObserver != nil {
		s.pathChangeObserver(tenancy.WithTenant(ctx, tenancy.ID(test.TenantID)), result, opened)
	}
	return err
}
