// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/anomaly"
)

// Sample is one current value of a metric series.
type Sample struct {
	Labels            map[string]string
	Value             float64
	Seasonal          *anomaly.SeasonalComparison
	SeasonalDirection SeasonalDirection
	// Reason, when set, is the source's own explanation of the value (a trap
	// source names the trap that set it); metric sources leave it empty.
	Reason string
	// MeasuredAt is when the value was measured, not when it was read. Zero = the source cannot tell.
	MeasuredAt time.Time
}

// TrapSource yields a trap rule's current per-device state (D-61): one sample
// per device that sent a matching trap or clear trap recently, Value 1 while a
// matching trap is within the rule's hold and not cleared, 0 otherwise.
// Implementations are bound to exactly one tenant by the caller, the way a
// MetricSource is.
type TrapSource interface {
	ActiveTraps(ctx context.Context, rule Rule, now time.Time) ([]Sample, error)
}

// MetricSource yields the current samples of a metric matching the given labels
// (the read side of the TSDB). Implementations are tenant-scoped by the caller.
type MetricSource interface {
	Current(ctx context.Context, metric string, match map[string]string) ([]Sample, error)
}

// RuleMetricRead keeps source selection evidence separate from metric labels.
type RuleMetricRead struct {
	Samples             []Sample
	TagSelection        *TagSelectionReceipt
	QuerySelection      *QuerySelection
	SeasonalPublication *SeasonalReadPublication
	SourceIncidents     bool
	Skip                bool
}

// RuleMetricSource must authorize and apply current metadata before returning
// samples. A tagged rule can never fall back to the legacy unfiltered read.
type RuleMetricSource interface {
	CurrentRule(ctx context.Context, rule Rule) (RuleMetricRead, error)
}

// SeasonalMetricSource owns current source authority and raw training reads.
// The engine may evaluate a seasonal rule only through this typed path.
type SeasonalMetricSource interface {
	CurrentSeasonalRule(ctx context.Context, rule Rule, at time.Time) (RuleMetricRead, error)
}

// Engine evaluates rules against a MetricSource, holding per-series state so it
// can debounce (ForN), dedupe/renotify, and emit resolved transitions.
type Engine struct {
	source   MetricSource
	traps    TrapSource // trap rules (D-61); nil = trap rules cannot evaluate
	notifier *Notifier
	log      *slog.Logger
	clock    func() time.Time

	sink func(context.Context, Alert) // optional: every acted alert is forwarded here
	// evaluationSink records a bounded explanation after tenant-scoped metric
	// evaluation. A persistence failure is logged but never blocks alerting.
	evaluationSink    EvaluationSink
	dependencyRouter  DependencyRouter
	dependencyRules   map[string]bool
	seasonalPublisher SeasonalPublisher
	gone              GoneCheck
	clockOf           MeasurementClock
	started           time.Time

	mu     sync.Mutex
	states map[string]*seriesState
	// noDataRules suppresses duplicate rule-level no-data receipts.
	noDataRules map[string]string
	// testsTold is when people heard last that a test fails, for each rule and test that does.
	testsTold map[string]time.Time

	maintenance map[string]MaintenanceWindow

	// Persisted operator state (Sprint 16, ARCH-005 — the volatile-stores
	// ADR's documented exception): silences/acks restored from the store are
	// re-applied when their series fires again; onResolve lets the API layer
	// delete the persisted row when an episode ends.
	restored  map[string]RestoredOp
	onResolve func(fingerprint string)

	// Persisted notification state (RTO-20): the per-series firing-since and
	// last-notified that dedupe/renotify decisions are made against lived only
	// in this engine's memory, so a singleton-leader failover re-sent a
	// still-firing renotify=0 ("notify once") alert. They are now durable:
	// onNotify persists them after each firing attempt, outside the lock.
	// A newly-elected leader's fresh engine rehydrates them through
	// RestoreNotifications so a continuously-firing alert is not re-notified and
	// a renotify cadence resumes relative to the persisted timestamp.
	// restoredNotify holds rows awaiting their series to fire again (mirrors
	// `restored`).
	restoredNotify map[string]NotifyState
	onNotify       func(key string, ns NotifyState)
}

// NotifyState is one firing series' durable notification bookkeeping: the start
// of the current firing episode and when it was last notified. It is persisted
// on every notification and rehydrated into a newly-elected singleton leader so
// a continuously-firing alert is not re-notified across failover (RTO-20).
type NotifyState struct {
	FiringSince time.Time
	// Zero preserves an incident-visible firing that has not been externally
	// notified. Its current dependency evidence is re-derived after restart.
	LastNotified time.Time
	// Held is independent of last-notified: an already-delivered episode may
	// acquire a current upstream dependency before the leader restarts.
	Dependency *DependencyNotificationState
}

// RestoredOp is one persisted silence/ack awaiting its series to fire again.
type RestoredOp struct {
	SilencedUntil time.Time
	AckedBy       string
	AckedAt       time.Time
}

// RestoreOps seeds persisted operator actions (boot reload). An op applies
// the first time its fingerprint fires; expired silences are skipped.
func (en *Engine) RestoreOps(ops map[string]RestoredOp) {
	en.mu.Lock()
	defer en.mu.Unlock()
	if en.restored == nil {
		en.restored = map[string]RestoredOp{}
	}
	for fp, op := range ops {
		en.restored[fp] = op
	}
}

// RestoreNotifications seeds persisted per-series notification state on
// leadership acquisition / boot reload (RTO-20). Like RestoreOps, each entry
// applies the first time its series fires again: a still-firing renotify=0
// alert is not re-notified after a singleton-leader failover, and a renotify>0
// cadence resumes relative to the persisted last-notified instead of resetting
// to now. A series that has recovered meanwhile resolves at its first sample.
func (en *Engine) RestoreNotifications(ns map[string]NotifyState) {
	en.mu.Lock()
	defer en.mu.Unlock()
	if en.restoredNotify == nil {
		en.restoredNotify = map[string]NotifyState{}
	}
	for key, st := range ns {
		if st.Dependency != nil {
			dependency := *st.Dependency
			st.Dependency = &dependency
		}
		en.restoredNotify[key] = st
		if restoredDependencyHeld(st) && !st.FiringSince.IsZero() {
			en.rememberDependencyRuleLocked(strings.SplitN(key, "|", 2)[0])
		}
	}
}

// ApplyOps reconciles the persisted operator state (alert_ops) into the engine
// on every evaluation pass (DPR-067): what somebody did on another control
// replica reaches the evaluator here. While a series fires, what is stored is
// what holds, also when somebody lifted a silence or gave an alert back. Ops of
// a series that this engine has not seen yet wait for it, as after a restart.
//
// It returns the ops that belong to nothing any more, for the caller to delete:
// whoever acts on an alert a moment after it was over, on a replica that did
// not know it yet, leaves a row that would quiet the next outage of the series.
func (en *Engine) ApplyOps(ops map[string]RestoredOp) (left []string) {
	en.mu.Lock()
	defer en.mu.Unlock()
	if en.restored == nil {
		en.restored = map[string]RestoredOp{}
	}
	for key, st := range en.states {
		op, stored := ops[key]
		if st.firing {
			st.silencedUntil, st.ackedBy, st.ackedAt = op.SilencedUntil, op.AckedBy, op.AckedAt
			continue
		}
		if _, waits := en.restored[key]; stored && !waits {
			left = append(left, key)
		}
	}
	for fp, op := range ops {
		if _, live := en.states[fp]; !live {
			en.restored[fp] = op
		}
	}
	return left
}

// ReplaceMaintenanceWindows makes the persisted windows the engine's windows
// (DPR-067: a window created on another replica must suppress here).
func (en *Engine) ReplaceMaintenanceWindows(windows []MaintenanceWindow) {
	en.mu.Lock()
	defer en.mu.Unlock()
	next := make(map[string]MaintenanceWindow, len(windows))
	for _, w := range windows {
		if w.ID == "" || w.Validate() != nil {
			continue
		}
		next[w.ID] = w
	}
	en.maintenance = next
}

// SetResolveHook wires the persisted-op cleanup: called (outside the lock)
// whenever a firing episode resolves, so the store row is deleted and a
// FUTURE episode starts clean — restart-restored state never outlives the
// episode semantics the in-memory engine always had.
func (en *Engine) SetResolveHook(fn func(fingerprint string)) { en.onResolve = fn }

// SetNotifyHook wires the durable persistence of notification state (RTO-20):
// fn is called — outside the engine lock — after each firing attempt. An
// all-channel failure records a zero LastNotified so a newly-elected leader
// retries; a successful send records its timestamp for renotify. Persistence
// failure is the caller's to log; it never blocks delivery.
func (en *Engine) SetNotifyHook(fn func(key string, ns NotifyState)) { en.onNotify = fn }

// EngineOption configures an Engine.
type EngineOption func(*Engine)

// WithAlertSink forwards every fired/resolved alert to fn (in addition to channel
// delivery) — used to feed alerts into the incident correlator (S17).
func WithAlertSink(fn func(context.Context, Alert)) EngineOption {
	return func(e *Engine) { e.sink = fn }
}

// WithTrapSource wires the tenant-bound stored-trap reader trap rules
// evaluate against (D-61). Without it a trap rule's evaluation fails loudly.
func WithTrapSource(src TrapSource) EngineOption {
	return func(e *Engine) { e.traps = src }
}

// WithEvaluationSink records deterministic evaluation receipts. The caller
// binds this sink to exactly one tenant before constructing the engine.
func WithEvaluationSink(fn EvaluationSink) EngineOption {
	return func(e *Engine) { e.evaluationSink = fn }
}

// GoneCheck says why a series will never be measured again, in words that follow the name of its
// subject, or nothing while it still may be. silent is how long it has sent nothing: 0 for one whose
// last value can still be read.
type GoneCheck func(ctx context.Context, metric string, labels map[string]string, silent time.Duration) string

// WithGoneCheck ends the alerts of tests and agents that no longer exist. Without it an alert ends
// only when its own series says so.
func WithGoneCheck(fn GoneCheck) EngineOption {
	return func(e *Engine) { e.gone = fn }
}

func WithSeasonalPublisher(fn SeasonalPublisher) EngineOption {
	return func(e *Engine) { e.seasonalPublisher = fn }
}

// NewEngine builds an engine. clock defaults to time.Now (overridable in tests).
func NewEngine(source MetricSource, notifier *Notifier, log *slog.Logger, opts ...EngineOption) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{
		source:      source,
		notifier:    notifier,
		log:         log,
		clock:       time.Now,
		states:      make(map[string]*seriesState),
		noDataRules: make(map[string]string),
	}
	for _, opt := range opts {
		opt(e)
	}
	e.started = e.clock()
	return e
}

// Evaluate evaluates one rule against the current samples and delivers
// notifications for any state transitions. It returns the alerts it acted on.
func (en *Engine) Evaluate(ctx context.Context, rule Rule) ([]Alert, error) {
	if !rule.Enabled {
		return nil, nil
	}
	if rule.HasSeasonalSource && en.seasonalPublisher == nil {
		return nil, ErrSeasonalSource
	}
	read, err := en.samples(ctx, rule)
	if err != nil {
		return nil, err
	}
	if read.Skip {
		return nil, nil
	}
	if en.asksForGone(rule) {
		read.Samples = en.withoutGone(ctx, rule, read.Samples)
	}
	en.askWhenMeasured(ctx, rule, read.Samples)
	if rule.HasSeasonalSource {
		return en.evaluateSeasonalRead(ctx, rule, read)
	}
	var departed map[string]bool
	if selectedSourceMetric(rule.Metric) {
		read.Samples, departed, err = en.completeQuerySamples(rule, read)
		if err != nil {
			return nil, err
		}
	}
	if len(read.Samples) == 0 {
		en.recordNoData(ctx, rule, read.TagSelection)
		return append(en.resolveRestoredTraps(ctx, rule), en.resolveGone(ctx, rule, nil)...), nil
	}
	en.mu.Lock()
	delete(en.noDataRules, rule.ID)
	en.mu.Unlock()

	var acted []Alert
	if en.needsDependencyRouting(rule) {
		acted = en.evaluateDependencyRule(ctx, rule, read)
		en.pruneDepartedQueryGroups(departed)
		return append(acted, en.resolveRestoredTraps(ctx, rule)...), nil
	}
	var ofTests []placeAlert
	for _, s := range read.Samples {
		alert, notify, receipt, pending := en.evalSample(rule, s, read.TagSelection)
		en.recordEvaluation(ctx, receipt)
		if notify {
			alert.sourceIncidentPublished = read.SourceIncidents && alert.State == StateFiring
			if testOf(rule, alert) != "" { // one agent of perhaps many
				ofTests = append(ofTests, placeAlert{alert, pending})
				continue
			}
			delivered := en.deliver(ctx, rule, alert)
			if pending != nil && len(rule.Channels) != 0 && delivered == 0 && !en.markUndelivered(pending) {
				pending = nil // a newer episode owns the state; never persist the stale attempt
			}
			// RTO-20: persist the notification bookkeeping after the attempt, on the
			// evaluation goroutine. The scheduler serializes each rule, so the
			// write order matches delivery and a failover rehydrates the latest.
			if pending != nil && en.onNotify != nil {
				en.onNotify(pending.key, pending.state)
			}
			acted = append(acted, alert)
		}
	}
	acted = append(acted, en.tellPlaces(ctx, rule, ofTests)...)
	en.pruneDepartedQueryGroups(departed)
	acted = append(acted, en.resolveRestoredTraps(ctx, rule)...)
	return append(acted, en.resolveGone(ctx, rule, read.Samples)...), nil
}

// deliver sends one acted alert to the rule's channels and the alert sink.
// The return value counts successful external channel deliveries.
func (en *Engine) deliver(ctx context.Context, rule Rule, alert Alert) int {
	delivered := 0
	if en.notifier != nil {
		delivered = en.notifier.Deliver(ctx, rule, alert)
	}
	if en.sink != nil && !alert.sourceIncidentPublished {
		en.sink(ctx, alert)
	}
	return delivered
}

// markUndelivered keeps a firing episode eligible for the next evaluation
// when every configured channel failed. Persist its zero timestamp as well so
// a new singleton leader retries after failover instead of treating an attempt
// as a successful notify-once delivery.
func (en *Engine) markUndelivered(pending *pendingNotify) bool {
	en.mu.Lock()
	defer en.mu.Unlock()
	st := en.states[pending.key]
	if st == nil || !st.firing || !st.since.Equal(pending.state.FiringSince) || !st.lastNotified.Equal(pending.state.LastNotified) {
		return false
	}
	st.lastNotified = time.Time{}
	pending.state.LastNotified = time.Time{}
	return true
}

// staleTrapReason explains a restart resolution whose series the trap source
// no longer returns: its newest matching trap is older than the rule's hold
// plus the source's read window, so the hold ran out while no evaluator ran.
const staleTrapReason = "no matching trap within the hold; it ran out while the evaluator was not running"

// resolveRestoredTraps closes the trap-rule episodes a previous evaluator
// notified as firing but that are not firing now (D-61). A fresh engine
// (start-up, or a newly elected singleton leader) rehydrates those episodes'
// notification state, but the ordinary state machine only resolves a series it
// saw fire: a trap series whose hold ran out while no evaluator was running —
// whether the trap source still returns it at 0 or, past its read window, not
// at all — would otherwise stay firing at the receiver forever. Run after the
// rule's first pass on this engine: every restored series of the rule that is
// not firing and not mid-debounce is resolved, delivered and cleaned up.
func (en *Engine) resolveRestoredTraps(ctx context.Context, rule Rule) []Alert {
	if rule.Type != Trap {
		return nil
	}
	type stale struct {
		key           string
		labels        map[string]string
		reason        string
		neverNotified bool
	}
	var due []stale
	prefix := rule.ID + "|"
	en.mu.Lock()
	for key, notification := range en.restoredNotify {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		st, live := en.states[key]
		if live && (st.firing || st.breachCount > 0) {
			continue // still held (or still debouncing): the state machine owns it
		}
		labels := labelsFromStateKey(key, prefix)
		if labels == nil {
			continue // malformed persisted key cannot name a resolved series
		}
		item := stale{key: key, labels: labels, reason: staleTrapReason,
			neverNotified: notification.LastNotified.IsZero() && !notification.FiringSince.IsZero()}
		if live {
			item.labels = st.labels
			if st.lastReason != "" {
				item.reason = st.lastReason // the clear trap, or the hold that ran out
			}
		}
		delete(en.restoredNotify, key)
		delete(en.restored, key) // a silence/ack of the closed episode ends with it
		due = append(due, item)
	}
	en.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].key < due[j].key })
	acted := make([]Alert, 0, len(due))
	for _, d := range due {
		a := en.alert(rule, Sample{Labels: d.labels}, StateResolved, d.reason)
		en.recordEvaluation(ctx, &EvaluationReceipt{
			ContractVersion:  EvaluationReceiptVersion,
			Fingerprint:      evaluationFingerprint(rule.ID, d.labels),
			RuleID:           rule.ID,
			RuleRevision:     ruleRevision(rule),
			State:            EvaluationResolved,
			ObservedAt:       a.At,
			Expectation:      EvaluationExpectation{Kind: Threshold, Comparison: GTE, Threshold: floatRef(1)},
			RequiredBreaches: requiredBreaches(rule),
			Reason:           d.reason,
			Labels:           receiptLabels(d.labels),
		})
		if d.neverNotified {
			if en.sink != nil {
				en.sink(ctx, a)
			}
		} else {
			en.deliver(ctx, rule, a)
		}
		if en.onResolve != nil {
			en.onResolve(d.key) // drop the persisted notification + op rows
		}
		acted = append(acted, a)
	}
	return acted
}

// askGoneEvery spaces the questions about one silent series, and is the shortest silence that
// raises one: a series that is measured is read again at the next pass.
const askGoneEvery = time.Minute

// asksForGone says whether the end of a rule's alerts can come from what was deleted.
func (en *Engine) asksForGone(rule Rule) bool {
	return en.gone != nil && rule.Type != Trap && !selectedSourceMetric(rule.Metric) && !rule.HasSeasonalSource && !en.needsDependencyRouting(rule)
}

// withoutGone leaves out what a test measured last that was deleted since then. Its values can be read for some minutes
// more, and results that were on their way arrive even later: they raised alarms about something that nobody measures.
func (en *Engine) withoutGone(ctx context.Context, rule Rule, samples []Sample) []Sample {
	out := make([]Sample, 0, len(samples))
	for _, s := range samples {
		if rule.Type == Threshold && !breaches(rule.Comparison, s.Value, rule.Threshold) || en.gone(ctx, rule.Metric, s.Labels, 0) == "" {
			out = append(out, s)
		}
	}
	return out
}

// resolveGone ends the episodes whose series is over for good, because its test was deleted or
// its agent removed. Such a series sends nothing more, so the state machine would hold it firing
// for ever. One that is only late keeps firing: nobody knows yet that it is well.
func (en *Engine) resolveGone(ctx context.Context, rule Rule, measured []Sample) []Alert {
	if !en.asksForGone(rule) {
		return nil
	}
	type silentSeries struct {
		key    string
		labels map[string]string
		silent time.Duration
	}
	now, prefix := en.clock(), rule.ID+"|"
	seen := make(map[string]bool, len(measured))
	for _, s := range measured {
		seen[stateKey(rule.ID, s.Labels)] = true
	}
	var ask []silentSeries
	en.mu.Lock()
	for key, st := range en.states {
		if st.ruleID == rule.ID && st.firing && !seen[key] && now.Sub(st.lastSeen) >= askGoneEvery && now.Sub(st.askedGone) >= askGoneEvery {
			st.askedGone = now
			ask = append(ask, silentSeries{key, st.labels, now.Sub(st.lastSeen)})
		}
	}
	for key := range en.restoredNotify {
		// An episode of an earlier evaluator, whose series this one has never read.
		if labels := labelsFromStateKey(key, prefix); strings.HasPrefix(key, prefix) && !seen[key] && labels != nil && now.Sub(en.started) >= askGoneEvery {
			ask = append(ask, silentSeries{key, labels, now.Sub(en.started)})
		}
	}
	en.mu.Unlock()
	sort.Slice(ask, func(i, j int) bool { return ask[i].key < ask[j].key })
	var acted []Alert
	for _, series := range ask {
		why := en.gone(ctx, rule.Metric, series.labels, series.silent)
		if why == "" {
			continue
		}
		en.mu.Lock()
		told := !en.restoredNotify[series.key].LastNotified.IsZero()
		if st := en.states[series.key]; st != nil {
			told = !st.lastNotified.IsZero()
		}
		delete(en.states, series.key)
		delete(en.restoredNotify, series.key)
		delete(en.restored, series.key) // a silence or an acknowledgment ends with its episode
		en.mu.Unlock()
		over := en.alert(rule, Sample{Labels: series.labels}, StateResolved, why)
		en.recordEvaluation(ctx, &EvaluationReceipt{
			ContractVersion:  EvaluationReceiptVersion,
			Fingerprint:      evaluationFingerprint(rule.ID, series.labels),
			RuleID:           rule.ID,
			RuleRevision:     ruleRevision(rule),
			State:            EvaluationResolved,
			ObservedAt:       over.At,
			Expectation:      EvaluationExpectation{Kind: rule.Type, Comparison: rule.Comparison, Threshold: floatRef(rule.Threshold)},
			RequiredBreaches: requiredBreaches(rule),
			Reason:           why,
			Labels:           receiptLabels(series.labels),
		})
		if over.wasTold = told; testOf(rule, over) != "" {
			en.tellPlaces(ctx, rule, []placeAlert{{alert: over}})
		} else {
			en.deliver(ctx, rule, over)
		}
		if en.onResolve != nil {
			en.onResolve(series.key)
		}
		acted = append(acted, over)
	}
	return acted
}

// labelsFromStateKey decodes versioned byte-length keys. Legacy trap keys use
// rule|k=v;k=v;; those specific labels never contain the old separators.
// Malformed versioned keys return nil rather than inventing a series.
func labelsFromStateKey(key, prefix string) map[string]string {
	rest := strings.TrimPrefix(key, prefix)
	if strings.HasPrefix(rest, "v2:") {
		if !strings.HasSuffix(rest, "!") {
			return nil
		}
		bytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(rest, "v2:"), "!"))
		if err != nil {
			return nil
		}
		encoded := string(bytes)
		out := map[string]string{}
		for len(encoded) > 0 {
			keyLength, afterLength, ok := readStateKeyLength(encoded)
			if !ok || len(afterLength) < keyLength {
				return nil
			}
			labelKey := afterLength[:keyLength]
			encoded = afterLength[keyLength:]
			valueLength, afterLength, ok := readStateKeyLength(encoded)
			if !ok || len(afterLength) < valueLength {
				return nil
			}
			if _, duplicate := out[labelKey]; duplicate {
				return nil
			}
			out[labelKey] = afterLength[:valueLength]
			encoded = afterLength[valueLength:]
		}
		return out
	}
	out := map[string]string{}
	for _, pair := range strings.Split(rest, ";") {
		if k, v, ok := strings.Cut(pair, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

func readStateKeyLength(encoded string) (int, string, bool) {
	digits, rest, ok := strings.Cut(encoded, ":")
	if !ok || digits == "" {
		return 0, "", false
	}
	n, err := strconv.Atoi(digits)
	return n, rest, err == nil && n >= 0
}

// samples reads a rule's current samples from the source its type names.
func (en *Engine) samples(ctx context.Context, rule Rule) (RuleMetricRead, error) {
	if rule.HasSeasonalSource {
		source, ok := en.source.(SeasonalMetricSource)
		if !ok {
			return RuleMetricRead{}, ErrSeasonalSource
		}
		at := en.clock()
		read, err := source.CurrentSeasonalRule(ctx, rule, at)
		if err != nil {
			return RuleMetricRead{}, err
		}
		verified, err := checkedSeasonalRead(ctx, rule, at, read)
		if err != nil && read.SeasonalPublication != nil {
			read.SeasonalPublication.close()
		}
		return verified, err
	}
	if rule.Metric == SeasonalFlowMetric {
		return RuleMetricRead{}, ErrSeasonalSource
	}
	if rule.HasTagFilter || selectedSourceMetric(rule.Metric) {
		if rule.Type == Trap {
			return RuleMetricRead{}, fmt.Errorf("alert: test tag selection requires a metric source")
		}
		source, ok := en.source.(RuleMetricSource)
		if !ok {
			return RuleMetricRead{}, fmt.Errorf("alert: current tag selection source is unavailable")
		}
		read, err := source.CurrentRule(ctx, rule)
		if err != nil {
			return RuleMetricRead{}, err
		}
		if err := ctx.Err(); err != nil {
			return RuleMetricRead{}, err
		}
		if read.SourceIncidents && (rule.Metric != QueryMetric || read.Skip) {
			return RuleMetricRead{}, ErrQueryGroups
		}
		if selectedSourceMetric(rule.Metric) {
			if rule.HasTagFilter || read.TagSelection != nil {
				return RuleMetricRead{}, ErrQueryGroups
			}
			if read.Skip {
				if len(read.Samples) != 0 || read.QuerySelection != nil {
					return RuleMetricRead{}, ErrQueryGroups
				}
				return read, nil
			}
			if rule.Metric == PathHealthMetric && len(read.Samples) != 1 {
				return RuleMetricRead{}, ErrPathHealthSource
			}
			if err := read.QuerySelection.Validate(rule); err != nil {
				return RuleMetricRead{}, err
			}
			selection := *read.QuerySelection
			read.QuerySelection = &selection
			return read, nil
		}
		if err := read.TagSelection.Validate(); err != nil {
			return RuleMetricRead{}, err
		}
		read.TagSelection = read.TagSelection.Clone()
		return read, nil
	}
	if rule.Type == Trap {
		if en.traps == nil || rule.Trap == nil {
			return RuleMetricRead{}, fmt.Errorf("alert: trap rule %q cannot evaluate: no trap source is wired", rule.Name)
		}
		samples, err := en.traps.ActiveTraps(ctx, rule, en.clock())
		if err != nil {
			return RuleMetricRead{}, fmt.Errorf("alert: read traps for %q: %w", rule.Name, err)
		}
		return RuleMetricRead{Samples: samples}, nil
	}
	if en.source == nil {
		return RuleMetricRead{}, fmt.Errorf("alert: rule %q cannot evaluate: no metric source is wired", rule.Name)
	}
	samples, err := en.source.Current(ctx, rule.Metric, rule.Match)
	if err != nil {
		return RuleMetricRead{}, fmt.Errorf("alert: query %q: %w", rule.Metric, err)
	}
	return RuleMetricRead{Samples: checksOnly(rule, samples)}, nil
}

// MeasurementClock says when the current values of a metric were measured, for a source whose samples
// do not carry it.
type MeasurementClock func(ctx context.Context, metric string, match map[string]string) (func(labels map[string]string) time.Time, error)

// WithMeasurementClock lets a rule that waits for several bad measurements tell them apart from one
// that is read several times.
func WithMeasurementClock(clock MeasurementClock) EngineOption {
	return func(en *Engine) { en.clockOf = clock }
}

// askWhenMeasured fills in when samples were measured, if a rule has to know it now. Without an answer
// every look counts, as it did before: a late alert is worse than an early one.
func (en *Engine) askWhenMeasured(ctx context.Context, rule Rule, samples []Sample) {
	if en.clockOf == nil || rule.ForN < 2 || rule.Type == Trap || selectedSourceMetric(rule.Metric) || rule.HasSeasonalSource ||
		rule.Type == Threshold && !slices.ContainsFunc(samples, func(s Sample) bool { return breaches(rule.Comparison, s.Value, rule.Threshold) }) {
		return
	}
	at, err := en.clockOf(ctx, rule.Metric, rule.Match)
	if err != nil {
		en.log.Warn("alert: the times of the measurements are not known, so every look counts", "rule", rule.ID, "error", err)
		return
	}
	for i := range samples {
		samples[i].MeasuredAt = at(samples[i].Labels)
	}
}

// checksOnly leaves out what a laptop says about its own surroundings, unless the rule asks for that by
// canary_type. The verdict on its Wi-Fi, its router and its provider has the address of a site that the
// laptop checks. So "the router is slow" stood as a critical alert that the site fails.
func checksOnly(rule Rule, samples []Sample) []Sample {
	if rule.Metric != ProbeSuccessMetric || rule.Match["canary_type"] != "" {
		return samples
	}
	return slices.DeleteFunc(samples, func(s Sample) bool {
		kind := s.Labels["canary_type"]
		return strings.HasPrefix(kind, "endpoint.") && kind != "endpoint.session"
	})
}

// pendingNotify carries one series' notification state out of the locked
// evaluation so Evaluate can persist it after delivery, never under the engine
// lock (RTO-20).
type pendingNotify struct {
	key   string
	state NotifyState
	// reminder: people heard of this episode before.
	reminder bool
}

// evalSample evaluates one sample under the engine lock: the same state is read
// by the active-alert surface (Active/Silence/Acknowledge), so every mutation
// happens locked. Notification delivery stays outside the lock.
func (en *Engine) evalSample(rule Rule, s Sample, selection *TagSelectionReceipt) (Alert, bool, *EvaluationReceipt, *pendingNotify) {
	en.mu.Lock()
	defer en.mu.Unlock()
	return en.evalSampleLocked(stateKey(rule.ID, s.Labels), rule, s, selection)
}

// resumeEpisodeLocked continues an episode that a previous evaluator notified as
// firing. The state machine resolves only what it saw fire, so without this an
// alert that recovered while the control plane restarted would stay open at its
// receiver, and its incident with it. Trap rules have their own way to do this
// (resolveRestoredTraps), because their series can be gone altogether.
func (en *Engine) resumeEpisodeLocked(key string, rule Rule, st *seriesState) {
	notified, ok := en.restoredNotify[key]
	if !ok || rule.Type == Trap || st.firing || notified.FiringSince.IsZero() {
		return
	}
	delete(en.restoredNotify, key)
	st.firing, st.since, st.lastNotified = true, notified.FiringSince, notified.LastNotified
	if op, ok := en.restored[key]; ok {
		delete(en.restored, key)
		if op.SilencedUntil.After(en.clock()) {
			st.silencedUntil = op.SilencedUntil
		}
		st.ackedBy, st.ackedAt = op.AckedBy, op.AckedAt
	}
}

func (en *Engine) evalSampleLocked(key string, rule Rule, s Sample, selection *TagSelectionReceipt) (Alert, bool, *EvaluationReceipt, *pendingNotify) {
	st := en.stateForKeyLocked(rule, key)
	en.resumeEpisodeLocked(key, rule, st)
	decision := en.breached(rule, st, s)

	// Capture the rendered state the surface serves (engine truth).
	st.ruleID, st.ruleName = rule.ID, rule.Name
	st.severity, st.metric = rule.Severity, rule.Metric
	st.labels = s.Labels
	st.lastValue, st.lastReason = s.Value, decision.reason
	st.lastSeen = en.clock()

	acted, notify, state := en.transition(key, rule, st, s, decision)
	reminder := st.reminder
	// RTO-20: a firing notification (not a resolve) hands the caller the durable
	// notification state to persist after delivery. The snapshot is taken under
	// the lock; the write happens outside it in Evaluate.
	var pending *pendingNotify
	if notify && acted.State == StateFiring {
		pending = &pendingNotify{key: key, state: NotifyState{FiringSince: st.since, LastNotified: st.lastNotified}, reminder: reminder}
	}
	selectionKey := tagSelectionKey(rule, selection)
	record := state != st.lastEvaluationState || state == EvaluationWarming || selectionKey != st.lastTagSelectionKey ||
		(rule.Metric == SeasonalFlowMetric && acted.State != "")
	st.lastTagSelectionKey = selectionKey
	st.lastEvaluationState = state
	if !record {
		return acted, notify, nil, pending
	}
	value := &s.Value
	if rule.Metric == SeasonalFlowMetric {
		value = nil // exact flow values remain a source-scoped projection
	}
	return acted, notify, &EvaluationReceipt{
		TagSelection:     selection.Clone(),
		ContractVersion:  EvaluationReceiptVersion,
		Fingerprint:      evaluationSeriesFingerprint(rule.ID, s.Labels, st.seasonalSubject),
		RuleID:           rule.ID,
		RuleRevision:     ruleRevision(rule),
		State:            state,
		ObservedAt:       st.lastSeen,
		ObservedValue:    value,
		Expectation:      decision.expectation,
		BreachCount:      st.breachCount,
		RequiredBreaches: requiredBreaches(rule),
		WarmupSamples:    decision.warmupSamples,
		WarmupRequired:   decision.warmupNeeded,
		Reason:           decision.reason,
		Labels:           receiptLabels(s.Labels),
	}, pending
}

// stateForLocked returns (creating if needed) the per-series state. en.mu held.
func (en *Engine) stateForLocked(rule Rule, labels map[string]string) *seriesState {
	return en.stateForKeyLocked(rule, stateKey(rule.ID, labels))
}

func (en *Engine) stateForKeyLocked(rule Rule, key string) *seriesState {
	st, ok := en.states[key]
	if !ok {
		st = &seriesState{}
		if rule.Type == Baseline && !rule.HasSeasonalSource {
			st.base = newBaseline(rule.Window)
		}
		en.states[key] = st
	}
	return st
}

// breached decides whether the value breaches the rule, returning a reason.
func (en *Engine) breached(rule Rule, st *seriesState, s Sample) evaluationDecision {
	value := s.Value
	switch rule.Type {
	case Trap:
		// The trap source reports 1 while a matching trap holds and 0 once it is
		// cleared or expired; the receipt reads as the ">= 1" condition
		// NormalizeTrapRule gives the rule (no schema change to the ledger).
		reason := s.Reason
		if reason == "" {
			reason = fmt.Sprintf("active matching traps = %g", value)
		}
		return evaluationDecision{
			breached: value >= 1,
			reason:   reason,
			expectation: EvaluationExpectation{
				Kind: Threshold, Comparison: GTE, Threshold: floatRef(1),
			},
		}
	case Baseline:
		if rule.HasSeasonalSource {
			return seasonalRuleDecision(s.Seasonal, s.SeasonalDirection)
		}
		if st.base == nil {
			st.base = newBaseline(rule.Window)
		}
		evaluation := st.base.evaluateDirection(value, rule.Sensitivity, rule.Comparison)
		expectation := EvaluationExpectation{
			Kind:   Baseline,
			Mean:   floatRef(evaluation.mean),
			StdDev: floatRef(evaluation.std),
			Lower:  floatRef(evaluation.mean - rule.Sensitivity*evaluation.std),
			Upper:  floatRef(evaluation.mean + rule.Sensitivity*evaluation.std),
		}
		if evaluation.warming {
			return evaluationDecision{
				warming: true, reason: "baseline warming",
				expectation: expectation, warmupSamples: evaluation.samples,
				warmupNeeded: evaluation.required,
			}
		}
		return evaluationDecision{
			breached:    evaluation.anomalous,
			reason:      baselineReason(rule, value, evaluation.mean, evaluation.anomalous),
			expectation: expectation, warmupSamples: evaluation.samples,
			warmupNeeded: evaluation.required,
		}
	default: // Threshold
		b := breaches(rule.Comparison, value, rule.Threshold)
		return evaluationDecision{
			breached: b,
			reason:   thresholdReason(rule, value, b),
			expectation: EvaluationExpectation{
				Kind: Threshold, Comparison: rule.Comparison, Threshold: floatRef(rule.Threshold),
			},
		}
	}
}

// transition advances the series state machine and returns an alert to notify (if
// any), applying ForN debounce, renotify dedupe, and resolved transitions.
func (en *Engine) transition(key string, rule Rule, st *seriesState, s Sample, decision evaluationDecision) (Alert, bool, EvaluationState) {
	forN := rule.ForN
	if forN < 1 {
		forN = 1
	}

	if decision.warming {
		st.breachCount = 0
		return Alert{}, false, EvaluationWarming
	}

	if decision.breached {
		// A measurement that is read twice is still one. A test that runs once a minute is looked at every
		// half minute, and one slow answer became a critical incident that way (DPR-1363).
		if st.breachCount == 0 || s.MeasuredAt.IsZero() || s.MeasuredAt.After(st.measuredAt) {
			st.breachCount++
		}
		st.measuredAt = s.MeasuredAt
		if st.breachCount < forN && !st.firing { // one that fires went through this before a restart
			return Alert{}, false, EvaluationPending // still pending (debounce)
		}
		firstFiring := !st.firing
		st.firing = true
		now := en.clock()
		if firstFiring {
			st.since = now // a new firing episode
			// ARCH-005: re-apply a persisted silence/ack the first time this
			// series fires after a restart (expired silences are skipped).
			if op, ok := en.restored[key]; ok {
				delete(en.restored, key)
				if op.SilencedUntil.After(now) {
					st.silencedUntil = op.SilencedUntil
				}
				if op.AckedBy != "" {
					st.ackedBy, st.ackedAt = op.AckedBy, op.AckedAt
				}
			}
			// RTO-20: rehydrate persisted notification bookkeeping the first time
			// this series fires after a singleton-leader failover. A non-zero
			// last-notified means the previous leader already notified this
			// still-firing episode, so the fresh engine must NOT treat this as a
			// first firing to notify (the notify decision below keys off
			// last-notified, never firstFiring), and a renotify cadence is measured
			// from the persisted timestamp rather than reset to now.
			if ns, ok := en.restoredNotify[key]; ok {
				delete(en.restoredNotify, key)
				if !ns.FiringSince.IsZero() {
					st.since = ns.FiringSince
				}
				st.lastNotified = ns.LastNotified
			}
		}
		if occ, ok := en.activeMaintenanceLocked(rule, s, now); ok {
			if occ.EndsAt.After(st.silencedUntil) {
				st.silencedUntil = occ.EndsAt
			}
			if firstFiring {
				return Alert{}, false, EvaluationFiring
			}
			return Alert{}, false, EvaluationSteady
		}
		// A silence (S-FE1) suppresses firing notifications until its deadline;
		// the series keeps evaluating and stays visible as firing.
		if st.silencedUntil.After(now) {
			if firstFiring {
				return Alert{}, false, EvaluationFiring
			}
			return Alert{}, false, EvaluationSteady
		}
		// RTO-20: the first notification of an episode is driven by a zero
		// last-notified (reset on resolve), NOT by firstFiring. A fresh engine
		// that rehydrated a non-zero last-notified across a leader failover is
		// therefore within a firing episode that already notified, so a
		// renotify=0 ("notify once") alert is not re-sent and a renotify>0 cadence
		// resumes from the persisted timestamp.
		// Whoever acknowledged it is on it, and needs no reminder.
		renotify := rule.RenotifySeconds > 0 && st.ackedBy == "" &&
			now.Sub(st.lastNotified) >= time.Duration(rule.RenotifySeconds)*time.Second
		if st.lastNotified.IsZero() || renotify {
			st.reminder, st.lastNotified = renotify && !st.lastNotified.IsZero(), now
			state := EvaluationSteady
			if firstFiring {
				state = EvaluationFiring
			}
			return en.alert(rule, s, StateFiring, decision.reason), true, state
		}
		return Alert{}, false, EvaluationSteady // already firing, within the renotify window (dedupe)
	}

	// Not breached.
	st.breachCount = 0
	if !st.firing {
		delete(en.restored, key) // of an episode that ended while nobody looked
	}
	if st.firing {
		st.firing = false
		// The episode is over: operator state does not leak into the next one.
		st.silencedUntil = time.Time{}
		st.ackedBy, st.ackedAt = "", time.Time{}
		// RTO-20: notification bookkeeping is per-episode. Clear the in-memory
		// last-notified so the NEXT episode's first firing notifies (the decision
		// above keys off a zero last-notified), and so a stale persisted timestamp
		// can never suppress a genuinely new episode. The resolve hook deletes the
		// durable row for the same reason.
		told := !st.lastNotified.IsZero()
		st.lastNotified, st.passedOn = time.Time{}, false
		if en.onResolve != nil && !rule.HasSeasonalSource && (en.dependencyRouter == nil || !rule.HasDependencyPolicy) && !en.dependencyRules[rule.ID] {
			// Delete the persisted op + notification state so a future episode
			// starts clean.
			go en.onResolve(key)
		}
		over := en.alert(rule, s, StateResolved, recoveredReason(rule, s.Value, decision.reason))
		over.wasTold = told
		return over, true, EvaluationResolved
	}
	return Alert{}, false, EvaluationNormal
}

func (en *Engine) recordNoData(ctx context.Context, rule Rule, selection *TagSelectionReceipt) {
	en.mu.Lock()
	selectionKey := tagSelectionKey(rule, selection)
	if previous, exists := en.noDataRules[rule.ID]; exists && previous == selectionKey {
		en.mu.Unlock()
		return
	}
	en.noDataRules[rule.ID] = selectionKey
	observedAt := en.clock()
	en.mu.Unlock()
	en.recordEvaluation(ctx, &EvaluationReceipt{
		TagSelection:     selection.Clone(),
		ContractVersion:  EvaluationReceiptVersion,
		Fingerprint:      noDataEvaluationFingerprint(rule.ID),
		RuleID:           rule.ID,
		RuleRevision:     ruleRevision(rule),
		State:            EvaluationNoData,
		ObservedAt:       observedAt,
		Expectation:      expectationForNoData(rule),
		RequiredBreaches: requiredBreaches(rule),
		Reason:           "no matching series returned by the tenant-scoped metric source",
	})
}

func expectationForNoData(rule Rule) EvaluationExpectation {
	if rule.Type == Baseline {
		return EvaluationExpectation{Kind: Baseline}
	}
	return EvaluationExpectation{
		Kind: Threshold, Comparison: rule.Comparison, Threshold: floatRef(rule.Threshold),
	}
}

func (en *Engine) recordEvaluation(ctx context.Context, receipt *EvaluationReceipt) {
	if receipt == nil || en.evaluationSink == nil {
		return
	}
	if err := en.evaluationSink(ctx, *receipt); err != nil {
		en.log.Warn("alert evaluation receipt persistence failed",
			"rule_id", receipt.RuleID, "state", receipt.State, "error", err)
	}
}

func (en *Engine) alert(rule Rule, s Sample, state State, reason string) Alert {
	return Alert{
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		TenantID:   rule.TenantID,
		State:      state,
		Severity:   rule.Severity,
		Metric:     rule.Metric,
		Labels:     s.Labels,
		Value:      s.Value,
		Threshold:  rule.Threshold,
		Comparison: rule.Comparison,
		Reason:     reason,
		At:         en.clock(),
	}
}

// RuleProvider supplies the rules to evaluate on each tick.
type RuleProvider interface {
	Rules(ctx context.Context) ([]Rule, error)
}

// Evaluator periodically evaluates a provider's rules with an Engine.
type Evaluator struct {
	engine   *Engine
	rules    RuleProvider
	interval time.Duration
	log      *slog.Logger
}

// NewEvaluator builds a ticking evaluator.
func NewEvaluator(engine *Engine, rules RuleProvider, interval time.Duration, log *slog.Logger) *Evaluator {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	return &Evaluator{engine: engine, rules: rules, interval: interval, log: log}
}

// Engine exposes the evaluator's engine — the active-alert state surface
// (S-FE1) reads firing state and applies silence/acknowledge through it.
func (ev *Evaluator) Engine() *Engine {
	return ev.engine
}

// Tick runs one evaluation pass over all rules.
func (ev *Evaluator) Tick(ctx context.Context) error {
	rules, err := ev.rules.Rules(ctx)
	if err != nil {
		return fmt.Errorf("alert: load rules: %w", err)
	}
	ev.EvaluateWorkingSet(ctx, rules)
	return nil
}

// EvaluateWorkingSet retains seasonal sources from the ordinary working set
// and then evaluates it. The short-window lane contains no seasonal rules.
func (ev *Evaluator) EvaluateWorkingSet(ctx context.Context, rules []Rule) {
	ev.engine.retainSeasonalRules(rules)
	ev.EvaluateRules(ctx, rules)
}

// EvaluateRules evaluates an independently scoped subset. A subset cannot
// change retention for rules it was not asked to evaluate.
func (ev *Evaluator) EvaluateRules(ctx context.Context, rules []Rule) {
	for _, rule := range rules {
		ev.EvaluateRule(ctx, rule)
	}
}

// EvaluateRule runs an independent due rule. The caller serializes each
// rule's evaluations to preserve its notification and receipt write order.
func (ev *Evaluator) EvaluateRule(ctx context.Context, rule Rule) {
	if _, err := ev.engine.Evaluate(ctx, rule); err != nil {
		ev.log.Warn("alert rule evaluation failed", "rule", rule.Name, "error", err)
	}
}
