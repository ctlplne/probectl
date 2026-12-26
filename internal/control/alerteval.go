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
	"maps"
	"net"
	"net/smtp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// tsdbQuerier is the read side of the in-memory TSDB the evaluator needs.
type tsdbQuerier interface {
	Query(metric string, match map[string]string) []tsdb.Series
}

// metricSource adapts the TSDB to alert.MetricSource for one tenant: every query
// is constrained to the tenant's series (tenant_id label), so the evaluator can
// never read another tenant's metrics (F50). It returns the latest value per
// distinct label set.
type metricSource struct {
	q      tsdbQuerier
	tenant string
}

func (m metricSource) Current(_ context.Context, metric string, match map[string]string) ([]alert.Sample, error) {
	scoped := make(map[string]string, len(match)+1)
	for k, v := range match {
		if k == promapi.TenantLabel { // never let a match key override the pin
			continue
		}
		scoped[k] = v
	}
	scoped["tenant_id"] = m.tenant // applied LAST: the tenant pin cannot be overwritten
	rows := m.q.Query(metric, scoped)

	latest := make(map[string]alert.Sample, len(rows))
	order := make([]string, 0, len(rows))
	for _, s := range rows {
		fp := labelFingerprint(s.Labels)
		if _, seen := latest[fp]; !seen {
			order = append(order, fp)
		}
		latest[fp] = alert.Sample{Labels: s.Labels, Value: s.Value, MeasuredAt: time.UnixMilli(s.TimeMillis)}
	}
	out := make([]alert.Sample, 0, len(order))
	for _, fp := range order {
		out = append(out, latest[fp])
	}
	return out, nil
}

// promInstantQuerier is the read side of a remote-write TSDB (Prometheus /
// VictoriaMetrics) the evaluator needs when there is no in-process store.
type promInstantQuerier interface {
	InstantVector(ctx context.Context, promql string) ([]tsdb.LabeledSample, error)
}

// promMetricSource adapts a Prometheus/VictoriaMetrics instant query to
// alert.MetricSource for one tenant (ARCH-002/CORRECT-006). It pins every query
// to the tenant's tenant_id label so the evaluator can never read another
// tenant's series, exactly like the in-memory metricSource.
type promMetricSource struct {
	q      promInstantQuerier
	tenant string
}

func (m promMetricSource) Current(ctx context.Context, metric string, match map[string]string) ([]alert.Sample, error) {
	sel, err := m.selector(metric, match)
	if err != nil {
		return nil, err
	}
	rows, err := m.q.InstantVector(ctx, sel)
	if err != nil {
		return nil, err
	}
	out := make([]alert.Sample, 0, len(rows))
	for _, r := range rows {
		out = append(out, alert.Sample{Labels: r.Labels, Value: r.Value})
	}
	return out, nil
}

// selector builds the query through the validating selector, never by string concatenation: a
// non-identifier metric name or match key would otherwise let a rule inject a second selector and
// escape the tenant_id pin (G7-1). ForceTenant drops any caller tenant_id matcher and pins exactly one.
func (m promMetricSource) selector(metric string, match map[string]string) (string, error) {
	if !promapi.ValidMetricName(metric) {
		return "", fmt.Errorf("alert: metric is not a bare metric name")
	}
	sel := promapi.Selector{Metric: metric}
	for k, v := range match {
		if k == promapi.TenantLabel {
			continue
		}
		if !promapi.ValidLabelName(k) {
			return "", fmt.Errorf("alert: match key %q is not a valid label name", k)
		}
		sel.Matchers = append(sel.Matchers, promapi.Matcher{Name: k, Op: "=", Value: v})
	}
	return promapi.ForceTenant(sel, m.tenant).String(), nil
}

// MeasuredAt asks when the values of Current were measured: an instant vector carries the time of the
// question instead. It is a question of its own, so that every one holds a single pinned selector.
func (m promMetricSource) MeasuredAt(ctx context.Context, metric string, match map[string]string) (func(map[string]string) time.Time, error) {
	sel, err := m.selector(metric, match)
	if err != nil {
		return nil, err
	}
	rows, err := m.q.InstantVector(ctx, "timestamp("+sel+")")
	if err != nil {
		return nil, err
	}
	at := make(map[string]time.Time, len(rows))
	for _, r := range rows {
		at[labelFingerprint(unnamed(r.Labels))] = time.UnixMilli(int64(r.Value * 1000))
	}
	return func(labels map[string]string) time.Time { return at[labelFingerprint(unnamed(labels))] }, nil
}

// unnamed leaves out the name of the metric, which timestamp() drops.
func unnamed(labels map[string]string) map[string]string {
	out := maps.Clone(labels)
	delete(out, "__name__")
	return out
}

func labelFingerprint(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
		b.WriteByte(';')
	}
	return b.String()
}

// trapResolveLookback is how far past a trap rule's hold the evaluator keeps
// reading a device's newest matching trap, so a series that fired keeps
// reporting 0 (and resolves) after its hold runs out instead of vanishing.
const trapResolveLookback = 24 * time.Hour

// trapSource adapts the stored-trap read model to alert.TrapSource for one
// tenant (D-61): every read runs in that tenant's scoped transaction under
// forced row security, so a rule can only ever see its own tenant's traps.
type trapSource struct {
	traps  device.TrapMatchReader
	tenant string
}

func (s trapSource) ActiveTraps(ctx context.Context, rule alert.Rule, now time.Time) ([]alert.Sample, error) {
	if rule.Trap == nil {
		return nil, fmt.Errorf("alert: rule %q has no trap match", rule.Name)
	}
	m := *rule.Trap
	hold := m.Hold()
	rows, err := s.traps.LatestTrapMatches(ctx, s.tenant, device.TrapMatchQuery{
		TrapOID: m.TrapOID, ClearTrapOID: m.ClearTrapOID, Device: m.Device,
		VarBindOID: m.VarBindOID, VarBindValue: m.VarBindValue,
		Since: now.Add(-(hold + trapResolveLookback)), Limit: device.MaxTrapMatchDevices,
	})
	if err != nil {
		return nil, err
	}
	out := make([]alert.Sample, 0, len(rows))
	for _, row := range rows {
		out = append(out, trapSample(m, row, hold, now))
	}
	return out, nil
}

// trapSample turns one device's newest matching trap into the rule's sample:
// 1 while a fire trap is inside the hold, 0 once a clear trap is newest or the
// hold has run out. The labels name the series (device + watched trap) and
// never carry a time, so one device is one alert across repeated traps.
func trapSample(m alert.TrapMatch, row device.TrapMatch, hold time.Duration, now time.Time) alert.Sample {
	name := device.TrapName(m.TrapOID)
	if name == "" {
		name = m.TrapOID
	}
	labels := map[string]string{"device": row.DeviceAddress, "trap_oid": m.TrapOID, "trap_name": name}
	at := row.ReceivedAt.UTC().Format(time.RFC3339)
	switch {
	case row.TrapOID != m.TrapOID:
		clearName := device.TrapName(row.TrapOID)
		if clearName == "" {
			clearName = row.TrapOID
		}
		return alert.Sample{Labels: labels, Value: 0,
			Reason: fmt.Sprintf("clear trap %s from %s at %s", clearName, row.DeviceAddress, at)}
	case now.Sub(row.ReceivedAt) >= hold:
		return alert.Sample{Labels: labels, Value: 0,
			Reason: fmt.Sprintf("no %s trap from %s since %s; the %s hold ran out", name, row.DeviceAddress, at, hold)}
	default:
		return alert.Sample{Labels: labels, Value: 1,
			Reason: fmt.Sprintf("%s trap from %s at %s (holds %s without a newer trap or a clear)", name, row.DeviceAddress, at, hold)}
	}
}

// tenantRuleProvider loads a tenant's enabled rules through the RLS choke point.
type tenantRuleProvider struct {
	pool   *pgxpool.Pool
	tenant tenancy.ID
}

func (p tenantRuleProvider) Rules(ctx context.Context) ([]alert.Rule, error) {
	var rules []alert.Rule
	err := tenancy.InTenant(tenancy.WithTenant(ctx, p.tenant), p.pool,
		func(c context.Context, sc tenancy.Scope) error {
			rs, e := store.AlertRules{}.ListEnabled(c, sc)
			rules = rs
			return e
		})
	return rules, err
}

func alertWriterQueryable(writer any) bool {
	switch writer.(type) {
	case tsdbQuerier, promInstantQuerier:
		return true
	default:
		return false
	}
}

// BuildAlertChannelDeps constructs the shared alert-channel dependencies from
// config: the mail sender when SMTP is configured (PROBECTL_ALERT_SMTP_*), nil
// otherwise so the notifier keeps reporting "no mail sender is configured".
// resolveSecret maps the configured password through the secrets backend; an
// explicitly configured credential that cannot resolve is a boot error, never
// a silently credential-less sender (missing credential → fail closed).
//
// DPR-290: PROBECTL_ALERT_WEBHOOK_CA_FILE anchors webhook certificate
// validation on the operator's bundle (still SSRF-guarded), and
// PROBECTL_ALERT_SMTP_CA_FILE does the same for the relay. Without them an
// internal receiver or a TLS-inspecting egress proxy could only be trusted by
// replacing the whole process's system roots.
func BuildAlertChannelDeps(cfg *config.Config, resolveSecret func(context.Context, string) (string, error), log *slog.Logger) (alert.ChannelDeps, error) {
	deps := alert.ChannelDeps{}
	if cfg == nil {
		return deps, nil
	}
	if cfg.AlertWebhookCAFile != "" {
		client, err := crypto.GuardedHTTPClientWithCAFile(10*time.Second, cfg.AlertWebhookCAFile)
		if err != nil {
			return deps, fmt.Errorf("alert webhook: PROBECTL_ALERT_WEBHOOK_CA_FILE: %w", err)
		}
		deps.HTTPClient = crypto.RememberReceivers(client)
		log.Info("alert webhook channel trusts the configured CA bundle")
	}
	if cfg.AlertSMTPAddr == "" {
		return deps, nil
	}
	var auth smtp.Auth
	if cfg.AlertSMTPUsername != "" {
		password := cfg.AlertSMTPPassword
		if resolveSecret != nil {
			resolved, err := resolveSecret(context.Background(), password)
			if err != nil {
				return deps, fmt.Errorf("alert smtp: resolve PROBECTL_ALERT_SMTP_PASSWORD: %w", err)
			}
			password = resolved
		}
		host, _, err := net.SplitHostPort(cfg.AlertSMTPAddr)
		if err != nil {
			return deps, fmt.Errorf("alert smtp: invalid PROBECTL_ALERT_SMTP_ADDR %q: %w", cfg.AlertSMTPAddr, err)
		}
		auth = smtp.PlainAuth("", cfg.AlertSMTPUsername, password, host)
	}
	tlsBase, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.AlertSMTPCAFile)
	if err != nil {
		return deps, fmt.Errorf("alert smtp: PROBECTL_ALERT_SMTP_CA_FILE: %w", err)
	}
	deps.Mail = alert.NewSMTPSender(cfg.AlertSMTPAddr, cfg.AlertSMTPFrom, auth,
		alert.SMTPTLSMode(cfg.AlertSMTPTLSMode), tlsBase)
	log.Info("alert email channel enabled",
		"tls_mode", cfg.AlertSMTPTLSMode, "authenticated", auth != nil, "custom_ca", cfg.AlertSMTPCAFile != "")
	return deps, nil
}

// BuildAlertEvaluator wires the alerting evaluator over the shared TSDB and the
// rule store for one tenant. It returns (nil, false) when the TSDB cannot be
// queried in-process or through an instant-query upstream; the caller skips the
// loop rather than accepting inert alert rules.
//
// A non-nil sink forwards every fired/resolved alert (e.g. into the incident
// correlator, S17).
func BuildAlertEvaluator(pool *pgxpool.Pool, writer any, deps alert.ChannelDeps,
	interval time.Duration, tenant tenancy.ID, sink func(context.Context, alert.Alert),
	log *slog.Logger, metadata ...AlertTagDependencies) (*alert.Evaluator, bool) {
	if pool == nil || !alertWriterQueryable(writer) {
		return nil, false
	}
	// ARCH-002/CORRECT-006: pick a metric source for the deployment profile.
	// In-process TSDB (lightweight mode) → query it directly. Remote-write mode
	// (the production Kafka+CH+Prom profile) → query the upstream over its
	// instant API, so rules ACTUALLY evaluate instead of silently never firing.
	var source alert.MetricSource
	var clock alert.MeasurementClock
	switch w := writer.(type) {
	case tsdbQuerier:
		source = metricSource{q: w, tenant: tenant.String()}
	case promInstantQuerier:
		upstream := promMetricSource{q: w, tenant: tenant.String()}
		source, clock = upstream, upstream.MeasuredAt
		log.Info("alerting: evaluating against the remote-write upstream (instant queries)", "tenant", tenant.String())
	default:
		return nil, false
	}
	var tagDeps AlertTagDependencies
	if len(metadata) > 0 {
		tagDeps = metadata[0]
	}
	source = alertTagMetricSource{MetricSource: source, pool: pool, tenant: tenant.String(), deps: tagDeps}
	// D-61: trap rules read the tenant's stored traps through the same
	// tenant-bound pool; the source is bound to this evaluator's tenant.
	opts := []alert.EngineOption{
		alert.WithTrapSource(trapSource{traps: store.NewDeviceTraps(pool), tenant: tenant.String()}),
		alert.WithGoneCheck(alertSubjectGone(pool, tenant, log)),
		alert.WithMeasurementClock(clock),
	}
	if tagDeps.Queries != nil {
		opts = append(opts, alert.WithDependencyRouter(tagDeps.Queries.alertDependencyRouter(tenant, dependencyIncidentPublication{window: tagDeps.IncidentWindow, observer: tagDeps.IncidentObserver})))
		opts = append(opts, alert.WithSeasonalPublisher(tagDeps.Queries.publishSeasonalAlert(tenant, tagDeps.IncidentWindow, tagDeps.IncidentObserver)))
	}
	if sink != nil {
		opts = append(opts, alert.WithAlertSink(sink))
	}
	// The closure is bound to this evaluator's tenant before the engine sees
	// it. Append runs through InTenant + forced RLS and enforces count/age
	// retention on every write. Persistence failure is logged by the engine
	// and never stops alert evaluation or notification delivery.
	opts = append(opts, alert.WithEvaluationSink(func(ctx context.Context, receipt alert.EvaluationReceipt) error {
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenant), pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				return (store.AlertEvaluations{}).Append(ctx, sc, receipt)
			})
	}))
	engine := alert.NewEngine(source, alert.NewNotifier(deps, log), log, opts...)
	// ARCH-005 (scoped per the volatile-stores ADR): silences, acks, and
	// maintenance windows are documented exceptions — reload them so a restart
	// does not drop operator intent, and delete alert_ops when an episode resolves.
	restoreCtx, cancelRestore := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelRestore()
	err := tenancy.InTenant(tenancy.WithTenant(restoreCtx, tenant), pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			ops, lerr := (store.AlertOps{}).List(ctx, sc)
			if lerr != nil {
				return lerr
			}
			if len(ops) > 0 {
				restored := make(map[string]alert.RestoredOp, len(ops))
				legacy := 0
				for _, op := range ops {
					if !alert.IsVersionedStateKey(op.Fingerprint) {
						legacy++
						continue // ambiguous old handle cannot safely silence a new series
					}
					r := alert.RestoredOp{AckedBy: op.AckedBy}
					if op.SilencedUntil != nil {
						r.SilencedUntil = *op.SilencedUntil
					}
					if op.AckedAt != nil {
						r.AckedAt = *op.AckedAt
					}
					restored[op.Fingerprint] = r
				}
				engine.RestoreOps(restored)
				log.Info("alert silences/acks restored", "tenant", tenant.String(), "ops", len(restored))
				if legacy > 0 {
					log.Warn("legacy alert actions need review and reapplication", "tenant", tenant.String(), "legacy_ops", legacy, "runbook", "docs/alerting.md")
				}
			}
			// RTO-20: rehydrate persisted notification bookkeeping so a newly
			// elected leader does NOT re-send a still-firing renotify=0 alert and
			// preserves the renotify cadence across failover.
			notifs, lerr := (store.AlertNotifications{}).List(ctx, sc)
			if lerr != nil {
				return lerr
			}
			if len(notifs) > 0 {
				ns := make(map[string]alert.NotifyState, len(notifs))
				legacy := 0
				for _, n := range notifs {
					if !alert.IsVersionedStateKey(n.Fingerprint) {
						legacy++
					}
					ns[n.Fingerprint] = alert.NotifyState{FiringSince: n.FiringSince, LastNotified: n.LastNotified, Dependency: n.Dependency}
				}
				engine.RestoreNotifications(ns)
				log.Info("alert notification state restored", "tenant", tenant.String(), "series", len(notifs))
				if legacy > 0 {
					log.Warn("legacy alert notification state cannot be matched to new series", "tenant", tenant.String(), "legacy_notifications", legacy, "runbook", "docs/alerting.md")
				}
			}
			windows, lerr := (store.AlertMaintenance{}).List(ctx, sc)
			if lerr != nil {
				return lerr
			}
			for _, window := range windows {
				if _, err := engine.UpsertMaintenanceWindow(window); err != nil {
					return err
				}
			}
			if len(windows) > 0 {
				log.Info("alert maintenance windows restored", "tenant", tenant.String(), "windows", len(windows))
			}
			return nil
		})
	if err != nil {
		// Degrade loudly, but never block evaluation on the operator-state tables.
		log.Warn("alert operator-state reload failed (silences/acks or maintenance windows from before the restart are unavailable)",
			"tenant", tenant.String(), "error", err.Error())
	}
	// RTO-20: persist notification bookkeeping after every firing attempt so a leader
	// failover rehydrates it (RestoreNotifications above). The hook runs outside
	// the engine lock; a persist failure is logged but never blocks delivery.
	engine.SetNotifyHook(func(key string, ns alert.NotifyState) {
		hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tenancy.InTenant(tenancy.WithTenant(hctx, tenant), pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				return (store.AlertNotifications{}).Upsert(ctx, sc, store.AlertNotification{
					Fingerprint: key, FiringSince: ns.FiringSince, LastNotified: ns.LastNotified, Dependency: ns.Dependency,
				})
			}); err != nil {
			log.Warn("alert notification-state persist failed", "tenant", tenant.String(), "fingerprint", key, "error", err.Error())
		}
	})
	engine.SetResolveHook(func(fingerprint string) {
		hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tenancy.InTenant(tenancy.WithTenant(hctx, tenant), pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				if err := (store.AlertOps{}).Delete(ctx, sc, fingerprint); err != nil {
					return err
				}
				// RTO-20: drop the notification row too, so a FUTURE episode of the
				// same series notifies afresh instead of restoring a stale timestamp.
				return (store.AlertNotifications{}).Delete(ctx, sc, fingerprint)
			}); err != nil {
			// CODE-002: a failed resolve-cleanup leaves a stale ops row; log it
			// (the alert still resolves) rather than discard silently.
			log.Warn("alert resolve-hook cleanup failed", "tenant", tenant.String(), "fingerprint", fingerprint, "error", err.Error())
		}
	})
	provider := tenantRuleProvider{pool: pool, tenant: tenant}
	return alert.NewEvaluator(engine, provider, interval, log), true
}

// AlertEvaluatorSupervisor fans alert evaluation out across ACTIVE tenants. It
// keeps one engine per tenant (so active-alert/silence/ack state stays tenant-
// local), but each tick is evaluated through a bounded worker pool rather than
// one permanent goroutine per tenant.
type AlertEvaluatorSupervisor struct {
	pool     *pgxpool.Pool
	writer   any
	deps     alert.ChannelDeps
	tagDeps  AlertTagDependencies
	interval time.Duration
	sink     func(context.Context, alert.Alert)
	log      *slog.Logger

	listTenants func(context.Context) ([]store.Tenant, error)
	register    func(string, AlertStateSource)
	unregister  func(string)

	maxConcurrent int
	mu            sync.Mutex
	evaluators    map[string]*tenantEvaluator
}

// BuildAlertEvaluatorSupervisor builds the multi-tenant alert fan-out. It
// returns false when alerting cannot run in this deployment profile.
func BuildAlertEvaluatorSupervisor(pool *pgxpool.Pool, writer any, deps alert.ChannelDeps,
	interval time.Duration, sink func(context.Context, alert.Alert), log *slog.Logger,
	register func(string, AlertStateSource), unregister func(string), metadata ...AlertTagDependencies) (*AlertEvaluatorSupervisor, bool) {
	if pool == nil || !alertWriterQueryable(writer) {
		return nil, false
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	s := &AlertEvaluatorSupervisor{
		pool:          pool,
		writer:        writer,
		deps:          deps,
		interval:      interval,
		sink:          sink,
		log:           log,
		register:      register,
		unregister:    unregister,
		maxConcurrent: 8,
		evaluators:    map[string]*tenantEvaluator{},
	}
	s.listTenants = func(ctx context.Context) ([]store.Tenant, error) {
		return store.NewTenants(pool).List(ctx)
	}
	if len(metadata) > 0 {
		s.tagDeps = metadata[0]
	}
	return s, true
}

// Sync refreshes the active-tenant set and starts/stops per-tenant engines.
func (s *AlertEvaluatorSupervisor) Sync(ctx context.Context) error {
	tenants, err := s.listTenants(ctx)
	if err != nil {
		return err
	}
	active := make(map[string]tenancy.ID, len(tenants))
	for _, t := range tenants {
		// D-62 (DPR-363): a quarantined tenant gets no evaluator. Its rules,
		// silences and notification state cannot be read while it is
		// quarantined, so an evaluator built now would start with none of it
		// restored and re-page every still-firing alert once released. It is
		// built, with its state restored, on the first Sync after release.
		if t.Status == "active" && tenancy.CheckQuarantine(t.ID) == nil {
			active[t.ID] = tenancy.ID(t.ID)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for id, tid := range active {
		if _, ok := s.evaluators[id]; ok {
			continue
		}
		ev, ok := BuildAlertEvaluator(s.pool, s.writer, s.deps, s.interval, tid, s.sink, s.log, s.tagDeps)
		if !ok {
			continue
		}
		s.evaluators[id] = &tenantEvaluator{ev: ev, tenant: tid, started: time.Now().UTC()}
		if s.register != nil {
			s.register(id, ev.Engine())
		}
		s.log.Info("alert evaluator started", "tenant", id)
	}
	for id := range s.evaluators {
		if _, ok := active[id]; ok {
			continue
		}
		delete(s.evaluators, id)
		if s.unregister != nil {
			s.unregister(id)
		}
		s.log.Info("alert evaluator stopped", "tenant", id)
	}
	return nil
}

func (s *AlertEvaluatorSupervisor) tick(ctx context.Context, evaluate func(context.Context, *tenantEvaluator)) {
	s.mu.Lock()
	evals := make([]*tenantEvaluator, 0, len(s.evaluators))
	for _, ev := range s.evaluators {
		evals = append(evals, ev)
	}
	limit := s.maxConcurrent
	s.mu.Unlock()
	if limit <= 0 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, ev := range evals {
		select {
		case <-ctx.Done():
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(te *tenantEvaluator) {
			defer wg.Done()
			defer func() { <-sem }()
			evaluate(ctx, te)
		}(ev)
	}
}

func (s *AlertEvaluatorSupervisor) tickAllRules(ctx context.Context, te *tenantEvaluator) {
	s.reloadShared(ctx, te)
	if err := te.ev.Tick(ctx); err != nil {
		s.log.Warn("alert evaluation tick failed", "error", err)
	}
	s.publishShared(ctx, te)
}

func (s *AlertEvaluatorSupervisor) tickOrdinary(ctx context.Context, te *tenantEvaluator) {
	if s.tagDeps.Queries == nil {
		s.tickAllRules(ctx, te)
		return
	}
	var rules []alert.Rule
	err := tenancy.InTenantReadSnapshot(tenancy.WithTenant(ctx, te.tenant), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		rules, err = (store.AlertRules{}).ListEnabledOrdinary(ctx, sc)
		return err
	})
	if err != nil {
		s.log.Warn("alert working set unavailable", "tenant_id", te.tenant.String(), "error", err)
		return
	}
	s.reloadShared(ctx, te)
	te.ev.EvaluateWorkingSet(ctx, rules)
	s.publishShared(ctx, te)
}

func (s *AlertEvaluatorSupervisor) tickFastDDoS(ctx context.Context, te *tenantEvaluator) {
	var due []alert.Rule
	err := tenancy.InTenantReadSnapshot(tenancy.WithTenant(ctx, te.tenant), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		due, err = (store.AlertRules{}).ListDueFastDDoS(ctx, sc, time.Now().UTC())
		return err
	})
	if err != nil {
		s.log.Warn("DDoS alert schedule unavailable", "tenant_id", te.tenant.String(), "error", err)
		return
	}
	if len(due) == 0 {
		return
	}
	s.reloadShared(ctx, te)
	parallel := 2
	if gate := s.tagDeps.Gate; gate != nil && gate.EffectivePolicy(ctx, te.tenant.String()).QueryConcurrency == 1 {
		parallel = 1
	}
	evaluateDueFastDDoSRules(ctx, te.ev, due, parallel)
	s.publishShared(ctx, te)
}

func evaluateDueFastDDoSRules(ctx context.Context, evaluator *alert.Evaluator, due []alert.Rule, parallel int) {
	// The fast lane waits for the pass to finish before loading due rules
	// again. Distinct rules can progress in parallel within tenant query
	// admission, while each rule keeps a single evaluation in flight.
	if parallel == 1 || len(due) <= 1 {
		evaluator.EvaluateRules(ctx, due)
		return
	}
	jobs := make(chan alert.Rule)
	var workers sync.WaitGroup
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	for range parallel {
		workers.Go(func() {
			for rule := range jobs {
				evaluator.EvaluateRule(ctx, rule)
			}
		})
	}
	for _, rule := range due {
		select {
		case jobs <- rule:
		case <-ctx.Done():
			return
		}
	}
}

// Run periodically syncs tenants and evaluates the two disjoint working sets.
// A slow telemetry read in the ordinary pass cannot delay fast DDoS polling.
func (s *AlertEvaluatorSupervisor) Run(ctx context.Context) {
	if err := s.Sync(ctx); err != nil {
		s.log.Warn("alert tenant sync failed", "error", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	var fast sync.WaitGroup
	defer fast.Wait()
	defer cancel()
	if s.tagDeps.Queries != nil {
		fast.Go(func() { s.runFastDDoS(ctx) })
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Sync(ctx); err != nil {
				s.log.Warn("alert tenant sync failed", "error", err)
				continue
			}
			s.tick(ctx, s.tickOrdinary)
		}
	}
}

func (s *AlertEvaluatorSupervisor) runFastDDoS(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	s.pollFastDDoS(ctx, ticker.C, s.tickFastDDoS)
}

// pollFastDDoS keeps the tenant concurrency bound across polling rounds. A
// tenant whose read is still in flight holds one slot and may be polled again
// once it finishes. Idle tenants keep progressing on the other slots.
func (s *AlertEvaluatorSupervisor) pollFastDDoS(ctx context.Context, ticks <-chan time.Time, evaluate func(context.Context, *tenantEvaluator)) {
	ctx, cancel := context.WithCancel(ctx)
	limit := max(1, s.maxConcurrent)
	completed := make(chan string, limit)
	active := make(map[string]bool, limit)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	var pending []*tenantEvaluator
	for {
		for len(pending) > 0 && len(active) < limit && ctx.Err() == nil {
			te := pending[0]
			pending = pending[1:]
			if !s.currentTenantEvaluator(te) {
				continue
			}
			id := te.tenant.String()
			te.lastFastPoll = time.Now()
			active[id] = true
			workers.Go(func() {
				evaluate(ctx, te)
				completed <- id
			})
		}
		select {
		case <-ctx.Done():
			return
		case id := <-completed:
			delete(active, id)
		case _, ok := <-ticks:
			if !ok {
				return
			}
			pending = s.fastDDoSQueue(active)
		}
	}
}

func (s *AlertEvaluatorSupervisor) fastDDoSQueue(active map[string]bool) []*tenantEvaluator {
	s.mu.Lock()
	pending := make([]*tenantEvaluator, 0, len(s.evaluators))
	for id, te := range s.evaluators {
		if !active[id] {
			pending = append(pending, te)
		}
	}
	s.mu.Unlock()
	// A tenant that has waited the longest gets the next free slot. A stable
	// tie break also makes newly registered tenants independent of map order.
	sort.Slice(pending, func(i, j int) bool {
		a, b := pending[i], pending[j]
		if a.lastFastPoll.Equal(b.lastFastPoll) {
			return a.tenant < b.tenant
		}
		return a.lastFastPoll.Before(b.lastFastPoll)
	})
	return pending
}

func (s *AlertEvaluatorSupervisor) currentTenantEvaluator(te *tenantEvaluator) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.evaluators[te.tenant.String()] == te
}

// tenantEvaluator is one tenant's evaluator on the singleton leader.
type tenantEvaluator struct {
	ev           *alert.Evaluator
	tenant       tenancy.ID
	sharedMu     sync.Mutex
	lastFastPoll time.Time // owned by the fast polling loop
	started      time.Time
}

// reloadShared pulls the persisted operator state and maintenance windows into
// the tenant's engine before a pass (DPR-067).
func (s *AlertEvaluatorSupervisor) reloadShared(ctx context.Context, te *tenantEvaluator) {
	if s.pool == nil {
		return
	}
	// The two lanes share operator state and publish a snapshot of the
	// same engine. Keep their durable snapshots in publication order.
	te.sharedMu.Lock()
	defer te.sharedMu.Unlock()
	err := tenancy.InTenant(tenancy.WithTenant(ctx, te.tenant), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		ops, err := (store.AlertOps{}).List(ctx, sc)
		if err != nil {
			return err
		}
		restored := make(map[string]alert.RestoredOp, len(ops))
		for _, op := range ops {
			if !alert.IsVersionedStateKey(op.Fingerprint) {
				continue
			}
			r := alert.RestoredOp{AckedBy: op.AckedBy}
			if op.SilencedUntil != nil {
				r.SilencedUntil = *op.SilencedUntil
			}
			if op.AckedAt != nil {
				r.AckedAt = *op.AckedAt
			}
			restored[op.Fingerprint] = r
		}
		for _, over := range te.ev.Engine().ApplyOps(restored) {
			if err := (store.AlertOps{}).Delete(ctx, sc, over); err != nil {
				return err
			}
		}
		windows, err := (store.AlertMaintenance{}).List(ctx, sc)
		if err != nil {
			return err
		}
		te.ev.Engine().ReplaceMaintenanceWindows(windows)
		return nil
	})
	if err != nil {
		s.log.Warn("alert shared state reload failed", "tenant", te.tenant.String(), "error", err.Error())
	}
}

// publishShared writes the tenant's active set and the evaluator heartbeat so
// every control replica serves the same alert state (DPR-067).
func (s *AlertEvaluatorSupervisor) publishShared(ctx context.Context, te *tenantEvaluator) {
	if s.pool == nil {
		return
	}
	// The two lanes share operator state and publish a snapshot of the
	// same engine. Keep their durable snapshots in publication order.
	te.sharedMu.Lock()
	defer te.sharedMu.Unlock()
	active := te.ev.Engine().Active()
	err := tenancy.InTenant(tenancy.WithTenant(ctx, te.tenant), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.AlertActiveState{}).Replace(ctx, sc, active, time.Now().UTC(), te.started, s.interval)
	})
	if err != nil {
		s.log.Warn("alert shared state publish failed", "tenant", te.tenant.String(), "error", err.Error())
	}
}
