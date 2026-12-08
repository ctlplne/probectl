// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

// RUM convergence wiring (S47b, F20): the beacon ingest (mounted OUTSIDE the
// session-authenticated /v1 surface) treats the app key as a public routing key:
// it binds the beacon to the KEY's tenant, never the payload's, and may be
// paired with an origin allow-list. The consumer joins real-user views with
// synthetic outcomes, and GET /v1/rum serves the tenant-scoped convergence
// view. The privacy contract (consent, redaction, no-IP) is enforced
// server-side in internal/rum before anything is published or stored.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/rum"
)

// RUMApp is one registered application: the app key's verified binding.
type RUMApp struct {
	Tenant string
	App    string
	// AllowedOrigins, when non-empty, fail-closes beacon POSTs for this public
	// app key unless the request carries an allowed Origin. The same list scopes
	// CORS reflection. Empty => default wildcard ("*"). Still no credentials on
	// either path, and the app key is never treated as a secret.
	AllowedOrigins []string
	// AllowedHosts, when non-empty, binds this public app key to a fixed set of
	// reported beacon hosts: a beacon whose host is not on the list is refused
	// 403 (WEB-11). It closes the forged-host vector at the door for operators
	// who enumerate their hosts; keys that leave it empty still rely on the
	// engine's aged-out-slot reclamation so a flood cannot permanently hide a
	// real host. Hosts are compared after the beacon host is normalized.
	AllowedHosts []string
}

// BuildRUM parses the app-key registry from config. Returns ok=false when
// disabled; a malformed registry entry is a startup ERROR (fail closed — a
// mis-bound key could file beacons under the wrong tenant).
func BuildRUM(cfg *config.Config, log *slog.Logger) (*rum.Engine, map[string]RUMApp, bool, error) {
	if cfg == nil || !cfg.RUMEnabled {
		return nil, nil, false, nil
	}
	if len(cfg.RUMApps) == 0 {
		return nil, nil, false, fmt.Errorf("rum: PROBECTL_RUM_ENABLED is set but PROBECTL_RUM_APPS is empty")
	}
	apps := make(map[string]RUMApp, len(cfg.RUMApps))
	for key, val := range cfg.RUMApps {
		key = strings.TrimSpace(key)
		if key == "" {
			return nil, nil, false, fmt.Errorf("rum: app entry %q must be key=tenant/app", val)
		}
		parsed, err := parseRUMAppConfig(val)
		if err != nil {
			return nil, nil, false, err
		}
		if rumOriginsRequired(cfg.DeploymentProfile) && len(parsed.AllowedOrigins) == 0 {
			return nil, nil, false, fmt.Errorf("rum: app entry %q must set ;origins= under PROBECTL_DEPLOYMENT_PROFILE=%s", val, cfg.DeploymentProfile)
		}
		apps[key] = parsed
	}
	if log != nil {
		log.Info("rum ingest enabled", "apps", len(apps), "rate_per_min", cfg.RUMRatePerMin)
	}
	return rum.NewEngine(), apps, true, nil
}

func rumOriginsRequired(profile string) bool {
	return profile == "multi-tenant" || profile == "regulated"
}

func parseRUMAppConfig(raw string) (RUMApp, error) {
	binding, optsRaw, _ := strings.Cut(strings.TrimSpace(raw), ";")
	tenant, app, _ := strings.Cut(strings.TrimSpace(binding), "/")
	if tenant == "" {
		return RUMApp{}, fmt.Errorf("rum: app entry %q must be key=tenant/app", raw)
	}
	out := RUMApp{Tenant: tenant, App: strings.TrimSpace(app)}
	for optsRaw != "" {
		opt := optsRaw
		if next, rest, ok := strings.Cut(optsRaw, ";"); ok {
			opt, optsRaw = next, rest
		} else {
			optsRaw = ""
		}
		opt = strings.TrimSpace(opt)
		if opt == "" {
			continue
		}
		name, val, ok := strings.Cut(opt, "=")
		if !ok {
			return RUMApp{}, fmt.Errorf("rum: app entry %q option %q must be name=value", raw, opt)
		}
		switch strings.TrimSpace(name) {
		case "origins":
			origins, err := parseRUMAllowedOrigins(val)
			if err != nil {
				return RUMApp{}, fmt.Errorf("rum: app entry %q has invalid origins: %w", raw, err)
			}
			out.AllowedOrigins = origins
		case "hosts":
			hosts, err := parseRUMAllowedHosts(val)
			if err != nil {
				return RUMApp{}, fmt.Errorf("rum: app entry %q has invalid hosts: %w", raw, err)
			}
			out.AllowedHosts = hosts
		default:
			return RUMApp{}, fmt.Errorf("rum: app entry %q has unknown option %q", raw, name)
		}
	}
	return out, nil
}

func parseRUMAllowedOrigins(raw string) ([]string, error) {
	parts := strings.Split(raw, "|")
	origins := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		norm, ok := normalizeRUMOrigin(strings.TrimSpace(part))
		if !ok {
			return nil, fmt.Errorf("origin %q must be an https origin with no path/query/fragment; http is only allowed for loopback dev origins", part)
		}
		if !seen[norm] {
			origins = append(origins, norm)
			seen[norm] = true
		}
	}
	if len(origins) == 0 {
		return nil, fmt.Errorf("at least one origin is required")
	}
	return origins, nil
}

// parseRUMAllowedHosts parses a pipe-separated bare-host allow-list for an app
// key's ;hosts= option (WEB-11). Each host is lowercased and must be a bare
// host (no scheme, port, path, userinfo or whitespace) so it compares equal to
// the beacon host after rum.ParseBeacon normalizes it.
func parseRUMAllowedHosts(raw string) ([]string, error) {
	parts := strings.Split(raw, "|")
	hosts := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		h := strings.ToLower(strings.TrimSpace(part))
		if h == "" || len(h) > 253 || strings.ContainsAny(h, ":/@ \t?#") {
			return nil, fmt.Errorf("host %q must be a bare host with no scheme/port/path", part)
		}
		if !seen[h] {
			hosts = append(hosts, h)
			seen[h] = true
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("at least one host is required")
	}
	return hosts, nil
}

func normalizeRUMOrigin(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	if scheme != "https" {
		if scheme != "http" || !rumLoopbackOrigin(host) {
			return "", false
		}
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostport := host
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	}
	if port != "" {
		hostport += ":" + port
	}
	return scheme + "://" + hostport, true
}

func rumLoopbackOrigin(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RUMPublisher publishes one validated, redacted beacon (as a canonical
// result) to the bus. main wires it to the RUM events topic.
type RUMPublisher func(ctx context.Context, tenant string, payload []byte) error

// WithRUM attaches the engine + key registry + publisher backing the beacon
// ingest and /v1/rum. Any nil leaves the surface off (the ingest answers 503,
// the view reports rum_running=false).
func (s *Server) WithRUM(e *rum.Engine, apps map[string]RUMApp, publish RUMPublisher, ratePerMin int) *Server {
	if e != nil && len(apps) > 0 {
		s.rumEngine = e
		s.rumApps = apps
		s.rumPublish = publish
		s.rumLimiter = newKeyLimiter(ratePerMin)
		s.rumDedupe = newRUMDedupe(10*time.Minute, 65536)
		reasons := []rum.RejectReason{rum.RejectBodyRead, rum.RejectTooLarge, rum.RejectUnknownKey,
			rum.RejectOrigin, rum.RejectRateLimit, rum.RejectMalformed, rum.RejectNoConsent,
			rum.RejectBadField, rum.RejectHost}
		labels := make([]string, len(reasons))
		for i, reason := range reasons {
			labels[i] = string(reason)
		}
		counters := s.metrics.LabeledCounter("probectl_rum_beacon_refusals_total",
			"RUM beacon refusals on this control replica by fixed reason; pre-key reasons have no tenant attribution.", "reason", labels)
		s.rumRefusalCounters = make(map[rum.RejectReason]*metrics.Counter, len(reasons))
		for _, reason := range reasons {
			s.rumRefusalCounters[reason] = counters[string(reason)]
		}
		s.rumDuplicateCounter = s.metrics.Counter("probectl_rum_beacon_duplicates_total",
			"RUM duplicate IDs acknowledged without republishing on this control replica.")
	}
	return s
}

func (s *Server) recordRUMRefusal(tenant string, reason rum.RejectReason) {
	if tenant != "" {
		s.rumEngine.RecordReject(tenant, reason)
	}
	if counter := s.rumRefusalCounters[reason]; counter != nil {
		counter.Inc()
	}
}

// rumCORS sets the beacon CORS surface: browsers post cross-origin, the
// endpoint is write-only and credential-less, so a wildcard origin is safe and
// the default. SEC-005: when allowed is non-empty (an app-key's operator-set
// allow-list) the request Origin is echoed only if it is on the list — an
// off-list Origin is NOT reflected, so the browser blocks the response. There
// are never any credentials on either path.
func rumCORS(w http.ResponseWriter, reqOrigin string, allowed []string) {
	if len(allowed) == 0 {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else if rumOriginAllowed(reqOrigin, allowed) {
		w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
		w.Header().Add("Vary", "Origin")
	}
	// Off-list (or no Origin) with an allow-list: no Allow-Origin header, and
	// handleRUMBeacon rejects the POST before publish.
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.Header().Set("Access-Control-Max-Age", "86400")
}

func rumHostAllowed(host string, allowed []string) bool {
	for _, h := range allowed {
		if host == h {
			return true
		}
	}
	return false
}

func rumOriginAllowed(reqOrigin string, allowed []string) bool {
	norm, ok := normalizeRUMOrigin(reqOrigin)
	if !ok {
		return false
	}
	for _, origin := range allowed {
		if norm == origin {
			return true
		}
	}
	return false
}

// rumAllowedOriginsFor returns the allow-list for the app key carried in the
// (already-read) request body, or nil when the key is unknown / has no list.
func (s *Server) rumAllowedOriginsFor(key string) []string {
	if app, ok := s.rumApps[key]; ok {
		return app.AllowedOrigins
	}
	return nil
}

// handleRUMPreflight answers the CORS preflight for JSON beacons. The app key is
// not available at preflight (it rides in the body), so preflight uses the
// wildcard unless a single global default is configured; per-key allow-lists are
// enforced on the actual beacon POST (SEC-005).
func (s *Server) handleRUMPreflight(w http.ResponseWriter, _ *http.Request) error {
	rumCORS(w, "", nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleRUMBeacon ingests one beacon: public app-key routing (tenant bound from
// the server registry), optional origin allow-list, per-key rate limit, size
// cap, strict privacy-gated parse, then publish to the bus. Rejections are
// counted per tenant and served at /v1/rum (privacy honesty), and the response
// never echoes payload content.
func (s *Server) handleRUMBeacon(w http.ResponseWriter, r *http.Request) error {
	if s.rumEngine == nil || s.rumPublish == nil {
		rumCORS(w, r.Header.Get("Origin"), nil)
		return apierror.Unavailable("rum ingest is not enabled")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, rum.MaxBeaconBytes+1))
	if err != nil {
		s.recordRUMRefusal("", rum.RejectBodyRead)
		rumCORS(w, r.Header.Get("Origin"), nil)
		return apierror.BadRequest("cannot read request body")
	}
	if len(body) > rum.MaxBeaconBytes {
		s.recordRUMRefusal("", rum.RejectTooLarge)
		rumCORS(w, r.Header.Get("Origin"), nil)
		return apierror.TooLarge("beacon exceeds size cap")
	}

	// Resolve the app key FIRST (leniently — even a beacon that will fail the
	// strict parse attributes its rejection to the right tenant). SEC-005: the
	// CORS reflection is now scoped to this app key's allow-list (if any).
	key := rum.PeekKey(body)
	reqOrigin := r.Header.Get("Origin")
	rumCORS(w, reqOrigin, s.rumAllowedOriginsFor(key))
	app, ok := s.rumApps[key]
	if !ok {
		s.recordRUMRefusal("", rum.RejectUnknownKey)
		return apierror.Unauthorized("unknown app key")
	}
	if len(app.AllowedOrigins) > 0 && !rumOriginAllowed(reqOrigin, app.AllowedOrigins) {
		s.recordRUMRefusal(app.Tenant, rum.RejectOrigin)
		return apierror.Forbidden("rum origin not allowed")
	}
	if !s.rumLimiter.allow(key) {
		s.recordRUMRefusal(app.Tenant, rum.RejectRateLimit)
		w.Header().Set("Retry-After", "60")
		return apierror.RateLimited("beacon rate exceeded")
	}

	beacon, reason, err := rum.ParseBeacon(body)
	if err != nil {
		s.recordRUMRefusal(app.Tenant, reason)
		return apierror.BadRequest("beacon rejected: " + string(reason))
	}
	// WEB-11: a key that enumerates its hosts refuses a beacon for any other
	// host — the forged-host vector closed at the door. beacon.Host is already
	// normalized (lowercased, bare) by ParseBeacon, matching the configured list.
	if len(app.AllowedHosts) > 0 && !rumHostAllowed(beacon.Host, app.AllowedHosts) {
		s.recordRUMRefusal(app.Tenant, rum.RejectHost)
		return apierror.Forbidden("rum host not allowed")
	}
	if beacon.ID != "" && s.rumDedupe.remember(app.Tenant+"|"+app.App+"|"+beacon.ID) {
		s.rumEngine.RecordDuplicate(app.Tenant)
		if s.rumDuplicateCounter != nil {
			s.rumDuplicateCounter.Inc()
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "duplicate": true})
		return nil
	}
	res := rum.ToResult(app.Tenant, app.App, beacon, time.Now().UnixNano())
	raw, err := proto.Marshal(res)
	if err != nil {
		return apierror.Internal("cannot encode beacon")
	}
	if err := s.rumPublish(r.Context(), app.Tenant, raw); err != nil {
		return apierror.Unavailable("beacon bus unavailable")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
	return nil
}

// handleRUM serves GET /v1/rum — the CALLER-tenant's convergence view.
func (s *Server) handleRUM(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.rumEngine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"rum_running": false})
		return nil
	}
	snap := s.rumEngine.Snapshot(tid)
	writeJSON(w, http.StatusOK, map[string]any{
		"rum_running":    true,
		"apps":           snap.Apps,
		"privacy":        snap.Privacy,
		"coverage_notes": []string{"RUM reflects pages instrumented with the probectl beacon and users who consented — uninstrumented apps and opted-out users are invisible, and absence of RUM data is not proof of health"},
	})
	return nil
}

// keyLimiter is a per-app-key token bucket (one chatty site must not starve
// the rest of the tenant's apps — or the control plane).
type keyLimiter struct {
	mu      sync.Mutex
	perMin  int
	buckets map[string]*keyBucket
	now     func() time.Time
}

type keyBucket struct {
	tokens float64
	last   time.Time
}

func newKeyLimiter(perMin int) *keyLimiter {
	return &keyLimiter{perMin: perMin, buckets: map[string]*keyBucket{}, now: time.Now}
}

func (l *keyLimiter) allow(key string) bool {
	if l == nil || l.perMin <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	capacity := float64(l.perMin)
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) > 4096 { // bounded: unknown keys never get this far,
			l.buckets = map[string]*keyBucket{} // but stay safe anyway
		}
		b = &keyBucket{tokens: capacity, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * (capacity / 60.0)
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type rumDedupe struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	seen       map[string]time.Time
	now        func() time.Time
}

func newRUMDedupe(ttl time.Duration, maxEntries int) *rumDedupe {
	return &rumDedupe{ttl: ttl, maxEntries: maxEntries, seen: map[string]time.Time{}, now: time.Now}
}

func (d *rumDedupe) remember(key string) bool {
	if d == nil || key == "" || d.ttl <= 0 || d.maxEntries <= 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if exp, ok := d.seen[key]; ok && exp.After(now) {
		return true
	}
	if len(d.seen) >= d.maxEntries {
		for k, exp := range d.seen {
			if !exp.After(now) {
				delete(d.seen, k)
			}
		}
		if len(d.seen) >= d.maxEntries {
			d.seen = map[string]time.Time{}
		}
	}
	d.seen[key] = now.Add(d.ttl)
	return false
}

// RUMConsumer joins the two planes: real-user views from the RUM topic and
// synthetic outcomes from the network-results topic. Verdict-transition
// signals land in the incident pipeline, tenant-scoped.
type RUMConsumer struct {
	engine     *rum.Engine
	bus        bus.Bus
	correlator *incident.Correlator
	log        *slog.Logger
	nsTenants  map[string]string
}

// NewRUMConsumer builds the consumer over a non-nil engine.
func NewRUMConsumer(b bus.Bus, e *rum.Engine, c *incident.Correlator, log *slog.Logger) *RUMConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &RUMConsumer{engine: e, bus: b, correlator: c, log: log}
}

// WithNamespaceTenants subscribes RUM to each siloed tenant's RUM/result lanes.
func (rc *RUMConsumer) WithNamespaceTenants(ns map[string]string) *RUMConsumer {
	rc.nsTenants = ns
	return rc
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (rc *RUMConsumer) LaneFanoutEnabled() bool { return true }

// RunViews consumes ONLY the RUM beacon topic — production mode when the
// synthetic results arrive via the decode-once ResultFan (SCALE-013).
func (rc *RUMConsumer) RunViews(ctx context.Context) error {
	return pipeline.RunLanes(ctx, rc.bus, bus.RUMEventsTopic, "rum-views", rc.nsTenants, rc.handleRUMEventLane)
}

func (rc *RUMConsumer) handleRUMEvent(ctx context.Context, msg bus.Message) error {
	return rc.handleRUMEventLane(ctx, msg, "")
}

func (rc *RUMConsumer) handleRUMEventLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var r resultv1.Result
	if err := proto.Unmarshal(msg.Value, &r); err != nil {
		rc.log.Warn("rum: skipping malformed event", "error", err)
		return nil
	}
	if !bindResultTenant(&r, msg, laneTenant) {
		logUnboundResult(rc.log, "rum-events", &r, msg)
		return nil
	}
	rc.ingest(ctx, rc.engine.ObserveRUM(&r))
	return nil
}

// webFacing are the synthetic types whose targets real users also reach.
func webFacing(canaryType string) bool {
	switch canaryType {
	case "http", "https", "browser":
		return true
	default:
		return false
	}
}

func (rc *RUMConsumer) handleSynthetic(ctx context.Context, msg bus.Message) error {
	return rc.handleSyntheticLane(ctx, msg, "")
}

func (rc *RUMConsumer) handleSyntheticLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var r resultv1.Result
	if err := proto.Unmarshal(msg.Value, &r); err != nil {
		return nil // the result pipeline owns malformed-result logging
	}
	if !bindResultTenant(&r, msg, laneTenant) {
		logUnboundResult(rc.log, "rum-synthetic", &r, msg)
		return nil
	}
	return rc.SinkResult(ctx, &r)
}

// SinkResult ingests one DECODED synthetic result (shared immutable).
func (rc *RUMConsumer) SinkResult(ctx context.Context, r *resultv1.Result) error {
	tenant := r.GetTenantId()
	if tenant == "" || !webFacing(r.GetCanaryType()) {
		return nil // unscoped dropped (guardrail 1); non-web types irrelevant here
	}
	host := strings.ToLower(peerHost(r.GetServerAddress()))
	rc.ingest(ctx, rc.engine.ObserveSynthetic(tenant, host, r.GetSuccess(),
		time.Unix(0, r.GetStartTimeUnixNano())))
	return nil
}

func (rc *RUMConsumer) ingest(ctx context.Context, sigs []incident.Signal) {
	for _, sig := range sigs {
		if rc.correlator != nil {
			if _, err := rc.correlator.Ingest(ctx, sig); err != nil {
				rc.log.Warn("rum: correlate signal failed", "error", err)
			}
		}
		rc.log.Info("rum convergence signal raised",
			"tenant_id", sig.TenantID, "kind", sig.Kind,
			"app", sig.Attributes["rum.app"], "host", sig.Attributes["rum.host"],
			"verdict", sig.Attributes["rum.verdict"])
	}
}
