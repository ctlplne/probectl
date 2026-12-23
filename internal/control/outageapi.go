// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

// Collective internet-outage view wiring (S47a, F19): public outage feeds
// (IODA / Cloudflare Radar — OPT-IN, shared, ingested once) joined with the
// customer's own vantage points (the synthetic-result stream) and served,
// tenant-correlated, at /v1/outages. probectl does not own a global probe
// fleet — coverage is the customer's vantages + open data, said plainly.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/outage"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/publicdata"
)

// BuildOutageFeeds builds the shared external-event store + refresher.
// Returns (nil, nil, false) unless feeds are EXPLICITLY enabled — enabling
// them makes outbound fetches to public APIs (sovereignty / no-phone-home:
// OFF by default, guardrail 2). The Radar feed additionally needs a token
// and is omitted (logged) without one.
func BuildOutageFeeds(cfg *config.Config, log *slog.Logger) (*outage.Store, *outage.Refresher, bool) {
	if cfg == nil || !cfg.OutageFeedsEnabled {
		return nil, nil, false
	}
	// nil client → hardened-TLS default; a configured mirror makes feeds load
	// from an operator/file:// mirror (air-gap) instead of their public APIs.
	feeds := outage.NewFeeds(cfg.OutageFeeds, cfg.OutageRadarToken, nil, opendata.NewMirror(cfg.OutageMirror))
	if cfg.OutageRadarToken == "" && cfg.OutageMirror == "" {
		log.Info("outage feeds: cloudflare_radar omitted (no PROBECTL_OUTAGE_RADAR_TOKEN)")
	}
	if len(feeds) == 0 {
		log.Warn("outage feeds enabled but none could be built", "feeds", cfg.OutageFeeds)
		return nil, nil, false
	}
	store := outage.NewStore(cfg.OutageRetention)
	refresher := outage.NewRefresher(store, feeds, cfg.OutageRefresh, cfg.OutageRetention, log)
	log.Info("outage feeds enabled", "feeds", len(feeds), "refresh", cfg.OutageRefresh)
	return store, refresher, true
}

// BuildOutage builds the per-tenant vantage/correlation engine. store may be
// nil (feeds disabled — the customer's own vantage detection still works);
// enricher may be nil (scope resolution off, reported honestly). Local-only:
// the engine itself makes no outbound calls.
func BuildOutage(cfg *config.Config, store *outage.Store, enricher *opendata.Enricher, log *slog.Logger) (*outage.Engine, bool) {
	if cfg == nil || !cfg.OutageEnabled {
		return nil, false
	}
	var resolve outage.Resolver
	if enricher != nil {
		resolve = enricherResolver(enricher)
	} else if log != nil && !cfg.PublicDataConsole {
		log.Info("outage view: scope resolution off (no IP enricher) — vantage detection and impact correlation degraded")
	}
	return outage.NewEngine(store, resolve).WithScopeSource(enricher.NamesNetworks), true
}

// enricherResolver adapts the S15 open-data enricher into the outage scope
// join: ASN preferred, country fallback. Lookups are cached by the enricher.
func enricherResolver(en *opendata.Enricher) outage.Resolver {
	return func(ip string) (outage.Scope, bool) {
		if ip == "" {
			return outage.Scope{}, false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		e, err := en.Enrich(ctx, ip)
		if err != nil {
			return outage.Scope{}, false
		}
		if e.ASN != 0 {
			return outage.Scope{Kind: outage.ScopeASN, Code: fmt.Sprintf("AS%d", e.ASN), Name: opendata.NetworkTitle(e.ASName)}, true
		}
		if e.CountryCode != "" {
			return outage.Scope{Kind: outage.ScopeCountry, Code: e.CountryCode}, true
		}
		return outage.Scope{}, false
	}
}

// WithOutage attaches the engine backing /v1/outages. nil is a no-op (the
// endpoint reports outage_running=false).
func (s *Server) WithOutage(e *outage.Engine) *Server {
	if e != nil {
		s.outageEngine = e
	}
	return s
}

// WithOutageFeeds attaches the feed refresher so /v1/outages can report
// per-feed health + AUP provenance. nil is a no-op (feeds_enabled=false).
func (s *Server) WithOutageFeeds(r *outage.Refresher) *Server {
	if r != nil {
		s.outageFeeds = r
	}
	return s
}

// handleOutages serves GET /v1/outages — the collective view for the
// CALLER's tenant: shared external events annotated with this tenant's
// affected tests, the tenant's own vantage detections, feed health/AUP, and
// the coverage notes that keep the view honest.
func (s *Server) handleOutages(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.outageEngine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"outage_running": false})
		return nil
	}
	ask, err := parseOutageQuestion(r.URL.Query())
	if err != nil {
		return err
	}
	snap := s.outageEngine.Snapshot(tid, ask)
	feedsEnabled := s.outageFeeds != nil && s.publicDataOn(publicdata.Outages)
	resp := map[string]any{
		"outage_running":   true,
		"feeds_enabled":    feedsEnabled,
		"scope_resolution": snap.ScopeResolution,
		"events":           snap.Events,
		"events_total":     snap.Total,
		"tested":           snap.Tested,
		"vantage_events":   snap.Vantage,
		"coverage_notes":   outageCoverageNotes(feedsEnabled, snap.ScopeResolution),
	}
	if feedsEnabled {
		resp["feeds"] = s.outageFeeds.Health()
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

const (
	outageEventsDefault = 100
	outageEventsMost    = 500
)

func parseOutageQuestion(query url.Values) (outage.Question, error) {
	ask := outage.Question{Text: query.Get("q"), Limit: outageEventsDefault}
	if len(ask.Text) > 100 {
		return ask, apierror.Validation("q may have at most 100 characters")
	}
	var err error
	if raw := query.Get("ongoing"); raw != "" {
		if ask.Ongoing, err = strconv.ParseBool(raw); err != nil {
			return ask, apierror.Validation("ongoing must be true or false")
		}
	}
	if raw := query.Get("limit"); raw != "" {
		if ask.Limit, err = strconv.Atoi(raw); err != nil || ask.Limit < 1 || ask.Limit > outageEventsMost {
			return ask, apierror.Validation(fmt.Sprintf("limit must be between 1 and %d", outageEventsMost))
		}
	}
	return ask, nil
}

// outageCoverageNotes states what the view can and cannot see (the S47a
// watch-out: never overclaim coverage vs a vendor-owned global fleet).
func outageCoverageNotes(feedsEnabled, scopeResolution bool) []string {
	notes := []string{
		"This page shows what your own tests see and what public outage reports say. probectl has no test points of its own around the world.",
	}
	if !feedsEnabled {
		notes = append(notes, "Public outage reports are off, so this page shows only what your own tests see.")
	}
	if !scopeResolution {
		notes = append(notes, "probectl does not know which network an address belongs to, so it cannot tell which of your tests an outage touches. Turn on the names of networks.")
	}
	return notes
}

// OutageConsumer feeds the engine from the synthetic-result stream: every
// result is one vantage observation; signals (vantage-detected outages,
// external-outage correlations) land in the incident pipeline.
type OutageConsumer struct {
	engine     *outage.Engine
	bus        bus.Bus
	correlator *incident.Correlator
	log        *slog.Logger
	nsTenants  map[string]string
}

// NewOutageConsumer builds the consumer over a non-nil engine.
func NewOutageConsumer(b bus.Bus, e *outage.Engine, c *incident.Correlator, log *slog.Logger) *OutageConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &OutageConsumer{engine: e, bus: b, correlator: c, log: log}
}

// WithNamespaceTenants subscribes outage detection to each siloed tenant's result lane.
func (oc *OutageConsumer) WithNamespaceTenants(ns map[string]string) *OutageConsumer {
	oc.nsTenants = ns
	return oc
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (oc *OutageConsumer) LaneFanoutEnabled() bool { return true }

// run subscribes to the network-results topic (own consumer group) until ctx
// ends.
func (oc *OutageConsumer) run(ctx context.Context) error {
	return pipeline.RunLanes(ctx, oc.bus, bus.NetworkResultsTopic, "outage-vantage", oc.nsTenants, oc.handleLane)
}

func (oc *OutageConsumer) handle(ctx context.Context, msg bus.Message) error {
	return oc.handleLane(ctx, msg, "")
}

func (oc *OutageConsumer) handleLane(ctx context.Context, msg bus.Message, laneTenant string) error {
	var r resultv1.Result
	if err := proto.Unmarshal(msg.Value, &r); err != nil {
		oc.log.Warn("outage: skipping malformed result", "error", err)
		return nil
	}
	if !bindResultTenant(&r, msg, laneTenant) {
		logUnboundResult(oc.log, "outage-vantage", &r, msg)
		return nil
	}
	return oc.SinkResult(ctx, &r)
}

// SinkResult observes one DECODED result (shared immutable — never mutated).
func (oc *OutageConsumer) SinkResult(ctx context.Context, r *resultv1.Result) error {
	tenant := r.GetTenantId()
	if tenant == "" {
		return nil // unscoped records are dropped (guardrail 1)
	}
	peer := r.GetAttributes()["network.peer.address"]
	if peer == "" {
		peer = peerHost(r.GetServerAddress())
	}
	sigs := oc.engine.Observe(tenant, r.GetCanaryType(), r.GetServerAddress(), peer,
		r.GetSuccess(), time.Unix(0, r.GetStartTimeUnixNano()))
	for _, sig := range sigs {
		if oc.correlator != nil {
			if _, err := oc.correlator.Ingest(ctx, sig); err != nil {
				oc.log.Warn("outage: correlate signal failed", "error", err)
			}
		}
		oc.log.Info("outage signal raised",
			"tenant_id", sig.TenantID, "kind", sig.Kind, "target", sig.Target,
			"scope", sig.Attributes["outage.scope"])
	}
	return nil
}
