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
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/threat"
)

// BuildThreatIntel builds the S28 IOC store + refresher from config. It returns
// (nil, nil, false) unless threat-intel is explicitly enabled — enabling it makes
// outbound fetches to public feeds (sovereignty / no-phone-home: OFF by default).
// The store is shared (ingested once); matches land on tenant-scoped records.
func BuildThreatIntel(cfg *config.Config, log *slog.Logger) (*opendata.IOCStore, *opendata.IntelRefresher, bool) {
	if cfg == nil || !cfg.ThreatIntelEnabled {
		return nil, nil, false
	}
	names := cfg.ThreatIntelFeeds
	if len(names) == 0 {
		names = opendata.IntelFeedNames() // empty → all built-in feeds
	}
	// nil client → hardened-TLS default; a configured mirror makes feeds load
	// from an operator/file:// mirror (air-gap) instead of their public URLs.
	mirror := opendata.NewMirror(cfg.ThreatIntelMirror)
	for _, name := range cfg.ThreatIntelFeeds {
		if opendata.OnlyFromMirror(name) && !mirror.Enabled() {
			log.Warn("this threat-intel feed is skipped: its publisher asks for a personal key, so it is read only from a mirror",
				"feed", name, "setting", "PROBECTL_THREATINTEL_MIRROR")
		}
	}
	feeds := opendata.NewIntelFeeds(names, nil, mirror)
	if len(feeds) == 0 {
		log.Warn("threat-intel enabled but no known feeds configured", "feeds", names)
		return nil, nil, false
	}
	store := opendata.NewIOCStore()
	refresher := opendata.NewIntelRefresher(store, feeds, cfg.ThreatIntelRefresh, log)
	return store, refresher, true
}

// IOCConsumer subscribes to network results and scores each result's peer address
// (IP or hostname) against the shared IOC store (S28), correlating any match into
// a tenant-scoped threat-plane incident. A match is a confidence-scored SIGNAL
// with source attribution — probectl never blocks traffic (guardrail 9).
type IOCConsumer struct {
	detections *threat.DetectionStore // optional triage feed (S-FE3)
	bus        bus.Bus
	correlator *incident.Correlator
	store      *opendata.IOCStore
	siem       SIEMSink
	muted      DetectionMuted
	log        *slog.Logger
	nsTenants  map[string]string
}

// NewIOCConsumer builds the consumer. store must be non-nil (gate on
// BuildThreatIntel's ok return before constructing).
func NewIOCConsumer(b bus.Bus, c *incident.Correlator, store *opendata.IOCStore, log *slog.Logger) *IOCConsumer {
	if log == nil {
		log = slog.Default()
	}
	return &IOCConsumer{bus: b, correlator: c, store: store, log: log}
}

func (cs *IOCConsumer) WithSIEM(fw SIEMSink) *IOCConsumer {
	cs.siem = fw
	return cs
}

// WithMutes keeps what a tenant muted out of its incidents and the SIEM.
func (cs *IOCConsumer) WithMutes(muted DetectionMuted) *IOCConsumer {
	cs.muted = muted
	return cs
}

// withNamespaceTenants subscribes standalone IOC matching to siloed result lanes.
func (cs *IOCConsumer) withNamespaceTenants(ns map[string]string) *IOCConsumer {
	cs.nsTenants = ns
	return cs
}

// LaneFanoutEnabled satisfies pipeline.LaneFanout (CORRECT-005 coverage gate).
func (cs *IOCConsumer) LaneFanoutEnabled() bool { return true }

// run subscribes to the network-results topic until ctx is canceled
// (standalone mode; production uses SinkResult via the ResultFan, SCALE-013).
func (cs *IOCConsumer) run(ctx context.Context) error {
	return runResultSinkLanes(ctx, cs.bus, "threat-intel-ip", cs.log, cs.nsTenants, cs.SinkResult)
}

// SinkResult scores one DECODED result (shared immutable — never mutated).
func (cs *IOCConsumer) SinkResult(ctx context.Context, r *resultv1.Result) error {
	outputs := detectionOutputs{cs.correlator, cs.detections, cs.siem, cs.muted, cs.log}
	for _, sig := range cs.signals(r) {
		outputs.raise(ctx, sig)
	}
	return nil
}

// signals scores a result's peer address against the store and maps each match to
// a threat-plane signal. Returns nothing when there is no address or no match.
func (cs *IOCConsumer) signals(r *resultv1.Result) []incident.Signal {
	host := peerHost(r.GetServerAddress())
	if host == "" {
		return nil
	}
	var matches []opendata.IOCMatch
	if addr, err := netip.ParseAddr(host); err == nil {
		matches = cs.store.ScoreIP(addr.String())
	} else {
		matches = cs.store.ScoreDomain(host)
	}
	if len(matches) == 0 {
		return nil
	}
	occurred := time.Unix(0, r.GetStartTimeUnixNano())
	out := make([]incident.Signal, 0, len(matches))
	for _, m := range matches {
		out = append(out, iocSignal(r, host, m, occurred))
	}
	return out
}

func iocSignal(r *resultv1.Result, host string, m opendata.IOCMatch, occurred time.Time) incident.Signal {
	attrs := map[string]string{
		"intel.source":     m.Source,
		"intel.category":   m.Category,
		"intel.type":       string(m.Type),
		"intel.indicator":  m.Indicator,
		"intel.confidence": strconv.Itoa(m.Confidence),
	}
	if m.License != "" {
		attrs["intel.license"] = m.License
	}
	if ct := r.GetCanaryType(); ct != "" {
		attrs["observed.canary_type"] = ct
	}
	cat := m.Category
	if cat == "" {
		cat = "blocklist"
	}
	return incident.Signal{
		TenantID:   r.GetTenantId(),
		Plane:      "threat",
		Kind:       "ioc." + cat,
		Severity:   severityForConfidence(m.Confidence),
		Title:      fmt.Sprintf("%s matches threat-intel indicator (%s, source %s)", host, cat, m.Source),
		Summary:    fmt.Sprintf("%s matched threat-intel indicator %s from %s (confidence %d)", host, m.Indicator, m.Source, m.Confidence),
		Target:     host,
		Attributes: attrs,
		OccurredAt: occurred,
	}
}

// severityForConfidence maps a feed's confidence to an incident severity. A match
// is always tunable/suppressible downstream (signal, not block).
func severityForConfidence(confidence int) incident.Severity {
	switch {
	case confidence >= 80:
		return incident.Severity("critical")
	case confidence >= 60:
		return incident.Severity("warning")
	default:
		return incident.Severity("info")
	}
}

// peerHost extracts the host portion of a result's server address so an IP or
// hostname can be scored (and, downstream, enriched to an ASN/geo scope).
// HTTP(S)/browser test targets are full URLs — "http://203.0.113.10/",
// "https://[2001:db8::1]:8443/path" — so the host is taken from the URL
// authority when a scheme+host is present; otherwise a plain "host:port" has
// its port stripped and a bare host or IP is returned unchanged. Without this,
// a URL target reaches ASN enrichment verbatim, fails to parse as an IP, and is
// silently dropped — so failing HTTP/browser tests would never count toward
// vantage outage detection the way ICMP/TCP tests do.
func peerHost(addr string) string {
	if addr == "" {
		return ""
	}
	if u, err := url.Parse(addr); err == nil && u.Scheme != "" && u.Host != "" {
		if host := u.Hostname(); host != "" {
			return host
		}
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
