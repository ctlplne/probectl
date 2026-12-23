// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/opendata"
)

// BuildEnrichment builds the shared open-data enricher from every configured
// source, or (nil, false) when none is. Registration order is precedence:
// local-file sources first (most precise, no egress — air-gap friendly), the
// Team Cymru DNS fallback after them, and PeeringDB last because it keys on
// the ASN Cymru resolves. A configured source whose local data cannot be
// loaded is registered unavailable — visible in GET /v1/threat/intel/status
// with the load error — and the control plane keeps serving (open data
// degrades gracefully, docs/guardrails.md G7-10).
func BuildEnrichment(cfg *config.Config, log *slog.Logger) (*opendata.Enricher, bool) {
	if !cfg.FlowEnrichASN && cfg.FlowEnrichGeoDB == "" && cfg.FlowEnrichRIRDir == "" && !cfg.FlowEnrichIXP && cfg.FlowEnrichASNFile == "" && cfg.FlowEnrichIXPrefixFile == "" && cfg.FlowEnrichIXMembershipFile == "" && cfg.FlowEnrichRPKIFile == "" && cfg.FlowEnrichIRRManifest == "" && cfg.FlowEnrichServiceFile == "" {
		return nil, false
	}
	en := opendata.NewEnricher(log, opendata.WithCacheMaxEntries(cfg.FlowEnrichCacheMax))
	registerRPKIEnrichment(en, cfg, log)
	if cfg.FlowEnrichIRRManifest != "" {
		index, err := opendata.LoadIRRIndex(context.Background(), cfg.FlowEnrichIRRManifest, time.Now(), cfg.FlowEnrichIRRMaxAge,
			cfg.FlowEnrichIRRReviewAge, int64(cfg.FlowEnrichIRRMemoryBytes), int64(cfg.FlowEnrichIRRWorkUnits))
		if err != nil {
			log.Warn("local IRR snapshot manifest unavailable")
			en.RegisterUnavailable(&opendata.IRRIndex{}, errors.New("local IRR snapshot manifest unavailable"))
		} else {
			en.Register(index)
			log.Info("local IRR snapshot manifest loaded")
		}
	}
	registerServiceRangeEnrichment(en, cfg, log)
	if cfg.FlowEnrichGeoDB != "" {
		if reader, err := opendata.OpenMMDB(cfg.FlowEnrichGeoDB); err != nil {
			log.Error("geo enrichment configured but unavailable", "error", err)
			en.RegisterUnavailable(opendata.NewGeo(nil), err)
		} else {
			en.Register(opendata.NewGeo(reader))
			log.Info("geo enrichment enabled", "source", "maxmind-geolite2")
		}
	}
	if cfg.FlowEnrichRIRDir != "" {
		if idx, files, err := opendata.LoadRIRDir(cfg.FlowEnrichRIRDir); err != nil {
			log.Error("RIR allocation enrichment configured but unavailable", "error", err)
			en.RegisterUnavailable(opendata.NewRIRAllocations(), err)
		} else {
			v4, v6 := idx.Size()
			en.Register(idx)
			log.Info("RIR allocation enrichment enabled", "source", "rir-stats",
				"files", files, "v4_ranges", v4, "v6_prefixes", v6)
		}
	}
	// ASN: a local ASN file supersedes the Team Cymru DNS lookup. When it is
	// configured we register the local-file source and do NOT register Cymru —
	// so no outbound DNS is issued even if PROBECTL_FLOW_ENRICH_ASN is also set
	// (air-gap: the whole ASN path is a local-file read, docs/guardrails.md
	// G7-2). A path that cannot be loaded registers "unavailable" for
	// visibility and the control plane keeps serving (G7-10).
	switch {
	case cfg.FlowEnrichASNFile != "":
		if idx, err := opendata.LoadASNFile(cfg.FlowEnrichASNFile); err != nil {
			log.Error("ASN enrichment configured but unavailable", "error", err)
			en.RegisterUnavailable(opendata.NewASNFile(), err)
		} else {
			en.Register(idx)
			log.Info("ASN enrichment enabled", "source", "asn-file", "prefixes", idx.Size())
		}
	case cfg.FlowEnrichASN:
		en.Register(opendata.NewCymru(net.DefaultResolver))
		log.Info("ASN enrichment enabled", "source", "team-cymru")
	}
	if cfg.FlowEnrichIXPrefixFile != "" {
		if idx, err := opendata.LoadPeeringDBIXPrefixes(context.Background(), cfg.FlowEnrichIXPrefixFile, cfg.FlowEnrichIXPrefixMaxAge, int64(cfg.FlowQueryMemoryBytes), time.Now()); err != nil {
			log.Error("IX prefix enrichment configured but unavailable", "error", err)
			en.RegisterUnavailable(&opendata.PeeringDBIXPrefixes{}, err)
		} else {
			en.Register(idx)
			log.Info("local IX prefix enrichment enabled", "source", "peeringdb-ix-prefix-file")
		}
	}
	if cfg.FlowEnrichIXMembershipFile != "" {
		if source, err := opendata.LoadPeeringDBIXMemberships(context.Background(), cfg.FlowEnrichIXMembershipFile, cfg.FlowEnrichIXMembershipMaxAge, int64(cfg.FlowQueryMemoryBytes), time.Now()); err != nil {
			log.Error("IX membership enrichment configured but unavailable", "error", err)
			en.RegisterUnavailable(&opendata.PeeringDBIXMemberships{}, err)
		} else {
			en.Register(source)
			log.Info("local IX membership source enabled", "source", "peeringdb-ix-membership-file")
		}
	}
	if cfg.FlowEnrichIXP {
		en.Register(opendata.NewPeeringDB(nil))
		log.Info("IXP enrichment enabled", "source", "peeringdb")
	}
	return en, true
}

// openDataOff answers a lookup on a deployment with no enrichment source.
type openDataOff struct {
	IP         string `json:"ip"`
	Configured bool   `json:"configured"`
	Detail     string `json:"detail"`
}

// handleOpenDataEnrichment serves GET /v1/opendata/enrichment?ip=<addr> — the
// full open-data context for one IP (ASN, geo, RIR allocation, IXP presence)
// with per-source provenance. The payload is shared public-dataset context
// about a public address; no tenant-owned data appears in it. Lookups go
// through the shared cache, identical to the flow ingest path.
func (s *Server) handleOpenDataEnrichment(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.principalTenant(r); err != nil {
		return err
	}
	ip := r.URL.Query().Get("ip")
	if _, err := netip.ParseAddr(ip); err != nil {
		return apierror.BadRequest("ip must be a valid IPv4 or IPv6 address")
	}
	if !s.openDataEnricher.Active() {
		// Off by choice is not an outage: there is nothing to retry (DPR-1105).
		writeJSON(w, http.StatusOK, openDataOff{IP: ip, Detail: "No public data source that describes addresses is turned on. An administrator turns on the names of networks under Admin, Public data; an operator can set a PROBECTL_FLOW_ENRICH_* source."})
		return nil
	}
	e, err := s.openDataEnricher.Enrich(r.Context(), ip)
	if err != nil {
		return apierror.BadRequest("ip must be a valid IPv4 or IPv6 address")
	}
	writeJSON(w, http.StatusOK, e)
	return nil
}
