// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package config

import (
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/ctlplne/probectl/internal/publicdata"
)

// loadPublicDataConfig reads who decides about the shared public data sources. A setting that
// names a source decides it, whichever way it points, and the console decides the rest.
func loadPublicDataConfig(l *loader, cfg *Config) {
	cfg.PublicDataConsole = l.boolean("PROBECTL_PUBLIC_DATA_CONSOLE", true)
	cfg.PublicDataDir = l.str("PROBECTL_PUBLIC_DATA_DIR", filepath.Join(os.TempDir(), "probectl-public-data"))
	if !filepath.IsAbs(cfg.PublicDataDir) {
		l.errf("PROBECTL_PUBLIC_DATA_DIR must be an absolute path")
	}
	cfg.BGPVisibilityFetch = l.boolean("PROBECTL_BGP_VISIBILITY_FETCH", false)
	cfg.RPKIListEnabled = l.boolean("PROBECTL_RPKI_LIST_ENABLED", false)
	cfg.RPKIListURL = l.str("PROBECTL_RPKI_LIST_URL", "https://rpki.cloudflare.com/rpki.json")
	if u, err := url.Parse(cfg.RPKIListURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		l.errf("PROBECTL_RPKI_LIST_URL must be an https address without credentials or a query")
	}
	cfg.RPKIListRefresh = l.dur("PROBECTL_RPKI_LIST_REFRESH", 2*time.Hour)
	if cfg.RPKIListRefresh < 10*time.Minute {
		l.errf("PROBECTL_RPKI_LIST_REFRESH must be at least 10m")
	}
	if cfg.RPKIListEnabled && cfg.FlowEnrichRPKIFile != "" {
		l.errf("PROBECTL_RPKI_LIST_ENABLED and PROBECTL_FLOW_ENRICH_RPKI_FILE are two sources of signed route origins; set one")
	}

	cfg.PublicDataFixed = map[publicdata.Source]bool{}
	for source, setting := range map[publicdata.Source]struct {
		keys []string
		on   bool
	}{
		publicdata.Networks: {[]string{"PROBECTL_FLOW_ENRICH_ASN", "PROBECTL_FLOW_ENRICH_ASN_FILE"}, cfg.FlowEnrichASN || cfg.FlowEnrichASNFile != ""},
		publicdata.Outages:  {[]string{"PROBECTL_OUTAGE_FEEDS_ENABLED"}, cfg.OutageFeedsEnabled},
		publicdata.Routes: {[]string{"PROBECTL_BGP_VISIBILITY_FETCH", "PROBECTL_BGP_VISIBILITY_CACHE_DIR", "PROBECTL_BGP_VISIBILITY_COLLECTORS"},
			cfg.BGPVisibilityFetch || cfg.BGPVisibilityCacheDir != "" || len(cfg.BGPVisibilityCollectors) > 0},
		publicdata.RouteOrigins: {[]string{"PROBECTL_RPKI_LIST_ENABLED", "PROBECTL_FLOW_ENRICH_RPKI_FILE"}, cfg.RPKIListEnabled || cfg.FlowEnrichRPKIFile != ""},
		publicdata.Threats:      {[]string{"PROBECTL_THREATINTEL_ENABLED"}, cfg.ThreatIntelEnabled},
	} {
		for _, key := range setting.keys {
			if l.getenv(key) != "" {
				cfg.PublicDataFixed[source] = setting.on
			}
		}
	}
}
