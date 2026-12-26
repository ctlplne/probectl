// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

import (
	"net/url"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

// ToSignals maps a posture into threat-plane incident signals — one per finding —
// so the TLS/cert plane feeds the unified timeline + alerting (S16/S17), with the
// trustctl handoff carried in attributes. Returns nothing for a clean posture.
func ToSignals(tenantID string, p Posture) []incident.Signal {
	if len(p.Findings) == 0 {
		return nil
	}
	base := map[string]string{
		"tls.version":      p.TLSVersion,
		"tls.cipher.suite": p.Cipher, // ARCH-001: OTel standard name (was tls.cipher)
		"source":           p.Source,
	}
	if p.Leaf != nil {
		base["cert.subject"] = p.Leaf.Subject
		base["cert.issuer"] = p.Leaf.Issuer
		base["cert.not_after"] = p.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	if p.Handoff != nil && p.Handoff.URL != "" {
		base["trustctl.handoff_url"] = p.Handoff.URL
	}

	out := make([]incident.Signal, 0, len(p.Findings))
	for _, f := range p.Findings {
		attrs := make(map[string]string, len(base)+3)
		for k, v := range base {
			attrs[k] = v
		}
		// Threat-intel provenance (S28): a match carries its feed + confidence so
		// the analyst sees WHY it fired and can tune/suppress it (signal, not block).
		if f.Source != "" {
			attrs["intel.source"] = f.Source
			attrs["intel.confidence"] = strconv.Itoa(f.Confidence)
			if f.Type != "" {
				attrs["intel.type"] = f.Type
			}
			if f.Category != "" {
				attrs["intel.category"] = f.Category
			}
			if f.License != "" {
				attrs["intel.license"] = f.License
			}
			if f.Indicator != "" {
				attrs["intel.indicator"] = f.Indicator
			}
		}
		out = append(out, incident.Signal{
			TenantID:   tenantID,
			Plane:      "threat",
			Kind:       "tls." + string(f.Kind),
			Severity:   incident.Severity(f.Severity),
			Title:      siteOf(p.Target) + ": " + f.Message, // it may name an incident, and stand in the subject of a mail
			Summary:    seenAt(p),
			Target:     p.Target,
			Attributes: attrs,
			OccurredAt: p.ObservedAt,
		})
	}
	return out
}

// siteOf is the host of a target, as people call the site.
func siteOf(target string) string {
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return target
}

// seenAt says where a posture was seen, and which certificate stood there.
func seenAt(p Posture) string {
	where := "Seen at " + p.Target
	if p.Leaf != nil {
		where += ", with the certificate " + p.Leaf.Subject + " of " + p.Leaf.Issuer
	}
	return where + "."
}
