// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// originVerdict judges one announcement against the signed route origins: "valid",
// "invalid", "not_found", or "unknown" when there is no current list.
func originVerdict(ctx context.Context, list opendata.RPKISnapshot, prefix netip.Prefix, asn uint32) string {
	const budget = 1 << 20
	verdict, _, err := list.Validate(ctx, prefix, &asn, budget, budget)
	if err != nil {
		return "unknown"
	}
	return verdict
}

// signedFor returns the signed route origins that an announcement breaks: whom they allow to announce the network, and up
// to which length. It is empty for one that breaks none.
func signedFor(ctx context.Context, list opendata.RPKISnapshot, prefix netip.Prefix, asn uint32) []opendata.RPKIVRP {
	const budget = 1 << 20
	verdict, covering, err := list.Validate(ctx, prefix, &asn, budget, budget)
	if err != nil || verdict != "invalid" {
		return nil
	}
	return covering
}

// signedText writes them for a person: "AS64510 up to /24, or nobody".
func signedText(allowed []opendata.RPKIVRP) string {
	var words []string
	for _, a := range allowed {
		word := fmt.Sprintf("AS%d up to /%d", a.ASN, a.MaxLength)
		if a.ASN == 0 { // RFC 6483: a network that nobody may announce
			word = "nobody"
		}
		if !slices.Contains(words, word) {
			words = append(words, word)
		}
	}
	return listed(words, maxNamed)
}

// originFindings says what is wrong with who announces a watched prefix at this point: a
// network that is not among the expected ones, for the prefix or a part of it, and an
// announcement that breaks the signed route origins. What was known before keeps the time it
// began, and what another collector saw stays as it is.
func originFindings(ctx context.Context, monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation, list opendata.RPKISnapshot) []store.BGPOriginFinding {
	out := []store.BGPOriginFinding{}
	for _, known := range monitor.Findings {
		if known.Collector != point.Collector {
			out = append(out, known)
		}
	}
	add := func(kind string, prefix netip.Prefix, origin bgp.PublicVisibilityOrigin) {
		found := store.BGPOriginFinding{Kind: kind, Prefix: prefix, ASN: origin.ASN, Collector: point.Collector, Peers: origin.Peers, Since: point.ObservedAt}
		for _, known := range monitor.Findings {
			if known.Kind != kind || known.Prefix != prefix || known.ASN != origin.ASN {
				continue
			}
			found.Told = found.Told || known.Told
			if known.Since.Before(found.Since) {
				found.Since = known.Since
			}
		}
		out = append(out, found)
	}
	judge := func(prefix netip.Prefix, origins []bgp.PublicVisibilityOrigin) {
		for _, origin := range origins {
			if len(monitor.ExpectedOrigins) > 0 && !slices.Contains(monitor.ExpectedOrigins, origin.ASN) {
				add(store.BGPUnexpectedOrigin, prefix, origin)
				continue
			}
			if originVerdict(ctx, list, prefix, origin.ASN) == "invalid" {
				add(store.BGPRPKIInvalid, prefix, origin)
			}
		}
	}
	judge(monitor.Prefix, point.Counts.Origins)
	for _, smaller := range point.MoreSpecifics {
		judge(smaller.Prefix, smaller.Origins)
	}
	return out
}

// tellOriginFindings returns a signal for every finding that the monitor should report and
// has not yet, and marks it as told.
func tellOriginFindings(ctx context.Context, tenant tenancy.ID, monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation,
	findings []store.BGPOriginFinding, list opendata.RPKISnapshot) []incident.Signal {
	var out []incident.Signal
	for i := range findings {
		finding := &findings[i]
		wanted := monitor.AlertOnOrigin
		if finding.Kind == store.BGPRPKIInvalid {
			wanted = monitor.AlertOnRPKIInvalid
		}
		if !wanted || finding.Told || finding.Collector != point.Collector {
			continue
		}
		finding.Told = true
		out = append(out, originFindingSignal(tenant, monitor, point, *finding, originVerdict(ctx, list, finding.Prefix, finding.ASN)))
	}
	return out
}

// endedFindings returns the end of every finding that was reported and that this point does not show any more.
func endedFindings(tenant tenancy.ID, monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation, findings []store.BGPOriginFinding) []incident.Signal {
	var out []incident.Signal
	for _, known := range monitor.Findings {
		if !known.Told || known.Collector != point.Collector || slices.ContainsFunc(findings, func(f store.BGPOriginFinding) bool { return findingKey(f) == findingKey(known) }) {
			continue
		}
		out = append(out, incident.Signal{TenantID: tenant.String(), Plane: "bgp", Kind: "bgp.over", Severity: incident.SeverityInfo, Ends: true,
			Title: fmt.Sprintf("AS%d no longer announces %s", known.ASN, known.Prefix), Summary: "No network at " + point.Collector + " sees it any more.",
			Target: monitor.Prefix.String(), Prefix: known.Prefix.String(), OccurredAt: point.ObservedAt,
			Attributes: map[string]string{incident.FindingAttribute: findingKey(known), "collector": point.Collector, "probectl.bgp.visibility.monitor_id": monitor.ID}})
	}
	return out
}

func originFindingSignal(tenant tenancy.ID, monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation, finding store.BGPOriginFinding, verdict string) incident.Signal {
	what := finding.Prefix.String()
	if finding.Prefix != monitor.Prefix {
		what += ", a part of your " + monitor.Prefix.String()
	}
	kind, severity, title := "bgp.possible_hijack", incident.SeverityCritical, fmt.Sprintf("AS%d announces %s", finding.ASN, what)
	if finding.Kind == store.BGPRPKIInvalid {
		kind, severity, title = "bgp.rpki_invalid", incident.SeverityWarning, fmt.Sprintf("AS%d announces %s against its signed route origins (RPKI invalid)", finding.ASN, what)
	}
	return incident.Signal{TenantID: tenant.String(), Plane: "bgp", Kind: kind, Severity: severity, Title: title,
		Target: monitor.Prefix.String(), Prefix: finding.Prefix.String(), OccurredAt: point.ObservedAt,
		Attributes: map[string]string{
			incident.FindingAttribute:                findingKey(finding),
			"network.destination.prefix":             finding.Prefix.String(),
			"collector":                              point.Collector,
			"new_origin_asn":                         strconv.FormatUint(uint64(finding.ASN), 10),
			"expected_origins":                       joinASNs(monitor.ExpectedOrigins),
			"rpki_status":                            "RPKI_STATUS_" + rpkiStatusName(verdict),
			"probectl.bgp.visibility.monitor_id":     monitor.ID,
			"probectl.bgp.visibility.source":         point.Source,
			"probectl.bgp.visibility.collector":      point.Collector,
			"probectl.bgp.visibility.archive_sha256": point.ArchiveSHA256,
			"probectl.bgp.visibility.eligible_peers": strconv.Itoa(point.Counts.EligiblePeers),
			"probectl.bgp.visibility.visible_peers":  strconv.Itoa(finding.Peers),
			"probectl.bgp.visibility.since":          finding.Since.Format(time.RFC3339),
		}}
}

func rpkiStatusName(verdict string) string {
	switch verdict {
	case "valid":
		return "VALID"
	case "invalid":
		return "INVALID"
	case "not_found":
		return "NOT_FOUND"
	default:
		return "UNKNOWN"
	}
}
