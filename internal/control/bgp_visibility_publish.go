// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func (s *Server) publishBGPVisibility(ctx context.Context, tenant tenancy.ID, id string, prefix netip.Prefix,
	point store.BGPVisibilityObservation, eligibleForAlert bool, window time.Duration, observer incident.Observer) error {
	if s.pool == nil || tenant == "" {
		return tenancy.ErrNoTenant
	}
	if bound, ok := tenancy.FromContext(ctx); ok && bound != tenant {
		return tenancy.ErrNoTenant
	}
	ctx = tenancy.WithSiloTableLock(tenancy.WithTenant(ctx, tenant))
	type outcome struct {
		incident *incident.Incident
		opened   bool
	}
	var emitted []outcome
	list := s.openDataEnricher.RPKI(time.Now())
	err := tenancy.InTenant(ctx, s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('bgp-visibility:'||$1::text,0))`, tenant.String()); err != nil {
			return err
		}
		monitor, err := store.BGPVisibilityMonitorInScope(ctx, sc, id)
		if errors.Is(err, store.ErrBGPVisibilityMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		if monitor.Prefix != prefix {
			return store.ErrBGPVisibilityInput
		}
		storage := store.BGPVisibility{}
		added, err := storage.Record(ctx, sc, id, point)
		if err != nil || !added || point.Counts == nil {
			return err
		}
		// A point from before the watch began, or one read late, says how things are. It is
		// no reason to tell anyone.
		tell := eligibleForAlert && !point.ObservedAt.Before(monitor.CreatedAt)
		findings := originFindings(ctx, monitor, point, list)
		signals := endedFindings(tenant, monitor, point, findings)
		if tell {
			signals = append(signals, tellOriginFindings(ctx, tenant, monitor, point, findings, list)...)
		}
		if nearby := nearbyRoutes(point); !slices.Equal(findings, monitor.Findings) || !reflect.DeepEqual(nearby, monitor.Nearby) {
			if err := storage.SetLook(ctx, sc, id, findings, nearby); err != nil {
				return err
			}
		}
		prior, err := storage.Previous(ctx, sc, id, point)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if kind := bgpVisibilityAlertKind(monitor, prior, point); kind != "" && tell {
				signals = append(signals, bgpVisibilityAlertSignal(tenant, monitor, point, kind))
			} else if !seenTooLittle(monitor, point) && (prior.Counts == nil || seenTooLittle(monitor, prior)) {
				signals = append(signals, bgpVisibilityAlertSignal(tenant, monitor, point, "bgp.over"))
			}
		}
		if len(signals) == 0 {
			return nil
		}
		if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('incident:'||$1::text,0))`, tenant.String()); err != nil {
			return err
		}
		var wasOpened bool
		correlator := incident.NewCorrelator(pgIncidentTxStore{scope: sc}, window, s.log,
			incident.WithObserver(func(_ context.Context, _ *incident.Incident, opened bool) { wasOpened = opened }))
		for _, signal := range signals {
			found, err := correlator.Ingest(ctx, signal)
			if err != nil {
				return err
			}
			if found == nil && signal.Ends { // nobody was told, or somebody closed the incident already
				continue
			}
			if found == nil || found.ID == "" || found.TenantID != tenant.String() {
				return store.ErrBGPVisibilityInput
			}
			emitted = append(emitted, outcome{found, wasOpened})
			if err := audit.TenantRecord(ctx, sc, "system", "bgp.visibility.alert", monitor.ID,
				map[string]any{"incident_id": found.ID, "kind": signal.Kind, "prefix": signal.Prefix, "archive_sha256": point.ArchiveSHA256}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || observer == nil {
		return err
	}
	for _, each := range emitted {
		observer(ctx, each.incident, each.opened)
	}
	return nil
}

// nearbyRoutes says what is around a prefix and inside it, which explains a prefix that has no
// route of its own.
func nearbyRoutes(point store.BGPVisibilityObservation) store.BGPNearbyRoutes {
	out := store.BGPNearbyRoutes{Larger: point.Covering, SmallerCount: len(point.MoreSpecifics), SmallerMore: point.TooManySpecifics}
	if out.SmallerCount > 0 {
		out.Smaller = point.MoreSpecifics[:min(out.SmallerCount, store.MaxBGPNearbyRoutes)]
	}
	return out
}

func bgpVisibilityAlertKind(monitor store.BGPVisibilityMonitor, prior, point store.BGPVisibilityObservation) string {
	if prior.Counts == nil || point.Counts == nil || prior.BaselineSHA256 != point.BaselineSHA256 ||
		prior.PolicyVersion != point.PolicyVersion || prior.Counts.EligiblePeers != point.Counts.EligiblePeers ||
		prior.Counts.VisiblePeers <= point.Counts.VisiblePeers {
		return ""
	}
	if point.Counts.VisiblePeers == 0 && monitor.AlertOnLoss {
		return "bgp.visibility_lost"
	}
	if point.Counts.VisiblePeers > 0 && monitor.AlertOnPartial {
		threshold := monitor.MinimumVisibleBasisPoints * point.Counts.EligiblePeers
		if prior.Counts.VisiblePeers*10000 >= threshold && point.Counts.VisiblePeers*10000 < threshold {
			return "bgp.visibility_partial"
		}
	}
	return ""
}

// seenTooLittle says whether a point is one that the monitor should report.
func seenTooLittle(monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation) bool {
	return point.Counts != nil && (monitor.AlertOnLoss && point.Counts.VisiblePeers == 0 ||
		monitor.AlertOnPartial && point.Counts.VisiblePeers*10000 < monitor.MinimumVisibleBasisPoints*point.Counts.EligiblePeers)
}

func bgpVisibilityAlertSignal(tenant tenancy.ID, monitor store.BGPVisibilityMonitor, point store.BGPVisibilityObservation, kind string) incident.Signal {
	title, severity := "BGP prefix visibility fell below its threshold", incident.SeverityWarning
	switch kind {
	case "bgp.visibility_lost":
		title, severity = "BGP prefix lost visibility at a public collector", incident.SeverityCritical
	case "bgp.over":
		title, severity = "The networks at a public collector see the prefix again", incident.SeverityInfo
	}
	prefix := monitor.Prefix.String()
	return incident.Signal{TenantID: tenant.String(), Plane: "bgp", Kind: kind, Severity: severity, Ends: kind == "bgp.over",
		Title: title, Target: prefix, Prefix: prefix, OccurredAt: point.ObservedAt,
		Attributes: map[string]string{
			incident.FindingAttribute:                 "visibility|" + monitor.ID + "|" + point.Collector,
			"network.destination.prefix":              prefix,
			"probectl.bgp.visibility.monitor_id":      monitor.ID,
			"probectl.bgp.visibility.source":          point.Source,
			"probectl.bgp.visibility.collector":       point.Collector,
			"probectl.bgp.visibility.baseline_sha256": point.BaselineSHA256,
			"probectl.bgp.visibility.archive_sha256":  point.ArchiveSHA256,
			"probectl.bgp.visibility.eligible_peers":  strconv.Itoa(point.Counts.EligiblePeers),
			"probectl.bgp.visibility.visible_peers":   strconv.Itoa(point.Counts.VisiblePeers),
			"probectl.bgp.visibility.policy":          point.PolicyVersion,
		}}
}
