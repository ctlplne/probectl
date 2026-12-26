// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	routerWatchEvery = 30 * time.Second
	routerLookEvery  = 10 * time.Minute // the signed route origins change, and the routes may not
	routerSilentFor  = 3 * time.Minute  // a feed writes once a minute. The server that had this one is gone
	routerLostFor    = 5 * time.Minute  // a router that starts again is back by then
	neighborDownFor  = time.Minute
)

// Run looks after what no message of a router tells: that it fell silent, that a neighbor stays down, and that the
// signed route origins have changed or are too old. One replica does this at a time.
func (w *RouterWatch) Run(ctx context.Context) error {
	ticker := time.NewTicker(routerWatchEvery)
	defer ticker.Stop()
	var looked time.Time
	for {
		again := w.now().Sub(looked) >= routerLookEvery
		if again {
			looked = w.now()
		}
		if err := w.round(ctx, again); err != nil && ctx.Err() == nil {
			w.log.Warn("the routers of some tenants could not be looked after", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (w *RouterWatch) round(ctx context.Context, again bool) error {
	tenants, err := store.NewTenants(w.pool).List(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		err := w.lookAfter(ctx, tenancy.ID(tenant.ID), again)
		if again {
			err = errors.Join(err, w.ForgetUnheard(ctx, tenancy.ID(tenant.ID)), w.lookAtList(ctx, tenancy.ID(tenant.ID)))
		}
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
		}
	}
	return failed
}

// lookAfter does that for the routers of one tenant.
func (w *RouterWatch) lookAfter(ctx context.Context, tenant tenancy.ID, again bool) error {
	var told []toldIncident
	err := w.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		now := w.now().UTC()
		routers, err := (store.BGPRouters{}).Watched(ctx, sc, now.Add(-routerSilentFor))
		if err != nil || len(routers) == 0 {
			return err
		}
		var signals []incident.Signal
		tell := store.BGPRouterTold{Routers: map[string]bool{}, Neighbors: map[string]map[int32]bool{}}
		blind, err := w.blind(ctx, sc, routers, now)
		if err != nil {
			return err
		}
		for _, r := range routers {
			signals = append(signals, silence(sc.Tenant, r, now, blind, tell)...)
		}
		// The routers first and the incidents after them, as a feed does. The other way round, the two could wait for each other.
		if err := (store.BGPRouters{}).Told(ctx, sc, tell); err != nil {
			return err
		}
		told, err = w.raise(ctx, sc, signals)
		return err
	})
	if err != nil {
		return err
	}
	w.observe(ctx, tenant, told)
	if again {
		return w.Look(ctx, tenant, "")
	}
	return nil
}

// blind says whether somebody asked to hear about a network, and no router and no public table is left to watch it.
func (w *RouterWatch) blind(ctx context.Context, sc tenancy.Scope, routers []store.BGPWatchedRouter, now time.Time) (bool, error) {
	if slices.ContainsFunc(routers, func(r store.BGPWatchedRouter) bool { return r.ConnectedAt != nil }) {
		return false, nil
	}
	monitors, err := (store.BGPVisibility{}).ListMonitors(ctx, sc)
	if err != nil || !slices.ContainsFunc(monitors, store.BGPVisibilityMonitor.Tells) {
		return false, err
	}
	seen, err := (store.BGPVisibility{}).SeenSince(ctx, sc, now.Add(-time.Hour))
	return !seen, err
}

const (
	listFinding = "signed_origins"
	listMadeAt  = "probectl.bgp.list_made_at"
)

// lookAtList tells whoever watches for invalid routes that the list of signed route origins is too old, once for each
// such list. Nothing is compared meanwhile, and that would look like good news.
func (w *RouterWatch) lookAtList(ctx context.Context, tenant tenancy.ID) error {
	list := w.rpki()
	if !list.Enabled || list.ObservedAt.IsZero() {
		return nil
	}
	made := list.ObservedAt.UTC()
	var told []toldIncident
	err := w.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		told = nil
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		signal := incident.Signal{TenantID: tenant.String(), Plane: "bgp", Target: "signed route origins", OccurredAt: w.now().UTC(),
			Attributes: map[string]string{incident.FindingAttribute: listFinding, listMadeAt: made.Format(time.RFC3339)}}
		if list.Current {
			open, err := (store.Incidents{}).UnendedFindings(ctx, sc, incident.FindingAttribute, listFinding)
			if err != nil || len(open) == 0 {
				return err
			}
			signal.Kind, signal.Severity, signal.Ends = "bgp.over", incident.SeverityInfo, true
			signal.Title, signal.Summary = "The list of signed route origins is current again", "Routes are compared with it."
		} else {
			monitors, err := (store.BGPVisibility{}).ListMonitors(ctx, sc)
			if err != nil || !slices.ContainsFunc(monitors, func(m store.BGPVisibilityMonitor) bool { return m.AlertOnRPKIInvalid }) {
				return err
			}
			if known, err := (store.Incidents{}).HasSignal(ctx, sc, listMadeAt, made.Format(time.RFC3339)); err != nil || known {
				return err
			}
			signal.Kind, signal.Severity = "bgp.origins_old", incident.SeverityWarning
			signal.Title = "The list of signed route origins is too old"
			signal.Summary = "It was made " + made.Format("2 January, 15:04 MST") + ". Until a newer one is there, nobody hears of a route that breaks its signed origin."
		}
		var err error
		told, err = w.raise(ctx, sc, []incident.Signal{signal})
		return err
	})
	if err != nil {
		return err
	}
	w.observe(ctx, tenant, told)
	return nil
}

func (w *RouterWatch) inTenant(ctx context.Context, tenant tenancy.ID, do func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenant), w.pool, do)
}

// Look compares what the routers of a tenant have now with its watched networks, or with one of them. A watch that has
// not seen a router before keeps what it has as the beginning of its history.
func (w *RouterWatch) Look(ctx context.Context, tenant tenancy.ID, monitor string) error {
	var told []toldIncident
	err := w.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		told = nil
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) == 0 {
			return err
		}
		for _, router := range routers {
			looking, err := w.begin(ctx, sc, router)
			if err != nil {
				return err
			}
			if monitor != "" {
				if err := looking.only(ctx, sc, router, monitor); err != nil {
					return err
				}
			}
			found, err := looking.finish(ctx, sc, router, w.now().UTC())
			if err != nil {
				return err
			}
			told = append(told, found...)
		}
		return nil
	})
	if err != nil {
		return err
	}
	w.observe(ctx, tenant, told)
	return nil
}

// only narrows a comparison to one watch.
func (w *watching) only(ctx context.Context, sc tenancy.Scope, router store.BGPRouter, monitor string) error {
	for _, m := range w.monitors {
		if m.ID != monitor {
			continue
		}
		known, err := (store.BGPVisibility{}).KnowsRouter(ctx, sc, m.ID, router.Name)
		if !known {
			w.before = nil
		}
		w.monitors = []store.BGPVisibilityMonitor{m}
		return err
	}
	w.monitors = nil
	return nil
}

// silence says which routers and neighbors have been gone for long enough to tell, and which are back. It notes in told
// what it says. blind says that no router is left to watch the networks that somebody asked about.
func silence(tenant tenancy.ID, r store.BGPWatchedRouter, now time.Time, blind bool, told store.BGPRouterTold) []incident.Signal {
	var out []incident.Signal
	told.Neighbors[r.ID] = map[int32]bool{}
	signal := func(kind, finding, target, title, summary string, severity incident.Severity, ends bool) {
		if ends {
			kind, severity = "bgp.over", incident.SeverityInfo
		}
		out = append(out, incident.Signal{TenantID: tenant.String(), Plane: "bgp", Kind: kind, Severity: severity, Title: title, Summary: summary, Target: target,
			OccurredAt: now, Ends: ends, Attributes: map[string]string{incident.FindingAttribute: finding, "probectl.bgp.router": r.Name, routerIDAttr: r.ID}})
	}
	lost := "feed_lost|" + r.ID
	switch {
	case r.LossTold && r.ConnectedAt != nil:
		told.Routers[r.ID] = false
		signal("", lost, r.Name, r.Name+" tells its routes again", "The watch over your networks sees them again.", "", true)
	case !r.LossTold && r.ConnectedAt == nil && r.LostAt != nil && now.Sub(*r.LostAt) >= routerLostFor:
		told.Routers[r.ID] = true
		severity, what, first := incident.SeverityWarning, "the watch over your networks is blind there", "The agent "+r.Agent+" beside it is online: look at the router first."
		if blind {
			severity, what = incident.SeverityCritical, "nobody watches your networks now, and somebody else's announcement would raise no alarm"
		}
		if !r.AgentOnline {
			first = "The agent " + r.Agent + " beside it is offline: look at that first."
		}
		signal("bgp.feed_lost", lost, r.Name, r.Name+" does not tell its routes any more", fmt.Sprintf("Since %s nobody knows which routes it has, so %s. %s",
			r.LostAt.UTC().Format("2 January, 15:04 MST"), what, first), severity, false)
	}
	up := 0
	for _, n := range r.Neighbors {
		if n.Address != "" && n.UpSince != nil {
			up++
		}
	}
	for _, n := range r.Neighbors {
		who, finding := fmt.Sprintf("AS%d (%s)", n.ASN, n.Address), fmt.Sprintf("neighbor_down|%s|%d", r.ID, n.ID)
		target := strings.TrimSpace(r.Name + " " + n.Address)
		switch {
		case n.Address == "":
		case n.DownTold && n.UpSince != nil:
			told.Neighbors[r.ID][n.ID] = false
			signal("", finding, target, fmt.Sprintf("%s has its session with %s again", r.Name, who), "It is up since "+n.UpSince.UTC().Format("2 January, 15:04:05 MST")+".", "", true)
		case !n.DownTold && n.DownSince != nil && now.Sub(*n.DownSince) >= neighborDownFor && r.ConnectedAt != nil:
			told.Neighbors[r.ID][n.ID] = true
			severity, more := incident.SeverityWarning, fmt.Sprintf("%d other sessions of it are up.", up)
			switch up {
			case 0:
				severity, more = incident.SeverityCritical, "It has no other session."
			case 1:
				more = "One other session of it is up."
			}
			reason := downInWords(n.DownReason)
			signal("bgp.neighbor_down", finding, target, fmt.Sprintf("%s lost its session with %s", r.Name, who),
				strings.ToUpper(reason[:1])+reason[1:]+". "+more, severity, false)
		}
	}
	return out
}
