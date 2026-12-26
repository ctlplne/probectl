// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// watchedRoutesMost bounds the routes of one router around all watched networks that one comparison looks at.
const watchedRoutesMost = 20_000

// RouterWatch compares what the tenants' own routers have with the networks that the tenants watch, and raises an
// incident for whoever asked for it.
type RouterWatch struct {
	pool     *pgxpool.Pool
	rpki     func() opendata.RPKISnapshot // the signed route origins, if there is a list
	window   time.Duration
	observer incident.Observer
	log      *slog.Logger
	now      func() time.Time
}

// NewRouterWatch builds the comparison. observer hears of the incidents that it raises.
func NewRouterWatch(pool *pgxpool.Pool, rpki func() opendata.RPKISnapshot, window time.Duration, observer incident.Observer, log *slog.Logger) *RouterWatch {
	return &RouterWatch{pool: pool, rpki: rpki, window: window, observer: observer, log: log, now: time.Now}
}

// WithRouterWatch lets the server compare what the tenants' own routers tell with the networks that they watch. observer
// hears of the incidents that this raises.
func (s *Server) WithRouterWatch(observer incident.Observer) *Server {
	s.routerWatch = NewRouterWatch(s.pool, func() opendata.RPKISnapshot { return s.openDataEnricher.RPKI(time.Now()) }, s.cfg.IncidentWindow, observer, s.log)
	return s
}

// RouterWatch is that comparison.
func (s *Server) RouterWatch() *RouterWatch { return s.routerWatch }

// toldIncident is an incident that a signal joined or opened, for the observer after the transaction.
type toldIncident struct {
	incident *incident.Incident
	opened   bool
}

func (w *RouterWatch) observe(ctx context.Context, tenant tenancy.ID, told []toldIncident) {
	if w.observer == nil {
		return
	}
	for _, t := range told {
		w.observer(tenancy.WithTenant(ctx, tenant), t.incident, t.opened)
	}
}

// watching is one comparison: what a router had around the watched networks before a transaction changed it.
type watching struct {
	watch    *RouterWatch
	monitors []store.BGPVisibilityMonitor
	before   []store.BGPRouterRoute
	because  bgp.RouterStatement // the neighbor that went down, if one did
}

// begin reads what a router has now around the watched networks. Until the end of the transaction nobody else
// compares anything for this tenant.
func (w *RouterWatch) begin(ctx context.Context, sc tenancy.Scope, router store.BGPRouter) (*watching, error) {
	out := &watching{watch: w}
	var err error
	if out.monitors, err = (store.BGPVisibility{}).ListMonitors(ctx, sc); err != nil || len(out.monitors) == 0 {
		return out, err
	}
	if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('bgp-visibility:'||$1::text,0))`, sc.Tenant.String()); err != nil {
		return nil, err
	}
	if out.monitors, err = (store.BGPVisibility{}).ListMonitors(ctx, sc); err != nil {
		return nil, err
	}
	out.before, err = out.routes(ctx, sc, router)
	return out, err
}

func (w *watching) routes(ctx context.Context, sc tenancy.Scope, router store.BGPRouter) ([]store.BGPRouterRoute, error) {
	prefixes := make([]netip.Prefix, len(w.monitors))
	for i, m := range w.monitors {
		prefixes[i] = m.Prefix
	}
	return (store.BGPRouters{}).Around(ctx, sc, router.ID, prefixes, watchedRoutesMost)
}

// about says whether a route is one to a watched network, or to a part of one.
func (w *watching) about(prefix netip.Prefix) bool {
	return slices.ContainsFunc(w.monitors, func(m store.BGPVisibilityMonitor) bool { return within(m.Prefix, prefix) })
}

func within(network, part netip.Prefix) bool {
	return network.Bits() <= part.Bits() && network.Contains(part.Addr())
}

// finish compares with what the router has now. It keeps what changed in the history of each watch, brings the findings
// of the watch up to date, and raises or ends what the watch should tell.
func (w *watching) finish(ctx context.Context, sc tenancy.Scope, router store.BGPRouter, now time.Time) ([]toldIncident, error) {
	if len(w.monitors) == 0 {
		return nil, nil
	}
	after, err := w.routes(ctx, sc, router)
	if err != nil {
		return nil, err
	}
	list := w.watch.rpki()
	var signals []incident.Signal
	for _, monitor := range w.monitors {
		inside := func(routes []store.BGPRouterRoute) []store.BGPRouterRoute {
			return slices.DeleteFunc(slices.Clone(routes), func(r store.BGPRouterRoute) bool { return !within(monitor.Prefix, r.Prefix) })
		}
		look := routerLook{tenant: sc.Tenant, monitor: monitor, router: router, before: inside(w.before), after: inside(after), list: list, because: w.because, now: now}
		if err := (store.BGPVisibility{}).RecordRouter(ctx, sc, monitor, router, look.changes(), now); err != nil {
			return nil, err
		}
		findings, said := look.judge(ctx)
		if !reflect.DeepEqual(findings, monitor.Findings) {
			if err := (store.BGPVisibility{}).SetLook(ctx, sc, monitor.ID, findings, monitor.Nearby); err != nil {
				return nil, err
			}
		}
		signals = append(signals, said...)
	}
	return w.watch.raise(ctx, sc, signals)
}

// raise brings signals to the tenant's incidents, within the caller's transaction.
func (w *RouterWatch) raise(ctx context.Context, sc tenancy.Scope, signals []incident.Signal) ([]toldIncident, error) {
	if len(signals) == 0 {
		return nil, nil
	}
	if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('incident:'||$1::text,0))`, sc.Tenant.String()); err != nil {
		return nil, err
	}
	var told []toldIncident
	opened := false
	correlator := incident.NewCorrelator(pgIncidentTxStore{scope: sc}, w.window, w.log,
		incident.WithObserver(func(_ context.Context, _ *incident.Incident, isNew bool) { opened = isNew }))
	for _, signal := range signals {
		found, err := correlator.Ingest(ctx, signal)
		if err != nil {
			return nil, err
		}
		if found == nil { // the end of something whose incident somebody closed already
			continue
		}
		if found.TenantID != sc.Tenant.String() {
			return nil, tenancy.ErrNoTenant
		}
		told = append(told, toldIncident{found, opened})
		if err := audit.TenantRecord(ctx, sc, "system", "bgp.router.alert", signal.Attributes[routerIDAttr],
			map[string]any{"incident_id": found.ID, "kind": signal.Kind, "prefix": signal.Prefix}); err != nil {
			return nil, err
		}
	}
	return told, nil
}

const routerIDAttr = "probectl.bgp.router_id"

// routerLook is one watched network as one router sees it, before and after.
type routerLook struct {
	tenant        tenancy.ID
	monitor       store.BGPVisibilityMonitor
	router        store.BGPRouter
	before, after []store.BGPRouterRoute
	list          opendata.RPKISnapshot
	because       bgp.RouterStatement
	now           time.Time
}

// routerCollector is how a finding names the router that saw it, where one of a public table names the collector.
func routerCollector(id string) string { return "router/" + id }

// judge says what is wrong with the routes to a watched network, and what there is to tell. What other routers and the
// public tables found stays as it is.
func (l routerLook) judge(ctx context.Context) ([]store.BGPOriginFinding, []incident.Signal) {
	mine := routerCollector(l.router.ID)
	var out, known []store.BGPOriginFinding
	for _, f := range l.monitor.Findings {
		if f.Collector == mine {
			known = append(known, f)
		} else {
			out = append(out, f)
		}
	}
	if out == nil {
		out = []store.BGPOriginFinding{}
	}
	var signals []incident.Signal
	for _, f := range l.findings(ctx) {
		if i := slices.IndexFunc(known, func(k store.BGPOriginFinding) bool { return k.Kind == f.Kind && k.Prefix == f.Prefix && k.ASN == f.ASN }); i >= 0 {
			f.Told, f.Since = known[i].Told, known[i].Since
			known = slices.Delete(known, i, i+1)
		}
		if !f.Told && l.wanted(f.Kind) {
			f.Told = true
			signals = append(signals, l.signal(ctx, f))
		}
		out = append(out, f)
	}
	for _, f := range known {
		if f.Told {
			signals = append(signals, l.end(f))
		}
	}
	if signal, changed := l.newWay(); changed && l.monitor.AlertOnPath {
		signals = append(signals, signal)
	}
	return out, signals
}

func (l routerLook) wanted(kind string) bool {
	switch kind {
	case store.BGPUnexpectedOrigin:
		return l.monitor.AlertOnOrigin
	case store.BGPRPKIInvalid:
		return l.monitor.AlertOnRPKIInvalid
	default:
		return l.monitor.AlertOnLoss
	}
}

// findings are the networks that announce a watched network and should not, and a route that is gone.
func (l routerLook) findings(ctx context.Context) []store.BGPOriginFinding {
	var out []store.BGPOriginFinding
	for _, r := range l.after {
		if r.Origin == 0 { // the path names several networks at its end, and any of them may be the one
			continue
		}
		kind := ""
		switch {
		case len(l.monitor.ExpectedOrigins) > 0 && !slices.Contains(l.monitor.ExpectedOrigins, r.Origin):
			kind = store.BGPUnexpectedOrigin
		case originVerdict(ctx, l.list, r.Prefix, r.Origin) == "invalid":
			kind = store.BGPRPKIInvalid
		default:
			continue
		}
		f := store.BGPOriginFinding{Kind: kind, Prefix: r.Prefix, ASN: r.Origin, Collector: routerCollector(l.router.ID), Router: l.router.Name, Since: r.Since}
		if i := slices.IndexFunc(out, func(o store.BGPOriginFinding) bool {
			return o.Kind == kind && o.Prefix == r.Prefix && o.ASN == r.Origin
		}); i >= 0 {
			if r.Since.Before(out[i].Since) {
				out[i].Since = r.Since
			}
			continue
		}
		f.Peers = len(neighborsWith(l.after, r.Prefix, r.Origin))
		out = append(out, f)
	}
	exact := func(r store.BGPRouterRoute) bool { return r.Prefix == l.monitor.Prefix }
	has, had := slices.ContainsFunc(l.after, exact), slices.ContainsFunc(l.before, exact)
	was := slices.ContainsFunc(l.monitor.Findings, func(f store.BGPOriginFinding) bool {
		return f.Kind == store.BGPNoRoute && f.Collector == routerCollector(l.router.ID)
	})
	if !has && (had || was) {
		out = append(out, store.BGPOriginFinding{Kind: store.BGPNoRoute, Prefix: l.monitor.Prefix, Collector: routerCollector(l.router.ID), Router: l.router.Name, Since: l.now})
	}
	return out
}

// neighborsWith are the neighbors that give a router a route that one network announces.
func neighborsWith(routes []store.BGPRouterRoute, prefix netip.Prefix, origin uint32) []store.BGPRouterRoute {
	var out []store.BGPRouterRoute
	for _, r := range routes {
		if r.Prefix == prefix && r.Origin == origin && r.Neighbor != "" &&
			!slices.ContainsFunc(out, func(o store.BGPRouterRoute) bool { return o.Neighbor == r.Neighbor && o.Table == r.Table }) {
			out = append(out, r)
		}
	}
	return out
}

// uses says whether a router chose a route itself, and whether it told what it chose for that network.
func uses(routes []store.BGPRouterRoute, prefix netip.Prefix, origin uint32) (chosen, tells bool) {
	for _, r := range routes {
		if r.View == store.RouteChosen && r.Prefix == prefix {
			tells = true
			chosen = chosen || r.Origin == origin
		}
	}
	return chosen, tells
}

// onlyWay says whether a router that does not tell its choice has nothing to choose from: it accepted the route, and
// knows no other one for exactly this network. A route to a larger network never wins over it.
func onlyWay(routes []store.BGPRouterRoute, prefix netip.Prefix, origin uint32) bool {
	accepted := false
	for _, r := range routes {
		if r.Prefix != prefix {
			continue
		}
		if r.Origin != origin {
			return false
		}
		accepted = accepted || r.View == store.RouteAccepted
	}
	return accepted
}

// hears says from whom a router has a route, and whether it uses it.
func (l routerLook) hears(prefix netip.Prefix, origin uint32) string {
	var from []string
	path := []uint32(nil)
	for _, r := range neighborsWith(l.after, prefix, origin) {
		from = append(from, fmt.Sprintf("AS%d (%s)", r.NeighborASN, r.Neighbor))
		if path == nil || len(r.Path) < len(path) {
			path = r.Path
		}
	}
	chosen, tells := uses(l.after, prefix, origin)
	said := l.router.Name + " announces it itself"
	if len(from) > 0 {
		said = fmt.Sprintf("%s hears it from %s, by way of %s", l.router.Name, listed(from, maxNamed), asPathText(path))
		switch {
		case chosen:
			said += ", and sends its own traffic there"
		case tells:
			said += ", and does not use it"
		case onlyWay(l.after, prefix, origin):
			said += ". It accepts it and has no other route to exactly this network, so its own traffic goes there"
		default:
			said += ". It does not say whether it uses it"
		}
	}
	return said + "."
}

func findingKey(f store.BGPOriginFinding) string {
	return strings.Join([]string{f.Kind, f.Prefix.String(), strconv.FormatUint(uint64(f.ASN), 10), f.Collector}, "|")
}

func (l routerLook) signal(ctx context.Context, f store.BGPOriginFinding) incident.Signal {
	verdict := originVerdict(ctx, l.list, f.Prefix, f.ASN)
	what := f.Prefix.String()
	if f.Prefix != l.monitor.Prefix {
		what += ", a part of your " + l.monitor.Prefix.String()
	}
	out := incident.Signal{TenantID: l.tenant.String(), Plane: "bgp", Severity: incident.SeverityCritical, Target: l.monitor.Prefix.String(), Prefix: f.Prefix.String(),
		OccurredAt: l.now, Attributes: map[string]string{
			incident.FindingAttribute:            findingKey(f),
			"network.destination.prefix":         f.Prefix.String(),
			"collector":                          l.router.Name,
			"expected_origins":                   joinASNs(l.monitor.ExpectedOrigins),
			"probectl.bgp.router":                l.router.Name,
			routerIDAttr:                         l.router.ID,
			"probectl.bgp.visibility.monitor_id": l.monitor.ID,
			"probectl.bgp.visibility.since":      f.Since.Format(time.RFC3339),
		}}
	if f.Kind == store.BGPNoRoute {
		out.Kind, out.Title = "bgp.visibility_lost", fmt.Sprintf("%s has no route to %s any more", l.router.Name, f.Prefix)
		out.Summary = l.lastWay()
		return out
	}
	out.Attributes["new_origin_asn"] = strconv.FormatUint(uint64(f.ASN), 10)
	out.Attributes["rpki_status"] = "RPKI_STATUS_" + rpkiStatusName(verdict)
	if from := neighborsWith(l.after, f.Prefix, f.ASN); len(from) > 0 {
		out.Attributes["new_as_path"] = joinASNs(from[0].Path)
		out.Attributes["peer_asn"], out.Attributes["peer_address"] = strconv.FormatUint(uint64(from[0].NeighborASN), 10), from[0].Neighbor
	}
	out.Summary = l.hears(f.Prefix, f.ASN)
	out.Kind, out.Title = "bgp.possible_hijack", fmt.Sprintf("AS%d announces %s", f.ASN, what)
	switch {
	case f.Kind == store.BGPRPKIInvalid:
		out.Kind, out.Severity = "bgp.rpki_invalid", incident.SeverityWarning
		out.Title += " against its signed route origins (RPKI invalid)"
	case verdict == "invalid":
		out.Summary += " It also breaks the signed route origins (RPKI invalid)."
	}
	if allowed := signedFor(ctx, l.list, f.Prefix, f.ASN); len(allowed) > 0 {
		out.Summary += " They allow " + signedText(allowed) + "."
		out.Attributes["probectl.bgp.signed_origins"] = signedText(allowed)
	}
	return out
}

// lastWay says which route is gone, and why if the router told.
func (l routerLook) lastWay() string {
	said := ""
	for _, r := range l.before {
		if r.Prefix == l.monitor.Prefix && r.Neighbor != "" {
			said = fmt.Sprintf("The last one came from AS%d (%s), by way of %s.", r.NeighborASN, r.Neighbor, asPathText(r.Path))
		}
	}
	if n := l.because.Neighbor; l.because.Kind == bgp.NeighborDown && !n.Itself() {
		said = strings.TrimSpace(fmt.Sprintf("%s The session with AS%d (%s) ended: %s.", said, n.ASN, n.Address, downInWords(l.because.Reason)))
	}
	return cmp.Or(said, "Nobody announces it to this router.")
}

// downInWords says why a session with a neighbor ended.
func downInWords(reason string) string {
	switch reason {
	case bgp.DownByRouter:
		return "the router closed it"
	case bgp.DownByNeighbor:
		return "the neighbor closed it"
	case bgp.DownHoldTime:
		return "nothing was heard from the neighbor for too long"
	case bgp.DownShutdown:
		return "somebody switched it off"
	case bgp.DownMaxPrefixes:
		return "the neighbor sent more routes than allowed"
	default:
		return "the router does not report it any more"
	}
}

func (l routerLook) end(f store.BGPOriginFinding) incident.Signal {
	out := incident.Signal{TenantID: l.tenant.String(), Plane: "bgp", Kind: "bgp.over", Severity: incident.SeverityInfo, Ends: true,
		Target: l.monitor.Prefix.String(), Prefix: f.Prefix.String(), OccurredAt: l.now,
		Attributes: map[string]string{incident.FindingAttribute: findingKey(f), "collector": l.router.Name, "probectl.bgp.router": l.router.Name, routerIDAttr: l.router.ID}}
	if f.Kind == store.BGPNoRoute {
		out.Title, out.Summary = fmt.Sprintf("%s has a route to %s again", l.router.Name, f.Prefix), orText(l.ways(l.after))
		return out
	}
	out.Title = fmt.Sprintf("AS%d no longer announces %s", f.ASN, f.Prefix)
	out.Summary = l.router.Name + " does not hear it any more."
	return out
}

// ways describes how a router reaches the watched network itself: its own choice if it tells that, or what each
// neighbor offers.
func (l routerLook) ways(routes []store.BGPRouterRoute) []string {
	var offers, chosen []string
	for _, r := range routes {
		if r.Prefix != l.monitor.Prefix || r.View == store.RouteAccepted && slices.ContainsFunc(routes, func(o store.BGPRouterRoute) bool {
			return o.View == store.RouteHeard && o.NeighborID == r.NeighborID && o.Prefix == r.Prefix
		}) {
			continue
		}
		path := cmp.Or(asPathText(r.Path), "its own network")
		if r.View == store.RouteChosen {
			chosen = append(chosen, path)
		} else {
			offers = append(offers, path)
		}
	}
	ways := chosen
	if len(ways) == 0 {
		ways = offers
	}
	slices.Sort(ways)
	return slices.Compact(ways)
}

func orText(ways []string) string { return strings.Join(ways, ", or ") }

// newWay tells that a router reaches the watched network another way than before.
func (l routerLook) newWay() (incident.Signal, bool) {
	was, is := l.ways(l.before), l.ways(l.after)
	if len(was) == 0 || len(is) == 0 || slices.Equal(was, is) {
		return incident.Signal{}, false
	}
	// Who reads it looks for what is different.
	var gone, came, stayed []string
	for _, w := range was {
		if slices.Contains(is, w) {
			stayed = append(stayed, w)
		} else {
			gone = append(gone, w)
		}
	}
	for _, w := range is {
		if !slices.Contains(was, w) {
			came = append(came, w)
		}
	}
	summary := fmt.Sprintf("It was %s, and is %s now.", orText(gone), orText(came))
	switch {
	case len(came) == 0:
		summary = fmt.Sprintf("%s is gone, and %s is left.", orText(gone), orText(stayed))
	case len(gone) == 0:
		summary = fmt.Sprintf("%s is new, beside %s.", orText(came), orText(stayed))
	case len(stayed) == 1:
		summary += fmt.Sprintf(" The other way, %s, is still there.", stayed[0])
	case len(stayed) > 1:
		summary += fmt.Sprintf(" The other ways, %s, are still there.", orText(stayed))
	}
	return incident.Signal{TenantID: l.tenant.String(), Plane: "bgp", Kind: "bgp.path_change", Severity: incident.SeverityWarning,
		Title: fmt.Sprintf("The way from %s to %s changed", l.router.Name, l.monitor.Prefix), Summary: summary,
		Target: l.monitor.Prefix.String(), Prefix: l.monitor.Prefix.String(), OccurredAt: l.now,
		Attributes: map[string]string{"network.destination.prefix": l.monitor.Prefix.String(), "collector": l.router.Name, "probectl.bgp.router": l.router.Name,
			routerIDAttr: l.router.ID, "probectl.bgp.visibility.monitor_id": l.monitor.ID, "old_way": orText(was), "new_way": orText(is)}}, true
}

// changes are what happened to the routes to a watched network, for its history. A neighbor that a router reports before
// and after its rules counts once, as it was heard.
func (l routerLook) changes() []store.BGPRouterChange {
	type key struct {
		neighbor int32
		view     string
		prefix   netip.Prefix
		pathID   uint32
	}
	index := func(routes []store.BGPRouterRoute) map[key]store.BGPRouterRoute {
		out := make(map[key]store.BGPRouterRoute, len(routes))
		for _, r := range routes {
			out[key{r.NeighborID, r.View, r.Prefix, r.PathID}] = r
		}
		for k := range out {
			if heard := (key{k.neighbor, store.RouteHeard, k.prefix, k.pathID}); k.view == store.RouteAccepted {
				if _, twice := out[heard]; twice {
					delete(out, k)
				}
			}
		}
		return out
	}
	before, after := index(l.before), index(l.after)
	var out []store.BGPRouterChange
	for k, r := range after {
		was, had := before[k]
		switch {
		case !had:
			out = append(out, store.BGPRouterChange{Current: &r})
		case !slices.Equal(was.Path, r.Path) || was.NextHop != r.NextHop:
			out = append(out, store.BGPRouterChange{Previous: &was, Current: &r})
		}
	}
	for k, r := range before {
		if _, has := after[k]; !has {
			reason := ""
			if l.because.Kind == bgp.NeighborDown {
				reason = l.because.Reason
			}
			out = append(out, store.BGPRouterChange{Previous: &r, Reason: reason})
		}
	}
	slices.SortFunc(out, func(a, b store.BGPRouterChange) int { return a.Compare(b) })
	return out
}
