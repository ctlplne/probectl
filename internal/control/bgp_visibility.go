// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type saveBGPVisibilityMonitor struct {
	Prefix                    netip.Prefix `json:"prefix"`
	MinimumVisibleBasisPoints int          `json:"minimum_visible_basis_points"`
	AlertOnPartial            bool         `json:"alert_on_partial"`
	AlertOnLoss               bool         `json:"alert_on_loss"`
	ExpectedOrigins           []uint32     `json:"expected_origins"`
	AlertOnOrigin             bool         `json:"alert_on_origin"`
	AlertOnRPKIInvalid        bool         `json:"alert_on_rpki_invalid"`
	AlertOnPath               bool         `json:"alert_on_path"`
}

// watchedPrefix is a monitor with how its prefix looks right now.
type watchedPrefix struct {
	store.BGPVisibilityMonitor
	Latest  *store.BGPVisibilityObservation `json:"latest,omitempty"`
	Origins []watchedOrigin                 `json:"origins"`
	// Larger is the smallest route around the prefix. It carries a prefix that has no route
	// of its own.
	Larger *watchedRoute `json:"larger,omitempty"`
	// Smaller are the first of SmallerCount routes inside the prefix. SmallerMore says that
	// there are more than are counted.
	Smaller      []watchedRoute `json:"smaller"`
	SmallerCount int            `json:"smaller_count"`
	SmallerMore  bool           `json:"smaller_more"`
	// Routers are the tenant's own routers, with who announces the prefix to each of them.
	Routers []watchedAtRouter `json:"routers"`
}

// watchedAtRouter is a watched prefix as one of the tenant's own routers has it. Without origins it has no route, or it
// announces the prefix itself and does not tell.
type watchedAtRouter struct {
	RouterID  string          `json:"router_id"`
	Router    string          `json:"router"`
	Connected bool            `json:"connected"`
	TellsOwn  bool            `json:"tells_own"` // whether the router also tells of the networks that it announces itself
	Origins   []watchedOrigin `json:"origins"`
}

// watchedRoute is a route around a watched prefix or inside it.
type watchedRoute struct {
	Prefix  netip.Prefix    `json:"prefix"`
	Origins []watchedOrigin `json:"origins"`
}

// watchedOrigin is a network that announces the prefix, as of the latest look. RPKI is
// "valid", "invalid", "not_found", or "unknown" without a current list of signed origins.
type watchedOrigin struct {
	ASN   uint32 `json:"asn"`
	Name  string `json:"name,omitempty"`
	Peers int    `json:"peers"`
	RPKI  string `json:"rpki"`
}

type bgpVisibilityMonitors struct {
	Items []watchedPrefix `json:"items"`
}

// networkNamesBudget bounds how long an answer may wait for the names of networks.
const networkNamesBudget = 1500 * time.Millisecond

type bgpVisibilityHistory struct {
	Monitor        store.BGPVisibilityMonitor       `json:"monitor"`
	Items          []store.BGPVisibilityObservation `json:"items"`
	Coverage       string                           `json:"coverage"`
	EffectiveLimit int                              `json:"effective_limit"`
	NextCursor     string                           `json:"next_cursor,omitempty"`
}

type bgpVisibilityCursor struct {
	Monitor  string                      `json:"monitor"`
	Before   time.Time                   `json:"before"`
	Position store.BGPVisibilityPosition `json:"position"`
}

func parseBGPVisibilityHistory(id, before, cursor string) (bgpVisibilityCursor, error) {
	if cursor != "" {
		var out bgpVisibilityCursor
		if before != "" || len(cursor) > 512 {
			return out, apierror.Validation("provide a visibility cursor or a before timestamp")
		}
		body, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(body, &out) != nil || out.Monitor != id || out.Before.IsZero() || out.Position.ObservedAt.IsZero() {
			return out, apierror.Validation("invalid visibility cursor")
		}
		return out, nil
	}
	out := bgpVisibilityCursor{Monitor: id, Before: time.Now().UTC()}
	if before != "" {
		var err error
		out.Before, err = time.Parse(time.RFC3339Nano, before)
		if err != nil {
			return out, apierror.Validation("before must be an RFC 3339 timestamp")
		}
	}
	return out, nil
}

func (s *Server) handleListBGPVisibility(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("BGP visibility storage is unavailable")
	}
	var monitors []store.BGPVisibilityMonitor
	var latest map[string]store.BGPVisibilityObservation
	var own ownRoutes
	err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if monitors, err = (store.BGPVisibility{}).ListMonitors(ctx, sc); err != nil {
			return err
		}
		if latest, err = (store.BGPVisibility{}).Latest(ctx, sc); err != nil {
			return err
		}
		own, err = readOwnRoutes(ctx, sc, monitors)
		return err
	})
	if err != nil {
		return bgpVisibilityAPIError(err)
	}
	writeJSON(w, http.StatusOK, bgpVisibilityMonitors{Items: s.watchedPrefixes(r.Context(), monitors, latest, own)})
	return nil
}

// watchedPrefixes puts each monitor beside its latest look: who announces the prefix, what
// those networks are called and whether they may.
func (s *Server) watchedPrefixes(ctx context.Context, monitors []store.BGPVisibilityMonitor, latest map[string]store.BGPVisibilityObservation, own ownRoutes) []watchedPrefix {
	list := s.openDataEnricher.RPKI(time.Now())
	out := make([]watchedPrefix, 0, len(monitors))
	var announced [][]watchedOrigin
	judge := func(prefix netip.Prefix, origins []bgp.PublicVisibilityOrigin) []watchedOrigin {
		judged := make([]watchedOrigin, 0, len(origins))
		for _, origin := range origins {
			judged = append(judged, watchedOrigin{ASN: origin.ASN, Peers: origin.Peers, RPKI: originVerdict(ctx, list, prefix, origin.ASN)})
		}
		announced = append(announced, judged)
		return judged
	}
	for _, monitor := range monitors {
		item := watchedPrefix{BGPVisibilityMonitor: monitor, Origins: []watchedOrigin{}, Smaller: []watchedRoute{},
			SmallerCount: monitor.Nearby.SmallerCount, SmallerMore: monitor.Nearby.SmallerMore, Routers: own.to(ctx, monitor.Prefix, list)}
		for _, router := range item.Routers {
			announced = append(announced, router.Origins)
		}
		if point, ok := latest[monitor.ID]; ok {
			item.Latest = &point
			if point.Counts != nil {
				item.Origins = judge(monitor.Prefix, point.Counts.Origins)
			}
		}
		if larger := monitor.Nearby.Larger; larger != nil {
			item.Larger = &watchedRoute{Prefix: larger.Prefix, Origins: judge(larger.Prefix, larger.Origins)}
		}
		for _, smaller := range monitor.Nearby.Smaller {
			item.Smaller = append(item.Smaller, watchedRoute{Prefix: smaller.Prefix, Origins: judge(smaller.Prefix, smaller.Origins)})
		}
		out = append(out, item)
	}
	var asns []uint32
	for _, origins := range announced {
		for _, origin := range origins {
			asns = append(asns, origin.ASN)
		}
	}
	names := s.networkNames(ctx, asns)
	for _, origins := range announced {
		for i := range origins {
			origins[i].Name = names[origins[i].ASN]
		}
	}
	return out
}

// networkNames looks names up within a budget that a page does not feel.
func (s *Server) networkNames(ctx context.Context, asns []uint32) map[uint32]string {
	ctx, cancel := context.WithTimeout(ctx, networkNamesBudget)
	defer cancel()
	return s.openDataEnricher.NetworkNames(ctx, asns)
}

func (s *Server) handleSaveBGPVisibility(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("BGP visibility storage is unavailable")
	}
	var input saveBGPVisibilityMonitor
	if err := decodeJSONLimit(r, 4096, &input); err != nil {
		return err
	}
	var out store.BGPVisibilityMonitor
	err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		out, err = (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{
			Prefix: input.Prefix, MinimumVisibleBasisPoints: input.MinimumVisibleBasisPoints,
			AlertOnPartial: input.AlertOnPartial, AlertOnLoss: input.AlertOnLoss, ExpectedOrigins: input.ExpectedOrigins,
			AlertOnOrigin: input.AlertOnOrigin, AlertOnRPKIInvalid: input.AlertOnRPKIInvalid, AlertOnPath: input.AlertOnPath})
		return err
	})
	if err != nil {
		return bgpVisibilityAPIError(err)
	}
	s.publicRoutes.Load().Wake() // a new prefix is read now, not at the next minute
	if out, err = s.lookAtRouters(r, out); err != nil {
		return bgpVisibilityAPIError(err)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// lookAtRouters compares a watch that was just saved with what the tenant's own routers have, and returns it with what
// that found.
func (s *Server) lookAtRouters(r *http.Request, monitor store.BGPVisibilityMonitor) (store.BGPVisibilityMonitor, error) {
	if s.routerWatch == nil {
		return monitor, nil
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return monitor, err
	}
	if err := s.routerWatch.Look(r.Context(), tenancy.ID(tenant), monitor.ID); err != nil {
		return monitor, err
	}
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		monitor, err = store.BGPVisibilityMonitorInScope(ctx, sc, monitor.ID)
		return err
	})
	return monitor, err
}

func (s *Server) handleGetBGPVisibility(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("BGP visibility storage is unavailable")
	}
	limit, err := intParam(r, "limit", 100)
	if err != nil {
		return err
	}
	query := r.URL.Query()
	page, err := parseBGPVisibilityHistory(r.PathValue("id"), query.Get("before"), query.Get("cursor"))
	if err != nil {
		return err
	}
	var out bgpVisibilityHistory
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		out, err = readBGPVisibilityHistory(ctx, sc, page, limit)
		return err
	})
	if err != nil {
		return bgpVisibilityAPIError(err)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func readBGPVisibilityHistory(ctx context.Context, sc tenancy.Scope, page bgpVisibilityCursor, limit int) (bgpVisibilityHistory, error) {
	monitor, err := store.BGPVisibilityMonitorInScope(ctx, sc, page.Monitor)
	if err != nil {
		return bgpVisibilityHistory{}, err
	}
	var after *store.BGPVisibilityPosition
	if !page.Position.ObservedAt.IsZero() {
		after = &page.Position
	}
	items, more, err := (store.BGPVisibility{}).History(ctx, sc, page.Monitor, page.Before, after, limit)
	if err != nil {
		return bgpVisibilityHistory{}, err
	}
	out := bgpVisibilityHistory{Monitor: monitor, Items: items, Coverage: "no_retained_points", EffectiveLimit: limit}
	if len(items) > 0 {
		out.Coverage = "retained_points"
	}
	if more {
		last := items[len(items)-1]
		page.Position = store.BGPVisibilityPosition{ObservedAt: last.ObservedAt, Source: last.Source, Collector: last.Collector}
		body, err := json.Marshal(page)
		if err != nil {
			return bgpVisibilityHistory{}, err
		}
		out.NextCursor = base64.RawURLEncoding.EncodeToString(body)
	}
	return out, nil
}

func (s *Server) handleDeleteBGPVisibility(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("BGP visibility storage is unavailable")
	}
	err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.BGPVisibility{}).DeleteMonitor(ctx, sc, r.PathValue("id"))
	})
	if err != nil {
		return bgpVisibilityAPIError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func bgpVisibilityAPIError(err error) error {
	switch {
	case errors.Is(err, store.ErrBGPVisibilityMissing):
		return apierror.NotFound("BGP visibility monitor not found")
	case errors.Is(err, store.ErrBGPVisibilityInput):
		return apierror.Validation("invalid BGP visibility monitor or history selection")
	default:
		return err
	}
}
