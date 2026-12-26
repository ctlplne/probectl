// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// What the links to transit providers and peers cost: the tenant says what it pays for each,
// and the polled rate of the interface says for how much. Prices have the permissions of the
// recorded agreements, which keep them from people who may only read traffic.

func (s *Server) costLinkRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/cost/links", s.handleListCostLinks, permFlowAgreementsRead},
		{http.MethodPost, "/v1/cost/links", s.handleCreateCostLink, permFlowAgreementsWrite},
		{http.MethodPut, "/v1/cost/links/{id}", s.handleUpdateCostLink, permFlowAgreementsWrite},
		{http.MethodDelete, "/v1/cost/links/{id}", s.handleDeleteCostLink, permFlowAgreementsWrite},
	}
}

// costLinkMonth is what a link cost in one calendar month, as far as it was measured.
type costLinkMonth struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Direction is in or out, whichever was busier, because that is the one that is billed.
	Direction string `json:"direction"`
	cost.LinkBill
	// MeasuredShare is how much of the time has readings, from 0 to 1.
	MeasuredShare float64 `json:"measured_share"`
}

type costLinkView struct {
	store.CostLink
	DeviceName string         `json:"device_name,omitempty"`
	ThisMonth  *costLinkMonth `json:"this_month,omitempty"`
	LastMonth  *costLinkMonth `json:"last_month,omitempty"`
}

type costLinkRequest struct {
	Name    string `json:"name"`
	Device  string `json:"device"`
	IfName  string `json:"if_name"`
	IfIndex string `json:"if_index"`
	// SpeedMbps is what the line lets through; 0 leaves it at the speed of the port.
	SpeedMbps float64 `json:"speed_mbps"`
	cost.LinkTerms
	Currency string `json:"currency"`
}

var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

func (req costLinkRequest) link(id string) (store.CostLink, error) {
	l := store.CostLink{ID: id, Name: strings.TrimSpace(req.Name), Device: strings.TrimSpace(req.Device), IfName: strings.TrimSpace(req.IfName),
		IfIndex: strings.TrimSpace(req.IfIndex), SpeedMbps: req.SpeedMbps, LinkTerms: req.LinkTerms, Currency: strings.ToUpper(cmp.Or(strings.TrimSpace(req.Currency), "USD"))}
	switch {
	case l.Name == "" || utf8.RuneCountInString(l.Name) > 120:
		return l, apierror.Validation("give the link a name of at most 120 characters, such as the provider's")
	case l.Device == "" || len(l.Device) > 255 || l.IfName == "" && l.IfIndex == "" || len(l.IfName) > 255 || len(l.IfIndex) > 20:
		return l, apierror.Validation("say which interface it is: the device, and the interface's name or index")
	case !currencyCode.MatchString(l.Currency):
		return l, apierror.Validation("currency is a three-letter code, such as USD or EUR")
	}
	for what, amount := range map[string]float64{"speed_mbps": l.SpeedMbps, "price_per_mbps": l.PricePerMbps, "commit_mbps": l.CommitMbps, "monthly_fee": l.MonthlyFee} {
		if math.IsNaN(amount) || amount < 0 || amount > 1e9 {
			return l, apierror.Validation(what + " must be a number from 0 to a billion")
		}
	}
	return l, nil
}

func (s *Server) handleListCostLinks(w http.ResponseWriter, r *http.Request) error {
	views := []costLinkView{}
	release, err := s.beginQuery(w, r)
	if err != nil {
		return err
	}
	defer release()
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			links, err := (store.CostLinks{}).List(ctx, sc)
			for _, l := range links {
				views = append(views, costLinkView{CostLink: l})
			}
			return err
		}); err != nil {
			return err
		}
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	running, err := s.priceLinks(r.Context(), tenant, views, time.Now())
	if err != nil {
		s.log.Warn("cost of links: the metrics store did not answer", "tenant_id", tenant, "error", err.Error())
		return apierror.Unavailable("the metrics store did not answer; try again in a moment")
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": views, "metrics_running": running})
	return nil
}

// priceLinks adds to each link what it cost this month until now, and last month. It says
// whether this server keeps the rates to know that.
func (s *Server) priceLinks(ctx context.Context, tenant string, views []costLinkView, now time.Time) (bool, error) {
	if _, local := s.tsdbWriter.(promSnapshotter); !local && (s.tsdbWriter == nil || s.promUpstream == nil) {
		return false, nil
	}
	if len(views) == 0 {
		return true, nil
	}
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	if err := s.billLinks(ctx, tenant, views, start, now, func(v *costLinkView) **costLinkMonth { return &v.ThisMonth }); err != nil {
		return true, err
	}
	return true, s.billLinks(ctx, tenant, views, start.AddDate(0, -1, 0), start, func(v *costLinkView) **costLinkMonth { return &v.LastMonth })
}

// billLinks works out what each link cost between two moments from the busy rate of its
// interface.
func (s *Server) billLinks(ctx context.Context, tenant string, views []costLinkView, from, to time.Time, of func(*costLinkView) **costLinkMonth) error {
	window := to.Sub(from)
	if window < time.Hour {
		return nil // the month has only begun
	}
	for _, direction := range []string{"in", "out"} {
		sel := promapi.ForceTenant(promapi.Selector{Metric: deviceMetricPrefix + "if_" + direction + "_bits_per_second"}, tenant)
		var (
			rates []promapi.BusyRate
			err   error
		)
		if local, ok := s.tsdbWriter.(promSnapshotter); ok {
			rates, err = promapi.BusyRates(local.Snapshot(), sel, cost.LinkQuantile, to, window, 0)
		} else {
			rates, err = s.promUpstream.BusyRates(ctx, sel, cost.LinkQuantile, to, window)
		}
		if err != nil {
			return err
		}
		for i := range views {
			v := &views[i]
			for _, rate := range rates {
				l := rate.Labels
				if l["device"] != v.Device || l["if_name"] != v.IfName || v.IfName == "" && l["if_index"] != v.IfIndex {
					continue
				}
				v.DeviceName = cmp.Or(v.DeviceName, l["device_name"])
				bill, month := v.Bill(rate.Rate/1e6), of(v)
				if *month == nil || bill.UsedMbps > (*month).UsedMbps {
					*month = &costLinkMonth{From: from, To: to, Direction: direction, LinkBill: bill, MeasuredShare: min(1, rate.Measured.Seconds()/window.Seconds())}
				}
			}
		}
	}
	return nil
}

func (s *Server) handleCreateCostLink(w http.ResponseWriter, r *http.Request) error {
	return s.saveCostLink(w, r, "", http.StatusCreated, "cost.link_create")
}

func (s *Server) handleUpdateCostLink(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if !reportRequirementUUID(id) {
		return apierror.NotFound("link not found")
	}
	return s.saveCostLink(w, r, id, http.StatusOK, "cost.link_update")
}

func (s *Server) saveCostLink(w http.ResponseWriter, r *http.Request, id string, status int, action string) error {
	if s.pool == nil {
		return apierror.Unavailable("prices need the database")
	}
	var req costLinkRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	link, err := req.link(id)
	if err != nil {
		return err
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if link, err = (store.CostLinks{}).Save(ctx, sc, link); err != nil {
			return err
		}
		// The audit stream has other readers than the prices do.
		return s.recordAudit(ctx, sc, r, action, link.ID, map[string]any{"name": link.Name, "device": link.Device, "if_name": link.IfName})
	}); err != nil {
		return err
	}
	writeJSON(w, status, costLinkView{CostLink: link})
	return nil
}

func (s *Server) handleDeleteCostLink(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if !reportRequirementUUID(id) {
		return apierror.NotFound("link not found")
	}
	if s.pool == nil {
		return apierror.Unavailable("prices need the database")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		gone, err := (store.CostLinks{}).Delete(ctx, sc, id)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "cost.link_delete", gone.ID, map[string]any{"name": gone.Name})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
