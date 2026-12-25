// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The routers a tenant takes flow from (flow.SendersLink is the collector's
// side). A person adds a router by the address it sends from, with a name and a
// site; the tenant's flow collectors ask for the list and open their listeners to
// those addresses. Traffic then ranks by those names and sites.

const permFlowSendersCollect = flow.SendersPermission

// A collector that has not asked for this long no longer takes the console's list.
const sendersAskedRecently = 5 * time.Minute

// flowCollectorReport is what a flow collector last said about itself.
type flowCollectorReport struct {
	Addresses []string              `json:"addresses"`
	Listeners []flow.SenderListener `json:"listeners"`
	AskedAt   time.Time             `json:"asked_at"`
	// Senders is the list it was last given, so that only a change is audited.
	Senders []string `json:"senders"`
}

// flowCollectorView is where a router can send to.
type flowCollectorView struct {
	store.Collector
	Addresses []string              `json:"addresses"`
	Listeners []flow.SenderListener `json:"listeners"`
	// TakesList: it asks for the routers added in the console. One that does not
	// takes flow only from the addresses in its own file.
	TakesList bool `json:"takes_list"`
}

func (s *Server) handleListFlowSenders(w http.ResponseWriter, r *http.Request) error {
	items, collectors := []store.FlowSender{}, []flowCollectorView{}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			found, err := (store.FlowSenders{}).List(ctx, sc)
			if err != nil {
				return err
			}
			items = append(items, found...)
			known, err := (store.Collectors{}).List(ctx, sc, "flow")
			if err != nil {
				return err
			}
			for _, c := range known {
				collectors = append(collectors, viewFlowCollector(c, time.Now()))
			}
			return nil
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "collectors": collectors, "takes_collectors": s.takesCollectors()})
	return nil
}

// takesCollectors says whether a collector on another machine can pass anything on to this
// installation. With the bus in the control plane's own memory it cannot, whatever its settings are.
func (s *Server) takesCollectors() bool { return s.cfg == nil || s.cfg.BusMode != "memory" }

func viewFlowCollector(c store.Collector, now time.Time) flowCollectorView {
	view := flowCollectorView{Collector: c, Addresses: []string{}, Listeners: []flow.SenderListener{}}
	var report flowCollectorReport
	if len(c.Report) == 0 || json.Unmarshal(c.Report, &report) != nil {
		return view
	}
	view.Addresses = append(view.Addresses, report.Addresses...)
	view.Listeners = append(view.Listeners, report.Listeners...)
	view.TakesList = now.Sub(report.AskedAt) < sendersAskedRecently
	return view
}

// flowSenderAddress reads the address in the path: one router, never a range.
func flowSenderAddress(r *http.Request) (netip.Addr, error) {
	addr, err := flow.ParseSender(strings.TrimSpace(r.PathValue("address")))
	if err != nil {
		return netip.Addr{}, apierror.Validation("give the one IP address the router sends from, such as 192.0.2.1")
	}
	return addr, nil
}

func (s *Server) handleSaveFlowSender(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the list of routers needs the database")
	}
	address, err := flowSenderAddress(r)
	if err != nil {
		return err
	}
	var req struct {
		Name string `json:"name"`
		Site string `json:"site"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	req.Name, req.Site = strings.TrimSpace(req.Name), strings.TrimSpace(req.Site)
	if req.Name == "" {
		req.Name = address.String()
	}
	if utf8.RuneCountInString(req.Name) > 120 || utf8.RuneCountInString(req.Site) > 120 {
		return apierror.Validation("a name and a site have at most 120 characters")
	}
	var saved store.FlowSender
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		if saved, err = (store.FlowSenders{}).Save(ctx, sc, address, req.Name, req.Site); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "flow.sender_save", saved.Address, map[string]any{"name": saved.Name, "site": saved.Site})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, saved)
	return nil
}

func (s *Server) handleDeleteFlowSender(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the list of routers needs the database")
	}
	address, err := flowSenderAddress(r)
	if err != nil {
		return err
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		gone, err := (store.FlowSenders{}).Delete(ctx, sc, address)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "flow.sender_remove", gone.Address, map[string]any{"name": gone.Name, "site": gone.Site})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleFlowSendersWork is a collector's question: which routers may send to it.
// The token can ask nothing else. What it says about itself is shown to whoever
// sets up a router, so it is bounded like any input.
func (s *Server) handleFlowSendersWork(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("the list of routers needs the database")
	}
	var q flow.SendersQuestion
	if err := decodeJSON(r, &q); err != nil {
		return err
	}
	q.CollectorID = strings.TrimSpace(q.CollectorID)
	report, err := cleanFlowCollectorReport(q)
	if err != nil {
		return err
	}
	answer := flow.SendersAnswer{Senders: []string{}}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		senders, err := (store.FlowSenders{}).List(ctx, sc)
		if err != nil {
			return err
		}
		for _, one := range senders {
			answer.Senders = append(answer.Senders, one.Address)
		}
		slices.Sort(answer.Senders)
		report.Senders, report.AskedAt = answer.Senders, time.Now().UTC()
		before, found, err := (store.Collectors{}).Seen(ctx, sc, "flow", q.CollectorID, report)
		if err != nil {
			return err
		}
		if !found {
			return apierror.NotFound("not a flow collector of this tenant")
		}
		var last flowCollectorReport
		if json.Unmarshal(before, &last) == nil && slices.Equal(last.Senders, answer.Senders) {
			return nil // it asks every half minute; only a new list is worth a record
		}
		return s.recordAudit(ctx, sc, r, "flow.senders_collect", q.CollectorID, map[string]any{"routers": len(answer.Senders)})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, answer)
	return nil
}

func cleanFlowCollectorReport(q flow.SendersQuestion) (flowCollectorReport, error) {
	report := flowCollectorReport{Addresses: []string{}, Listeners: []flow.SenderListener{}}
	if q.CollectorID == "" || len(q.CollectorID) > 200 || len(q.Addresses) > 16 || len(q.Listeners) > 8 {
		return report, apierror.Validation("give the collector's ID, at most 16 addresses and at most 8 listeners")
	}
	for _, address := range q.Addresses {
		if address == "" || len(address) > 253 || strings.ContainsFunc(address, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return report, apierror.Validation("an address is an IP address or a host name")
		}
		report.Addresses = append(report.Addresses, address)
	}
	for _, listener := range q.Listeners {
		if listener.Port == 0 || !slices.Contains([]string{"netflow", "ipfix", "sflow"}, listener.Protocol) {
			return report, apierror.Validation("a listener has a port and is for netflow, ipfix or sflow")
		}
		report.Listeners = append(report.Listeners, listener)
	}
	return report, nil
}

// flowSites is what the tenant calls its routers: the names for a table of
// routers, and the site each one stands at for traffic by site. A router without
// a site goes by its name.
type flowSites struct {
	names map[string]string
	sites map[string]string
}

func (s *Server) flowSites(ctx context.Context, tenant string) (flowSites, error) {
	out := flowSites{names: map[string]string{}, sites: map[string]string{}}
	if s.pool == nil {
		return out, nil
	}
	err := s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		senders, err := (store.FlowSenders{}).List(ctx, sc)
		for _, one := range senders {
			out.names[one.Address], out.sites[one.Address] = one.Name, one.Site
			if one.Site == "" {
				out.sites[one.Address] = one.Name
			}
		}
		return err
	})
	return out, err
}

// usesSites reports whether a query needs to know where the routers stand.
func usesSites(q flowstore.TopQuery) bool {
	return q.By == flowstore.BySite || q.By == flowstore.ByExporter ||
		slices.ContainsFunc(q.Filters, func(f flowstore.Filter) bool { return f.Field == flowstore.FilterSite })
}

// describe says in words what a key stands for: a router's name, or the service
// that a port belongs to.
func (f flowSites) describe(by, key string) string {
	switch by {
	case flowstore.ByExporter:
		if f.names[key] != key {
			return f.names[key]
		}
	case flowstore.ByPort:
		return flow.ServiceName(key)
	}
	return ""
}
