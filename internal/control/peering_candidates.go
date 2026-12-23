// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

const (
	// peeringCandidateRead is how many networks each direction is ranked for before the two
	// are added up.
	peeringCandidateRead   = 200
	peeringDirectoryBudget = 12 * time.Second
)

// peeringCandidate is a network that the tenant exchanges traffic with.
type peeringCandidate struct {
	ASN      uint32 `json:"asn"`
	Name     string `json:"name"`
	BytesIn  uint64 `json:"bytes_in"`  // from that network to you
	BytesOut uint64 `json:"bytes_out"` // from you to that network
	// BitsPerSecond is the average of both directions over the window.
	BitsPerSecond float64 `json:"bits_per_second"`
	Policy        string  `json:"policy,omitempty"` // whether it says it peers: Open, Selective, Restrictive, No
	// Shared are the exchanges where you both are. Exchanges counts all of that network's.
	Shared    []opendata.Exchange `json:"shared"`
	Exchanges int                 `json:"exchanges"`
}

type peeringCandidateList struct {
	Items         []peeringCandidate `json:"items"`
	WindowSeconds int64              `json:"window_seconds"`
	// MeasuredSeconds is how much of the window the tenant's flows cover. Rates are averages
	// over that.
	MeasuredSeconds int64 `json:"measured_seconds"`
	// IngestRunning says whether any flow arrives. NetworksKnown says whether the flow names
	// networks at all: a router adds them, or the public names of networks do.
	IngestRunning bool `json:"ingest_running"`
	NetworksKnown bool `json:"networks_known"`
	// DirectoryOn says whether PeeringDB may be asked, DirectoryError why it did not answer.
	DirectoryOn    bool                `json:"directory_on"`
	DirectoryError string              `json:"directory_error,omitempty"`
	OwnASN         uint32              `json:"own_asn,omitempty"`
	OwnName        string              `json:"own_name,omitempty"`
	OwnExchanges   []opendata.Exchange `json:"own_exchanges"`
}

// peeringDirectoryOn reports whether PeeringDB may be asked: someone turned the public names of
// networks on in the console, or a setting on the server names PeeringDB.
func (s *Server) peeringDirectoryOn() bool {
	if s.cfg != nil && s.cfg.FlowEnrichIXP {
		return true
	}
	return s.publicData != nil && !s.publicData.Fixed(publicdata.Networks) && s.publicData.Switch(publicdata.Networks).On()
}

func parseASN(raw string) (uint32, error) {
	raw = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS")
	if raw == "" {
		return 0, nil
	}
	number, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || number == 0 {
		return 0, apierror.BadRequest("own_asn is your network's number, such as 64500")
	}
	return uint32(number), nil
}

// handlePeeringCandidates serves GET /v1/flows/peering-candidates: the networks that most of
// the tenant's traffic goes to and comes from, and where it could meet them directly.
func (s *Server) handlePeeringCandidates(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	window, err := windowParam(r, "window", 24*time.Hour)
	if err != nil {
		return err
	}
	limit, err := intParam(r, "limit", 25)
	if err != nil {
		return err
	}
	limit = min(max(limit, 1), 50)
	own, err := parseASN(r.URL.Query().Get("own_asn"))
	if err != nil {
		return err
	}
	out := peeringCandidateList{Items: []peeringCandidate{}, WindowSeconds: int64(window.Seconds()), IngestRunning: s.flowIngestRunning(),
		DirectoryOn: s.peeringDirectoryOn(), OwnASN: own, OwnExchanges: []opendata.Exchange{}}
	found := map[uint32]*peeringCandidate{}
	for _, direction := range []string{flowstore.BySrcASN, flowstore.ByDstASN} {
		rows, err := s.flowStore.TopTalkers(r.Context(), flowstore.TopQuery{TenantID: tid, By: direction, Window: window, Limit: peeringCandidateRead})
		if err != nil {
			return apierror.BadRequest(err.Error())
		}
		addPeeringRows(found, rows, own, direction == flowstore.BySrcASN)
	}
	measured, err := s.measuredTraffic(r.Context(), tid, window)
	if err != nil {
		return err
	}
	out.MeasuredSeconds = int64(measured.Seconds())
	for _, candidate := range found {
		candidate.BitsPerSecond = float64(candidate.BytesIn+candidate.BytesOut) * 8 / measured.Seconds()
		out.Items = append(out.Items, *candidate)
	}
	out.NetworksKnown = len(out.Items) > 0
	slices.SortFunc(out.Items, func(a, b peeringCandidate) int {
		return cmp.Or(cmp.Compare(b.BytesIn+b.BytesOut, a.BytesIn+a.BytesOut), cmp.Compare(a.ASN, b.ASN))
	})
	out.Items = out.Items[:min(len(out.Items), limit)]
	s.describePeeringCandidates(r.Context(), &out)
	writeJSON(w, http.StatusOK, out)
	return nil
}

// addPeeringRows adds one direction's ranking. Numbers that no public network holds are the
// tenant's own or a private one, and nobody to peer with.
func addPeeringRows(found map[uint32]*peeringCandidate, rows []flowstore.TopRow, own uint32, inbound bool) {
	for _, row := range rows {
		number, err := strconv.ParseUint(strings.TrimPrefix(row.Key, "AS"), 10, 32)
		asn := uint32(number)
		if err != nil || asn == own || !publicASN(asn) {
			continue
		}
		candidate := found[asn]
		if candidate == nil {
			candidate = &peeringCandidate{ASN: asn, Shared: []opendata.Exchange{}}
			found[asn] = candidate
		}
		if candidate.Name == "" {
			candidate.Name = row.Detail
		}
		if inbound {
			candidate.BytesIn += row.Bytes
		} else {
			candidate.BytesOut += row.Bytes
		}
	}
}

// publicASN reports whether a network number can belong to a network on the internet: not
// zero, not the 16-bit placeholder, not for private use (RFC 6996) and not the last ones
// (RFC 7300). The numbers for documentation (RFC 5398) pass, so that examples work.
func publicASN(asn uint32) bool {
	switch {
	case asn == 0, asn == 23456, asn == 65535, asn == 4294967295:
		return false
	case asn >= 64512 && asn <= 65534, asn >= 4200000000:
		return false
	default:
		return true
	}
}

func (s *Server) describePeeringCandidates(ctx context.Context, out *peeringCandidateList) {
	asns := make([]uint32, 0, len(out.Items)+1)
	for _, item := range out.Items {
		asns = append(asns, item.ASN)
	}
	if out.OwnASN != 0 {
		asns = append(asns, out.OwnASN)
	}
	var profiles map[uint32]opendata.PeeringProfile
	if out.DirectoryOn && len(asns) > 0 {
		asking, cancel := context.WithTimeout(ctx, peeringDirectoryBudget)
		defer cancel()
		var err error
		if profiles, err = s.peeringDirectory.Profiles(asking, asns); err != nil {
			out.DirectoryError = err.Error()
		}
	}
	own := profiles[out.OwnASN]
	out.OwnName = own.Name
	if own.Exchanges != nil {
		out.OwnExchanges = own.Exchanges
	}
	names := s.networkNames(ctx, asns)
	for i := range out.Items {
		item := &out.Items[i]
		profile := profiles[item.ASN]
		item.Name = cmp.Or(profile.Name, item.Name, names[item.ASN])
		item.Policy, item.Exchanges = profile.Policy, len(profile.Exchanges)
		for _, exchange := range profile.Exchanges {
			if slices.ContainsFunc(own.Exchanges, func(e opendata.Exchange) bool { return e.ID == exchange.ID }) {
				item.Shared = append(item.Shared, exchange)
			}
		}
	}
}
