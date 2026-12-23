// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/probectl/internal/apierror"
)

const maxNamedNetworks = 64

type networkNameItem struct {
	ASN  uint32 `json:"asn"`
	Name string `json:"name"`
}

type networkNameList struct {
	Items []networkNameItem `json:"items"`
	// Configured says whether a source that knows the names is on.
	Configured bool `json:"configured"`
}

// handleNetworkNames serves GET /v1/opendata/networks?asn=64500,64501: what networks are
// called. The answer is public knowledge and holds nothing of a tenant's.
func (s *Server) handleNetworkNames(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.principalTenant(r); err != nil {
		return err
	}
	var asns []uint32
	for _, raw := range strings.Split(r.URL.Query().Get("asn"), ",") {
		number, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS"), 10, 32)
		if err != nil || number == 0 {
			return apierror.BadRequest("asn is one network number, or several separated by commas, such as 64500,64501")
		}
		if !slices.Contains(asns, uint32(number)) {
			asns = append(asns, uint32(number))
		}
	}
	if len(asns) > maxNamedNetworks {
		return apierror.BadRequest("ask for at most " + strconv.Itoa(maxNamedNetworks) + " networks at a time")
	}
	names := s.networkNames(r.Context(), asns)
	out := networkNameList{Items: []networkNameItem{}, Configured: s.openDataEnricher.NamesNetworks()}
	for _, asn := range asns {
		if name := names[asn]; name != "" {
			out.Items = append(out.Items, networkNameItem{ASN: asn, Name: name})
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}
