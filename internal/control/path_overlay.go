// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/testspec"
)

// pathOverlayItem is one vantage's round in a path overlay.
type pathOverlayItem struct {
	pathVantage
	RoundID    string    `json:"round_id"`
	ObservedAt time.Time `json:"observed_at"`
	Path       path.Path `json:"path"`
}

// maxOverlayVantages bounds one overlay: the control plane plus this many
// agents at most, in vantage order. The response says when it stopped short.
const maxOverlayVantages = 50

// handleGetPathOverlay returns, for every place a test's path is traced from
// (the control plane and each of the tenant's agents that run the test), that
// vantage's newest round, so the path view can draw them on one graph. With
// ?at=<RFC 3339>, each vantage contributes its newest round at or before that
// time instead. A vantage with no round yet is left out. The vantage list is
// the tenant's own (pathVantagesFor), and every round is read under the
// caller's tenant from the path store.
func (s *Server) handleGetPathOverlay(w http.ResponseWriter, r *http.Request) error {
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	at, err := parseOverlayAt(r)
	if err != nil {
		return err
	}
	direction := r.URL.Query().Get("direction")
	if direction != "" && direction != testspec.Forward && direction != testspec.Reverse {
		return apierror.Validation("direction must be forward or reverse")
	}
	vantages, err := s.pathVantagesFor(r, tid, test)
	if err != nil {
		return err
	}
	if direction != "" {
		kept := vantages[:0]
		for _, v := range vantages {
			if v.Direction == direction {
				kept = append(kept, v)
			}
		}
		vantages = kept
	}
	truncated := len(vantages) > maxOverlayVantages
	if truncated {
		vantages = vantages[:maxOverlayVantages]
	}
	host := pathHost(test.Target)
	items := make([]pathOverlayItem, 0, len(vantages))
	for _, v := range vantages {
		rounds, err := s.pathStore.History(r.Context(), tid, path.VantageKey(host, v.Vantage), pathstore.HistoryQuery{To: at, Limit: 1})
		if err != nil {
			return apierror.Internal("path overlay lookup failed").Wrap(err)
		}
		if len(rounds) == 0 {
			continue
		}
		round := rounds[0]
		normalizePathCollections(&round.Path)
		stampPathVantage(&round.Path)
		s.hopGeo.Enrich(&round.Path)
		items = append(items, pathOverlayItem{pathVantage: v, RoundID: round.ID, ObservedAt: round.ObservedAt, Path: round.Path})
	}
	served := make([]*path.Path, len(items))
	for i := range items {
		served[i] = &items[i].Path
	}
	s.nameHops(r.Context(), auth.PrincipalFrom(r.Context()), tid, served...)
	writeJSON(w, http.StatusOK, map[string]any{"test_id": test.ID, "target": host, "items": items, "truncated": truncated})
	return nil
}

func parseOverlayAt(r *http.Request) (time.Time, error) {
	raw := r.URL.Query().Get("at")
	if raw == "" {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, apierror.Validation("at must be an RFC3339 timestamp")
	}
	return at.UTC(), nil
}
