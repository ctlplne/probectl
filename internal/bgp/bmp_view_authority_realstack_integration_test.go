// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && linux

package bgp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// The pinned FRR source emits an imported Loc-RIB Route Monitoring frame but
// no Peer Up for that selector. Even an explicit operator binding cannot turn
// those route-only bytes into a current generation. Both tenants still keep
// the independently authenticated default Loc-RIB and raw BMP observation.
func TestFRRImportedRouteWithoutPeerUpCannotBorrowDefaultCurrentAuthority(t *testing.T) {
	lab := startRoutingLabNamed(t, "probectl-qa-beta-bmp-view-authority-"+strconv.FormatInt(time.Now().UnixNano()%1e8, 36))
	configureFRRImportedBMPView(t, lab)
	peerUps, updates := captureFRRImportedBMPSelectors(t, lab)
	defaultSelector, importedSelector := physicalImportedSelectors(lab)
	if !peerUps[defaultSelector] || peerUps[importedSelector] || updates[defaultSelector] == 0 || updates[importedSelector] == 0 {
		t.Fatalf("original FRR source did not present the route-only imported selector: peer_ups=%v routes=%v", peerUps, updates)
	}

	st := shipped.Start(t, shipped.Options{Name: "bmp-view-authority", TenantBand: 4})
	first := registerEdgeFlowEvidence(t, st, lab.ip["rtr-a"])
	second := registerSecondRouterTenant(t, st, first)
	registrations := []edgeFlowRegistration{first, second}
	listeners := []*bgpTenant{
		startRouterBMPEvidenceListenerNamed(t, st, lab, first, first.deviceID, "view-authority-first"),
		startRouterBMPEvidenceListenerNamed(t, st, lab, second, second.deviceID, "view-authority-second"),
	}
	pool := st.ApplicationReadPool(t)
	code, body := st.Do(t, first.cookie, http.MethodPut, "/v1/entity-contexts/"+first.contextID+"/bgp-routing-bindings", map[string]any{
		"collector_agent_id": listeners[0].collectorID,
		"source_ref":         listeners[0].routerID,
		"expected_epoch":     "",
		"bindings": []store.BGPRoutingBinding{
			{ContextID: first.contextID, RouterID: first.deviceID, Distinguisher: "0000000000000000", BGPIdentifier: lab.ip["rtr-a"], Families: []uint16{1}, SourceFormat: store.BGPRoutingSourceFRRLocRIBV1},
			{ContextID: first.contextID, RouterID: first.deviceID, Distinguisher: "0000000000000000", BGPIdentifier: "192.0.2.222", Families: []uint16{1}, SourceFormat: store.BGPRoutingSourceFRRLocRIBV1},
		},
	})
	var configured store.BGPRoutingBindingConfiguration
	if code != http.StatusOK || json.Unmarshal(body, &configured) != nil || configured.Manifest == nil || len(configured.Manifest.Bindings) != 2 {
		t.Fatalf("operator could not bind both original FRR selectors in the owning tenant: HTTP %d %.300s", code, body)
	}
	putFRRSelectedRIBBinding(t, st, second, listeners[1], lab.ip["rtr-a"], "", true, 1)
	for _, listener := range listeners {
		listener.reconnectBMP()
	}
	for i, reg := range registrations {
		awaitFRRSelectedPath(t, pool, reg, "203.0.113.1", prefixA, []uint32{edgeASN, originA}, netip.MustParseAddr(lab.ip["edge"]))
		listener := listeners[i]
		// A locally originated view route has an empty AS_PATH. The original
		// FRR socket above proves its exact selector and prefix; the shipped
		// listener may publish it as a tenant-scoped raw observation or refuse
		// its empty AS_PATH rather than invent an origin. Neither outcome grants
		// a Peer Up or a selected routing generation.
		shipped.Await(t, "original imported BMP route accounted for "+reg.tenantID, 30*time.Second, func() bool {
			raw, _ := os.ReadFile(listener.listenerLog)
			for _, line := range strings.Split(string(raw), "\n") {
				if !strings.Contains(line, `"tenant_id":"`+reg.tenantID+`"`) {
					continue
				}
				if (strings.Contains(line, `"bmp route event published"`) && strings.Contains(line, `"event_type":"route_observation"`) &&
					strings.Contains(line, `"prefix":"10.218.0.0/24"`)) ||
					(strings.Contains(line, `"skipping malformed bmp route-monitoring message"`) && strings.Contains(line, `"error":"bgp bmp: empty AS_PATH"`)) {
					return true
				}
			}
			return false
		})
		if got, err := readFRRSelectedPath(t.Context(), pool, reg.tenantID, reg, "10.218.0.1"); len(got.Paths) != 0 {
			t.Fatalf("tenant %d accepted imported route without its own Peer Up: lookup=%+v error=%v", i, got, err)
		}
		if err := tenancy.InTenantReadSnapshot(tenancy.WithTenant(t.Context(), tenancy.ID(reg.tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			var imported, foreign int
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM bgp_routing_views
 WHERE tenant_id=$1 AND context_id=$2 AND router_id=$3 AND peer_identity->>'BGPIdentifier'='192.0.2.222'`, reg.tenantID, reg.contextID, reg.deviceID).Scan(&imported); err != nil {
				return err
			}
			other := registrations[1-i]
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM bgp_routing_views WHERE tenant_id=$1`, other.tenantID).Scan(&foreign); err != nil {
				return err
			}
			if imported != 0 || foreign != 0 {
				return fmt.Errorf("route-only selector created %d views or exposed %d sibling views", imported, foreign)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		awaitFRRSelectedPath(t, pool, reg, "203.0.113.1", prefixA, []uint32{edgeASN, originA}, netip.MustParseAddr(lab.ip["edge"]))
	}
	if _, err := readFRRSelectedPath(t.Context(), pool, first.tenantID, second, "203.0.113.1"); !errors.Is(err, entity.ErrScopeMismatch) {
		t.Fatal("the same physical FRR source bypassed tenant-first canonical read", err)
	}
	t.Log("real-integration: imported original route was accounted for without Peer Up or selected authority; bound default remained current in both isolated tenants")
}
