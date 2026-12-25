// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// signalRound is one round of a test whose probes leave as EF: steady (both
// routers keep EF, 1500-byte path MTU), bleached (the second router receives
// CS0, a 1400-byte link after it) or looping (the route comes back to the
// first router and never reaches the target).
func signalRound(target, phase string) *path.Path {
	ef := uint8(46)
	tos := func(dscp uint8) *uint8 { v := dscp << 2; return &v }
	p := samplePath(target)
	p.ProbeDSCP = &ef
	second := uint8(46)
	p.MTU = &path.MTUResult{Bytes: 1500, Reached: true}
	if phase == "bleached" {
		second = 0
		p.MTU = &path.MTUResult{Bytes: 1400, Reached: true, Drops: []path.MTUDrop{{IP: "192.0.2.2", MTU: 1400}}}
	}
	ips := []string{"192.0.2.1", "192.0.2.2", target}
	if phase == "looping" {
		ips = []string{"192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.2"}
		p.DestinationReached, p.MTU = false, nil
	}
	p.Hops, p.Links = nil, nil
	for i, ip := range ips {
		node := path.HopNode{IP: ip, Sent: 3, Received: 3, RTTMinMs: float64(2*i + 1), RTTMaxMs: float64(2*i + 2)}
		if ip != target {
			node.QuotedTOS = tos(map[bool]uint8{true: 46, false: second}[ip == "192.0.2.1"])
		}
		p.Hops = append(p.Hops, path.Hop{TTL: i + 1, Nodes: []path.HopNode{node}})
		if i > 0 {
			p.Links = append(p.Links, path.Link{TTL: i, From: ips[i-1], To: ip})
		}
	}
	return p
}

// FX-47: DSCP re-marking, a lower path MTU and a routing loop each open an
// incident once two rounds confirm them; getting better goes on the
// timeline without one; a sibling tenant's steady test records nothing.
func TestPathSignalsAlertOnlyWhenTheyGetWorse(t *testing.T) {
	f := newPathChangeStorageFixture(t)
	phases := []string{"steady", "bleached", "bleached", "looping", "looping", "steady", "steady"}
	var step atomic.Int32
	f.server.discover = func(ctx context.Context, cfg path.Config) (*path.Path, error) {
		bound, _ := tenancy.FromContext(ctx)
		if bound.String() == f.tenants[0] {
			return signalRound(cfg.Target, phases[step.Load()]), nil
		}
		return signalRound(cfg.Target, "steady"), nil
	}
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	var tests [2]string
	for lane, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permTestRead, permTestWrite, permChangeRead, permIncidentRead} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			owned, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "voice", Type: "icmp", Target: "9.9.9.9",
				IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true, Params: map[string]string{"path_dscp": "EF"}})
			if err == nil {
				tests[lane] = owned.ID
			}
			return err
		})
	}
	for i := range phases {
		step.Store(int32(i))
		for lane, tenant := range f.tenants {
			callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodPost, "/v1/tests/"+tests[lane]+"/path", nil, http.StatusOK)
		}
	}

	var timeline [2][]change.Event
	for lane, tenant := range f.tenants {
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodGet, "/v1/changes", nil, http.StatusOK)
		var view struct{ Items []change.Event }
		if err := json.Unmarshal(raw, &view); err != nil {
			t.Fatal(err)
		}
		timeline[lane] = view.Items
	}
	if len(timeline[1]) != 0 {
		t.Fatalf("the steady tenant recorded changes: %+v", timeline[1])
	}
	byTitle := map[string][]change.Event{}
	for _, event := range timeline[0] {
		byTitle[event.Title] = append(byTitle[event.Title], event)
	}
	if len(timeline[0]) != 3 || len(byTitle["Routing loop confirmed"]) != 1 || len(byTitle["The path to 9.9.9.9 changed"]) != 2 {
		t.Fatalf("changed tenant's timeline = %+v", timeline[0])
	}
	loop := byTitle["Routing loop confirmed"][0]
	if loop.Kind != change.KindRoute || loop.Attributes["loop_addresses"] != "192.0.2.1 192.0.2.2" {
		t.Fatalf("loop event = %+v", loop)
	}
	var worse, better *change.Event
	for i, event := range byTitle["The path to 9.9.9.9 changed"] {
		if event.Attributes["dscp_after"] == "0" {
			worse = &byTitle["The path to 9.9.9.9 changed"][i]
		} else {
			better = &byTitle["The path to 9.9.9.9 changed"][i]
		}
	}
	if worse == nil || worse.Attributes["dscp_hop"] != "2" || worse.Attributes["mtu_after"] != "1400" ||
		worse.Summary != "Probes sent as EF (46) now reach hop 2 as CS0 (0). Path MTU dropped from 1500 to 1400 bytes." {
		t.Fatalf("degradation event = %+v", worse)
	}
	if better == nil || better.Attributes["dscp_after"] != "46" || better.Attributes["mtu_after"] != "1500" {
		t.Fatalf("recovery event = %+v", better)
	}

	// The audit stream says which confirmations raised an incident: both
	// degradations did, the recovery did not.
	raised := map[string]bool{}
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		rows, err := sc.Q.Query(ctx, `SELECT data FROM audit_events WHERE tenant_id=$1 AND action='path.change.confirmed' ORDER BY seq`, sc.Tenant.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var data []byte
			if err := rows.Scan(&data); err != nil {
				return err
			}
			var fields map[string]any
			if err := json.Unmarshal(data, &fields); err != nil {
				return err
			}
			id, _ := fields["change_id"].(string)
			_, incident := fields["incident_id"]
			raised[id] = incident
		}
		return rows.Err()
	})
	if len(raised) != 3 || !raised[worse.ID] || !raised[loop.ID] || raised[better.ID] {
		t.Fatalf("incidents raised per change = %v", raised)
	}
}
