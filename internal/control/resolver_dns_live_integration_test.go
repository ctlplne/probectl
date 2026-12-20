// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"testing"
	"time"

	gouuid "github.com/google/uuid"
	"github.com/miekg/dns"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// FX-46: a resolver's live stream is published a minute at a time, each
// completed minute its own submission. Pressure needs two consecutive
// pressured minutes, so the control plane pairs a new minute with the stored
// one before it: the second flood minute raises the signal, once, in the
// tenant whose resolver it is; a sibling tenant's ordinary minutes raise none.
func TestLiveResolverMinutesPairAcrossSubmissions(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	correlator := incident.NewCorrelator(pgIncidentStore{pool: f.pool}, 10*time.Minute, f.server.log)
	newSender := newVerdictEvidenceSender(t, f, correlator)
	start := time.Now().UTC().Truncate(time.Minute).Add(-5 * time.Minute)
	clients := make([]*agent.EvidenceClient, 0, len(f.tenants))
	for _, tenant := range f.tenants {
		sender := gouuid.NewString()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{ai.PermEntitiesRead, permMetricsRead} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			if _, err := (store.Agents{}).Register(ctx, sc, sender, "live resolver listener",
				"127.0.0.1", "fixture", crypto.AgentSPIFFEID(tenant, sender), nil); err != nil {
				return err
			}
			return store.NewEntityRegistry(f.pool).AssignEntitySource(ctx, sc,
				entity.SourceKey{AgentID: sender, Kind: entity.DNSResolver, SourceRef: "live-resolver"}, f.contextID, f.routerID)
		})
		clients = append(clients, newSender(tenant, sender))
		// The live minutes below are in the recent past; model an assignment
		// already active when they were observed.
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, update := range []string{
				`UPDATE agent_identities SET issued_at=$3 WHERE tenant_id=$1 AND agent_id=$2`,
				`UPDATE entity_agent_contexts SET assigned_at=$3 WHERE tenant_id=$1 AND agent_id=$2`,
				`UPDATE entity_source_contexts SET assigned_at=$3 WHERE tenant_id=$1 AND agent_id=$2 AND source_kind='dns_resolver'`,
			} {
				if _, err := sc.Q.Exec(ctx, update, tenant, sender, start.Add(-time.Minute)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	// Each tenant's listener reduces its stream; minute 0 is ordinary, and
	// for the first tenant minutes 1 and 2 are floods of random names.
	signals := make([][]uint32, len(clients))
	for lane, client := range clients {
		reducer := dnstap.NewLiveReducer(5 * time.Second)
		for minute := range 3 {
			at := start.Add(time.Duration(minute)*time.Minute + 10*time.Second)
			responses, nameErrors := 300, 100
			if lane == 0 && minute > 0 {
				responses, nameErrors = 500, 400
			}
			for i := range responses {
				code := dns.RcodeSuccess
				if i < nameErrors {
					code = dns.RcodeNameError
				}
				reducer.Observe(dnstap.ResolverObservation{Selected: true, ObservedAt: at, ResponseCode: uint16(code)}, at)
			}
			for _, capture := range reducer.Close(start.Add(time.Duration(minute+1)*time.Minute + 6*time.Second)) {
				receipt, err := client.SubmitResolverDNS(t.Context(), "live-resolver", capture)
				if err != nil || receipt.GetIntervals() != 1 {
					t.Fatalf("tenant %d minute %d: %+v, %v", lane, minute, receipt, err)
				}
				signals[lane] = append(signals[lane], receipt.GetPressureSignals())
				// A listener retrying a minute it already sent is an exact replay.
				if minute == 1 {
					replay, err := client.SubmitResolverDNS(t.Context(), "live-resolver", capture)
					if err != nil || replay.GetPressureSignals() != receipt.GetPressureSignals() {
						t.Fatalf("retried minute was not replayable: %+v, %v", replay, err)
					}
				}
			}
		}
	}
	if want := []uint32{0, 0, 1}; !equalUint32(signals[0], want) {
		t.Fatalf("flooded tenant's pressure signals per minute = %v, want %v", signals[0], want)
	}
	if want := []uint32{0, 0, 0}; !equalUint32(signals[1], want) {
		t.Fatalf("ordinary tenant's pressure signals per minute = %v, want %v", signals[1], want)
	}
}

func equalUint32(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
