// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	gouuid "github.com/google/uuid"
	"github.com/miekg/dns"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// lookupStream is a resolver's dnstap stream of client responses, one per
// name, each answered at at to client.
func lookupStream(t *testing.T, client netip.Addr, at time.Time, names []string) []byte {
	t.Helper()
	control := func(kind uint32, withType bool) []byte {
		body := binary.BigEndian.AppendUint32(nil, kind)
		if withType {
			body = binary.BigEndian.AppendUint32(body, 1)
			body = binary.BigEndian.AppendUint32(body, uint32(len("protobuf:dnstap.Dnstap")))
			body = append(body, "protobuf:dnstap.Dnstap"...)
		}
		return append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 0), uint32(len(body))), body...)
	}
	var out bytes.Buffer
	out.Write(control(2, true))
	for _, name := range names {
		var reply dns.Msg
		reply.SetQuestion(dns.Fqdn(name), dns.TypeA)
		reply.Response, reply.Rcode = true, dns.RcodeNameError
		wire, err := reply.Pack()
		if err != nil {
			t.Fatal(err)
		}
		event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 6)
		event = protowire.AppendBytes(protowire.AppendTag(event, 4, protowire.BytesType), client.AsSlice())
		event = protowire.AppendVarint(protowire.AppendTag(event, 12, protowire.VarintType), uint64(at.Unix()))
		event = protowire.AppendFixed32(protowire.AppendTag(event, 13, protowire.Fixed32Type), uint32(at.Nanosecond()))
		event = protowire.AppendBytes(protowire.AppendTag(event, 14, protowire.BytesType), wire)
		body := protowire.AppendBytes(protowire.AppendTag(nil, 14, protowire.BytesType), event)
		body = protowire.AppendVarint(protowire.AppendTag(body, 15, protowire.VarintType), 1)
		out.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	}
	out.Write(control(3, false))
	return out.Bytes()
}

type oneWay struct{ io.Reader }

func (oneWay) Write(b []byte) (int, error) { return len(b), nil }

// listenerMinute runs names through the listener's own reduction (the
// stream reader and the lookup collector) and returns the published minute.
func listenerMinute(t *testing.T, client netip.Addr, at time.Time, names []string) dnstap.LookupMinute {
	t.Helper()
	collector := dnstap.NewLookupCollector(time.Second)
	err := dnstap.ServeStreamLookups(oneWay{bytes.NewReader(lookupStream(t, client, at, names))},
		func(dnstap.ResolverObservation) {}, l7redact.NewDNSKey(), func(l dnstap.ResolverLookup) { collector.Observe(l, at) })
	if err != nil {
		t.Fatal(err)
	}
	minutes := collector.Close(at.Truncate(time.Minute).Add(2 * time.Minute))
	if len(minutes) != 1 {
		t.Fatalf("published %d lookup minutes", len(minutes))
	}
	return minutes[0]
}

// FX-48 (F37): a resolver's client lookups reach the DGA and exfiltration
// detectors over the real mTLS evidence path, reduced on the resolver host.
// The infected client's minute raises both detections on the incident of
// the tenant whose resolver it is, each naming the resolver, with no raw
// name anywhere; a retried minute is answered without counting twice; the
// sibling tenant's ordinary minute raises nothing; and a raw name or a
// resolver the sender is not bound to is refused.
func TestResolverLookupsRaiseDNSDetectionsOverMTLS(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	correlator := incident.NewCorrelator(pgIncidentStore{pool: f.pool}, 10*time.Minute, f.server.log)
	detections := threat.NewDetectionStore(0)
	ndrc := NewNDRConsumer(nil, ndrEngine(t, nil), correlator, f.server.log).withDetections(detections)
	newSender := newEvidenceSenderWith(t, f, func(server *agenttransport.Server) {
		server.WithFaultCorrelator(correlator)
		server.WithResolverDNSLookups(ndrc.ObserveResolverLookups)
	})
	at := time.Now().UTC().Truncate(time.Minute).Add(-3*time.Minute + 20*time.Second)
	clients := make([]*agent.EvidenceClient, 0, len(f.tenants))
	for _, tenant := range f.tenants {
		sender := gouuid.NewString()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).Register(ctx, sc, sender, "resolver lookup listener",
				"127.0.0.1", "fixture", crypto.AgentSPIFFEID(tenant, sender), nil); err != nil {
				return err
			}
			return store.NewEntityRegistry(f.pool).AssignEntitySource(ctx, sc,
				entity.SourceKey{AgentID: sender, Kind: entity.DNSResolver, SourceRef: "lab-resolver"}, f.contextID, f.routerID)
		})
		clients = append(clients, newSender(tenant, sender))
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, update := range []string{
				`UPDATE agent_identities SET issued_at=$3 WHERE tenant_id=$1 AND agent_id=$2`,
				`UPDATE entity_agent_contexts SET assigned_at=$3 WHERE tenant_id=$1 AND agent_id=$2`,
				`UPDATE entity_source_contexts SET assigned_at=$3 WHERE tenant_id=$1 AND agent_id=$2 AND source_kind='dns_resolver'`,
			} {
				if _, err := sc.Q.Exec(ctx, update, tenant, sender, at.Add(-time.Hour)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	// The infected client resolves a burst of generated names, then tunnels
	// data out in long unique subdomains; the sibling's client browses.
	var infected, raws []string
	for i := range 24 {
		infected = append(infected, fmt.Sprintf("xq%dk7vz0my%dwt3hjb%dfp8c.rendezvous.example", i*7+13, i*31+5, i*17+3))
	}
	for i := range 36 {
		infected = append(infected, fmt.Sprintf("%s.%s.exfil.example.net", strings.Repeat(fmt.Sprintf("a%04x", i*977), 12), strings.Repeat("b", 60)))
	}
	raws = append(raws, infected...)
	var ordinary []string
	for i := range 40 {
		ordinary = append(ordinary, fmt.Sprintf("www.site%d.example.org", i%5))
	}
	infectedMinute := listenerMinute(t, netip.MustParseAddr("10.9.8.7"), at, infected)
	ordinaryMinute := listenerMinute(t, netip.MustParseAddr("10.1.1.1"), at, ordinary)

	receipt, err := clients[0].SubmitResolverDNSLookups(t.Context(), "lab-resolver", infectedMinute)
	if err != nil || receipt.GetLookups() != 60 || receipt.GetSignals() != 2 || receipt.GetReplay() {
		t.Fatalf("infected minute: %+v, %v", receipt, err)
	}
	replay, err := clients[0].SubmitResolverDNSLookups(t.Context(), "lab-resolver", infectedMinute)
	if err != nil || !replay.GetReplay() || replay.GetSignals() != 2 {
		t.Fatalf("a retried minute was not answered from its first receipt: %+v, %v", replay, err)
	}
	sibling, err := clients[1].SubmitResolverDNSLookups(t.Context(), "lab-resolver", ordinaryMinute)
	if err != nil || sibling.GetLookups() != 40 || sibling.GetSignals() != 0 {
		t.Fatalf("ordinary minute: %+v, %v", sibling, err)
	}

	// Each detection is on an incident stored in the resolver's tenant; the
	// incident's evidence names the resolver and holds no raw label.
	found := map[string]int{}
	for _, d := range detections.List(f.tenants[0]) {
		found[d.Kind]++
		var inc *incident.Incident
		f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			inc, err = store.Incidents{}.Get(ctx, sc, d.IncidentID)
			return err
		})
		if inc == nil || inc.TenantID != f.tenants[0] {
			t.Fatalf("%s has no incident in its tenant: %+v", d.Kind, inc)
		}
		// One client's DGA burst and tunnel correlate into one incident.
		var sig incident.Signal
		for _, s := range inc.Signals {
			if s.Kind == d.Kind {
				sig = s
			}
		}
		if sig.Target != "10.9.8.7" || sig.Attributes["dns.resolver.source_ref"] != "lab-resolver" {
			t.Fatalf("%s is not the infected client's evidence through its resolver: %+v", d.Kind, sig)
		}
		encoded, _ := json.Marshal(inc)
		for _, raw := range raws {
			if bytes.Contains(encoded, []byte(strings.SplitN(raw, ".", 2)[0])) {
				t.Fatalf("incident %s holds a raw label of %q", inc.ID, raw)
			}
		}
		f.in(f.tenants[1], func(ctx context.Context, sc tenancy.Scope) error {
			if other, err := (store.Incidents{}).Get(ctx, sc, d.IncidentID); err == nil && other != nil {
				t.Fatalf("the sibling tenant reads %s's incident", d.Kind)
			}
			return nil
		})
	}
	if found["ndr.dns_dga"] != 1 || found["ndr.dns_exfil"] != 1 || len(found) != 2 {
		t.Fatalf("DNS detections on the resolver's tenant = %v (a replay must not add one)", found)
	}
	if got := detections.List(f.tenants[1]); len(got) != 0 {
		t.Fatalf("the sibling tenant has detections: %+v", got)
	}

	// A raw name never gets in, and a resolver the sender is not bound to
	// is unavailable to it.
	leaky := infectedMinute
	leaky.Lookups = append([]dnstap.ResolverLookup(nil), infectedMinute.Lookups...)
	leaky.Lookups[0].Domain = "xq13k7vz0my5wt3hjb3fp8c.rendezvous.example"
	if _, err := clients[0].SubmitResolverDNSLookups(t.Context(), "lab-resolver", leaky); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a raw name was not refused: %v", err)
	}
	if _, err := clients[0].SubmitResolverDNSLookups(t.Context(), "other-resolver", ordinaryMinute); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("an unassigned resolver was not refused: %v", err)
	}
}
