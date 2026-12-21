// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// ResolverLookupSink feeds one bound resolver's minute of reduced client
// lookups through the tenant's DNS detectors (DGA, exfiltration) and returns
// how many signals they raised (FX-48, F37). The control plane's NDR
// consumer provides it; resolver is the operator's source reference.
type ResolverLookupSink func(ctx context.Context, tenant, resolver string, lookups []threat.DNSObservation) int

// WithResolverDNSLookups lets bound resolvers send client lookups for the DNS
// detectors. Without it, or with a nil sink (NDR off), a lookup minute is
// refused and the counters, sent separately, are unaffected.
func (s *Server) WithResolverDNSLookups(sink ResolverLookupSink) *Server {
	if sink == nil {
		return s
	}
	s.svc.resolverLookups = sink
	s.svc.lookupReplays = newLookupReplayCache(4096)
	return s
}

// lookupMaxAge is how old a lookup minute may arrive: the listener keeps
// about two hours of minutes while the control plane is unreachable.
const lookupMaxAge = 3 * time.Hour

var errInvalidLookups = errors.New("invalid resolver lookups")

// resolverEvidence reports whether a request carries resolver evidence:
// counters or lookups.
func resolverEvidence(req *agentv1.SubmitEntityEvidenceRequest) bool {
	return req.GetResolverDns() != nil || req.GetResolverDnsLookups() != nil
}

func (svc *service) submitResolverEvidence(ctx context.Context, id crypto.SPIFFEID, serial string, req *agentv1.SubmitEntityEvidenceRequest) (*agentv1.SubmitEntityEvidenceResponse, error) {
	if req.GetResolverDnsLookups() != nil {
		return svc.submitResolverDNSLookups(ctx, id, serial, req)
	}
	return svc.submitResolverDNS(ctx, id, serial, req)
}

// parseResolverDNSLookups checks a lookup minute as the listener builds it:
// every name already reduced to its registered domain (D-65 (c)), so a raw
// name is refused rather than stored or judged, and every bound kept.
func parseResolverDNSLookups(raw *agentv1.ResolverDNSLookups, now time.Time) (time.Time, []threat.DNSObservation, error) {
	if raw == nil || len(raw.ProtoReflect().GetUnknown()) != 0 || !dnstap.ValidSourceRef(raw.ConfiguredRef) ||
		raw.FromUnixNanos <= 0 || len(raw.Lookups) > dnstap.MaxLookupsPerMinute || len(raw.Lookups)+int(raw.Dropped) == 0 ||
		raw.Dropped > math.MaxInt32 {
		return time.Time{}, nil, errInvalidLookups
	}
	from := time.Unix(0, raw.FromUnixNanos).UTC()
	if !from.Equal(from.Truncate(time.Minute)) || from.Add(time.Minute).After(now.Add(time.Minute)) || from.Before(now.Add(-lookupMaxAge)) {
		return time.Time{}, nil, errInvalidLookups
	}
	perClient := map[netip.Addr]int{}
	out := make([]threat.DNSObservation, 0, len(raw.Lookups))
	for _, item := range raw.Lookups {
		obs, client, err := parseResolverDNSLookup(item, from)
		if err != nil {
			return time.Time{}, nil, err
		}
		if perClient[client]++; perClient[client] > dnstap.MaxLookupsPerClient {
			return time.Time{}, nil, errInvalidLookups
		}
		out = append(out, obs)
	}
	return from, out, nil
}

func parseResolverDNSLookup(item *agentv1.ResolverDNSLookup, from time.Time) (threat.DNSObservation, netip.Addr, error) {
	var none threat.DNSObservation
	if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
		return none, netip.Addr{}, errInvalidLookups
	}
	client, ok := netip.AddrFromSlice(item.ClientAddress)
	if !ok || client.Is4In6() || !client.IsValid() {
		return none, netip.Addr{}, errInvalidLookups
	}
	if minimized, _ := l7redact.DNSName(item.Name, true); item.Name == "" || minimized != item.Name || item.Name == l7redact.Placeholder {
		return none, netip.Addr{}, errInvalidLookups
	}
	at := time.Unix(0, item.ObservedUnixNanos).UTC()
	entropy := item.FirstLabelEntropy
	if at.Before(from) || !at.Before(from.Add(time.Minute)) || math.IsNaN(entropy) || entropy < 0 || entropy > 8 ||
		item.FirstLabelLength == 0 || item.FirstLabelLength > 63 || item.QnameBytes < uint32(len(item.Name)) || item.QnameBytes > 255 ||
		!validLookupToken(item.NameToken) || !validLookupToken(item.SubdomainToken) {
		return none, netip.Addr{}, errInvalidLookups
	}
	return threat.DNSObservation{
		Source: client.String(), QName: item.Name, At: at,
		Features: &threat.DNSFeatures{
			FirstLabelEntropy: entropy, FirstLabelLength: int(item.FirstLabelLength), QNameBytes: int(item.QnameBytes),
			NameToken: string(item.NameToken), SubdomainToken: string(item.SubdomainToken),
		},
	}, client, nil
}

func validLookupToken(token []byte) bool {
	return len(token) == 0 || len(token) == l7redact.DNSTokenBytes
}

func (svc *service) submitResolverDNSLookups(ctx context.Context, id crypto.SPIFFEID, serial string, req *agentv1.SubmitEntityEvidenceRequest) (*agentv1.SubmitEntityEvidenceResponse, error) {
	raw := req.GetResolverDnsLookups()
	size := proto.Size(req)
	from, lookups, err := parseResolverDNSLookups(raw, time.Now())
	if err != nil || size > dnstap.MaxLookupsWireBytes {
		return nil, status.Error(codes.InvalidArgument, "invalid reduced resolver lookups")
	}
	if svc.resolverLookups == nil {
		return nil, status.Error(codes.Unimplemented, "resolver lookup detection is not enabled on this control plane")
	}
	if err := svc.authenticateResolverSender(ctx, id, serial, raw.ConfiguredRef); err != nil {
		return nil, err
	}
	if !svc.admitEntityEvidence(ctx, id.TenantID, len(lookups)+1, size) {
		return nil, status.Error(codes.ResourceExhausted, "tenant resolver evidence rate exceeded")
	}
	if _, err := store.NewEntityRegistry(svc.pool).CurrentResolverDNSIdentity(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)),
		id.AgentID, serial, raw.ConfiguredRef, from, from.Add(time.Minute)); err != nil {
		return nil, resolverDNSWriteError(err)
	}
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(raw)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid reduced resolver lookups")
	}
	key := id.TenantID + "\x00" + string(crypto.Hash(wire))
	if receipt, ok := svc.lookupReplays.get(key); ok {
		receipt.Replay = true
		return &agentv1.SubmitEntityEvidenceResponse{ResolverDnsLookups: receipt}, nil
	}
	ctx = tenancy.WithTenant(ctx, tenancy.ID(id.TenantID))
	signals := svc.resolverLookups(ctx, id.TenantID, raw.ConfiguredRef, lookups)
	receipt := &agentv1.ResolverDNSLookupsReceipt{Lookups: uint32(len(lookups)), Signals: uint32(signals)}
	svc.lookupReplays.put(key, receipt)
	if svc.log != nil {
		svc.log.Info("resolver lookups processed", "tenant_id", id.TenantID, "lookups", len(lookups),
			"dropped_by_listener", raw.Dropped, "dns_signals", signals)
	}
	return &agentv1.SubmitEntityEvidenceResponse{ResolverDnsLookups: proto.Clone(receipt).(*agentv1.ResolverDNSLookupsReceipt)}, nil
}

// authenticateResolverSender requires the verified TLS peer to be the
// resolver evidence identity the certificate names, for sourceRef.
func (svc *service) authenticateResolverSender(ctx context.Context, id crypto.SPIFFEID, serial, sourceRef string) error {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return status.Error(codes.Unauthenticated, "resolver evidence requires the verified TLS peer")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return status.Error(codes.Unauthenticated, "resolver evidence requires the verified TLS peer")
	}
	source, err := incident.AuthenticatedSourceFromTLS(tlsInfo.State, string(entity.DNSResolver), sourceRef)
	if err != nil || source.TenantID() != id.TenantID || source.AgentID() != id.AgentID || source.CertificateSerial() != serial {
		return status.Error(codes.Unauthenticated, "resolver evidence sender is unavailable")
	}
	return nil
}

// lookupReplayCache remembers the receipts of recent lookup minutes, oldest
// evicted first, so a listener retrying a minute it already sent is answered
// with the first receipt instead of counted again.
type lookupReplayCache struct {
	mu    sync.Mutex
	limit int
	order []string
	items map[string]*agentv1.ResolverDNSLookupsReceipt
}

func newLookupReplayCache(limit int) *lookupReplayCache {
	return &lookupReplayCache{limit: limit, items: map[string]*agentv1.ResolverDNSLookupsReceipt{}}
}

func (c *lookupReplayCache) get(key string) (*agentv1.ResolverDNSLookupsReceipt, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	receipt, ok := c.items[key]
	if !ok {
		return nil, false
	}
	return proto.Clone(receipt).(*agentv1.ResolverDNSLookupsReceipt), true
}

func (c *lookupReplayCache) put(key string, receipt *agentv1.ResolverDNSLookupsReceipt) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[key]; ok {
		return
	}
	if len(c.order) >= c.limit {
		delete(c.items, c.order[0])
		c.order = c.order[1:]
	}
	c.order = append(c.order, key)
	c.items[key] = proto.Clone(receipt).(*agentv1.ResolverDNSLookupsReceipt)
}
