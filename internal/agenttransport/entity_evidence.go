// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/fairness"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Both record count and encoded bytes consume the existing tenant budgets.
// Nil admission or an exhausted bucket refuses before any evidence write.
func (svc *service) admitEntityEvidence(ctx context.Context, tenant string, total, bytes int) bool {
	return svc != nil && svc.fairness != nil && tenant != "" && total > 0 && bytes > 0 &&
		svc.fairness.AdmitN(ctx, tenant, fairness.MeterEntityEvidence, int64(total)) &&
		svc.fairness.AdmitN(ctx, tenant, fairness.MeterEntityEvidenceBytes, int64(bytes))
}

// SubmitEntityEvidence is D-179's restricted writer. The request contains no
// tenant, agent, context or entity ID. The evidence-only mTLS identity selects
// tenant and agent; active operator assignments select context and canonical
// anchor under FORCE RLS. An unanchored flow/BMP source requires unique,
// current, same-context SNMP support; other unanchored sources stay unresolved.
func (svc *service) SubmitEntityEvidence(ctx context.Context, req *agentv1.SubmitEntityEvidenceRequest) (*agentv1.SubmitEntityEvidenceResponse, error) {
	outcome := "rejected"
	defer func() {
		if counter := svc.entityEvidenceBatches[outcome]; counter != nil {
			counter.Inc()
		}
	}()
	id, serial, err := svc.authenticateIssuedEntityEvidence(ctx)
	if err != nil {
		return nil, err
	}
	if !validEntityEvidenceEnvelope(req) {
		return nil, status.Error(codes.InvalidArgument, "evidence request must contain one complete operation")
	}
	peers, peerBytes, err := parseHTTPSPeerEvidence(ctx, len(req.GetObservations()))
	if err != nil {
		return nil, err
	}
	if response, accepted, typed, err := svc.submitTypedEvidence(ctx, id, serial, req); typed {
		if accepted {
			outcome = "accepted"
		}
		return response, err
	}

	items := req.GetObservations()
	if req.BmpPeerSessions != nil {
		items = req.BmpPeerSessions.Observations
	}
	rawFaults := req.GetFaults()
	total := len(items) + len(rawFaults)
	if total == 0 || total > 64 {
		return nil, status.Error(codes.InvalidArgument, "evidence batch must contain 1–64 observations and faults combined")
	}
	requestBytes := proto.Size(req) + peerBytes
	for _, item := range items {
		if item.GetSnmpPhysicalInventory() != nil && (total != 1 || requestBytes > 1<<20) {
			return nil, status.Error(codes.ResourceExhausted, "physical inventory requires one bounded observation")
		}
		if item != nil && item.SnmpInterfacePrefixes != nil && requestBytes > entity.MaxSNMPInterfacePrefixWireBytes {
			return nil, status.Error(codes.ResourceExhausted, "complete prefix evidence exceeds request byte admission")
		}
	}
	if len(rawFaults) > 0 && svc.entityFaultCorrelator == nil {
		return nil, status.Error(codes.Unavailable, "entity fault correlation is not configured")
	}
	if !svc.admitEntityEvidence(ctx, id.TenantID, total, requestBytes) {
		return nil, status.Error(codes.ResourceExhausted, "tenant entity evidence rate exceeded")
	}
	faults, err := validateEntityFaults(ctx, id, rawFaults)
	if err != nil {
		if errors.Is(err, errEntityFaultPeer) {
			return nil, status.Error(codes.Unauthenticated, "verified evidence sender is required")
		}
		return nil, status.Error(codes.InvalidArgument, "invalid entity fault observation")
	}
	observations, err := parseEntityEvidenceObservations(ctx, items, id.AgentID)
	if err != nil {
		return nil, err
	}
	if err := bindHTTPSPeerEvidence(observations, peers); err != nil {
		return nil, err
	}
	var accepted, unresolved, icmpRetained, outcomesRetained, statesRetained, sessionsRetained int
	if len(observations) > 0 {
		err = tenancy.FencedTenantWrite(ctx, svc.fence, id.TenantID,
			entity.ErrScopeMismatch, func(ctx context.Context) error {
				receipt, writeErr := store.NewEntityRegistry(svc.pool).
					WriteEvidenceBatchReceipt(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)),
						id.AgentID, serial, observations)
				accepted, unresolved, icmpRetained, outcomesRetained, statesRetained = receipt.Accepted, receipt.Unresolved, receipt.ICMPMeasurements, receipt.ProbeOutcomes, receipt.InterfaceStates
				sessionsRetained = receipt.BMPPeerSessions
				return writeErr
			})
		if err != nil {
			return nil, entityEvidenceWriteError(err)
		}
	}
	faultsPersisted, err := svc.persistEntityFaults(ctx, id.TenantID, faults)
	if err != nil {
		return nil, entityFaultPersistenceError(err)
	}
	if svc.log != nil {
		svc.log.Info("entity evidence batch processed", "tenant_id", id.TenantID,
			"agent_id", id.AgentID, "accepted", accepted, "unresolved", unresolved,
			"faults_persisted", faultsPersisted, "icmp_measurements_persisted", icmpRetained, "probe_outcomes_persisted", outcomesRetained,
			"interface_states_persisted", statesRetained, "bmp_peer_sessions_persisted", sessionsRetained)
	}
	if counter := svc.entityEvidenceObservations["accepted"]; counter != nil {
		counter.Add(uint64(accepted))
	}
	if counter := svc.entityEvidenceObservations["unresolved"]; counter != nil {
		counter.Add(uint64(unresolved))
	}
	switch {
	case accepted == 0 && faultsPersisted == 0:
		outcome = "unresolved"
	case unresolved > 0:
		outcome = "partial"
	default:
		outcome = "accepted"
	}
	return &agentv1.SubmitEntityEvidenceResponse{
		Accepted: uint32(accepted), Unresolved: uint32(unresolved),
		FaultsPersisted: uint32(faultsPersisted), IcmpMeasurementsPersisted: uint32(icmpRetained), ProbeOutcomesPersisted: uint32(outcomesRetained), InterfaceStatesPersisted: uint32(statesRetained), BmpPeerSessionsPersisted: uint32(sessionsRetained),
	}, nil
}

// submitTypedEvidence runs the one typed operation a request carries. A batch of
// observations and faults is none, and typed is false.
func (svc *service) submitTypedEvidence(ctx context.Context, id crypto.SPIFFEID, serial string,
	req *agentv1.SubmitEntityEvidenceRequest) (response *agentv1.SubmitEntityEvidenceResponse, accepted, typed bool, err error) {
	switch {
	case req.GetKubernetesInventory() != nil:
		response, err = svc.submitKubernetesInventory(ctx, id, serial, req)
	case req.GetKubernetesRollout() != nil:
		response, err = svc.submitKubernetesRollout(ctx, id, serial, req)
	case req.PublicRoutingPeerTable != nil || req.PublicRoutingMessage != nil:
		response, accepted, err = svc.submitPublicRoutingEvidence(ctx, id, serial, req)
		return response, accepted, true, err
	case resolverEvidence(req):
		response, err = svc.submitResolverEvidence(ctx, id, serial, req)
	case req.GetBmpSessionEvidence() != nil:
		response, err = svc.submitBMPSessionEvidence(ctx, id, serial, req)
	case req.GetDeviceCounter() != nil:
		response, err = svc.submitDeviceCounterEvidence(ctx, id, serial, req)
	case req.GetFlowRouting() != nil:
		response, err = svc.submitFlowRoutingEvidence(ctx, id, req)
	case req.GetRoutingPeerUp() != nil || req.GetRoutingMessage() != nil:
		response, accepted, err = svc.submitRoutingEvidence(ctx, id, serial, req)
		return response, accepted, true, err
	default:
		return nil, false, false, nil
	}
	return response, err == nil, true, err
}

func entityFaultPersistenceError(err error) error {
	switch {
	case errors.Is(err, incident.ErrFaultIdentityInactive):
		return status.Error(codes.Unauthenticated, "fault sender identity is not active")
	case errors.Is(err, incident.ErrFaultSourceInactive):
		return status.Error(codes.PermissionDenied, "fault source assignment is not active")
	case errors.Is(err, incident.ErrFaultObservationConflict):
		return status.Error(codes.AlreadyExists, "fault observation ID was reused for different evidence")
	default:
		return status.Error(codes.Unavailable, "entity fault persistence failed")
	}
}

func parseHTTPSPeerEvidence(ctx context.Context, count int) (map[string]string, int, error) {
	values := metadata.ValueFromIncomingContext(ctx, entity.HTTPSPeerEvidenceMetadata)
	if len(values) == 0 {
		return nil, 0, nil
	}
	invalid := status.Error(codes.InvalidArgument, "invalid HTTPS peer evidence metadata")
	if len(values) != 1 || len(values[0]) > 64*(36+1+39+1) {
		return nil, 0, invalid
	}
	entries := strings.Split(values[0], ",")
	if len(entries) > count || len(entries) > 64 {
		return nil, 0, invalid
	}
	peers := make(map[string]string, len(entries))
	for _, value := range entries {
		id, peer, ok := strings.Cut(value, " ")
		if !ok || len(id) != 36 || len(peer) == 0 || len(peer) > 39 || peers[id] != "" {
			return nil, 0, invalid
		}
		peers[id] = peer
	}
	return peers, len(entity.HTTPSPeerEvidenceMetadata) + len(values[0]), nil
}

func bindHTTPSPeerEvidence(observations []entity.Observation, peers map[string]string) error {
	if len(peers) == 0 {
		return nil
	}
	bound := make(map[string]bool, len(peers))
	for _, item := range observations {
		peer, exists := peers[item.ID]
		if !exists {
			continue
		}
		if bound[item.ID] || !item.Outcome.VerifiedPrimaryHTTPS() {
			return status.Error(codes.InvalidArgument, "HTTPS peer must bind to one verified response")
		}
		bound[item.ID] = true
		item.Outcome.HTTPResponse.PeerAddress = peer
	}
	if len(bound) != len(peers) {
		return status.Error(codes.InvalidArgument, "HTTPS peer is missing its original response")
	}
	return nil
}

// authenticateIssuedEntityEvidence keeps the restricted purpose, issued serial
// and current revocation checks before every evidence plane is dispatched.
func (svc *service) authenticateIssuedEntityEvidence(ctx context.Context) (crypto.SPIFFEID, string, error) {
	id, err := svc.authenticateEntityEvidence(ctx)
	if err != nil {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unauthenticated, "evidence identity is not valid")
	}
	if svc.pool == nil || svc.fence == nil {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unavailable, "entity evidence store is not configured")
	}
	leaf, err := peerLeafFromContext(ctx)
	if err != nil {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unauthenticated, "evidence certificate is missing")
	}
	identities := store.NewAgentIdentities(svc.pool)
	known, err := identities.KnownIssuedIdentity(ctx, id.TenantID, id.AgentID,
		id.String(), leaf.SerialNumber.Text(16))
	if err != nil {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unavailable, "evidence identity lookup failed")
	}
	if !known {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unauthenticated, "evidence identity was not issued to this agent")
	}
	revoked, err := identities.IsAgentRevoked(ctx, id.TenantID, id.AgentID)
	if err != nil {
		return crypto.SPIFFEID{}, "", status.Error(codes.Unavailable, "evidence revocation lookup failed")
	}
	if revoked {
		return crypto.SPIFFEID{}, "", status.Error(codes.PermissionDenied, "evidence identity was revoked")
	}
	return id, leaf.SerialNumber.Text(16), nil
}

func parseSNMPPrefixEvidence(snapshot *agentv1.SnmpInterfacePrefixSnapshot) ([]entity.SNMPInterfacePrefix, error) {
	if snapshot == nil {
		return nil, nil
	}
	rows := []entity.SNMPInterfacePrefix{}
	for _, row := range snapshot.Prefixes {
		if row == nil {
			return nil, entity.ErrInvalidClaim
		}
		prefix, err := netip.ParsePrefix(row.Prefix)
		if err != nil {
			return nil, entity.ErrInvalidClaim
		}
		rows = append(rows, entity.SNMPInterfacePrefix{IfIndex: row.IfIndex, Prefix: prefix, OnLink: row.OnLink})
	}
	return entity.NormalizeSNMPInterfacePrefixes(rows)
}

func parseSNMPPhysicalInventory(snapshot *agentv1.SnmpPhysicalInventory) (*entity.SNMPPhysicalInventory, error) {
	if snapshot == nil {
		return nil, nil
	}
	if len(snapshot.ProtoReflect().GetUnknown()) != 0 || len(snapshot.Components) > entity.MaxSNMPPhysicalComponents {
		return nil, entity.ErrInvalidClaim
	}
	decoded := &entity.SNMPPhysicalInventory{Version: snapshot.Version, Available: snapshot.Available}
	for _, row := range snapshot.Components {
		if row == nil || len(row.ProtoReflect().GetUnknown()) != 0 {
			return nil, entity.ErrInvalidClaim
		}
		decoded.Components = append(decoded.Components, entity.SNMPPhysicalComponent{
			Index: row.Index, Class: row.Class, Parent: row.Parent, Manufacturer: row.Manufacturer,
			Model: row.Model, Serial: row.Serial, Hardware: row.Hardware, Firmware: row.Firmware, Software: row.Software,
		})
	}
	return entity.NormalizeSNMPPhysicalInventory(decoded)
}

// entityEvidenceWriteError preserves the public classification of a rejected
// atomic evidence write. The transport never publishes internal store details.
func entityEvidenceWriteError(err error) error {
	switch {
	case errors.Is(err, store.ErrEvidenceIdentityInactive):
		return status.Error(codes.Unauthenticated, "evidence identity is not active")
	case errors.Is(err, entity.ErrInvalidClaim), errors.Is(err, entity.ErrInvalidAlias), errors.Is(err, entity.ErrInvalidSource):
		return status.Error(codes.InvalidArgument, "invalid entity evidence observation")
	case errors.Is(err, entity.ErrConflictingEvidence):
		return status.Error(codes.AlreadyExists, "observation ID was reused for different evidence")
	default:
		return status.Error(codes.Unavailable, "entity evidence write failed")
	}
}

// parseEntityEvidenceObservations decodes the complete authenticated batch;
// any malformed typed document refuses the whole operation before persistence.
func parseEntityEvidenceObservations(ctx context.Context, items []*agentv1.EntityEvidenceObservation, agentID string) ([]entity.Observation, error) {
	observations := make([]entity.Observation, 0, len(items))
	var err error
	for _, item := range items {
		if item == nil {
			return nil, status.Error(codes.InvalidArgument, "evidence observation is missing")
		}
		if (item.GetIcmp() != nil || item.GetProbeOutcome() != nil || item.GetSnmpInterfaceState() != nil || item.GetBmpPeerSession() != nil || item.GetSnmpPhysicalInventory() != nil) && len(item.ProtoReflect().GetUnknown()) != 0 {
			return nil, status.Error(codes.InvalidArgument, "unsupported typed observation fields")
		}
		var addresses []netip.Addr
		if item.AgentAddresses != nil {
			addresses, err = entity.ParseAgentAddressSnapshot(item.AgentAddresses.Addresses)
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, "invalid agent address snapshot")
			}
		}
		prefixes, err := parseSNMPPrefixEvidence(item.SnmpInterfacePrefixes)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid complete SNMP interface prefix snapshot")
		}
		icmp, err := parseICMPMeasurement(item.GetIcmp())
		if err != nil {
			return nil, err
		}
		probeOutcome, err := parseProbeOutcome(item.GetProbeOutcome())
		if err != nil {
			return nil, err
		}
		interfaceState, err := parseSNMPInterfaceState(item.GetSnmpInterfaceState())
		if err != nil {
			return nil, err
		}
		session, err := parseBMPPeerSession(ctx, item.GetBmpPeerSession())
		if err != nil {
			return nil, err
		}
		inventory, err := parseSNMPPhysicalInventory(item.GetSnmpPhysicalInventory())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid SNMP physical inventory snapshot")
		}
		observations = append(observations, entity.Observation{
			ID: item.GetObservationId(),
			Source: entity.SourceKey{
				AgentID: agentID, Kind: entity.SourceKind(item.GetSourceKind()),
				SourceRef: item.GetConfiguredRef(),
			},
			Alias: entity.AliasKey{
				Kind: entity.AliasKind(item.GetAliasKind()), Value: item.GetAliasValue(),
			},
			SourceRef: item.GetSourceRef(), OriginSerial: item.GetOriginSerial(),
			InterfaceName:         item.GetInterfaceName(),
			InterfaceDescription:  item.GetInterfaceDescription(),
			SNMPInterfaceState:    interfaceState,
			BMPPeerSession:        session,
			SystemDescription:     item.GetSystemDescription(),
			SystemName:            item.SystemName,
			AgentAddresses:        addresses,
			SNMPInterfacePrefixes: prefixes,
			SNMPPhysicalInventory: inventory,
			ICMP:                  icmp,
			Outcome:               probeOutcome,
			NeighborProtocol:      item.GetNeighborProtocol(),
			NeighborLocalIfIndex:  item.GetNeighborLocalIfIndex(),
			NeighborLocalPortID:   item.GetNeighborLocalPortId(),
			NeighborRemotePortID:  item.GetNeighborRemotePortId(),
			NeighborChassisID:     item.GetNeighborChassisId(),
			NeighborDeviceName:    item.GetNeighborDeviceName(),
			NeighborAddress:       item.GetNeighborManagementAddress(),
			ObservedAt:            time.Unix(0, item.GetObservedUnixNanos()),
		})
	}
	return observations, nil
}
