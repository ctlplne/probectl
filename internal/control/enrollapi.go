// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Agent enrollment surface (Sprint 11; ADR docs/adr/agent-enrollment.md).
// Both routes are PRE-IDENTITY by design — /enroll is authenticated by the
// one-time join token, /rotate by cryptographic proof of the current SVID
// (chain + key possession). Both ride the U-024 per-IP throttle: an
// unauthenticated caller can only burn its own rate budget; no signing
// happens before the token/proof check.

type enrollmentService interface {
	Enroll(context.Context, enroll.Request, enroll.AuditFunc) (*enroll.Identity, error)
	MintTokenScoped(context.Context, tenancy.Scope, string, string, string, time.Duration) (string, string, error)
	RegisterCollectorForTenant(context.Context, string, string, string, string, string, enroll.AuditFunc) (*enroll.CollectorIdentity, error)
	Rotate(context.Context, enroll.RotateRequest, enroll.AuditFunc) (*enroll.Identity, error)
	RevokeWithAudit(context.Context, string, string, string, func(context.Context, tenancy.Scope, []string, string) error) ([]string, string, error)
	// IssuingWindow is the lifetime of the intermediate that signs every SVID
	// this deployment issues (DPR-177).
	IssuingWindow() (time.Time, time.Time)
}

// SetEnrollService installs the issuance service (nil = enrollment not
// configured; the routes answer 503 with the init instruction).
func (s *Server) SetEnrollService(svc *enroll.Service) {
	if svc == nil {
		s.enrollSvc = nil
		return
	}
	s.enrollSvc = svc
}

// SetAgentRevocationPush installs the LIVE deny-list hook (Sprint 12,
// WIRE-003): main wires it to the agent transport's RevocationList so an API
// revocation refuses handshakes immediately — persistence (and the periodic
// refresher) covers restarts and CLI-side revocations.
func (s *Server) SetAgentRevocationPush(push func(serials []string, spiffeIDs []string)) {
	s.revokePush = push
}

// handleRevokeAgent is the operator path that FEEDS the handshake deny-list
// (WIRE-003 residual): resolves the agent's issued serials + SPIFFE id from
// the registry, persists the revocation, pushes it live, audits it. The
// caller's tenant scopes the revocation (admin RBAC: the `agent.write` permission).
func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) error {
	if s.enrollSvc == nil {
		return apierror.Unavailable("agent enrollment is not configured (run: probectl-control agent-ca init)")
	}
	tenantID, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	agentID := r.PathValue("id")
	// The revocation and its audit record are saved together or not at all.
	serials, spiffeID, err := s.enrollSvc.RevokeWithAudit(r.Context(), tenantID, agentID, auditActor(r),
		func(ctx context.Context, sc tenancy.Scope, serials []string, spiffeID string) error {
			return s.recordAudit(ctx, sc, r, "agent.revoked", agentID, map[string]any{
				"spiffe_id": spiffeID, "live_serials": len(serials),
			})
		})
	if err != nil {
		return err
	}
	if s.revokePush != nil {
		s.revokePush(serials, []string{spiffeID})
	}
	writeJSON(w, http.StatusOK, struct {
		AgentID     string `json:"agent_id"`
		SPIFFEID    string `json:"spiffe_id"`
		LiveSerials int    `json:"live_serials_revoked"`
	}{agentID, spiffeID, len(serials)})
	return nil
}

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) error {
	if s.enrollSvc == nil {
		return apierror.Unavailable("agent enrollment is not configured (run: probectl-control agent-ca init)")
	}
	var req enroll.Request
	if err := decodeJSONLimit(r, 64<<10, &req); err != nil {
		return err
	}
	id, err := s.enrollSvc.Enroll(r.Context(), req, s.auditIssuance(agentEnrolledAuditAction))
	if err != nil {
		tenantID, _ := enroll.RefusalTenant(err)
		switch {
		case errors.Is(err, enroll.ErrAuditFailed):
			return s.issuanceNotAudited(err)
		case errors.Is(err, enroll.ErrInvalidToken):
			// Count the failure against the caller's IP dimension and refuse
			// uninformatively (replay / expiry / unknown look identical).
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidToken, enrollmentSurfaceAgent, tenantID)
			return apierror.Unauthorized("invalid enrollment token")
		case errors.Is(err, enroll.ErrBadCSR):
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidCSR, enrollmentSurfaceAgent, tenantID)
			return apierror.BadRequest("invalid CSR")
		case errors.Is(err, enroll.ErrRevoked):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureRevokedIdentity, enrollmentSurfaceAgent, tenantID)
			return apierror.Unauthorized("enrollment refused")
		}
		s.log.Error("agent enrollment failed", "error", err.Error())
		return apierror.Internal("enrollment failed")
	}
	s.attachTestSyncKey(id)
	writeJSON(w, http.StatusOK, id)
	return nil
}

// handleMintEnrollToken is the ADMIN mint surface (founder decision: API +
// CLI). The token is scoped to the CALLER's tenant — a tenant admin can only
// enroll agents into their own tenant; minting is audited.
func (s *Server) handleMintEnrollToken(w http.ResponseWriter, r *http.Request) error {
	if s.enrollSvc == nil {
		return apierror.Unavailable("agent enrollment is not configured (run: probectl-control agent-ca init)")
	}
	var req struct {
		AgentID    string `json:"agent_id,omitempty"` // optional pin
		Name       string `json:"name,omitempty"`
		TTLSeconds int    `json:"ttl_seconds,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	ttl, err := enrollmentTokenTTL(req.TTLSeconds)
	if err != nil {
		return apierror.BadRequest(err.Error())
	}
	var out struct {
		Token         string    `json:"token"` // shown once, never stored
		ID            string    `json:"id"`
		TenantID      string    `json:"tenant_id"`
		ExpiresAt     time.Time `json:"expires_at"`
		ServerCertPin string    `json:"server_cert_pin,omitempty"`
	}
	err = s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		tenantID := sc.Tenant.String()
		display, id, err := s.enrollSvc.MintTokenScoped(ctx, sc, req.AgentID, req.Name, auditActor(r), ttl)
		if err != nil {
			return err
		}
		out.Token, out.ID, out.TenantID, out.ExpiresAt = display, id, tenantID, time.Now().Add(ttl).UTC()
		if s.cfg != nil && s.cfg.TLSCertFile != "" {
			pin, perr := crypto.CertificatePinFile(s.cfg.TLSCertFile)
			if perr == nil {
				out.ServerCertPin = pin
			}
		}
		return s.recordAudit(ctx, sc, r, "agent.enroll_token_minted", id, map[string]any{
			"agent_pin": req.AgentID, "name": req.Name, "ttl": ttl.String(),
		})
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, out)
	return nil
}

func enrollmentTokenTTL(seconds int) (time.Duration, error) {
	if seconds <= 0 {
		return enroll.EffectiveTokenTTL(0)
	}
	// Bound integer seconds before multiplication: a huge JSON integer must
	// not overflow time.Duration into a short or negative lifetime.
	if seconds > int(enroll.MaxTokenTTL/time.Second) {
		return 0, enroll.ErrTokenTTLTooLong
	}
	return enroll.EffectiveTokenTTL(time.Duration(seconds) * time.Second)
}

type collectorConfigHint struct {
	Env map[string]string `json:"env"`
	// YAML values are strings, or a nested mapping of strings and string
	// lists for a nested config key (bus: {namespace: …, brokers: […]});
	// rendered as-is, it is the collector's own YAML (DPR-053).
	YAML           map[string]any `json:"yaml"`
	StartupCommand string         `json:"startup_command,omitempty"`
}

type collectorRegistrationResponse struct {
	TenantID     string              `json:"tenant_id"`
	AgentID      string              `json:"agent_id"`
	Plane        string              `json:"plane"`
	Hostname     string              `json:"hostname,omitempty"`
	Capabilities []string            `json:"capabilities"`
	Config       collectorConfigHint `json:"config"`
	SVID         *enroll.Identity    `json:"svid,omitempty"`
}

// handleRegisterCollector is the tenant-admin on-ramp for bus-publishing
// collectors. It mirrors enroll-token semantics but consumes the token through
// the caller's tenant first: a stolen token from another tenant is simply
// invalid and remains unspent.
func (s *Server) handleRegisterCollector(w http.ResponseWriter, r *http.Request) error {
	if s.enrollSvc == nil {
		return apierror.Unavailable("agent enrollment is not configured (run: probectl-control agent-ca init)")
	}
	var req struct {
		Token             string `json:"token"`
		Plane             string `json:"plane"`
		Hostname          string `json:"hostname,omitempty"`
		CollectionProfile string `json:"collection_profile,omitempty"`
		CSRPEM            string `json:"csr_pem,omitempty"`
	}
	if err := decodeJSONLimit(r, 16<<10, &req); err != nil {
		return err
	}
	hostname := strings.TrimSpace(req.Hostname)
	collectionProfile, err := collectorCollectionProfile(req.Plane, req.CollectionProfile)
	if err != nil {
		return apierror.BadRequest(err.Error())
	}
	tenantID, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	id, err := s.enrollSvc.RegisterCollectorForTenant(r.Context(), tenantID, req.Token, hostname, req.Plane, req.CSRPEM,
		func(ctx context.Context, sc tenancy.Scope, issued enroll.Issued) error {
			return s.recordAudit(ctx, sc, r, enroll.CollectorAuditAction(issued.Plane), issued.AgentID, map[string]any{
				"plane": issued.Plane, "hostname": hostname, "collection_profile": collectionProfile,
			})
		})
	if err != nil {
		switch {
		case errors.Is(err, enroll.ErrAuditFailed):
			return s.issuanceNotAudited(err)
		case errors.Is(err, enroll.ErrInvalidToken):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidToken, enrollmentSurfaceCollector, tenantID)
			return apierror.Unauthorized("invalid enrollment token")
		case errors.Is(err, enroll.ErrInvalidCollectorPlane):
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidCollectorPlane, enrollmentSurfaceCollector, tenantID)
			return apierror.BadRequest("collector plane must be one of: bgp, bmp, flow, device, ebpf, endpoint, entity")
		case errors.Is(err, enroll.ErrEvidencePinRequired):
			return apierror.BadRequest("entity evidence registration requires a token pinned to an existing agent")
		case errors.Is(err, enroll.ErrBadCSR):
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidCSR, enrollmentSurfaceCollector, tenantID)
			return apierror.BadRequest("collector registration requires a valid csr_pem (required for bmp and entity; optional for ebpf)")
		case errors.Is(err, enroll.ErrRevoked):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureRevokedIdentity, enrollmentSurfaceCollector, tenantID)
			return apierror.Unauthorized("collector registration refused")
		case errors.Is(err, enroll.ErrQuotaExceeded):
			// DPR-081: the same code the test-creation path uses, so an MSP
			// customer at its plan's cap sees one vocabulary everywhere.
			return apierror.Forbidden(err.Error()).WithCode("quota_exceeded")
		}
		// DPR-048: a name the tenant already uses is a 409 the caller can act
		// on, not an opaque 500.
		if ae, ok := apierror.As(err); ok && ae.Kind == apierror.KindConflict {
			return err
		}
		s.log.Error("collector registration failed", "error", err.Error())
		return apierror.Internal("collector registration failed")
	}
	writeJSON(w, http.StatusCreated, s.collectorRegistration(r.Context(), id, hostname, collectionProfile))
	return nil
}

// collectorRegistration is what an operator needs to start the collector.
func (s *Server) collectorRegistration(ctx context.Context, id *enroll.CollectorIdentity, hostname, collectionProfile string) collectorRegistrationResponse {
	busNamespace, _ := store.NewTenants(s.pool).BusNamespace(ctx, id.TenantID)
	config := collectorConfig(id.Plane, id.TenantID, id.AgentID, collectionProfile, busNamespace)
	if busNamespace != "" {
		// FX-48 (F34): a pinned tenant's collector publishes to its
		// residency plane's brokers. A lane its plane cannot carry gets
		// no hint; the control plane refuses that tenant's lanes.
		if _, brokers, err := bus.LaneBrokers(ctx, busNamespace); err == nil {
			config = config.withPlaneBrokers(id.Plane, brokers)
		}
	}
	out := collectorRegistrationResponse{
		TenantID:     id.TenantID,
		AgentID:      id.AgentID,
		Plane:        id.Plane,
		Hostname:     hostname,
		Capabilities: []string{"collector", id.Plane},
		Config:       config,
		SVID:         id.SVID,
	}
	if id.Plane == "entity" {
		out.Capabilities = []string{"evidence"}
	}
	return out
}

// withPlaneBrokers names the brokers a pinned tenant's lanes run on (FX-48,
// F34): its collector must publish there, never to the default brokers.
func (h collectorConfigHint) withPlaneBrokers(plane string, brokers []string) collectorConfigHint {
	if len(brokers) == 0 {
		return h
	}
	joined := strings.Join(brokers, ",")
	switch plane {
	case "bgp":
		h.Env["PROBECTL_BMP_BUS_BROKERS"] = joined
		h.YAML["bus_brokers"] = joined
	case "flow", "device", "endpoint", "ebpf":
		h.Env["PROBECTL_"+strings.ToUpper(plane)+"_BUS_BROKERS"] = joined
		if lane, ok := h.YAML["bus"].(map[string]string); ok {
			h.YAML["bus"] = map[string]any{"namespace": lane["namespace"], "brokers": brokers}
		}
	}
	return h
}

func collectorCollectionProfile(plane, raw string) (string, error) {
	if strings.ToLower(strings.TrimSpace(plane)) != "device" {
		if raw != "" {
			return "", errors.New("collection_profile is valid only for the device collector")
		}
		return "", nil
	}
	if raw == "" {
		return string(device.DefaultCollectionProfile), nil
	}
	profile, err := device.ParseCollectionProfile(raw)
	if err != nil {
		return "", err
	}
	return string(profile), nil
}

func collectorConfig(plane, tenantID, agentID, collectionProfile, busNamespace string) collectorConfigHint {
	if plane == "entity" {
		// An evidence SVID is an extra credential for an existing collector,
		// not a second bus collector or a separate startup command.
		return collectorConfigHint{Env: map[string]string{}, YAML: map[string]any{}}
	}
	h := collectorConfigHint{Env: map[string]string{}, YAML: map[string]any{"tenant_id": tenantID}}
	// DPR-049: agent-published planes publish on the tenant's namespaced lane
	// (strict-lane mode refuses the shared lane); say which one. Every
	// collector reads it as bus.namespace in YAML (DPR-053).
	lane := func(envKey string) {
		if busNamespace == "" {
			return
		}
		h.Env[envKey] = busNamespace
		h.YAML["bus"] = map[string]string{"namespace": busNamespace}
	}
	switch plane {
	case "bgp":
		// DPR-084: the BMP listener reads its tenant and its own registered
		// collector id from PROBECTL_BMP_TENANT_ID + PROBECTL_BMP_AGENT_ID to
		// heartbeat its own fleet entry (so the fleet view can say online/offline
		// about it); empty = no heartbeat. The listener reads PROBECTL_BMP_* only
		// — a PROBECTL_BGP_* tenant key reaches nothing — so hinting those two is
		// what makes an operator who runs it with exactly these hints show online.
		// PROBECTL_BMP_COLLECTOR is the collector label stamped on emitted events.
		h.Env["PROBECTL_BMP_TENANT_ID"] = tenantID
		h.Env["PROBECTL_BMP_AGENT_ID"] = agentID
		h.Env["PROBECTL_BMP_COLLECTOR"] = agentID
		h.Env["PROBECTL_BMP_LISTEN_ADDR"] = ":1179"
		h.Env["PROBECTL_BMP_TLS_CERT_FILE"] = "/etc/probectl/bmp/tls.crt"
		h.Env["PROBECTL_BMP_TLS_KEY_FILE"] = "/etc/probectl/bmp/tls.key"
		h.Env["PROBECTL_BMP_TLS_CA_FILE"] = "/etc/probectl/agent-ca.crt"
		h.Env["PROBECTL_BMP_DATABASE_URL"] = "postgres://bmp_registry@postgres:5432/probectl?sslmode=verify-full"
		h.Env["PROBECTL_BMP_REVOCATION_DATABASE_URL"] = "postgres://bmp_revocation@postgres:5432/probectl?sslmode=verify-full"
		h.Env["PROBECTL_BMP_BUS_MODE"] = "kafka"
		h.Env["PROBECTL_BMP_BUS_BROKERS"] = "kafka-1:9093"
		h.Env["PROBECTL_BMP_BUS_TLS_ENABLED"] = "true"
		h.YAML["collector"] = agentID
		h.YAML["source_type"] = "bmp"
		h.YAML["listen_addr"] = ":1179"
		h.YAML["tls_cert_file"] = "/etc/probectl/bmp/tls.crt"
		h.YAML["tls_key_file"] = "/etc/probectl/bmp/tls.key"
		h.YAML["tls_ca_file"] = "/etc/probectl/agent-ca.crt"
		h.YAML["database_url"] = "postgres://bmp_registry@postgres:5432/probectl?sslmode=verify-full"
		h.YAML["revocation_database_url"] = "postgres://bmp_revocation@postgres:5432/probectl?sslmode=verify-full"
		h.YAML["bus_mode"] = "kafka"
		h.YAML["bus_brokers"] = "kafka-1:9093"
		h.YAML["bus_tls_enabled"] = "true"
		// DPR-049 / WIRE-001: the listener publishes on this tenant's lane and
		// serves only this tenant's routers; strict-lane deployments refuse BGP
		// events on the shared lane.
		lane("PROBECTL_BMP_BUS_NAMESPACE")
		h.StartupCommand = "probectl-bmp-listener"
	case "bmp":
		h.Env["PROBECTL_BMP_ROUTER_ID"] = agentID
		h.YAML["router_id"] = agentID
		h.YAML["identity_plane"] = "bmp"
	case "flow":
		h.Env["PROBECTL_FLOW_TENANT_ID"] = tenantID
		h.Env["PROBECTL_FLOW_AGENT_ID"] = agentID
		h.YAML["agent_id"] = agentID
		lane("PROBECTL_FLOW_BUS_NAMESPACE")
	case "device":
		h.Env["PROBECTL_DEVICE_TENANT_ID"] = tenantID
		h.Env["PROBECTL_DEVICE_AGENT_ID"] = agentID
		h.Env["PROBECTL_DEVICE_PROFILE"] = collectionProfile
		h.YAML["agent_id"] = agentID
		h.YAML["collection_profile"] = collectionProfile
		lane("PROBECTL_DEVICE_BUS_NAMESPACE")
	case "endpoint":
		h.Env["PROBECTL_ENDPOINT_TENANT_ID"] = tenantID
		h.Env["PROBECTL_ENDPOINT_AGENT_ID"] = agentID
		h.YAML["agent_id"] = agentID
		lane("PROBECTL_ENDPOINT_BUS_NAMESPACE")
	case "ebpf":
		// DPR-051: the eBPF agent carries the registered identity as agent_id
		// like every other collector; host stays the observing node's name.
		h.Env["PROBECTL_EBPF_TENANT_ID"] = tenantID
		h.Env["PROBECTL_EBPF_AGENT_ID"] = agentID
		h.YAML["agent_id"] = agentID
		lane("PROBECTL_EBPF_BUS_NAMESPACE")
	}
	return h
}

func (s *Server) handleAgentRotate(w http.ResponseWriter, r *http.Request) error {
	if s.enrollSvc == nil {
		return apierror.Unavailable("agent enrollment is not configured (run: probectl-control agent-ca init)")
	}
	var req enroll.RotateRequest
	if err := decodeJSONLimit(r, 64<<10, &req); err != nil {
		return err
	}
	id, err := s.enrollSvc.Rotate(r.Context(), req, s.auditIssuance(agentIdentityRotatedAuditAction))
	if err != nil {
		tenantID, _ := enroll.RefusalTenant(err)
		switch {
		case errors.Is(err, enroll.ErrAuditFailed):
			return s.issuanceNotAudited(err)
		case errors.Is(err, enroll.ErrInvalidProof), errors.Is(err, enroll.ErrRotationUsed):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidRotationProof, enrollmentSurfaceRotation, tenantID)
			return apierror.Unauthorized("rotation refused")
		case errors.Is(err, enroll.ErrNotOurs), errors.Is(err, enroll.ErrIdentityFixed):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidRotationIdentity, enrollmentSurfaceRotation, tenantID)
			return apierror.Unauthorized("rotation refused")
		case errors.Is(err, enroll.ErrBadCSR):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureInvalidCSR, enrollmentSurfaceRotation, tenantID)
			return apierror.Unauthorized("rotation refused")
		case errors.Is(err, enroll.ErrRevoked):
			s.authLimiter.Fail("ip:" + s.clientIP(r))
			s.recordEnrollmentFailure(r, enrollmentFailureRevokedIdentity, enrollmentSurfaceRotation, tenantID)
			return apierror.Unauthorized("rotation refused")
		}
		s.log.Error("agent rotation failed", "error", err.Error())
		return apierror.Internal("rotation failed")
	}
	// G9: rotation delivers the key too, so an agent enrolled before central
	// test distribution was on (or before this release) gets it at its next
	// renewal instead of needing a manual copy.
	s.attachTestSyncKey(id)
	writeJSON(w, http.StatusOK, id)
	return nil
}

// attachTestSyncKey adds the deployment's test-bundle public key to an issued
// identity (G9, D-41) when central test distribution is configured: the agent
// verifies every pulled test bundle with it. It rides the enrollment and the
// rotation responses, both of which the agent receives over a CA-verified,
// token- or possession-authenticated exchange.
func (s *Server) attachTestSyncKey(id *enroll.Identity) {
	if s.testSync != nil && id != nil {
		id.TestSyncPublicKey = string(s.testSync.PublicKeyPEM())
	}
}
