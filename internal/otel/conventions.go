// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otel

import (
	"maps"
	"strconv"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
)

// SemConvVersion pins the OpenTelemetry semantic-convention version whose
// attribute names probectl's mapping follows (SCHEMA-004). It is emitted as the
// OTLP Resource/ScopeMetrics SchemaUrl and as the InstrumentationScope Version,
// so a downstream collector can machine-detect which convention version the
// hand-mapped keys (server.address, network.transport, ...) conform to. When we
// adopt a newer semconv revision (renames/unit changes), bump this single
// constant and re-verify the mapping — the conformance test fails if the emitted
// SchemaUrl drifts from it.
const (
	SemConvVersion = "1.27.0"
	// SchemaURL is the canonical OTel schema URL for SemConvVersion. The OTLP
	// spec carries the convention version as this URL, never a bare version.
	SchemaURL = "https://opentelemetry.io/schemas/" + SemConvVersion
	// ScopeName / ScopeVersion identify probectl as the instrumentation scope.
	// ScopeVersion is the probectl build's mapping version (tracks SemConvVersion).
	ScopeName    = "probectl"
	ScopeVersion = SemConvVersion
)

// OTel resource + network semantic-convention attribute keys probectl emits. The
// names follow the OpenTelemetry specification; probectl-specific identity uses the
// probectl.* namespace, since OTel has no standard tenancy attribute.
const (
	AttrTenantID         = "probectl.tenant.id"
	AttrAgentID          = "probectl.agent.id"
	AttrCanaryType       = "probectl.canary.type"
	AttrTestID           = "probectl.test.id"
	AttrTestInterval     = "probectl.test.interval_seconds"
	AttrServerAddress    = "server.address"
	AttrServerPort       = "server.port"
	AttrNetworkTransport = "network.transport"
	AttrNetworkProtocol  = "network.protocol.name"
)

// KnownAttributes is the set of attribute keys the core mapping may emit — OTel
// standard names plus the probectl.* namespace. The conformance test asserts
// ResultAttributes never emits a key outside this set, i.e. probectl does not
// invent an attribute name where an OTel convention already exists.
//
// OTel semconv 1.27.0 standard keys are used where a standard exists; keys
// with no OTel equivalent live under the probectl.* namespace (ARCH-001).
var KnownAttributes = map[string]bool{
	// Core identity (probectl namespace — no OTel standard for tenancy).
	AttrTenantID:     true,
	AttrAgentID:      true,
	AttrCanaryType:   true,
	AttrTestID:       true,
	AttrTestInterval: true,
	// OTel network semantic conventions (semconv 1.27.0).
	AttrServerAddress:    true,
	AttrServerPort:       true,
	AttrNetworkTransport: true,
	AttrNetworkProtocol:  true,
	// OTel network peer (semconv 1.27.0) — emitted by HTTP + ICMP canaries.
	"network.peer.address":     true,
	"network.peer.port":        true,
	"network.protocol.version": true,
	// OTel HTTP semantic conventions (semconv 1.27.0) — emitted by HTTP canary.
	"http.response.status_code": true,
	"http.request.method":       true,
	"url.full":                  true,
	// OTel TLS semantic conventions (semconv 1.27.0) — emitted by HTTP canary.
	"tls.protocol.version": true,
	"tls.cipher.suite":     true, // was "tls.cipher" — renamed to OTel standard (ARCH-001)
	// probectl.* namespace: ICMP canary specifics (no OTel standard).
	"probectl.icmp.mode":                 true,
	"probectl.icmp.dropped_seqs":         true,
	"probectl.icmp.drop_send_offsets_ms": true,
	// probectl.* namespace: DNS canary specifics (no OTel standard).
	"probectl.dns.rcode":     true,
	"probectl.dns.answer":    true,
	"probectl.dns.dnssec":    true,
	"probectl.dns.trace":     true,
	"probectl.dns.qtype":     true,
	"probectl.dns.transport": true,
	"probectl.dns.mode":      true,
	"probectl.dns.server":    true,
	// probectl.* namespace: TLS detail keys (no OTel standard).
	"probectl.tls.resumed":               true,
	"probectl.tls.verification_disabled": true,
	"probectl.tls.server.verified":       true,
	"probectl.tls.server.subject":        true,
	"probectl.tls.server.issuer":         true,
	"probectl.tls.server.not_before":     true,
	"probectl.tls.server.not_after":      true,
	"probectl.tls.server.san":            true,
	"probectl.tls.server.chain":          true,
	"probectl.tls.server.cert":           true,
	// probectl.* namespace: voice/RTP canary specifics (no OTel standard).
	"probectl.voice.jitter_buffer_ms": true,
	"probectl.voice.codec":            true,
	"probectl.voice.model":            true,
	"probectl.voice.method":           true,
	"probectl.voice.one_way_estimate": true,
	// probectl.* namespace: SIP canary specifics (no OTel standard).
	"probectl.sip.transport":   true,
	"probectl.sip.status_code": true,
	"probectl.sip.reason":      true,
	"probectl.sip.server":      true,
	// probectl.* namespace: agent-to-agent mesh result specifics.
	"probectl.a2a.role":          true,
	"probectl.a2a.mode":          true,
	"probectl.a2a.peer_agent_id": true,
}

// resultKnownAttributes is frozen before the other signal mappings register
// their own keys into KnownAttributes. A probe result must not be able to
// inject flow, BGP or arbitrary agent keys into the OTLP resource.
var resultKnownAttributes = maps.Clone(KnownAttributes)

// Raw probe results keep these shipped keys for the UI and mesh verifier. The
// OTLP resource uses the namespaced form; a supplied canonical key wins over
// the legacy alias when both are present.
var resultAttributeAliases = map[string]string{
	"voice.codec":            "probectl.voice.codec",
	"voice.model":            "probectl.voice.model",
	"voice.method":           "probectl.voice.method",
	"voice.one_way_estimate": "probectl.voice.one_way_estimate",
	"a2a.role":               "probectl.a2a.role",
	"a2a.mode":               "probectl.a2a.mode",
	"a2a.peer_agent_id":      "probectl.a2a.peer_agent_id",
}

// identityAttrs are the keys whose values come from the result's own identity
// fields (re-stamped from the agent's mTLS identity on ingest), never from the
// free-form attributes map an agent fills in.
var identityAttrs = map[string]bool{
	AttrTenantID:   true,
	AttrAgentID:    true,
	AttrCanaryType: true,
}

// ResultAttributes maps a Result to its OTel resource + network attributes — the
// canonical mapping the TSDB labels (S6) and the OTLP layer (S22) build on. The
// result's own attributes map contributes only declared result keys; shipped
// voice/A2A aliases become namespaced OTLP keys. Identity keys are written from
// the result's identity fields and cannot be overridden by the attributes map:
// tenant_id is the TSDB isolation label (docs/guardrails.md G7-1).
func ResultAttributes(r *resultv1.Result) map[string]string {
	attrs := make(map[string]string, len(r.GetAttributes())+8)
	if v := r.GetServerAddress(); v != "" {
		attrs[AttrServerAddress] = v
	}
	if v := r.GetServerPort(); v != 0 {
		attrs[AttrServerPort] = strconv.FormatUint(uint64(v), 10)
	}
	if v := r.GetNetworkTransport(); v != "" {
		attrs[AttrNetworkTransport] = v
	}
	if v := r.GetNetworkProtocolName(); v != "" {
		attrs[AttrNetworkProtocol] = v
	}
	for k, v := range r.GetAttributes() {
		if !identityAttrs[k] && resultKnownAttributes[k] {
			attrs[k] = v
		}
	}
	for legacy, canonical := range resultAttributeAliases {
		if value, ok := r.GetAttributes()[legacy]; ok {
			if _, supplied := r.GetAttributes()[canonical]; !supplied {
				attrs[canonical] = value
			}
		}
	}
	attrs[AttrTenantID] = r.GetTenantId()
	attrs[AttrAgentID] = r.GetAgentId()
	attrs[AttrCanaryType] = r.GetCanaryType()
	return attrs
}
