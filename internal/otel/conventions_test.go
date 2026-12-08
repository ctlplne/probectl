// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otel

import (
	"testing"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
)

// TestResultAttributesConformToConventions is the semantic-convention conformance
// check (S6 Done-when): the core Result->attribute mapping must only ever emit
// OTel-standard or probectl.* names, never an invented attribute where an OTel
// convention exists. Runs in CI (test-go).
func TestResultAttributesConformToConventions(t *testing.T) {
	r := &resultv1.Result{
		TenantId:            "tenant-1",
		AgentId:             "agent-1",
		CanaryType:          "icmp",
		ServerAddress:       "example.com",
		ServerPort:          443,
		NetworkTransport:    "tcp",
		NetworkProtocolName: "http",
	}
	attrs := ResultAttributes(r)
	for k := range attrs {
		if !KnownAttributes[k] {
			t.Errorf("attribute %q is not an OTel/probectl convention name (invented attribute)", k)
		}
	}

	want := map[string]string{
		AttrTenantID:         "tenant-1",
		AttrAgentID:          "agent-1",
		AttrCanaryType:       "icmp",
		AttrServerAddress:    "example.com",
		AttrServerPort:       "443",
		AttrNetworkTransport: "tcp",
		AttrNetworkProtocol:  "http",
	}
	for k, v := range want {
		if attrs[k] != v {
			t.Errorf("%s = %q, want %q", k, attrs[k], v)
		}
	}
}

func TestResultAttributesOmitsEmptyOptionals(t *testing.T) {
	attrs := ResultAttributes(&resultv1.Result{TenantId: "t", AgentId: "a", CanaryType: "noop"})
	if _, ok := attrs[AttrServerAddress]; ok {
		t.Error("server.address should be omitted when empty")
	}
	if _, ok := attrs[AttrServerPort]; ok {
		t.Error("server.port should be omitted when zero")
	}
	if len(attrs) != 3 {
		t.Errorf("expected only the 3 identity attributes, got %v", attrs)
	}
}

func TestResultAttributesRejectsUnknownAndMapsLegacyProbeKeys(t *testing.T) {
	for _, tc := range []struct {
		name, legacy, canonical string
	}{
		{"voice codec", "voice.codec", "probectl.voice.codec"},
		{"voice model", "voice.model", "probectl.voice.model"},
		{"voice method", "voice.method", "probectl.voice.method"},
		{"voice estimate", "voice.one_way_estimate", "probectl.voice.one_way_estimate"},
		{"mesh role", "a2a.role", "probectl.a2a.role"},
		{"mesh mode", "a2a.mode", "probectl.a2a.mode"},
		{"mesh peer", "a2a.peer_agent_id", "probectl.a2a.peer_agent_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &resultv1.Result{TenantId: "owned-tenant", AgentId: "owned-agent", CanaryType: "voice",
				Attributes: map[string]string{
					tc.legacy: "legacy", "unregistered.agent.key": "must-not-export",
					AttrTenantID: "forged-tenant", AttrAgentID: "forged-agent",
					AttrCanaryType: "forged-type", AttrBGPPrefix: "198.51.100.0/24",
				}}
			attrs := ResultAttributes(r)
			if attrs[tc.canonical] != "legacy" || attrs[tc.legacy] != "" ||
				attrs["unregistered.agent.key"] != "" || attrs[AttrBGPPrefix] != "" ||
				attrs[AttrTenantID] != "owned-tenant" || attrs[AttrAgentID] != "owned-agent" ||
				attrs[AttrCanaryType] != "voice" || r.GetAttributes()[tc.legacy] != "legacy" {
				t.Fatalf("result mapping changed raw result or exported an unsafe key: %+v", attrs)
			}
			r.Attributes[tc.canonical] = "canonical"
			if got := ResultAttributes(r)[tc.canonical]; got != "canonical" {
				t.Fatalf("canonical key lost precedence over legacy alias: %q", got)
			}
		})
	}
	attrs := ResultAttributes(&resultv1.Result{TenantId: "t", Attributes: map[string]string{
		"url.full": "https://example.invalid/", "http.request.method": "GET", "probectl.unknown": "drop",
	}})
	if attrs["url.full"] == "" || attrs["http.request.method"] != "GET" || attrs["probectl.unknown"] != "" {
		t.Fatalf("registered OTel keys lost or unknown probectl key exported: %+v", attrs)
	}
}
