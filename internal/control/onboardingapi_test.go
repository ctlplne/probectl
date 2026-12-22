// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestOnboardingProgressTenantResultIsolation(t *testing.T) {
	results := NewLatestResults(10)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	results.Record("tenant-a", ResultView{
		AgentID: "agent-a", Type: "http", Target: "checkout.tenant-a.example",
		Success: false, ObservedAt: now,
	})

	var tenantA, tenantB onboardingProgressResponse
	applyOnboardingResults(&tenantA, results.List("tenant-a"))
	applyOnboardingResults(&tenantB, results.List("tenant-b"))

	if !tenantA.FirstResultReceived || !tenantA.FirstFindingVisible || tenantA.FirstFinding == nil {
		t.Fatalf("tenant A did not receive its finding: %+v", tenantA)
	}
	if tenantA.FirstFinding.Target != "checkout.tenant-a.example" {
		t.Fatalf("tenant A finding target = %q", tenantA.FirstFinding.Target)
	}
	if tenantB.FirstResultReceived || tenantB.FirstFindingVisible || tenantB.FirstFinding != nil {
		t.Fatalf("tenant B received tenant A progress: %+v", tenantB)
	}
}

func TestOnboardingProgressMilestonesExcludeToken(t *testing.T) {
	out := onboardingProgressResponse{AgentEnrollTokenCreated: true, FirstTestCreated: true, ScimTokenCreated: true}
	setOnboardingReadinessCount(&out)
	if out.ReadinessStepsComplete != 0 || out.ReadinessStepsTotal != 4 {
		t.Fatalf("setup artifacts advanced readiness: %+v", out)
	}

	out.AgentConnected = true
	out.ProducerHealthy = true
	out.FirstResultReceived = true
	out.FirstFindingVisible = true
	out.ReadinessStepsComplete = 0
	setOnboardingReadinessCount(&out)
	if out.ReadinessStepsComplete != 4 {
		t.Fatalf("operational milestones = %d, want 4", out.ReadinessStepsComplete)
	}
}

func TestOnboardingProgressProducerStates(t *testing.T) {
	rows := []store.ProducerReadiness{
		{ID: "synthetic", Registered: true, Connected: true, Healthy: true},
		{ID: "flow", Registered: true, Connected: true},
		{ID: "bgp", Registered: true},
		{ID: "endpoint"},
	}
	got := onboardingProducerReadiness(rows, func(string) bool { return true })
	want := []onboardingReadinessState{onboardingReady, onboardingBlocked, onboardingBlocked, onboardingBlocked}
	for i := range want {
		if got[i].State != want[i] || got[i].NextAction == "" {
			t.Fatalf("producer %s = %+v, want state %s and a next action", rows[i].ID, got[i], want[i])
		}
	}
}

func TestOnboardingProgressProducerNextActionsAreAuthorized(t *testing.T) {
	rows := []store.ProducerReadiness{{ID: "synthetic", Registered: true, Connected: true, Healthy: true}}
	got := onboardingProducerReadiness(rows, func(string) bool { return false })
	if len(got) != 1 || got[0].NextAction != "/onboarding" {
		t.Fatalf("unauthorized producer action escaped: %+v", got)
	}
}

func TestOnboardingProgressEngineInventory(t *testing.T) {
	server := &Server{cfg: &config.Config{NDREnabled: true, SIEMEnabled: true, CTEnabled: true}}
	items, err := server.onboardingEngineReadiness(
		context.Background(), tenancy.Scope{Tenant: "tenant-a"}, nil,
		func(string) bool { return true },
	)
	if err != nil {
		t.Fatalf("engine readiness: %v", err)
	}
	got := make(map[string]onboardingReadiness, len(items))
	for _, item := range items {
		got[item.ID] = item
		if item.State != onboardingReady && item.State != onboardingQuiet && item.State != onboardingBlocked {
			t.Fatalf("engine %s has invalid state %q", item.ID, item.State)
		}
		if item.NextAction == "" {
			t.Fatalf("engine %s has no authorized next action", item.ID)
		}
	}
	for _, id := range []string{
		"synthetic-results", "flow-analytics", "otlp", "device-telemetry", "ebpf",
		"topology", "cost", "slo", "alerting", "compliance", "outage", "rum",
		"carbon", "tls-posture", "ct-correlation", "threat-intel", "ndr",
		"threat-detections", "endpoint-dem", "secrets", "cmdb", "outage-feeds",
		"oncall-dispatch", "siem-export",
	} {
		if _, ok := got[id]; !ok {
			t.Errorf("config-gated engine %s is missing", id)
		}
	}
}

func TestOnboardingProgressPermissionGateFailsClosed(t *testing.T) {
	server := &Server{cfg: &config.Config{NDREnabled: true, SIEMEnabled: true, CTEnabled: true}}
	items, err := server.onboardingEngineReadiness(
		context.Background(), tenancy.Scope{Tenant: "tenant-a"}, nil,
		func(string) bool { return false },
	)
	if err != nil {
		t.Fatalf("engine readiness: %v", err)
	}
	for _, item := range items {
		if item.State != onboardingBlocked || item.NextAction != "/onboarding" {
			t.Fatalf("unauthorized engine %s leaked readiness/action: %+v", item.ID, item)
		}
	}
}

// D-57: onboarding hands out allow_private_targets: true only for a
// single-tenant install, so the profile it reports must be exactly the
// configured one of the three documented values, and nothing (the UI then
// suggests false) when the server has no config or an unknown value.
func TestOnboardingDeploymentProfileReportsOnlyKnownProfiles(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
		want string
	}{
		{"no config", nil, ""},
		{"single", &config.Config{DeploymentProfile: "single"}, "single"},
		{"multi-tenant", &config.Config{DeploymentProfile: "multi-tenant"}, "multi-tenant"},
		{"regulated", &config.Config{DeploymentProfile: "regulated"}, "regulated"},
		{"empty", &config.Config{}, ""},
		{"unknown", &config.Config{DeploymentProfile: "Single"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := (&Server{cfg: tc.cfg}).onboardingDeploymentProfile(); got != tc.want {
				t.Fatalf("profile = %q, want %q", got, tc.want)
			}
		})
	}
	b, err := json.Marshal(onboardingProgressResponse{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "deployment_profile") {
		t.Fatalf("an unknown profile must be omitted, not reported: %s", b)
	}
}

// DPR-1102: the carbon engine sent people to /carbon and browser monitoring to
// /rum, and the console has neither page. Every link onboarding can return must
// open a page the console routes, and an admin section that exists.
func TestOnboardingLinksOpenRealPages(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "web", "src", "routes"}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	pages := map[string]bool{}
	for _, m := range regexp.MustCompile(`<Route path="(/[^"*]*)"`).FindAllStringSubmatch(read("AppRoutes.tsx"), -1) {
		pages[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`\{ id: '([a-z]+)', labelKey: 'planes\.tab`).FindAllStringSubmatch(read("PlanesPage.tsx"), -1) {
		pages["/planes/"+m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^    id: '([a-z]+)',$`).FindAllStringSubmatch(read("admin", "adminSectionList.ts"), -1) {
		pages["/admin?section="+m[1]] = true
	}
	if len(pages) < 30 {
		t.Fatalf("read only %d pages from the console's routes; the check has stopped seeing them", len(pages))
	}

	all := func(string) bool { return true }
	links := map[string]string{}
	engines, err := (&Server{cfg: &config.Config{}}).onboardingEngineReadiness(t.Context(), tenancy.Scope{Tenant: "tenant-a"}, nil, all)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range engines {
		links["engine "+e.ID] = e.NextAction
	}
	for _, id := range []string{"synthetic", "flow", "bgp", "device", "ebpf", "endpoint"} {
		links["producer "+id] = producerSurface(id)
	}
	if len(links) < 25 {
		t.Fatalf("collected only %d onboarding links", len(links))
	}
	for name, link := range links {
		if !pages[link] {
			t.Errorf("%s links to %s, which is not a page in the console", name, link)
		}
	}
}
