// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestIncidentCorrelationAndAPI proves the S17 Done-when end to end against
// Postgres: a network alert signal and a BGP signal for the prefix that contains
// its target group into ONE incident, which the timeline API returns with both
// signals, and which PATCH resolves.
func TestIncidentCorrelationAndAPI(t *testing.T) {
	h, db := setupAPI(t)
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	ctx := context.Background()
	tenant := freshTenant(t, db, "incmain")
	now := time.Now().UTC().Truncate(time.Second)

	i1, err := c.Ingest(ctx, incident.Signal{
		TenantID: tenant, Plane: "network", Kind: "alert.firing", Severity: incident.SeverityWarning,
		Title: "high loss to 192.0.2.10", Target: "192.0.2.10", OccurredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	i2, err := c.Ingest(ctx, incident.Signal{
		TenantID: tenant, Plane: "bgp", Kind: "bgp.possible_hijack", Severity: incident.SeverityCritical,
		Title: "possible hijack 192.0.2.0/24", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24",
		OccurredAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if i1.ID != i2.ID {
		t.Fatalf("network + BGP signals should be one incident, got %s and %s", i1.ID, i2.ID)
	}

	// List shows the incident with the correlated aggregates.
	rec := apiReq(t, h, http.MethodGet, "/v1/incidents", tenant, nil)
	var listed struct{ Items []incident.Incident }
	mustJSON(t, rec, &listed)
	var found *incident.Incident
	for i := range listed.Items {
		if listed.Items[i].ID == i1.ID {
			found = &listed.Items[i]
		}
	}
	if found == nil {
		t.Fatal("correlated incident not in the list")
	}
	if found.SignalCount != 2 || found.Severity != incident.SeverityCritical {
		t.Errorf("incident = count %d / severity %q, want 2 / critical", found.SignalCount, found.Severity)
	}

	// Get returns the unified, time-ordered timeline overlaying both planes.
	rec = apiReq(t, h, http.MethodGet, "/v1/incidents/"+i1.ID, tenant, nil)
	var got incident.Incident
	mustJSON(t, rec, &got)
	if len(got.Signals) != 2 || got.Signals[0].Plane != "network" || got.Signals[1].Plane != "bgp" {
		t.Fatalf("timeline = %+v", got.Signals)
	}

	// Resolve.
	rec = apiReq(t, h, http.MethodPatch, "/v1/incidents/"+i1.ID, tenant, map[string]any{"status": "resolved"})
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d: %s", rec.Code, rec.Body)
	}
	var resolved incident.Incident
	mustJSON(t, rec, &resolved)
	if resolved.Status != incident.StatusResolved || resolved.ResolvedAt == nil {
		t.Errorf("resolved = %+v", resolved)
	}

	// Explicit reopen is the reversible lifecycle action; history remains.
	if rec = apiReq(t, h, http.MethodPatch, "/v1/incidents/"+i1.ID, tenant, map[string]any{"status": "open"}); rec.Code != http.StatusOK {
		t.Errorf("reopen = %d, want 200", rec.Code)
	}
	var reopened incident.Incident
	mustJSON(t, rec, &reopened)
	if reopened.Status != incident.StatusOpen || reopened.ResolvedAt != nil {
		t.Errorf("reopened = %+v", reopened)
	}
}

// TestIncidentCorrelationOverrideLifecycle proves the BL-015 acceptance path
// against Postgres: exact signal IDs, tenant-scoped durable override, a fresh
// correlator (restart), explicit reversal, and immutable audit receipts.
func TestIncidentCorrelationOverrideLifecycle(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	tenantA := freshTenant(t, db, "inc-override-a")
	tenantB := freshTenant(t, db, "inc-override-b")
	now := time.Now().UTC().Truncate(time.Second)
	correlator := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	parent, err := correlator.Ingest(ctx, incident.Signal{
		TenantID: tenantA, Plane: "network", Kind: "alert.firing",
		Title: "loss", Target: "192.0.2.10", Severity: incident.SeverityWarning, OccurredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := correlator.Ingest(ctx, incident.Signal{
		TenantID: tenantA, Plane: "bgp", Kind: "bgp.origin_change",
		Title: "independent route change", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24",
		Severity: incident.SeverityCritical, OccurredAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	get := apiReq(t, h, http.MethodGet, "/v1/incidents/"+parent.ID, tenantA, nil)
	var parentFull incident.Incident
	mustJSON(t, get, &parentFull)
	if len(parentFull.Signals) != 2 || parentFull.Signals[1].ID == "" {
		t.Fatalf("incident signal IDs unavailable: %+v", parentFull.Signals)
	}
	if got := parentFull.Signals[1].Attributes["correlation.parent_incident_id"]; got != parent.ID {
		t.Fatalf("suppressed/grouped signal parent = %q, want %q", got, parent.ID)
	}

	create := apiReq(t, h, http.MethodPost, "/v1/incidents/"+parent.ID+"/correlation-overrides", tenantA, map[string]any{
		"signal_id": parentFull.Signals[1].ID,
		"reason":    "route change is independently actionable",
	})
	if create.Code != http.StatusCreated {
		t.Fatalf("create override = %d: %s", create.Code, create.Body.String())
	}
	var created struct {
		Override         incident.CorrelationOverride `json:"override"`
		DetachedIncident incident.Incident            `json:"detached_incident"`
	}
	mustJSON(t, create, &created)
	if !created.Override.Active || created.DetachedIncident.ID == "" || created.DetachedIncident.ID == parent.ID {
		t.Fatalf("created override = %+v / detached=%+v", created.Override, created.DetachedIncident)
	}

	// Another tenant receives the same 404 for foreign and absent evidence.
	foreign := apiReq(t, h, http.MethodPost, "/v1/incidents/"+parent.ID+"/correlation-overrides", tenantB, map[string]any{
		"signal_id": parentFull.Signals[1].ID, "reason": "cross tenant attempt",
	})
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant override = %d, want 404: %s", foreign.Code, foreign.Body.String())
	}

	// A fresh correlator simulates restart/rebuild. It must reload the durable
	// override and append to the independent incident, never the source.
	afterRestart := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	after, err := afterRestart.Ingest(ctx, incident.Signal{
		TenantID: tenantA, Plane: "bgp", Kind: "bgp.origin_change",
		Title: "route change recurrence", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24",
		Severity: incident.SeverityWarning, OccurredAt: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != created.DetachedIncident.ID {
		t.Fatalf("restart discarded override: appended to %s, want detached %s", after.ID, created.DetachedIncident.ID)
	}

	reverse := apiReq(t, h, http.MethodPost,
		"/v1/incidents/"+parent.ID+"/correlation-overrides/"+created.Override.ID+"/reverse",
		tenantA, map[string]any{"reason": "operator confirmed regrouping is safe"})
	if reverse.Code != http.StatusOK {
		t.Fatalf("reverse override = %d: %s", reverse.Code, reverse.Body.String())
	}
	var reversed incident.CorrelationOverride
	mustJSON(t, reverse, &reversed)
	if reversed.Active || reversed.ReversedAt == nil || reversed.ReversalReason == "" {
		t.Fatalf("reversed override = %+v", reversed)
	}

	get = apiReq(t, h, http.MethodGet, "/v1/incidents/"+parent.ID, tenantA, nil)
	mustJSON(t, get, &parentFull)
	if len(parentFull.CorrelationOverrides) != 1 || parentFull.CorrelationOverrides[0].Active {
		t.Fatalf("incident did not retain reversed override history: %+v", parentFull.CorrelationOverrides)
	}
	auditLog := apiReq(t, h, http.MethodGet, "/v1/audit?limit=1000", tenantA, nil)
	if auditLog.Code != http.StatusOK || !strings.Contains(auditLog.Body.String(), "incident.correlation_override_create") || !strings.Contains(auditLog.Body.String(), "incident.correlation_override_reverse") {
		t.Fatalf("override audit receipts missing: %d %s", auditLog.Code, auditLog.Body.String())
	}
}

func TestIncidentCorrelationSerializesAcrossPostgresCorrelators(t *testing.T) {
	_, db := setupAPI(t)
	ctx := context.Background()
	tn, err := store.NewTenants(db.Pool()).Create(ctx,
		fmt.Sprintf("incha-%d", time.Now().UnixNano()), "Incident HA")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	c1 := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	c2 := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	now := time.Now().UTC().Truncate(time.Second)
	const n = 32
	start := make(chan struct{})
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		c := c1
		plane, kind := "network", "alert.firing"
		if i%2 == 1 {
			c = c2
			plane, kind = "bgp", "bgp.possible_hijack"
		}
		wg.Add(1)
		go func(i int, c *incident.Correlator, plane, kind string) {
			defer wg.Done()
			<-start
			_, err := c.Ingest(ctx, incident.Signal{
				TenantID: tn.ID, Plane: plane, Kind: kind, Severity: incident.SeverityWarning,
				Title: fmt.Sprintf("%s signal %02d", plane, i), Target: "203.0.113.10",
				OccurredAt: now.Add(time.Duration(i%3) * time.Second),
			})
			errs <- err
		}(i, c, plane, kind)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ingest: %v", err)
		}
	}

	var open []incident.Incident
	var full *incident.Incident
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			var e error
			open, e = store.Incidents{}.OpenIncidents(ctx, sc)
			if e != nil || len(open) != 1 {
				return e
			}
			full, e = store.Incidents{}.Get(ctx, sc, open[0].ID)
			return e
		}); err != nil {
		t.Fatalf("read incidents: %v", err)
	}
	if len(open) != 1 {
		t.Fatalf("two Postgres correlators opened %d incidents, want exactly 1", len(open))
	}
	if full.SignalCount != n || len(full.Signals) != n {
		t.Fatalf("incident has count=%d signals=%d, want all %d signals in one incident", full.SignalCount, len(full.Signals), n)
	}
	planes := map[string]bool{}
	for _, sig := range full.Signals {
		planes[sig.Plane] = true
	}
	if len(planes) != 2 {
		t.Fatalf("incident planes = %v, want both network and bgp evidence", planes)
	}
}

// TestIncidentsAPITenantIsolation proves an incident in tenant B is invisible to
// the default tenant (RLS, end to end).
func TestIncidentsAPITenantIsolation(t *testing.T) {
	h, db := setupAPI(t)
	tn, err := store.NewTenants(db.Pool()).Create(context.Background(),
		fmt.Sprintf("inciso-%d", time.Now().UnixNano()), "Incident Isolation")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())

	inc, err := c.Ingest(context.Background(), incident.Signal{
		TenantID: tn.ID, Plane: "network", Title: "tenant B incident",
		Target: "192.0.2.10", Severity: incident.SeverityWarning, OccurredAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default tenant cannot fetch tenant B's incident (404).
	if rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant get = %d, want 404", rec.Code)
	}
	// Tenant B can.
	if rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID, tn.ID, nil); rec.Code != http.StatusOK {
		t.Errorf("tenant B get = %d, want 200", rec.Code)
	}
}

// TestIncidentAPIRejectsAbsentTenantBeforeAudit proves a syntactically valid
// but nonexistent dev-auth tenant selector cannot reach the tenant audit
// wrapper. The request fails closed with the same offboarded response as a
// deleted tenant instead of leaking the audit fence's database error as a 500.
func TestIncidentAPIRejectsAbsentTenantBeforeAudit(t *testing.T) {
	h, _ := setupAPI(t)
	rec := apiReq(t, h, http.MethodGet,
		"/v1/incidents/00000000-0000-4000-8000-000000000099",
		"20000000-0000-4000-8000-000000000002", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tenant_offboarded") {
		t.Fatalf("absent tenant: want 403 tenant_offboarded, got %d: %s", rec.Code, rec.Body)
	}
}

// TestIncidentEvidenceReadIsBoundedAndTenantScoped proves the incident-room
// evidence window is bounded without weakening RLS: another tenant receives a
// 404, while the owner sees explicit truncation metadata rather than a false
// healthy zero for omitted evidence.
func TestIncidentEvidenceReadIsBoundedAndTenantScoped(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	tenantA := freshTenant(t, db, "inc-evidence-a")
	tenantB := freshTenant(t, db, "inc-evidence-b")
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	now := time.Now().UTC().Truncate(time.Second)

	incA, err := c.Ingest(ctx, incident.Signal{
		TenantID: tenantA, Plane: "network", Kind: "alert.firing",
		Title: "tenant A bounded evidence", Target: "192.0.2.10",
		Severity: incident.SeverityWarning, OccurredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest(ctx, incident.Signal{
		TenantID: tenantB, Plane: "network", Kind: "alert.firing",
		Title: "tenant B secret evidence", Target: "198.51.100.20",
		Severity: incident.SeverityCritical, OccurredAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantA)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := sc.Q.Exec(ctx, `
				INSERT INTO incident_signals
				  (tenant_id, incident_id, plane, kind, severity, title, occurred_at)
				SELECT $1, $2, 'flow', 'flow.sample', 'info',
				       'bounded evidence ' || n::text, $3::timestamptz + (n || ' milliseconds')::interval
				  FROM generate_series(1, $4) AS n`,
				tenantA, incA.ID, now, incident.MaxSignalsPerRead); err != nil {
				return err
			}
			_, err := sc.Q.Exec(ctx,
				`UPDATE incidents SET signal_count = $2, last_seen_at = $3 WHERE id = $1`,
				incA.ID, incident.MaxSignalsPerRead+1, now.Add(time.Second))
			return err
		}); err != nil {
		t.Fatalf("seed bounded evidence: %v", err)
	}

	if rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+incA.ID, tenantB, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant incident evidence read = %d, want 404", rec.Code)
	}
	rec := apiReq(t, h, http.MethodGet, "/v1/incidents/"+incA.ID, tenantA, nil)
	var got incident.Incident
	mustJSON(t, rec, &got)
	if len(got.Signals) != incident.MaxSignalsPerRead || !got.SignalsTruncated || got.SignalsLimit != incident.MaxSignalsPerRead {
		t.Fatalf("bounded evidence metadata = count %d truncated=%v limit=%d", len(got.Signals), got.SignalsTruncated, got.SignalsLimit)
	}
	if got.SignalCount != incident.MaxSignalsPerRead+1 {
		t.Fatalf("durable signal_count = %d, want %d", got.SignalCount, incident.MaxSignalsPerRead+1)
	}
	if strings.Contains(rec.Body.String(), "tenant B secret evidence") {
		t.Fatal("tenant B evidence leaked into tenant A incident room")
	}
}

func TestThreatDetectionsAPIReadsDurableIncidentSignals(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	tnA := freshTenant(t, db, "detmain")
	tn, err := store.NewTenants(db.Pool()).Create(ctx,
		fmt.Sprintf("detiso-%d", time.Now().UnixNano()), "Detection Isolation")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	inc, err := c.Ingest(ctx, incident.Signal{
		TenantID: tnA,
		Plane:    "threat", Kind: "ioc.botnet_c2", Severity: incident.SeverityCritical,
		Title: "203.0.113.66 matches threat-intel indicator", Target: "203.0.113.66",
		OccurredAt: now,
		Attributes: map[string]string{
			"intel.source": "feodo", "intel.confidence": "90",
			"intel.category": "botnet", "intel.indicator": "203.0.113.66",
			"intel.license": "CC0",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest(ctx, incident.Signal{
		TenantID: tn.ID,
		Plane:    "threat", Kind: "ioc.botnet_c2", Severity: incident.SeverityCritical,
		Title: "secret.other matches threat-intel indicator", Target: "secret.other",
		OccurredAt: now,
		Attributes: map[string]string{
			"intel.source": "feodo", "intel.confidence": "90", "intel.indicator": "secret.other",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// A second detector's signal on the same target, at the same instant,
	// joins the same incident: it must still be its own detection.
	if _, err := c.Ingest(ctx, incident.Signal{
		TenantID: tnA,
		Plane:    "threat", Kind: "ndr.dns_dga", Severity: incident.SeverityWarning,
		Title: "DGA-like DNS lookups", Target: "203.0.113.66", OccurredAt: now,
		Attributes: map[string]string{"detector.rule": "ndr-dns-dga-default", "detector.confidence": "90"},
	}); err != nil {
		t.Fatal(err)
	}

	rec := apiReq(t, h, http.MethodGet, "/v1/threat/detections", tnA, nil)
	var resp struct {
		DetectionsRunning bool               `json:"detections_running"`
		Items             []threat.Detection `json:"items"`
	}
	mustJSON(t, rec, &resp)
	if !resp.DetectionsRunning || len(resp.Items) != 2 {
		t.Fatalf("resp = %+v", resp)
	}
	byKind := map[string]threat.Detection{}
	for _, d := range resp.Items {
		byKind[d.Kind] = d
	}
	if got := byKind["ioc.botnet_c2"]; got.IncidentID != inc.ID || got.Source != "feodo" || got.Indicator != "203.0.113.66" {
		t.Fatalf("detection = %+v, want incident %s / primary tenant IOC", got, inc.ID)
	}
	// Each detection is named by its stored signal: two on one incident are
	// two IDs (the console's Details opens a detection by its ID).
	ioc, dga := byKind["ioc.botnet_c2"], byKind["ndr.dns_dga"]
	if ioc.ID == "" || dga.ID == "" || ioc.ID == dga.ID || dga.IncidentID != inc.ID {
		t.Fatalf("detections on one incident share an ID: %q and %q", ioc.ID, dga.ID)
	}
	stored := apiReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID, tnA, nil)
	if !strings.Contains(stored.Body.String(), ioc.ID) || !strings.Contains(stored.Body.String(), dga.ID) {
		t.Fatal("a detection ID is not its stored signal's ID")
	}
	if strings.Contains(rec.Body.String(), "secret.other") {
		t.Fatalf("CROSS-TENANT LEAK: %s", rec.Body.String())
	}

	rec = apiReq(t, h, http.MethodGet, "/v1/threat/detections", tn.ID, nil)
	if !strings.Contains(rec.Body.String(), "secret.other") || strings.Contains(rec.Body.String(), "203.0.113.66") {
		t.Fatalf("tenant B detection view wrong: %s", rec.Body.String())
	}
}

func TestBGPEventsAPIReadsTenantScopedDurableSignals(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	tnA := freshTenant(t, db, "bgpmain")
	tn, err := store.NewTenants(db.Pool()).Create(ctx,
		fmt.Sprintf("bgpiso-%d", time.Now().UnixNano()), "BGP Isolation")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	match, err := c.Ingest(ctx, incident.Signal{
		TenantID: tnA,
		Plane:    "bgp", Kind: "bgp.possible_hijack", Severity: incident.SeverityCritical,
		Title: "possible hijack 192.0.2.0/24", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24",
		OccurredAt: now,
		Attributes: map[string]string{
			"collector": "rrc00", "new_origin_asn": "64500", "rpki_status": "RPKI_STATUS_INVALID",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest(ctx, incident.Signal{
		TenantID: tnA,
		Plane:    "bgp", Kind: "bgp.origin_change", Severity: incident.SeverityWarning,
		Title: "origin change 198.51.100.0/24", Target: "198.51.100.0/24", Prefix: "198.51.100.0/24",
		OccurredAt: now.Add(time.Second),
		Attributes: map[string]string{"new_origin_asn": "64501"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest(ctx, incident.Signal{
		TenantID: tn.ID,
		Plane:    "bgp", Kind: "bgp.possible_hijack", Severity: incident.SeverityCritical,
		Title: "tenant B hijack 192.0.2.0/24", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24",
		OccurredAt: now.Add(2 * time.Second),
		Attributes: map[string]string{"new_origin_asn": "64500"},
	}); err != nil {
		t.Fatal(err)
	}

	rec := apiReq(t, h, http.MethodGet, "/v1/bgp/events?prefix=192.0.2.0/24&asn=AS64500&limit=10", tnA, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list bgp events = %d: %s", rec.Code, rec.Body)
	}
	var resp struct {
		BGPRunning     bool           `json:"bgp_running"`
		EffectiveLimit int            `json:"effective_limit"`
		Items          []bgpEventItem `json:"items"`
	}
	mustJSON(t, rec, &resp)
	if !resp.BGPRunning || resp.EffectiveLimit != 10 || len(resp.Items) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	if got := resp.Items[0]; got.IncidentID != match.ID || got.ID != match.ID || got.Prefix != "192.0.2.0/24" || got.Attributes["new_origin_asn"] != "64500" {
		t.Fatalf("BGP event = %+v, want primary tenant matching signal", got)
	}
	if strings.Contains(rec.Body.String(), "tenant B hijack") || strings.Contains(rec.Body.String(), "198.51.100.0/24") {
		t.Fatalf("BGP event view leaked wrong rows: %s", rec.Body)
	}
	rec = apiReq(t, h, http.MethodGet, "/v1/bgp/events?limit=1", tnA, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) || strings.Contains(rec.Body.String(), "tenant B hijack") {
		t.Fatalf("bounded tenant BGP events concealed another event or leaked a tenant: %d %s", rec.Code, rec.Body)
	}

	// The flag says whether anyone looks, whatever the filter finds, and for a
	// tenant with no routing source it says no even while its neighbours have one.
	running := func(tenant, query string) bool {
		t.Helper()
		var got struct {
			BGPRunning bool           `json:"bgp_running"`
			Items      []bgpEventItem `json:"items"`
		}
		mustJSON(t, apiReq(t, h, http.MethodGet, "/v1/bgp/events"+query, tenant, nil), &got)
		if len(got.Items) != 0 {
			t.Fatalf("expected no events for %s%s: %+v", tenant, query, got.Items)
		}
		return got.BGPRunning
	}
	if !running(tnA, "?prefix=203.0.113.0/24") {
		t.Fatal("a tenant with routing signals reads as unmeasured when the filter matches none")
	}
	quiet, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("bgp-quiet-%d", time.Now().UnixNano()), "Quiet")
	if err != nil {
		t.Fatal(err)
	}
	if running(quiet.ID, "") {
		t.Fatal("a tenant nobody watches reads as measured")
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(quiet.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Agents{}).Register(ctx, sc, "5b0f7f3e-2f0a-4a51-9f6b-5a4b1d9f0a17", "edge-bgp", "edge", "", "spiffe://probectl/test/"+quiet.ID, []string{"collector", "bgp"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !running(quiet.ID, "") {
		t.Fatal("a tenant with a registered BGP collector reads as unmeasured")
	}

	rec = apiReq(t, h, http.MethodGet, "/v1/bgp/events?prefix=192.0.2.0/24&asn=64500", tn.ID, nil)
	if !strings.Contains(rec.Body.String(), "tenant B hijack") || strings.Contains(rec.Body.String(), "possible hijack 192.0.2.0/24") {
		t.Fatalf("tenant B BGP view wrong: %s", rec.Body.String())
	}
}
