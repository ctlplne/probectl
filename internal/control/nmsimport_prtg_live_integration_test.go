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
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/nmsimport"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// prtgStandIn serves PRTG API v2's experimental device, group and probe lists
// as Paessler's API v2 reference documents them: GET
// /api/v2/experimental/{devices,groups,probes}, a bearer API key, tree nodes
// whose parent is an object, and offset/limit paging (limit 0 or absent
// returns up to 3,000 objects). Each API key sees its own inventory, and
// every request is recorded.
type prtgStandIn struct {
	mu       sync.Mutex
	byKey    map[string]map[string][]map[string]any
	requests []string
}

func (p *prtgStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	resource := strings.TrimPrefix(r.URL.Path, "/api/v2/experimental/")
	p.mu.Lock()
	p.requests = append(p.requests, key+" "+r.URL.RequestURI())
	inventory := p.byKey[key]
	list, listed := inventory[resource]
	p.mu.Unlock()
	if !bearer || inventory == nil {
		http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !listed || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	limit, offset := 100, 0
	if text := r.URL.Query().Get("limit"); text != "" {
		limit, _ = strconv.Atoi(text)
	}
	if limit <= 0 || limit > 3000 {
		limit = 3000
	}
	if text := r.URL.Query().Get("offset"); text != "" {
		offset, _ = strconv.Atoi(text)
	}
	page := []map[string]any{}
	if offset < len(list) {
		page = list[offset:min(len(list), offset+limit)]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func (p *prtgStandIn) set(key, resource string, list []map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.byKey[key] == nil {
		p.byKey[key] = map[string][]map[string]any{}
	}
	p.byKey[key][resource] = list
}

func (p *prtgStandIn) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.requests...)
}

func prtgNode(id, name, parent, parentType string, host string) map[string]any {
	node := map[string]any{"id": id, "name": name,
		"parent": map[string]string{"id": parent, "type": parentType}}
	if host != "" {
		node["basic"] = map[string]string{"host": host, "password": "prtg-device-secret"}
	}
	return node
}

// prtgKeyResolver resolves each tenant's reference to its own PRTG API key.
type prtgKeyResolver map[string]string

func (prtgKeyResolver) Health() []secrets.BackendHealth { return nil }

func (r prtgKeyResolver) ResolveBytesUncached(_ context.Context, ref string) ([]byte, func(), error) {
	value := []byte(r[ref])
	return value, func() {
		for i := range value {
			value[i] = 0
		}
	}, nil
}

// TestPRTGLiveImportReadsEveryPageThroughTheRoutes (FX-48, F18): two tenants
// each configure a PRTG source and read it live, one page per advance,
// through the shipped routes against a stand-in PRTG API v2. Tenant A has
// 3,001 devices, two pages of its device list; each tenant's requests carry
// only its own key, ask for 3,000 objects at a time and follow the offsets.
// Every captured page is read again before the plan seals; a list that
// changed in between is refused until it reads the same. The sealed rows
// keep each node's parent ID from PRTG's parent object and never a device
// password. A reviewed plan is read once more before apply, and neither
// tenant can advance the other's plan.
func TestPRTGLiveImportReadsEveryPageThroughTheRoutes(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	a, b := freshTenant(t, db, "prtg-live-a"), freshTenant(t, db, "prtg-live-b")
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(),
			`DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a, b}); err != nil {
			t.Errorf("remove PRTG live fixtures: %v", err)
		}
	})
	prtg := &prtgStandIn{byKey: map[string]map[string][]map[string]any{}}
	devicesA := make([]map[string]any, 0, 3001)
	for i := range 3001 {
		devicesA = append(devicesA, prtgNode(strconv.Itoa(10000+i), fmt.Sprintf("west-sw-%04d", i), "51",
			"REFERENCED_GROUP", fmt.Sprintf("10.20.%d.%d", i/250, 1+i%250)))
	}
	prtg.set("prtg-key-a", "devices", devicesA)
	prtg.set("prtg-key-a", "groups", []map[string]any{
		prtgNode("50", "Branch West", "1", "REFERENCED_PROBE", ""),
		prtgNode("51", "West Core", "50", "REFERENCED_GROUP", ""),
	})
	prtg.set("prtg-key-a", "probes", []map[string]any{prtgNode("1", "West probe", "0", "REFERENCED_ROOT", "")})
	devicesB := []map[string]any{
		prtgNode("20001", "depot-r1", "60", "REFERENCED_GROUP", "192.0.2.10"),
		prtgNode("20002", "depot-r2", "60", "REFERENCED_GROUP", "192.0.2.11"),
	}
	prtg.set("prtg-key-b", "devices", devicesB)
	prtg.set("prtg-key-b", "groups", []map[string]any{prtgNode("60", "Depot", "2", "REFERENCED_PROBE", "")})
	prtg.set("prtg-key-b", "probes", []map[string]any{prtgNode("2", "Depot probe", "0", "REFERENCED_ROOT", "")})
	server := httptest.NewTLSServer(prtg)
	defer server.Close()
	caFile := filepath.Join(t.TempDir(), "prtg-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
		Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	prefix := "vault:probectl/nms/{tenant}/"
	ref := func(tenant string) string { return strings.Replace(prefix, "{tenant}", tenant, 1) + "prtg" }
	srv.cfg.NMSImportApprovedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	srv.cfg.NMSImportRefPrefix = prefix
	srv.cfg.NMSImportCAFile = caFile
	srv.cfg.NMSImportTimeout = 5 * time.Second
	srv.WithSecrets(prtgKeyResolver{ref(a): "prtg-key-a", ref(b): "prtg-key-b"})
	h := srv.Handler()

	type lane struct{ tenant, contextID, planID string }
	open := func(tenant string) *lane {
		t.Helper()
		response := apiReq(t, h, http.MethodPost, "/v1/entity-contexts", tenant,
			map[string]string{"site_label": "PRTG lab", "vrf_label": "Private"})
		var routing entity.ContextRecord
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &routing) != nil {
			t.Fatalf("create import context: %d %s", response.Code, response.Body.String())
		}
		l := &lane{tenant: tenant, contextID: routing.ContextID}
		response = apiReq(t, h, http.MethodPost, "/v1/nms-imports/sources", tenant, map[string]string{
			"context_id": l.contextID, "instance_ref": "prtg-lab", "https_origin": server.URL,
			"credential_ref": ref(tenant), "source_kind": "prtg"})
		if response.Code != http.StatusCreated || strings.Contains(response.Body.String(), ref(tenant)) {
			t.Fatalf("configure PRTG source: %d %s", response.Code, response.Body.String())
		}
		response = apiReq(t, h, http.MethodPost, "/v1/nms-imports/live-plans", tenant, map[string]string{
			"context_id": l.contextID, "instance_ref": "prtg-lab", "source_kind": "prtg"})
		var plan struct {
			PlanID string `json:"plan_id"`
			State  string `json:"state"`
		}
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &plan) != nil ||
			plan.State != "capturing" {
			t.Fatalf("start PRTG live plan: %d %s", response.Code, response.Body.String())
		}
		l.planID = plan.PlanID
		return l
	}
	left, right := open(a), open(b)
	if got := prtg.seen(); len(got) != 0 {
		t.Fatalf("configuring or starting a plan contacted PRTG: %v", got)
	}
	advance := func(l *lane, contextID string) (int, nmsimport.LiveCaptureProgress) {
		t.Helper()
		response := apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+l.planID+"/advance", l.tenant,
			map[string]string{"context_id": contextID})
		var progress nmsimport.LiveCaptureProgress
		_ = json.Unmarshal(response.Body.Bytes(), &progress)
		return response.Code, progress
	}
	if code, _ := advance(left, right.contextID); code != http.StatusNotFound || len(prtg.seen()) != 0 {
		t.Fatalf("a foreign routing context advanced a PRTG plan: %d", code)
	}
	if code, _ := advance(&lane{tenant: b, planID: left.planID}, right.contextID); code != http.StatusNotFound || len(prtg.seen()) != 0 {
		t.Fatalf("another tenant advanced a PRTG plan: %d", code)
	}

	// Tenant A: every page, then every page again, then the seal.
	var stages []string
	var snapshotA string
	for i := 0; i < 12 && snapshotA == ""; i++ {
		code, progress := advance(left, left.contextID)
		if code != http.StatusOK {
			t.Fatalf("advance %d of A's PRTG plan: %d after %v", i, code, stages)
		}
		stages = append(stages, progress.CompletedStage)
		snapshotA = progress.SnapshotHash
	}
	want := []string{"devices", "devices", "groups", "probes", "verify_devices", "verify_devices",
		"verify_groups", "verify_probes", "complete"}
	if strings.Join(stages, ",") != strings.Join(want, ",") || snapshotA == "" {
		t.Fatalf("A's PRTG stages = %v, want %v and a seal", stages, want)
	}
	wantRequests := []string{
		"prtg-key-a /api/v2/experimental/devices?limit=3000&offset=0",
		"prtg-key-a /api/v2/experimental/devices?limit=3000&offset=3000",
		"prtg-key-a /api/v2/experimental/groups?limit=3000&offset=0",
		"prtg-key-a /api/v2/experimental/probes?limit=3000&offset=0",
	}
	wantRequests = append(wantRequests, wantRequests...)
	if got := prtg.seen(); strings.Join(got, "\n") != strings.Join(wantRequests, "\n") {
		t.Fatalf("A's PRTG requests = %v, want %v", got, wantRequests)
	}
	counts := map[string]int{}
	err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(a)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			rows, err := sc.Q.Query(ctx, `SELECT object_kind,count(*) FROM nms_import_rows
				WHERE tenant_id=$1 AND plan_id=$2 GROUP BY object_kind`, a, left.planID)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var kind string
				var n int
				if err := rows.Scan(&kind, &n); err != nil {
					return err
				}
				counts[kind] = n
			}
			return rows.Err()
		})
	if err != nil || counts["device"] != 3001 || counts["group"] != 2 || counts["site"] != 1 || len(counts) != 3 {
		t.Fatalf("A's sealed PRTG rows = %v, %v", counts, err)
	}
	listed := apiReq(t, h, http.MethodGet, "/v1/nms-imports/"+left.planID+"/rows?context_id="+left.contextID+"&limit=100", a, nil)
	var page nmsimport.SealedRowsPage
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &page) != nil || page.RowCount != 3004 ||
		!page.RequiresSourceVerification || strings.Contains(listed.Body.String(), "prtg-device-secret") ||
		strings.Contains(listed.Body.String(), "prtg-key") {
		t.Fatalf("A's sealed PRTG page: %d %.400s", listed.Code, listed.Body.String())
	}
	for _, row := range page.Items {
		if row.Kind == "device" && (row.ParentID != "51" || row.Address == "") {
			t.Fatalf("a PRTG device lost its parent object or host: %+v", row)
		}
	}

	// Tenant B: a list that changes between its two reads is refused until it
	// reads the same again.
	for _, stage := range []string{"devices", "groups", "probes"} {
		if code, progress := advance(right, right.contextID); code != http.StatusOK || progress.CompletedStage != stage {
			t.Fatalf("B's PRTG %s capture: %d %+v", stage, code, progress)
		}
	}
	changed := append([]map[string]any(nil), devicesB...)
	changed[1] = prtgNode("20002", "depot-r2-renamed", "60", "REFERENCED_GROUP", "192.0.2.11")
	prtg.set("prtg-key-b", "devices", changed)
	if code, _ := advance(right, right.contextID); code != http.StatusConflict {
		t.Fatalf("a PRTG list that changed during capture verified: %d", code)
	}
	prtg.set("prtg-key-b", "devices", devicesB)
	var snapshotB string
	for i := 0; i < 6 && snapshotB == ""; i++ {
		code, progress := advance(right, right.contextID)
		if code != http.StatusOK {
			t.Fatalf("B's PRTG verification after the list settled: %d", code)
		}
		snapshotB = progress.SnapshotHash
	}
	for _, request := range prtg.seen() {
		if strings.Contains(request, "prtg-key-a") == strings.Contains(request, "prtg-key-b") {
			t.Fatalf("a PRTG request carried no single tenant key: %s", request)
		}
	}

	// B reviews its four rows and reads its source once more before apply.
	listed = apiReq(t, h, http.MethodGet, "/v1/nms-imports/"+right.planID+"/rows?context_id="+right.contextID+"&limit=100", b, nil)
	page = nmsimport.SealedRowsPage{}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &page) != nil || len(page.Items) != 4 {
		t.Fatalf("B's sealed PRTG rows: %d %.300s", listed.Code, listed.Body.String())
	}
	choices := make([]nmsimport.ReviewChoice, 0, len(page.Items))
	for _, row := range page.Items {
		choices = append(choices, nmsimport.ReviewChoice{RowNumber: row.Number, Action: "unmapped"})
	}
	if response := apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+right.planID+"/review-choices", b,
		map[string]any{"context_id": right.contextID, "snapshot_hash": snapshotB, "choices": choices}); response.Code != http.StatusNoContent {
		t.Fatalf("review B's PRTG rows: %d %s", response.Code, response.Body.String())
	}
	response := apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+right.planID+"/finalize-review", b,
		map[string]string{"context_id": right.contextID, "snapshot_hash": snapshotB})
	var review struct {
		ReviewHash string `json:"review_hash"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &review) != nil || review.ReviewHash == "" {
		t.Fatalf("finalize B's PRTG review: %d %s", response.Code, response.Body.String())
	}
	before := len(prtg.seen())
	ready := false
	for i := 0; i < 6 && !ready; i++ {
		response := apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+right.planID+"/verify-before-apply", b,
			map[string]string{"context_id": right.contextID, "snapshot_hash": snapshotB, "review_hash": review.ReviewHash})
		var progress nmsimport.ApplyVerificationProgress
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &progress) != nil {
			t.Fatalf("B's PRTG pre-apply read: %d %s", response.Code, response.Body.String())
		}
		ready = progress.Ready
	}
	if !ready || len(prtg.seen())-before != 3 {
		t.Fatalf("B's PRTG plan was not read again before apply: ready=%v requests=%d", ready, len(prtg.seen())-before)
	}
	response = apiReq(t, h, http.MethodPost, "/v1/nms-imports/"+right.planID+"/apply", b,
		map[string]string{"context_id": right.contextID, "snapshot_hash": snapshotB, "review_hash": review.ReviewHash})
	if response.Code != http.StatusOK {
		t.Fatalf("apply B's reviewed PRTG plan: %d %s", response.Code, response.Body.String())
	}
}
