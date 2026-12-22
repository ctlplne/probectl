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
	"regexp"
	"slices"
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

// liveImportCredentials resolves each tenant's reference to its own credential.
type liveImportCredentials map[string]string

func (liveImportCredentials) Health() []secrets.BackendHealth { return nil }

func (r liveImportCredentials) ResolveBytesUncached(_ context.Context, ref string) ([]byte, func(), error) {
	value := []byte(r[ref])
	return value, func() {
		for i := range value {
			value[i] = 0
		}
	}, nil
}

// liveImportLab is one stand-in server that each tenant configures as its own
// live source and drives through the shipped routes.
type liveImportLab struct {
	h      http.Handler
	server *httptest.Server
	kind   string
	ref    func(tenant string) string
}

type liveImportLane struct{ tenant, contextID, planID string }

func newLiveImportLab(t *testing.T, srv *Server, kind string, standIn http.Handler, credentials map[string]string) liveImportLab {
	t.Helper()
	server := httptest.NewTLSServer(standIn)
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "source-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	const prefix = "vault:probectl/nms/{tenant}/"
	ref := func(tenant string) string { return strings.Replace(prefix, "{tenant}", tenant, 1) + kind }
	srv.cfg.NMSImportApprovedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	srv.cfg.NMSImportRefPrefix = prefix
	srv.cfg.NMSImportCAFile = caFile
	srv.cfg.NMSImportTimeout = 5 * time.Second
	resolver := liveImportCredentials{}
	for tenant, credential := range credentials {
		resolver[ref(tenant)] = credential
	}
	srv.WithSecrets(resolver)
	return liveImportLab{h: srv.Handler(), server: server, kind: kind, ref: ref}
}

// open configures the tenant's source and starts a plan in a context of its own.
func (lab liveImportLab) open(t *testing.T, tenant string) *liveImportLane {
	t.Helper()
	response := apiReq(t, lab.h, http.MethodPost, "/v1/entity-contexts", tenant,
		map[string]string{"site_label": lab.kind + " lab", "vrf_label": "Private"})
	var routing entity.ContextRecord
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &routing) != nil {
		t.Fatalf("create import context: %d %s", response.Code, response.Body.String())
	}
	lane := &liveImportLane{tenant: tenant, contextID: routing.ContextID}
	response = apiReq(t, lab.h, http.MethodPost, "/v1/nms-imports/sources", tenant, map[string]string{
		"context_id": lane.contextID, "instance_ref": "lab", "https_origin": lab.server.URL,
		"credential_ref": lab.ref(tenant), "source_kind": lab.kind})
	if response.Code != http.StatusCreated || strings.Contains(response.Body.String(), lab.ref(tenant)) {
		t.Fatalf("configure %s source: %d %s", lab.kind, response.Code, response.Body.String())
	}
	response = apiReq(t, lab.h, http.MethodPost, "/v1/nms-imports/live-plans", tenant, map[string]string{
		"context_id": lane.contextID, "instance_ref": "lab", "source_kind": lab.kind})
	var plan struct {
		PlanID string `json:"plan_id"`
		State  string `json:"state"`
	}
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &plan) != nil || plan.State != "capturing" {
		t.Fatalf("start %s live plan: %d %s", lab.kind, response.Code, response.Body.String())
	}
	lane.planID = plan.PlanID
	return lane
}

func (lab liveImportLab) advance(t *testing.T, lane *liveImportLane, contextID string) (int, nmsimport.LiveCaptureProgress) {
	t.Helper()
	response := apiReq(t, lab.h, http.MethodPost, "/v1/nms-imports/"+lane.planID+"/advance", lane.tenant,
		map[string]string{"context_id": contextID})
	var progress nmsimport.LiveCaptureProgress
	_ = json.Unmarshal(response.Body.Bytes(), &progress)
	return response.Code, progress
}

// seal advances the plan until it is sealed, and returns its stages and hash.
func (lab liveImportLab) seal(t *testing.T, lane *liveImportLane) ([]string, string) {
	t.Helper()
	var stages []string
	for range 12 {
		code, progress := lab.advance(t, lane, lane.contextID)
		if code != http.StatusOK {
			t.Fatalf("advance the %s plan after %v: %d", lab.kind, stages, code)
		}
		stages = append(stages, progress.CompletedStage)
		if progress.SnapshotHash != "" {
			return stages, progress.SnapshotHash
		}
	}
	t.Fatalf("the %s plan never sealed: %v", lab.kind, stages)
	return nil, ""
}

// rows is the sealed snapshot's first page as the tenant reads it.
func (lab liveImportLab) rows(t *testing.T, lane *liveImportLane, absent ...string) nmsimport.SealedRowsPage {
	t.Helper()
	listed := apiReq(t, lab.h, http.MethodGet, "/v1/nms-imports/"+lane.planID+"/rows?context_id="+lane.contextID+"&limit=100", lane.tenant, nil)
	var page nmsimport.SealedRowsPage
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &page) != nil || !page.RequiresSourceVerification {
		t.Fatalf("sealed %s rows: %d %.400s", lab.kind, listed.Code, listed.Body.String())
	}
	for _, secret := range absent {
		if strings.Contains(listed.Body.String(), secret) {
			t.Fatalf("the sealed %s rows hold %q", lab.kind, secret)
		}
	}
	return page
}

// applyReviewed reviews every row, reads the source once more and applies.
func (lab liveImportLab) applyReviewed(t *testing.T, lane *liveImportLane, snapshot string, items []nmsimport.SealedRow) {
	t.Helper()
	choices := make([]nmsimport.ReviewChoice, 0, len(items))
	for _, row := range items {
		choices = append(choices, nmsimport.ReviewChoice{RowNumber: row.Number, Action: "unmapped"})
	}
	base := "/v1/nms-imports/" + lane.planID
	if response := apiReq(t, lab.h, http.MethodPost, base+"/review-choices", lane.tenant,
		map[string]any{"context_id": lane.contextID, "snapshot_hash": snapshot, "choices": choices}); response.Code != http.StatusNoContent {
		t.Fatalf("review %s rows: %d %s", lab.kind, response.Code, response.Body.String())
	}
	response := apiReq(t, lab.h, http.MethodPost, base+"/finalize-review", lane.tenant,
		map[string]string{"context_id": lane.contextID, "snapshot_hash": snapshot})
	var review struct {
		ReviewHash string `json:"review_hash"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &review) != nil || review.ReviewHash == "" {
		t.Fatalf("finalize the %s review: %d %s", lab.kind, response.Code, response.Body.String())
	}
	body := map[string]string{"context_id": lane.contextID, "snapshot_hash": snapshot, "review_hash": review.ReviewHash}
	for ready, i := false, 0; !ready; i++ {
		response := apiReq(t, lab.h, http.MethodPost, base+"/verify-before-apply", lane.tenant, body)
		var progress nmsimport.ApplyVerificationProgress
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &progress) != nil || i > 6 {
			t.Fatalf("the %s source was not read again before apply: %d %s", lab.kind, response.Code, response.Body.String())
		}
		ready = progress.Ready
	}
	if response := apiReq(t, lab.h, http.MethodPost, base+"/apply", lane.tenant, body); response.Code != http.StatusOK {
		t.Fatalf("apply the reviewed %s plan: %d %s", lab.kind, response.Code, response.Body.String())
	}
}

// TestPRTGLiveImportReadsEveryPageThroughTheRoutes: two tenants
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
	lab := newLiveImportLab(t, srv, "prtg", prtg, map[string]string{a: "prtg-key-a", b: "prtg-key-b"})
	left, right := lab.open(t, a), lab.open(t, b)
	if got := prtg.seen(); len(got) != 0 {
		t.Fatalf("configuring or starting a plan contacted PRTG: %v", got)
	}
	if code, _ := lab.advance(t, left, right.contextID); code != http.StatusNotFound || len(prtg.seen()) != 0 {
		t.Fatalf("a foreign routing context advanced a PRTG plan: %d", code)
	}
	if code, _ := lab.advance(t, &liveImportLane{tenant: b, planID: left.planID}, right.contextID); code != http.StatusNotFound || len(prtg.seen()) != 0 {
		t.Fatalf("another tenant advanced a PRTG plan: %d", code)
	}

	// Tenant A: every page, then every page again, then the seal.
	stages, _ := lab.seal(t, left)
	want := []string{"devices", "devices", "groups", "probes", "verify_devices", "verify_devices",
		"verify_groups", "verify_probes", "complete"}
	if strings.Join(stages, ",") != strings.Join(want, ",") {
		t.Fatalf("A's PRTG stages = %v, want %v", stages, want)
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
	page := lab.rows(t, left, "prtg-device-secret", "prtg-key")
	if page.RowCount != 3004 {
		t.Fatalf("A's sealed PRTG plan holds %d rows, want 3004", page.RowCount)
	}
	for _, row := range page.Items {
		if row.Kind == "device" && (row.ParentID != "51" || row.Address == "") {
			t.Fatalf("a PRTG device lost its parent object or host: %+v", row)
		}
	}

	// Tenant B: a list that changes between its two reads is refused until it
	// reads the same again.
	for _, stage := range []string{"devices", "groups", "probes"} {
		if code, progress := lab.advance(t, right, right.contextID); code != http.StatusOK || progress.CompletedStage != stage {
			t.Fatalf("B's PRTG %s capture: %d %+v", stage, code, progress)
		}
	}
	changed := append([]map[string]any(nil), devicesB...)
	changed[1] = prtgNode("20002", "depot-r2-renamed", "60", "REFERENCED_GROUP", "192.0.2.11")
	prtg.set("prtg-key-b", "devices", changed)
	if code, _ := lab.advance(t, right, right.contextID); code != http.StatusConflict {
		t.Fatalf("a PRTG list that changed during capture verified: %d", code)
	}
	prtg.set("prtg-key-b", "devices", devicesB)
	_, snapshotB := lab.seal(t, right)
	for _, request := range prtg.seen() {
		if strings.Contains(request, "prtg-key-a") == strings.Contains(request, "prtg-key-b") {
			t.Fatalf("a PRTG request carried no single tenant key: %s", request)
		}
	}

	// B reviews its four rows and reads its source once more before apply.
	page = lab.rows(t, right)
	if len(page.Items) != 4 {
		t.Fatalf("B's sealed PRTG rows: %+v", page.Items)
	}
	before := len(prtg.seen())
	lab.applyReviewed(t, right, snapshotB, page.Items)
	if again := len(prtg.seen()) - before; again != 3 {
		t.Fatalf("B's PRTG source was read %d times before apply, want 3", again)
	}
}

// orionStandIn answers the SolarWinds Information Service's documented JSON query
// endpoint (https://solarwinds.github.io/OrionSDK/docs/rest/): GET
// /SolarWinds/InformationService/v3/Json/Query with the statement in "query", HTTP
// Basic credentials, and a "results" array of the selected columns. It knows the
// one form of statement that names columns, a table, an order and a range of
// rows, and it refuses any other. Each account sees its own inventory. It stands
// in for a product nobody here can run; a real Orion server is not exercised.
type orionStandIn struct {
	mu        sync.Mutex
	byAccount map[string]map[string][]map[string]any
	requests  []string
}

var orionStatement = regexp.MustCompile(`^SELECT ([A-Za-z, ]+) FROM ([A-Za-z.]+) ORDER BY ([A-Za-z]+) WITH ROWS (\d+) TO (\d+)$`)

func (o *orionStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, password, basic := r.BasicAuth()
	statement := r.URL.Query().Get("query")
	o.mu.Lock()
	o.requests = append(o.requests, user+" "+statement)
	inventory := o.byAccount[user+":"+password]
	o.mu.Unlock()
	if !basic || inventory == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	parts := orionStatement.FindStringSubmatch(statement)
	if r.Method != http.MethodGet || r.URL.Path != "/SolarWinds/InformationService/v3/Json/Query" || parts == nil || inventory[parts[2]] == nil {
		http.Error(w, `{"Message":"bad query"}`, http.StatusBadRequest)
		return
	}
	columns := strings.Split(parts[1], ", ")
	from, _ := strconv.Atoi(parts[4])
	to, _ := strconv.Atoi(parts[5])
	o.mu.Lock()
	defer o.mu.Unlock()
	results := []map[string]any{}
	for i, row := range inventory[parts[2]] {
		if i+1 < from || i+1 > to {
			continue
		}
		selected := map[string]any{}
		for _, column := range columns {
			selected[column] = row[column]
		}
		results = append(results, selected)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func (o *orionStandIn) set(account, table string, rows []map[string]any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byAccount == nil {
		o.byAccount = map[string]map[string][]map[string]any{}
	}
	if o.byAccount[account] == nil {
		o.byAccount[account] = map[string][]map[string]any{}
	}
	o.byAccount[account][table] = rows
}

func (o *orionStandIn) seen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.requests...)
}

func orionNode(id int, caption, address string) map[string]any {
	return map[string]any{"NodeID": id, "Caption": caption, "IPAddress": address, "Location": "Rack 4", "PollInterval": 120,
		"Community": "orion-community-secret"}
}

// Two tenants each read their own Orion server live through the shipped routes,
// against a stand-in. A has 1,001 nodes, two ranges of rows. Every range is read
// twice before the plan seals; a node that changed in between is refused until it
// reads the same; the reviewed plan is read once more before it applies.
func TestOrionLiveImportReadsEveryRangeThroughTheRoutes(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	a, b := freshTenant(t, db, "orion-live-a"), freshTenant(t, db, "orion-live-b")
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a, b}); err != nil {
			t.Errorf("remove Orion live fixtures: %v", err)
		}
	})
	const accountA, accountB = "west:orion password: a", "depot:orion-password-b"
	orion := &orionStandIn{}
	nodesA := make([]map[string]any, 0, 1001)
	for i := range 1001 {
		nodesA = append(nodesA, orionNode(1+i, fmt.Sprintf("west-sw-%04d", i), fmt.Sprintf("10.30.%d.%d", i/250, 1+i%250)))
	}
	orion.set(accountA, "Orion.Nodes", nodesA)
	orion.set(accountA, "Orion.Container", []map[string]any{{"ContainerID": 7, "Name": "West Core", "Owner": "Core"}})
	orion.set(accountA, "Orion.AlertConfigurations", []map[string]any{{"AlertID": 31, "Name": "Node down", "NotifyEnabled": true, "Trigger": "orion-trigger-secret"}})
	nodesB := []map[string]any{orionNode(1, "depot-r1", "192.0.2.10"), orionNode(2, "depot-r2", "192.0.2.11")}
	orion.set(accountB, "Orion.Nodes", nodesB)
	orion.set(accountB, "Orion.Container", []map[string]any{})
	orion.set(accountB, "Orion.AlertConfigurations", []map[string]any{{"AlertID": 9, "Name": "Depot down", "NotifyEnabled": false}})
	lab := newLiveImportLab(t, srv, "orion", orion, map[string]string{a: accountA, b: accountB})
	left, right := lab.open(t, a), lab.open(t, b)
	if code, _ := lab.advance(t, &liveImportLane{tenant: b, planID: left.planID}, right.contextID); code != http.StatusNotFound || len(orion.seen()) != 0 {
		t.Fatalf("another tenant advanced an Orion plan: %d %v", code, orion.seen())
	}

	stages, _ := lab.seal(t, left)
	want := []string{"devices", "devices", "groups", "rules", "verify_devices", "verify_devices", "verify_groups", "verify_rules", "complete"}
	if !slices.Equal(stages, want) {
		t.Fatalf("A's Orion stages = %v, want %v", stages, want)
	}
	ranges := []string{
		"west SELECT NodeID, Caption, IPAddress, Location, PollInterval FROM Orion.Nodes ORDER BY NodeID WITH ROWS 1 TO 1000",
		"west SELECT NodeID, Caption, IPAddress, Location, PollInterval FROM Orion.Nodes ORDER BY NodeID WITH ROWS 1001 TO 2000",
		"west SELECT ContainerID, Name FROM Orion.Container ORDER BY ContainerID WITH ROWS 1 TO 1000",
		"west SELECT AlertID, Name, NotifyEnabled FROM Orion.AlertConfigurations ORDER BY AlertID WITH ROWS 1 TO 1000",
	}
	if got := orion.seen(); !slices.Equal(got, append(ranges, ranges...)) {
		t.Fatalf("A's Orion requests = %v", got)
	}
	page := lab.rows(t, left, "orion-community-secret", "orion-trigger-secret", "orion password")
	if page.RowCount != 1003 || page.Items[0].Label != "west-sw-0000" || page.Items[0].Address != "10.30.0.1" || page.Items[0].PollSeconds != 120 {
		t.Fatalf("A's sealed Orion plan: %d rows, first %+v", page.RowCount, page.Items[0])
	}

	for _, stage := range []string{"devices", "groups", "rules"} {
		if code, progress := lab.advance(t, right, right.contextID); code != http.StatusOK || progress.CompletedStage != stage {
			t.Fatalf("B's Orion %s capture: %d %+v", stage, code, progress)
		}
	}
	orion.set(accountB, "Orion.Nodes", []map[string]any{nodesB[0], orionNode(2, "depot-r2-renamed", "192.0.2.11")})
	if code, _ := lab.advance(t, right, right.contextID); code != http.StatusConflict {
		t.Fatalf("a node that changed during capture verified: %d", code)
	}
	orion.set(accountB, "Orion.Nodes", nodesB)
	_, snapshot := lab.seal(t, right)
	page = lab.rows(t, right, "orion-community-secret", "orion-password-b")
	if len(page.Items) != 3 {
		t.Fatalf("B's sealed Orion rows: %+v", page.Items)
	}
	before := len(orion.seen())
	lab.applyReviewed(t, right, snapshot, page.Items)
	again := orion.seen()[before:]
	if len(again) != 3 {
		t.Fatalf("B's Orion server was read %d times before apply, want 3", len(again))
	}
	for _, request := range orion.seen() {
		if strings.HasPrefix(request, "west ") == strings.HasPrefix(request, "depot ") {
			t.Fatalf("an Orion request carried no single tenant's account: %s", request)
		}
	}
}
