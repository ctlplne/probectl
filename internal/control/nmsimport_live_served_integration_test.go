// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestLiveImportSourcesServedInBothThemes drives the production Admin import
// card under a real session and PostgreSQL RLS: an operator picks PRTG or
// SolarWinds Orion as the live source, configures it against a stand-in of its
// documented API, starts a plan and advances it one page at a time until the
// sealed rows show that server's inventory, in both themes. Choosing a routing
// context lists contexts, which needs entities.read: an operator whose role
// holds only the import permissions is told so by name, and starts nothing.
func TestLiveImportSourcesServedInBothThemes(t *testing.T) {
	_, db := setupAPIServerWithLatest(t, nil)
	pool := db.Pool()
	tenant := freshTenant(t, db, "live-import-served")
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant); err != nil {
			t.Error(err)
		}
	})
	prtg := &prtgStandIn{byKey: map[string]map[string][]map[string]any{}}
	prtg.set("prtg-key-served", "devices", []map[string]any{
		prtgNode("20001", "depot-r1", "60", "REFERENCED_GROUP", "192.0.2.10"),
		prtgNode("20002", "depot-r2", "60", "REFERENCED_GROUP", "192.0.2.11"),
	})
	prtg.set("prtg-key-served", "groups", []map[string]any{prtgNode("60", "Depot core", "2", "REFERENCED_PROBE", "")})
	prtg.set("prtg-key-served", "probes", []map[string]any{prtgNode("2", "Depot probe", "0", "REFERENCED_ROOT", "")})
	const orionAccount = "reader:orion-password-served"
	orion := &orionStandIn{}
	orion.set(orionAccount, "Orion.Nodes", []map[string]any{orionNode(1, "plant-r1", "192.0.2.20"), orionNode(2, "plant-r2", "192.0.2.21")})
	orion.set(orionAccount, "Orion.Container", []map[string]any{{"ContainerID": 7, "Name": "Plant core"}})
	orion.set(orionAccount, "Orion.AlertConfigurations", []map[string]any{{"AlertID": 31, "Name": "Plant node down", "NotifyEnabled": true}})
	prtgServer, orionServer := httptest.NewTLSServer(prtg), httptest.NewTLSServer(orion)
	t.Cleanup(prtgServer.Close)
	t.Cleanup(orionServer.Close)
	dir := t.TempDir()
	writeCert := func(name string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	prefix := "vault:probectl/nms/{tenant}/"
	ref := strings.Replace(prefix, "{tenant}", tenant, 1)
	cfg := &config.Config{AuthMode: "session", HSTSEnabled: true, HSTSMaxAge: time.Hour,
		BGPRoutingStateBytes:   64 << 30,
		NMSImportApprovedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		NMSImportRefPrefix:     prefix, NMSImportCAFile: writeCert("sources-ca.pem", prtgServer.Certificate().Raw), // httptest serves both with one certificate
		NMSImportTimeout: 5 * time.Second}
	srv := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), db, pool, nil, nil).
		WithTenantStatus(NewTenantStatusCache(pool, 0)).WithSecrets(liveImportCredentials{ref + "prtg": "prtg-key-served", ref + "orion": orionAccount})
	contextID := gouuid.NewString()
	type operator struct {
		id     string
		grants []auth.PermissionGrant
	}
	operators := map[string]*operator{"importer": {}, "import-only": {}}
	err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := sc.Q.Exec(ctx, `INSERT INTO entity_contexts(tenant_id,id,site_id,vrf_id,site_label,vrf_label)
				VALUES($1,$2,$3,$4,'Depot','Private')`, tenant, contextID, gouuid.NewString(), gouuid.NewString()); err != nil {
				return err
			}
			for slug, permissions := range map[string][]string{
				"importer":    {"entities.read", "nms.import.read", "nms.import.write"},
				"import-only": {"nms.import.read", "nms.import.write"},
			} {
				user, err := (store.Users{}).Create(ctx, sc, slug+"@"+tenant+".invalid", "Import operator")
				if err != nil {
					return err
				}
				role, err := (store.Roles{}).Create(ctx, sc, "live-"+slug, "Import operator", "Served live import proof")
				if err != nil {
					return err
				}
				for _, permission := range permissions {
					if err := (store.Roles{}).AddPermission(ctx, sc, role.ID, permission); err != nil {
						return err
					}
				}
				if err := (store.RoleBindings{}).Bind(ctx, sc, "user", user.ID, role.ID); err != nil {
					return err
				}
				operators[slug].id = user.ID
				if operators[slug].grants, err = (store.Permissions{}).ForSubject(ctx, sc, "user", user.ID); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	cookies := map[string]string{}
	for slug, op := range operators {
		cookie, err := srv.sessions.Issue(t.Context(), auth.Session{TenantID: tenant, UserID: op.id,
			Email: slug + "@local.invalid", DisplayName: "Import operator", MFASatisfied: true,
			AuthorizationHash: auth.PermissionGrantFingerprint(op.grants)})
		if err != nil {
			t.Fatal(err)
		}
		cookies[slug] = cookie
	}
	socket := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(socket.Close)
	consoleCA := writeCert("console-ca.pem", socket.Certificate().Raw)

	const card = "[data-nms-import]"
	field := func(label, tag string) string {
		return card + " label:text-is(" + strconv.Quote(label) + ") + div " + tag
	}
	sources := []struct {
		kind, origin string
		lists        [3]string
		rows, absent []string
	}{
		{"prtg", prtgServer.URL, [3]string{"devices", "groups", "probes"}, []string{"depot-r1", "Depot probe"}, []string{"prtg-device-secret", "prtg-key-served"}},
		{"orion", orionServer.URL, [3]string{"devices", "groups", "rules"}, []string{"plant-r1", "Plant node down"}, []string{"orion-community-secret", "orion-password-served"}},
	}
	for _, theme := range []string{"light", "dark"} {
		for _, source := range sources {
			t.Run(source.kind+"/"+theme, func(t *testing.T) {
				fill := []testsupport.RenderStep{
					{Select: field("Live source", "select"), Value: source.kind},
					{Fill: field("Source instance", "input"), Value: source.kind + "-depot-" + theme},
					{Fill: field("HTTPS origin", "input"), Value: source.origin},
					{Fill: field("Credential reference", "input"), Value: ref + source.kind},
				}
				spec := func(name, at string, steps []testsupport.RenderStep, expect ...string) testsupport.RenderSpec {
					return testsupport.RenderSpec{URL: socket.URL + "/ui/admin?section=inventory",
						Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: cookies["importer"]}},
						TrustCertFiles: []string{consoleCA}, CAFile: consoleCA, Theme: theme, Accessibility: true,
						TimeoutMs: 90000, Expect: append([]string{"Incumbent NMS import", "Depot / Private"}, expect...),
						Absent: source.absent, Steps: steps,
						ScreenshotName: "F18-" + source.kind + "-live-" + name + "-" + theme, ScreenshotAt: at}
				}
				testsupport.RenderUI(t, spec("form", card+` form:has(h3:text-is("Configure live source"))`, fill,
					"Configure live source"))
				run := append([]testsupport.RenderStep(nil), fill...)
				run = append(run,
					testsupport.RenderStep{Click: "Configure source", Within: card,
						Expect: []string{"Source configured in this routing context."}},
					testsupport.RenderStep{Click: "Start inert plan", Within: card, Expect: []string{"Inert capture plan started."}})
				stages := append(source.lists[:], "verify_"+source.lists[0], "verify_"+source.lists[1], "verify_"+source.lists[2], "complete")
				for i, stage := range stages[:6] {
					run = append(run, testsupport.RenderStep{Click: "Advance one endpoint", Within: card,
						Expect: []string{stage + " complete; next stage: " + stages[i+1] + "."}})
				}
				run = append(run, testsupport.RenderStep{Click: "Advance one endpoint", Within: card,
					Expect: append([]string{"Every source page was read twice and matched; the capture is sealed for review.",
						"4 source rows"}, source.rows...)})
				testsupport.RenderUI(t, spec("rows", card+" p[role='status']", run))
			})
		}
		t.Run("import-only/"+theme, func(t *testing.T) {
			const denied = "Routing contexts could not be loaded: choosing one needs the entities.read permission."
			testsupport.RenderUI(t, testsupport.RenderSpec{URL: socket.URL + "/ui/admin?section=inventory",
				Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: cookies["import-only"]}},
				TrustCertFiles: []string{consoleCA}, CAFile: consoleCA, Theme: theme, Accessibility: true, TimeoutMs: 90000,
				Expect:         []string{"Incumbent NMS import", denied},
				Absent:         []string{"Configure live source", "Start inert plan", "Depot / Private"},
				ScreenshotName: "F18-live-import-only-" + theme, ScreenshotAt: card})
		})
	}
	if got := prtg.seen(); len(got) != 12 {
		t.Fatalf("two served imports made %d PRTG requests, want 12: %v", len(got), got)
	}
	if got := orion.seen(); len(got) != 12 {
		t.Fatalf("two served imports made %d Orion requests, want 12: %v", len(got), got)
	}
	for _, request := range prtg.seen() {
		if !strings.HasPrefix(request, "prtg-key-served /api/v2/experimental/") ||
			!strings.HasSuffix(request, "?limit=3000&offset=0") {
			t.Fatalf("a served import sent an unexpected PRTG request: %s", request)
		}
	}
	var rows int
	err = tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT count(*) FROM nms_import_rows WHERE tenant_id=$1`, tenant).Scan(&rows)
		})
	if err != nil || rows != 16 {
		t.Fatalf("four served plans sealed %d rows, want 16: %v", rows, err)
	}
}
