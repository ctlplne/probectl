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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
)

// TestDeviceMutationRoutesAuditExplicitAction is the AUD-08 regression: the two
// device mutation routes are declared explicit-mode in the audit-policy matrix
// (device.syslog_ingest / device.config_archive) but their handlers never
// appended the event, so the declared action was promised yet absent from the
// tenant's audit chain. Posting to each route must now land exactly the declared
// action on that tenant's chain — no more, no fewer.
func TestDeviceMutationRoutesAuditExplicitAction(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	srv.WithDeviceOps(device.NewPostgresOpsStore(db.Pool()))
	h := srv.Handler()
	ctx := context.Background()

	tenant, err := store.NewTenants(db.Pool()).Create(
		ctx, fmt.Sprintf("aud08-%d", time.Now().UnixNano()), "AUD-08")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	// tenantActions returns the sorted set of audit actions recorded for this
	// fresh tenant. Nothing else writes to it, so the set is exactly what the
	// device mutations appended.
	tenantActions := func(t *testing.T) []string {
		t.Helper()
		rows, err := db.Pool().Query(ctx,
			`SELECT action FROM audit_events WHERE tenant_id = $1::uuid ORDER BY seq`,
			tenant.ID)
		if err != nil {
			t.Fatalf("query audit chain: %v", err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				t.Fatalf("scan action: %v", err)
			}
			out = append(out, a)
		}
		return out
	}

	countAction := func(t *testing.T, action string) int {
		t.Helper()
		var n int
		if err := db.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = $2`,
			tenant.ID, action).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", action, err)
		}
		return n
	}

	// 1. POST /v1/device/syslog → exactly one device.syslog_ingest event.
	rec := apiReq(t, h, http.MethodPost, "/v1/device/syslog", tenant.ID,
		map[string]any{"device": "edge-a", "raw": "<134>Jul  2 12:35:00 edge-a Interface Gi0/1 down"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/device/syslog = %d: %s", rec.Code, rec.Body)
	}
	if got := countAction(t, "device.syslog_ingest"); got != 1 {
		t.Fatalf("AUD-08: device.syslog_ingest recorded %d times on the tenant chain, want exactly 1", got)
	}
	if acts := tenantActions(t); len(acts) != 1 || acts[0] != "device.syslog_ingest" {
		t.Fatalf("AUD-08: after syslog ingest the tenant chain holds %v, want exactly [device.syslog_ingest]", acts)
	}

	// 2. POST /v1/device/configs → exactly one device.config_archive event.
	rec = apiReq(t, h, http.MethodPost, "/v1/device/configs", tenant.ID,
		map[string]any{"device": "edge-a", "source": "startup-config", "content": "hostname edge-a\nenable secret raw-password\n"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/device/configs = %d: %s", rec.Code, rec.Body)
	}
	if got := countAction(t, "device.config_archive"); got != 1 {
		t.Fatalf("AUD-08: device.config_archive recorded %d times on the tenant chain, want exactly 1", got)
	}

	// The chain now holds exactly the two declared actions, in order — proving
	// each route emits precisely the action its policy declares and nothing else.
	acts := tenantActions(t)
	if len(acts) != 2 || acts[0] != "device.syslog_ingest" || acts[1] != "device.config_archive" {
		t.Fatalf("AUD-08: tenant audit chain = %v, want [device.syslog_ingest device.config_archive]", acts)
	}
}

func TestDeviceMutationAuditFailureRollsBackStoredRows(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	srv.WithDeviceOps(device.NewPostgresOpsStore(db.Pool()))
	h := srv.Handler()
	ctx := context.Background()
	var tenants [2]string
	for i, slug := range []string{"audit-device-a", "audit-device-b"} {
		row, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("%s-%d", slug, time.Now().UnixNano()), slug)
		if err != nil {
			t.Fatal(err)
		}
		tenants[i] = row.ID
	}
	for _, path := range []string{"/v1/device/syslog", "/v1/device/configs"} {
		body := map[string]any{"device": "edge-b", "raw": "<134>Dec  8 12:35:00 edge-b Interface up"}
		if path == "/v1/device/configs" {
			body = map[string]any{"device": "edge-b", "source": "startup-config", "content": "hostname edge-b"}
		}
		if rec := apiReq(t, h, http.MethodPost, path, tenants[1], body); rec.Code != http.StatusCreated {
			t.Fatalf("seed sibling %s: status=%d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	fault := "device_audit_fault_" + strings.ReplaceAll(uuid(t), "-", "")
	if _, err := db.Pool().Exec(ctx, `CREATE FUNCTION public.`+fault+`() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.tenant_id='`+tenants[0]+`'::uuid AND NEW.action IN ('device.syslog_ingest','device.config_archive')
THEN RAISE EXCEPTION 'QA device audit refused'; END IF; RETURN NEW; END $$;
CREATE TRIGGER `+fault+` BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION public.`+fault+`()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS `+fault+` ON audit_events; DROP FUNCTION IF EXISTS public.`+fault+`() `); err != nil {
			t.Error("device audit fault cleanup failed")
		}
	})
	for _, path := range []string{"/v1/device/syslog", "/v1/device/configs"} {
		body := map[string]any{"device": "edge-a", "raw": "<134>Dec  8 12:35:00 edge-a Interface down"}
		if path == "/v1/device/configs" {
			body = map[string]any{"device": "edge-a", "source": "startup-config", "content": "hostname edge-a"}
		}
		if rec := apiReq(t, h, http.MethodPost, path, tenants[0], body); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("audit-refused %s status=%d, want 503", path, rec.Code)
		}
	}
	for _, tc := range []struct{ table string }{{"device_syslog"}, {"device_configs"}} {
		var a, b int
		if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM `+tc.table+` WHERE tenant_id=$1::uuid`, tenants[0]).Scan(&a); err != nil {
			t.Fatal(err)
		}
		if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM `+tc.table+` WHERE tenant_id=$1::uuid`, tenants[1]).Scan(&b); err != nil {
			t.Fatal(err)
		}
		if a != 0 || b != 1 {
			t.Fatalf("audit failure changed %s rows: denied_tenant=%d sibling=%d", tc.table, a, b)
		}
	}
}
