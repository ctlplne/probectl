// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package silo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/tags"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

// A tag made before its key became a native flow field is renamed on upgrade, in
// the pooled table and in a tenant's own schema, and the check is then
// validated. A tenant being erased is left alone and does not stop the upgrade.
func TestReservedTagKeysAreRenamedThenValidated(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	ctx := context.Background() // also used by the cleanup
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	migration := func(name string) {
		t.Helper()
		body, err := migrations.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
	}
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	pooled := mkTenant(t, pool, "tag-rename-pooled-"+stamp, "pooled", "")
	neighbor := mkTenant(t, pool, "tag-rename-neighbor-"+stamp, "pooled", "")
	erasing := mkTenant(t, pool, "tag-rename-erasing-"+stamp, "pooled", "")
	siloed := mkTenant(t, pool, "tag-rename-silo-"+stamp, "siloed", "")
	prov := NewProvisioner(pool, CHPlanes{}, nil, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := prov.Provision(ctx, siloed, "", tenancy.IsolationSiloed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := prov.Teardown(ctx, siloed, "", tenancy.IsolationSiloed); err != nil {
			t.Errorf("teardown: %v", err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{pooled, neighbor, erasing, siloed}); err != nil {
			t.Errorf("remove tenants: %v", err)
		}
		migration("0309_reserved_tag_keys_renamed.sql") // the erasing tenant is gone: validate for the next test
	})
	silo := quoteIdent(SchemaName(siloed))
	const check = "tenant_tag_definitions_reserved_v2_check"
	exec(`ALTER TABLE public.tenant_tag_definitions DROP CONSTRAINT IF EXISTS ` + check)
	exec(`ALTER TABLE ` + silo + `.tenant_tag_definitions DROP CONSTRAINT IF EXISTS ` + check)
	add := func(schema, tenant, key string) string {
		t.Helper()
		id := uuid.NewString()
		exec(`INSERT INTO `+schema+`.tenant_tag_definitions (tenant_id,id,key) VALUES ($1,$2,$3)`, tenant, id, key)
		return id
	}
	pod, podTaken := add("public", pooled, "src_k8s_pod"), add("public", pooled, "tag_src_k8s_pod")
	kept := add("public", neighbor, "customer")
	doomed := add("public", erasing, "dst_service")
	role := add(silo, siloed, "in_if_role")
	exec(`UPDATE tenants SET status='offboarding', audit_write_fenced_at=now() WHERE id=$1`, erasing)

	key := func(schema, id string) (k string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT key FROM `+schema+`.tenant_tag_definitions WHERE id=$1`, id).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	revision := func(schema, tenant string) (n int64) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT revision FROM `+schema+`.tenant_tag_revisions WHERE tenant_id=$1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	validated := func(schema string) (ok bool) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid=to_regclass($1) AND conname=$2`,
			schema+".tenant_tag_definitions", check).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	migration("0281_tag_native_key_storage_check.sql")
	if validated("public") || validated(silo) || tags.ValidateKey(key("public", pod)) == nil {
		t.Fatal("the fixture is not the state an upgrade starts from")
	}
	before := map[string]int64{pooled: revision("public", pooled), neighbor: revision("public", neighbor), siloed: revision(silo, siloed)}
	for range 2 { // a second run finds nothing to do
		migration("0309_reserved_tag_keys_renamed.sql")
		for _, want := range []struct{ schema, id, key string }{
			{"public", pod, "tag_src_k8s_pod_2"}, {"public", podTaken, "tag_src_k8s_pod"}, {"public", kept, "customer"},
			{"public", doomed, "dst_service"}, {silo, role, "tag_in_if_role"},
		} {
			if got := key(want.schema, want.id); got != want.key {
				t.Errorf("tag key is %q, want %q", got, want.key)
			} else if want.id != doomed && tags.ValidateKey(got) != nil {
				t.Errorf("%q is still refused", got)
			}
		}
		if revision("public", pooled) != before[pooled]+1 || revision(silo, siloed) != before[siloed]+1 || revision("public", neighbor) != before[neighbor] {
			t.Error("the rename must announce itself once to each renamed tenant and to no other")
		}
		if validated("public") || !validated(silo) {
			t.Error("the silo must be validated, and the pooled table must wait for the tenant being erased")
		}
	}
	exec(`DELETE FROM tenants WHERE id=$1`, erasing)
	migration("0309_reserved_tag_keys_renamed.sql")
	if !validated("public") {
		t.Error("the pooled check stayed unvalidated after the last such tag was erased")
	}
}
