// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTagReservedNativeKeyRejectedByAppRoleAndTenantBoundary(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	a, err := NewTenants(pool).Create(ctx, "tag-key-a-"+suffix, "Tag key A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewTenants(pool).Create(ctx, "tag-key-b-"+suffix, "Tag key B")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a.ID, b.ID}); err != nil {
			t.Errorf("remove tag key tenants: %v", err)
		}
	})
	appInsert := func(caller, rowTenant, key string) error {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_app`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id',$1,true)`, caller); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tenant_tag_definitions(tenant_id,id,key) VALUES($1,$2,$3)`, rowTenant, uuid.NewString(), key)
		return err
	}
	if err := appInsert(a.ID, a.ID, "customer"); err != nil {
		t.Fatalf("ordinary tenant tag must remain writable: %v", err)
	}
	for _, key := range []string{"src_service", "dst_k8s_pod_uid"} {
		if err := appInsert(a.ID, a.ID, key); err == nil {
			t.Errorf("app role inserted reserved native key %q", key)
		}
	}
	if err := appInsert(a.ID, b.ID, "customer"); err == nil {
		t.Error("tenant A app role inserted into tenant B")
	}
}
