// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration && envelope_maintenance

package tenantkeys

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A production rewrap uses a login that cannot serve tenant or provider
// requests and cannot query the underlying key table. Set the two test-only
// environment keys after provisioning that login in an isolated PostgreSQL.
func TestMaintenancePGStoreSeparateLogin(t *testing.T) {
	url := os.Getenv("PROBECTL_ENVELOPE_MAINTENANCE_TEST_DATABASE_URL")
	password := os.Getenv("PROBECTL_ENVELOPE_MAINTENANCE_TEST_PASSWORD")
	if url == "" || password == "" {
		t.Fatal("separate envelope maintenance test login not configured")
	}
	ctx := context.Background()
	owner := itPool(t)
	defer owner.Close()
	if _, err := NewMaintenancePGStore(ctx, owner); err == nil {
		t.Fatal("migration owner accepted as one-shot maintenance login")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Password = password
	maintenance, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer maintenance.Close()
	if err := maintenance.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := NewMaintenancePGStore(ctx, maintenance)
	if err != nil {
		t.Fatal(err)
	}
	tenant := itTenant(t, owner, fmt.Sprintf("it-rewrap-login-%d", time.Now().UnixNano()))
	defer func() {
		_, _ = owner.Exec(context.Background(), `DELETE FROM public.tenant_keys WHERE tenant_id=$1::uuid`, tenant)
		_, _ = owner.Exec(context.Background(), `DELETE FROM public.tenants WHERE id=$1::uuid`, tenant)
	}()
	if err := NewPGStoreWithProviderPool(owner, owner).Insert(ctx, KeyVersion{
		TenantID: tenant, Version: 1, Mode: ModeManaged, State: StateActive,
		WrappedKEK: []byte("old-ciphertext"), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	var raw bool
	if err := maintenance.QueryRow(ctx, `SELECT has_table_privilege(current_user, 'public.tenant_keys', 'SELECT')`).Scan(&raw); err != nil || raw {
		t.Fatalf("maintenance raw table read: %v, %v", raw, err)
	}
	all, err := st.AllManaged(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, key := range all {
		if key.TenantID == tenant {
			found = true
			if !bytes.Equal(key.WrappedKEK, []byte("old-ciphertext")) || key.BYOKRef != "" {
				t.Fatalf("maintenance inventory returned unexpected fields: %+v", key)
			}
		}
	}
	if !found {
		t.Fatal("maintenance inventory omitted managed test key")
	}
	if err := st.UpdateWrappedKEK(ctx, tenant, 1, []byte("old-ciphertext"), []byte("new-ciphertext")); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateWrappedKEK(ctx, tenant, 1, []byte("old-ciphertext"), []byte("stale")); err == nil {
		t.Fatal("stale managed key compare-and-swap accepted")
	}
}
