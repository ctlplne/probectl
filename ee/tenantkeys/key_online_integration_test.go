// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration && key_online_roles && !probectl_core

package tenantkeys

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

// Run with separately provisioned runtime and online-key logins. SET ROLE as
// a schema owner is insufficient proof of the shipped membership boundary.
func TestOnlineKeySeparateLoginAndAtomicRotationPG(t *testing.T) {
	keyURL := os.Getenv("PROBECTL_KEY_TEST_DATABASE_URL")
	appURL := os.Getenv("PROBECTL_KEY_TEST_APP_DATABASE_URL")
	keyPassword := os.Getenv("PROBECTL_KEY_TEST_DATABASE_PASSWORD")
	appPassword := os.Getenv("PROBECTL_KEY_TEST_APP_DATABASE_PASSWORD")
	if keyURL == "" || appURL == "" || keyPassword == "" || appPassword == "" {
		testsupport.SkipOrFatal(t, "online key and request test login URLs/passwords are required")
	}
	ctx := context.Background()
	owner, err := pgxpool.New(ctx, testsupport.PostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, owner); err != nil {
		t.Fatal(err)
	}
	keyConfig, err := pgxpool.ParseConfig(keyURL)
	if err != nil {
		t.Fatal(err)
	}
	keyConfig.ConnConfig.Password = keyPassword
	keyPool, err := pgxpool.NewWithConfig(ctx, keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer keyPool.Close()
	appConfig, err := pgxpool.ParseConfig(appURL)
	if err != nil {
		t.Fatal(err)
	}
	appConfig.ConnConfig.Password = appPassword
	appPool, err := pgxpool.NewWithConfig(ctx, appConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()
	var a, b string
	run := time.Now().UnixNano()
	for _, spec := range []struct {
		name string
		id   *string
	}{{fmt.Sprintf("it-key-login-a-%d", run), &a}, {fmt.Sprintf("it-key-login-b-%d", run), &b}} {
		if err := owner.QueryRow(ctx, `INSERT INTO public.tenants(slug,name) VALUES($1,$1) RETURNING id::text`, spec.name).Scan(spec.id); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		_, _ = owner.Exec(context.Background(), `DELETE FROM public.tenant_keys WHERE tenant_id IN ($1::uuid,$2::uuid)`, a, b)
		_, _ = owner.Exec(context.Background(), `DELETE FROM public.tenants WHERE id IN ($1::uuid,$2::uuid)`, a, b)
	}()
	store := NewPGStoreWithProviderPool(keyPool, appPool)
	for _, id := range []string{a, b} {
		if err := store.Insert(ctx, KeyVersion{TenantID: id, Version: 1, Mode: ModeManaged,
			State: StateActive, WrappedKEK: []byte("sealed-test-material"), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Version(tenancy.WithTenant(ctx, tenancy.ID(a)), b, 1); err == nil {
		t.Fatal("online key store accepted a sibling tenant request context")
	}
	if _, err := store.RotateAtomic(ctx, a, "integration-test", time.Now(),
		func(_ context.Context, version int) (KeyVersion, error) {
			return KeyVersion{TenantID: a, Version: version, Mode: ModeManaged,
				State: StateActive, WrappedKEK: []byte("sealed-successor"), CreatedAt: time.Now()}, nil
		}); err != nil {
		t.Fatal(err)
	}
	var keyRows, auditRows int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM public.tenant_keys WHERE tenant_id=$1::uuid`, a).Scan(&keyRows); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE tenant_id=$1::uuid AND action='security.key_rotate'`, a).Scan(&auditRows); err != nil {
		t.Fatal(err)
	}
	if keyRows != 2 || auditRows != 1 {
		t.Fatalf("rotation and audit did not commit together: keys=%d audit=%d", keyRows, auditRows)
	}
	// The write-policy helper must hold the same advisory lease that erasure
	// takes exclusively. Otherwise a write can pass its status check and commit
	// after the erasure fence.
	keyTx, err := keyPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = keyTx.Rollback(ctx) }()
	if _, err := keyTx.Exec(ctx, `SET LOCAL ROLE probectl_key_online`); err != nil {
		t.Fatal(err)
	}
	if _, err := keyTx.Exec(ctx, `SELECT set_config('probectl.tenant_id',$1,true)`, a); err != nil {
		t.Fatal(err)
	}
	if _, err := keyTx.Exec(ctx, `UPDATE public.tenant_keys SET retired_at=now() WHERE tenant_id=$1::uuid AND version=1`, a); err != nil {
		t.Fatal(err)
	}
	var eraserCouldLock bool
	if err := owner.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('tenant-write:' || $1::uuid::text, 0))`, a).Scan(&eraserCouldLock); err != nil {
		t.Fatal(err)
	}
	if eraserCouldLock {
		t.Fatal("eraser acquired exclusive writer lease while online key mutation was open")
	}
	if err := keyTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('tenant-write:' || $1::uuid::text, 0))`, a).Scan(&eraserCouldLock); err != nil || !eraserCouldLock {
		t.Fatalf("eraser could not acquire exclusive lease after key commit: acquired=%t err=%v", eraserCouldLock, err)
	}
	if _, err := owner.Exec(ctx, `UPDATE public.tenants SET status='offboarding', audit_write_fenced_at=now() WHERE id=$1::uuid`, b); err != nil {
		t.Fatal(err)
	}
	if err := store.Insert(ctx, KeyVersion{TenantID: b, Version: 2, Mode: ModeManaged,
		State: StateActive, WrappedKEK: []byte("forbidden-resurrection"), CreatedAt: time.Now()}); err == nil {
		t.Fatal("fenced tenant accepted new online key material")
	}
	if err := store.Retire(ctx, b, time.Now()); err == nil {
		t.Fatal("fenced tenant accepted online key mutation")
	}
	if key, err := store.Version(ctx, b, 1); err != nil || key == nil {
		t.Fatalf("fenced tenant could not read its existing key for offboarding: %v", err)
	}
	// A stolen request login can forge any tenant GUC but still cannot SELECT
	// or UPDATE the key table or assume the distinct key role.
	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id',$1,true)`, b); err != nil {
		t.Fatal(err)
	}
	var leaked []byte
	if err := tx.QueryRow(ctx, `SELECT wrapped_kek FROM public.tenant_keys WHERE tenant_id=$1::uuid`, b).Scan(&leaked); err == nil {
		t.Fatal("forged sibling GUC exposed a wrapped key to the request login")
	}
}
