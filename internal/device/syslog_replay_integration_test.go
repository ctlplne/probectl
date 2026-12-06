// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package device_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

func TestSignedSyslogReplayIsAtomicAcrossReplicasAndTenantScoped(t *testing.T) {
	url := os.Getenv("PROBECTL_DATABASE_URL")
	if url == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		testsupport.SkipOrFatal(t, "PostgreSQL unavailable: %v", err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	appCfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	appCfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE probectl_app`)
		return err
	}
	appPool, err := pgxpool.NewWithConfig(ctx, appCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()
	var appRole string
	if err := appPool.QueryRow(ctx, `SELECT current_user`).Scan(&appRole); err != nil || appRole != "probectl_app" {
		t.Fatalf("test connection role = %q, err=%v", appRole, err)
	}
	if _, err := appPool.Exec(ctx, `DELETE FROM public.device_syslog_replay`); err == nil {
		t.Fatal("request role can directly erase syslog replay claims")
	}
	var deniedCount int
	if err := appPool.QueryRow(ctx, `SELECT count(*) FROM public.device_syslog_replay`).Scan(&deniedCount); err == nil {
		t.Fatal("request role can directly inspect syslog replay claims")
	}
	withOwnerTenant := func(tenant string, fn func(pgx.Tx) error) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1, true)`, tenant); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	tenants := store.NewTenants(pool)
	suffix := fmt.Sprint(time.Now().UnixNano())
	a, err := tenants.Create(ctx, "syslog-replay-a-"+suffix, "Replay A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := tenants.Create(ctx, "syslog-replay-b-"+suffix, "Replay B")
	if err != nil {
		t.Fatal(err)
	}
	source := device.SyslogPatternSource{Name: "edge"}
	const nonce = "0123456789abcdef0123456789abcdef"
	at := time.Now().UTC().Truncate(time.Second)
	event := device.SyslogEvent{TenantID: a.ID, Device: "edge", Message: "link down", ObservedAt: at}
	storeA := device.NewPostgresOpsStore(appPool)
	storeB := device.NewPostgresOpsStore(appPool)
	result := make(chan error, 2)
	for _, st := range []*device.PostgresOpsStore{storeA, storeB} {
		go func(st *device.PostgresOpsStore) {
			_, err := st.RecordSignedSyslogForPatternSource(ctx, event, source, nonce, at)
			result <- err
		}(st)
	}
	accepted, replayed := 0, 0
	for range 2 {
		switch err := <-result; {
		case err == nil:
			accepted++
		case errors.Is(err, device.ErrSyslogReplay):
			replayed++
		default:
			t.Fatalf("concurrent signed insert: %v", err)
		}
	}
	if accepted != 1 || replayed != 1 {
		t.Fatalf("concurrent accepts=%d replays=%d, want 1/1", accepted, replayed)
	}
	if _, err := device.NewPostgresOpsStore(appPool).RecordSignedSyslogForPatternSource(ctx, event, source, nonce, at); !errors.Is(err, device.ErrSyslogReplay) {
		t.Fatalf("post-restart replay = %v", err)
	}
	event.TenantID = b.ID
	if _, err := storeB.RecordSignedSyslogForPatternSource(ctx, event, source, nonce, at); err != nil {
		t.Fatalf("the same nonce must be independent in tenant B: %v", err)
	}
	for _, tenant := range []string{a.ID, b.ID} {
		err := withOwnerTenant(tenant, func(tx pgx.Tx) error {
			var replayRows, eventRows int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_syslog_replay WHERE tenant_id=$1`, tenant).Scan(&replayRows); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_syslog WHERE tenant_id=$1`, tenant).Scan(&eventRows); err != nil {
				return err
			}
			if replayRows != 1 || eventRows != 1 {
				t.Errorf("tenant %s raw rows replay=%d events=%d, want 1/1", tenant, replayRows, eventRows)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	wrong := tenancy.WithTenant(ctx, tenancy.ID(b.ID))
	if err := storeA.PruneSyslogReplays(wrong, a.ID); !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("sibling-scoped replay prune = %v, want tenant refusal", err)
	}
	if err := withOwnerTenant(a.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE device_syslog_replay SET received_at=now() - interval '16 minutes' WHERE tenant_id=$1`, a.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := storeA.PruneSyslogReplays(tenancy.WithTenant(ctx, tenancy.ID(a.ID)), a.ID); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tenant string
		want   int
	}{{a.ID, 0}, {b.ID, 1}} {
		if err := withOwnerTenant(tc.tenant, func(tx pgx.Tx) error {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_syslog_replay WHERE tenant_id=$1`, tc.tenant).Scan(&count); err != nil {
				return err
			}
			if count != tc.want {
				t.Errorf("tenant %s replay rows after prune = %d, want %d", tc.tenant, count, tc.want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
