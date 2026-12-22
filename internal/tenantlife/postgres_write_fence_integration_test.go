// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package tenantlife

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestPooledTenantErasePostgresWriteFenceTwoTenant is the PostgreSQL slice of
// DATA-7683e96d. A write already inside the storage boundary must finish before
// the durable offboarding fence commits. Every later INSERT or UPDATE for that
// tenant is rejected by PostgreSQL itself, including table-owner writes, while
// a different active tenant remains writable.
func TestPooledTenantErasePostgresWriteFenceTwoTenant(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stamp := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	tenantA := mkTenant(t, pool, "pg-write-fence-a-"+stamp)
	tenantB := mkTenant(t, pool, "pg-write-fence-b-"+stamp)
	pathContexts := map[string]string{}
	syslogEvents := map[string][2]string{}
	const insertQueue = `INSERT INTO public.device_syslog_fault_queue
(tenant_id,event_id,target,subject,observed_at) VALUES ($1,$2,$3,'port',statement_timestamp())`
	target := "device-syslog:" + strings.Repeat("a", 64)
	assertPublicTenantWriteFenceCoverage(ctx, t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(
			context.Background(),
			`DELETE FROM public.results
			  WHERE tenant_id IN ($1::uuid, $2::uuid)`,
			tenantA,
			tenantB,
		)
		_, _ = pool.Exec(
			context.Background(),
			`DELETE FROM public.tenants
			  WHERE id IN ($1::uuid, $2::uuid)`,
			tenantA,
			tenantB,
		)
	})
	for _, tenant := range []string{tenantA, tenantB} {
		pathContexts[tenant] = uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO public.entity_contexts(tenant_id,id,site_id,vrf_id,site_label,vrf_label)
VALUES($1,$2,$3,$4,'fenced site','fenced VRF')`, tenant, pathContexts[tenant], uuid.NewString(), uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO public.entity_path_targets(tenant_id,path_target,context_id)
VALUES($1,'192.0.2.77',$2)`, tenant, pathContexts[tenant]); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO public.dashboard_views(tenant_id,id,owner_id,name,preset,definition)
VALUES($1,'fenced-view','alice','Owned report','operator','{}')`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO public.dashboard_report_artifacts
(tenant_id,id,dashboard_id,format,media_type,filename,content,generated_by,absolute_from,absolute_to,redaction_state,body_storage,body_bytes,body_digest,source_capture)
VALUES($1,'fenced-artifact','fenced-view','csv','text/csv','owned.csv',NULL,'alice',statement_timestamp()-interval '1 hour',statement_timestamp(),'none','chunks',4,decode(repeat('00',32),'hex'),jsonb_build_object('version',1,'tenant_id',$1::uuid::text))`, tenant); err != nil {
			t.Fatal(err)
		}
		events := [2]string{uuid.NewString(), uuid.NewString()}
		syslogEvents[tenant] = events
		if _, err := pool.Exec(ctx, `INSERT INTO public.device_syslog (tenant_id,id,device,message)
VALUES ($1,$2,'edge','pending'),($1,$3,'edge','unqueued')`, tenant, events[0], events[1]); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, insertQueue, tenant, events[0], target); err != nil {
			t.Fatal(err)
		}
	}
	appendChunk := func(tenant string) error {
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := sc.Q.Exec(ctx, `INSERT INTO public.dashboard_report_artifact_chunks(tenant_id,artifact_id,ordinal,content)
VALUES($1,'fenced-artifact',0,$2)`, tenant, []byte("body"))
			return err
		})
	}

	inflight, inflightPID, resultA := beginPooledResultWrite(
		ctx,
		t,
		pool,
		tenantA,
	)
	resultB, err := appendPooledResult(ctx, pool, tenantB)
	if err != nil {
		t.Fatalf("seed tenant B result: %v", err)
	}

	engine := New(
		pool,
		flowstore.NewMemory(),
		nil,
		nil,
		nil,
		"test backups",
		testLog(),
	)
	engine.appendProviderAuditTx = func(
		context.Context,
		tenancy.Querier,
		string,
		string,
		string,
		map[string]any,
	) (audit.Event, error) {
		return audit.Event{}, nil
	}

	fenceDone := make(chan error, 1)
	go func() {
		fenceDone <- engine.fenceTenantAuditWrites(
			ctx,
			tenantA,
			"privacy-admin",
		)
	}()

	waitForTenantWriteFenceWaiter(
		ctx,
		t,
		pool,
		inflightPID,
		fenceDone,
	)
	if err := inflight.Commit(ctx); err != nil {
		t.Fatalf("commit in-flight PostgreSQL write: %v", err)
	}
	if err := <-fenceDone; err != nil {
		t.Fatalf("establish PostgreSQL write fence: %v", err)
	}
	assertTenantStatus(ctx, t, pool, tenantA, "offboarding")
	var fenced *pgconn.PgError
	if err := appendChunk(tenantA); !errors.As(err, &fenced) || fenced.Code != "55000" {
		t.Fatalf("application chunk INSERT after tenant fence = %v, want SQLSTATE55000", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO public.dashboard_report_artifact_chunks(tenant_id,artifact_id,ordinal,content)
VALUES($1,'fenced-artifact',0,$2)`, tenantA, []byte("body")); !errors.As(err, &fenced) || fenced.Code != "55000" {
		t.Fatalf("table-owner chunk INSERT after tenant fence = %v, want SQLSTATE55000", err)
	}
	if err := appendChunk(tenantB); err != nil {
		t.Fatalf("sibling chunk INSERT blocked by other tenant's fence: %v", err)
	}
	for _, write := range []struct {
		query string
		event int
	}{
		{insertQueue, 1},
		{`UPDATE public.device_syslog_fault_queue SET target=$3 WHERE tenant_id=$1 AND event_id=$2`, 0},
	} {
		if _, err := pool.Exec(ctx, write.query, tenantA, syslogEvents[tenantA][write.event], target); !errors.As(err, &fenced) || fenced.Code != "55000" {
			t.Fatalf("table-owner fault queue write after tenant fence = %v, want SQLSTATE 55000", err)
		}
		if _, err := pool.Exec(ctx, write.query, tenantB, syslogEvents[tenantB][write.event], target); err != nil {
			t.Fatalf("active sibling fault queue write was blocked: %v", err)
		}
	}
	for _, query := range []string{
		`INSERT INTO public.entity_path_targets(tenant_id,path_target,context_id) VALUES($1,'192.0.2.78',$2)`,
		`UPDATE public.entity_path_targets SET context_id=$2 WHERE tenant_id=$1 AND path_target='192.0.2.77'`,
	} {
		if _, err := pool.Exec(ctx, query, tenantA, pathContexts[tenantA]); !errors.As(err, &fenced) || fenced.Code != "55000" {
			t.Fatalf("table-owner path anchor write after durable tenant fence=%v, want SQLSTATE55000", err)
		}
		if _, err := pool.Exec(ctx, query, tenantB, pathContexts[tenantB]); err != nil {
			t.Fatalf("sibling path anchor write blocked by tenant fence: %v", err)
		}
	}

	if _, err := appendPooledResult(ctx, pool, tenantA); err == nil {
		t.Fatal("tenant A INSERT succeeded after the durable PostgreSQL fence")
	}
	if err := updatePooledResult(ctx, pool, tenantA, resultA); err == nil {
		t.Fatal("tenant A UPDATE succeeded after the durable PostgreSQL fence")
	}
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO public.results (tenant_id) VALUES ($1::uuid)`,
		tenantA,
	); err == nil {
		t.Fatal("table owner INSERT succeeded after the durable PostgreSQL fence")
	}

	if _, err := appendPooledResult(ctx, pool, tenantB); err != nil {
		t.Fatalf("tenant B INSERT was blocked by tenant A fence: %v", err)
	}
	if err := updatePooledResult(ctx, pool, tenantB, resultB); err != nil {
		t.Fatalf("tenant B UPDATE was blocked by tenant A fence: %v", err)
	}
}

func assertPublicTenantWriteFenceCoverage(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
) {
	t.Helper()
	rows, err := pool.Query(
		ctx,
		`SELECT c.relname,
		        EXISTS (
		            SELECT 1
		              FROM pg_catalog.pg_trigger AS trigger
		             WHERE trigger.tgrelid = c.oid
		               AND trigger.tgname = 'tenant_write_fence'
		               AND NOT trigger.tgisinternal
		        )
		   FROM pg_catalog.pg_class AS c
		   JOIN pg_catalog.pg_namespace AS n
		     ON n.oid = c.relnamespace
		   JOIN pg_catalog.pg_attribute AS a
		     ON a.attrelid = c.oid
		    AND a.attname = 'tenant_id'
		    AND NOT a.attisdropped
		  WHERE n.nspname = 'public'
		    AND c.relkind IN ('r', 'p')
		  ORDER BY c.relname`,
	)
	if err != nil {
		t.Fatalf("inventory public tenant write-fence coverage: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var table string
		var fenced bool
		if err := rows.Scan(&table, &fenced); err != nil {
			t.Fatal(err)
		}
		want := !tenancy.ProviderOwnedTable(table) &&
			table != "audit_events" &&
			table != "audit_subject_erasures"
		// Provider-owned, yet fenced on purpose: a redelivered event must not
		// recreate usage for a tenant that is being erased (0284, 0307).
		if table == "usage_event_journal" || table == "usage_event_checkpoints" {
			want = true
		}
		if fenced != want {
			t.Errorf(
				"public table %s tenant write fence = %t, want %t",
				table,
				fenced,
				want,
			)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate public tenant write-fence coverage: %v", err)
	}
}

func beginPooledResultWrite(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
	tenantID string,
) (pgx.Tx, int32, string) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(
		ctx,
		`SELECT set_config('probectl.tenant_id', $1, true)`,
		tenantID,
	); err != nil {
		t.Fatal(err)
	}
	var backendPID int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&backendPID); err != nil {
		t.Fatal(err)
	}
	resultID := uuid.NewString()
	if _, err := tx.Exec(
		ctx,
		`INSERT INTO public.results (id, tenant_id)
		 VALUES ($1::uuid, $2::uuid)`,
		resultID,
		tenantID,
	); err != nil {
		t.Fatalf("stage in-flight PostgreSQL result: %v", err)
	}
	return tx, backendPID, resultID
}

func waitForTenantWriteFenceWaiter(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
	holderPID int32,
	fenceDone <-chan error,
) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := pool.QueryRow(
			ctx,
			`SELECT EXISTS (
			     SELECT 1
			       FROM pg_stat_activity AS waiter
			      WHERE waiter.pid <> $1
			        AND $1 = ANY(pg_blocking_pids(waiter.pid))
			   )`,
			holderPID,
		).Scan(&waiting); err != nil {
			t.Fatalf("inspect tenant write-fence lock waiter: %v", err)
		}
		if waiting {
			return
		}
		select {
		case err := <-fenceDone:
			t.Fatalf(
				"PostgreSQL fence completed before the in-flight writer drained: %v",
				err,
			)
		case <-ctx.Done():
			t.Fatalf("PostgreSQL fence never waited for the in-flight writer: %v", ctx.Err())
		case <-ticker.C:
		}
	}
}

func appendPooledResult(
	ctx context.Context,
	pool *pgxpool.Pool,
	tenantID string,
) (string, error) {
	resultID := uuid.NewString()
	err := tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		pool,
		func(ctx context.Context, scope tenancy.Scope) error {
			_, err := scope.Q.Exec(
				ctx,
				`INSERT INTO public.results (id, tenant_id)
				 VALUES ($1::uuid, $2::uuid)`,
				resultID,
				tenantID,
			)
			return err
		},
	)
	return resultID, err
}

func updatePooledResult(
	ctx context.Context,
	pool *pgxpool.Pool,
	tenantID, resultID string,
) error {
	return tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		pool,
		func(ctx context.Context, scope tenancy.Scope) error {
			tag, err := scope.Q.Exec(
				ctx,
				`UPDATE public.results
				    SET created_at = now()
				  WHERE id = $1::uuid`,
				resultID,
			)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("updated %d rows, want 1", tag.RowsAffected())
			}
			return nil
		},
	)
}
