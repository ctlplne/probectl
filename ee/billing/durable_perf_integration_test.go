// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package billing

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/usage"
	"github.com/ctlplne/probectl/migrations"
)

// BenchmarkPGDurableUsageEvent measures the synchronous licensed hot path.
// Its result is local evidence, not a platform-capacity claim.
func BenchmarkPGDurableUsageEvent(b *testing.B) {
	pool, err := pgxpool.New(context.Background(), testsupport.PostgresDSN())
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()
	ctx := context.Background()
	if err := pool.Ping(ctx); err != nil {
		b.Fatal(err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, pool); err != nil {
		b.Fatal(err)
	}
	var tenant string
	slug := fmt.Sprintf("bench-usage-%d", time.Now().UnixNano())
	if err := pool.QueryRow(ctx, `INSERT INTO public.tenants (slug, name) VALUES ($1, $1) RETURNING id::text`, slug).Scan(&tenant); err != nil {
		b.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id = $1::uuid`, tenant); err != nil {
			b.Errorf("delete benchmark tenant: %v", err)
		}
	}()
	store := NewPGStore(pool)
	var seq atomic.Int64
	var firstErr error
	var errorOnce sync.Once
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := seq.Add(1)
			if err := store.RecordEvent(ctx, tenant, fmt.Sprintf("perf:%d", i), []CounterDelta{
				{TenantID: tenant, Meter: usage.MeterResultsIngested, Period: PeriodStart(time.Now()), Delta: 1},
				{TenantID: tenant, Meter: usage.MeterIngestBytes, Period: PeriodStart(time.Now()), Delta: 512},
			}); err != nil {
				errorOnce.Do(func() { firstErr = err })
				return
			}
		}
	})
	if firstErr != nil {
		b.Fatal(firstErr)
	}
}

// BenchmarkPGDirectCounter compares the prior provider transaction cost on
// the same local database; it is not an alternative crash-durable path.
func BenchmarkPGDirectCounter(b *testing.B) {
	pool, err := pgxpool.New(context.Background(), testsupport.PostgresDSN())
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()
	ctx := context.Background()
	if err := pool.Ping(ctx); err != nil {
		b.Fatal(err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, pool); err != nil {
		b.Fatal(err)
	}
	var tenant string
	slug := fmt.Sprintf("bench-direct-%d", time.Now().UnixNano())
	if err := pool.QueryRow(ctx, `INSERT INTO public.tenants (slug, name) VALUES ($1, $1) RETURNING id::text`, slug).Scan(&tenant); err != nil {
		b.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id = $1::uuid`, tenant); err != nil {
			b.Errorf("delete benchmark tenant: %v", err)
		}
	}()
	store := NewPGStore(pool)
	period := PeriodStart(time.Now())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := store.AddCounters(ctx, []CounterDelta{
			{TenantID: tenant, Meter: usage.MeterResultsIngested, Period: period, Delta: 1},
			{TenantID: tenant, Meter: usage.MeterIngestBytes, Period: period, Delta: 512},
		}); err != nil {
			b.Fatal(err)
		}
	}
}
