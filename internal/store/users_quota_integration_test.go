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
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A slow insert makes two independent statement snapshots overlap. A tenant's
// final available slot must have exactly one winner; a sibling's slot remains
// independently available through its own RLS transaction.
func TestConcurrentSCIMUserCapKeepsBothTenantsWithinLimit(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	owner, err := NewTenants(pool).Create(ctx, "scim-quota-owner-"+suffix, "SCIM quota owner")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := NewTenants(pool).Create(ctx, "scim-quota-sibling-"+suffix, "SCIM quota sibling")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION public.scim_quota_race_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.email LIKE 'scim-quota-race-%' THEN
				PERFORM pg_sleep(0.3);
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER scim_quota_race_test BEFORE INSERT ON public.users
		FOR EACH ROW EXECUTE FUNCTION public.scim_quota_race_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS scim_quota_race_test ON public.users`)
		_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.scim_quota_race_test()`)
	})
	count := func(tenant string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE tenant_id=$1::uuid`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ownerBefore, siblingBefore := count(owner.ID), count(sibling.ID)
	type result struct {
		tenant string
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, 3)
	var wg sync.WaitGroup
	create := func(tenant, name string, userLimit int) {
		defer wg.Done()
		<-start
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (Users{}).CreateSCIMLimited(ctx, sc, User{
				Email: "scim-quota-race-" + name + "@example.test", UserName: "scim-quota-race-" + name,
				DisplayName: name,
			}, userLimit)
			return err
		})
		results <- result{tenant: tenant, err: err}
	}
	for _, item := range []struct {
		tenant, name string
		userLimit    int
	}{
		{owner.ID, "owner-a-" + suffix, ownerBefore + 1},
		{owner.ID, "owner-b-" + suffix, ownerBefore + 1},
		{sibling.ID, "sibling-" + suffix, siblingBefore + 1},
	} {
		wg.Add(1)
		go create(item.tenant, item.name, item.userLimit)
	}
	close(start)
	wg.Wait()
	close(results)
	wins := map[string]int{}
	for result := range results {
		if result.err == nil {
			wins[result.tenant]++
			continue
		}
		if domain, ok := apierror.As(result.err); !ok || domain.Code != string(apierror.CodeQuotaExceeded) {
			t.Fatalf("concurrent SCIM create failed for another reason: %v", result.err)
		}
	}
	if got := count(owner.ID); got != ownerBefore+1 || wins[owner.ID] != 1 {
		t.Fatalf("owner exceeded one remaining slot: before=%d after=%d winners=%d", ownerBefore, got, wins[owner.ID])
	}
	if got := count(sibling.ID); got != siblingBefore+1 || wins[sibling.ID] != 1 {
		t.Fatalf("sibling did not keep its own slot: before=%d after=%d winners=%d", siblingBefore, got, wins[sibling.ID])
	}
}
