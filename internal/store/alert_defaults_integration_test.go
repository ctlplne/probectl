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

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A new tenant gets the default pack once, inside its own scope; a rule the
// operator already named keeps its own definition, a second call changes
// nothing, and the other tenant's rules are neither read nor written.
func TestEnsureDefaultRulesSeedsOnlyTheScopedTenantAndKeepsOperatorRules(t *testing.T) {
	pool := setup(t.Context(), t)
	t.Cleanup(pool.Close)
	var tenants []string
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants); err != nil {
			t.Error(err)
		}
	})
	for i := range 2 {
		tenant, err := NewTenants(pool).Create(t.Context(), fmt.Sprintf("default-rules-%d-%d", i, time.Now().UnixNano()), "Default rules")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tenant.ID)
	}
	own, other := tenants[0], tenants[1]
	inTenant(t.Context(), t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (AlertRules{}).Create(ctx, sc, alert.Rule{Name: "Test failing", Enabled: false, Metric: alert.ProbeSuccessMetric,
			Type: alert.Threshold, Comparison: alert.EQ, Threshold: 0, Severity: alert.SeverityInfo})
		return err
	})
	added := len(alert.DefaultRules()) - 1 // all but the one whose name the operator uses
	for round, want := range []int{added, 0} {
		inTenant(t.Context(), t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
			created, err := (AlertRules{}).EnsureDefaultRules(ctx, sc)
			if err == nil && created != want {
				t.Fatalf("round %d created %d default rules, want %d", round, created, want)
			}
			return err
		})
	}
	inTenant(t.Context(), t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
		rules, err := (AlertRules{}).List(ctx, sc)
		if err != nil {
			return err
		}
		byName := map[string]alert.Rule{}
		for _, r := range rules {
			byName[r.Name] = r
		}
		if len(rules) != 1+added {
			t.Fatalf("tenant has %d rules, want the operator's plus %d defaults", len(rules), added)
		}
		if r := byName["Test failing"]; r.Enabled || r.Comparison != alert.EQ || r.Severity != alert.SeverityInfo {
			t.Fatalf("seeding overwrote the operator's rule: %+v", r)
		}
		for _, d := range alert.DefaultRules()[1:] {
			if r, ok := byName[d.Name]; !ok || r.Metric != d.Metric || !r.Enabled || r.ForN != d.ForN {
				t.Fatalf("default %q missing or wrong: %+v", d.Name, r)
			}
		}
		return nil
	})
	inTenant(t.Context(), t, pool, other, func(ctx context.Context, sc tenancy.Scope) error {
		rules, err := (AlertRules{}).List(ctx, sc)
		if err == nil && len(rules) != 0 {
			t.Fatalf("seeding one tenant wrote %d rules visible to another", len(rules))
		}
		return err
	})
}
