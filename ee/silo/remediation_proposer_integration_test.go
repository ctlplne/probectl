// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration || isolation

package silo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

func TestSiloRemediationProposerFenceOnProvisionAndCatchUp(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	ctx := t.Context()
	provisioner := NewProvisioner(pool, CHPlanes{}, nil, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var tenants, users [2]string
	for i := range tenants {
		tenant := mkTenant(t, pool, fmt.Sprintf("probectl-qa-remediation-silo-%d-%d", i, time.Now().UnixNano()), "siloed", "")
		tenants[i] = tenant
		if err := provisioner.Provision(ctx, tenant, "", tenancy.IsolationSiloed); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := provisioner.Teardown(context.Background(), tenant, "", tenancy.IsolationSiloed); err != nil {
				t.Error(err)
			}
			if _, err := pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id=$1`, tenant); err != nil {
				t.Error(err)
			}
		})
		if err := roleReferenceSiloScope(ctx, pool, tenant, func(ctx context.Context, sc tenancy.Scope) error {
			user, err := (store.Users{}).Create(ctx, sc, fmt.Sprintf("proposer-%d@local.test", i), "Proposer")
			users[i] = user.ID
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var proposal string
	if err := roleReferenceSiloScope(ctx, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `INSERT INTO remediation_proposals
			(tenant_id,kind,title,proposed_user_id) VALUES ($1,'reroute_suggestion','review', $2)
			RETURNING id::text`, tenants[0], users[0]).Scan(&proposal)
	}); err != nil {
		t.Fatal(err)
	}
	assertFence := func() {
		t.Helper()
		child := quoteIdent(SchemaName(tenants[0])) + `."remediation_proposals"`
		var enabled string
		if err := pool.QueryRow(ctx, `SELECT tgenabled FROM pg_trigger
			WHERE tgrelid=$1::regclass AND tgname='remediation_proposer_fence'`, child).Scan(&enabled); err != nil || enabled != "A" {
			t.Fatalf("silo proposer trigger is not ALWAYS enabled: %q %v", enabled, err)
		}
		for _, tc := range []struct {
			query, code string
		}{
			{`UPDATE remediation_proposals SET proposed_user_id=$2 WHERE id=$1`, "23514"},
			{`INSERT INTO remediation_proposals (tenant_id,kind,title,proposed_user_id)
				VALUES ($1,'reroute_suggestion','foreign', $2)`, "23503"},
		} {
			err := roleReferenceSiloScope(ctx, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
				args := []any{proposal, users[1]}
				if tc.code == "23503" {
					args[0] = tenants[0]
				}
				_, err := sc.Q.Exec(ctx, tc.query, args...)
				return err
			})
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != tc.code {
				t.Fatalf("silo admitted foreign proposer: %v, want %s", err, tc.code)
			}
		}
	}
	assertFence()
	child := quoteIdent(SchemaName(tenants[0])) + `."remediation_proposals"`
	if _, err := pool.Exec(ctx, `DROP TRIGGER remediation_proposer_fence ON `+child); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := provisioner.CatchUpSchema(ctx, tenants[0]); err != nil {
			t.Fatal(err)
		}
	}
	assertFence()
	migration, err := migrations.FS.ReadFile("0280_remediation_proposer_tenant_fence.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := pool.Exec(ctx, string(migration)); err != nil {
			t.Fatal("repeat proposer fence migration failed", err)
		}
	}
	assertFence()
}
