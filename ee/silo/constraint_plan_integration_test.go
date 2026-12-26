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
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/migrations"
)

// migrationsUpTo are the migrations that an older release had.
type migrationsUpTo struct {
	fs.FS
	last int
}

func (m migrationsUpTo) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(m.FS, name)
	return slices.DeleteFunc(entries, func(e fs.DirEntry) bool {
		number, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		return err == nil && number > m.last
	}), err
}

var (
	reTenantID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	siloShape  = map[string]string{
		"column": `SELECT c.relname||'.'||a.attname||' '||format_type(a.atttypid,a.atttypmod)||' '||a.attnotnull||' '||COALESCE(pg_get_expr(d.adbin,d.adrelid),'')
			FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
			WHERE c.relnamespace=$1::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`,
		"check":   `SELECT c.relname||' '||k.conname||' '||pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid WHERE c.relnamespace=$1::regnamespace AND k.contype='c'`,
		"link":    `SELECT c.relname||' '||pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid WHERE c.relnamespace=$1::regnamespace AND k.contype='f'`,
		"index":   `SELECT c.relname||' '||regexp_replace(pg_get_indexdef(i.indexrelid),'INDEX \S+ ON ','INDEX ON ') FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid WHERE c.relnamespace=$1::regnamespace`,
		"trigger": `SELECT c.relname||' '||t.tgname||' '||t.tgenabled::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace=$1::regnamespace AND NOT t.tgisinternal`,
		"policy":  `SELECT tablename||' '||policyname||' '||permissive||' '||roles::text||' '||cmd||' '||COALESCE(qual,'')||' '||COALESCE(with_check,'') FROM pg_policies WHERE schemaname=$1`,
		"rls":     `SELECT relname||' '||relrowsecurity||' '||relforcerowsecurity FROM pg_class WHERE relnamespace=$1::regnamespace AND relkind='r'`,
		"grant":   `SELECT table_name||' '||grantee||' '||privilege_type FROM information_schema.role_table_grants WHERE table_schema=$1`,
	}
)

// shapeOf lists all that a schema is made of, without its own name and tenant.
func shapeOf(t *testing.T, pool *pgxpool.Pool, schema string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for kind, query := range siloShape {
		rows, err := pool.Query(t.Context(), query, schema)
		if err != nil {
			t.Fatal(kind, err)
		}
		for rows.Next() {
			var part string
			if err := rows.Scan(&part); err != nil {
				t.Fatal(kind, err)
			}
			part = strings.TrimSuffix(strings.ReplaceAll(part, schema+".", ""), " NOT VALID")
			out[kind+" "+reTenantID.ReplaceAllString(part, "TENANT")] = true
		}
		if rows.Close(); rows.Err() != nil {
			t.Fatal(kind, rows.Err())
		}
	}
	return out
}

// A migration that changes a check of a public table changes nothing in the schemas of tenants that have one of their
// own, and nobody saw it: the tenants of older silos could not store what all the others could. So a silo is made here
// with the tables of an older release, goes through the upgrade, and has to equal one that is made after it, in
// everything. Whoever changes a table in a way that the catch-up does not know, meets this test.
func TestAnOlderSiloBecomesLikeANewOne(t *testing.T) {
	base := itPool(t)
	t.Cleanup(base.Close)
	for release, last := range map[string]int{"after v0.7.10": 299, "v0.7.12": 323, "v0.7.15": 327} {
		t.Run(release, func(t *testing.T) {
			name := fmt.Sprintf("probectl_older_silo_%d", time.Now().UnixNano())
			if _, err := base.Exec(t.Context(), `CREATE DATABASE `+name); err != nil {
				t.Fatal(err)
			}
			config := base.Config().Copy()
			config.ConnConfig.Database = name
			pool, err := pgxpool.NewWithConfig(t.Context(), config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				pool.Close()
				if _, err := base.Exec(context.WithoutCancel(t.Context()), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
					t.Error(err)
				}
			})
			migrateTo := func(files fs.FS) {
				t.Helper()
				if _, err := migrate.New(files, nil).Apply(t.Context(), pool); err != nil {
					t.Fatal(err)
				}
			}
			prov := NewProvisioner(pool, CHPlanes{}, nil, 0, nil)
			silo := func(slug string) string {
				t.Helper()
				id := mkTenant(t, pool, slug, "siloed", "")
				if err := prov.Provision(t.Context(), id, "", tenancy.IsolationSiloed); err != nil {
					t.Fatalf("%s: %v", slug, err)
				}
				return id
			}
			migrateTo(migrationsUpTo{migrations.FS, last})
			old := silo("old")
			// It has a rule that an edit had broken, as every tenant may have.
			if _, err := pool.Exec(t.Context(), `INSERT INTO `+quoteIdent(SchemaName(old))+`.alert_rules (tenant_id,name,metric,type,comparison,threshold)
				VALUES ($1,'Packets lost','probectl_probe_recent_loss_ratio','threshold','gte',0)`, old); err != nil {
				t.Fatal(err)
			}
			migrateTo(migrations.FS)
			for round := range 2 {
				if err := prov.CatchUp(t.Context(), old); err != nil {
					t.Fatalf("catch-up %d: %v", round, err)
				}
			}
			if drift, err := prov.driftFor(t.Context(), old); err != nil || !drift.empty() {
				t.Errorf("after the catch-up it still lacks %+v, %v", drift, err)
			}
			var threshold float64
			if err := pool.QueryRow(t.Context(), `SELECT threshold FROM `+quoteIdent(SchemaName(old))+`.alert_rules WHERE name='Packets lost'`).Scan(&threshold); err != nil || threshold != 0.05 {
				t.Errorf("the broken rule asks for %v, %v", threshold, err)
			}
			older, newer := shapeOf(t, pool, SchemaName(old)), shapeOf(t, pool, SchemaName(silo("new")))
			for part := range newer {
				if !older[part] {
					t.Errorf("the older silo lacks %s", part)
				}
			}
			for part := range older {
				if !newer[part] {
					t.Errorf("the older silo still has %s", part)
				}
			}
			if len(newer) < 3000 {
				t.Errorf("a silo is made of %d parts only, so this test looks at the wrong thing", len(newer))
			}
		})
	}
}

// What belongs to something goes with it, in a silo as everywhere.
func TestASiloLinksItsTablesLikeThePublicOnes(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	prov := NewProvisioner(pool, CHPlanes{}, nil, 0, nil)
	id := mkTenant(t, pool, fmt.Sprintf("linked-silo-%d", time.Now().UnixNano()), "siloed", "")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
		defer cancel()
		if err := prov.Teardown(cleanup, id, "", tenancy.IsolationSiloed); err != nil {
			t.Error(err)
		}
		if _, err := pool.Exec(cleanup, `DELETE FROM tenants WHERE id=$1`, id); err != nil {
			t.Error(err)
		}
	})
	if err := prov.Provision(t.Context(), id, "", tenancy.IsolationSiloed); err != nil {
		t.Fatal(err)
	}
	cat, err := prov.readCatalog(t.Context(), SchemaName(id))
	if err != nil {
		t.Fatal(err)
	}
	owned, links := TenantOwned(cat.TenantTables), 0
	for table, keys := range cat.Keys {
		for name, key := range keys {
			if !slices.Contains(owned, table) || !slices.Contains(owned, key.Parent) {
				continue
			}
			if links++; !linked(cat.SchemaKeys[table], key) {
				t.Errorf("the silo lacks %s of %s: %s", name, table, key.Definition)
			}
		}
	}
	if links < 100 {
		t.Errorf("only %d links between the tables of a tenant were found", links)
	}
	schema, router := quoteIdent(SchemaName(id)), "11111111-1111-4111-8111-111111111111"
	for _, statement := range []string{
		`INSERT INTO ` + schema + `.bgp_routers (tenant_id,id,agent_id,name,heard_at) VALUES ('` + id + `','` + router + `','` + router + `','edge',now())`,
		`INSERT INTO ` + schema + `.bgp_router_routes (tenant_id,router_id,neighbor_id,view,prefix,origin,as_path,since,feed) VALUES ('` + id + `','` + router + `',1,'heard','192.0.2.0/24',64500,'{64500}',now(),1)`,
		`DELETE FROM ` + schema + `.bgp_routers`,
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	var left int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM `+schema+`.bgp_router_routes`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d routes of a router that is gone are left, %v", left, err)
	}
}
