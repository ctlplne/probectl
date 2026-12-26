// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Constraint is a check or a foreign key of a table.
type Constraint struct {
	Definition string // as Postgres writes it, without NOT VALID
	Validated  bool
	// Of a foreign key: its columns, and the table that they lead to when it is in the same schema.
	Columns []string
	Parent  string
}

// siloOnlyCheck says that a check is one that only a silo has, by the names that the plans here give them.
func siloOnlyCheck(name string) bool {
	return strings.HasPrefix(name, "fx2_") && strings.HasSuffix(name, "_ck") || strings.HasSuffix(name, "_silo_tenant_check")
}

// checkPlan gives a silo the checks of the public tables. LIKE copied them as they were on the day when the silo was made,
// and a migration changes the public ones only. A check that lets a new value in was changed there and not here, so the
// tenants of older silos could not store what all the others could. A check that is gone from the public table goes here
// too. Rows that are older than a stricter check stay, as nobody would know what else to do with them.
func checkPlan(schema string, cat Catalog) []string {
	var plan []string
	for _, table := range slices.Sorted(slices.Values(cat.SchemaTables)) {
		want, have := cat.Checks[table], cat.SchemaChecks[table]
		quoted := quoteIdent(schema) + "." + quoteIdent(table)
		for _, name := range slices.Sorted(maps.Keys(have)) {
			if _, known := want[name]; !known && !siloOnlyCheck(name) {
				plan = append(plan, "ALTER TABLE "+quoted+" DROP CONSTRAINT IF EXISTS "+quoteIdent(name))
			}
		}
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if have[name].Definition == want[name].Definition {
				continue
			}
			plan = append(plan, "ALTER TABLE "+quoted+" DROP CONSTRAINT IF EXISTS "+quoteIdent(name),
				"ALTER TABLE "+quoted+" ADD CONSTRAINT "+quoteIdent(name)+" "+want[name].Definition+" NOT VALID")
			if want[name].Validated {
				plan = append(plan, fmt.Sprintf(`DO $silo_check$ BEGIN
ALTER TABLE %s VALIDATE CONSTRAINT %s;
EXCEPTION WHEN check_violation THEN
 RAISE WARNING 'a silo has rows that are older than the check %% and break it; new ones cannot', %s;
END $silo_check$`, quoted, quoteIdent(name), quoteLiteral(name)))
			}
		}
	}
	return plan
}

var reParent = regexp.MustCompile(`REFERENCES [^(]+\(`)

// linkPlan gives a silo the foreign keys between the tables of a tenant, which LIKE never copies. Without them, what
// belongs to a deleted incident, user or router stayed in a silo for good, while everybody else's went with it. They are
// not validated: a silo may hold such rows from before, and nothing is deleted here. Keys to tables that all tenants
// share are left out. A silo is removed as a whole, and each key would make every deletion of a tenant ask every silo.
func linkPlan(schema string, cat Catalog) []string {
	owned := map[string]bool{}
	for _, table := range TenantOwned(cat.TenantTables) {
		owned[table] = true
	}
	var plan []string
	for _, table := range slices.Sorted(maps.Keys(cat.Keys)) {
		for _, name := range slices.Sorted(maps.Keys(cat.Keys[table])) {
			key := cat.Keys[table][name]
			if !owned[table] || !owned[key.Parent] || linked(cat.SchemaKeys[table], key) {
				continue
			}
			quoted := quoteIdent(schema) + "." + quoteIdent(table)
			parent := "REFERENCES " + quoteIdent(schema) + "." + quoteIdent(key.Parent) + "("
			plan = append(plan, "ALTER TABLE "+quoted+" DROP CONSTRAINT IF EXISTS "+quoteIdent(name),
				"ALTER TABLE "+quoted+" ADD CONSTRAINT "+quoteIdent(name)+" "+reParent.ReplaceAllLiteralString(key.Definition, parent)+" NOT VALID")
		}
	}
	return plan
}

// linked says whether a silo has a key already that holds at least what this one does. Several plans here make keys
// under names of their own, most with the tenant beside the other columns.
func linked(have map[string]Constraint, key Constraint) bool {
	for _, other := range have {
		if other.Parent == key.Parent && !slices.ContainsFunc(key.Columns, func(column string) bool { return !slices.Contains(other.Columns, column) }) {
			return true
		}
	}
	return false
}
