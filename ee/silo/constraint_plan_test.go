// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"slices"
	"strings"
	"testing"
)

func TestCatchUpTakesOverChecksAndLinksAndNothingElse(t *testing.T) {
	check := func(definition string) Constraint {
		return Constraint{Definition: "CHECK (" + definition + ")", Validated: true}
	}
	link := func(parent string, columns ...string) Constraint {
		return Constraint{Definition: "FOREIGN KEY (" + strings.Join(columns, ", ") + ") REFERENCES " + parent + "(id) ON DELETE CASCADE", Columns: columns, Parent: parent}
	}
	cat := Catalog{
		TenantTables: []string{"incidents", "incident_messages", "sessions", "users"},
		SchemaTables: []string{"incidents", "incident_messages"},
		Checks: map[string]map[string]Constraint{
			"incident_messages": {"state": check("state IN ('opened','cleared')"), "same": check("a > 0"), "added": {Definition: "CHECK (b > 0)"}},
			"sessions":          {"new_table": check("c > 0")}, // not in the silo yet: it comes as a copy
		},
		SchemaChecks: map[string]map[string]Constraint{
			"incident_messages": {"state": check("state IN ('opened')"), "same": check("a > 0"), "gone": check("d > 0"), "fx2_messages_entity_pair_ck": check("e > 0")},
		},
		Keys: map[string]map[string]Constraint{
			"incident_messages": {"incident_fk": link("incidents", "incident_id"), "tenant_fk": link("tenants", "tenant_id")},
			"sessions":          {"user_fk": link("users", "user_id")},
		},
		SchemaKeys: map[string]map[string]Constraint{"sessions": {"wider": link("users", "tenant_id", "user_id")}},
	}
	want := []string{
		`ALTER TABLE "t_x"."incident_messages" DROP CONSTRAINT IF EXISTS "gone"`,
		`ALTER TABLE "t_x"."incident_messages" DROP CONSTRAINT IF EXISTS "added"`,
		`ALTER TABLE "t_x"."incident_messages" ADD CONSTRAINT "added" CHECK (b > 0) NOT VALID`,
		`ALTER TABLE "t_x"."incident_messages" DROP CONSTRAINT IF EXISTS "state"`,
		`ALTER TABLE "t_x"."incident_messages" ADD CONSTRAINT "state" CHECK (state IN ('opened','cleared')) NOT VALID`,
	}
	got := checkPlan("t_x", cat)
	if len(got) != len(want)+1 || !slices.Equal(got[:len(want)], want) || !strings.Contains(got[len(want)], `VALIDATE CONSTRAINT "state"`) {
		t.Errorf("checks:\n%s", strings.Join(got, "\n"))
	}
	if got := linkPlan("t_x", cat); !slices.Equal(got, []string{
		`ALTER TABLE "t_x"."incident_messages" DROP CONSTRAINT IF EXISTS "incident_fk"`,
		`ALTER TABLE "t_x"."incident_messages" ADD CONSTRAINT "incident_fk" FOREIGN KEY (incident_id) REFERENCES "t_x"."incidents"(id) ON DELETE CASCADE NOT VALID`,
	}) {
		t.Errorf("links:\n%s", strings.Join(got, "\n"))
	}
	if drift := DiffDrift(cat); drift.empty() || len(drift.Constraints) != 8 {
		t.Errorf("the drift is %+v", drift)
	}
}
