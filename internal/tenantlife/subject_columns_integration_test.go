// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package tenantlife

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// Somebody was on an incident, and had asked for a summary. The incident and the channel are about something else, so they
// stay when that person is erased, and do not say any more who it was. Until then the export of that person tells of both.
func TestAPersonIsTakenOutOfWhatStays(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	stamp := fmt.Sprint(time.Now().UnixNano())
	tenant, other := mkTenant(t, pool, "taken-a-"+stamp), mkTenant(t, pool, "taken-b-"+stamp)
	t.Cleanup(func() {
		if _, err := pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{tenant, other}); err != nil {
			t.Error(err)
		}
	})
	in := func(tenant string, do func(context.Context, tenancy.Scope) error) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), pool, do); err != nil {
			t.Fatal(err)
		}
	}
	const email = "anna@taken.example"
	people := map[string]string{}
	for _, tenant := range []string{tenant, other} {
		in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			anna, err := (store.Users{}).Create(ctx, sc, email, "Anna")
			if err != nil {
				return err
			}
			people[tenant] = anna.ID
			for name, by := range map[string]string{"The line of office B is slow": anna.ID, "The shop is down": "somebody-else"} {
				if _, err := sc.Q.Exec(ctx, `INSERT INTO incidents (tenant_id, title, severity, status, target, taken_by, taken_at) VALUES ($1, $2, 'warning', 'open', 'shop', $3, now())`, tenant, name, by); err != nil {
					return err
				}
			}
			_, err = sc.Q.Exec(ctx, `INSERT INTO notification_channels (tenant_id, name, spec, incidents, summary, summary_by, summary_next_at) VALUES ($1, 'Team', '{"type":"slack"}', 'none', 'weekly', $2, now())`, tenant, anna.ID)
			return err
		})
	}
	engine := New(pool, nil, nil, nil, func(ctx context.Context, actor, action, target string, data map[string]any) error {
		_, err := audit.ProviderAppend(ctx, pool, actor, action, target, data)
		return err
	}, "fixture backups expire", nil)
	var bundle bytes.Buffer
	if _, err := engine.ExportSubject(t.Context(), tenant, email, &bundle, false); err != nil {
		t.Fatal(err)
	}
	files := readTarGz(t, bundle.Bytes())
	if got := files["postgres/incidents.jsonl"]; !strings.Contains(got, "office B") || strings.Contains(got, "The shop") {
		t.Errorf("the export tells of these incidents: %s", got)
	}
	if !strings.Contains(files["postgres/notification_channels.jsonl"], "Team") {
		t.Error("the export does not tell of the summary")
	}
	report, err := engine.EraseSubject(t.Context(), tenant, email, "privacy-admin", "asked for it")
	if err != nil || !report.Complete {
		t.Fatal(report, err)
	}
	if plane := subjectPlanesByName(report.Planes)["postgres:incidents"]; plane.Deleted != 0 || !strings.Contains(plane.Notes, "1 rows about something else stay") {
		t.Errorf("the receipt says %+v", plane)
	}
	for _, tenant := range []string{tenant, other} {
		in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			var incidents, named, summaries int
			err := sc.Q.QueryRow(ctx, `SELECT (SELECT count(*) FROM incidents), (SELECT count(*) FROM incidents WHERE taken_by = $1 OR taken_by = '' AND taken_at IS NOT NULL),
				(SELECT count(*) FROM notification_channels WHERE summary_by = $1 AND summary = 'weekly')`, people[tenant]).Scan(&incidents, &named, &summaries)
			want := 0
			if tenant == other {
				want = 1
			}
			if err != nil || incidents != 2 || named != want || summaries != want {
				t.Errorf("tenant %s: %d incidents, %d name Anna, %d summaries of hers, %v; want 2, %d and %d", tenant, incidents, named, summaries, err, want, want)
			}
			return nil
		})
	}
}
