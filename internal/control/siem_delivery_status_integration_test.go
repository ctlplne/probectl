//go:build integration

// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The status used to say "Configured" while nothing arrived. It says what waits for the caller's own
// tenant and why, and not how much waits for another.
func TestSIEMStatusSaysWhatWaitsAndWhy(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	srv.cfg.SIEMEnabled, srv.cfg.SIEMEndpoint, srv.cfg.SIEMToken = true, "https://siem.example/in?key=hidden", "hidden"
	var failing *siem.Failing
	srv.WithSIEMFailingProbe(func() *siem.Failing { return failing })
	busy, quiet := freshTenant(t, db, "siem-busy"), freshTenant(t, db, "siem-quiet")
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(busy)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		for _, event := range []string{"one", "two", "three"} {
			if _, err := (store.SIEMQueue{}).Add(ctx, sc, crypto.Hash([]byte(event)), []byte(`{}`), 10); err != nil {
				return err
			}
		}
		_, err := sc.Q.Exec(ctx, `UPDATE siem_queue SET queued_at = now() - interval '2 hours'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	status := func(tenant string) siemStatus {
		t.Helper()
		rec := apiReq(t, srv.Handler(), http.MethodGet, "/v1/siem/status", tenant, nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "hidden") {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body)
		}
		var got siemStatus
		mustJSON(t, rec, &got)
		if got.WaitingEvents == nil {
			t.Fatalf("what waits is not said: %s", rec.Body)
		}
		return got
	}
	b, q := status(busy), status(quiet)
	if *b.WaitingEvents-*q.WaitingEvents != 3 || b.Trouble != "" {
		t.Fatalf("%d wait for the busy tenant and %d for the quiet one, trouble %q", *b.WaitingEvents, *q.WaitingEvents, b.Trouble)
	}
	if age := time.Since(*b.WaitingSince); age < 110*time.Minute || age > 130*time.Minute {
		t.Fatalf("the oldest waits for %s, want two hours", age)
	}
	failing = &siem.Failing{SendError: siem.SendError{Trouble: siem.TroubleStatus, Status: 403}, Since: time.Now().Add(-time.Hour)}
	if b = status(busy); b.Trouble != siem.TroubleStatus || b.TroubleStatus != 403 || time.Since(*b.TroubleSince) < 59*time.Minute {
		t.Fatalf("why nothing arrives = %q %d %v", b.Trouble, b.TroubleStatus, b.TroubleSince)
	}
	// Everything that the SIEM has accepted is behind the cursor.
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(busy)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		if _, err := sc.Q.Exec(ctx, `DELETE FROM siem_queue`); err != nil {
			return err
		}
		var head int64
		if err := sc.Q.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM audit_events`).Scan(&head); err != nil {
			return err
		}
		if err := (store.SIEMDelivery{}).Advance(ctx, sc, head); err != nil {
			return err
		}
		n, _, err := (store.SIEMDelivery{}).Waiting(ctx, sc)
		if n != 0 {
			t.Errorf("%d records wait behind the cursor", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
