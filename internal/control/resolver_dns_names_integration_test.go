// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
)

// resolverMinute is a bound resolver's minute of reduced lookups: each name
// looked up n times by one client, inside minute.
func resolverMinute(minute time.Time, names map[string]int) []threat.DNSObservation {
	var out []threat.DNSObservation
	for name, n := range names {
		for i := range n {
			out = append(out, threat.DNSObservation{Source: "10.0.0.9", QName: name, At: minute.Add(time.Duration(i%59) * time.Second)})
		}
	}
	return out
}

// TestResolverNamesCountOncePerTenantAndProposeDNSTests (FX-48, F45): each
// tenant's resolver minutes are counted into its own names, once per resolver
// and minute (a resent minute adds nothing), with no special-use or
// placeholder name kept; discovery proposes DNS tests from them for a caller
// with threat.read only, skips a domain a test already covers, and never
// shows one tenant another's names. Expired names leave.
func TestResolverNamesCountOncePerTenantAndProposeDNSTests(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	srv.cfg.DNSTapNameDays = 7
	srv.WithResolverLookupSink(func(context.Context, string, string, []threat.DNSObservation) int { return 0 })
	sink := srv.ResolverLookupSink()
	ctx := context.Background()
	newTenant := func(slug string) string {
		t.Helper()
		tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("%s-%d", slug, time.Now().UnixNano()), slug)
		if err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	red, blue := newTenant("names-red"), newTenant("names-blue")
	first := time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	redNames := map[string]int{"redbank.example": 30, "payments-red.example": 12, "red-cdn.example": 9,
		"10.in-addr.arpa": 40, "{id}.com": 25, "printer.local": 8}
	sink(ctx, red, "lab-resolver", resolverMinute(first, redNames))
	sink(ctx, red, "lab-resolver", resolverMinute(first, redNames)) // the listener resends the minute
	sink(ctx, red, "lab-resolver", resolverMinute(first.Add(time.Minute), map[string]int{"redbank.example": 5}))
	sink(ctx, red, "branch-resolver", resolverMinute(first, map[string]int{"redbank.example": 7}))
	sink(ctx, blue, "lab-resolver", resolverMinute(first, map[string]int{"bluefreight.example": 25}))

	top := func(tenant string) map[string]int64 {
		t.Helper()
		got := map[string]int64{}
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			names, err := store.ResolverDNSNames{}.Top(ctx, sc, 50, 1)
			for _, n := range names {
				got[n.Domain] = n.Lookups
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := top(red); len(got) != 3 || got["redbank.example"] != 42 || got["payments-red.example"] != 12 || got["red-cdn.example"] != 9 {
		t.Fatalf("red names = %v, want redbank 30+5+7, payments 12, cdn 9 and nothing else", got)
	}
	if got := top(blue); len(got) != 1 || got["bluefreight.example"] != 25 {
		t.Fatalf("blue names = %v", got)
	}
	// RLS bounds the table, not only the tenant_id predicate.
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(red)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var visible int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM resolver_dns_names WHERE domain = 'bluefreight.example'`).Scan(&visible); err != nil {
			return err
		}
		if visible != 0 {
			t.Errorf("red's scope sees %d of blue's name rows", visible)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if counted, repeated := srv.resolverNameMinutes["counted"].Value(), srv.resolverNameMinutes["repeated"].Value(); counted != 4 || repeated != 1 {
		t.Fatalf("minutes counted %d repeated %d, want 4 and 1", counted, repeated)
	}

	if rec := apiReq(t, srv.Handler(), http.MethodPost, "/v1/tests", red, map[string]any{
		"name": "cdn status", "type": "http", "target": "https://status.red-cdn.example/health",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create test: %d %s", rec.Code, rec.Body)
	}
	discover := func(tenant string, perms map[string]bool) map[string]discoverProposalDNS {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/ai/discover", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{TenantID: tenant, Permissions: perms}))
		rec := httptest.NewRecorder()
		apiHandler(srv.handleAIDiscover).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("discover: %d %s", rec.Code, rec.Body)
		}
		var out struct {
			Proposals []discoverProposalDNS `json:"proposals"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		got := map[string]discoverProposalDNS{}
		for _, p := range out.Proposals {
			if p.Source == "dns" {
				got[p.Spec.Target] = p
			}
		}
		return got
	}
	withThreat := map[string]bool{permTestWrite: true, permThreatRead: true}
	got := discover(red, withThreat)
	if len(got) != 2 || got["redbank.example"].Spec.Type != "dns" || got["payments-red.example"].Spec.Type != "dns" ||
		got["redbank.example"].Rationale != "Looked up 42× through your resolvers with no test covering it; suggest dns." {
		t.Fatalf("red DNS proposals = %+v", got)
	}
	if without := discover(red, map[string]bool{permTestWrite: true}); len(without) != 0 {
		t.Fatalf("a caller without threat.read learned looked-up names: %+v", without)
	}
	if got := discover(blue, withThreat); len(got) != 1 || got["bluefreight.example"].Spec.Type != "dns" {
		t.Fatalf("blue DNS proposals = %+v", got)
	}

	// A day written to be kept for one day, three days ago, has expired: it is
	// never read, and the prune removes it.
	old := first.Add(-72 * time.Hour)
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(red)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		if _, err := (store.ResolverDNSNames{}).RecordMinute(ctx, sc, "old-resolver", old,
			[]store.ResolverDNSNameCount{{Domain: "stale.example", Lookups: 50, LastSeen: old}}, 24*time.Hour); err != nil {
			return err
		}
		names, err := store.ResolverDNSNames{}.Top(ctx, sc, 50, 1)
		for _, n := range names {
			if n.Domain == "stale.example" {
				t.Errorf("an expired day was read: %+v", n)
			}
		}
		if err != nil {
			return err
		}
		if err := (store.ResolverDNSNames{}).DeleteExpired(ctx, sc); err != nil {
			return err
		}
		var left int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM resolver_dns_names WHERE tenant_id = $1 AND domain = 'stale.example'`, red).Scan(&left); err != nil {
			return err
		}
		if left != 0 {
			t.Errorf("%d expired rows left after the prune", left)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type discoverProposalDNS struct {
	Spec struct {
		Type   string `json:"type"`
		Target string `json:"target"`
	} `json:"spec"`
	Rationale string `json:"rationale"`
	Source    string `json:"source"`
}

// TestResolverNamesKeepTheBusiestNewNamesWhenADayIsFull: once a day holds its
// maximum distinct names, the names it already counts keep counting and the
// busiest new ones fill the room left; the rest are reported left out.
func TestResolverNamesKeepTheBusiestNewNamesWhenADayIsFull(t *testing.T) {
	_, db := setupAPIServerWithLatest(t, nil)
	ctx := context.Background()
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("names-full-%d", time.Now().UnixNano()), "Names full")
	if err != nil {
		t.Fatal(err)
	}
	minute := time.Now().UTC().Truncate(time.Minute).Add(-5 * time.Minute)
	if minute.Truncate(24*time.Hour) != minute.Add(time.Minute).Truncate(24*time.Hour) {
		minute = minute.Add(-2 * time.Minute) // both minutes in one day
	}
	firstNames := store.MaxResolverDNSNamesPerDay - 4000
	var first, second []store.ResolverDNSNameCount
	for i := range firstNames {
		first = append(first, store.ResolverDNSNameCount{Domain: fmt.Sprintf("known%05d.example", i), Lookups: 1, LastSeen: minute})
	}
	second = append(second, store.ResolverDNSNameCount{Domain: "known00000.example", Lookups: 9, LastSeen: minute.Add(time.Minute)})
	for i := range 5000 {
		second = append(second, store.ResolverDNSNameCount{Domain: fmt.Sprintf("new%05d.example", i), Lookups: int64(1 + i%10), LastSeen: minute.Add(time.Minute)})
	}
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		names := store.ResolverDNSNames{}
		if receipt, err := names.RecordMinute(ctx, sc, "lab-resolver", minute, first, 7*24*time.Hour); err != nil || receipt.Names != firstNames || receipt.Left != 0 {
			t.Errorf("first minute receipt %+v err %v", receipt, err)
		}
		receipt, err := names.RecordMinute(ctx, sc, "lab-resolver", minute.Add(time.Minute), second, 7*24*time.Hour)
		if err != nil {
			return err
		}
		if receipt.Names != 4001 || receipt.Left != 1000 {
			t.Errorf("second minute receipt %+v, want 4000 new names and the known one counted, 1000 left", receipt)
		}
		var rows, leastNew int64
		var known int64
		if err := sc.Q.QueryRow(ctx, `SELECT count(*), min(lookups) FILTER (WHERE domain LIKE 'new%'),
			max(lookups) FILTER (WHERE domain = 'known00000.example') FROM resolver_dns_names WHERE tenant_id = $1`, tn.ID).
			Scan(&rows, &leastNew, &known); err != nil {
			return err
		}
		if rows != store.MaxResolverDNSNamesPerDay || leastNew < 3 || known != 10 {
			t.Errorf("stored %d names, least busy new name %d lookups, known name %d lookups", rows, leastNew, known)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
