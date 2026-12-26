//go:build integration

// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tags"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Putting a tag on a test took a network, a binding that only the command line could make, a key
// and an assignment, and was refused for the second test of a site. It is one call now.
func TestSetTestTags(t *testing.T) {
	h, db := setupAPI(t)
	tenant, other := freshTenant(t, db, "test-tags"), freshTenant(t, db, "test-tags-b")
	newTest := func(tenant, name, target string) string {
		t.Helper()
		rec := apiReq(t, h, http.MethodPost, "/v1/tests", tenant, map[string]any{
			"name": name, "type": "http", "target": target, "interval_seconds": 60, "timeout_seconds": 5, "enabled": true})
		var made store.Test
		if mustJSON(t, rec, &made); rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d: %s", name, rec.Code, rec.Body)
		}
		return made.ID
	}
	page, checkout, theirs := newTest(tenant, "page", "https://shop.example/"), newTest(tenant, "checkout", "https://shop.example/checkout"), newTest(other, "theirs", "https://shop.example/")
	set := func(tenant, id string, body map[string]any, want int) (got testTags) {
		t.Helper()
		rec := apiReq(t, h, http.MethodPut, "/v1/tests/"+id+"/tags", tenant, body)
		if rec.Code != want {
			t.Fatalf("%v on %s = %d, want %d: %s", body, id, rec.Code, want, rec.Body)
		}
		if want == http.StatusOK {
			mustJSON(t, rec, &got)
		}
		return got
	}
	// read gives the tags as everything else sees them: alert rules, the assistant and the console.
	read := func(tenant string, ids ...string) map[string]string {
		t.Helper()
		rec := apiReq(t, h, http.MethodPost, "/v1/tags/tests/resolve", tenant, map[string]any{"test_ids": ids})
		var got tags.TestContextResolution
		if mustJSON(t, rec, &got); rec.Code != http.StatusOK {
			t.Fatalf("resolve = %d: %s", rec.Code, rec.Body)
		}
		out := map[string]string{}
		for _, item := range got.Items {
			for _, tag := range item.Items {
				out[item.TargetID+" "+tag.Key] = tag.Value
			}
		}
		return out
	}
	count := func(tenant, query string) (n int) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, query).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Nothing to take off makes nothing.
	if got := set(tenant, page, map[string]any{"tags": map[string]string{}}, http.StatusOK); got.ContextID != "" || count(tenant, `SELECT count(*) FROM entity_contexts`) != 0 {
		t.Fatalf("no tags on a new test: %+v", got)
	}
	// The first tag of the tenant makes its first network and the keys.
	first := set(tenant, page, map[string]any{"tags": map[string]string{"service": "shop", "tier": "1"}}, http.StatusOK)
	if first.ContextID == "" || !maps.Equal(first.Tags, map[string]string{"service": "shop", "tier": "1"}) {
		t.Fatalf("first tags = %+v", first)
	}
	// A second test of the same site goes into the same network, although only one of them may
	// speak for the path to it.
	if second := set(tenant, checkout, map[string]any{"tags": map[string]string{"service": "shop"}}, http.StatusOK); second.ContextID != first.ContextID {
		t.Fatalf("the second test went into %q, want %q", second.ContextID, first.ContextID)
	}
	want := map[string]string{page + " service": "shop", page + " tier": "1", checkout + " service": "shop"}
	if got := read(tenant, page, checkout, theirs); !maps.Equal(got, want) {
		t.Fatalf("tags = %v, want %v", got, want)
	}
	// Change one, take one off, add one.
	set(tenant, page, map[string]any{"tags": map[string]string{"service": "store", "owner": "web"}}, http.StatusOK)
	want = map[string]string{page + " service": "store", page + " owner": "web", checkout + " service": "shop"}
	if got := read(tenant, page, checkout); !maps.Equal(got, want) {
		t.Fatalf("after a change = %v, want %v", got, want)
	}
	if n := count(tenant, `SELECT count(*) FROM entity_contexts`); n != 1 {
		t.Fatalf("%d networks, want the one that was made first", n)
	}
	if n := auditCount(t, db, tenant, "test.tags.updated"); n != 3 {
		t.Fatalf("%d audit records, want one for each change", n)
	}

	// Another tenant cannot reach the test, and sees none of it.
	set(other, page, map[string]any{"tags": map[string]string{"service": "mine"}}, http.StatusNotFound)
	if got := read(other, page, checkout, theirs); len(got) != 0 || count(other, `SELECT count(*) FROM tenant_tag_definitions`) != 0 {
		t.Fatalf("the other tenant reads %v", got)
	}

	// A key that is refused leaves everything as it was.
	set(tenant, page, map[string]any{"tags": map[string]string{"fresh": "x", "Not A Key": "y"}}, http.StatusBadRequest)
	if got := read(tenant, page, checkout); !maps.Equal(got, want) || count(tenant, `SELECT count(*) FROM tenant_tag_definitions WHERE key='fresh'`) != 0 {
		t.Fatalf("a refused change left %v", got)
	}
	set(tenant, page, map[string]any{}, http.StatusUnprocessableEntity)

	// With several networks somebody has to say which, for a test that is in none.
	made := apiReq(t, h, http.MethodPost, "/v1/entity-contexts", tenant, map[string]any{"site_label": "Branch", "vrf_label": "default"})
	var branch struct {
		ContextID string `json:"context_id"`
	}
	if mustJSON(t, made, &branch); branch.ContextID == "" {
		t.Fatalf("a second network = %d: %s", made.Code, made.Body)
	}
	late := newTest(tenant, "late", "https://late.example/")
	set(tenant, late, map[string]any{"tags": map[string]string{"service": "late"}}, http.StatusUnprocessableEntity)
	if got := set(tenant, late, map[string]any{"tags": map[string]string{"service": "late"}, "context_id": branch.ContextID}, http.StatusOK); got.ContextID != branch.ContextID {
		t.Fatalf("the test went into %q, want %q", got.ContextID, branch.ContextID)
	}
	set(tenant, late, map[string]any{"tags": map[string]string{"service": "late"}, "context_id": first.ContextID}, http.StatusConflict)

	set(tenant, page, map[string]any{"tags": map[string]string{}}, http.StatusOK)
	if got := read(tenant, page); len(got) != 0 {
		t.Fatalf("after taking all off: %v", got)
	}
	if strings.Contains(fmt.Sprint(read(tenant, checkout)), "store") {
		t.Fatal("taking the tags off one test changed another")
	}
}

// The right to tag is enough for a test that is in a network. Putting one into it, or making the
// first, takes the right to change tests as well, and none over agents: a pipeline has a token for
// what it does and no more (DPR-1434).
func TestSetTestTagsNeedsTheRightsOfEachStep(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant := freshTenant(t, db, "test-tags-rights")
	may := map[string]string{}
	for name, perms := range map[string][]string{
		"admin": {permTagsWrite, permAgentWrite, permTestWrite, permTestRead}, "reader": {permTagsRead, permTestRead}, "tagger": {permTagsWrite}, "pipeline": {permTagsWrite, permTestWrite, permTestRead}} {
		_, may[name] = directoryPrincipal(t, db, tenant, name+"@example.com", perms...)
	}
	newTest := func(name string) string {
		t.Helper()
		rec := bearerReq(t, h, http.MethodPost, "/v1/tests", tenant, may["admin"], map[string]any{
			"name": name, "type": "http", "target": "https://" + name + ".example/", "interval_seconds": 60, "timeout_seconds": 5, "enabled": true})
		var made store.Test
		if mustJSON(t, rec, &made); rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d: %s", name, rec.Code, rec.Body)
		}
		return made.ID
	}
	first, second := newTest("first"), newTest("second")
	for _, c := range []struct {
		who, id, why string
		want         int
	}{
		{"reader", first, "may only look", http.StatusForbidden},
		{"tagger", first, "may not make the tenant's first network", http.StatusForbidden},
		{"pipeline", first, "may change tests and tags, and so make the first network", http.StatusOK},
		{"admin", first, "may do both", http.StatusOK},
		{"tagger", first, "may tag what is in a network", http.StatusOK},
		{"reader", first, "may still only look", http.StatusForbidden},
		{"tagger", second, "may not put a test into a network", http.StatusForbidden},
		{"pipeline", second, "may change tests, and so put one into a network", http.StatusOK},
	} {
		rec := bearerReq(t, h, http.MethodPut, "/v1/tests/"+c.id+"/tags", tenant, may[c.who], map[string]any{"tags": map[string]string{"service": c.who}})
		if rec.Code != c.want {
			t.Errorf("the %s, who %s = %d, want %d: %s", c.who, c.why, rec.Code, c.want, rec.Body)
		}
	}
}

// Terraform tagged twenty shops at once. The first tags of a tenant make its first network, so nineteen of them were
// refused: "entity context already exists". And a script had to ask for the tags of every test to find those of a region.
func TestTwentyTestsAreTaggedAtOnceAndFoundByTheirTags(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant, other := freshTenant(t, db, "tag-many"), freshTenant(t, db, "tag-many-b")
	_, pipeline := directoryPrincipal(t, db, tenant, "pipeline@example.com", permTagsWrite, permTagsRead, permTestWrite, permTestRead)
	_, reader := directoryPrincipal(t, db, tenant, "reader@example.com", permTestRead)
	_, theirs := directoryPrincipal(t, db, other, "theirs@example.com", permTagsWrite, permTagsRead, permTestWrite, permTestRead)
	newTest := func(tenant, token, name string) string {
		t.Helper()
		rec := bearerReq(t, h, http.MethodPost, "/v1/tests", tenant, token, map[string]any{"name": name, "type": "http", "target": "https://shop.example/", "interval_seconds": 60, "timeout_seconds": 5, "enabled": true})
		var made store.Test
		if mustJSON(t, rec, &made); rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d: %s", name, rec.Code, rec.Body)
		}
		return made.ID
	}
	regions, ids := []string{"north", "south", "east", "west"}, make([]string, 20)
	for i := range ids {
		ids[i] = newTest(tenant, pipeline, fmt.Sprintf("shop-%02d", i+1))
	}
	answers := make([]string, len(ids))
	var all sync.WaitGroup
	for i, id := range ids {
		all.Go(func() {
			rec := bearerReq(t, h, http.MethodPut, "/v1/tests/"+id+"/tags", tenant, pipeline, map[string]any{"tags": map[string]string{"region": regions[i%4], "kind": "shop"}})
			if rec.Code != http.StatusOK {
				answers[i] = fmt.Sprintf("%d %s", rec.Code, rec.Body)
			}
		})
	}
	all.Wait()
	if wrong := slices.DeleteFunc(answers, func(a string) bool { return a == "" }); len(wrong) > 0 {
		t.Fatalf("%d of 20 were refused, the first with %s", len(wrong), wrong[0])
	}
	foreign := newTest(other, theirs, "their shop")
	if rec := bearerReq(t, h, http.MethodPut, "/v1/tests/"+foreign+"/tags", other, theirs, map[string]any{"tags": map[string]string{"region": "north"}}); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	list := func(token, query string, want int) (names []string, tags []string, next string) {
		t.Helper()
		rec := bearerReq(t, h, http.MethodGet, "/v1/tests"+query, tenant, token, nil)
		if rec.Code != want {
			t.Fatalf("list %s = %d, want %d: %s", query, rec.Code, want, rec.Body)
		}
		var page struct {
			Items []struct {
				Name string            `json:"name"`
				Tags map[string]string `json:"tags"`
			} `json:"items"`
			Next string `json:"next_cursor"`
		}
		mustJSON(t, rec, &page)
		for _, item := range page.Items {
			names, tags = append(names, item.Name), append(tags, item.Tags["region"])
		}
		slices.Sort(names)
		return names, tags, page.Next
	}
	north := []string{"shop-01", "shop-05", "shop-09", "shop-13", "shop-17"}
	if names, tags, next := list(pipeline, "?tag=region:north&tag=kind:shop", http.StatusOK); !slices.Equal(names, north) || next != "" || slices.ContainsFunc(tags, func(r string) bool { return r != "north" }) {
		t.Errorf("region north: %q with %q, next %q, want %q", names, tags, next, north)
	}
	var paged []string
	for next, pages := "", 0; pages < 4; pages++ {
		names, _, after := list(pipeline, "?limit=2&tag=region:north&after="+next, http.StatusOK)
		if paged = append(paged, names...); after == "" {
			break
		}
		next = after
	}
	if slices.Sort(paged); !slices.Equal(paged, north) {
		t.Errorf("two at a time: %q, want %q", paged, north)
	}
	// Another target used to take a test out of its network, and out of everything that finds it by its tags.
	for _, edit := range []map[string]any{{"target": "https://elsewhere.example/"}, {"interval_seconds": 30}} {
		if rec := bearerReq(t, h, http.MethodPut, "/v1/tests/"+ids[0], tenant, pipeline, edit); rec.Code != http.StatusOK {
			t.Fatalf("%v = %d: %s", edit, rec.Code, rec.Body)
		}
		if names, _, _ := list(pipeline, "?tag=region:north&tag=kind:shop", http.StatusOK); !slices.Equal(names, north) {
			t.Errorf("after %v the region is %q, want %q", edit, names, north)
		}
	}
	if names, _, _ := list(pipeline, "?tag=region:nowhere", http.StatusOK); len(names) != 0 {
		t.Errorf("no region: %q", names)
	}
	if names, tags, _ := list(reader, "", http.StatusOK); len(names) != 20 || slices.ContainsFunc(tags, func(r string) bool { return r != "" }) {
		t.Errorf("somebody without the right to read tags sees %d tests with %q", len(names), tags)
	}
	list(reader, "?tag=region:north", http.StatusForbidden)
	list(pipeline, "?tag=north", http.StatusUnprocessableEntity)
	if _, _, next := list(pipeline, "?limit=5000", http.StatusOK); next != "" {
		t.Errorf("20 tests are one page of at most 1,000, next is %q", next)
	}
	// To look for a tag means to read the tags of up to 20,000 tests, so it counts as a query of the tenant. The list does not.
	gate := fairness.NewGate(fairness.Policy{QueryConcurrency: 1}, nil)
	srv.WithFairness(gate)
	release, err := gate.BeginQuery(t.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	list(pipeline, "?tag=region:north", http.StatusTooManyRequests)
	if names, tags, _ := list(pipeline, "", http.StatusOK); len(names) != 20 || slices.Contains(tags, "") {
		t.Errorf("the list has %d tests with %q", len(names), tags)
	}
	release()
	for range 2 { // and it gives its place back
		list(pipeline, "?tag=region:north", http.StatusOK)
	}
}
