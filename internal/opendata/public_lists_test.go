// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type answers func(*http.Request) (int, string)

func (a answers) Do(r *http.Request) (*http.Response, error) {
	code, body := a(r)
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

const listAt = "https://lists.example.test/rpki.json"

func TestAPublicListOfSignedOriginsJudgesRoutes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	built := now.Add(-20 * time.Minute)
	body := func(at time.Time) string { // as rpki-client writes it
		return fmt.Sprintf(`{"metadata":{"buildmachine":"x","buildtime":%q,"vrps":1},"roas":[{"asn":64500,"prefix":"192.0.2.0/24","maxLength":24,"ta":"arin","expires":1}]}`, at.Format(time.RFC3339))
	}
	var asked []string
	serve := func(code int, body string) *RPKIList {
		t.Helper()
		list, err := NewRPKIList(listAt, t.TempDir(), 1<<20, 1<<20, answers(func(r *http.Request) (int, string) {
			asked = append(asked, r.URL.String())
			return code, body
		}))
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	en := NewEnricher(nil)
	fetched := serve(200, body(built))
	fresh, err := fetched.Fetch(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(fetched.directory); len(left) != 0 {
		t.Errorf("the download stayed on disk: %v", left)
	}
	en.UseRPKI(fresh)
	en.UseRPKI(fresh) // the next round replaces it
	snapshot := en.RPKI(now)
	if !snapshot.Current || !snapshot.ObservedAt.Equal(built) || fresh.Records() != 1 {
		t.Fatalf("the list is not current, or lost its build time: %+v", snapshot)
	}
	for asn, want := range map[uint32]string{64500: "valid", 64666: "invalid"} {
		if verdict, _, err := snapshot.Validate(t.Context(), netip.MustParsePrefix("192.0.2.0/24"), &asn, 1<<20, 1<<20); err != nil || verdict != want {
			t.Errorf("AS%d: %q (%v), want %q", asn, verdict, err, want)
		}
	}
	if !slices.Equal(asked, []string{listAt}) {
		t.Errorf("the publisher saw %v, want only the list's own address", asked)
	}
	en.ForgetRPKIList()
	if en.RPKI(now).Enabled || en.Active() {
		t.Error("turning the list off left it in use")
	}

	for name, list := range map[string]*RPKIList{
		"stale":    serve(200, body(now.Add(-24*time.Hour))),
		"undated":  serve(200, `{"metadata":{},"roas":[]}`),
		"refused":  serve(503, ""),
		"cut off":  serve(200, body(built)[:60]),
		"not json": serve(200, "<html>"),
	} {
		if _, err := list.Fetch(t.Context(), now); err == nil {
			t.Errorf("a %s list was accepted", name)
		}
	}
	for _, address := range []string{"http://lists.example.test/rpki.json", "https://user:pw@lists.example.test/", "https://lists.example.test/?who=me", "file:///etc/passwd", ""} {
		if _, err := NewRPKIList(address, t.TempDir(), 1<<20, 1<<20, nil); err == nil {
			t.Errorf("%q was accepted as a list's address", address)
		}
	}
}

// Two lists could contradict each other, so the operator's own file stays the only one.
func TestTheOperatorsOwnListStays(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	own, err := rpkiSourceForTest(t, fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[{"prefix":"192.0.2.0/24","asn":64500,"maxLength":24}]}`, now.Unix()), now)
	if err != nil {
		t.Fatal(err)
	}
	en := NewEnricher(nil)
	en.Register(own)
	other := *own
	other.origin = listAt
	en.UseRPKI(&other)
	en.ForgetRPKIList()
	status := en.Status()
	if len(status) != 1 || status[0].Descriptor.Name != "rpki-vrp-file" || !en.RPKI(now).Current {
		t.Fatalf("the operator's list was replaced: %+v", status)
	}
}

type countedNames struct {
	asked atomic.Int64
	Source
}

func (c *countedNames) LookupTXT(_ context.Context, name string) ([]string, error) {
	c.asked.Add(1)
	switch name {
	case "AS64500.asn.cymru.com":
		return []string{"64500 | US | arin | 2010-07-14 | EXAMPLE-NET, US"}, nil
	case "1.2.0.192.origin.asn.cymru.com":
		return []string{"64500 | 192.0.2.0/24 | US | arin | 2010-07-14"}, nil
	}
	return nil, errors.New("no such name")
}

func TestASourceIsAskedOnlyWhileItIsOn(t *testing.T) {
	dns := &countedNames{}
	en := NewEnricher(nil)
	en.Register(NewCymru(dns))
	en.SetEnabled("team-cymru", false)
	before := en.Generation()
	if got, err := en.Enrich(t.Context(), "192.0.2.1"); err != nil || got.ASN != 0 || en.Active() || en.NamesNetworks() {
		t.Fatalf("a source that is off answered: %+v, %v", got, err)
	}
	if names := en.NetworkNames(t.Context(), []uint32{64500}); len(names) != 0 || dns.asked.Load() != 0 {
		t.Fatalf("a source that is off was asked %d times: %v", dns.asked.Load(), names)
	}
	en.SetEnabled("team-cymru", true)
	if en.Generation() == before || !en.NamesNetworks() {
		t.Fatal("turning the source on went unnoticed")
	}
	if got, err := en.Enrich(t.Context(), "192.0.2.1"); err != nil || got.ASN != 64500 || got.ASName != "EXAMPLE-NET, US" {
		t.Fatalf("the source is on and says %+v, %v", got, err)
	}
	asked := dns.asked.Load()
	for range 3 {
		if names := en.NetworkNames(t.Context(), []uint32{64500, 64501, 0}); len(names) != 1 || names[64500] != "EXAMPLE-NET" {
			t.Fatalf("names = %v", names)
		}
	}
	if more := dns.asked.Load() - asked; more != 2 {
		t.Errorf("three looks at a page asked %d times for two networks, want once each", more)
	}
	en.SetEnabled("team-cymru", false)
	if got, _ := en.Enrich(t.Context(), "192.0.2.1"); got.ASN != 0 {
		t.Errorf("after turning it off, it still answers %+v", got)
	}
}

func TestThePeeringDirectoryAsksOnceAndRests(t *testing.T) {
	var paths []string
	code := 200
	d := NewPeeringDirectory(answers(func(r *http.Request) (int, string) {
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		if strings.HasSuffix(r.URL.Path, "/net") {
			return code, `{"data":[{"asn":64500,"name":"Example Net","policy_general":"Open"}]}`
		}
		return code, `{"data":[{"asn":64500,"ix_id":2,"name":"Beta-IX","operational":true},{"asn":64500,"ix_id":1,"name":"Alpha-IX"},{"asn":64500,"ix_id":1,"name":"Alpha-IX"},{"asn":64500,"ix_id":3,"name":"Closed-IX","operational":false}]}`
	}))
	now := time.Now()
	d.now = func() time.Time { return now }
	for range 2 {
		got, err := d.Profiles(t.Context(), []uint32{64500, 64501, 0})
		if err != nil {
			t.Fatal(err)
		}
		want := []Exchange{{1, "Alpha-IX"}, {2, "Beta-IX"}}
		if got[64500].Name != "Example Net" || got[64500].Policy != "Open" || !slices.Equal(got[64500].Exchanges, want) {
			t.Fatalf("profile = %+v", got[64500])
		}
		if unknown, ok := got[64501]; !ok || unknown.Name != "" || len(unknown.Exchanges) != 0 {
			t.Fatalf("a network that publishes nothing has %+v (%t), want an empty profile", unknown, ok)
		}
	}
	if len(paths) != 2 || !strings.HasSuffix(paths[0], "asn__in=64500,64501") {
		t.Fatalf("two looks asked %v, want one question of each kind that names both networks", paths)
	}
	now = now.Add(25 * time.Hour)
	code = 429
	for range 3 {
		if _, err := d.Profiles(t.Context(), []uint32{64500}); err == nil {
			t.Fatal("a refusal went unnoticed")
		}
	}
	if len(paths) != 3 {
		t.Errorf("after a refusal it asked %d more times, want once", len(paths)-2)
	}
	now, code = now.Add(peeringDirectoryRetry+time.Second), 200
	if got, err := d.Profiles(t.Context(), []uint32{64500}); err != nil || got[64500].Name != "Example Net" {
		t.Errorf("after the rest it does not recover: %+v, %v", got, err)
	}
}

func TestWhatPeopleCallANetwork(t *testing.T) {
	for record, want := range map[string]string{
		"GOOGLE - Google LLC, US":                "Google LLC",
		"AMAZON-02 - Amazon.com, Inc., US":       "Amazon.com, Inc.",
		"RWTS-AS-AP - Real World - The Core, AU": "Real World - The Core",
		"CLOUDFLARENET, US":                      "CLOUDFLARENET",
		"Company, Inc.":                          "Company, Inc.",
		"ACME - ":                                "ACME - ",
		"":                                       "",
	} {
		if got := NetworkTitle(record); got != want {
			t.Errorf("%q is called %q, want %q", record, got, want)
		}
	}
}
