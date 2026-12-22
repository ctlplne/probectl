// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package nmsimport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// A PRTG source asks only for one bounded page of a documented
// list, with the query it builds itself and the resolved key released after
// each request.
func TestPRTGSourceAsksForOneBoundedPageWithTheResolvedKey(t *testing.T) {
	resolver := &fixtureTokenResolver{}
	var requests []string
	source := &PagedHTTPSource{
		kind: PRTG, origin: "https://prtg.example:1616", credentialRef: "env:PRTG_KEY", resolver: resolver,
		client: &http.Client{Transport: fixtureSourceTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "prtg.example:1616" ||
				r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("Accept") != "application/json" {
				t.Fatalf("PRTG request escaped its origin or lost its key: %s", r.URL.Redacted())
			}
			requests = append(requests, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
			status, body := http.StatusOK, `[]`
			if strings.HasSuffix(r.URL.Path, "/groups") {
				status, body = http.StatusUnauthorized, `{"message":"key prtg-secret-1 rejected"}`
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})},
	}
	for _, page := range []struct {
		resource string
		offset   int64
	}{{"devices", 0}, {"devices", 3000}, {"probes", 0}} {
		body, err := source.OpenPage(context.Background(), page.resource, page.offset)
		if err != nil {
			t.Fatal(err)
		}
		body.Close()
	}
	if _, err := source.OpenPage(context.Background(), "groups", 0); !errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("a refused PRTG answer was not hidden: %v", err)
	}
	want := []string{
		"/api/v2/experimental/devices?limit=3000&offset=0",
		"/api/v2/experimental/devices?limit=3000&offset=3000",
		"/api/v2/experimental/probes?limit=3000&offset=0",
		"/api/v2/experimental/groups?limit=3000&offset=0",
	}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Fatalf("PRTG requests = %v, want %v", requests, want)
	}
	if resolver.resolves != len(want) || resolver.releases != len(want) {
		t.Fatalf("key lease not released per request: %+v", resolver)
	}
	for _, refused := range []struct {
		resource string
		offset   int64
	}{{"sensors", 0}, {"../devices", 0}, {"devices", -1}} {
		if _, err := source.OpenPage(context.Background(), refused.resource, refused.offset); !errors.Is(err, ErrSourceUnavailable) {
			t.Fatalf("unlisted PRTG page %+v accepted: %v", refused, err)
		}
	}
	if resolver.resolves != len(want) {
		t.Fatal("a refused page resolved a key")
	}
}

// A full page continues its list at the next offset; a shorter one moves to
// the next list, and the last list hands over to verification.
func TestPRTGCaptureFollowsOffsetsListByList(t *testing.T) {
	for _, tc := range []struct {
		resource          string
		offset            int64
		rows              int
		stage, wantCursor string
	}{
		{"devices", 0, PRTGPageLimit, "devices", "3000"},
		{"devices", 3000, PRTGPageLimit, "devices", "6000"},
		{"devices", 6000, 1, "groups", ""},
		{"groups", 0, 0, "probes", ""},
		{"probes", 0, 7, "verify_devices", ""},
	} {
		stage, cursor, err := nextPagedCaptureStage(PRTG, tc.resource, tc.offset, tc.rows)
		if err != nil || stage != tc.stage || cursor != tc.wantCursor {
			t.Fatalf("after %d rows of %s at %d: %q %q %v, want %q %q", tc.rows, tc.resource, tc.offset,
				stage, cursor, err, tc.stage, tc.wantCursor)
		}
	}
	if _, _, err := nextPagedCaptureStage(PRTG, "rules", 0, 1); !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("a LibreNMS list advanced a PRTG plan: %v", err)
	}
	for cursor, want := range map[string]int64{"": 0, "3000": 3000} {
		if got, err := pageCursorOffset(cursor); err != nil || got != want {
			t.Fatalf("cursor %q = %d %v", cursor, got, err)
		}
	}
	for _, bad := range []string{"0", "-3000", "03000", "3e3"} {
		if _, err := pageCursorOffset(bad); !errors.Is(err, ErrPlanUnavailable) {
			t.Fatalf("cursor %q accepted", bad)
		}
	}
}

// An Orion source sends one of three fixed statements for a range of rows, under
// HTTP Basic, and only for a credential that has a user and a password.
func TestOrionSourceAsksForOneRangeOfRows(t *testing.T) {
	resolver := &fixtureTokenResolver{token: "reader:pass word:1"}
	var asked []string
	source := &PagedHTTPSource{
		kind: Orion, origin: "https://orion.example:17774", credentialRef: "env:ORION", resolver: resolver,
		client: &http.Client{Transport: fixtureSourceTransport(func(r *http.Request) (*http.Response, error) {
			user, password, basic := r.BasicAuth()
			if r.Method != http.MethodGet || r.URL.Host != "orion.example:17774" || r.URL.Path != "/SolarWinds/InformationService/v3/Json/Query" ||
				!basic || user != "reader" || password != "pass word:1" {
				t.Fatalf("Orion request: %s %s as %q", r.Method, r.URL.Redacted(), user)
			}
			asked = append(asked, r.URL.Query().Get("query"))
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"results":[]}`)), Header: make(http.Header)}, nil
		})},
	}
	for _, page := range []struct {
		resource string
		offset   int64
		want     string
	}{
		{"devices", 1000, "SELECT NodeID, Caption, IPAddress, Location, PollInterval FROM Orion.Nodes ORDER BY NodeID WITH ROWS 1001 TO 2000"},
		{"rules", 0, "SELECT AlertID, Name, NotifyEnabled FROM Orion.AlertConfigurations ORDER BY AlertID WITH ROWS 1 TO 1000"},
	} {
		body, err := source.OpenPage(context.Background(), page.resource, page.offset)
		if err != nil {
			t.Fatal(err)
		}
		body.Close()
		if got := asked[len(asked)-1]; got != page.want {
			t.Errorf("%s from %d asked %q", page.resource, page.offset, got)
		}
	}
	for _, credential := range []string{"no-password", ":nobody", "reader:line\nbreak"} {
		resolver.token = credential
		if _, err := source.OpenPage(context.Background(), "groups", 0); !errors.Is(err, ErrSourceUnavailable) {
			t.Errorf("the credential %q was sent: %v", credential, err)
		}
	}
	if _, err := source.OpenPage(context.Background(), "probes", 0); !errors.Is(err, ErrSourceUnavailable) || len(asked) != 2 {
		t.Errorf("a PRTG list was asked of Orion: %v after %v", err, asked)
	}
	if stage, cursor, err := nextPagedCaptureStage(Orion, "devices", 0, OrionPageLimit); err != nil || stage != "devices" || cursor != "1000" {
		t.Errorf("after a full range: %q %q %v", stage, cursor, err)
	}
	if stage, _, err := nextPagedCaptureStage(Orion, "rules", 0, 3); err != nil || stage != "verify_devices" {
		t.Errorf("after the last list: %q %v", stage, err)
	}
	if _, err := parseLivePage(strings.NewReader(orionRows(OrionPageLimit+1)), Orion, "devices"); !errors.Is(err, ErrInvalidPage) {
		t.Errorf("a page with more rows than were asked for was accepted: %v", err)
	}
}

func orionRows(n int) string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = `{"NodeID":` + strconv.Itoa(i+1) + `}`
	}
	return `{"results":[` + strings.Join(rows, ",") + `]}`
}
