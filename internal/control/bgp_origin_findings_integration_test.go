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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// archivePublisher stands in for archive.routeviews.org and serves the archives that
// testdata/bgp/public_tables.py wrote.
type archivePublisher struct {
	t     *testing.T
	asked []string
}

func (p *archivePublisher) Do(r *http.Request) (*http.Response, error) {
	p.t.Helper()
	p.asked = append(p.asked, r.URL.String())
	file := map[string]string{
		"/bgpdata/2026.12/RIBS/rib.20261201.0000.bz2":        "public-table.bz2",
		"/bgpdata/2026.12/UPDATES/updates.20261201.0000.bz2": "public-updates-1.bz2",
		"/bgpdata/2026.12/UPDATES/updates.20261201.0015.bz2": "public-updates-2.bz2",
	}[r.URL.Path]
	if file == "" {
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	}
	body, err := os.Open(filepath.Join("testdata", "bgp", file))
	if err != nil {
		return nil, err
	}
	info, err := body.Stat()
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: body, ContentLength: info.Size()}, nil
}

// The control plane downloads the public tables itself, sees that someone announces a part of a
// watched prefix, and tells each tenant what that tenant wants to know: once.
func TestSomeoneElsesAnnouncementOfAWatchedPrefixIsReportedOnce(t *testing.T) {
	policy := bgpVisibilityBaselinePolicy
	bgpVisibilityBaselinePolicy.MinimumIPv4Routes, bgpVisibilityBaselinePolicy.MinimumIPv6Routes = 1, 1
	t.Cleanup(func() { bgpVisibilityBaselinePolicy = policy })

	f := newRoleExplanationAPIFixture(t)
	list := filepath.Join(t.TempDir(), "signed-origins.json")
	if err := os.WriteFile(list, fmt.Appendf(nil, `{"metadata":{"buildtime":%q},"roas":[{"asn":64500,"prefix":"203.0.113.0/24","maxLength":24}]}`, time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	signed, err := opendata.LoadRPKIVRPs(t.Context(), list, time.Hour, 1<<20, 1<<20, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enricher := opendata.NewEnricher(nil)
	enricher.UseRPKI(signed)
	f.server.WithOpenDataStatus(enricher, nil, nil)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)

	owner, partner := f.tenants[0], f.tenants[1]
	for _, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{ai.PermEventsRead, permAlertWrite} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			return nil
		})
	}
	watch := func(tenant string, want int, fields map[string]any) {
		t.Helper()
		body := map[string]any{"prefix": "203.0.113.0/24", "minimum_visible_basis_points": 5000}
		for key, value := range fields {
			body[key] = value
		}
		callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodPut, "/v1/bgp/visibility", body, want)
	}
	watch(owner, http.StatusUnprocessableEntity, map[string]any{"alert_on_origin": true}) // compared with what?
	watch(owner, http.StatusUnprocessableEntity, map[string]any{"expected_origins": []int{0}})
	watch(owner, http.StatusOK, map[string]any{"expected_origins": []int{64500}, "alert_on_origin": true})
	const unannounced = "203.0.113.64/26" // no route of its own
	watch(owner, http.StatusOK, map[string]any{"prefix": unannounced})
	// The partner's second network announces the part. That is fine, but the prefix's owner
	// signed no origin for it.
	watch(partner, http.StatusOK, map[string]any{"expected_origins": []int{64500, 64666}, "alert_on_origin": true, "alert_on_rpki_invalid": true})
	if _, err := f.pool.Exec(t.Context(), `UPDATE bgp_visibility_monitors SET created_at='2026-11-30' WHERE tenant_id=ANY($1::uuid[])`, f.tenants); err != nil {
		t.Fatal(err)
	}

	seen := func(tenant, prefix string) watchedPrefix {
		t.Helper()
		var page bgpVisibilityMonitors
		if err := json.Unmarshal(callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodGet, "/v1/bgp/visibility", nil, http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		if want := map[string]int{owner: 2, partner: 1}[tenant]; len(page.Items) != want {
			t.Fatalf("the watch list holds %d prefixes, want the tenant's own %d", len(page.Items), want)
		}
		for _, item := range page.Items {
			if item.Prefix.String() == prefix {
				return item
			}
		}
		t.Fatalf("%s is not on the watch list", prefix)
		return watchedPrefix{}
	}
	findings := func(tenant string) string {
		t.Helper()
		var out []string
		for _, found := range seen(tenant, "203.0.113.0/24").Findings {
			out = append(out, fmt.Sprintf("%s %s AS%d seen by %d told=%t", found.Kind, found.Prefix, found.ASN, found.Peers, found.Told))
		}
		slices.Sort(out)
		return strings.Join(out, "; ")
	}
	reported := func(tenant string) string {
		t.Helper()
		var page struct {
			Items []struct {
				Kind, Severity, Title string
				Attributes            map[string]string
				Lasting               bool
				OverAt                *time.Time `json:"over_at"`
			} `json:"items"`
		}
		if err := json.Unmarshal(callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodGet, "/v1/bgp/events", nil, http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, item := range page.Items {
			if !item.Lasting {
				t.Errorf("nobody will learn when %s is over", item.Title)
			}
			over := ""
			if item.OverAt != nil {
				over = " until " + item.OverAt.UTC().Format("15:04")
			}
			out = append(out, fmt.Sprintf("%s %s: %s [%s]%s", item.Severity, item.Kind, item.Title, item.Attributes["rpki_status"], over))
		}
		slices.Reverse(out) // oldest first
		return strings.Join(out, "; ")
	}

	directory, publisher := t.TempDir(), &archivePublisher{t: t}
	told := map[string]int{}
	supervisor, err := NewBGPVisibilitySupervisor(f.server, directory, []string{"route-views2"}, time.Hour,
		func(_ context.Context, item *incident.Incident, _ bool) { told[item.TenantID]++ })
	if err != nil {
		t.Fatal(err)
	}
	supervisor.Fetching()
	if supervisor.cache, err = opendata.NewPublicMRTCache(directory, 1<<20, publisher); err != nil {
		t.Fatal(err)
	}
	states := map[string]*bgpVisibilityCollectorState{}
	at := func(clock string) {
		t.Helper()
		now, err := time.Parse(time.RFC3339, "2026-12-01T"+clock+":00Z")
		if err != nil {
			t.Fatal(err)
		}
		if err := supervisor.sync(t.Context(), states, now); err != nil {
			t.Fatalf("at %s: %v", clock, err)
		}
	}
	check := func(when, ownerFinds, ownerHears, partnerFinds, partnerHears string) {
		t.Helper()
		for _, c := range []struct{ what, got, want string }{
			{"the owner's findings", findings(owner), ownerFinds}, {"what the owner heard", reported(owner), ownerHears},
			{"the partner's findings", findings(partner), partnerFinds}, {"what the partner heard", reported(partner), partnerHears},
		} {
			if c.got != c.want {
				t.Fatalf("%s, %s:\n got %q\nwant %q", when, c.what, c.got, c.want)
			}
		}
	}

	at("00:10")
	check("before anything happens", "", "", "", "")
	if now := seen(owner, "203.0.113.0/24"); now.Latest == nil || now.Latest.Counts.VisiblePeers != 3 || !slices.Equal(now.Origins, []watchedOrigin{{ASN: 64500, Peers: 3, RPKI: "valid"}}) {
		t.Fatalf("the prefix looks like %+v, want AS64500, seen by all three and valid", now.Origins)
	} else if now.SmallerCount != 0 || now.Larger != nil {
		t.Errorf("routes near it: %+v and %+v, want none", now.Larger, now.Smaller)
	}
	carrier := &watchedRoute{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Origins: []watchedOrigin{{ASN: 64500, Peers: 3, RPKI: "valid"}}}
	if now := seen(owner, unannounced); now.Latest == nil || now.Latest.Counts.VisiblePeers != 0 || !reflect.DeepEqual(now.Larger, carrier) {
		t.Errorf("%s is carried by %+v, want %+v", unannounced, now.Larger, carrier)
	}

	const hijack = "critical bgp.possible_hijack: AS64666 announces 203.0.113.128/25, a part of your 203.0.113.0/24 [RPKI_STATUS_INVALID]"
	const unsigned = "warning bgp.rpki_invalid: AS64666 announces 203.0.113.128/25, a part of your 203.0.113.0/24 against its signed route origins (RPKI invalid) [RPKI_STATUS_INVALID]"
	for _, clock := range []string{"00:21", "00:22"} { // the second look changes nothing
		at(clock)
		check("after AS64666 took half of it", "unexpected_origin 203.0.113.128/25 AS64666 seen by 2 told=true", hijack,
			"rpki_invalid 203.0.113.128/25 AS64666 seen by 2 told=true", unsigned)
	}
	part := []watchedRoute{{Prefix: netip.MustParsePrefix("203.0.113.128/25"), Origins: []watchedOrigin{{ASN: 64666, Peers: 2, RPKI: "invalid"}}}}
	for _, tenant := range f.tenants {
		if now := seen(tenant, "203.0.113.0/24"); now.SmallerCount != 1 || now.SmallerMore || !reflect.DeepEqual(now.Smaller, part) {
			t.Errorf("the routes inside it are %+v (%d), want %+v", now.Smaller, now.SmallerCount, part)
		}
	}

	at("00:36")
	check("after it took all of it", "unexpected_origin 203.0.113.0/24 AS64666 seen by 1 told=true",
		hijack+" until 00:30; critical bgp.possible_hijack: AS64666 announces 203.0.113.0/24 [RPKI_STATUS_INVALID]",
		"rpki_invalid 203.0.113.0/24 AS64666 seen by 1 told=true",
		unsigned+" until 00:30; warning bgp.rpki_invalid: AS64666 announces 203.0.113.0/24 against its signed route origins (RPKI invalid) [RPKI_STATUS_INVALID]")
	if told[owner] != 3 || told[partner] != 3 {
		t.Errorf("the notifiers heard %v, want for each tenant two announcements and the end of the first", told)
	}

	// The publisher learns which hour of which collector someone reads, and nothing else.
	if len(publisher.asked) != 3 {
		t.Errorf("it downloaded %d files, want each of the three once: %v", len(publisher.asked), publisher.asked)
	}
	for _, raw := range publisher.asked {
		if u, err := url.Parse(raw); err != nil || u.Host != "archive.routeviews.org" || u.RawQuery != "" || strings.Contains(raw, "203.0.113") {
			t.Errorf("the publisher was asked for %s", raw)
		}
	}
	if health := supervisor.Health(); health.Items != 2 {
		t.Errorf("it says it follows %d prefixes, want the one that both tenants watch and the owner's other one", health.Items)
	}
	if left, err := os.ReadDir(directory); err != nil || len(left) != 3 {
		t.Errorf("the cache holds %d archives (%v), want the current table and its two updates", len(left), err)
	}
}
