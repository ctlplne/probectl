// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package threat_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai/author"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// repeat returns name n times.
func repeat(name string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = name
	}
	return out
}

type discovered struct {
	Proposals []author.DiscoveryProposal `json:"proposals"`
}

// dnsProposals keeps the resolver-name proposals, by target.
func (d discovered) dnsProposals() map[string]author.DiscoveryProposal {
	out := map[string]author.DiscoveryProposal{}
	for _, p := range d.Proposals {
		if p.Source == "dns" {
			out[p.Spec.Target] = p
		}
	}
	return out
}

func (l *resolverLane) discover(t *testing.T, stack *shipped.Stack) map[string]author.DiscoveryProposal {
	t.Helper()
	var got discovered
	l.do(t, stack, http.MethodPost, "/v1/ai/discover", nil, &got, http.StatusOK)
	return got.dnsProposals()
}

// TestShippedResolverNamesSuggestDNSTestsInTheirTenant (FX-48, F45): two
// tenants each run the shipped `probectl dnstap listen --lookups` beside their
// resolver. Each listener reduces every lookup to its registered domain on the
// resolver host and sends its minute over the shipped mTLS evidence path; the
// control plane counts the names per tenant. Discovery then proposes a DNS
// test for each busy name a tenant's own resolver answered and no test covers
// (never a reverse lookup, a .local name or a placeholder), through the API,
// the CLI (only with threat.read) and the Targets page in both themes. Adding
// one creates exactly that DNS test, the names survive a control-plane
// restart, and neither tenant sees the other's names.
func TestShippedResolverNamesSuggestDNSTestsInTheirTenant(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "resolver-names", TenantBand: 4})
	operator := stack.OnboardOperator(t, "root@msp-resolver-names.example")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := []*resolverLane{{name: "red"}, {name: "blue"}}
	for i, lane := range lanes {
		lane.slug = "names-" + lane.name + "-" + run
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, lane.slug, "Names "+lane.name))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, []string{"ada@acme.example", "bob@globex.example"}[i], "Names "+lane.name)
		lane.enrollResolver(t, stack)
	}
	// The red tenant already watches its CDN's status page.
	lanes[0].do(t, stack, http.MethodPost, "/v1/tests", map[string]any{"name": "CDN status", "type": "http",
		"target": "https://status.red-cdn.example"}, nil, http.StatusCreated)
	const suggestions = `[aria-label="Suggested targets"]`
	page := testsupport.RenderSpec{
		URL: stack.BaseURL + "/ui/targets", Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lanes[0].cookie}},
		TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
		Absent: []string{"bluefreight", "in-addr.arpa", "printer.local", "{id}"},
	}
	// Before its resolver sends a lookup, nothing is suggested.
	before := page
	before.Theme, before.Expect = "light", []string{"Suggested to monitor", "No suggestions yet"}
	before.ScreenshotName, before.ScreenshotAt = "FX-48-F45-dns-discovery-before-light", "[data-targets-authoring]"
	testsupport.RenderUI(t, before)

	// A minute counts only once its resolver's identity and assignment held
	// for all of it: begin in the next minute.
	time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + time.Second)))
	at := time.Now().UTC()
	office, lobby, depot := netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("10.2.0.2"), netip.MustParseAddr("10.3.0.1")
	special := []string{"4.3.2.1.in-addr.arpa", "48213.com", "printer.local"}
	officeNames := append(append(append(append(repeat("portal.redbank.example", 12), repeat("login.redbank.example", 8)...),
		repeat("api.payments-red.example", 10)...), repeat("status.red-cdn.example", 6)...), special...)
	lanes[0].stream(t, at, map[netip.Addr][]string{office: officeNames, lobby: repeat("www.redbank.example", 10)})
	lanes[1].stream(t, at, map[netip.Addr][]string{depot: append(repeat("erp.bluefreight.example", 15), repeat("mail.bluefreight.example", 5)...)})
	red, blue := lanes[0].awaitLookupReceipt(t), lanes[1].awaitLookupReceipt(t)
	if red.Lookups < 46 || *red.DNSSignals != 0 || blue.Lookups != 20 || *blue.DNSSignals != 0 {
		t.Fatalf("lookup receipts: red %+v (signals %d), blue %+v (signals %d)", red, *red.DNSSignals, blue, *blue.DNSSignals)
	}

	// The busy names each tenant's resolver answered, minus the covered CDN.
	redGot := lanes[0].discover(t, stack)
	want := map[string]string{
		"redbank.example":      "Looked up 30× through your resolvers with no test covering it; suggest dns.",
		"payments-red.example": "Looked up 10× through your resolvers with no test covering it; suggest dns.",
	}
	if len(redGot) != len(want) {
		t.Fatalf("red DNS proposals = %+v, want %v", redGot, want)
	}
	for target, rationale := range want {
		p := redGot[target]
		if p.Spec.Type != "dns" || p.Spec.Target != target || p.Rationale != rationale || !p.Spec.Enabled {
			t.Fatalf("red proposal for %s = %+v", target, p)
		}
	}
	blueGot := lanes[1].discover(t, stack)
	if len(blueGot) != 1 || blueGot["bluefreight.example"].Spec.Type != "dns" ||
		blueGot["bluefreight.example"].Rationale != "Looked up 20× through your resolvers with no test covering it; suggest dns." {
		t.Fatalf("blue DNS proposals = %+v", blueGot)
	}

	// The CLI shows the names only to a token that may read the security plane.
	var cli discovered
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": stack.APIToken(t, lanes[0].cookie, "test.write", "threat.read")}, &cli, "ai", "discover")
	if got := cli.dnsProposals(); len(got) != 2 || got["redbank.example"].Spec.Type != "dns" {
		t.Fatalf("CLI DNS proposals = %+v", got)
	}
	var withoutThreat discovered
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": stack.APIToken(t, lanes[0].cookie, "test.write")}, &withoutThreat, "ai", "discover")
	if got := withoutThreat.dnsProposals(); len(got) != 0 {
		t.Fatalf("a token without threat.read learned looked-up names: %+v", got)
	}

	for _, theme := range []string{"light", "dark"} {
		view := page
		view.Theme, view.Accessibility = theme, true
		view.Expect = []string{"Suggested to monitor", "redbank.example", want["redbank.example"], "payments-red.example", want["payments-red.example"]}
		view.ScreenshotName, view.ScreenshotAt = "FX-48-F45-dns-discovery-"+theme, "[data-targets-authoring]"
		testsupport.RenderUI(t, view)
	}
	// Adding one suggestion creates exactly that DNS test and leaves the other.
	add := page
	add.Theme = "light"
	add.Expect = []string{"Suggested to monitor", "redbank.example"}
	add.Steps = []testsupport.RenderStep{{Click: "Add redbank.example", Within: suggestions, Gone: true,
		ExpectWithin: "[data-targets-inventory]", Expect: []string{"redbank.example (DNS)"}}}
	add.ScreenshotName, add.ScreenshotAt = "FX-48-F45-dns-discovery-added-light", "[data-targets-inventory]"
	testsupport.RenderUI(t, add)
	var listed struct {
		Items []store.Test `json:"items"`
	}
	lanes[0].do(t, stack, http.MethodGet, "/v1/tests", nil, &listed, http.StatusOK)
	var added *store.Test
	for i, row := range listed.Items {
		if row.Target == "redbank.example" {
			added = &listed.Items[i]
		}
	}
	if added == nil || added.Type != "dns" || added.Name != "redbank.example (DNS)" || added.TenantID != lanes[0].id || !added.Enabled {
		t.Fatalf("the added suggestion is not the reviewed DNS test: %+v", listed.Items)
	}
	lanes[1].do(t, stack, http.MethodGet, "/v1/tests/"+added.ID, nil, nil, http.StatusNotFound)

	// The counts are stored, not held in memory: after a restart the covered
	// name stays covered and the other is still proposed.
	stack.RestartControl(t, "resolver-names-restart", nil)
	after := lanes[0].discover(t, stack)
	if len(after) != 1 || after["payments-red.example"].Rationale != want["payments-red.example"] {
		t.Fatalf("after the restart red DNS proposals = %+v", after)
	}
	_, body := stack.Do(t, lanes[1].cookie, http.MethodPost, "/v1/ai/discover", nil)
	for _, name := range []string{"redbank", "payments-red", "red-cdn"} {
		if bytes.Contains(body, []byte(name)) {
			t.Fatalf("blue's discovery holds red's name %q", name)
		}
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || !strings.Contains(string(raw["proposals"]), "bluefreight.example") {
		t.Fatalf("blue's discovery after the restart: %s", body)
	}
}
