// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package notify_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// deliveryLane is one tenant with its own pager and ticket system.
type deliveryLane struct {
	id, cookie, token string
	pager, ticket     string // provider names
	desk              *providerDesk
	incident          observedIncident
	testAudits        int // operator test deliveries the tenant's stream must hold
}

type observedIncident struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	StartedAt time.Time `json:"started_at"`
}

type observedRouting struct {
	Configured        bool `json:"configured"`
	DispatcherRunning bool `json:"dispatcher_running"`
	OutboundCount     int  `json:"outbound_connector_count"`
	SecretsRedacted   bool `json:"secrets_redacted"`
	Outbound          []struct {
		ID         string `json:"id"`
		Provider   string `json:"provider"`
		Host       string `json:"endpoint_host"`
		TLS        bool   `json:"endpoint_tls_configured"`
		Credential bool   `json:"credential_configured"`
		Routed     bool   `json:"tenant_routed"`
	} `json:"outbound"`
}

type observedTestDelivery struct {
	Accepted    bool   `json:"accepted"`
	ConnectorID string `json:"connector_id"`
	Provider    string `json:"provider"`
	ExternalRef string `json:"external_ref"`
}

// TestShippedIncidentsPageAndTicketOnlyTheirTenantsProviders drives the shipped
// control plane's dispatcher and connectors against provider desks that are
// not probectl code: HTTPS servers on a non-loopback interface whose
// certificate chains to a private CA trusted only through
// PROBECTL_NOTIFY_CA_FILE. Each desk enforces its provider's public request
// contract and holds the page or ticket state a real provider would.
func TestShippedIncidentsPageAndTicketOnlyTheirTenantsProviders(t *testing.T) {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	dir := t.TempDir()
	t.Setenv("PROBECTL_AGENT_CANARY_CA_DIR", dir)
	host := routableHostAddress(t)
	bundle := startProviderDesks(t, dir, host, stamp)
	lanes := [2]*deliveryLane{
		{pager: "pagerduty", ticket: "servicenow", desk: bundle.desks[0]},
		{pager: "opsgenie", ticket: "jira", desk: bundle.desks[1]},
	}
	stack := shipped.Start(t, shipped.Options{Name: "oncall", TenantBand: 3, Env: map[string]string{
		"PROBECTL_TLS_EXPIRY_WARNING": "24h",
	}})
	operator := stack.OnboardOperator(t, "root@msp-oncall-wire.example")
	var routes []string
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		lane := lanes[i]
		slug := fmt.Sprintf("oncall-%s-%d", stamp, i)
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, slug, slug))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, email, slug)
		lane.token = stack.APIToken(t, lane.cookie, "incident.read", "incident.write")
		routes = append(routes, lane.desk.routes(lane.id, lane.pager, lane.ticket)...)
	}

	// The operator configures the connectors but not the private CA: delivery
	// must fail closed on the untrusted certificate, before any request.
	stack.RestartControl(t, "control-untrusted", map[string]string{"PROBECTL_NOTIFY_CONNECTORS": strings.Join(routes, ",")})
	code, _ := stack.Do(t, lanes[0].cookie, http.MethodPost, "/v1/oncall/test", map[string]string{"connector_id": lanes[0].pager + "-1"})
	lanes[0].testAudits++
	if code != http.StatusServiceUnavailable || lanes[0].desk.requestCount() != 0 {
		t.Fatalf("a connector delivered to an untrusted certificate: HTTP %d, %d request(s) arrived", code, lanes[0].desk.requestCount())
	}
	stack.RestartControl(t, "control-trusted", map[string]string{
		"PROBECTL_NOTIFY_CONNECTORS": strings.Join(routes, ","),
		"PROBECTL_NOTIFY_CA_FILE":    bundle.caFile,
	})

	for i, lane := range lanes {
		startExpiringTarget(t, stack, lane, dir, fmt.Sprintf("oncall-%s-%d", stamp, i))
	}
	for _, lane := range lanes {
		shipped.Await(t, "tenant "+lane.id+" opened its certificate incident", 80*time.Second, func() bool {
			open := readIncidents(t, stack, lane.cookie)
			if len(open) == 0 {
				return false
			}
			// The first incident a tenant opens is the one its providers answer
			// with a failure before accepting.
			lane.incident = slices.MinFunc(open, func(a, b observedIncident) int { return a.StartedAt.Compare(b.StartedAt) })
			return true
		})
		shipped.Await(t, lane.pager+" and "+lane.ticket+" hold the incident", 30*time.Second, func() bool {
			page, paged := lane.desk.page(lane.incident.ID)
			tickets := lane.desk.ticketsFor(lane.incident.ID)
			return paged && page.Accepted >= 1 && len(tickets) >= 1
		})
	}
	for i, lane := range lanes {
		proveProviderIsolation(t, stack, lane, lanes[1-i])
	}
	for i, lane := range lanes {
		proveOpenDelivery(t, lane)
		proveRoutingReadback(t, stack, lane, lanes[1-i])
		proveResolveDelivery(t, stack, lane)
		proveDeliveryAudit(t, stack, lane, lanes[1-i])
	}
	for i, lane := range lanes {
		sibling := lanes[1-i]
		if violations := lane.desk.contractViolations(); len(violations) != 0 {
			t.Fatalf("%s/%s rejected probectl requests: %v", lane.pager, lane.ticket, violations)
		}
		proveProviderIsolation(t, stack, lane, sibling)
		t.Logf("tenant %s: %s", lane.id, lane.desk.receipt())
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/alerts", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(),
			Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			Expect:  []string{"Notification routing", lane.desk.host},
			Absent:  append([]string{sibling.desk.host}, append(lane.desk.secrets(), sibling.desk.secrets()...)...),
			Theme:   []string{"light", "dark"}[i],
		})
	}
}

// proveProviderIsolation shows that nothing the sibling tenant owns reached
// the lane's providers: none of the sibling's incidents, and no tenant id.
func proveProviderIsolation(t *testing.T, stack *shipped.Stack, lane, sibling *deliveryLane) {
	t.Helper()
	for _, foreign := range readAllIncidentIDs(t, stack, sibling.cookie) {
		if lane.desk.sawReference(foreign) {
			t.Fatalf("tenant %s's providers received tenant %s's incident %s", lane.id, sibling.id, foreign)
		}
	}
	if lane.desk.sawReference(sibling.id) || lane.desk.sawReference(lane.id) {
		t.Fatal("a provider request carried a raw tenant identifier")
	}
}

// proveOpenDelivery checks what the provider desks hold for the lane's
// incident after a create whose first answer was a server error.
func proveOpenDelivery(t *testing.T, lane *deliveryLane) {
	t.Helper()
	page, _ := lane.desk.page(lane.incident.ID)
	if page.Key != "probectl-"+lane.incident.ID || page.Accepted != 2 || page.Open != 1 || page.Summary != lane.incident.Title ||
		page.Severity != wantPageSeverity(lane.pager, lane.incident.Severity) {
		t.Fatalf("%s holds the wrong page after a lost first answer: %+v", lane.pager, page)
	}
	tickets := lane.desk.ticketsFor(lane.incident.ID)
	if len(tickets) != 1 || tickets[0].Summary != lane.incident.Title || tickets[0].Resolved ||
		!strings.Contains(tickets[0].Description, lane.incident.ID) || lane.desk.refusedCreates(lane.ticket) != 1 {
		t.Fatalf("%s does not hold exactly one ticket after one refused create: %+v (refused %d)",
			lane.ticket, tickets, lane.desk.refusedCreates(lane.ticket))
	}
	if !lane.desk.everyRequestAuthenticated() {
		t.Fatalf("a request reached %s/%s without its provider credential", lane.pager, lane.ticket)
	}
}

// proveRoutingReadback reads the lane's posture and sends a test delivery
// through HTTPS and the CLI, and shows the sibling cannot use the lane's
// connectors.
func proveRoutingReadback(t *testing.T, stack *shipped.Stack, lane, sibling *deliveryLane) {
	t.Helper()
	code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/oncall/status", nil)
	checkRoutingPosture(t, lane, sibling, code, raw)
	var cli json.RawMessage
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &cli, "oncall", "status")
	checkRoutingPosture(t, lane, sibling, http.StatusOK, cli)

	var viaAPI, viaCLI observedTestDelivery
	code, raw = stack.Do(t, lane.cookie, http.MethodPost, "/v1/oncall/test", map[string]string{"connector_id": lane.pager + "-1"})
	if code != http.StatusAccepted || json.Unmarshal(raw, &viaAPI) != nil {
		t.Fatalf("pager test delivery returned HTTP %d", code)
	}
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &viaCLI, "oncall", "test", "--body",
		fmt.Sprintf(`{"connector_id":%q}`, lane.ticket+"-1"))
	if !viaAPI.Accepted || viaAPI.Provider != lane.pager || !strings.HasPrefix(viaAPI.ExternalRef, "probectl-test-") ||
		!viaCLI.Accepted || viaCLI.Provider != lane.ticket || viaCLI.ExternalRef == "" {
		t.Fatalf("test deliveries lost their provider receipt: %+v %+v", viaAPI, viaCLI)
	}
	if page, ok := lane.desk.pageByKey(viaAPI.ExternalRef); !ok || page.Summary != "probectl test delivery" {
		t.Fatalf("%s never received the API test page", lane.pager)
	}
	if ticket, ok := lane.desk.ticket(viaCLI.ExternalRef); !ok || ticket.Summary != "probectl test delivery" {
		t.Fatalf("%s never received the CLI test ticket", lane.ticket)
	}
	lane.testAudits += 2

	// The sibling's own connector ids differ, so the lane's ids must not resolve
	// for it, through either surface, and nothing may reach the lane's desk.
	before := lane.desk.requestCount()
	for _, id := range []string{lane.pager + "-1", lane.ticket + "-1"} {
		if code, _ := stack.Do(t, sibling.cookie, http.MethodPost, "/v1/oncall/test", map[string]string{"connector_id": id}); code != http.StatusNotFound {
			t.Fatalf("a sibling tenant's test of %s returned HTTP %d, want 404", id, code)
		}
		if _, _, exit := stack.CLI(map[string]string{"PROBECTL_API_TOKEN": sibling.token}, "oncall", "test", "--body",
			fmt.Sprintf(`{"connector_id":%q}`, id)); exit == 0 {
			t.Fatalf("a sibling tenant's CLI test of %s succeeded", id)
		}
	}
	if code, _ := stack.Do(t, sibling.cookie, http.MethodGet, "/v1/incidents/"+lane.incident.ID, nil); code != http.StatusNotFound {
		t.Fatalf("a sibling tenant read the lane's incident: HTTP %d", code)
	}
	if lane.desk.requestCount() != before {
		t.Fatal("a sibling tenant's request reached the lane's provider")
	}
}

func checkRoutingPosture(t *testing.T, lane, sibling *deliveryLane, code int, raw []byte) {
	t.Helper()
	var got observedRouting
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || !got.Configured || !got.DispatcherRunning ||
		got.OutboundCount != 2 || len(got.Outbound) != 2 || !got.SecretsRedacted {
		t.Fatalf("tenant %s did not read its two running connectors: HTTP %d %s", lane.id, code, raw)
	}
	providers := []string{got.Outbound[0].Provider, got.Outbound[1].Provider}
	slices.Sort(providers)
	want := []string{lane.pager, lane.ticket}
	slices.Sort(want)
	if !slices.Equal(providers, want) {
		t.Fatalf("tenant %s read connectors %v, want %v", lane.id, providers, want)
	}
	for _, connector := range got.Outbound {
		if connector.Host != lane.desk.host || !connector.TLS || !connector.Credential || !connector.Routed ||
			connector.ID != connector.Provider+"-1" {
			t.Fatalf("connector posture lost its endpoint, TLS or credential state: %+v", connector)
		}
	}
	for _, private := range append([]string{sibling.desk.host, sibling.id}, append(lane.desk.secrets(), sibling.desk.secrets()...)...) {
		if strings.Contains(string(raw), private) {
			t.Fatalf("tenant %s's routing posture exposed a credential or the sibling's routing", lane.id)
		}
	}
}

// proveResolveDelivery resolves the incident through the API and checks the
// page and the ticket close under the same provider keys.
func proveResolveDelivery(t *testing.T, stack *shipped.Stack, lane *deliveryLane) {
	t.Helper()
	code, _ := stack.Do(t, lane.cookie, http.MethodPatch, "/v1/incidents/"+lane.incident.ID, map[string]string{"status": "resolved"})
	if code != http.StatusOK {
		t.Fatalf("resolve the incident returned HTTP %d", code)
	}
	shipped.Await(t, lane.pager+" and "+lane.ticket+" closed the incident", 30*time.Second, func() bool {
		page, _ := lane.desk.page(lane.incident.ID)
		tickets := lane.desk.ticketsFor(lane.incident.ID)
		return page.Open == 0 && page.Closed == 1 && len(tickets) == 1 && tickets[0].Resolved
	})
}

// proveDeliveryAudit reads the lane's tamper-evident stream for the delivery
// records and shows the sibling's stream holds none of them.
func proveDeliveryAudit(t *testing.T, stack *shipped.Stack, lane, sibling *deliveryLane) {
	t.Helper()
	ticket := lane.desk.ticketsFor(lane.incident.ID)[0]
	want := map[string]string{
		lane.pager + "/open":      "probectl-" + lane.incident.ID,
		lane.ticket + "/open":     ticket.Ref,
		lane.pager + "/resolved":  "probectl-" + lane.incident.ID,
		lane.ticket + "/resolved": ticket.Ref,
	}
	shipped.Await(t, "the audit stream records each delivery", 20*time.Second, func() bool {
		got := map[string]string{}
		for _, event := range readAudit(t, stack, lane.cookie, "notify.delivery", lane.incident.ID) {
			phase := "open"
			if event.Data["status"] == "resolved" {
				phase = "resolved"
			}
			if event.Actor != "connector:"+fmt.Sprint(event.Data["connector"]) || event.Hash == "" {
				t.Fatalf("delivery audit record lost its connector actor or chain hash: %+v", event)
			}
			got[fmt.Sprint(event.Data["connector"])+"/"+phase] = fmt.Sprint(event.Data["external_ref"])
		}
		for key, ref := range want {
			if got[key] != ref {
				return false
			}
		}
		return true
	})
	if got := readAudit(t, stack, lane.cookie, "notify.test_delivery", ""); len(got) != lane.testAudits {
		t.Fatalf("tenant %s has %d operator test-delivery audit records, want %d", lane.id, len(got), lane.testAudits)
	}
	if got := readAudit(t, stack, sibling.cookie, "notify.delivery", lane.incident.ID); len(got) != 0 {
		t.Fatal("a sibling tenant's audit stream holds the lane's delivery records")
	}
	for _, secret := range lane.desk.secrets() {
		code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/audit?limit=200", nil)
		if code != http.StatusOK || strings.Contains(string(raw), secret) {
			t.Fatalf("the audit stream is unreadable or holds a provider credential: HTTP %d", code)
		}
	}
}

func readAudit(t *testing.T, stack *shipped.Stack, cookie, action, target string) []audit.Event {
	t.Helper()
	path := "/v1/audit?limit=200&action=" + action
	if target != "" {
		path += "&target=" + target
	}
	code, raw := stack.Do(t, cookie, http.MethodGet, path, nil)
	var got struct{ Items []audit.Event }
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("read the tenant audit stream = HTTP %d", code)
	}
	return got.Items
}

func readIncidents(t *testing.T, stack *shipped.Stack, cookie string) []observedIncident {
	t.Helper()
	code, raw := stack.Do(t, cookie, http.MethodGet, "/v1/incidents", nil)
	var got struct{ Items []observedIncident }
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("read the tenant's incidents = HTTP %d", code)
	}
	return got.Items
}

func readAllIncidentIDs(t *testing.T, stack *shipped.Stack, cookie string) []string {
	t.Helper()
	var ids []string
	for _, item := range readIncidents(t, stack, cookie) {
		ids = append(ids, item.ID)
	}
	if len(ids) == 0 {
		t.Fatal("the tenant has no incident to compare against the sibling's provider")
	}
	return ids
}

// wantPageSeverity restates each pager's published severity vocabulary.
func wantPageSeverity(pager, severity string) string {
	table := map[string][3]string{"pagerduty": {"critical", "warning", "info"}, "opsgenie": {"P1", "P3", "P5"}}[pager]
	switch severity {
	case "critical":
		return table[0]
	case "warning":
		return table[1]
	default:
		return table[2]
	}
}

// startExpiringTarget gives the lane a real fault: its enrolled agent probes
// an HTTPS endpoint whose certificate expires inside the warning window, which
// the shipped TLS posture consumer correlates into the tenant's incident.
func startExpiringTarget(t *testing.T, stack *shipped.Stack, lane *deliveryLane, dir, name string) {
	t.Helper()
	ca, err := crypto.GenerateCA(name+" target CA", 96*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key, err := ca.IssueServerCert(name, []string{"127.0.0.1"}, 8*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caFile, certFile, keyFile := filepath.Join(dir, name+".ca.pem"), filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	for file, data := range map[string][]byte{caFile: ca.CertPEM(), certFile: certificate, keyFile: key} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tlsConfig, err := crypto.ServerTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	target := server.URL + "/health"
	code, raw := stack.Do(t, lane.cookie, http.MethodPost, "/v1/tests", map[string]any{
		"name": name, "type": "http", "target": target, "interval_seconds": 10, "timeout_seconds": 5, "enabled": true,
		"params": map[string]string{"allow_private_targets": "true", "ca_file": caFile},
	})
	var test struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(raw, &test) != nil || test.ID == "" {
		t.Fatalf("tenant %s could not create the HTTPS test (status %d)", lane.id, code)
	}
	agent, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	identity := stack.EnrollAgent(t, lane.id, agent, name)
	stack.StartAgent(t, identity, name, []string{"http"}, fmt.Sprintf(`canaries:
  - test_id: %q
    type: http
    target: %q
    interval: 10s
    timeout: 5s
    params:
      allow_private_targets: "true"
      ca_file: %q
`, test.ID, target, caFile))
}
