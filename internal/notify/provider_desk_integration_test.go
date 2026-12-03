// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package notify_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// providerDesk is one tenant's on-call and ticket providers. It shares no code
// with the connectors: every rule below restates the provider's public API
// reference, and each handler keeps the page or ticket state the provider
// would, so the receipt is what the provider ends up holding.
//
//   - PagerDuty Events API v2 (POST /v2/enqueue)
//   - Opsgenie Alert API (POST /v2/alerts, POST /v2/alerts/{alias}/close)
//   - ServiceNow Table API (POST and PATCH /api/now/table/incident)
//   - Jira REST v2 (POST and PUT /rest/api/2/issue, POST .../transitions)
type providerDesk struct {
	host string // ip:port on a non-loopback interface

	routingKey, genieKey, snowLogin, jiraLogin string

	mu         sync.Mutex
	requests   []deskRequest
	violations []string
	pages      map[string]*pageState
	tickets    map[string]*ticketState
	refused    map[string]int
	lostAnswer map[string]bool
	sequence   int
}

type deskRequest struct {
	provider, method, target string
	authenticated            bool
	body                     []byte
}

type pageState struct {
	Key, Summary, Severity string
	Accepted, Open, Closed int
}

type ticketState struct {
	Provider, Ref, Correlation, Summary, Description string
	Resolved                                         bool
}

type deskBundle struct {
	desks  [2]*providerDesk
	caFile string
}

// routableHostAddress returns an address of this host that is not loopback, so
// a connector reaches the desk the way it reaches any remote provider.
func routableHostAddress(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip := network.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast() {
			continue
		}
		return ip.String()
	}
	t.Fatal("this host has no non-loopback IPv4 interface for the provider desks")
	return ""
}

// startProviderDesks serves two desks over TLS 1.3 under one private CA.
func startProviderDesks(t *testing.T, dir, host, stamp string) deskBundle {
	t.Helper()
	ca, err := crypto.GenerateCA("provider desk CA "+stamp, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key, err := ca.IssueServerCert("provider-desk", []string{host}, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	out := deskBundle{caFile: filepath.Join(dir, "provider-desk.ca.pem")}
	certFile, keyFile := filepath.Join(dir, "provider-desk.pem"), filepath.Join(dir, "provider-desk.key")
	for file, data := range map[string][]byte{out.caFile: ca.CertPEM(), certFile: certificate, keyFile: key} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tlsConfig, err := crypto.ServerTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	for i := range out.desks {
		listener, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		desk := &providerDesk{
			host:       listener.Addr().String(),
			routingKey: fmt.Sprintf("pd-route-%s-%d", stamp, i),
			genieKey:   fmt.Sprintf("og-team-%s-%d", stamp, i),
			snowLogin:  fmt.Sprintf("svc-probectl:sn-pass-%s-%d", stamp, i),
			jiraLogin:  fmt.Sprintf("probectl@example.test:jira-pass-%s-%d", stamp, i),
			pages:      map[string]*pageState{}, tickets: map[string]*ticketState{},
			refused: map[string]int{}, lostAnswer: map[string]bool{},
		}
		server := &http.Server{
			Handler: desk, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second,
			ErrorLog: log.New(io.Discard, "", 0), // refused handshakes are an expected leg
		}
		go func() { _ = server.ServeTLS(listener, "", "") }()
		t.Cleanup(func() { _ = server.Close() })
		out.desks[i] = desk
	}
	return out
}

// routes renders the tenant's two PROBECTL_NOTIFY_CONNECTORS entries.
func (d *providerDesk) routes(tenant, pager, ticket string) []string {
	endpoints := map[string][2]string{
		"pagerduty":  {"/v2/enqueue", d.routingKey},
		"opsgenie":   {"/v2/alerts", d.genieKey},
		"servicenow": {"/api/now/table/incident", d.snowLogin},
		"jira":       {"/rest/api/2/issue?project=OPS&resolve_transition=31", d.jiraLogin},
	}
	var out []string
	for _, provider := range []string{pager, ticket} {
		out = append(out, strings.Join([]string{tenant, provider, "https://" + d.host + endpoints[provider][0], endpoints[provider][1]}, "|"))
	}
	return out
}

// secrets lists every credential fragment that must never leave the connector.
func (d *providerDesk) secrets() []string {
	out := []string{d.routingKey, d.genieKey}
	for _, login := range []string{d.snowLogin, d.jiraLogin} {
		_, password, _ := strings.Cut(login, ":")
		out = append(out, password, base64.StdEncoding.EncodeToString([]byte(login)))
	}
	return out
}

func (d *providerDesk) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	request := &deskRequest{method: r.Method, target: r.URL.RequestURI(), body: body}
	status, answer := d.dispatch(r, request, body)
	d.requests = append(d.requests, *request)
	if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusNotFound ||
		status == http.StatusMethodNotAllowed || status == http.StatusUnsupportedMediaType || status == http.StatusUnprocessableEntity {
		d.violations = append(d.violations, fmt.Sprintf("%s %s -> %d %v", r.Method, r.URL.Path, status, answer))
	}
	if answer == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(answer)
}

func (d *providerDesk) dispatch(r *http.Request, request *deskRequest, body []byte) (int, any) {
	if media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(media) != "application/json" {
		return http.StatusUnsupportedMediaType, "every provider requires Content-Type: application/json"
	}
	if r.Header.Get("User-Agent") == "" {
		return http.StatusBadRequest, "missing User-Agent"
	}
	path := r.URL.Path
	switch {
	case path == "/v2/enqueue":
		request.provider = "pagerduty"
		return d.pagerDuty(r, request, body)
	case path == "/v2/alerts" || strings.HasPrefix(path, "/v2/alerts/"):
		request.provider = "opsgenie"
		return d.opsgenie(r, request, body)
	case path == "/api/now/table/incident" || strings.HasPrefix(path, "/api/now/table/incident/"):
		request.provider = "servicenow"
		return d.serviceNow(r, request, body)
	case path == "/rest/api/2/issue" || strings.HasPrefix(path, "/rest/api/2/issue/"):
		request.provider = "jira"
		return d.jira(r, request, body)
	}
	return http.StatusNotFound, "no such provider API"
}

func strictJSON(body []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("trailing data after the JSON document")
	}
	return nil
}

// pagerDuty implements "Send an event" of the Events API v2: the routing key
// travels in the body, a trigger needs payload.summary/source/severity, and an
// open alert with the same dedup_key absorbs a repeated trigger.
func (d *providerDesk) pagerDuty(r *http.Request, request *deskRequest, body []byte) (int, any) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		return http.StatusMethodNotAllowed, "POST /v2/enqueue only"
	}
	var event struct {
		RoutingKey  string              `json:"routing_key"`
		EventAction string              `json:"event_action"`
		DedupKey    string              `json:"dedup_key"`
		Client      string              `json:"client"`
		ClientURL   string              `json:"client_url"`
		Links       []map[string]string `json:"links"`
		Images      []map[string]string `json:"images"`
		Payload     *struct {
			Summary       string         `json:"summary"`
			Source        string         `json:"source"`
			Severity      string         `json:"severity"`
			Timestamp     string         `json:"timestamp"`
			Component     string         `json:"component"`
			Group         string         `json:"group"`
			Class         string         `json:"class"`
			CustomDetails map[string]any `json:"custom_details"`
		} `json:"payload"`
	}
	if err := strictJSON(body, &event); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	if event.RoutingKey != d.routingKey {
		return http.StatusBadRequest, "invalid routing key"
	}
	request.authenticated = true
	if event.DedupKey == "" || len(event.DedupKey) > 255 {
		return http.StatusBadRequest, "dedup_key must be 1-255 characters for a stable page"
	}
	accepted := map[string]string{"status": "success", "message": "Event processed", "dedup_key": event.DedupKey}
	page := d.pages[event.DedupKey]
	switch event.EventAction {
	case "trigger":
		payload := event.Payload
		if payload == nil || payload.Summary == "" || len(payload.Summary) > 1024 || payload.Source == "" ||
			!slices.Contains([]string{"critical", "error", "warning", "info"}, payload.Severity) {
			return http.StatusBadRequest, "trigger payload needs summary (max 1024), source and a valid severity"
		}
		if page == nil || page.Open == 0 {
			page = &pageState{Key: event.DedupKey, Summary: payload.Summary, Severity: payload.Severity, Open: 1}
			d.pages[event.DedupKey] = page
		}
		page.Accepted++
		if !d.lostAnswer["pagerduty"] {
			// The event is committed but its answer is lost: the connector must
			// retry, and the dedup_key must keep this one page.
			d.lostAnswer["pagerduty"] = true
			return http.StatusInternalServerError, nil
		}
	case "resolve", "acknowledge":
		if event.Payload != nil && event.Payload.Summary == "" {
			return http.StatusBadRequest, "a payload, when sent, needs a summary"
		}
		if page == nil {
			return http.StatusBadRequest, "no open page has this dedup_key"
		}
		if event.EventAction == "resolve" && page.Open == 1 {
			page.Open, page.Closed = 0, page.Closed+1
		}
	default:
		return http.StatusBadRequest, "event_action must be trigger, acknowledge or resolve"
	}
	return http.StatusAccepted, accepted
}

// opsgenie implements "Create Alert" and "Close Alert": GenieKey auth, a
// message of at most 130 characters, P1-P5 priority, alias deduplication while
// the alert is open, and close addressed by alias with identifierType=alias.
func (d *providerDesk) opsgenie(r *http.Request, request *deskRequest, body []byte) (int, any) {
	if r.Header.Get("Authorization") != "GenieKey "+d.genieKey {
		return http.StatusUnauthorized, "GenieKey authorization required"
	}
	request.authenticated = true
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, "POST only"
	}
	accepted := map[string]any{"result": "Request will be processed", "took": 0.01, "requestId": fmt.Sprintf("desk-%d", len(d.requests))}
	if r.URL.Path == "/v2/alerts" {
		var alert struct {
			Message     string            `json:"message"`
			Alias       string            `json:"alias"`
			Description string            `json:"description"`
			Priority    string            `json:"priority"`
			Source      string            `json:"source"`
			Entity      string            `json:"entity"`
			User        string            `json:"user"`
			Note        string            `json:"note"`
			Tags        []string          `json:"tags"`
			Details     map[string]string `json:"details"`
		}
		if err := strictJSON(body, &alert); err != nil {
			return http.StatusBadRequest, err.Error()
		}
		if alert.Message == "" || len(alert.Message) > 130 || alert.Alias == "" || len(alert.Alias) > 512 ||
			len(alert.Description) > 15000 || !slices.Contains([]string{"P1", "P2", "P3", "P4", "P5"}, alert.Priority) {
			return http.StatusUnprocessableEntity, "message (max 130), alias (max 512) and priority P1-P5 are required"
		}
		page := d.pages[alert.Alias]
		if page == nil || page.Open == 0 {
			page = &pageState{Key: alert.Alias, Summary: alert.Message, Severity: alert.Priority, Open: 1}
			d.pages[alert.Alias] = page
		}
		page.Accepted++
		if !d.lostAnswer["opsgenie"] {
			d.lostAnswer["opsgenie"] = true
			return http.StatusServiceUnavailable, nil
		}
		return http.StatusAccepted, accepted
	}
	alias, isClose := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v2/alerts/"), "/close")
	if !isClose || alias == "" || strings.Contains(alias, "/") || r.URL.Query().Get("identifierType") != "alias" {
		return http.StatusNotFound, "close is POST /v2/alerts/{alias}/close?identifierType=alias"
	}
	var closing struct {
		User   string `json:"user"`
		Source string `json:"source"`
		Note   string `json:"note"`
	}
	if err := strictJSON(body, &closing); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	page := d.pages[alias]
	if page == nil {
		return http.StatusNotFound, "no alert has this alias"
	}
	if page.Open == 1 {
		page.Open, page.Closed = 0, page.Closed+1
	}
	return http.StatusAccepted, accepted
}

var serviceNowIncidentColumns = []string{
	"short_description", "description", "urgency", "impact", "correlation_id", "correlation_display",
	"state", "close_code", "close_notes", "caller_id", "category", "assignment_group", "work_notes", "comments",
}

// serviceNow implements the Table API for the incident table: Basic auth, a
// flat object of known columns, 201 with result.sys_id and result.number on
// create, PATCH by sys_id, and close_code plus close_notes on resolution.
func (d *providerDesk) serviceNow(r *http.Request, request *deskRequest, body []byte) (int, any) {
	if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(d.snowLogin)) {
		return http.StatusUnauthorized, "basic authorization required"
	}
	request.authenticated = true
	var record map[string]string
	if err := strictJSON(body, &record); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	for column := range record {
		if !slices.Contains(serviceNowIncidentColumns, column) {
			return http.StatusBadRequest, "unknown incident column " + column
		}
	}
	if urgency, sent := record["urgency"]; sent && !slices.Contains([]string{"1", "2", "3"}, urgency) {
		return http.StatusBadRequest, "urgency must be 1, 2 or 3"
	}
	result := func(ticket *ticketState) map[string]any {
		return map[string]any{"result": map[string]string{"sys_id": ticket.Ref, "number": snowNumber(ticket.Ref)}}
	}
	if r.URL.Path == "/api/now/table/incident" {
		if r.Method != http.MethodPost || record["short_description"] == "" || record["correlation_id"] == "" {
			return http.StatusBadRequest, "create is POST with short_description and correlation_id"
		}
		if d.refused["servicenow"] == 0 {
			d.refused["servicenow"]++ // unavailable before any record exists
			return http.StatusServiceUnavailable, nil
		}
		d.sequence++
		ticket := &ticketState{
			Provider: "servicenow", Ref: fmt.Sprintf("%032x", d.sequence), Correlation: record["correlation_id"],
			Summary: record["short_description"], Description: record["description"],
		}
		d.tickets[ticket.Ref] = ticket
		return http.StatusCreated, result(ticket)
	}
	ticket := d.tickets[strings.TrimPrefix(r.URL.Path, "/api/now/table/incident/")]
	if ticket == nil || ticket.Provider != "servicenow" {
		return http.StatusNotFound, "no incident has this sys_id"
	}
	if r.Method != http.MethodPatch || len(record) == 0 {
		return http.StatusMethodNotAllowed, "update is PATCH with at least one column"
	}
	if state, sent := record["state"]; sent {
		if state != "6" || record["close_code"] == "" || record["close_notes"] == "" {
			return http.StatusBadRequest, "resolving needs state 6 with close_code and close_notes"
		}
		ticket.Resolved = true
	}
	if summary, sent := record["short_description"]; sent {
		ticket.Summary = summary
	}
	if description, sent := record["description"]; sent {
		ticket.Description = description
	}
	return http.StatusOK, result(ticket)
}

func snowNumber(ref string) string {
	return "INC" + strings.TrimLeft(ref, "0") + "0001"
}

type jiraIssue struct {
	Fields *struct {
		Project     *struct{ Key string }  `json:"project"`
		Issuetype   *struct{ Name string } `json:"issuetype"`
		Summary     string                 `json:"summary"`
		Description string                 `json:"description"`
		Labels      []string               `json:"labels"`
	} `json:"fields"`
}

// jira implements issue create, edit and transition of REST API v2: Basic
// auth, fields.project.key and fields.issuetype.name on create, a one-line
// summary of at most 255 characters, 201 with the issue key, and 204 for an
// edit or a transition to the workflow's configured Done step.
func (d *providerDesk) jira(r *http.Request, request *deskRequest, body []byte) (int, any) {
	if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(d.jiraLogin)) {
		return http.StatusUnauthorized, "basic authorization required"
	}
	request.authenticated = true
	if r.URL.RawQuery != "" {
		return http.StatusBadRequest, "issue endpoints take no query parameters here"
	}
	validSummary := func(summary string) bool {
		return summary != "" && len(summary) <= 255 && !strings.ContainsAny(summary, "\r\n")
	}
	if r.URL.Path == "/rest/api/2/issue" {
		var issue jiraIssue
		if err := strictJSON(body, &issue); err != nil {
			return http.StatusBadRequest, err.Error()
		}
		fields := issue.Fields
		if r.Method != http.MethodPost || fields == nil || fields.Project == nil || fields.Project.Key != "OPS" ||
			fields.Issuetype == nil || fields.Issuetype.Name != "Task" || !validSummary(fields.Summary) {
			return http.StatusBadRequest, "create is POST with project OPS, issuetype Task and a one-line summary"
		}
		if d.refused["jira"] == 0 {
			d.refused["jira"]++
			return http.StatusServiceUnavailable, nil
		}
		d.sequence++
		ticket := &ticketState{Provider: "jira", Ref: fmt.Sprintf("OPS-%d", d.sequence), Summary: fields.Summary, Description: fields.Description}
		d.tickets[ticket.Ref] = ticket
		return http.StatusCreated, map[string]string{
			"id": fmt.Sprint(10000 + d.sequence), "key": ticket.Ref, "self": "https://" + d.host + "/rest/api/2/issue/" + fmt.Sprint(10000+d.sequence),
		}
	}
	key, isTransition := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"), "/transitions")
	ticket := d.tickets[key]
	if ticket == nil || ticket.Provider != "jira" {
		return http.StatusNotFound, "no issue has this key"
	}
	if isTransition {
		var move struct {
			Transition *struct {
				ID string `json:"id"`
			} `json:"transition"`
		}
		if err := strictJSON(body, &move); err != nil {
			return http.StatusBadRequest, err.Error()
		}
		if r.Method != http.MethodPost || move.Transition == nil || move.Transition.ID != "31" {
			return http.StatusBadRequest, "the only transition from an open Task is 31 (Done)"
		}
		ticket.Resolved = true
		return http.StatusNoContent, nil
	}
	var issue jiraIssue
	if err := strictJSON(body, &issue); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	if r.Method != http.MethodPut || issue.Fields == nil || issue.Fields.Project != nil || issue.Fields.Issuetype != nil ||
		!validSummary(issue.Fields.Summary) {
		return http.StatusBadRequest, "edit is PUT with a one-line summary and no project or type move"
	}
	ticket.Summary, ticket.Description = issue.Fields.Summary, issue.Fields.Description
	return http.StatusNoContent, nil
}

func (d *providerDesk) requestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

func (d *providerDesk) contractViolations() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.violations)
}

func (d *providerDesk) everyRequestAuthenticated() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests) != 0 && !slices.ContainsFunc(d.requests, func(request deskRequest) bool { return !request.authenticated })
}

// sawReference reports whether any request line or body carried value.
func (d *providerDesk) sawReference(value string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.ContainsFunc(d.requests, func(request deskRequest) bool {
		return strings.Contains(request.target, value) || bytes.Contains(request.body, []byte(value))
	})
}

// page returns the page the pager holds under the incident's stable key.
func (d *providerDesk) page(incident string) (pageState, bool) {
	return d.pageByKey("probectl-" + incident)
}

func (d *providerDesk) pageByKey(key string) (pageState, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	page := d.pages[key]
	if page == nil {
		return pageState{}, false
	}
	return *page, true
}

func (d *providerDesk) ticket(ref string) (ticketState, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ticket := d.tickets[ref]
	if ticket == nil {
		return ticketState{}, false
	}
	return *ticket, true
}

// ticketsFor returns every ticket the desk holds for the incident: ServiceNow
// by correlation_id, Jira by the incident reference in the description.
func (d *providerDesk) ticketsFor(incident string) []ticketState {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []ticketState
	for _, ticket := range d.tickets {
		if ticket.Correlation == incident || ticket.Provider == "jira" && strings.Contains(ticket.Description, "incident "+incident+" ") {
			out = append(out, *ticket)
		}
	}
	return out
}

func (d *providerDesk) refusedCreates(provider string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refused[provider]
}

// receipt summarizes what arrived, by provider and method, without bodies.
func (d *providerDesk) receipt() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	counts := map[string]int{}
	for _, request := range d.requests {
		counts[request.provider+" "+request.method]++
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for i, key := range keys {
		keys[i] = fmt.Sprintf("%s x%d", key, counts[key])
	}
	return fmt.Sprintf("https://%s received %s; %d page(s), %d ticket(s)", d.host, strings.Join(keys, ", "), len(d.pages), len(d.tickets))
}
