// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package promapi_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// ecosystemLane is one tenant with its own measured target, its own NetBox
// tenant and its own Prometheus.
type ecosystemLane struct {
	id, cookie    string
	token         string // an API token holding metrics.read and cmdb.read
	blind         string // an API token holding neither
	testID, agent string
	device        string // the agent's name, and its device in NetBox
	source        string // the NetBox tenant id the deployment maps the tenant to
	federator     *federator
}

// observedVector is a Prometheus instant-vector answer.
type observedVector struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
			Values [][]any           `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (v observedVector) labels() []map[string]string {
	out := make([]map[string]string, 0, len(v.Data.Result))
	for _, sample := range v.Data.Result {
		out = append(out, sample.Metric)
	}
	return out
}

// observedLookup is the control plane's CMDB answer.
type observedLookup struct {
	Provider string `json:"provider"`
	Key      string `json:"key"`
	CIs      []struct {
		SysID string            `json:"sys_id"`
		Name  string            `json:"name"`
		Class string            `json:"class"`
		FQDN  string            `json:"fqdn"`
		URL   string            `json:"url"`
		Extra map[string]string `json:"extra"`
	} `json:"cis"`
}

// TestShippedFederationDatasourceAndCMDBServeOnlyTheirTenant runs the three
// ecosystem surfaces together on the shipped control plane for two tenants,
// against stock third-party software the test starts itself:
//
//   - each tenant's enrolled agent measures a target, and the results reach the
//     dev stack's Prometheus through the bus and the control plane;
//   - a stock Prometheus per tenant scrapes /v1/prometheus/federate over TLS
//     with that tenant's credential, and ends up holding only its series, even
//     though its scrape also asks for the sibling's by tenant_id;
//   - promtool, the stock Prometheus API client, queries the datasource API at
//     /v1/grafana with each tenant's credential, as does the request sequence
//     Grafana's Prometheus datasource sends, and a stock Grafana (the test
//     counterparty pinned in test/grafana/compose.yml) through its own
//     /api/ds/query;
//   - a stock NetBox, fronted by HTTPS under a private CA trusted only through
//     PROBECTL_CMDB_CA_FILE, answers /v1/cmdb/lookup with the record of the
//     NetBox tenant the deployment maps each probectl tenant to.
func TestShippedFederationDatasourceAndCMDBServeOnlyTheirTenant(t *testing.T) {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	dir := t.TempDir()
	host := routableHostAddress(t)
	redirect, err := url.Parse(os.Getenv("PROBECTL_TEST_DEX_REDIRECT_URL"))
	if err != nil {
		t.Fatal(err)
	}
	counterparties := newLab(t, stamp)
	source := launchNetBox(t, counterparties)

	// The control plane's certificate also names the address the counterparty
	// containers reach it on, and its listener accepts them.
	t.Setenv("PROBECTL_CERT_HOSTS", "localhost,127.0.0.1,"+host)
	stack := shipped.Start(t, shipped.Options{Name: "ecosystem", TenantBand: 3, Env: map[string]string{
		"PROBECTL_HTTP_ADDR": "0.0.0.0:" + redirect.Port(),
	}})
	reachable := host + ":" + redirect.Port()
	operator := stack.OnboardOperator(t, "root@msp-ecosystem.example")
	shared := "core-" + stamp
	lanes := [2]*ecosystemLane{{device: "edge-a-" + stamp}, {device: "edge-b-" + stamp}}
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		lane := lanes[i]
		slug := fmt.Sprintf("ecosystem-%s-%d", stamp, i)
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, slug, slug))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, email, slug)
		lane.token = stack.APIToken(t, lane.cookie, "metrics.read", "cmdb.read")
		lane.blind = stack.APIToken(t, lane.cookie, "incident.read")
		startMeasuredTarget(t, stack, lane)
		// Both tenants also own an asset by the same name.
		enrollSharedName(t, stack, lane, shared, i)
	}

	// NetBox holds each tenant's devices under its own NetBox tenant; the
	// deployment maps the two, and gives the control plane a view-only token.
	source.awaitReady()
	sources := source.seedTenants(stamp, [2]string{lanes[0].device, lanes[1].device}, shared)
	source.issueReadKey()
	source.serveTLS(dir, host)
	lanes[0].source, lanes[1].source = sources[0], sources[1]
	binding, err := json.Marshal(map[string]string{lanes[0].id: sources[0], lanes[1].id: sources[1]})
	if err != nil {
		t.Fatal(err)
	}
	cmdbEnv := map[string]string{
		"PROBECTL_CMDB_PROVIDER": "netbox", "PROBECTL_CMDB_URL": source.URL, "PROBECTL_CMDB_SECRET": source.ReadKey,
		"PROBECTL_CMDB_NETBOX_TENANT_MAP": string(binding),
	}
	// Without the private CA the lookup must fail closed before any request.
	stack.RestartControl(t, "control-untrusted", cmdbEnv)
	if code, _ := stack.Get(t, lanes[0].token, "/v1/cmdb/lookup?key="+lanes[0].device); code != http.StatusServiceUnavailable || len(source.seen()) != 0 {
		t.Fatalf("the CMDB was read behind an untrusted certificate: HTTP %d, %d request(s) arrived", code, len(source.seen()))
	}
	cmdbEnv["PROBECTL_CMDB_CA_FILE"] = source.CAFile
	stack.RestartControl(t, "control-trusted", cmdbEnv)

	for _, lane := range lanes {
		shipped.Await(t, "tenant "+lane.id+"'s measurements reached the metrics store", 90*time.Second, func() bool {
			code, raw := stack.Get(t, lane.token, "/v1/grafana/api/v1/query?"+url.Values{"query": {successSelector(lane.testID)}}.Encode())
			var got observedVector
			return code == http.StatusOK && json.Unmarshal(raw, &got) == nil && len(got.Data.Result) > 0
		})
	}
	for i, lane := range lanes {
		sibling := lanes[1-i]
		// The scrape asks for the namespace and, as a hostile tenant would, for
		// the sibling's series by tenant_id.
		files := scrapeFiles(t, stack.CAFile, lane.token, reachable, []string{
			`{__name__=~"probectl_.*"}`, `{__name__=~"probectl_.*",tenant_id="` + sibling.id + `"}`,
		})
		lane.federator = startFederator(t, counterparties, fmt.Sprintf("prometheus-%d", i), files)
	}
	for i, lane := range lanes {
		sibling := lanes[1-i]
		proveDatasourceAPI(t, stack, lane, sibling)
		proveStockClient(t, lane, sibling, "https://"+reachable+"/v1/grafana")
		proveFederation(t, stack, lane, sibling)
		proveCMDB(t, stack, source, lane, sibling, shared)
	}
	proveGrafana(t, counterparties, stack, lanes, "https://"+reachable+"/v1/grafana")
	for i, lane := range lanes {
		proveSourceIsolation(t, source, lane, lanes[1-i], shared)
		proveReadAudit(t, stack, lane, lanes[1-i])
	}
}

func successSelector(testID string) string {
	return `probectl_probe_success{test_id="` + testID + `"}`
}

// startMeasuredTarget gives the lane real measurements: its enrolled agent
// probes an HTTP endpoint and the results travel the bus to the metrics store.
func startMeasuredTarget(t *testing.T, stack *shipped.Stack, lane *ecosystemLane) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	target := server.URL + "/health"
	code, raw := stack.Do(t, lane.cookie, http.MethodPost, "/v1/tests", map[string]any{
		"name": lane.device, "type": "http", "target": target, "interval_seconds": 10, "timeout_seconds": 5, "enabled": true,
		"params": map[string]string{"allow_private_targets": "true"},
	})
	var test struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(raw, &test) != nil || test.ID == "" {
		t.Fatalf("tenant %s could not create its HTTP test (status %d): %s", lane.id, code, raw)
	}
	agent, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	lane.testID, lane.agent = test.ID, agent
	identity := stack.EnrollAgent(t, lane.id, agent, lane.device)
	stack.StartAgent(t, identity, lane.device, []string{"http"}, fmt.Sprintf(`canaries:
  - test_id: %q
    type: http
    target: %q
    interval: 10s
    timeout: 5s
    params:
      allow_private_targets: "true"
`, test.ID, target))
}

// enrollSharedName enrolls a second agent of the lane under a name the
// sibling tenant uses too, so both tenants own the same CMDB key.
func enrollSharedName(t *testing.T, stack *shipped.Stack, lane *ecosystemLane, name string, index int) {
	t.Helper()
	agent, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	out := stack.Subcommand(t, "enroll-token", "-tenant", lane.id, "-agent", agent, "-name", name, "-ttl", "10m")
	token := ""
	for _, line := range strings.Split(out, "\n") {
		if candidate := strings.TrimSpace(line); strings.HasPrefix(candidate, "pjt_") {
			token = candidate
		}
	}
	if token == "" {
		t.Fatal("enroll-token printed no join token for the shared-name agent")
	}
	enrollWithToken(t, stack, token, name, index)
}

// proveDatasourceAPI reads the lane's series through the datasource API the
// way Grafana's Prometheus datasource does, through plain HTTPS and through
// the CLI, and shows nothing of the sibling's is reachable.
func proveDatasourceAPI(t *testing.T, stack *shipped.Stack, lane, sibling *ecosystemLane) {
	t.Helper()
	const base = "/v1/grafana/api/v1/"
	instant := func(expr string) observedVector {
		t.Helper()
		code, raw := stack.Get(t, lane.token, base+"query?"+url.Values{"query": {expr}}.Encode())
		var got observedVector
		if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || got.Status != "success" {
			t.Fatalf("tenant %s's instant query %s = HTTP %d: %s", lane.id, expr, code, raw)
		}
		return got
	}
	own := instant(successSelector(lane.testID))
	requireOnlyTenant(t, "the datasource instant query", own.labels(), lane, sibling)
	if own.Data.ResultType != "vector" || fmt.Sprint(own.Data.Result[0].Value[1]) != "1" {
		t.Fatalf("tenant %s did not read its successful measurement: %+v", lane.id, own.Data)
	}
	// Asking for the sibling's series, by its test or by its tenant, returns
	// nothing of the sibling's: the tenant matcher is forced, never trusted.
	if got := instant(successSelector(sibling.testID)); len(got.Data.Result) != 0 {
		t.Fatalf("tenant %s read the sibling's test through the datasource API: %+v", lane.id, got.Data.Result)
	}
	requireOnlyTenant(t, "an instant query naming the sibling tenant",
		instant(`probectl_probe_success{tenant_id="`+sibling.id+`"}`).labels(), lane, sibling)
	requireOnlyTenant(t, "an instant query matching every tenant",
		instant(`{__name__=~"probectl_.+",tenant_id=~".+"}`).labels(), lane, sibling)

	// Grafana sends its health probe and then form-encoded POSTs.
	var probe struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []any  `json:"result"`
		} `json:"data"`
	}
	code, raw := postForm(t, stack, lane.token, base+"query", url.Values{"query": {"1+1"}})
	if code != http.StatusOK || json.Unmarshal(raw, &probe) != nil || probe.Data.ResultType != "scalar" ||
		len(probe.Data.Result) != 2 || fmt.Sprint(probe.Data.Result[1]) != "2" {
		t.Fatalf("the datasource health probe = HTTP %d: %s", code, raw)
	}
	now := time.Now()
	form := url.Values{
		"query": {`probectl_probe_duration_seconds{tenant_id="` + sibling.id + `"}`}, "step": {"15"},
		"start": {strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)}, "end": {strconv.FormatInt(now.Unix(), 10)},
	}
	code, raw = postForm(t, stack, lane.token, base+"query_range", form)
	var ranged observedVector
	if code != http.StatusOK || json.Unmarshal(raw, &ranged) != nil || ranged.Data.ResultType != "matrix" {
		t.Fatalf("tenant %s's form-POST range query = HTTP %d: %s", lane.id, code, raw)
	}
	requireOnlyTenant(t, "the form-POST range query", ranged.labels(), lane, sibling)
	if len(ranged.Data.Result[0].Values) == 0 {
		t.Fatal("the range query returned a series without samples")
	}

	var series struct{ Data []map[string]string }
	code, raw = postForm(t, stack, lane.token, base+"series", url.Values{"match[]": {`{__name__=~"probectl_.+"}`, `{tenant_id="` + sibling.id + `"}`}})
	if code != http.StatusOK || json.Unmarshal(raw, &series) != nil {
		t.Fatalf("tenant %s's series query = HTTP %d: %s", lane.id, code, raw)
	}
	requireOnlyTenant(t, "the series query", series.Data, lane, sibling)
	for label, want := range map[string]string{"tenant_id": lane.id, "test_id": lane.testID, "agent_id": lane.agent} {
		var values struct{ Data []string }
		code, raw = stack.Get(t, lane.token, base+"label/"+label+"/values")
		if code != http.StatusOK || json.Unmarshal(raw, &values) != nil || !slices.Equal(values.Data, []string{want}) {
			t.Fatalf("tenant %s's %s label values = HTTP %d %s, want only %s", lane.id, label, code, raw, want)
		}
	}

	// The CLI reads the same answer; without a credential or the permission
	// the surface is closed.
	var viaCLI observedVector
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &viaCLI, "metric", "query", "--query", "query="+successSelector(lane.testID))
	requireOnlyTenant(t, "probectl metric query", viaCLI.labels(), lane, sibling)
	var foreign observedVector
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &foreign, "metric", "query", "--query", "query="+successSelector(sibling.testID))
	if len(foreign.Data.Result) != 0 {
		t.Fatalf("probectl metric query returned the sibling's test to tenant %s", lane.id)
	}
	for path, method := range map[string]string{base + "query?query=up": http.MethodGet, "/v1/prometheus/federate": http.MethodGet} {
		if code, _ := stack.Get(t, "", path); code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a credential returned HTTP %d, want 401", method, path, code)
		}
		if code, _ := stack.Get(t, lane.blind, path); code != http.StatusForbidden {
			t.Fatalf("%s %s without metrics.read returned HTTP %d, want 403", method, path, code)
		}
	}
}

// proveStockClient queries the datasource API with promtool, the stock
// Prometheus API client, from its own container over the routable address.
func proveStockClient(t *testing.T, lane, sibling *ecosystemLane, server string) {
	t.Helper()
	decode := func(what, out string, err error) []map[string]string {
		t.Helper()
		var samples []struct {
			Metric map[string]string `json:"metric"`
		}
		if err != nil || json.Unmarshal([]byte(out), &samples) != nil {
			t.Fatalf("promtool %s for tenant %s failed: %v\n%s", what, lane.id, err, out)
		}
		labels := make([]map[string]string, 0, len(samples))
		for _, sample := range samples {
			labels = append(labels, sample.Metric)
		}
		return labels
	}
	out, err := lane.federator.promtool(server, "instant", successSelector(lane.testID))
	requireOnlyTenant(t, "promtool query instant", decode("query instant", out, err), lane, sibling)
	out, err = lane.federator.promtool(server, "instant", `{__name__=~"probectl_.+",tenant_id="`+sibling.id+`"}`)
	requireOnlyTenant(t, "promtool query instant naming the sibling tenant", decode("query instant", out, err), lane, sibling)
	out, err = lane.federator.promtool(server, "instant", successSelector(sibling.testID))
	if got := decode("query instant", out, err); len(got) != 0 {
		t.Fatalf("promtool returned the sibling's test to tenant %s: %v", lane.id, got)
	}
	out, err = lane.federator.promtool(server, "range", "--start="+strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10),
		"--end="+strconv.FormatInt(time.Now().Unix(), 10), "--step=15s", `probectl_probe_duration_seconds{tenant_id="`+sibling.id+`"}`)
	requireOnlyTenant(t, "promtool query range", decode("query range", out, err), lane, sibling)

	var series []map[string]string
	out, err = lane.federator.promtool(server, "series", `--match={__name__=~"probectl_.+"}`, `--match={tenant_id="`+sibling.id+`"}`)
	if err != nil || json.Unmarshal([]byte(out), &series) != nil {
		t.Fatalf("promtool query series for tenant %s failed: %v\n%s", lane.id, err, out)
	}
	requireOnlyTenant(t, "promtool query series", series, lane, sibling)
	var tenants []string
	out, err = lane.federator.promtool(server, "labels", "tenant_id")
	if err != nil || json.Unmarshal([]byte(out), &tenants) != nil || !slices.Equal(tenants, []string{lane.id}) {
		t.Fatalf("promtool query labels tenant_id for tenant %s = %s (%v), want only its own", lane.id, out, err)
	}
}

// proveFederation shows the lane's stock Prometheus holds the lane's series,
// scraped with its credential, and none of the sibling's; and reads the same
// exposition through HTTPS and the CLI.
func proveFederation(t *testing.T, stack *shipped.Stack, lane, sibling *ecosystemLane) {
	t.Helper()
	shipped.Await(t, "tenant "+lane.id+"'s Prometheus federated its measurements", 90*time.Second, func() bool {
		for _, labels := range lane.federator.series() {
			if labels["test_id"] == lane.testID && labels["__name__"] == "probectl_probe_success" {
				return true
			}
		}
		return false
	})
	// Let the scrape that asks for the sibling's tenant run a few more times.
	var health struct {
		Data struct {
			ActiveTargets []struct {
				Health    string `json:"health"`
				LastError string `json:"lastError"`
				ScrapeURL string `json:"scrapeUrl"`
			} `json:"activeTargets"`
		} `json:"data"`
	}
	if !lane.federator.read("/api/v1/targets", &health) || len(health.Data.ActiveTargets) != 1 ||
		health.Data.ActiveTargets[0].Health != "up" || health.Data.ActiveTargets[0].LastError != "" ||
		!strings.HasPrefix(health.Data.ActiveTargets[0].ScrapeURL, "https://") {
		t.Fatalf("tenant %s's Prometheus does not hold a healthy HTTPS federation target: %+v", lane.id, health.Data.ActiveTargets)
	}
	held := lane.federator.series()
	requireOnlyTenant(t, "the federating Prometheus", held, lane, sibling)
	t.Logf("tenant %s: its Prometheus holds %d federated series, all its own", lane.id, len(held))
	for label, want := range map[string]string{"tenant_id": lane.id, "test_id": lane.testID, "agent_id": lane.agent} {
		var values struct{ Data []string }
		if !lane.federator.read("/api/v1/label/"+label+"/values", &values) || !slices.Equal(values.Data, []string{want}) {
			t.Fatalf("tenant %s's Prometheus holds %s values %v, want only %s", lane.id, label, values.Data, want)
		}
	}
	var sample observedVector
	query := url.Values{"query": {successSelector(lane.testID)}}
	if !lane.federator.read("/api/v1/query?"+query.Encode(), &sample) || len(sample.Data.Result) != 1 || fmt.Sprint(sample.Data.Result[0].Value[1]) != "1" {
		t.Fatalf("tenant %s's Prometheus does not hold the measured value: %+v", lane.id, sample.Data.Result)
	}

	match := url.Values{"match[]": {`{__name__=~"probectl_.*"}`, `{tenant_id="` + sibling.id + `"}`}}
	code, raw := stack.Get(t, lane.token, "/v1/prometheus/federate?"+match.Encode())
	requireOwnExposition(t, "GET /v1/prometheus/federate", code, string(raw), lane, sibling)
	stdout, stderr, exit := stack.CLI(map[string]string{"PROBECTL_API_TOKEN": lane.token}, "metric", "federate",
		"--query", `match[]={__name__=~"probectl_.*"}`, "--query", `match[]={tenant_id="`+sibling.id+`"}`)
	if exit != 0 {
		t.Fatalf("probectl metric federate exited %d: %s", exit, stderr)
	}
	requireOwnExposition(t, "probectl metric federate", http.StatusOK, stdout, lane, sibling)
}

// requireOwnExposition checks a federation exposition names the lane's test
// once per series and carries nothing of the sibling's.
func requireOwnExposition(t *testing.T, what string, code int, text string, lane, sibling *ecosystemLane) {
	t.Helper()
	if code != http.StatusOK || !strings.Contains(text, `probectl_probe_success{`) || !strings.Contains(text, `test_id="`+lane.testID+`"`) {
		t.Fatalf("%s did not serve tenant %s's measurements: HTTP %d\n%s", what, lane.id, code, text)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		ident, _, _ := strings.Cut(line, "} ")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if seen[ident] {
			t.Fatalf("%s repeated a series in one exposition: %s", what, ident)
		}
		seen[ident] = true
		if !strings.Contains(line, `tenant_id="`+lane.id+`"`) {
			t.Fatalf("%s served a line outside tenant %s: %s", what, lane.id, line)
		}
	}
	for _, private := range []string{sibling.id, sibling.testID, sibling.agent} {
		if strings.Contains(text, private) {
			t.Fatalf("%s served the sibling tenant's identifiers to tenant %s", what, lane.id)
		}
	}
}

// requireOnlyTenant checks a label-set list is non-empty, names the lane's
// test, and holds nothing of the sibling's.
func requireOnlyTenant(t *testing.T, what string, series []map[string]string, lane, sibling *ecosystemLane) {
	t.Helper()
	measured := false
	for _, labels := range series {
		if labels["tenant_id"] != lane.id {
			t.Fatalf("%s returned a series outside tenant %s: %v", what, lane.id, labels)
		}
		for _, value := range labels {
			if value == sibling.id || value == sibling.testID || value == sibling.agent {
				t.Fatalf("%s returned the sibling tenant's identifiers to tenant %s: %v", what, lane.id, labels)
			}
		}
		measured = measured || (labels["test_id"] == lane.testID && labels["agent_id"] == lane.agent)
	}
	if !measured {
		t.Fatalf("%s returned %d series, none from tenant %s's measured test", what, len(series), lane.id)
	}
}

// proveCMDB reads the lane's configuration items through HTTPS and the CLI and
// compares them with what NetBox itself holds; the sibling's are unreachable.
func proveCMDB(t *testing.T, stack *shipped.Stack, source *netBox, lane, sibling *ecosystemLane, shared string) {
	t.Helper()
	for _, key := range []string{lane.device, shared} {
		held := source.devices(lane.source, key)
		if len(held) != 1 {
			t.Fatalf("NetBox holds %d device(s) named %s for tenant %s", len(held), key, lane.id)
		}
		var viaAPI, viaCLI observedLookup
		code, raw := stack.Get(t, lane.token, "/v1/cmdb/lookup?key="+key)
		if code != http.StatusOK || json.Unmarshal(raw, &viaAPI) != nil {
			t.Fatalf("tenant %s's lookup of %s = HTTP %d: %s", lane.id, key, code, raw)
		}
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &viaCLI, "cmdb", "lookup", "--query", "key="+key)
		for surface, got := range map[string]observedLookup{"GET /v1/cmdb/lookup": viaAPI, "probectl cmdb lookup": viaCLI} {
			if got.Provider != "netbox" || got.Key != key || len(got.CIs) != 1 {
				t.Fatalf("%s returned %d item(s) for %s to tenant %s: %+v", surface, len(got.CIs), key, lane.id, got)
			}
			ci, want := got.CIs[0], held[0]
			if ci.SysID != fmt.Sprintf("netbox:dcim.device:%d", want.ID) || ci.Class != "netbox.device" || ci.FQDN != key ||
				ci.Extra["site"] != want.Site.Name || ci.Extra["role"] != want.Role.Name || ci.Extra["model"] != want.DeviceType.Model ||
				!strings.HasPrefix(ci.URL, source.URL+"/dcim/devices/") {
				t.Fatalf("%s returned a record that is not NetBox's own for %s: %+v, NetBox holds %+v", surface, key, ci, want)
			}
			for _, foreign := range source.devices(sibling.source, key) {
				if strings.Contains(fmt.Sprintf("%+v", got), fmt.Sprintf("netbox:dcim.device:%d", foreign.ID)) || strings.Contains(fmt.Sprintf("%+v", got), foreign.Site.Name) {
					t.Fatalf("%s returned the sibling tenant's device %d to tenant %s", surface, foreign.ID, lane.id)
				}
			}
		}
	}
	var asset struct {
		Matches []struct {
			Key string `json:"key"`
			CIs []struct {
				SysID string `json:"sys_id"`
			} `json:"cis"`
		} `json:"matches"`
	}
	code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/agents/"+lane.agent+"/ci", nil)
	if code != http.StatusOK || json.Unmarshal(raw, &asset) != nil || len(asset.Matches) != 1 || asset.Matches[0].Key != lane.device ||
		len(asset.Matches[0].CIs) != 1 || asset.Matches[0].CIs[0].SysID != fmt.Sprintf("netbox:dcim.device:%d", source.devices(lane.source, lane.device)[0].ID) {
		t.Fatalf("tenant %s's agent was not correlated to its NetBox device: HTTP %d %s", lane.id, code, raw)
	}

	// The sibling's device name is not the lane's to ask about, through either
	// surface, and its agent is not the lane's to correlate.
	before := len(source.seen())
	if code, raw := stack.Get(t, lane.token, "/v1/cmdb/lookup?key="+sibling.device); code != http.StatusNotFound || strings.Contains(string(raw), "netbox:") {
		t.Fatalf("tenant %s's lookup of the sibling's device returned HTTP %d: %s", lane.id, code, raw)
	}
	if stdout, _, exit := stack.CLI(map[string]string{"PROBECTL_API_TOKEN": lane.token}, "cmdb", "lookup", "--query", "key="+sibling.device); exit == 0 || strings.Contains(stdout, "netbox:") {
		t.Fatalf("probectl cmdb lookup returned the sibling's device to tenant %s", lane.id)
	}
	if code, _ := stack.Do(t, lane.cookie, http.MethodGet, "/v1/agents/"+sibling.agent+"/ci", nil); code != http.StatusNotFound {
		t.Fatalf("tenant %s correlated the sibling's agent: HTTP %d", lane.id, code)
	}
	if len(source.seen()) != before {
		t.Fatal("a refused lookup still reached NetBox")
	}
	if code, _ := stack.Get(t, "", "/v1/cmdb/lookup?key="+lane.device); code != http.StatusUnauthorized {
		t.Fatalf("a CMDB lookup without a credential returned HTTP %d, want 401", code)
	}
	if code, _ := stack.Get(t, lane.blind, "/v1/cmdb/lookup?key="+lane.device); code != http.StatusForbidden {
		t.Fatalf("a CMDB lookup without cmdb.read returned HTTP %d, want 403", code)
	}
}

// proveSourceIsolation checks what reached NetBox: every request carried the
// read-only token and one tenant's source id, and no request asked a tenant's
// source id for a name only the sibling owns.
func proveSourceIsolation(t *testing.T, source *netBox, lane, sibling *ecosystemLane, shared string) {
	t.Helper()
	asked := 0
	for _, request := range source.seen() {
		if !request.Authenticated || request.Status != http.StatusOK || (request.Tenant != lane.source && request.Tenant != sibling.source) {
			t.Fatalf("NetBox answered a request outside the read-only, tenant-filtered contract: %+v", request)
		}
		if request.Tenant != lane.source {
			continue
		}
		asked++
		if request.Name != lane.device && request.Name != shared {
			t.Fatalf("NetBox was asked for %q under tenant %s's source id", request.Name, lane.id)
		}
	}
	if asked == 0 {
		t.Fatalf("no request reached NetBox for tenant %s", lane.id)
	}
	t.Logf("tenant %s: NetBox answered %d read-only request(s), every one filtered to NetBox tenant %s", lane.id, asked, lane.source)
	if got := source.devices(lane.source, lane.device); len(got) != 1 || got[0].Serial == "" {
		t.Fatalf("NetBox no longer holds tenant %s's seeded device unchanged: %+v", lane.id, got)
	}
}

// proveReadAudit reads the lane's tamper-evident stream for the three reads.
func proveReadAudit(t *testing.T, stack *shipped.Stack, lane, sibling *ecosystemLane) {
	t.Helper()
	for _, action := range []string{"access.read.grafana.api.v1.query", "access.export.prometheus.federate", "access.read.cmdb.lookup"} {
		code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/audit?limit=200&action="+action, nil)
		var got struct{ Items []audit.Event }
		if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || len(got.Items) == 0 {
			t.Fatalf("tenant %s's audit stream holds no %s record: HTTP %d %s", lane.id, action, code, raw)
		}
		for _, event := range got.Items {
			if event.Hash == "" || event.Actor == "" {
				t.Fatalf("a %s audit record lost its actor or chain hash: %+v", action, event)
			}
		}
		for _, private := range []string{sibling.id, sibling.device, sibling.testID, lane.token, sibling.token} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("tenant %s's %s audit records hold a credential or the sibling's identifiers", lane.id, action)
			}
		}
	}
}

// proveGrafana drives a stock Grafana, the pinned test counterparty unless
// PROBECTL_TEST_GRAFANA_IMAGE names another: a Prometheus datasource per tenant
// pointing at the control plane over TLS with the stack's CA, queried through
// Grafana's own /api/ds/query.
func proveGrafana(t *testing.T, l *lab, stack *shipped.Stack, lanes [2]*ecosystemLane, target string) {
	t.Helper()
	image := os.Getenv(grafanaImageEnv)
	if image == "" {
		image = pinnedImage(t, grafanaPinFile, "grafana/grafana")
	}
	caPEM, err := os.ReadFile(stack.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	g := startGrafana(t, l, image)
	for i, lane := range lanes {
		sibling := lanes[1-i]
		uid := g.addDatasource(fmt.Sprintf("probectl-%d", i), target, string(caPEM), lane.token)
		code, raw := g.api(http.MethodGet, "/api/datasources/uid/"+uid+"/health", nil)
		if code != http.StatusOK || !strings.Contains(string(raw), `"OK"`) {
			t.Fatalf("Grafana's datasource health check for tenant %s = HTTP %d: %s", lane.id, code, raw)
		}
		code, labels, failure := g.query(uid, successSelector(lane.testID))
		if code != http.StatusOK || failure != "" {
			t.Fatalf("Grafana's query for tenant %s = HTTP %d: %s", lane.id, code, failure)
		}
		requireOnlyTenant(t, "Grafana /api/ds/query", labels, lane, sibling)
		code, labels, failure = g.query(uid, `{__name__=~"probectl_.+",tenant_id="`+sibling.id+`"}`)
		if code != http.StatusOK || failure != "" {
			t.Fatalf("Grafana's query naming the sibling tenant = HTTP %d: %s", code, failure)
		}
		requireOnlyTenant(t, "Grafana /api/ds/query naming the sibling tenant", labels, lane, sibling)
		if code, labels, _ = g.query(uid, successSelector(sibling.testID)); code != http.StatusOK || len(labels) != 0 {
			t.Fatalf("Grafana returned the sibling's test to tenant %s: HTTP %d %v", lane.id, code, labels)
		}
		t.Logf("tenant %s: Grafana (%s) queried its datasource over TLS and returned only its series", lane.id, image)
	}
	proveNetworkDashboard(t, g, stack, lanes[0], lanes[1], target, string(caPEM))
	// A datasource whose CA is not the control plane's cannot query at all.
	stranger, err := crypto.GenerateCA("not the control plane's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	uid := g.addDatasource("probectl-untrusted", target, string(stranger.CertPEM()), lanes[0].token)
	if code, labels, failure := g.query(uid, successSelector(lanes[0].testID)); len(labels) != 0 || (code == http.StatusOK && failure == "") {
		t.Fatalf("Grafana queried the control plane without trusting its CA: HTTP %d %v", code, labels)
	}
}

// proveNetworkDashboard imports the dashboard that the console offers and asks for every
// one of its panels through Grafana, with the rights of a token that the console makes
// for Grafana. Traffic is refused to a token that may read measurements alone.
func proveNetworkDashboard(t *testing.T, g *grafana, stack *shipped.Stack, lane, sibling *ecosystemLane, target, caPEM string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "grafana", "dashboards", "probectl-network.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dashboard struct {
		UID    string `json:"uid"`
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil {
		t.Fatal(err)
	}
	if code, answer := g.api(http.MethodPost, "/api/dashboards/db", map[string]any{"dashboard": json.RawMessage(raw), "overwrite": true}); code != http.StatusOK {
		t.Fatalf("Grafana refused the network dashboard: HTTP %d %s", code, answer)
	}
	uid := g.addDatasource("probectl-network", target, caPEM, stack.APIToken(t, lane.cookie, "metrics.read", "flow.read", "test.read", "agent.read"))
	panels, traffic := 0, ""
	for _, panel := range dashboard.Panels {
		for _, each := range panel.Targets {
			if code, _, failure := g.query(uid, each.Expr); code != http.StatusOK || failure != "" {
				t.Errorf("panel %q, %s: HTTP %d %s", panel.Title, each.Expr, code, failure)
			}
			if strings.HasPrefix(each.Expr, "probectl_flow_") {
				traffic = each.Expr
			}
			panels++
		}
	}
	if panels < 9 || traffic == "" {
		t.Fatalf("the dashboard has %d queries, and %q for traffic", panels, traffic)
	}
	_, labels, failure := g.query(uid, `probectl_probe_success{agent="`+lane.device+`"}`)
	requireOnlyTenant(t, "Grafana, asked for an agent by its name", labels, lane, sibling)
	for _, series := range labels {
		if series["agent"] != lane.device || series["test"] == "" {
			t.Errorf("a series without the names of its test and agent: %v %s", series, failure)
		}
	}
	if _, labels, _ := g.query(uid, `probectl_probe_success{agent="`+sibling.device+`"}`); len(labels) != 0 {
		t.Errorf("the sibling's agent answered to its name: %v", labels)
	}
	narrow := g.addDatasource("probectl-measurements-only", target, caPEM, lane.token)
	if _, labels, failure := g.query(narrow, traffic); len(labels) != 0 || !strings.Contains(failure, "flow.read") {
		t.Errorf("a token without flow.read asked for traffic and got %v, %q", labels, failure)
	}
	t.Logf("Grafana took the network dashboard and answered its %d queries", panels)
}

func postForm(t *testing.T, stack *shipped.Stack, bearer, path string, form url.Values) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, stack.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := stack.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw
}
