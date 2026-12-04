// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flow_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// rangeOriginal is one publisher document as the mirror serves it.
type rangeOriginal struct {
	media string
	body  []byte
}

// rangeOriginals returns every mirrored document of one generation. The
// documents follow each publisher's documented original format (AWS
// ip-ranges.json, Google goog.json and cloud.json, the Cloudflare /ips API,
// Salesforce Hyperforce ranges, Azure service tags, a Zoom range list, the
// Microsoft 365 endpoints service and the Slack Huddles guide). They are
// authored here on documentation address ranges: no publisher dataset ships
// with probectl, so these are not downloaded originals. The second generation
// moves the AWS S3 range to another region; nothing else changes.
func rangeOriginals(generation int) map[string]rangeOriginal {
	region := []string{"us-east-1", "eu-west-1"}[generation-1]
	jsonDoc := func(body string) rangeOriginal { return rangeOriginal{"application/json", []byte(body)} }
	return map[string]rangeOriginal{
		"aws": jsonDoc(fmt.Sprintf(`{
  "syncToken": "176454720%d",
  "createDate": "2026-12-01-00-00-0%d",
  "prefixes": [
    {"ip_prefix": "192.0.2.0/24", "region": "GLOBAL", "service": "AMAZON", "network_border_group": "GLOBAL"},
    {"ip_prefix": "192.0.2.0/25", "region": %q, "service": "S3", "network_border_group": %q},
    {"ip_prefix": "192.0.2.0/25", "region": %q, "service": "EC2", "network_border_group": %q}
  ],
  "ipv6_prefixes": [
    {"ipv6_prefix": "2001:db8:a::/48", "region": "GLOBAL", "service": "CLOUDFRONT", "network_border_group": "GLOBAL"}
  ]
}
`, generation, generation, region, region, region, region)),
		"google":             jsonDoc(`{"syncToken":"1764547200000","creationTime":"2026-12-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"203.0.113.0/24"},{"ipv6Prefix":"2001:db8:b::/48"}]}` + "\n"),
		"google_cloud":       jsonDoc(`{"syncToken":"1764547200001","creationTime":"2026-12-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"203.0.113.0/25","service":"Google Cloud","scope":"us-central1"}]}` + "\n"),
		"cloudflare":         jsonDoc(`{"result":{"ipv4_cidrs":["198.51.100.0/25"],"ipv6_cidrs":["2001:db8:c::/48"],"etag":"qa-cloudflare-revision-2"},"success":true,"errors":[],"messages":[]}`),
		"salesforce":         jsonDoc(`{"syncToken":"1764547200","createDate":"2026-12-01-00-00-00","prefixes":[{"provider":"aws","region":"us-east-1","ip_prefix":["198.51.100.128/26"]}],"ipv6_prefixes":[]}`),
		"azure_public":       jsonDoc(`{"changeNumber":426,"cloud":"Public","values":[{"name":"Storage.EastUS","id":"Storage.EastUS","properties":{"changeNumber":7,"region":"eastus","regionId":32,"platform":"Azure","systemService":"AzureStorage","addressPrefixes":["198.51.100.192/27"],"networkFeatures":["API","NSG"]}}]}`),
		"zoom_meetings_ipv4": {"text/plain", []byte("198.51.100.224/28\r\n")},
		"m365_worldwide":     jsonDoc(`[{"id":1,"serviceArea":"Exchange","serviceAreaDisplayName":"Exchange Online","ips":["198.51.100.240/29"],"tcpPorts":"80,443","expressRoute":true,"category":"Optimize","required":true},{"id":2,"serviceArea":"Common","urls":["*.office.example"],"tcpPorts":"443","expressRoute":false,"category":"Default","required":true}]`),
		"slack_huddles": {"text/html", []byte(`<!doctype html><html><body><article>
<h1>Slack huddles network configuration</h1>
<h3><strong>Huddles network paths</strong></h3><ul>
<li>Approve <strong>*.chime.aws</strong> or IP range <strong>198.51.100.248/29</strong></li>
<li>Allow UDP/3478 and TCP/443</li></ul>
</article></body></html>
`)},
	}
}

// rangeOrigin is an operator-hosted mirror of the publishers' originals: a
// TLS 1.3 server on a non-loopback interface under its own private CA. It
// shares no code with the connector and answers only the request the bulk
// fetch is documented to make: one GET per publisher document, with that
// document's media type, and no query, body, credential or tenant selector.
type rangeOrigin struct {
	base, caFile string

	mu         sync.Mutex
	generation int
	fault      string // "", "unavailable" (503) or "truncated" (half an AWS document)
	requests   []string
	violations []string
}

func routableFlowHostAddress(t *testing.T) string {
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
	t.Fatal("this host has no non-loopback IPv4 interface for the range mirror")
	return ""
}

func startRangeOrigin(t *testing.T) (*rangeOrigin, func()) {
	t.Helper()
	dir, host := t.TempDir(), routableFlowHostAddress(t)
	ca, err := crypto.GenerateCA("range mirror CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key, err := ca.IssueServerCert("range-mirror", []string{host}, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	origin := &rangeOrigin{caFile: filepath.Join(dir, "mirror.ca.pem"), generation: 1}
	certFile, keyFile := filepath.Join(dir, "mirror.pem"), filepath.Join(dir, "mirror.key")
	for file, data := range map[string][]byte{origin.caFile: ca.CertPEM(), certFile: certificate, keyFile: key} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tlsConfig, err := crypto.ServerTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	origin.base = "https://" + listener.Addr().String() + "/ranges"
	server := &http.Server{
		Handler: origin, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0), // the untrusted-certificate leg refuses its handshake
	}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	return origin, func() { _ = server.Close() }
}

func (o *rangeOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.requests = append(o.requests, r.Method+" "+r.URL.RequestURI())
	publisher := strings.TrimPrefix(r.URL.Path, "/ranges/")
	original, known := rangeOriginals(o.generation)[publisher]
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1))
	status := http.StatusOK
	switch {
	case r.Method != http.MethodGet:
		status = http.StatusMethodNotAllowed
	case !known || r.URL.Path != "/ranges/"+publisher:
		status = http.StatusNotFound
	case r.URL.RawQuery != "" || len(body) != 0:
		status = http.StatusBadRequest
	case r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Probectl-Tenant") != "":
		status = http.StatusForbidden
	case r.Header.Get("Accept") != original.media:
		status = http.StatusNotAcceptable
	}
	if status != http.StatusOK {
		o.violations = append(o.violations, fmt.Sprintf("%s %s -> %d", r.Method, r.URL.RequestURI(), status))
		w.WriteHeader(status)
		return
	}
	if o.fault == "unavailable" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	document := original.body
	if o.fault == "truncated" && publisher == "aws" {
		document = document[:len(document)/2]
	}
	w.Header().Set("Content-Type", original.media)
	_, _ = w.Write(document)
}

func (o *rangeOrigin) set(generation int, fault string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.generation, o.fault = generation, fault
}

func (o *rangeOrigin) seen() (requests, violations []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.requests), slices.Clone(o.violations)
}

// fetch runs the shipped CLI binary's explicit bulk refresh against the
// mirror, with an empty environment: no proxy, no API URL and no token.
func (o *rangeOrigin) fetch(t *testing.T, binary, cache string, trusted bool) (string, error) {
	t.Helper()
	args := []string{"--json", "opendata", "fetch-ranges", "--publishers", strings.Join(rangePublishers(), ","),
		"--output", cache, "--mirror", o.base, "--max-age", "1h", "--timeout", "20s"}
	if trusted {
		args = append(args, "--ca-file", o.caFile)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = []string{"HOME=" + filepath.Dir(cache)}
	out, err := command.CombinedOutput()
	return string(out), err
}

func rangePublishers() []string {
	publishers := make([]string, 0, 9)
	for publisher := range rangeOriginals(1) {
		publishers = append(publishers, publisher)
	}
	slices.Sort(publishers)
	return publishers
}

type openDataSourceHealth struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	AUP    struct {
		License        string `json:"license"`
		URL            string `json:"url"`
		Redistribution string `json:"redistribution"`
		CommercialUse  string `json:"commercial_use"`
	} `json:"aup"`
}

// openDataHealth reads one source from the tenant-visible provenance and
// health matrix.
func openDataHealth(t *testing.T, st *shipped.Stack, lane *nativeLane, name string) openDataSourceHealth {
	t.Helper()
	var status struct {
		Enabled bool                   `json:"open_data_enabled"`
		Sources []openDataSourceHealth `json:"open_data_sources"`
	}
	lane.do(t, st, http.MethodGet, "/v1/threat/intel/status", nil, &status, http.StatusOK)
	for _, source := range status.Sources {
		if source.Name == name {
			return source
		}
	}
	t.Fatalf("%s cannot see the %s source in the provenance matrix: %+v", lane.name, name, status)
	return openDataSourceHealth{}
}

// openDataLookup reads one address through the API and the shipped CLI and
// requires the same answer from both.
func openDataLookup(t *testing.T, st *shipped.Stack, lane *nativeLane, address string) opendata.Enrichment {
	t.Helper()
	var fromAPI, fromCLI opendata.Enrichment
	lane.do(t, st, http.MethodGet, "/v1/opendata/enrichment?ip="+address, nil, &fromAPI, http.StatusOK)
	st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.apiToken}, &fromCLI, "opendata", "enrich", "--query", "ip="+address)
	if fromAPI.IP != address || !reflect.DeepEqual(fromAPI, fromCLI) {
		t.Fatalf("%s: the CLI and API disagree about %s:\napi %+v\ncli %+v", lane.name, address, fromAPI, fromCLI)
	}
	return fromAPI
}

func publishedSource(t *testing.T, enrichment opendata.Enrichment, publisher string) opendata.ServiceRangeStatus {
	t.Helper()
	for _, source := range enrichment.Services {
		if source.Publisher == publisher {
			return source
		}
	}
	t.Fatalf("no %s source for %s: %+v", publisher, enrichment.IP, enrichment.Services)
	return opendata.ServiceRangeStatus{}
}

func openDataPlan(at time.Time) flow.QueryPlan {
	plan := nativeGoldenPlan(0, at, []string{"src_addr", "dst_addr", "src_port", "src_country",
		"dst_service", "dst_service_region", "dst_service_provider", "dst_service_status"})
	plan.DataSeries, plan.Filter = "raw", nil
	return plan
}

func openDataIPFIX(t *testing.T, source, destination netip.Addr, port uint16, at time.Time, amount uint32) []byte {
	t.Helper()
	fields := [...]uint16{8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 1, 4, 2, 4}
	template := nativeWire(t, uint16(256), uint16(len(fields)/2), fields)
	record := nativeWire(t, source.As4(), destination.As4(), port, uint16(443), uint8(6), amount, uint32(7))
	size, seconds := 24+len(template)+len(record), at.Unix()
	if size > math.MaxUint16 || seconds < 0 || seconds > math.MaxUint32 {
		t.Fatal("the observation does not fit the IPFIX packet")
	}
	body := nativeWire(t, uint16(10), uint16(size), uint32(seconds), uint32(port), uint32(36),
		uint16(2), uint16(4+len(template)), template)
	return append(body, nativeWire(t, uint16(256), uint16(4+len(record)), record)...)
}

// openDataSender is one tenant's exporter: it writes IPFIX to that tenant's
// shipped collector and reads the result back through the tenant's own API.
type openDataSender struct {
	lane                *nativeLane
	socket              net.Conn
	source, destination netip.Addr
	at                  time.Time
	amount              uint32
	offset              uint16 // keeps the two tenants' source ports disjoint
}

// observe exports one observation per poll, each with its own source port in
// [base, base+500), until a stored raw row of that band satisfies accept, and
// returns that row's port. The service labels are attached synchronously at
// ingest; the allocation country warms asynchronously, so an early observation
// of a band can be stored before its address is in the flow cache.
func (s *openDataSender) observe(t *testing.T, st *shipped.Stack, base uint16, what string, accept func(map[string]string) bool) string {
	t.Helper()
	base += s.offset
	next, selected := base, ""
	shipped.Await(t, s.lane.name+": "+what, 45*time.Second, func() bool {
		result, ok := openDataQuery(t, st, s.lane, openDataPlan(s.at))
		if !ok {
			return false
		}
		for _, row := range result.Rows {
			port, err := strconv.ParseUint(row.Group["src_port"], 10, 16)
			if err != nil || row.Group["src_addr"] != s.source.String() || row.Group["dst_addr"] != s.destination.String() {
				t.Fatalf("%s holds a row it never exported: %v", s.lane.name, row.Group)
			}
			if uint16(port) >= base && uint16(port) < base+500 && accept(row.Group) {
				selected = row.Group["src_port"]
				return true
			}
		}
		if next >= base+500 {
			t.Fatalf("%s: 500 observations were stored without %s", s.lane.name, what)
		}
		frame := openDataIPFIX(t, s.source, s.destination, next, s.at, s.amount)
		if n, err := s.socket.Write(frame); err != nil || n != len(frame) {
			t.Fatal("write the IPFIX observation", n, err)
		}
		next++
		return false
	})
	return selected
}

// openDataQuery runs plan through the API as lane. The store refuses a read
// whose group count changed underneath it, which a read overlapping an insert
// can do; the API reports that as 503 "unavailable" and the caller retries. ok
// is false for exactly that answer. Anything else unexpected fails the test.
func openDataQuery(t *testing.T, st *shipped.Stack, lane *nativeLane, plan flow.QueryPlan) (flowstore.PlanResult, bool) {
	t.Helper()
	code, raw := st.Do(t, lane.cookie, http.MethodPost, "/v1/explorer/query", map[string]any{"source": "flow", "flow": plan})
	if code == http.StatusServiceUnavailable && strings.Contains(string(raw), "flow record query is temporarily unavailable") {
		return flowstore.PlanResult{}, false
	}
	var result struct {
		Flow flowstore.PlanResult `json:"flow"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &result) != nil {
		t.Fatalf("%s: flow query answered %d: %.400s", lane.name, code, raw)
	}
	if result.Flow.Source != plan.DataSeries || result.Flow.Coverage == nil || !result.Flow.Coverage.CompleteInputs {
		t.Fatalf("%s: the %s series did not provide complete original rows", lane.name, plan.DataSeries)
	}
	return result.Flow, true
}

// openDataRows runs one plan through the API and the shipped CLI as lane and
// requires identical rows from both.
func openDataRows(t *testing.T, st *shipped.Stack, lane *nativeLane, plan flow.QueryPlan) flowstore.PlanResult {
	t.Helper()
	var result flowstore.PlanResult
	shipped.Await(t, lane.name+": a "+plan.DataSeries+" flow query through the API and the CLI", 20*time.Second, func() bool {
		var ok bool
		if result, ok = openDataQuery(t, st, lane, plan); !ok {
			return false
		}
		stdout, stderr, code := st.CLI(map[string]string{"PROBECTL_API_TOKEN": lane.apiToken}, "explorer", "query",
			"--body-file", st.SecretFile(t, map[string]any{"source": "flow", "flow": plan}))
		if code != 0 && strings.Contains(stderr+stdout, "flow record query is temporarily unavailable") {
			return false
		}
		var cli struct {
			Flow flowstore.PlanResult `json:"flow"`
		}
		if code != 0 || json.Unmarshal([]byte(stdout), &cli) != nil || cli.Flow.Source != plan.DataSeries || !reflect.DeepEqual(cli.Flow.Rows, result.Rows) {
			t.Fatalf("%s %s: the CLI returned different rows than the API (exit %d): %.300s", lane.name, plan.DataSeries, code, stderr)
		}
		return true
	})
	return result
}

// The receipt for open-data enrichment end to end, in three parts.
//
// Connector and lifecycle: the shipped CLI's bulk refresh reads nine publisher
// documents from an operator-hosted HTTPS mirror on a non-loopback interface,
// trusted only through --ca-file. The control plane reads the resulting local
// cache and never contacts the mirror. A changed document reaches new flows
// after the next refresh; a failed, malformed or unreachable refresh leaves
// the previous cache byte-identical with its original fetch clock; a cache
// past its freshness window stops labeling instead of serving stale labels.
//
// Real senders: two tenants' shipped flow collectors receive IPFIX and publish
// through Kafka to the control plane, which attaches allocation country and
// published service labels at ingest.
//
// Raw and retained: every assertion on stored flows holds on the raw table and
// on the hourly retained table, through the API and the CLI, and in ClickHouse
// itself under each tenant's row policy. A sibling tenant reads none of it.
func TestShippedOpenDataEnrichmentFromMirrorToRetainedTenantFlows(t *testing.T) {
	origin, stopOrigin := startRangeOrigin(t)
	work := t.TempDir()
	cache := filepath.Join(work, "service-ranges.json")
	registries := filepath.Join(work, "rir")
	if err := os.Mkdir(registries, 0o700); err != nil {
		t.Fatal(err)
	}
	// Delegated-extended statistics rows in the registries' documented format.
	for name, rows := range map[string]string{
		"delegated-arin-extended-20261201":  "2|arin|20261201|1|19700101|20261201|+0000\narin|*|ipv4|*|1|summary\narin|US|ipv4|8.8.8.0|256|19921201|allocated|fixture-arin\n",
		"delegated-apnic-extended-20261201": "2|apnic|20261201|1|19830613|20261130|+1000\napnic|*|ipv4|*|1|summary\napnic|AU|ipv4|1.0.0.0|256|20110811|assigned|fixture-apnic\n",
	} {
		if err := os.WriteFile(filepath.Join(registries, name), []byte(rows), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	geo, err := filepath.Abs(filepath.Join("..", "opendata", "testdata", "geoip-test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	st := shipped.Start(t, shipped.Options{Name: "opendata-enrichment", TenantBand: 4, Env: map[string]string{
		"PROBECTL_FLOW_ENRICH_SERVICE_FILE":    cache,
		"PROBECTL_FLOW_ENRICH_SERVICE_MAX_AGE": "1h",
		"PROBECTL_FLOW_ENRICH_GEOIP_DB":        geo,
		"PROBECTL_FLOW_ENRICH_RIR_DIR":         registries,
	}})
	operator := st.OnboardOperator(t, "root@msp-opendata.example")
	run := "opendata-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := [...]*nativeLane{{name: "red"}, {name: "blue"}}
	at := time.Now().UTC().Truncate(time.Second)
	// Red talks from a geolocated, ARIN-allocated address to the mirrored AWS
	// S3 range; blue from an APNIC-assigned address to the Cloudflare range.
	senders := [2]*openDataSender{
		{source: netip.MustParseAddr("8.8.8.8"), destination: netip.MustParseAddr("192.0.2.10"), amount: 1100},
		{source: netip.MustParseAddr("1.0.0.1"), destination: netip.MustParseAddr("198.51.100.20"), amount: 2300, offset: 500},
	}
	countries := [2]string{"US", "AU"}
	for i, lane := range lanes {
		lane.provision(t, st, operator, run)
		socket, err := net.DialTimeout("udp", lane.listeners["IPFIX"], 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		senders[i].lane, senders[i].socket, senders[i].at = lane, socket, at
	}
	unauthenticated, err := http.NewRequestWithContext(t.Context(), http.MethodGet, st.BaseURL+"/v1/opendata/enrichment?ip=192.0.2.10", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := st.Client().Do(unauthenticated)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated enrichment lookup answered %d", response.StatusCode)
	}

	// Before the first refresh: the configured cache does not exist. The
	// source is visibly unavailable, flows still arrive and stay unlabeled,
	// and the control plane has not gone looking for the data itself.
	var ports [2][]string
	for i, lane := range lanes {
		if source := openDataHealth(t, st, lane, "published-service-range-file"); source.Status != "unavailable" {
			t.Fatalf("%s: a missing range cache reads %q", lane.name, source.Status)
		}
		lookup := openDataLookup(t, st, lane, senders[i].destination.String())
		if len(lookup.Services) != 1 || lookup.Services[0].Status != "unavailable" || len(lookup.Services[0].Matches) != 0 {
			t.Fatalf("%s: a missing range cache still attributes an address: %+v", lane.name, lookup.Services)
		}
		ports[i] = append(ports[i], senders[i].observe(t, st, 40000, "an unlabeled flow while the cache is missing", func(group map[string]string) bool {
			if group["dst_service_status"] != "unknown" || group["dst_service"] != "" {
				t.Fatalf("%s labeled a flow without a range cache: %v", lane.name, group)
			}
			return true
		}))
	}
	if requests, _ := origin.seen(); len(requests) != 0 {
		t.Fatalf("the control plane contacted the mirror on its own: %v", requests)
	}

	// First refresh. Without the mirror's CA the handshake is refused and no
	// cache appears; with it, each document is requested exactly once.
	probectl := st.Binary(t, "probectl")
	if out, err := origin.fetch(t, probectl, cache, false); err == nil {
		t.Fatalf("a refresh from a mirror with an untrusted certificate succeeded: %s", out)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("a refused refresh left a cache behind", err)
	}
	if requests, _ := origin.seen(); len(requests) != 0 {
		t.Fatalf("a request reached the mirror over an unverified channel: %v", requests)
	}
	started := time.Now().Add(-time.Second)
	if out, err := origin.fetch(t, probectl, cache, true); err != nil {
		t.Fatalf("first refresh: %v: %s", err, out)
	}
	firstFetch := [2]time.Time{started, time.Now().Add(time.Second)}
	requests, violations := origin.seen()
	slices.Sort(requests)
	want := make([]string, 0, 9)
	for _, publisher := range rangePublishers() {
		want = append(want, "GET /ranges/"+publisher)
	}
	if len(violations) != 0 || !slices.Equal(requests, want) {
		t.Fatalf("the refresh did not make exactly one clean request per document:\nrequests %v\nviolations %v", requests, violations)
	}
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("the refreshed cache is not an owner-only file", err)
	}

	// The control plane imports the cache on restart and serves it without a
	// single further request to the mirror.
	st.RestartControl(t, "opendata-generation-1", nil)
	generation := func(number int, window [2]time.Time) time.Time {
		t.Helper()
		original := rangeOriginals(number)
		var fetched time.Time
		for i, lane := range lanes {
			if source := openDataHealth(t, st, lane, "published-service-range-file"); source.Status != "ok" ||
				source.AUP.License == "" || source.AUP.Redistribution == "" || source.AUP.CommercialUse != "unknown" {
				t.Fatalf("%s: the range source's health or terms are not visible: %+v", lane.name, source)
			}
			lookup := openDataLookup(t, st, lane, "192.0.2.10")
			if len(lookup.Services) != len(original) {
				t.Fatalf("%s sees %d publisher sources, want %d", lane.name, len(lookup.Services), len(original))
			}
			for publisher, document := range original {
				source := publishedSource(t, lookup, publisher)
				if source.Digest != hex.EncodeToString(crypto.Hash(document.body)) || source.TermsURL == "" || source.Version == "" ||
					source.FetchedAt.Before(window[0]) || source.FetchedAt.After(window[1]) || !source.ValidUntil.Equal(source.FetchedAt.Add(time.Hour)) {
					t.Fatalf("%s: %s lost its original bytes, clocks or terms: %+v", lane.name, publisher, source)
				}
			}
			aws := publishedSource(t, lookup, "aws")
			region := []string{"us-east-1", "eu-west-1"}[number-1]
			if aws.Status != "matched" || aws.Version != "176454720"+strconv.Itoa(number) || !slices.Equal(aws.Matches, []opendata.ServiceRangeMatch{
				{Prefix: "192.0.2.0/24", Service: "AMAZON", Region: "GLOBAL"},
				{Prefix: "192.0.2.0/25", Service: "EC2", Region: region},
				{Prefix: "192.0.2.0/25", Service: "S3", Region: region},
			}) {
				t.Fatalf("%s: generation %d AWS candidates are wrong: %+v", lane.name, number, aws)
			}
			if cloudflare := publishedSource(t, lookup, "cloudflare"); cloudflare.Status != "unmatched" || len(cloudflare.Matches) != 0 {
				t.Fatalf("%s: Cloudflare claimed an AWS address: %+v", lane.name, cloudflare)
			}
			other := openDataLookup(t, st, lane, "198.51.100.20")
			if cloudflare := publishedSource(t, other, "cloudflare"); cloudflare.Status != "matched" || cloudflare.Version != "qa-cloudflare-revision-2" ||
				!slices.Equal(cloudflare.Matches, []opendata.ServiceRangeMatch{{Prefix: "198.51.100.0/25", Service: "Cloudflare"}}) {
				t.Fatalf("%s: Cloudflare candidates are wrong: %+v", lane.name, cloudflare)
			}
			// The address a tenant talks from: allocation and location, each
			// traced to its dataset and that dataset's terms.
			origins := openDataLookup(t, st, lane, senders[i].source.String())
			provenance := map[string]opendata.Provenance{}
			for _, source := range origins.Sources {
				provenance[source.Source] = source
			}
			if origins.CountryCode != countries[i] || origins.RIR != []string{"arin", "apnic"}[i] ||
				origins.AllocationStatus != []string{"allocated", "assigned"}[i] || origins.AllocationDate != []string{"19921201", "20110811"}[i] ||
				provenance["rir-stats"].License == "" || !slices.Contains(provenance["rir-stats"].Fields, "rir") {
				t.Fatalf("%s lost the allocation context or its provenance: %+v", lane.name, origins)
			}
			if i == 0 && (origins.City != "Mountain View" || provenance["maxmind-geolite2"].Attribution == "" ||
				!slices.Contains(provenance["maxmind-geolite2"].Fields, "country_code")) {
				t.Fatalf("%s lost the location context or its attribution: %+v", lane.name, origins)
			}
			fetched = aws.FetchedAt
		}
		return fetched
	}
	generation(1, firstFetch)
	labeled := func(i int, region string) func(map[string]string) bool {
		return func(group map[string]string) bool {
			wantService := [2][4]string{{"S3", region, "aws", "known"}, {"Cloudflare", "", "cloudflare", "known"}}[i]
			got := [4]string{group["dst_service"], group["dst_service_region"], group["dst_service_provider"], group["dst_service_status"]}
			if got != wantService {
				t.Fatalf("%s: a flow stored after the refresh carries %v, want %v", lanes[i].name, got, wantService)
			}
			return group["src_country"] == countries[i]
		}
	}
	for i := range lanes {
		ports[i] = append(ports[i], senders[i].observe(t, st, 41000, "a flow labeled from generation 1", labeled(i, "us-east-1")))
	}
	if after, _ := origin.seen(); len(after) != 9 {
		t.Fatalf("serving lookups and labeling flows refetched from the mirror: %v", after)
	}

	// Refresh on change: the mirror now holds generation 2.
	origin.set(2, "")
	started = time.Now().Add(-time.Second)
	if out, err := origin.fetch(t, probectl, cache, true); err != nil {
		t.Fatalf("second refresh: %v: %s", err, out)
	}
	secondFetch := [2]time.Time{started, time.Now().Add(time.Second)}
	st.RestartControl(t, "opendata-generation-2", nil)
	fetchedAt := generation(2, secondFetch)
	for i := range lanes {
		ports[i] = append(ports[i], senders[i].observe(t, st, 42000, "a flow labeled from generation 2", labeled(i, "eu-west-1")))
	}

	// Upstream trouble, three ways: the mirror answers 503, then serves half a
	// document, then is gone. Each refresh fails and the cache keeps its bytes.
	good, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"unavailable", "truncated", "down"} {
		if fault == "down" {
			stopOrigin()
		} else {
			origin.set(2, fault)
		}
		out, err := origin.fetch(t, probectl, cache, true)
		if err == nil || !strings.Contains(out, "fetch-ranges:") {
			t.Fatalf("a refresh from a mirror that is %s succeeded: %s", fault, out)
		}
		kept, err := os.ReadFile(cache)
		if err != nil || !bytes.Equal(kept, good) {
			t.Fatalf("a refresh from a mirror that is %s changed the cache", fault)
		}
		leftovers, err := filepath.Glob(filepath.Join(work, ".probectl-service-ranges-*"))
		if err != nil || len(leftovers) != 0 {
			t.Fatalf("a failed refresh left a partial file: %v", leftovers)
		}
	}
	// With the mirror gone the control plane restarts on the last good cache:
	// same documents, and the original fetch time, not a renewed one.
	st.RestartControl(t, "opendata-mirror-down", nil)
	if kept := generation(2, secondFetch); !kept.Equal(fetchedAt) {
		t.Fatalf("a failed refresh or a restart renewed the original fetch time: %s, was %s", kept, fetchedAt)
	}
	for i := range lanes {
		ports[i] = append(ports[i], senders[i].observe(t, st, 43000, "a flow labeled from the last good cache", labeled(i, "eu-west-1")))
	}

	// Raw and retained. Each tenant's four observations keep the labels of the
	// generation that was current when they arrived: a refresh never rewrites
	// history. A sibling tenant reads none of them.
	regions := [4]string{"", "us-east-1", "eu-west-1", "eu-west-1"}
	var plans [2]flow.QueryPlan
	for i, lane := range lanes {
		plan := openDataPlan(at)
		plan.Filter = &flow.QueryFilterGroup{Conditions: []flow.QueryPredicate{{Field: "src_port", Op: flow.QueryIn, Values: ports[i]}}}
		plans[i] = plan
		for _, series := range []string{"raw", "rollup"} {
			plan.DataSeries = series
			result := openDataRows(t, st, lane, plan)
			if len(result.Rows) != 4 || result.Totals["bytes:total"] != strconv.FormatUint(4*uint64(senders[i].amount), 10) ||
				result.Totals["packets:total"] != "28" || result.Totals["flows:total"] != "4" {
				t.Fatalf("%s %s lost or multiplied an observation: %v", lane.name, series, result)
			}
			for _, row := range result.Rows {
				index := slices.Index(ports[i], row.Group["src_port"])
				if index < 0 {
					t.Fatalf("%s %s returned a row outside its selection: %v", lane.name, series, row.Group)
				}
				wantGroup := map[string]string{
					"src_addr": senders[i].source.String(), "dst_addr": senders[i].destination.String(), "src_port": ports[i][index],
					"src_country": countries[i], "dst_service": "", "dst_service_region": "", "dst_service_provider": "", "dst_service_status": "unknown",
				}
				if index > 0 {
					wantGroup["dst_service"], wantGroup["dst_service_provider"], wantGroup["dst_service_status"] = []string{"S3", "Cloudflare"}[i], []string{"aws", "cloudflare"}[i], "known"
					if i == 0 {
						wantGroup["dst_service_region"] = regions[index]
					}
				}
				// The first observation predates the address cache as well as
				// the range cache, so its country is whatever was known then.
				if index == 0 {
					wantGroup["src_country"] = row.Group["src_country"]
				}
				if !reflect.DeepEqual(row.Group, wantGroup) || row.Metrics["bytes:total"] != strconv.FormatUint(uint64(senders[i].amount), 10) ||
					row.Metrics["packets:total"] != "7" || row.Metrics["flows:total"] != "1" {
					t.Fatalf("%s %s observation %d reads %v %v, want %v", lane.name, series, index, row.Group, row.Metrics, wantGroup)
				}
			}
			for _, foreign := range []flow.QueryPredicate{
				{Field: "dst_addr", Op: flow.QueryIn, Values: []string{senders[1-i].destination.String()}},
				{Field: "dst_service", Op: flow.QueryIn, Values: []string{[]string{"S3", "Cloudflare"}[1-i]}},
				{Field: "src_port", Op: flow.QueryIn, Values: ports[1-i]},
			} {
				sibling := plan
				sibling.Filter = &flow.QueryFilterGroup{Conditions: []flow.QueryPredicate{foreign}}
				if selection := openDataRows(t, st, lane, sibling); len(selection.Rows) != 0 || selection.Totals["flows:total"] != "0" {
					t.Fatalf("%s %s read the sibling's enriched flows by %s", lane.name, series, foreign.Field)
				}
			}
			// A tenant named in a header is not the caller's tenant.
			shipped.Await(t, lane.name+": a query that names the sibling tenant in a header", 20*time.Second, func() bool {
				rows, ok := openDataRowsAs(t, st, lane, lanes[1-i].id, plan)
				if ok && !reflect.DeepEqual(rows, result.Rows) {
					t.Fatalf("%s %s: naming the sibling tenant in a header changed the answer", lane.name, series)
				}
				return ok
			})
		}
		// The same facts in ClickHouse itself, as the reader login under this
		// tenant's row policy: both tables hold the labeled rows with their
		// per-flow evidence, and none of the sibling's.
		label, siblingLabel := []string{"S3", "Cloudflare"}[i], []string{"S3", "Cloudflare"}[1-i]
		for _, table := range []string{"probectl_flows", "probectl_flow_rollups_hour"} {
			own := shipped.ReaderCount(t, table+" FINAL WHERE dst_service='"+label+"' AND dst_service_status='known' AND service_classified_at!='' AND position(service_evidence,'"+senders[i].destination.String()+"')=0 AND position(service_evidence,'\"publisher\":\""+[]string{"aws", "cloudflare"}[i]+"\"')>0 AND src_port IN ("+strings.Join(ports[i][1:], ",")+")", lane.id)
			if own != 3 {
				t.Fatalf("%s: %s holds %d labeled rows with their evidence, want 3", lane.name, table, own)
			}
			if foreign := shipped.ReaderCount(t, table+" FINAL WHERE dst_service='"+siblingLabel+"' OR dst_addr='"+senders[1-i].destination.String()+"'", lane.id); foreign != 0 {
				t.Fatalf("%s: %s exposes %d of the sibling's rows", lane.name, table, foreign)
			}
		}
	}

	// The console: each tenant's saved view of its retained flows, and the
	// source inspector, in both themes.
	for i, lane := range lanes {
		plan := plans[i]
		plan.DataSeries = "rollup"
		var saved flow.SavedQueryView
		lane.do(t, st, http.MethodPost, "/v1/explorer/flow-views", map[string]any{"definition": flow.QueryViewDefinition{
			Name: "Published services " + lane.name, Visibility: "private", Time: flow.QueryViewTime{Mode: "absolute"}, Plan: plan,
		}}, &saved, http.StatusCreated)
		lanes[1-i].do(t, st, http.MethodGet, "/v1/explorer/flow-views/"+saved.ID, nil, nil, http.StatusNotFound)
		theme := []string{"light", "dark"}[i]
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: st.BaseURL + "/ui/explore?flow_view=" + saved.ID, Theme: theme, Accessibility: true, TimeoutMs: 60000,
			Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile, Expect: []string{"Native flow query"},
			Steps: []testsupport.RenderStep{{
				Click: "Run flow query", ExpectWithin: `table:has(caption:text-is("Exact flow details"))`,
				Expect: []string{"dst_addr: " + senders[i].destination.String(), "dst_service: " + []string{"S3", "Cloudflare"}[i],
					"dst_service_provider: " + []string{"aws", "cloudflare"}[i], "src_country: " + countries[i]},
				Absent: []string{senders[1-i].destination.String(), senders[1-i].source.String(), "dst_service: " + []string{"S3", "Cloudflare"}[1-i]},
			}},
		})
		candidates := []string{"aws · matched (3 candidates)", "cloudflare · matched (1 candidate)"}[i]
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: st.BaseURL + "/ui/explore?native_flow=1", Theme: []string{"dark", "light"}[i], Accessibility: true, TimeoutMs: 60000,
			Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile, Expect: []string{"Published service sources · preview"},
			Steps: []testsupport.RenderStep{
				{Fill: "[data-service-sources] label:text-is('Address for service sources') + div input", Value: senders[i].destination.String()},
				{Click: "Look up service sources", Within: "[data-service-sources]", Expect: []string{candidates}},
				{Click: candidates, Within: "[data-service-sources]", ExpectWithin: "[data-service-sources]",
					Expect: []string{[]string{"S3", "Cloudflare"}[i], "Original fetch time", "Original body digest",
						[]string{"1764547202", "qa-cloudflare-revision-2"}[i]}},
			},
		})
	}

	// Past its freshness window the cache stops labeling: the mirror is still
	// gone, and an expired list is reported stale with its original clocks
	// rather than served as if it were current. Telemetry keeps flowing.
	shipped.Await(t, "the last good cache to age past a five-second window", time.Minute, func() bool { return time.Since(fetchedAt) > 6*time.Second })
	st.RestartControl(t, "opendata-expired", map[string]string{"PROBECTL_FLOW_ENRICH_SERVICE_MAX_AGE": "5s"})
	for i, lane := range lanes {
		if source := openDataHealth(t, st, lane, "published-service-range-file"); source.Status != "unavailable" {
			t.Fatalf("%s: an expired range cache reads %q", lane.name, source.Status)
		}
		lookup := openDataLookup(t, st, lane, senders[i].destination.String())
		for _, source := range lookup.Services {
			if source.Status != "stale" || len(source.Matches) != 0 || !source.ValidUntil.Equal(source.FetchedAt.Add(5*time.Second)) || source.Digest == "" {
				t.Fatalf("%s: an expired %s list still attributes, or lost its clocks: %+v", lane.name, source.Publisher, source)
			}
		}
		if aws := publishedSource(t, lookup, "aws"); !aws.FetchedAt.Equal(fetchedAt) {
			t.Fatalf("%s: expiry changed the original fetch time", lane.name)
		}
		expired := senders[i].observe(t, st, 44000, "an unlabeled flow after the cache expired", func(group map[string]string) bool {
			if group["dst_service_status"] != "unknown" || group["dst_service"] != "" {
				t.Fatalf("%s labeled a flow from an expired cache: %v", lane.name, group)
			}
			return true
		})
		// The earlier flows keep the labels they were stored with.
		for _, series := range []string{"raw", "rollup"} {
			plan := plans[i]
			plan.DataSeries = series
			plan.Filter = &flow.QueryFilterGroup{Conditions: []flow.QueryPredicate{{Field: "src_port", Op: flow.QueryIn, Values: append(slices.Clone(ports[i]), expired)}}}
			known := 0
			result := openDataRows(t, st, lane, plan)
			for _, row := range result.Rows {
				if row.Group["dst_service_status"] == "known" {
					known++
				}
			}
			if len(result.Rows) != 5 || known != 3 {
				t.Fatalf("%s %s: expiry rewrote stored labels: %v", lane.name, series, result.Rows)
			}
		}
	}
	if requests, violations := origin.seen(); len(violations) != 0 || len(requests) != 9+9+1+9 {
		// Two complete refreshes, one stopped at its first 503, and one that
		// read all nine documents before rejecting the truncated one.
		t.Fatalf("the mirror saw %d requests, want 28, or a contract violation: %v", len(requests), violations)
	}
}

// openDataRowsAs runs plan with lane's session while naming another tenant in
// the tenant header. ok is false when the store asks for a retry.
func openDataRowsAs(t *testing.T, st *shipped.Stack, lane *nativeLane, tenant string, plan flow.QueryPlan) ([]flowstore.PlanRow, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"source": "flow", "flow": plan})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, st.BaseURL+"/v1/explorer/query", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Probectl-Tenant", tenant)
	request.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: lane.cookie})
	response, err := st.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(raw), "flow record query is temporarily unavailable") {
		return nil, false
	}
	var result struct {
		Flow flowstore.PlanResult `json:"flow"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(raw, &result) != nil {
		t.Fatalf("%s: a query naming another tenant in a header answered %d", lane.name, response.StatusCode)
	}
	return result.Flow.Rows, true
}
