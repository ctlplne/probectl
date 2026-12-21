// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package threat_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
	"github.com/ctlplne/probectl/internal/threat"
)

// resolverLane is one tenant whose resolver host runs the shipped
// `probectl dnstap listen --lookups`.
type resolverLane struct {
	name, slug, id, cookie, agent string
	socket, log                   string
}

func (l *resolverLane) do(t *testing.T, stack *shipped.Stack, method, path string, body, out any, want int) {
	t.Helper()
	code, raw := stack.Do(t, l.cookie, method, path, body)
	if code != want {
		// Registration bodies carry one-time tokens: never print them.
		t.Fatalf("%s %s %s returned %d, want %d", l.name, method, path, code, want)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		t.Fatalf("%s %s %s did not return the expected JSON", l.name, method, path)
	}
}

// enrollResolver follows docs/resolver-dnstap.md: a context and a device for
// the resolver, an entity evidence identity, the dns_resolver source
// assignment, then the shipped listener on the resolver's socket.
func (l *resolverLane) enrollResolver(t *testing.T, stack *shipped.Stack) {
	t.Helper()
	var context struct {
		ID string `json:"context_id"`
	}
	l.do(t, stack, http.MethodPost, "/v1/entity-contexts", map[string]string{"site_label": l.name + " site", "vrf_label": l.name + " vrf"}, &context, http.StatusCreated)
	var device struct{ ID string }
	l.do(t, stack, http.MethodPost, "/v1/entities", map[string]string{"context_id": context.ID, "kind": "device", "label": l.name + " resolver"}, &device, http.StatusCreated)
	// The evidence certificate is an extra credential of an enrolled agent,
	// here the one on the resolver host.
	l.agent = uuid.NewString()
	stack.EnrollAgent(t, l.id, l.agent, "resolver-"+l.slug)
	var token struct{ Token string }
	l.do(t, stack, http.MethodPost, "/v1/agents/enroll-tokens", map[string]any{"agent_id": l.agent, "name": l.slug + "-evidence", "ttl_seconds": 600}, &token, http.StatusCreated)
	csr, key, err := crypto.CreateCSR(l.slug)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled struct {
		TenantID string `json:"tenant_id"`
		AgentID  string `json:"agent_id"`
		SVID     *struct {
			CertPEM  string `json:"cert_pem"`
			SPIFFEID string `json:"spiffe_id"`
		} `json:"svid"`
	}
	l.do(t, stack, http.MethodPost, "/v1/collectors/register", map[string]string{"token": token.Token, "plane": "entity", "hostname": l.slug, "csr_pem": string(csr)}, &enrolled, http.StatusCreated)
	if enrolled.TenantID != l.id || enrolled.AgentID != l.agent || enrolled.SVID == nil || enrolled.SVID.SPIFFEID != crypto.EntitySPIFFEID(l.id, l.agent) {
		t.Fatalf("%s: the resolver evidence identity does not name its tenant and agent", l.name)
	}
	l.do(t, stack, http.MethodPut, "/v1/entity-source-contexts", map[string]string{"agent_id": l.agent, "source_kind": "dns_resolver",
		"source_ref": "lab-resolver", "context_id": context.ID, "anchor_entity_id": device.ID}, nil, http.StatusOK)
	dir, err := os.MkdirTemp("", "dt") // unix socket paths stay under macOS's 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	files := map[string][]byte{"cert.pem": []byte(enrolled.SVID.CertPEM), "key.pem": key}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l.socket = filepath.Join(dir, "d.sock")
	l.log = stack.StartProcess(t, "dnstap-"+l.name, stack.Binary(t, "probectl"), []string{"dnstap", "listen",
		"--socket", l.socket, "--source", "lab-resolver", "--lookups", "--grace", "2s",
		"--evidence-addr", stack.AgentAddr, "--evidence-cert", filepath.Join(dir, "cert.pem"),
		"--evidence-key", filepath.Join(dir, "key.pem"), "--evidence-ca", stack.CAFile, "--evidence-server-name", "localhost"}, nil)
	shipped.Await(t, l.name+" listener opened the resolver socket", 20*time.Second, func() bool {
		_, err := os.Stat(l.socket)
		return err == nil
	})
}

// stream writes what the resolver writes to the socket: client responses to
// names, answered at at, as a one-way Frame Streams stream.
func (l *resolverLane) stream(t *testing.T, at time.Time, queries map[netip.Addr][]string) {
	t.Helper()
	control := func(kind uint32, withType bool) []byte {
		body := binary.BigEndian.AppendUint32(nil, kind)
		if withType {
			body = binary.BigEndian.AppendUint32(body, 1)
			body = binary.BigEndian.AppendUint32(body, uint32(len("protobuf:dnstap.Dnstap")))
			body = append(body, "protobuf:dnstap.Dnstap"...)
		}
		return append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 0), uint32(len(body))), body...)
	}
	var out bytes.Buffer
	out.Write(control(2, true))
	for client, names := range queries {
		for _, name := range names {
			var reply dns.Msg
			reply.SetQuestion(dns.Fqdn(name), dns.TypeA)
			reply.Response, reply.Rcode = true, dns.RcodeNameError
			wire, err := reply.Pack()
			if err != nil {
				t.Fatal(err)
			}
			event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 6)
			event = protowire.AppendBytes(protowire.AppendTag(event, 4, protowire.BytesType), client.AsSlice())
			event = protowire.AppendVarint(protowire.AppendTag(event, 12, protowire.VarintType), uint64(at.Unix()))
			event = protowire.AppendFixed32(protowire.AppendTag(event, 13, protowire.Fixed32Type), uint32(at.Nanosecond()))
			event = protowire.AppendBytes(protowire.AppendTag(event, 14, protowire.BytesType), wire)
			body := protowire.AppendBytes(protowire.AppendTag(nil, 14, protowire.BytesType), event)
			body = protowire.AppendVarint(protowire.AppendTag(body, 15, protowire.VarintType), 1)
			out.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
		}
	}
	out.Write(control(3, false))
	conn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
}

type lookupReceipt struct {
	From       time.Time `json:"from"`
	Lookups    int       `json:"lookups"`
	Dropped    int       `json:"dropped_lookups"`
	DNSSignals *int      `json:"dns_signals"`
}

func (l *resolverLane) awaitLookupReceipt(t *testing.T) lookupReceipt {
	t.Helper()
	var got lookupReceipt
	shipped.Await(t, l.name+" lookup minute accepted by the control plane", 150*time.Second, func() bool {
		raw, err := os.ReadFile(l.log)
		if err != nil {
			return false
		}
		for _, line := range bytes.Split(raw, []byte("\n")) {
			var r lookupReceipt
			if json.Unmarshal(line, &r) == nil && r.DNSSignals != nil {
				got = r
				return true
			}
		}
		return false
	})
	return got
}

type resolverDetections struct {
	Running bool               `json:"detections_running"`
	Items   []threat.Detection `json:"items"`
}

// TestShippedResolverLookupsRaiseDNSDetectionsInTheirTenant (FX-48, F37): two
// tenants each run the shipped `probectl dnstap listen --lookups` beside their
// resolver. One resolver answers an infected client's generated names and
// tunnel queries; the other only ordinary browsing. Each listener reduces
// every lookup on the resolver host and sends its minute over the shipped
// mTLS evidence path: the infected tenant gets one DGA and one exfiltration
// detection on its incident, naming its resolver, read through the API, the
// CLI and the Security page in both themes, with no raw name anywhere; the
// sibling tenant gets none and cannot read them.
func TestShippedResolverLookupsRaiseDNSDetectionsInTheirTenant(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "ndr-dns-resolver", TenantBand: 4})
	operator := stack.OnboardOperator(t, "root@msp-ndr-dns.example")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	lanes := []*resolverLane{{name: "red"}, {name: "blue"}}
	for i, lane := range lanes {
		lane.slug = "ndr-dns-" + lane.name + "-" + run
		var tenant struct{ ID string }
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, lane.slug, "Resolver "+lane.name))
		lane.id = tenant.ID
		lane.cookie = stack.SignIn(t, lane.id, []string{"ada@acme.example", "bob@globex.example"}[i], "Resolver "+lane.name)
		lane.enrollResolver(t, stack)
	}
	// A minute counts only once its resolver's identity and assignment held
	// for all of it: begin in the next minute.
	time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + time.Second)))
	at := time.Now().UTC()
	infected, ordinary := netip.MustParseAddr("10.9.8.7"), netip.MustParseAddr("10.1.1.1")
	var generated, tunnel, browsing []string
	for i := range 22 {
		generated = append(generated, fmt.Sprintf("xq%dk7vz0my%dwt3hjb%dfp8c.rendezvous.example", i*7+13, i*31+5, i*17+3))
	}
	for i := range 36 {
		tunnel = append(tunnel, fmt.Sprintf("%s.%s.exfil.example.net", strings.Repeat(fmt.Sprintf("a%04x", i*977), 12), strings.Repeat("b", 60)))
	}
	for i := range 40 {
		browsing = append(browsing, fmt.Sprintf("www.site%d.example.org", i%5))
	}
	lanes[0].stream(t, at, map[netip.Addr][]string{infected: append(append([]string{}, generated...), tunnel...), ordinary: browsing})
	lanes[1].stream(t, at, map[netip.Addr][]string{ordinary: browsing})
	red, blue := lanes[0].awaitLookupReceipt(t), lanes[1].awaitLookupReceipt(t)
	if red.Lookups != 98 || red.Dropped != 0 || *red.DNSSignals != 2 || blue.Lookups != 40 || *blue.DNSSignals != 0 {
		t.Fatalf("lookup receipts: red %+v (signals %d), blue %+v (signals %d)", red, *red.DNSSignals, blue, *blue.DNSSignals)
	}

	var detections resolverDetections
	lanes[0].do(t, stack, http.MethodGet, "/v1/threat/detections", nil, &detections, http.StatusOK)
	byKind := map[string]threat.Detection{}
	for _, d := range detections.Items {
		byKind[d.Kind] = d
	}
	dga, exfil := byKind["ndr.dns_dga"], byKind["ndr.dns_exfil"]
	if len(detections.Items) != 2 || dga.Entity != infected.String() || dga.Confidence != 90 || dga.Source != "ndr-dns-dga-default" ||
		exfil.Entity != infected.String() || exfil.Confidence != 95 || exfil.Source != "ndr-dns-exfil-default" || dga.IncidentID == "" {
		t.Fatalf("the infected tenant's detections = %+v", detections.Items)
	}
	var inc incident.Incident
	lanes[0].do(t, stack, http.MethodGet, "/v1/incidents/"+dga.IncidentID, nil, &inc, http.StatusOK)
	evidence := map[string]map[string]string{}
	for _, sig := range inc.Signals {
		evidence[sig.Kind] = sig.Attributes
	}
	if inc.TenantID != lanes[0].id || evidence["ndr.dns_dga"]["dns.resolver.source_ref"] != "lab-resolver" ||
		evidence["ndr.dns_dga"]["dns.example"] != "rendezvous.example" || evidence["ndr.dns_exfil"]["dns.domain"] != "example.net" ||
		evidence["ndr.dns_exfil"]["dns.queries"] != "30" || evidence["ndr.dns_exfil"]["dns.resolver.source_ref"] != "lab-resolver" {
		t.Fatalf("incident evidence = %v", evidence)
	}
	raws := append(append([]string{}, generated...), tunnel...)
	noRawName := func(what string, body []byte) {
		t.Helper()
		for _, raw := range raws {
			if bytes.Contains(body, []byte(strings.SplitN(raw, ".", 2)[0])) {
				t.Fatalf("%s holds a raw label of %q", what, raw)
			}
		}
	}
	_, incidentBody := stack.Do(t, lanes[0].cookie, http.MethodGet, "/v1/incidents/"+dga.IncidentID, nil)
	noRawName("the incident", incidentBody)
	token := stack.APIToken(t, lanes[0].cookie, "threat.read")
	var cli json.RawMessage
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": token}, &cli, "threat", "detections")
	if !bytes.Contains(cli, []byte("ndr.dns_dga")) || !bytes.Contains(cli, []byte("ndr.dns_exfil")) {
		t.Fatalf("the CLI does not list the DNS detections: %s", cli)
	}
	noRawName("the CLI output", cli)

	var siblingView resolverDetections
	lanes[1].do(t, stack, http.MethodGet, "/v1/threat/detections", nil, &siblingView, http.StatusOK)
	if len(siblingView.Items) != 0 {
		t.Fatalf("ordinary browsing raised detections: %+v", siblingView.Items)
	}
	lanes[1].do(t, stack, http.MethodGet, "/v1/incidents/"+dga.IncidentID, nil, nil, http.StatusNotFound)

	page := testsupport.RenderSpec{
		URL: stack.BaseURL + "/ui/security", Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lanes[0].cookie}},
		TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
	}
	rawLabels := []string{generated[0][:12], "bbbbbbbbbbbb"}
	for _, theme := range []string{"light", "dark"} {
		table := page
		table.Theme, table.Accessibility = theme, true
		table.Expect = []string{"DGA-like DNS lookups", "DNS exfiltration pattern", infected.String(), "ndr-dns-dga-default"}
		table.Absent = rawLabels
		testsupport.RenderUI(t, table)
		// Each detection's detail, found by what it detected.
		for _, d := range []struct{ find, title, other, summary, shot string }{
			{"DGA", "DGA-like DNS lookups", "DNS exfiltration pattern", "look algorithmically generated (e.g. rendezvous.example)", "dga"},
			{"exfiltration", "DNS exfiltration pattern", "DGA-like DNS lookups", "unique-subdomain queries (4200 qname bytes) to *.example.net", "exfil"},
		} {
			detail := page
			detail.Theme, detail.Absent = theme, rawLabels
			detail.Steps = []testsupport.RenderStep{
				{Fill: `input[placeholder^="entity, indicator"]`, Value: d.find, Expect: []string{d.title}, Absent: []string{d.other}},
				{Click: "Details", Expect: []string{d.summary}},
			}
			detail.Expect = []string{d.title} // the page before the steps; the steps check the detail
			detail.ScreenshotName = "FX-48-F37-" + d.shot + "-detail-" + theme
			testsupport.RenderUI(t, detail)
		}
	}
}
