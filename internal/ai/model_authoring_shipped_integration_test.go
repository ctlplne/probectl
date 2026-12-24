// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package ai_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai/author"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

const (
	standInLocalName  = "standin-author"
	standInRemoteName = "standin-remote"
	standInRemoteHost = "llm.authoring-receipt.example"
	authoringSystem   = "You author probectl synthetic-test (canary) configs."
)

var (
	standInURL   = regexp.MustCompile(`https://[^\s,]+`)
	standInEmail = regexp.MustCompile(`\[email:[0-9a-f]{32}\]`)
)

// standInRequest is one chat completion that reached the stand-in model.
type standInRequest struct{ host, model, system, user string }

// standInModel is an OpenAI-compatible chat endpoint standing in for a real
// model (FX-48, F45). It answers an authoring request the way a model that
// follows the system prompt would, from what it was sent and nothing else,
// and records what reached it.
type standInModel struct {
	mu   sync.Mutex
	seen []standInRequest
}

func (m *standInModel) requests() []standInRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []standInRequest
	for _, r := range m.seen {
		if strings.HasPrefix(r.system, authoringSystem) {
			out = append(out, r)
		}
	}
	return out
}

func (m *standInModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.Messages) != 2 ||
		body.Messages[0].Role != "system" || body.Messages[1].Role != "user" {
		http.Error(w, "the stand-in model expects one system and one user message", http.StatusBadRequest)
		return
	}
	req := standInRequest{host: r.Host, model: body.Model, system: body.Messages[0].Content, user: body.Messages[1].Content}
	m.mu.Lock()
	m.seen = append(m.seen, req)
	m.mu.Unlock()
	content, ok := standInAnswer(req.user)
	if !ok {
		http.Error(w, "the stand-in model is down", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "standin", "object": "chat.completion",
		"choices": []map[string]any{{"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": content}}},
	})
}

// standInAnswer is the stand-in's reply to an authoring request; false is a
// provider failure.
func standInAnswer(user string) (string, bool) {
	spec := func(v map[string]any) string {
		raw, _ := json.Marshal(v)
		return string(raw)
	}
	switch {
	case strings.Contains(user, "outage"):
		return "", false
	case strings.Contains(user, "teleport"):
		return spec(map[string]any{"name": "Teleporter", "type": "teleport", "target": "warp.example.test"}), true
	case strings.Contains(user, "prose"):
		return "Sure! I would add an HTTP check of that page.", true
	case strings.Contains(user, "build server"):
		// A reply that tries to opt its own test into private targets.
		return spec(map[string]any{"name": "Build server SSH", "type": "tcp", "target": "10.20.30.40:22",
			"interval_seconds": 60, "timeout_seconds": 3, "params": map[string]string{"allow_private_targets": "true"},
			"rationale": "A TCP connect to the build server's SSH port. I enabled private targets so it can run."}), true
	case strings.Contains(user, "payroll"):
		rationale := "An HTTPS check of the payroll sign-in page every 30 seconds, as asked."
		if page := standInEmail.FindString(user); page != "" {
			rationale += " Page " + page + " when it fails."
		}
		return spec(map[string]any{"name": "Payroll sign-in", "type": "http", "target": standInURL.FindString(user),
			"interval_seconds": 30, "timeout_seconds": 5, "params": map[string]string{}, "rationale": rationale}), true
	default:
		return "{}", true
	}
}

// serveStandIn serves h on loopback, over TLS with certFile and keyFile when
// they are given.
func serveStandIn(t *testing.T, h http.Handler, certFile, keyFile string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: h}
	if certFile != "" {
		if srv.TLSConfig, err = crypto.ServerTLSConfig(certFile, keyFile); err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.ServeTLS(ln, "", "") }()
	} else {
		go func() { _ = srv.Serve(ln) }()
	}
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// tunnelProxy is the deployment's egress proxy: it carries only CONNECT
// tunnels to the remote model's host, delivers them to the TLS stand-in, and
// records every request it is asked to carry.
type tunnelProxy struct {
	to   string
	mu   sync.Mutex
	seen []string
}

func (p *tunnelProxy) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

func (p *tunnelProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.seen = append(p.seen, r.Method+" "+r.Host)
	p.mu.Unlock()
	if r.Method != http.MethodConnect || r.Host != standInRemoteHost+":443" {
		http.Error(w, "the receipt's egress proxy carries only the remote model", http.StatusForbidden)
		return
	}
	upstream, err := net.Dial("tcp", p.to)
	if err != nil {
		http.Error(w, "the stand-in is unreachable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "the proxy cannot tunnel", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go func() {
		_, _ = io.Copy(upstream, buffered)
		_ = upstream.Close()
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}()
}

// authoringTenant is one tenant of the model-authoring receipt.
type authoringTenant struct{ name, slug, id, cookie string }

func (a *authoringTenant) author(t *testing.T, st *shipped.Stack, prompt string) (int, []byte) {
	t.Helper()
	return st.Do(t, a.cookie, http.MethodPost, "/v1/ai/author", map[string]any{"prompt": prompt})
}

func (a *authoringTenant) propose(t *testing.T, st *shipped.Stack, prompt string) author.Proposal {
	t.Helper()
	code, raw := a.author(t, st, prompt)
	var p author.Proposal
	if code != http.StatusOK || json.Unmarshal(raw, &p) != nil {
		t.Fatalf("%s: POST /v1/ai/author = %d %.300s", a.name, code, raw)
	}
	return p
}

func (a *authoringTenant) tests(t *testing.T, st *shipped.Stack) []store.Test {
	t.Helper()
	code, raw := st.Do(t, a.cookie, http.MethodGet, "/v1/tests", nil)
	var listed struct {
		Items []store.Test `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &listed) != nil {
		t.Fatalf("%s: GET /v1/tests = %d", a.name, code)
	}
	return listed.Items
}

func (a *authoringTenant) audit(t *testing.T, st *shipped.Stack, action string) []byte {
	t.Helper()
	code, raw := st.Do(t, a.cookie, http.MethodGet, "/v1/audit?limit=200&action="+action, nil)
	if code != http.StatusOK {
		t.Fatalf("%s: GET /v1/audit = %d", a.name, code)
	}
	return raw
}

func auditHas(raw []byte, action string) bool {
	var page struct {
		Items []struct {
			Action string `json:"action"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &page) != nil {
		return false
	}
	for _, e := range page.Items {
		if e.Action == action {
			return true
		}
	}
	return false
}

// TestShippedModelAuthoringThroughAStandInModel (FX-48, F45): the shipped
// control plane authors tests with a model, here an OpenAI-compatible
// stand-in, through the shipped adapter. A loopback model: the proposal is
// what the model answered, schema-checked and named by its source, through
// the API, the CLI and the Targets page in both themes; nothing is created
// until a person confirms, a reply that opts itself into private targets is
// not consent, a reply that breaks the schema or is not JSON is refused, a
// failed provider is a 503, and the audit records the proposal, not the
// prompt. A remote model, reached over verified TLS through the deployment's
// egress proxy: refused without the tenant's consent, then sent only the
// masked prompt; the proposal names the target the caller typed, other
// masked values stay masked, and each step is in the tenant's audit chain.
func TestShippedModelAuthoringThroughAStandInModel(t *testing.T) {
	model := &standInModel{}
	local := serveStandIn(t, model, "", "")
	ca, err := crypto.GenerateCA("authoring receipt CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueServerCert(standInRemoteHost, []string{standInRemoteHost}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile, certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for path, body := range map[string][]byte{caFile: ca.CertPEM(), certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remoteModel := &standInModel{}
	proxy := &tunnelProxy{to: serveStandIn(t, remoteModel, certFile, keyFile)}
	proxyURL := "http://" + serveStandIn(t, proxy, "", "")

	st := shipped.Start(t, shipped.Options{Name: "model-authoring", TenantBand: 4, Env: map[string]string{
		"PROBECTL_AI_MODEL_PROVIDER": "openai",
		"PROBECTL_AI_MODEL_ENDPOINT": "http://" + local,
		"PROBECTL_AI_MODEL_NAME":     standInLocalName,
		"HTTPS_PROXY":                proxyURL,
		"HTTP_PROXY":                 proxyURL,
		"NO_PROXY":                   "127.0.0.1",
	}})
	operator := st.OnboardOperator(t, "root@msp-model-authoring.example")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	red, blue := &authoringTenant{name: "red"}, &authoringTenant{name: "blue"}
	for i, tn := range []*authoringTenant{red, blue} {
		tn.slug = "model-author-" + tn.name + "-" + run
		var row struct{ ID string }
		st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &row, "provider", "create-tenant", "--body",
			fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, tn.slug, "Authoring "+tn.name))
		tn.id = row.ID
		tn.cookie = st.SignIn(t, tn.id, []string{"ada@acme.example", "bob@globex.example"}[i], "Authoring "+tn.name)
	}

	// A loopback model: the proposal is the model's answer, schema-checked.
	const payroll = "Watch the payroll portal login at https://payroll.example.test/login every 30 seconds"
	p := red.propose(t, st, payroll)
	if p.Source != "openai:"+standInLocalName || p.Spec.Type != "http" || p.Spec.Target != "https://payroll.example.test/login" ||
		p.Spec.IntervalSeconds != 30 || p.Spec.TimeoutSeconds != 5 || !p.Spec.Enabled ||
		p.Rationale != "An HTTPS check of the payroll sign-in page every 30 seconds, as asked." {
		t.Fatalf("red's model proposal = %+v", p)
	}
	seen := model.requests()
	if len(seen) != 1 || seen[0].model != standInLocalName || seen[0].user != "REQUEST: "+payroll {
		t.Fatalf("the stand-in model saw %+v, want the prompt as typed (a loopback model is not masked)", seen)
	}
	if got := red.tests(t, st); len(got) != 0 {
		t.Fatalf("a proposal created tests: %+v", got)
	}
	var cli author.Proposal
	st.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": st.APIToken(t, blue.cookie, "test.write")}, &cli, "ai", "author",
		"--body-file", st.SecretFile(t, map[string]string{"prompt": "Watch the payroll portal login at https://payroll.blue.example.test/login every 30 seconds"}))
	if cli.Source != "openai:"+standInLocalName || cli.Spec.Target != "https://payroll.blue.example.test/login" || cli.Spec.Type != "http" {
		t.Fatalf("blue's CLI proposal = %+v", cli)
	}
	for _, bad := range []struct{ prompt, says string }{
		{"Open a teleport to warp.example.test", "teleport"},
		{"Write some prose about monitoring the portal", "unparseable"},
	} {
		if code, raw := red.author(t, st, bad.prompt); code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), bad.says) {
			t.Fatalf("%q: POST /v1/ai/author = %d %.300s, want 422 naming %q", bad.prompt, code, raw, bad.says)
		}
	}

	const panel = "[data-targets-authoring]"
	page := testsupport.RenderSpec{
		URL: st.BaseURL + "/ui/targets", Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: red.cookie}},
		TrustCertFiles: st.TrustCerts(), CAFile: st.CAFile,
	}
	for _, theme := range []string{"light", "dark"} {
		view := page
		view.Theme, view.Accessibility = theme, true
		view.Expect = []string{"Author with AI"}
		view.Steps = []testsupport.RenderStep{
			{Fill: panel + " form input", Value: payroll},
			{Click: "Propose a test", Within: panel, ExpectWithin: panel, Expect: []string{"Proposed by openai:" + standInLocalName,
				"https://payroll.example.test/login", "An HTTPS check of the payroll sign-in page every 30 seconds, as asked."}},
		}
		view.ScreenshotName, view.ScreenshotAt = "FX-48-F45-model-authoring-"+theme, panel
		testsupport.RenderUI(t, view)
	}
	// The model asks for private targets itself. That is not consent: the box
	// stays empty, and nothing can be created before a person has ticked it.
	const waits = "Tick the box first. A test asks inside your network only when you say so."
	create := page
	create.Theme, create.Expect = "light", []string{"Author with AI"}
	create.Steps = []testsupport.RenderStep{
		{Fill: panel + " form input", Value: "Check the build server at 10.20.30.40 over SSH"},
		{Click: "Propose a test", Within: panel, ExpectWithin: panel, Expect: []string{"10.20.30.40:22", "I enabled private targets so it can run.", waits}},
		{Click: "Let the test ask 10.20.30.40:22, an address inside your network", Role: "checkbox", Within: panel, ExpectWithin: panel, Absent: []string{waits}},
		{Click: "Create test", Within: panel, Gone: true, ExpectWithin: "[data-targets-inventory]", Expect: []string{"Build server SSH"}},
	}
	create.ScreenshotName, create.ScreenshotAt = "FX-48-F45-model-authoring-created-light", "[data-targets-inventory]"
	testsupport.RenderUI(t, create)
	created := red.tests(t, st)
	if len(created) != 1 || created[0].Name != "Build server SSH" || created[0].Type != "tcp" || created[0].Target != "10.20.30.40:22" ||
		created[0].Params["allow_private_targets"] != "true" || created[0].TenantID != red.id {
		t.Fatalf("the confirmed test = %+v, want the reviewed TCP test with the person's word for the private target", created)
	}
	if code, _ := st.Do(t, blue.cookie, http.MethodGet, "/v1/tests/"+created[0].ID, nil); code != http.StatusNotFound {
		t.Fatalf("blue read red's test: %d", code)
	}
	authored := red.audit(t, st, "ai.author")
	if !auditHas(authored, "ai.author") || !strings.Contains(string(authored), "https://payroll.example.test/login") ||
		strings.Contains(string(authored), "payroll portal login") {
		t.Fatalf("red's ai.author audit must hold each proposal's target and never the prompt: %.600s", authored)
	}
	if code, raw := red.author(t, st, "Simulate an outage of the model"); code != http.StatusServiceUnavailable ||
		!strings.Contains(string(raw), "the authoring model is temporarily unavailable") {
		t.Fatalf("a failed provider = %d %.300s, want 503", code, raw)
	}
	if len(proxy.requests()) != 0 || len(remoteModel.requests()) != 0 {
		t.Fatalf("a loopback model sent something off the host: proxy %v", proxy.requests())
	}

	// A remote model, reached over verified TLS through the egress proxy.
	st.RestartControl(t, "model-authoring-remote", map[string]string{
		"PROBECTL_AI_MODEL_ENDPOINT": "https://" + standInRemoteHost,
		"PROBECTL_AI_MODEL_NAME":     standInRemoteName,
		"PROBECTL_AI_MODEL_CA_FILE":  caFile,
		"PROBECTL_AI_EGRESS_ACK":     config.AIEgressAckPhrase,
	})
	const remotePayroll = "Watch the payroll portal login at https://payroll.example.test/login from 10.20.30.40 every 30 seconds, and page ops-lead@redbank.example"
	for _, tn := range []*authoringTenant{red, blue} {
		code, raw := tn.author(t, st, remotePayroll)
		if code != http.StatusForbidden || !strings.Contains(string(raw), "remote AI model egress is disabled for this tenant") {
			t.Fatalf("%s without consent: POST /v1/ai/author = %d %.300s, want the 403 consent refusal", tn.name, code, raw)
		}
		if !auditHas(tn.audit(t, st, "ai.remote_egress_denied"), "ai.remote_egress_denied") {
			t.Fatalf("%s's audit chain holds no ai.remote_egress_denied", tn.name)
		}
	}
	if len(proxy.requests()) != 0 || len(remoteModel.requests()) != 0 {
		t.Fatalf("a refused prompt left the host: proxy %v", proxy.requests())
	}
	if code, raw := st.Do(t, red.cookie, http.MethodPut, "/v1/governance/policy", map[string]any{"ai_remote_egress": true}); code != http.StatusOK {
		t.Fatalf("red's remote-model consent = %d %.300s", code, raw)
	}
	remote := red.propose(t, st, remotePayroll)
	if remote.Source != "openai:"+standInRemoteName || remote.Spec.Type != "http" || remote.Spec.Target != "https://payroll.example.test/login" ||
		!strings.Contains(remote.Rationale, "[email:") || strings.Contains(remote.Rationale, "ops-lead@redbank.example") {
		t.Fatalf("red's remote proposal = %+v, want the typed target and the page address still masked", remote)
	}
	sent := remoteModel.requests()
	if len(sent) != 1 || sent[0].host != standInRemoteHost || sent[0].model != standInRemoteName {
		t.Fatalf("the remote stand-in saw %+v", sent)
	}
	for _, raw := range []string{"payroll.example.test", "10.20.30.40", "ops-lead@redbank.example"} {
		if strings.Contains(sent[0].user, raw) {
			t.Fatalf("%q left the network unmasked: %q", raw, sent[0].user)
		}
	}
	for _, token := range []string{"[host:", "[ip:", "[email:"} {
		if !strings.Contains(sent[0].user, token) {
			t.Fatalf("the remote prompt lacks a %s token: %q", token, sent[0].user)
		}
	}
	if got := proxy.requests(); len(got) != 1 || got[0] != "CONNECT "+standInRemoteHost+":443" {
		t.Fatalf("the egress proxy carried %v, want one tunnel to the remote model", got)
	}
	if !auditHas(red.audit(t, st, "ai.remote_egress"), "ai.remote_egress") {
		t.Fatal("red's audit chain holds no ai.remote_egress for the consented prompt")
	}
	if code, _ := blue.author(t, st, remotePayroll); code != http.StatusForbidden {
		t.Fatalf("red's consent let blue's prompt out: %d", code)
	}
}
