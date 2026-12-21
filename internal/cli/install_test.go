// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

const (
	installTestTenant  = "11111111-1111-4111-8111-111111111111"
	installTestVersion = "9.9.9"
)

func TestInstallManagedEndpointKeepsSeparateControlAddresses(t *testing.T) {
	p := installPlan{ControlURL: "https://control.example:8443", AgentAddress: "control.example:9443"}
	vars := map[string]any{
		"probectl_control_grpc_addr": p.AgentAddress,
		"probectl_control_api_url":   p.ControlURL,
	}
	installSensorVars(vars, p, t.TempDir(), installUnit{Sensor: "endpoint", Site: installSite{Target: "https://app.example"}})
	for key, want := range map[string]string{
		"probectl_control_grpc_addr":     p.AgentAddress,
		"probectl_control_api_url":       p.ControlURL,
		"probectl_endpoint_grpc_address": p.AgentAddress,
		"probectl_endpoint_transport":    "control",
	} {
		if got := vars[key]; got != want {
			t.Errorf("%s = %v, want %q", key, got, want)
		}
	}
}

// installFixture is a sealed bundle, a mock control plane and stub deployment
// tools. The stubs record what they were asked to do and never see a
// PROBECTL_* credential; the tests assert both.
type installFixture struct {
	t        *testing.T
	root     string
	bundle   string
	tokens   string
	log      string
	srv      *httptest.Server
	caPath   string
	mu       sync.Mutex
	minted   map[string]int    // agent id -> enroll-token calls
	offline  map[string]bool   // agent ids the registry has not seen
	failing  map[string]string // agent id -> probe error
	lanes    map[string]string // agent id -> registered plane
	flowSeen map[string]bool   // collectors with fresh flow records
	version  string
	// planeBrokers, when set, are the brokers the registration names: the
	// tenant is pinned to a residency plane with its own (FX-48, F34).
	planeBrokers []string

	lastMinted string
}

func newInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("the Ansible stub needs python3")
	}
	fx := &installFixture{t: t, root: t.TempDir(), minted: map[string]int{}, offline: map[string]bool{},
		failing: map[string]string{}, lanes: map[string]string{}, flowSeen: map[string]bool{}, version: installTestVersion}
	fx.bundle = filepath.Join(fx.root, "probectl-deploy-"+installTestVersion)
	fx.tokens = filepath.Join(fx.root, "private-tokens")
	fx.log = filepath.Join(fx.root, "commands.log")
	fx.writeBundle()
	fx.writeStubs()
	fx.srv = httptest.NewTLSServer(http.HandlerFunc(fx.serve))
	t.Cleanup(fx.srv.Close)
	fx.caPath = filepath.Join(fx.root, "control-ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fx.srv.Certificate().Raw})
	if err := os.WriteFile(fx.caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROBECTL_INSTALL_BUNDLE", "")
	oldPoll, oldWindow := installPollInterval, installVerifyWindow
	installPollInterval, installVerifyWindow = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { installPollInterval, installVerifyWindow = oldPoll, oldWindow })
	return fx
}

func (fx *installFixture) write(rel, content string) {
	fx.t.Helper()
	path := filepath.Join(fx.bundle, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fx.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx *installFixture) writeBundle() {
	fx.t.Helper()
	repoAnsible := filepath.Join("..", "..", "deploy", "ansible")
	err := filepath.WalkDir(repoAnsible, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(repoAnsible, path)
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		fx.write("packaging/ansible/"+filepath.ToSlash(rel), string(data))
		return nil
	})
	if err != nil {
		fx.t.Fatal(err)
	}
	for _, spec := range installSensors {
		for _, pkg := range installPackages(spec.Program, installTestVersion) {
			fx.write(pkg, "package bytes for "+pkg)
			fx.write(pkg+".sigstore.json", "offline proof for "+pkg)
		}
	}
	fx.write("charts/probectl-"+installTestVersion+".tgz", "control chart")
	fx.write("charts/probectl-agent-"+installTestVersion+".tgz", "agent chart")
	for _, cloud := range []string{"aws", "azure", "gcp", "bootstrap"} {
		fx.write("terraform/modules/vantage-"+cloud+"/main.tf", "# module")
	}
	fx.write("rmm/install-linux.sh", "#!/bin/sh\n")
	fx.write(installBundleRoot, `{"fixture":"trusted-root"}`)
	digest := strings.Repeat("c", 64)
	fx.write("IMAGE-VERIFICATION.txt", "probectl-control ghcr.io/ctlplne/probectl-control@sha256:"+digest+
		"\nprobectl-ebpf-agent ghcr.io/ctlplne/probectl-ebpf-agent@sha256:"+digest+"\n")
	if err := sealInstallBundle(fx.bundle, installTestVersion, "deploy"); err != nil {
		fx.t.Fatal(err)
	}
	fx.write(installBundleProof, `{"fixture":"sigstore-bundle"}`)
}

// writeStubs puts recording stand-ins for cosign, helm, kubectl and
// ansible-playbook on PATH. Each exits 99 if a PROBECTL_ credential other than
// the token directory reaches it.
func (fx *installFixture) writeStubs() {
	fx.t.Helper()
	bin := filepath.Join(fx.root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		fx.t.Fatal(err)
	}
	guard := "#!/bin/sh\n[ -z \"${PROBECTL_API_TOKEN:-}\" ] || exit 99\n"
	for _, name := range []string{"cosign", "helm", "ssh"} {
		script := guard + "printf '%s %s\\n' '" + name + "' \"$*\" >> '" + fx.log + "'\n" +
			"[ ! -f '" + filepath.Join(fx.root, "fail-"+name) + "' ] || { echo 'stub " + name + " refused' >&2; exit 1; }\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			fx.t.Fatal(err)
		}
	}
	ansible := guard + "printf 'ansible %s\\n' \"$*\" >> '" + fx.log + "'\nexec python3 - \"$@\" <<'PY'\n" + `import json, os, sys
args = sys.argv[1:]
inventory = json.load(open(args[args.index("-i") + 1]))
extra = json.loads(args[args.index("-e") + 1])
fail_file = os.path.join(os.path.dirname(os.path.abspath(args[args.index("-i") + 1])), "fail-hosts")
failing = open(fail_file).read().split() if os.path.exists(fail_file) else []
hosts = inventory["all"]["children"]["probectl_agents"]["hosts"]
code = 0
for name, hostvars in hosts.items():
    if "unreachable-" + name in failing:
        print("fatal: [" + name + "]: UNREACHABLE! => {}")
        code = 4
        continue
    result = {"ok": True}
    if name in failing:
        result, code = {"ok": False, "task": "Require privilege escalation", "msg": "Ansible could not become root on this host."}, 2
    if hostvars.get("probectl_agent_type") == "agent" and not os.path.exists(os.path.join(os.environ["PROBECTL_ENROLL_TOKEN_DIR"], name)):
        if not os.path.exists(fail_file + "-allow-missing-token"):
            result, code = {"ok": False, "task": "Require a one-time enrollment token", "msg": "no token"}, 2
    json.dump(result, open(os.path.join(extra["probectl_install_results_dir"], name + ".json"), "w"))
sys.exit(code)
PY
`
	if err := os.WriteFile(filepath.Join(bin, "ansible-playbook"), []byte(ansible), 0o700); err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func (fx *installFixture) serve(w http.ResponseWriter, r *http.Request) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	if r.URL.Path == "/readyz" {
		return
	}
	if r.Header.Get("X-Probectl-Tenant") != installTestTenant || r.Header.Get("Authorization") != "Bearer private-operator-token" {
		fx.t.Errorf("request lost tenant or bearer scope: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	switch r.URL.Path {
	case "/v1/agents/enroll-tokens":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		id, _ := body["agent_id"].(string)
		fx.minted[id]++
		fx.lastMinted = id
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"pjt_%s","tenant_id":%q}`, strings.Repeat("a", 64), installTestTenant)
	case "/v1/collectors/register":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		fx.lanes[fx.lastMinted] = body["plane"]
		w.WriteHeader(http.StatusCreated)
		lane := map[string]any{"namespace": "t-acme"}
		if len(fx.planeBrokers) > 0 {
			lane["brokers"] = fx.planeBrokers
		}
		laneJSON, _ := json.Marshal(lane)
		fmt.Fprintf(w, `{"tenant_id":%q,"agent_id":%q,"plane":%q,"config":{"yaml":{"bus":%s}}}`, installTestTenant, fx.lastMinted, body["plane"], laneJSON)
	case "/v1/agents":
		var items []string
		for id := range fx.minted {
			if fx.lanes[id] != "" && !fx.flowSeen[id] {
				// A registered collector that has published nothing is listed but never seen.
				items = append(items, fmt.Sprintf(`{"id":%q,"status":"offline","capabilities":["collector"]}`, id))
				continue
			}
			if !fx.offline[id] {
				items = append(items, fmt.Sprintf(`{"id":%q,"status":"online","agent_version":%q,"last_seen_at":%q}`, id, fx.version, now))
			}
		}
		fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
	case "/v1/results/latest":
		var items []string
		for id := range fx.minted {
			ok, msg := "true", ""
			if reason := fx.failing[id]; reason != "" {
				ok, msg = "false", reason
			}
			items = append(items, fmt.Sprintf(`{"agent_id":%q,"type":"http","target":"https://checkout.example/health","success":%s,"error":%q,"observed_at":%q}`, id, ok, msg, now))
		}
		fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
	case "/v1/flows/ingest-quality":
		id := r.URL.Query().Get("agent_id")
		if fx.flowSeen[id] {
			fmt.Fprintf(w, `{"items":[{"agent_id":%q,"last_valid_record_at":%q}]}`, id, now)
			return
		}
		fmt.Fprint(w, `{"items":[]}`)
	default:
		fmt.Fprint(w, `{"items":[]}`)
	}
}

func (fx *installFixture) intent(sites ...installSite) installPlan {
	return installPlan{Version: installTestVersion, TenantID: installTestTenant, ControlURL: fx.srv.URL,
		AgentAddress: "control.example:9443", ControlCAFile: fx.caPath, Mode: "online",
		Control: installControl{Environment: "existing"}, Sites: sites}
}

func (fx *installFixture) plan(p installPlan) string {
	fx.t.Helper()
	input := filepath.Join(fx.root, fmt.Sprintf("intent-%d.json", time.Now().UnixNano()))
	if err := writeInstallJSON(input, p); err != nil {
		fx.t.Fatal(err)
	}
	out := filepath.Join(fx.root, fmt.Sprintf("deployment-%d", time.Now().UnixNano()))
	if code, text := fx.run("plan", "--file", input, "--out", out); code != 0 {
		fx.t.Fatalf("plan failed (%d): %s", code, text)
	}
	return out
}

// run calls the installer exactly as the CLI dispatcher does.
func (fx *installFixture) run(args ...string) (int, string) {
	fx.t.Helper()
	var out bytes.Buffer
	if args[0] != "bundle" && args[0] != "platforms" {
		args = append(args, "--bundle", fx.bundle, "--by", "pat")
	}
	fx.t.Setenv("PROBECTL_API_TOKEN", "private-operator-token") // the stubs prove it never reaches a child
	code := cmdInstall(Config{Tenant: installTestTenant, Token: "private-operator-token"}, args, &out, &out)
	return code, out.String()
}

func (fx *installFixture) commands() string {
	data, _ := os.ReadFile(fx.log)
	return string(data)
}

func branchSites(n int) []installSite {
	sites := make([]installSite, 0, n)
	for i := range n {
		sites = append(sites, installSite{Name: fmt.Sprintf("branch-%03d", i), Host: fmt.Sprintf("branch-%03d.example", i),
			Environment: "linux", Target: "https://checkout.example/health"})
	}
	return sites
}

func TestInstallBundleVerifiesSignatureAndEveryDigest(t *testing.T) {
	fx := newInstallFixture(t)
	if code, text := fx.run("bundle", "verify", "--bundle", fx.bundle); code != 0 || !strings.Contains(text, "bundle verified: probectl 9.9.9") {
		t.Fatalf("a sealed bundle did not verify (%d): %s", code, text)
	}
	identity := "--certificate-identity https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v9.9.9 "
	for _, want := range []string{"cosign verify-blob --offline --new-bundle-format --trusted-root", identity, "--certificate-oidc-issuer https://token.actions.githubusercontent.com"} {
		if !strings.Contains(fx.commands(), want) {
			t.Fatalf("signature check did not pin %q: %s", want, fx.commands())
		}
	}
	pkg := filepath.Join(fx.bundle, "packages", "probectl-agent_9.9.9_amd64.deb")
	original, _ := os.ReadFile(pkg)
	cases := []struct {
		name   string
		tamper func()
		mend   func()
		want   string
	}{
		{"changed package", func() { _ = os.WriteFile(pkg, []byte("tampered"), 0o644) }, func() { _ = os.WriteFile(pkg, original, 0o644) }, "does not match its signed digest"},
		{"unlisted file", func() { fx.write("packages/extra.deb", "planted") }, func() { _ = os.Remove(filepath.Join(fx.bundle, "packages", "extra.deb")) }, "does not list"},
		{"missing proof", func() { _ = os.Rename(filepath.Join(fx.bundle, installBundleProof), filepath.Join(fx.root, "proof")) },
			func() { _ = os.Rename(filepath.Join(fx.root, "proof"), filepath.Join(fx.bundle, installBundleProof)) }, "refusing to use unsigned deployment inputs"},
		{"bad signature", func() { _ = os.WriteFile(filepath.Join(fx.root, "fail-cosign"), nil, 0o600) }, func() { _ = os.Remove(filepath.Join(fx.root, "fail-cosign")) }, "signature did not verify"},
		{"symlink", func() { _ = os.Symlink("/etc/passwd", filepath.Join(fx.bundle, "packages", "link")) }, func() { _ = os.Remove(filepath.Join(fx.bundle, "packages", "link")) }, "non-regular file"},
	}
	for _, tc := range cases {
		tc.tamper()
		code, text := fx.run("bundle", "verify", "--bundle", fx.bundle)
		tc.mend()
		if code == 0 || !strings.Contains(text, tc.want) {
			t.Fatalf("%s: bundle was accepted or the refusal was unclear (%d): %s", tc.name, code, text)
		}
	}
	if code, text := fx.run("bundle", "verify", "--bundle", fx.bundle, "--signer-identity", "https://example.test/private-pipeline"); code != 0 ||
		!strings.Contains(fx.commands(), "--certificate-identity https://example.test/private-pipeline ") {
		t.Fatalf("a named private signer was not the identity checked (%d): %s", code, text)
	}
}

func TestInstallPlanStagesOneHundredSitesWithoutSecrets(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(100)...))
	p, err := readInstallPlan(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	waves := installWaves(p)
	if len(waves) != 3 || len(waves[0]) != 5 || len(waves[1]) != 20 || len(waves[2]) != 75 {
		t.Fatalf("100 sites were not staged 5/20/75: %d waves", len(waves))
	}
	ids := map[string]bool{}
	for _, s := range p.Sites {
		if !installUUID.MatchString(s.AgentID) || ids[s.AgentID] {
			t.Fatalf("site %s did not get its own generated agent id", s.Name)
		}
		ids[s.AgentID] = true
	}
	if p.BundleDigest == "" || p.BundleDirectory != fx.bundle {
		t.Fatal("the plan does not pin the verified bundle ledger")
	}
	for _, name := range []string{"plan.json", "install.yml", "preflight.yml", "tasks/prerequisites.yml", "roles/probectl_agents/tasks/main.yml", "control-ca.pem"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("the plan is missing %s", name)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
	for _, secret := range []string{"pjt_", "Bearer ", "private-operator-token"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("plan.json contains %q", secret)
		}
	}
	// Stage order and human approval are both required.
	if code, text := fx.run("apply", "--dir", dir, "--wave", "2", "--token-dir", fx.tokens); code == 0 || !strings.Contains(text, "previous wave has not passed") {
		t.Fatalf("the 20-site wave ran before the canary passed: %s", text)
	}
	if code, text := fx.run("approve", "--dir", dir, "--wave", "2"); code == 0 || !strings.Contains(text, "wave 1 is not done") {
		t.Fatalf("wave 2 was approved before wave 1 had evidence: %s", text)
	}
	if code, text := fx.run("apply", "--dir", dir, "--wave", "1", "--token-dir", fx.tokens); code == 0 || !strings.Contains(text, "wave 1 is not approved") {
		t.Fatalf("an unapproved wave was applied: %s", text)
	}
	if code, text := fx.run("mint", "--dir", dir, "--wave", "1", "--token-dir", filepath.Join(dir, "tokens")); code != 2 || !strings.Contains(text, "token directory must be outside") {
		t.Fatalf("tokens were allowed inside the plan: %s", text)
	}
}

func TestInstallApprovalReasonSurvivesReloadAndAppearsInStatus(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(1)...))
	if code, out := fx.run("approve", "--dir", dir, "--wave", "2"); code != 2 || !strings.Contains(out, "outside this plan") {
		t.Fatalf("out-of-range wave was not refused (%d): %s", code, out)
	}
	if code, out := fx.run("approve", "--dir", dir, "--wave", "1", "--reason", "line one\nline two"); code == 0 || !strings.Contains(out, "one line") {
		t.Fatalf("multi-line approval reason was accepted (%d): %s", code, out)
	}
	if code, out := fx.run("approve", "--dir", dir, "--wave", "1", "--reason", "reviewed canary scope"); code != 0 {
		t.Fatalf("approve failed (%d): %s", code, out)
	}
	if code, out := fx.run("approve", "--dir", dir, "--wave", "1", "--reason", "different reason"); code == 0 || !strings.Contains(out, "immutable approval") {
		t.Fatalf("approval reason was overwritten or silently ignored (%d): %s", code, out)
	}
	saved, err := os.ReadFile(installStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), `"approval_reason": "reviewed canary scope"`) {
		t.Fatalf("approval reason was not saved: %s", saved)
	}
	if code, out := fx.run("status", "--dir", dir); code != 0 || !strings.Contains(out, "reason: reviewed canary scope") {
		t.Fatalf("status omitted the approval reason (%d): %s", code, out)
	}
}

func TestInstallPlanPreservesExplicitZeroFailureBudget(t *testing.T) {
	fx := newInstallFixture(t)
	intent, err := json.Marshal(fx.intent(branchSites(1)...))
	if err != nil {
		t.Fatal(err)
	}
	const emptyRollout = `"rollout":{}`
	if !bytes.Contains(intent, []byte(emptyRollout)) {
		t.Fatalf("fixture has no empty rollout object: %s", intent)
	}
	intent = bytes.Replace(intent, []byte(emptyRollout), []byte(`"rollout":{"max_failed_percent":0}`), 1)
	input := filepath.Join(fx.root, "zero-budget-intent.json")
	if err := os.WriteFile(input, intent, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(fx.root, "zero-budget-deployment")
	if code, out := fx.run("plan", "--file", input, "--out", dir); code != 0 {
		t.Fatalf("plan failed (%d): %s", code, out)
	}
	plan, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plan, []byte(`"max_failed_percent": 0`)) {
		t.Fatalf("explicit zero failure budget was lost from the plan: %s", plan)
	}
	if code, out := fx.run("approve", "--dir", dir, "--wave", "1"); code != 0 {
		t.Fatalf("approve failed (%d): %s", code, out)
	}
	fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if !strings.Contains(fx.commands(), `"probectl_install_max_failed_percent":0`) {
		t.Fatalf("Ansible did not receive the zero failure budget: %s", fx.commands())
	}
}

func TestInstallPlanDefaultsOmittedFailureBudgetToTwenty(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(1)...))
	plan, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plan, []byte(`"max_failed_percent"`)) {
		t.Fatalf("omitted failure budget should stay omitted in the plan: %s", plan)
	}
	if code, out := fx.run("approve", "--dir", dir, "--wave", "1"); code != 0 {
		t.Fatalf("approve failed (%d): %s", code, out)
	}
	fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if !strings.Contains(fx.commands(), `"probectl_install_max_failed_percent":20`) {
		t.Fatalf("Ansible did not receive the default 20%% failure budget: %s", fx.commands())
	}
}

func TestInstallRunRetriesOnlyFailedHostsAndRequiresFreshEvidence(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(100)...))
	p, _ := readInstallPlan(filepath.Join(dir, "plan.json"))
	waves := installWaves(p)
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 3 || !strings.Contains(text, "install approve") {
		t.Fatalf("run did not stop for human approval of wave 1 (%d): %s", code, text)
	}
	fx.run("approve", "--dir", dir, "--wave", "1")

	// Wave 1: one host fails a step, one is unreachable, one installs but its
	// probe fails, two are healthy.
	sick, dark, blind := waves[0][0], waves[0][1], waves[0][2]
	failFile := filepath.Join(dir, "fail-hosts")
	if err := os.WriteFile(failFile, []byte(sick.Name+" unreachable-"+dark.Name), 0o600); err != nil {
		t.Fatal(err)
	}
	fx.mu.Lock()
	fx.failing[blind.ID] = "dial tcp: connection refused"
	fx.mu.Unlock()
	code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 1 || !strings.Contains(text, "3 failed sensor(s)") {
		t.Fatalf("a wave with failures did not stop the rollout (%d): %s", code, text)
	}
	for _, want := range []string{
		sick.Name + " (" + sick.Site.Host + "): Require privilege escalation: Ansible could not become root",
		dark.Name + " (" + dark.Site.Host + "): unreachable over SSH from this controller",
		blind.Name + " (" + blind.Site.Host + "): connected, but the probe is failing: dial tcp: connection refused",
		"wave 1: 2 verified, 3 failed",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the failure report lacks %q:\n%s", want, text)
		}
	}
	if code, text := fx.run("approve", "--dir", dir, "--wave", "2"); code == 0 {
		t.Fatalf("wave 2 was approvable with wave 1 failures: %s", text)
	}
	inventory, _ := os.ReadFile(filepath.Join(dir, "wave-1.inventory.json"))
	for _, secret := range []string{"pjt_", "private-operator-token", "PROBECTL_API_TOKEN"} {
		if strings.Contains(string(inventory), secret) {
			t.Fatalf("the inventory references %q; the API token must stay on the controller", secret)
		}
	}
	if !strings.Contains(string(inventory), `"probectl_verify_registry_heartbeat": false`) || !strings.Contains(string(inventory), "probectl_package_digests") {
		t.Fatal("hosts were not given signed package digests, or were asked to call the API themselves")
	}

	// Recovery: two hosts are fixed; the third is deferred by a named human.
	if err := os.Remove(failFile); err != nil {
		t.Fatal(err)
	}
	if code, text := fx.run("defer", "--dir", dir, "--unit", blind.Name, "--reason", "circuit down until Friday"); code != 0 {
		t.Fatalf("defer failed: %s", text)
	}
	before := strings.Count(fx.commands(), "ansible ")
	code, text = fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 3 || !strings.Contains(text, "wave 1: 5 sensors, 2 to deploy") || !strings.Contains(text, "install wave 1: complete") {
		t.Fatalf("the retry did not redo exactly the two failed hosts and then wait for wave 2 approval (%d): %s", code, text)
	}
	retried, _ := os.ReadFile(filepath.Join(dir, "wave-1.inventory.json"))
	if !strings.Contains(string(retried), sick.Name) || !strings.Contains(string(retried), dark.Name) || strings.Contains(string(retried), waves[0][3].Name) {
		t.Fatal("the retry inventory is not exactly the failed hosts")
	}
	if strings.Count(fx.commands(), "ansible ")-before != 1 {
		t.Fatal("the retry ran Ansible more than once")
	}
	fx.mu.Lock()
	for id, calls := range fx.minted {
		if calls != 1 {
			t.Fatalf("agent %s had %d tokens minted; a retry must reuse the unredeemed token", id, calls)
		}
	}
	fx.mu.Unlock()

	// Waves 2 and 3, then a final run is a no-op.
	for wave := 2; wave <= 3; wave++ {
		fx.run("approve", "--dir", dir, "--wave", fmt.Sprint(wave))
		if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); (wave == 2 && code != 3) || (wave == 3 && code != 0) {
			t.Fatalf("wave %d did not complete (%d): %s", wave, code, text)
		}
	}
	before = strings.Count(fx.commands(), "ansible ")
	code, text = fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 0 || strings.Count(fx.commands(), "ansible ") != before || !strings.Contains(text, "every wave is complete") {
		t.Fatalf("a finished rollout was not a no-op (%d): %s", code, text)
	}
	_, status := fx.run("status", "--dir", dir)
	for _, want := range []string{"wave 3: 75 sensors, 75 verified", "deferred by pat: circuit down until Friday", "approved by pat"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status lacks %q:\n%s", want, status)
		}
	}
	state, _ := os.ReadFile(installStatePath(dir))
	if strings.Contains(string(state), "pjt_") || strings.Contains(string(state), "private-operator-token") {
		t.Fatal("state.json holds a credential")
	}
}

func TestInstallEvidenceMustBeFreshRightVersionAndTenantScoped(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(1)...))
	fx.run("approve", "--dir", dir, "--wave", "1")
	p, _ := readInstallPlan(filepath.Join(dir, "plan.json"))
	unit := installWaves(p)[0][0]

	fx.mu.Lock()
	fx.version = "9.9.8"
	fx.mu.Unlock()
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 1 || !strings.Contains(text, "reports version 9.9.8 and the plan pins 9.9.9") {
		t.Fatalf("an agent on the wrong version was accepted (%d): %s", code, text)
	}
	fx.mu.Lock()
	fx.version, fx.offline[unit.ID] = installTestVersion, true
	fx.mu.Unlock()
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 1 || !strings.Contains(text, "not in this tenant's agent registry: it never enrolled") {
		t.Fatalf("a sensor absent from the tenant registry was accepted (%d): %s", code, text)
	}
	fx.mu.Lock()
	fx.offline[unit.ID] = false
	fx.mu.Unlock()
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 0 {
		t.Fatalf("recovery did not verify (%d): %s", code, text)
	}
	// Evidence older than the attempt never counts.
	ev := &installEvidence{agents: map[string]Agent{}, latest: map[string]time.Time{}, notes: map[string]string{}, endpoints: map[string]time.Time{}}
	old := time.Now().Add(-time.Hour)
	ev.agents[strings.ToLower(unit.ID)] = Agent{ID: unit.ID, Status: "online", AgentVersion: installTestVersion, LastSeenAt: &old}
	if ok, why := ev.proves(unit, installTestVersion, time.Now()); ok || !strings.Contains(why, "no fresh connection") {
		t.Fatalf("a stale heartbeat proved an install: %s", why)
	}
	// A different tenant's credentials are refused before any request.
	var out bytes.Buffer
	if code := cmdInstall(Config{Tenant: "22222222-2222-4222-8222-222222222222", Token: "x"}, []string{"verify", "--dir", dir, "--wave", "1"}, &out, &out); code != 2 ||
		!strings.Contains(out.String(), "PROBECTL_TENANT must equal the plan tenant") {
		t.Fatalf("another tenant's credentials were used: %s", out.String())
	}
}

func TestInstallSelectsSeparateSensorProgramsAndRegistersCollectors(t *testing.T) {
	fx := newInstallFixture(t)
	intent := fx.intent(installSite{Name: "dc1", Host: "dc1.example", Environment: "linux",
		Telemetry: []string{"synthetic", "flow"}, Target: "https://checkout.example/health",
		Flow: &installFlow{AllowedSources: []string{"10.0.0.0/8"}}})
	intent.Bus = &installBus{Brokers: []string{"kafka-1.example:9093"}}
	dir := fx.plan(intent)
	fx.run("approve", "--dir", dir, "--wave", "1")
	code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 1 || !strings.Contains(text, "dc1-flow (dc1.example): no verified batch from this collector") {
		t.Fatalf("a flow collector with no exporter traffic was called installed (%d): %s", code, text)
	}
	var inv struct {
		All struct {
			Children struct {
				Agents struct {
					Hosts map[string]map[string]any `json:"hosts"`
				} `json:"probectl_agents"`
			} `json:"children"`
		} `json:"all"`
	}
	data, _ := os.ReadFile(filepath.Join(dir, "wave-1.inventory.json"))
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	hosts := inv.All.Children.Agents.Hosts
	synthetic, flow := hosts["dc1"], hosts["dc1-flow"]
	if synthetic["probectl_agent_type"] != "agent" || flow["probectl_agent_type"] != "flow-agent" || synthetic["probectl_agent_id"] == flow["probectl_agent_id"] {
		t.Fatalf("the two sensors are not separate programs with separate identities: %v", hosts)
	}
	if flow["probectl_bus_namespace"] != "t-acme" || flow["probectl_enroll_token"] != nil || synthetic["probectl_bus_brokers"] != nil {
		t.Fatalf("collector lane or credentials crossed between sensors: %v", flow)
	}
	if _, err := os.Stat(filepath.Join(fx.tokens, "dc1-flow")); err == nil {
		t.Fatal("a collector registration token was written to disk")
	}
	// Records arrive from an exporter: the collector is now proven.
	p, _ := readInstallPlan(filepath.Join(dir, "plan.json"))
	for _, u := range installWaves(p)[0] {
		if u.Sensor == "flow" {
			fx.mu.Lock()
			fx.flowSeen[u.ID] = true
			fx.mu.Unlock()
		}
	}
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 0 {
		t.Fatalf("the collector was not verified once flow records arrived (%d): %s", code, text)
	}
}

// FX-48 (F34): a tenant pinned to a residency plane with its own brokers gets
// its collectors deployed to those brokers, whatever the plan's bus.brokers
// say, and a rerun keeps them.
func TestInstallDeploysAPinnedTenantsCollectorsToItsPlanesBrokers(t *testing.T) {
	fx := newInstallFixture(t)
	fx.planeBrokers = []string{"kafka-eu-1.example:9093", "kafka-eu-2.example:9093"}
	intent := fx.intent(installSite{Name: "dc1", Host: "dc1.example", Environment: "linux",
		Telemetry: []string{"synthetic", "flow"}, Target: "https://checkout.example/health",
		Flow: &installFlow{AllowedSources: []string{"10.0.0.0/8"}}})
	intent.Bus = &installBus{Brokers: []string{"kafka-1.example:9093"}}
	dir := fx.plan(intent)
	fx.run("approve", "--dir", dir, "--wave", "1")
	brokersOf := func(dir string) (any, any) {
		t.Helper()
		var inv struct {
			All struct {
				Children struct {
					Agents struct {
						Hosts map[string]map[string]any `json:"hosts"`
					} `json:"probectl_agents"`
				} `json:"children"`
			} `json:"all"`
		}
		data, _ := os.ReadFile(filepath.Join(dir, "wave-1.inventory.json"))
		if err := json.Unmarshal(data, &inv); err != nil {
			t.Fatal(err)
		}
		flow := inv.All.Children.Agents.Hosts["dc1-flow"]
		return flow["probectl_bus_brokers"], flow["probectl_preflight_tcp"]
	}
	for range 2 {
		fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
		brokers, checks := brokersOf(dir)
		if got := fmt.Sprint(brokers); got != "[kafka-eu-1.example:9093 kafka-eu-2.example:9093]" {
			t.Fatalf("the pinned tenant's collector publishes to %s, not its plane's brokers", got)
		}
		if strings.Contains(fmt.Sprint(checks), "kafka-1.example") || !strings.Contains(fmt.Sprint(checks), "kafka-eu-2.example:9093") {
			t.Fatalf("preflight checks the wrong brokers: %v", checks)
		}
	}

	// An upgrade keeps the registered collector, so it must keep its brokers.
	_ = os.Remove(filepath.Join(fx.bundle, installBundleManifest))
	next := filepath.Join(fx.root, "probectl-deploy-9.10.0")
	if err := os.Rename(fx.bundle, next); err != nil {
		t.Fatal(err)
	}
	fx.bundle = next
	for _, spec := range installSensors {
		for _, pkg := range installPackages(spec.Program, "9.10.0") {
			fx.write(pkg, "new "+pkg)
			fx.write(pkg+".sigstore.json", "new offline proof for "+pkg)
		}
	}
	if err := sealInstallBundle(next, "9.10.0", "deploy"); err != nil {
		t.Fatal(err)
	}
	upgraded := filepath.Join(fx.root, "deployment-upgrade")
	if code, text := fx.run("upgrade", "--from", dir, "--out", upgraded); code != 0 {
		t.Fatalf("upgrade plan failed (%d): %s", code, text)
	}
	fx.run("approve", "--dir", upgraded, "--wave", "1")
	fx.run("run", "--dir", upgraded, "--token-dir", fx.tokens)
	if brokers, _ := brokersOf(upgraded); fmt.Sprint(brokers) != "[kafka-eu-1.example:9093 kafka-eu-2.example:9093]" {
		t.Fatalf("after the upgrade the pinned tenant's collector publishes to %v", brokers)
	}
}

func TestInstallRefusesWhatItCannotInstallAndSaysSo(t *testing.T) {
	fx := newInstallFixture(t)
	site := branchSites(1)[0]
	cases := []struct {
		name   string
		mutate func(*installPlan)
		want   string
	}{
		{"windows endpoint", func(p *installPlan) { p.Sites[0].Environment, p.Sites[0].Telemetry = "windows", []string{"endpoint"} }, `environment "windows" cannot be installed through this door`},
		{"synthetic on kubernetes", func(p *installPlan) { p.Sites[0].Environment = "kubernetes" }, "synthetic telemetry cannot be installed on kubernetes"},
		{"flow without bus", func(p *installPlan) {
			p.Sites[0].Telemetry, p.Sites[0].Flow = []string{"flow"}, &installFlow{AllowedSources: []string{"10.0.0.0/8"}}
		}, "set bus.brokers"},
		{"device secret value", func(p *installPlan) {
			p.Sites[0].Telemetry, p.Sites[0].Device = []string{"device"}, &installDevice{Address: "10.0.0.1", Transport: "snmpv3", Credential: "s3cr3t pass"}
		}, "NAME of a runtime secret reference"},
		{"plain http control", func(p *installPlan) { p.ControlURL = "http://control.example:8443" }, "control_url must be an HTTPS URL"},
		{"http target", func(p *installPlan) { p.Sites[0].Target = "http://plain.example" }, "needs an HTTPS target"},
		{"token in cloud secret", func(p *installPlan) {
			p.Sites[0].Environment = "aws"
			p.Sites[0].Cloud = &installCloud{Region: "us-east-1", EnrollmentSecret: "pjt_" + strings.Repeat("a", 64), Placement: json.RawMessage(`{}`)}
		}, "must name the cloud secret, not contain the join token"},
		{"other release", func(p *installPlan) { p.Version = "9.9.8" }, "bundle is release 9.9.9, but the plan pins 9.9.8"},
	}
	for _, tc := range cases {
		p := fx.intent(site)
		tc.mutate(&p)
		input := filepath.Join(fx.root, "bad.json")
		if err := writeInstallJSON(input, p); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(fx.root, "bad-out")
		code, text := fx.run("plan", "--file", input, "--out", out)
		if code == 0 || !strings.Contains(text, tc.want) {
			t.Fatalf("%s: accepted or unclear (%d): %s", tc.name, code, text)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: a refused plan left a deployment directory", tc.name)
		}
	}
	secret := filepath.Join(fx.root, "secret.json")
	_ = os.WriteFile(secret, []byte(`{"version":"9.9.9","enroll_token":"x"}`), 0o600)
	if code, text := fx.run("plan", "--file", secret, "--out", filepath.Join(fx.root, "s")); code == 0 || !strings.Contains(text, "unknown field") {
		t.Fatalf("a credential field entered an intent: %s", text)
	}
	_, platforms := fx.run("platforms")
	for _, want := range []string{"Not yet installable through this door", "windows, macos", "no signed Windows MSI or macOS pkg is published yet", "linux  ", "probectl-flow-agent"} {
		if !strings.Contains(platforms, want) {
			t.Fatalf("platforms does not state %q:\n%s", want, platforms)
		}
	}
}

func TestInstallPreparesCloudAndRMMKitsWithoutCredentials(t *testing.T) {
	fx := newInstallFixture(t)
	cloud := installSite{Name: "aws-use1", Environment: "aws", Cloud: &installCloud{Region: "us-east-1",
		EnrollmentSecret: "arn:aws:secretsmanager:us-east-1:111122223333:secret:probectl-join", Placement: json.RawMessage(`{"ami_id":"ami-1","instance_type":"t4g.small","subnet_id":"subnet-1","security_group_ids":["sg-1"]}`),
		// G5: a stock image installs the verified package at first boot.
		AgentPackage: &installAgentPackage{URL: "https://downloads.example/probectl-agent_0.8.0_linux_arm64.rpm", SHA256: strings.Repeat("ab", 32)}}}
	rmm := installSite{Name: "msp-site", Environment: "rmm", RMM: &installRMM{Vendor: "ninjaone", SiteID: "12:34"}}
	dir := fx.plan(fx.intent(cloud, rmm))
	fx.run("approve", "--dir", dir, "--wave", "1")
	p, _ := readInstallPlan(filepath.Join(dir, "plan.json"))
	for _, s := range p.Sites {
		fx.mu.Lock()
		fx.offline[s.AgentID] = true
		fx.mu.Unlock()
	}
	code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 3 || !strings.Contains(text, "probectl vantage deploy --dir") {
		t.Fatalf("handed-off sensors did not leave the rollout waiting (%d): %s", code, text)
	}
	tfvars, err := os.ReadFile(filepath.Join(dir, "terraform", "aws-use1", "terraform.tfvars.json"))
	if err != nil || !strings.Contains(string(tfvars), `"enrollment_secret_arn": "arn:aws:secretsmanager`) || !strings.Contains(string(tfvars), "BEGIN CERTIFICATE") {
		t.Fatalf("the Terraform root lacks the secret reference or public CA: %s", tfvars)
	}
	main, _ := os.ReadFile(filepath.Join(dir, "terraform", "aws-use1", "main.tf"))
	if !strings.Contains(string(main), filepath.Join(fx.bundle, "terraform", "modules", "vantage-aws")) {
		t.Fatalf("the Terraform root does not use the bundle's verified module: %s", main)
	}
	if !strings.Contains(string(tfvars), `"agent_package"`) || !strings.Contains(string(tfvars), strings.Repeat("ab", 32)) ||
		!strings.Contains(string(main), "agent_package = try(each.value.agent_package, null)") {
		t.Fatalf("the stock-image package is not carried to the module:\n%s\n%s", tfvars, main)
	}
	// The vantage comes up: wave 1 completes and wave 2 (the RMM site) waits
	// for its own approval, then for its own device.
	online := func(yes bool) {
		fx.mu.Lock()
		defer fx.mu.Unlock()
		for _, s := range p.Sites {
			fx.offline[s.AgentID] = !yes && s.Name == "msp-site"
		}
	}
	online(false)
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 3 || !strings.Contains(text, "install wave 1: complete") {
		t.Fatalf("evidence from the cloud vantage did not complete wave 1 (%d): %s", code, text)
	}
	fx.run("approve", "--dir", dir, "--wave", "2")
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 3 || !strings.Contains(text, "RMM job prepared") {
		t.Fatalf("the RMM site did not leave the rollout waiting (%d): %s", code, text)
	}
	job, err := os.ReadFile(filepath.Join(dir, "rmm", "msp-site", "job-variables.env"))
	if err != nil || !strings.Contains(string(job), "PROBECTL_RMM_SITE_ID=12:34") || strings.Contains(string(job), "JOIN_TOKEN") {
		t.Fatalf("the RMM job variables are wrong or carry the token: %s", job)
	}
	for _, generated := range [][]byte{tfvars, main, job} {
		if strings.Contains(string(generated), "pjt_") {
			t.Fatal("a generated kit contains a join token")
		}
	}
	online(true)
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 0 {
		t.Fatalf("evidence from the RMM device did not complete the rollout (%d): %s", code, text)
	}
}

func TestInstallKubernetesControlAndAgentUseBundleChartsAndDigests(t *testing.T) {
	fx := newInstallFixture(t)
	rootCA, err := crypto.GenerateRootCA("installer-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := rootCA.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	kubectl := "#!/bin/sh\n[ -z \"${PROBECTL_API_TOKEN:-}\" ] || exit 99\nprintf '%s %s\\n' kubectl \"$*\" >> '" + fx.log + "'\n" +
		"case \"$*\" in\n*'get pods'*) echo pod/probectl-old; echo pod/probectl-new; exit 0;;\n*'get services'*) echo service/probectl; [ ! -f '" + fx.root + "/listener-live' ] || echo service/probectl-agents; exit 0;;\nesac\n" +
		"printf '%s\\n' 'agent CA initialized'\ncat <<'INSTALL_TEST_KEY'\n" + string(rootPEM) + "INSTALL_TEST_KEY\n"
	if err := os.WriteFile(filepath.Join(fx.root, "bin", "kubectl"), []byte(kubectl), 0o700); err != nil {
		t.Fatal(err)
	}
	values := filepath.Join(fx.root, "values.yaml")
	if err := os.WriteFile(values, []byte("control:\n  tls:\n    existingSecret: tls\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	custodyDir := filepath.Join(fx.root, "custody")
	if err := os.Mkdir(custodyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	custody := filepath.Join(custodyDir, "agent-ca-root.pem")
	intent := fx.intent(installSite{Name: "k8s-prod", Environment: "kubernetes", Telemetry: []string{"ebpf"},
		Kubernetes: &installKubernetes{KubeContext: "prod", Namespace: "probectl", Release: "probectl-agent", Values: values}})
	intent.Bus = &installBus{Brokers: []string{"kafka.probectl.svc:9093"}}
	intent.Control = installControl{Environment: "kubernetes", Values: values, Namespace: "probectl", Release: "probectl", KubeContext: "prod", RootKeyOut: custody}
	dir := fx.plan(intent)
	fx.run("approve", "--dir", dir, "--wave", "1")
	code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens)
	if code != 1 || !strings.Contains(text, "k8s-prod-ebpf") {
		t.Fatalf("expected the eBPF agent to wait for service edges (%d): %s", code, text)
	}
	digest := "sha256:" + strings.Repeat("c", 64)
	for _, want := range []string{
		"helm template probectl " + filepath.Join(fx.bundle, "charts", "probectl-9.9.9.tgz"),
		"image.repository=ghcr.io/ctlplne/probectl-control --set-string image.digest=" + digest,
		"control.agentListener.enabled=false", "control.agentListener.enabled=true",
		"kubectl --context prod --namespace probectl exec",
		"helm upgrade --install --atomic --wait --timeout 5m probectl-agent " + filepath.Join(fx.bundle, "charts", "probectl-agent-9.9.9.tgz"),
		"image.tag=9.9.9@" + digest, "tenantID=" + installTestTenant, "bus.namespace=t-acme",
	} {
		if !strings.Contains(fx.commands(), want) {
			t.Fatalf("Kubernetes deployment skipped %q:\n%s", want, fx.commands())
		}
	}
	key, err := os.ReadFile(custody)
	if info, statErr := os.Stat(custody); err != nil || statErr != nil || string(key) != string(rootPEM) || info.Mode().Perm() != 0o600 {
		t.Fatal("the agent CA root key was not captured privately into operator custody")
	}
	// The CA is initialized in the newest control pod, found by label: the
	// chart names its Deployment <release>-probectl for most release names.
	if !strings.Contains(fx.commands(), "component=control --output name --sort-by=.metadata.creationTimestamp") ||
		!strings.Contains(fx.commands(), "exec pod/probectl-new -- /usr/local/bin/app agent-ca init") {
		t.Fatalf("the agent CA was not initialized in the release's newest control pod:\n%s", fx.commands())
	}
	// An upgrade or a repeat after a failed readiness wait has no receipt, and
	// the root key is in offline custody by then. The listener is live, so it
	// stays on and no key file is asked for.
	_ = os.Remove(filepath.Join(dir, "control.receipt.json"))
	_ = os.Remove(custody)
	if err := os.WriteFile(filepath.Join(fx.root, "listener-live"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := strings.Count(fx.commands(), "control.agentListener.enabled=false")
	if code, text := fx.run("control", "--dir", dir); code != 0 {
		t.Fatalf("a repeat without a receipt failed on a live listener (%d): %s", code, text)
	}
	if strings.Count(fx.commands(), "control.agentListener.enabled=false") != before || !installControlReady(dir, intent) {
		t.Fatal("a repeat without a receipt disabled the live agent listener or wrote no receipt")
	}
	// A chart changed after planning is refused before Helm sees it.
	_ = os.WriteFile(filepath.Join(fx.bundle, "charts", "probectl-9.9.9.tgz"), []byte("swapped"), 0o644)
	if code, text := fx.run("control", "--dir", dir); code == 0 || !strings.Contains(text, "does not match its signed digest") {
		t.Fatalf("a swapped chart reached Helm (%d): %s", code, text)
	}
}

func TestInstallUpgradeKeepsIdentitiesAndMintsNoTokens(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(2)...))
	fx.run("approve", "--dir", dir, "--wave", "1")
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 3 {
		t.Fatalf("first wave failed (%d): %s", code, text)
	}
	fx.run("approve", "--dir", dir, "--wave", "2")
	if code, text := fx.run("run", "--dir", dir, "--token-dir", fx.tokens); code != 0 {
		t.Fatalf("install failed (%d): %s", code, text)
	}
	old, _ := readInstallPlan(filepath.Join(dir, "plan.json"))

	// A new release arrives as a new bundle.
	manifest := filepath.Join(fx.bundle, installBundleManifest)
	_ = os.Remove(manifest)
	next := filepath.Join(fx.root, "probectl-deploy-9.10.0")
	if err := os.Rename(fx.bundle, next); err != nil {
		t.Fatal(err)
	}
	fx.bundle = next
	for _, spec := range installSensors {
		for _, pkg := range installPackages(spec.Program, "9.10.0") {
			fx.write(pkg, "new "+pkg)
			fx.write(pkg+".sigstore.json", "new offline proof for "+pkg)
		}
	}
	if err := sealInstallBundle(next, "9.10.0", "deploy"); err != nil {
		t.Fatal(err)
	}
	upgraded := filepath.Join(fx.root, "deployment-upgrade")
	if code, text := fx.run("upgrade", "--from", dir, "--out", upgraded); code != 0 || !strings.Contains(text, "9.9.9 -> 9.10.0") {
		t.Fatalf("upgrade plan failed (%d): %s", code, text)
	}
	p, _ := readInstallPlan(filepath.Join(upgraded, "plan.json"))
	for i := range p.Sites {
		if p.Sites[i].AgentID != old.Sites[i].AgentID {
			t.Fatal("the upgrade plan changed a sensor identity")
		}
	}
	emptyTokens := filepath.Join(fx.root, "upgrade-tokens")
	fx.mu.Lock()
	fx.version = "9.10.0"
	fx.mu.Unlock()
	_ = os.WriteFile(filepath.Join(upgraded, "fail-hosts-allow-missing-token"), nil, 0o600)
	fx.run("approve", "--dir", upgraded, "--wave", "1")
	fx.run("run", "--dir", upgraded, "--token-dir", emptyTokens)
	fx.run("approve", "--dir", upgraded, "--wave", "2")
	if code, text := fx.run("run", "--dir", upgraded, "--token-dir", emptyTokens); code != 0 {
		t.Fatalf("upgrade rollout failed (%d): %s", code, text)
	}
	entries, _ := os.ReadDir(emptyTokens)
	fx.mu.Lock()
	defer fx.mu.Unlock()
	for id, calls := range fx.minted {
		if calls != 1 || len(entries) != 0 {
			t.Fatalf("the upgrade minted a new token for %s; an enrolled sensor keeps its identity", id)
		}
	}
}

func TestInstallPreflightNamesEachProblemAndChangesNothing(t *testing.T) {
	fx := newInstallFixture(t)
	dir := fx.plan(fx.intent(branchSites(3)...))
	p, _ := readInstallPlan(filepath.Join(dir, "plan.json"))
	bad := installWaves(p)[0][0]
	_ = os.WriteFile(filepath.Join(dir, "fail-hosts"), []byte(bad.Name), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "fail-hosts-allow-missing-token"), nil, 0o600)
	code, text := fx.run("preflight", "--dir", dir)
	if code != 1 || !strings.Contains(text, bad.Name+" ("+bad.Site.Host+"): FAILED: Require privilege escalation") || !strings.Contains(text, "nothing was changed") {
		t.Fatalf("preflight did not name the failing host and step (%d): %s", code, text)
	}
	for _, want := range []string{"ok    cosign found", "ok    control plane answers /readyz", "ok    API token reads tenant", "ansible -i"} {
		if !strings.Contains(text+fx.commands(), want) {
			t.Fatalf("preflight skipped %q: %s", want, text)
		}
	}
	if !strings.Contains(fx.commands(), "preflight.yml") || strings.Contains(fx.commands(), "install.yml") {
		t.Fatal("preflight ran the install play")
	}
	if _, err := os.Stat(installStatePath(dir)); err == nil {
		t.Fatal("preflight recorded rollout state")
	}
	_ = os.Remove(filepath.Join(dir, "fail-hosts"))
	if code, text := fx.run("preflight", "--dir", dir); code != 0 || !strings.Contains(text, "preflight passed") {
		t.Fatalf("clean preflight failed (%d): %s", code, text)
	}
}

// A deferred site is out of the rollout, so its unused one-time enrollment
// token must not stay on the controller. A failed site keeps its token: the
// retry needs it.
func TestInstallRemovesTokensOfVerifiedAndDeferredSensorsOnly(t *testing.T) {
	dir, tokens := t.TempDir(), t.TempDir()
	units := []installUnit{{Name: "verified-site"}, {Name: "deferred-site"}, {Name: "failed-site"}, {Name: "pending-site"}}
	if err := os.WriteFile(filepath.Join(dir, "plan.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := loadInstallState(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.unit("verified-site").Status = unitVerified
	st.unit("deferred-site").Status = unitDeferred
	st.unit("failed-site").Status = unitFailed
	st.unit("pending-site").Status = unitPending
	if err := st.save(dir); err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if err := os.WriteFile(filepath.Join(tokens, u.Name), []byte("one-time-placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	removeSettledInstallTokens(dir, tokens, units)

	for name, kept := range map[string]bool{"verified-site": false, "deferred-site": false, "failed-site": true, "pending-site": true} {
		_, err := os.Stat(filepath.Join(tokens, name))
		if kept && err != nil {
			t.Errorf("%s: the token a retry needs was removed: %v", name, err)
		}
		if !kept && !os.IsNotExist(err) {
			t.Errorf("%s: its enrollment token is still on the controller (err=%v)", name, err)
		}
	}
}

// TestInstallRefusesAnUnverifiableAgentPackage (G5): a cloud site's stock-image
// package must be fetched over HTTPS and pinned by its SHA-256.
func TestInstallRefusesAnUnverifiableAgentPackage(t *testing.T) {
	base := installSite{Name: "aws-use1", Environment: "aws", Cloud: &installCloud{Region: "us-east-1",
		EnrollmentSecret: "arn:aws:secretsmanager:us-east-1:111122223333:secret:probectl-join", Placement: json.RawMessage(`{"ami_id":"ami-1"}`)}}
	for name, pkg := range map[string]*installAgentPackage{
		"plain http":    {URL: "http://downloads.example/a.rpm", SHA256: strings.Repeat("ab", 32)},
		"not a package": {URL: "https://downloads.example/a.tar.gz", SHA256: strings.Repeat("ab", 32)},
		"no checksum":   {URL: "https://downloads.example/a.deb"},
	} {
		site := base
		cloud := *base.Cloud
		cloud.AgentPackage = pkg
		site.Cloud = &cloud
		if err := validateInstallSiteRoute(site, "terraform"); err == nil || !strings.Contains(err.Error(), "agent_package") {
			t.Errorf("%s: %v, want an agent_package refusal", name, err)
		}
	}
	site := base
	cloud := *base.Cloud
	cloud.AgentPackage = &installAgentPackage{URL: "https://downloads.example/a.deb", SHA256: strings.Repeat("ab", 32)}
	site.Cloud = &cloud
	if err := validateInstallSiteRoute(site, "terraform"); err != nil {
		t.Fatalf("a pinned HTTPS package was refused: %v", err)
	}
}
